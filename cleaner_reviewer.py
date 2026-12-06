"""阶段 2：实时复查引擎（Review & Re-verify）。

为什么需要阶段 2：
阶段 1（尤其是基于 Searcher 的静态 SQLite 索引）主打高速初筛；
在真正移动任何文件到回收站之前，阶段 2 会针对待清理候选执行逐项实时磁盘核验：
1. 存在性与类型复核（防止索引过期或目录误判）
2. 符号链接 / 重解析点 / OneDrive 云端占位文件拦截
3. Windows NTFS 属性复核（System+Hidden / ReadOnly）
4. 实时修改时间与冷却期保护（默认 24 小时内修改过的文件自动拦截）
5. Windows 文件句柄独占探测（检测文件是否正被进程占用或受 ACL 保护）
6. 实时白名单与源码仓库上下文复核
"""

from __future__ import annotations

import ctypes
from datetime import datetime
import os
from pathlib import Path
import threading
import time
from typing import Callable, Iterable

from cleaner_models import (
    ClassifiedFile,
    ReviewDecision,
    ReviewReport,
    SecurityLevel,
    normalize_win_path,
)

# Windows 文件属性位掩码常量
FILE_ATTRIBUTE_READONLY = 0x0001
FILE_ATTRIBUTE_HIDDEN = 0x0002
FILE_ATTRIBUTE_SYSTEM = 0x0004
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
FILE_ATTRIBUTE_OFFLINE = 0x1000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000

# Windows CreateFileW 常量（只读共享探测，绝不修改文件内容）
GENERIC_READ = 0x80000000
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x80
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_ACCESS_DENIED = 5
ERROR_SHARING_VIOLATION = 32
ERROR_LOCK_VIOLATION = 33

SAFE_HIDDEN_SYSTEM_EXCEPTIONS = frozenset({"thumbs.db"})
EXPLICIT_CACHE_CATEGORIES = frozenset(
    {
        "win_user_temp",
        "win_system_temp",
        "win_update_download",
        "win_crash_dumps",
        "gpu_shader_cache",
        "win_cryptnet_cache",
        "win_explorer_thumb_icon_cache",
        "browser_cache",
        "pkg_manager_cache",
        "thumb_and_icon_cache",
    }
)
PROJECT_MARKERS = frozenset(
    {
        ".git",
        ".svn",
        ".hg",
        "package.json",
        "pyproject.toml",
        "cargo.toml",
        "go.mod",
        "cmakelists.txt",
    }
)


def _check_windows_file_lock(path: str) -> tuple[bool, bool, str | None]:
    """探测文件是否被其他进程占用或拒绝访问（只读探测，不修改文件）。

    返回 (is_locked, is_access_denied, detail_message)
    """
    if os.name != "nt":
        return False, False, None

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int

    # 使用 \\?\ 前缀支持超过 260 字符长路径
    win_path = path
    if not win_path.startswith("\\\\?\\") and len(win_path) >= 248:
        win_path = "\\\\?\\" + os.path.abspath(win_path)

    # dwShareMode = 0 表示检测是否有其他进程持有读/写/删句柄
    handle = kernel32.CreateFileW(
        win_path,
        GENERIC_READ,
        0,
        None,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if handle == INVALID_HANDLE_VALUE or handle is None:
        err = ctypes.get_last_error()
        if err in (ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION):
            return True, False, f"文件正被其他进程占用 (WinError {err})"
        if err == ERROR_ACCESS_DENIED:
            return False, True, f"无读取权限或受系统 ACL 保护 (WinError {err})"
        return False, False, None

    kernel32.CloseHandle(handle)
    return False, False, None


def _has_live_project_ancestor(directory: str, max_depth: int = 4) -> bool:
    """向上回溯若干层父目录，实时检查是否存在项目仓库标记。"""
    cur = Path(directory)
    for _ in range(max_depth):
        if not cur.exists():
            break
        for marker in PROJECT_MARKERS:
            if (cur / marker).exists():
                return True
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return False


class FileReviewer:
    """阶段 2 实时复查器：在移入回收站前做二次安全核验。"""

    def __init__(
        self,
        *,
        cooldown_hours: int = 24,
        whitelist_paths: Iterable[str] = (),
        allow_l2: bool = False,
        check_file_lock: bool = True,
        now_timestamp: float | None = None,
    ) -> None:
        self.cooldown_hours = max(0, cooldown_hours)
        self.whitelist = tuple(
            normalize_win_path(p) for p in whitelist_paths if str(p).strip()
        )
        self.allow_l2 = allow_l2
        self.check_file_lock = check_file_lock
        self._fixed_now = now_timestamp

    def _current_time(self) -> float:
        return self._fixed_now if self._fixed_now is not None else time.time()

    def review_one(self, item: ClassifiedFile) -> ReviewDecision:
        """对单个初筛文件执行实时复查，给出最终安全级别与是否放行结论。"""
        orig_level = item.level
        final_level = item.level
        passed: list[str] = []
        warnings: list[str] = []

        # 1. 基础级别门禁：L0/L1 严禁放行
        if orig_level == SecurityLevel.L0_CRITICAL:
            return ReviewDecision(
                item=item,
                original_level=orig_level,
                final_level=SecurityLevel.L0_CRITICAL,
                approved_for_recycle=False,
                blocked_reason="L0 绝对保护文件，严禁清理",
            )
        if orig_level == SecurityLevel.L1_IMPORTANT:
            return ReviewDecision(
                item=item,
                original_level=orig_level,
                final_level=SecurityLevel.L1_IMPORTANT,
                approved_for_recycle=False,
                blocked_reason="L1 用户重要/默认保护文件，不纳入自动清理",
            )
        if orig_level == SecurityLevel.L2_REVIEW and not self.allow_l2:
            return ReviewDecision(
                item=item,
                original_level=orig_level,
                final_level=SecurityLevel.L2_REVIEW,
                approved_for_recycle=False,
                blocked_reason="L2 需人工显式勾选确认后才允许放行",
            )

        # 2. 最新白名单复核
        norm_full = normalize_win_path(item.full_path)
        for wl in self.whitelist:
            if norm_full == wl or norm_full.startswith(wl + "\\"):
                return ReviewDecision(
                    item=item,
                    original_level=orig_level,
                    final_level=SecurityLevel.L0_CRITICAL,
                    approved_for_recycle=False,
                    blocked_reason=f"命中最新用户保护白名单: {wl}",
                )
        passed.append("whitelist_ok")

        # 3. 实时存在性与文件类型检查（不跟随符号链接）
        try:
            st = os.lstat(item.full_path)
        except FileNotFoundError:
            return ReviewDecision(
                item=item,
                original_level=orig_level,
                final_level=final_level,
                approved_for_recycle=False,
                blocked_reason="文件已不存在（可能已被清理或索引已过期）",
            )
        except OSError as exc:
            return ReviewDecision(
                item=item,
                original_level=orig_level,
                final_level=SecurityLevel.L0_CRITICAL,
                approved_for_recycle=False,
                blocked_reason=f"无法读取文件元数据（已转为保护）: {exc}",
            )

        if os.path.islink(item.full_path):
            return ReviewDecision(
                item=item,
                original_level=orig_level,
                final_level=SecurityLevel.L0_CRITICAL,
                approved_for_recycle=False,
                is_reparse_point=True,
                blocked_reason="符号链接对象，禁止自动清理",
            )

        if not os.path.isfile(item.full_path):
            return ReviewDecision(
                item=item,
                original_level=orig_level,
                final_level=SecurityLevel.L0_CRITICAL,
                approved_for_recycle=False,
                blocked_reason="目标不是常规文件，已拦截",
            )
        passed.append("exists_regular_file")

        live_size = int(st.st_size)
        live_mtime_iso = datetime.fromtimestamp(st.st_mtime).isoformat(
            timespec="seconds"
        )

        # 4. Windows NTFS 属性检查（Reparse Point / 云占位 / System+Hidden / ReadOnly）
        attrs = getattr(st, "st_file_attributes", 0)
        is_reparse = bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
        is_cloud = bool(
            attrs
            & (
                FILE_ATTRIBUTE_OFFLINE
                | FILE_ATTRIBUTE_RECALL_ON_OPEN
                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
            )
        )
        if is_reparse:
            return ReviewDecision(
                item=item,
                original_level=orig_level,
                final_level=SecurityLevel.L0_CRITICAL,
                approved_for_recycle=False,
                checks_passed=passed,
                live_size_bytes=live_size,
                live_mtime_iso=live_mtime_iso,
                is_reparse_point=True,
                is_cloud_placeholder=is_cloud,
                blocked_reason="检测到 NTFS 重解析点/联接点，禁止自动清理",
            )
        if is_cloud:
            return ReviewDecision(
                item=item,
                original_level=orig_level,
                final_level=SecurityLevel.L0_CRITICAL,
                approved_for_recycle=False,
                checks_passed=passed,
                live_size_bytes=live_size,
                live_mtime_iso=live_mtime_iso,
                is_cloud_placeholder=True,
                blocked_reason="检测到 OneDrive/云端占位文件，禁止自动清理",
            )

        name_lower = item.name.lower()
        is_sys_hidden = bool(attrs & FILE_ATTRIBUTE_SYSTEM) and bool(
            attrs & FILE_ATTRIBUTE_HIDDEN
        )
        if is_sys_hidden and name_lower not in SAFE_HIDDEN_SYSTEM_EXCEPTIONS:
            return ReviewDecision(
                item=item,
                original_level=orig_level,
                final_level=SecurityLevel.L0_CRITICAL,
                approved_for_recycle=False,
                checks_passed=passed,
                live_size_bytes=live_size,
                live_mtime_iso=live_mtime_iso,
                blocked_reason="带有 Windows 系统+隐藏属性，自动拦截",
            )

        if bool(attrs & FILE_ATTRIBUTE_READONLY) and (
            item.category not in EXPLICIT_CACHE_CATEGORIES
        ):
            warnings.append("文件带有只读属性")
            if final_level == SecurityLevel.L3_SAFE_JUNK:
                final_level = SecurityLevel.L2_REVIEW
                if not self.allow_l2:
                    return ReviewDecision(
                        item=item,
                        original_level=orig_level,
                        final_level=final_level,
                        approved_for_recycle=False,
                        checks_passed=passed,
                        warnings=warnings,
                        live_size_bytes=live_size,
                        live_mtime_iso=live_mtime_iso,
                        blocked_reason="非缓存文件带有只读属性，已升级为 L2 人工确认",
                    )
        passed.append("ntfs_attrs_ok")

        # 5. 冷却期与实时活跃度检查
        now_ts = self._current_time()
        age_seconds = now_ts - st.st_mtime
        if self.cooldown_hours > 0 and age_seconds < self.cooldown_hours * 3600:
            hours_ago = max(0.0, age_seconds / 3600.0)
            return ReviewDecision(
                item=item,
                original_level=orig_level,
                final_level=SecurityLevel.L1_IMPORTANT
                if orig_level == SecurityLevel.L2_REVIEW
                else SecurityLevel.L2_REVIEW,
                approved_for_recycle=False,
                checks_passed=passed,
                warnings=warnings,
                live_size_bytes=live_size,
                live_mtime_iso=live_mtime_iso,
                blocked_reason=(
                    f"文件在 {self.cooldown_hours} 小时冷却保护期内有修改"
                    f"（约 {hours_ago:.1f} 小时前），已拦截"
                ),
            )
        passed.append("cooldown_ok")

        # 体积发生明显变化（说明自上次建索引后文件被改写过）
        if item.size_bytes > 0 and live_size != item.size_bytes:
            warnings.append(
                f"实时体积({live_size}B)与索引记录({item.size_bytes}B)不一致"
            )

        # 人工编辑痕迹提示（非明确缓存路径且修改时间显著晚于创建时间）
        if (
            item.category not in EXPLICIT_CACHE_CATEGORIES
            and st.st_mtime > st.st_ctime + 300
        ):
            warnings.append("修改时间显著晚于创建时间，可能经人工编辑")
            if final_level == SecurityLevel.L3_SAFE_JUNK:
                return ReviewDecision(
                    item=item,
                    original_level=orig_level,
                    final_level=SecurityLevel.L2_REVIEW,
                    approved_for_recycle=False,
                    checks_passed=passed,
                    warnings=warnings,
                    live_size_bytes=live_size,
                    live_mtime_iso=live_mtime_iso,
                    blocked_reason="非缓存文件存在人工编辑时间差，已升级为 L2 人工确认",
                )

        # 6. 非明确缓存路径的实时项目上下文复查
        if (
            item.category not in EXPLICIT_CACHE_CATEGORIES
            and final_level == SecurityLevel.L3_SAFE_JUNK
            and _has_live_project_ancestor(item.directory)
        ):
            return ReviewDecision(
                item=item,
                original_level=orig_level,
                final_level=SecurityLevel.L2_REVIEW,
                approved_for_recycle=False,
                checks_passed=passed,
                warnings=warnings + ["实时探测到父目录存在源码仓库标记"],
                live_size_bytes=live_size,
                live_mtime_iso=live_mtime_iso,
                blocked_reason="位于活跃项目仓库附近，已升级为 L2 人工确认",
            )
        passed.append("context_ok")

        # 7. Windows 文件锁 / 进程占用检测
        if self.check_file_lock:
            is_locked, is_denied, detail = _check_windows_file_lock(item.full_path)
            if is_locked or is_denied:
                return ReviewDecision(
                    item=item,
                    original_level=orig_level,
                    final_level=SecurityLevel.L0_CRITICAL,
                    approved_for_recycle=False,
                    checks_passed=passed,
                    warnings=warnings,
                    live_size_bytes=live_size,
                    live_mtime_iso=live_mtime_iso,
                    is_locked=is_locked,
                    blocked_reason=detail or "文件正被占用或无权访问",
                )
            passed.append("lock_check_ok")

        return ReviewDecision(
            item=item,
            original_level=orig_level,
            final_level=final_level,
            approved_for_recycle=True,
            checks_passed=passed,
            warnings=warnings,
            live_size_bytes=live_size,
            live_mtime_iso=live_mtime_iso,
        )

    def review_batch(
        self,
        items: Iterable[ClassifiedFile],
        *,
        cancel_event: threading.Event | None = None,
        progress_callback: Callable[[int, int], None] | None = None,
    ) -> ReviewReport:
        """批量执行阶段 2 实时复查并返回复查报告。"""
        start = time.perf_counter()
        item_list = list(items)
        total = len(item_list)
        report = ReviewReport()

        for idx, item in enumerate(item_list, start=1):
            if cancel_event is not None and cancel_event.is_set():
                break
            decision = self.review_one(item)
            report.decisions.append(decision)
            report.total_reviewed += 1

            eff_size = (
                decision.live_size_bytes
                if decision.live_size_bytes is not None
                else item.size_bytes
            )
            if decision.approved_for_recycle:
                report.approved_count += 1
                report.approved_bytes += eff_size
            else:
                report.blocked_count += 1
                report.blocked_bytes += eff_size
                if decision.blocked_reason and "已不存在" in decision.blocked_reason:
                    report.missing_count += 1
                if decision.final_level < decision.original_level:
                    report.upgraded_count += 1

            if progress_callback is not None and (idx % 100 == 0 or idx == total):
                progress_callback(idx, total)

        report.elapsed_seconds = time.perf_counter() - start
        return report
