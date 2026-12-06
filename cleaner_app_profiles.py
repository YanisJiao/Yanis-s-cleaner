"""应用级 C 盘空间占用画像与定向清理引擎（极速模式，无需扫描全盘）。

核心设计理念：
C 盘 80%~95% 的可清理空间集中在少数已安装应用程序的特定存储环节中。
本模块结合两层能力实现秒级定向分析：
1. 预置主流应用画像库（app_profiles.json）：
   针对浏览器、微信/QQ（支持注册表探测真实存储目录）、VS Code/Cursor、包管理器、显卡驱动、
   Adobe/剪映、WPS/Office、Steam/网盘等应用，按“应用 -> 具体存储环节”精准标注 L0/L1/L2/L3。
2. 动态自动发现本机未收录大体积 AppData 应用：
   快速扫描 %LOCALAPPDATA%、%APPDATA%、AppData\\LocalLow 中体积超过阈值（默认 30 MB）的未知应用目录，
   并自动将其子目录按语义拆分为 L3 缓存环节 / L2 媒体与存储环节 / L1 默认保护环节。
3. 勾选任意 L3/L2 环节后，仅对该环节内的文件生成 ClassifiedFile，无缝送入
   阶段 2 实时复查 -> 阶段 3 移入回收站 -> 阶段 4 安全性检测，省去全盘扫描耗时且不降级安全保障。
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import glob
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Callable, Iterable

from cleaner_models import (
    ClassifiedFile,
    LEVEL_FROM_CODE,
    SecurityLevel,
    normalize_win_path,
    resolve_bundled_file,
)

DEFAULT_APP_PROFILES_PATH = resolve_bundled_file("app_profiles.json")

# 动态自动发现时的子目录语义规则
AUTO_L3_SUBDIR_NAMES = frozenset(
    {
        "cache",
        "caches",
        "cache_data",
        "code cache",
        "gpucache",
        "dawncache",
        "dawngraphitecache",
        "dawnwebgpucache",
        "grshadercache",
        "shadercache",
        "webcache",
        "temp",
        "tmp",
        "logs",
        "log",
        "crashdumps",
        "crashpad",
        "cacheddata",
        "cachedextensionvsixs",
        "dxcache",
        "glcache",
        "httpcache",
        "thumbnails",
    }
)
AUTO_L2_SUBDIR_NAMES = frozenset(
    {
        "service worker",
        "indexeddb",
        "downloads",
        "download",
        "media",
        "video",
        "videos",
        "image",
        "images",
        "backup",
        "backups",
        "packages",
        "blob_storage",
        "workspacestorage",
        "updater",
        "updates",
    }
)
# 自动发现时绝对跳过的系统/敏感顶层应用目录
AUTO_SKIP_TOP_DIRS = frozenset(
    {
        "microsoft",
        "windows",
        "packages",
        "comms",
        "connecteddevicesplatform",
        "publishers",
        "quickfilesearcher",
        "yaniscleaner",
        "everything",
        "onedrive",
        "temp",
        "crashdumps",
        "d3dscache",
        "pip",
        "uv",
        "npm-cache",
        "pnpm-cache",
        "yarn",
        "google",
        "mozilla",
        "tencent",
        "code",
        "cursor",
        "jetbrains",
        "nvidia",
        "amd",
        "intel",
        "adobe",
        "jianyingpro",
        "capcut",
        "kingsoft",
        "dingtalk",
        "larkshell",
        "discord",
        "steam",
        "epicgameslauncher",
        "netease",
        "bilibili",
        "baidunetdisk",
    }
)


@dataclass
class AppSegmentScan:
    """单个应用程序下的一个 C 盘占用环节（如微信的“图片视频缓存”或 Chrome 的“GPUCache”）。"""

    app_id: str
    app_name: str
    app_category: str
    segment_id: str
    segment_name: str
    level: SecurityLevel
    description: str
    resolved_paths: list[str] = field(default_factory=list)
    extensions_filter: tuple[str, ...] = ()
    file_count: int = 0
    total_bytes: int = 0
    auto_discovered: bool = False

    @property
    def unique_key(self) -> str:
        return f"{self.app_id}::{self.segment_id}"

    @property
    def is_cleanable(self) -> bool:
        return self.level in (SecurityLevel.L2_REVIEW, SecurityLevel.L3_SAFE_JUNK) and self.file_count > 0


@dataclass
class AppSpaceProfile:
    """单个应用程序在 C 盘上的完整空间占用画像。"""

    app_id: str
    app_name: str
    category: str
    auto_discovered: bool = False
    segments: list[AppSegmentScan] = field(default_factory=list)

    @property
    def total_bytes(self) -> int:
        return sum(s.total_bytes for s in self.segments)

    @property
    def l3_bytes(self) -> int:
        return sum(s.total_bytes for s in self.segments if s.level == SecurityLevel.L3_SAFE_JUNK)

    @property
    def l2_bytes(self) -> int:
        return sum(s.total_bytes for s in self.segments if s.level == SecurityLevel.L2_REVIEW)

    @property
    def protected_bytes(self) -> int:
        return sum(
            s.total_bytes
            for s in self.segments
            if s.level in (SecurityLevel.L0_CRITICAL, SecurityLevel.L1_IMPORTANT)
        )

    @property
    def file_count(self) -> int:
        return sum(s.file_count for s in self.segments)


@dataclass
class AppProfileScanReport:
    """本机应用定向分析整体报告。"""

    apps: list[AppSpaceProfile] = field(default_factory=list)
    total_apps: int = 0
    total_segments: int = 0
    total_files: int = 0
    total_bytes: int = 0
    l0_bytes: int = 0
    l1_bytes: int = 0
    l2_bytes: int = 0
    l3_bytes: int = 0
    elapsed_seconds: float = 0.0
    cancelled: bool = False


def resolve_wechat_files_root() -> str:
    """优先从 Windows 注册表探测微信真实 FileSavePath，回退到默认 Documents\\WeChat Files。"""
    default_root = str(Path.home() / "Documents" / "WeChat Files")
    if os.name != "nt":
        return default_root
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Tencent\WeChat") as key:
            val, _ = winreg.QueryValueEx(key, "FileSavePath")
            if isinstance(val, str) and val.strip():
                v = val.strip()
                if v.lower() == "mydocument:":
                    return default_root
                p = Path(v) / "WeChat Files"
                if p.is_dir():
                    return str(p)
                if Path(v).is_dir():
                    return v
    except OSError:
        pass
    return default_root


def _expand_profile_path(raw_pattern: str, extra_vars: dict[str, str]) -> list[str]:
    """展开环境变量、自定义应用变量与通配符，返回实际存在的路径列表。"""
    text = raw_pattern
    for k, v in extra_vars.items():
        text = text.replace(f"%{k}%", v)
    expanded = os.path.expandvars(text)
    if "%" in expanded:
        return []

    if any(ch in expanded for ch in ("*", "?", "[")):
        try:
            matches = glob.glob(expanded)
        except OSError:
            return []
        return [m for m in matches if os.path.exists(m)]
    return [expanded] if os.path.exists(expanded) else []


def _fast_measure_path(
    target_path: str,
    *,
    extensions: tuple[str, ...] = (),
    cancel_event: threading.Event | None = None,
    max_files: int = 200000,
) -> tuple[int, int]:
    """快速统计路径下文件数与总字节数（不跟随符号链接/联接点）。"""
    if not os.path.lexists(target_path):
        return 0, 0
    if os.path.isfile(target_path) and not os.path.islink(target_path):
        if extensions and Path(target_path).suffix.lower() not in extensions:
            return 0, 0
        try:
            return 1, int(os.lstat(target_path).st_size)
        except OSError:
            return 0, 0

    if not os.path.isdir(target_path) or os.path.islink(target_path):
        return 0, 0

    count = 0
    total = 0
    q: deque[str] = deque([target_path])
    ext_set = frozenset(extensions) if extensions else None

    while q:
        if cancel_event is not None and cancel_event.is_set():
            break
        cur = q.popleft()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if cancel_event is not None and cancel_event.is_set():
                        return count, total
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            st_d = entry.stat(follow_symlinks=False)
                            if not (getattr(st_d, "st_file_attributes", 0) & 0x0400):
                                q.append(entry.path)
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        if ext_set is not None:
                            if os.path.splitext(entry.name)[1].lower() not in ext_set:
                                continue
                        st = entry.stat(follow_symlinks=False)
                        count += 1
                        total += int(st.st_size)
                        if count >= max_files:
                            return count, total
                    except OSError:
                        continue
        except OSError:
            continue
    return count, total


def _auto_discover_unlisted_appdata(
    already_covered_norms: set[str],
    *,
    min_app_bytes: int = 30 * 1024 * 1024,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[str], None] | None = None,
) -> list[AppSpaceProfile]:
    """自动发现 %LOCALAPPDATA% / %APPDATA% / LocalLow 中未被画像库收录的大体积应用。"""
    roots: list[tuple[str, Path]] = []
    local_app = os.environ.get("LOCALAPPDATA")
    roam_app = os.environ.get("APPDATA")
    low_app = Path.home() / "AppData" / "LocalLow"

    if local_app and Path(local_app).is_dir():
        roots.append(("LocalAppData", Path(local_app)))
    if roam_app and Path(roam_app).is_dir():
        roots.append(("RoamingAppData", Path(roam_app)))
    if low_app.is_dir():
        roots.append(("LocalLow", low_app))

    discovered: list[AppSpaceProfile] = []

    for scope_name, root in roots:
        if cancel_event is not None and cancel_event.is_set():
            break
        try:
            top_entries = list(os.scandir(root))
        except OSError:
            continue

        for entry in top_entries:
            if cancel_event is not None and cancel_event.is_set():
                break
            try:
                if not entry.is_dir(follow_symlinks=False) or entry.is_symlink():
                    continue
            except OSError:
                continue

            name_low = entry.name.lower()
            if name_low in AUTO_SKIP_TOP_DIRS:
                continue
            norm_entry = normalize_win_path(entry.path)
            if any(
                norm_entry == cov or norm_entry.startswith(cov + "\\") or cov.startswith(norm_entry + "\\")
                for cov in already_covered_norms
            ):
                continue

            if progress_callback:
                progress_callback(f"自动探测未收录应用 ({scope_name}): {entry.name}")

            # 按一级子目录语义快速拆分为 L3 / L2 / L1
            l3_paths: list[str] = []
            l2_paths: list[str] = []
            l1_paths: list[str] = []
            l3_cnt = l3_sz = l2_cnt = l2_sz = l1_cnt = l1_sz = 0

            try:
                sub_entries = list(os.scandir(entry.path))
            except OSError:
                continue

            for sub in sub_entries:
                if cancel_event is not None and cancel_event.is_set():
                    break
                try:
                    if sub.is_dir(follow_symlinks=False):
                        sub_low = sub.name.lower()
                        cnt, sz = _fast_measure_path(sub.path, cancel_event=cancel_event)
                        if cnt == 0:
                            continue
                        if sub_low in AUTO_L3_SUBDIR_NAMES or "cache" in sub_low or sub_low.endswith("logs"):
                            l3_paths.append(sub.path)
                            l3_cnt += cnt
                            l3_sz += sz
                        elif sub_low in AUTO_L2_SUBDIR_NAMES:
                            l2_paths.append(sub.path)
                            l2_cnt += cnt
                            l2_sz += sz
                        else:
                            l1_paths.append(sub.path)
                            l1_cnt += cnt
                            l1_sz += sz
                    elif sub.is_file(follow_symlinks=False):
                        st = sub.stat(follow_symlinks=False)
                        l1_cnt += 1
                        l1_sz += int(st.st_size)
                except OSError:
                    continue

            total_sz = l3_sz + l2_sz + l1_sz
            if total_sz < min_app_bytes:
                continue

            app_id = f"auto_{scope_name.lower()}_{name_low}"
            app_name = f"{entry.name}（自动发现 · {scope_name}）"
            segs: list[AppSegmentScan] = []
            if l3_cnt > 0:
                segs.append(
                    AppSegmentScan(
                        app_id=app_id,
                        app_name=app_name,
                        app_category="自动发现应用",
                        segment_id="auto_cache",
                        segment_name="自动识别缓存/日志子目录",
                        level=SecurityLevel.L3_SAFE_JUNK,
                        description="根据目录名（Cache/GPUCache/Temp/Logs 等）自动识别的缓存环节",
                        resolved_paths=l3_paths,
                        file_count=l3_cnt,
                        total_bytes=l3_sz,
                        auto_discovered=True,
                    )
                )
            if l2_cnt > 0:
                segs.append(
                    AppSegmentScan(
                        app_id=app_id,
                        app_name=app_name,
                        app_category="自动发现应用",
                        segment_id="auto_media",
                        segment_name="媒体/离线存储/下载子目录",
                        level=SecurityLevel.L2_REVIEW,
                        description="疑似下载、媒体或离线存储目录，建议人工确认后清理",
                        resolved_paths=l2_paths,
                        file_count=l2_cnt,
                        total_bytes=l2_sz,
                        auto_discovered=True,
                    )
                )
            if l1_cnt > 0:
                segs.append(
                    AppSegmentScan(
                        app_id=app_id,
                        app_name=app_name,
                        app_category="自动发现应用",
                        segment_id="auto_other",
                        segment_name="其余应用配置与数据（默认保护）",
                        level=SecurityLevel.L1_IMPORTANT,
                        description="未命中明确缓存语义的应用数据，按安全默认原则保护",
                        resolved_paths=l1_paths or [entry.path],
                        file_count=l1_cnt,
                        total_bytes=l1_sz,
                        auto_discovered=True,
                    )
                )
            if segs:
                discovered.append(
                    AppSpaceProfile(
                        app_id=app_id,
                        app_name=app_name,
                        category="自动发现应用",
                        auto_discovered=True,
                        segments=segs,
                    )
                )
    return discovered


def scan_app_space_profiles(
    *,
    profiles_path: str | Path | None = None,
    auto_discover_appdata: bool = True,
    auto_discover_min_mb: int = 30,
    extra_vars: dict[str, str] | None = None,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, int, str], None] | None = None,
) -> AppProfileScanReport:
    """执行本机 C 盘应用占用定向分析，返回按应用与安全级别聚合的画像报告。"""
    start = time.perf_counter()
    p_path = Path(profiles_path) if profiles_path else DEFAULT_APP_PROFILES_PATH
    raw = json.loads(p_path.read_text(encoding="utf-8"))
    app_defs: list[dict[str, Any]] = raw.get("apps", [])

    vars_map = {
        "WECHAT_ROOT": resolve_wechat_files_root(),
    }
    if extra_vars:
        vars_map.update(extra_vars)

    report = AppProfileScanReport()
    covered_norms: set[str] = set()
    total_steps = len(app_defs) + (1 if auto_discover_appdata else 0)

    for idx, app_def in enumerate(app_defs, start=1):
        if cancel_event is not None and cancel_event.is_set():
            report.cancelled = True
            break

        app_id = str(app_def["id"])
        app_name = str(app_def["name"])
        app_cat = str(app_def.get("category", "其他"))
        if progress_callback:
            progress_callback(idx, total_steps, f"分析应用画像: {app_name}")

        segments: list[AppSegmentScan] = []
        for seg_def in app_def.get("segments", []):
            if cancel_event is not None and cancel_event.is_set():
                report.cancelled = True
                break

            level = LEVEL_FROM_CODE.get(
                str(seg_def.get("level", "L1")).upper(), SecurityLevel.L1_IMPORTANT
            )
            exts = tuple(s.lower() for s in seg_def.get("extensions", []))
            resolved: list[str] = []
            seen_local: set[str] = set()
            for raw_p in seg_def.get("paths", []):
                for hit in _expand_profile_path(raw_p, vars_map):
                    n = normalize_win_path(hit)
                    if n not in seen_local:
                        seen_local.add(n)
                        resolved.append(hit)
                        covered_norms.add(n)

            if not resolved:
                continue

            seg_cnt = 0
            seg_bytes = 0
            for rp in resolved:
                c, b = _fast_measure_path(
                    rp, extensions=exts, cancel_event=cancel_event
                )
                seg_cnt += c
                seg_bytes += b

            if seg_cnt == 0 and seg_bytes == 0:
                continue

            segments.append(
                AppSegmentScan(
                    app_id=app_id,
                    app_name=app_name,
                    app_category=app_cat,
                    segment_id=str(seg_def["id"]),
                    segment_name=str(seg_def["name"]),
                    level=level,
                    description=str(seg_def.get("description", "")),
                    resolved_paths=resolved,
                    extensions_filter=exts,
                    file_count=seg_cnt,
                    total_bytes=seg_bytes,
                    auto_discovered=False,
                )
            )

        if segments:
            segments.sort(key=lambda s: (-s.level, -s.total_bytes))
            report.apps.append(
                AppSpaceProfile(
                    app_id=app_id,
                    app_name=app_name,
                    category=app_cat,
                    auto_discovered=False,
                    segments=segments,
                )
            )

    if auto_discover_appdata and not (cancel_event is not None and cancel_event.is_set()):
        if progress_callback:
            progress_callback(total_steps, total_steps, "自动探测本机未收录大体积 AppData 应用...")
        extra_apps = _auto_discover_unlisted_appdata(
            covered_norms,
            min_app_bytes=max(1, auto_discover_min_mb) * 1024 * 1024,
            cancel_event=cancel_event,
            progress_callback=(
                lambda msg: progress_callback(total_steps, total_steps, msg)
                if progress_callback
                else None
            ),
        )
        report.apps.extend(extra_apps)

    # 按可清理空间（L3 + L2）降序排列，最占 C 盘空间的清理大户排最前
    report.apps.sort(key=lambda a: (-(a.l3_bytes + a.l2_bytes), -a.total_bytes))

    for app in report.apps:
        report.total_apps += 1
        for seg in app.segments:
            report.total_segments += 1
            report.total_files += seg.file_count
            report.total_bytes += seg.total_bytes
            if seg.level == SecurityLevel.L0_CRITICAL:
                report.l0_bytes += seg.total_bytes
            elif seg.level == SecurityLevel.L1_IMPORTANT:
                report.l1_bytes += seg.total_bytes
            elif seg.level == SecurityLevel.L2_REVIEW:
                report.l2_bytes += seg.total_bytes
            elif seg.level == SecurityLevel.L3_SAFE_JUNK:
                report.l3_bytes += seg.total_bytes

    report.elapsed_seconds = time.perf_counter() - start
    return report


def collect_files_for_segments(
    segments: Iterable[AppSegmentScan],
    *,
    max_files: int = 50000,
    cancel_event: threading.Event | None = None,
) -> list[ClassifiedFile]:
    """定向枚举用户勾选的应用清理环节（仅允许 L2/L3），产出 ClassifiedFile 送入阶段 2 复查。"""
    items: list[ClassifiedFile] = []
    seen_paths: set[str] = set()

    for seg in segments:
        # 硬防线：绝不收集 L0/L1 环节
        if seg.level not in (SecurityLevel.L2_REVIEW, SecurityLevel.L3_SAFE_JUNK):
            continue
        ext_set = frozenset(seg.extensions_filter) if seg.extensions_filter else None

        for root in seg.resolved_paths:
            if cancel_event is not None and cancel_event.is_set():
                return items
            if os.path.isfile(root) and not os.path.islink(root):
                norm = normalize_win_path(root)
                if norm in seen_paths:
                    continue
                seen_paths.add(norm)
                p = Path(root)
                try:
                    sz = int(os.lstat(root).st_size)
                except OSError:
                    continue
                items.append(
                    ClassifiedFile(
                        full_path=root,
                        directory=str(p.parent),
                        name=p.name,
                        extension=p.suffix.lower(),
                        size_bytes=sz,
                        level=seg.level,
                        category=f"app:{seg.app_id}:{seg.segment_id}",
                        rule_id=f"app_profile_{seg.segment_id}",
                        reason=f"[{seg.app_name}] {seg.segment_name}",
                        importance_score=10 if seg.level == SecurityLevel.L3_SAFE_JUNK else 35,
                    )
                )
                continue

            if not os.path.isdir(root) or os.path.islink(root):
                continue

            q: deque[str] = deque([root])
            while q:
                if cancel_event is not None and cancel_event.is_set():
                    return items
                cur = q.popleft()
                try:
                    with os.scandir(cur) as it:
                        for entry in it:
                            if cancel_event is not None and cancel_event.is_set():
                                return items
                            try:
                                if entry.is_dir(follow_symlinks=False):
                                    st_d = entry.stat(follow_symlinks=False)
                                    if not (getattr(st_d, "st_file_attributes", 0) & 0x0400):
                                        q.append(entry.path)
                                    continue
                                if not entry.is_file(follow_symlinks=False):
                                    continue
                                ext = os.path.splitext(entry.name)[1].lower()
                                if ext_set is not None and ext not in ext_set:
                                    continue
                                norm = normalize_win_path(entry.path)
                                if norm in seen_paths:
                                    continue
                                seen_paths.add(norm)
                                st = entry.stat(follow_symlinks=False)
                                items.append(
                                    ClassifiedFile(
                                        full_path=entry.path,
                                        directory=cur,
                                        name=entry.name,
                                        extension=ext,
                                        size_bytes=int(st.st_size),
                                        level=seg.level,
                                        category=f"app:{seg.app_id}:{seg.segment_id}",
                                        rule_id=f"app_profile_{seg.segment_id}",
                                        reason=f"[{seg.app_name}] {seg.segment_name}",
                                        importance_score=10
                                        if seg.level == SecurityLevel.L3_SAFE_JUNK
                                        else 35,
                                    )
                                )
                                if len(items) >= max_files:
                                    return items
                            except OSError:
                                continue
                except OSError:
                    continue
    return items
