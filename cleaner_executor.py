"""阶段 3：安全移入回收站执行器与清理审计日志。

安全原则：
1. 仅接受阶段 2 复查放行（approved_for_recycle=True）且最终级别为 L2/L3 的文件；
   对 L0/L1 再次做硬拦截，防止调用方误传。
2. 仅使用 Windows 原生 SHFileOperationW (FOF_ALLOWUNDO) 移入回收站，绝不执行永久删除。
3. 支持 dry_run 演练模式（默认 CLI 可演练），先验证流程与统计结果。
4. 每次清理自动保存带唯一 batch_id 的 JSON 审计清单，并记录回收站前后数量/体积快照，
   供阶段 4（移入回收站后安全性检测）与人工回溯恢复使用。
"""

from __future__ import annotations

import ctypes
from datetime import datetime
import json
import os
from pathlib import Path
import threading
from typing import Callable, Iterable
import uuid

from cleaner_models import (
    RecycleBatchReport,
    RecycledFileEntry,
    ReviewDecision,
    SecurityLevel,
    get_cleaner_data_dir,
    now_iso,
)

FO_DELETE = 3
FOF_SILENT = 0x0004
FOF_NOCONFIRMATION = 0x0010
FOF_ALLOWUNDO = 0x0040
FOF_NOERRORUI = 0x0400

_IS_64BIT = ctypes.sizeof(ctypes.c_void_p) == 8


class _SHFILEOPSTRUCTW(ctypes.Structure):
    if not _IS_64BIT:
        _pack_ = 1
    _fields_ = [
        ("hwnd", ctypes.c_void_p),
        ("wFunc", ctypes.c_uint),
        ("pFrom", ctypes.c_void_p),
        ("pTo", ctypes.c_void_p),
        ("fFlags", ctypes.c_uint16),
        ("fAnyOperationsAborted", ctypes.c_int),
        ("hNameMappings", ctypes.c_void_p),
        ("lpszProgressTitle", ctypes.c_wchar_p),
    ]


class _SHQUERYRBINFO(ctypes.Structure):
    if not _IS_64BIT:
        _pack_ = 1
    _fields_ = [
        ("cbSize", ctypes.c_uint32),
        ("i64Size", ctypes.c_int64),
        ("i64NumItems", ctypes.c_int64),
    ]


def query_recycle_bin_stats(root_path: str | None = None) -> tuple[int, int] | None:
    """查询 Windows 回收站当前总项目数与总占用字节数。

    返回 (num_items, total_bytes)；若非 Windows 或查询失败返回 None。
    """
    if os.name != "nt":
        return None
    try:
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        shell32.SHQueryRecycleBinW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.POINTER(_SHQUERYRBINFO),
        ]
        shell32.SHQueryRecycleBinW.restype = ctypes.c_long

        info = _SHQUERYRBINFO()
        info.cbSize = ctypes.sizeof(_SHQUERYRBINFO)
        hr = shell32.SHQueryRecycleBinW(root_path, ctypes.byref(info))
        if hr != 0:
            return None
        return int(info.i64NumItems), int(info.i64Size)
    except Exception:
        return None


def move_file_to_recycle_bin(file_path: str | Path) -> tuple[bool, str | None]:
    """使用 Windows SHFileOperationW 将单个文件安全移入回收站。

    返回 (success, error_message)。绝不调用 os.remove / unlink 硬删除。
    """
    if os.name != "nt":
        return False, "当前系统不是 Windows，不支持 Windows 回收站接口。"

    abs_path = os.path.abspath(str(file_path))
    if not os.path.lexists(abs_path):
        return False, "文件已不存在"

    # 双空字符结尾（create_unicode_buffer 会自动追加一个 \0，因此传入 abs_path + "\0"）
    buf = ctypes.create_unicode_buffer(abs_path + "\0")
    op = _SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = ctypes.addressof(buf)
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    op.fAnyOperationsAborted = 0
    op.hNameMappings = None
    op.lpszProgressTitle = None

    try:
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        shell32.SHFileOperationW.argtypes = [ctypes.POINTER(_SHFILEOPSTRUCTW)]
        shell32.SHFileOperationW.restype = ctypes.c_int
        rc = shell32.SHFileOperationW(ctypes.byref(op))
    except Exception as exc:
        return False, f"调用 SHFileOperationW 异常: {exc}"

    if rc != 0:
        return False, f"SHFileOperationW 返回错误码: 0x{rc:X} ({rc})"
    if op.fAnyOperationsAborted:
        return False, "操作被系统或用户中止"
    return True, None


def get_audit_dir(base_dir: str | Path | None = None) -> Path:
    root = Path(base_dir) if base_dir is not None else get_cleaner_data_dir()
    return root / "audit"


def list_audit_batches(base_dir: str | Path | None = None) -> list[Path]:
    """按时间倒序列出已保存的清理审计清单文件。"""
    audit_dir = get_audit_dir(base_dir)
    if not audit_dir.is_dir():
        return []
    return sorted(
        audit_dir.glob("batch_*.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )


def load_audit_batch(audit_path: str | Path) -> RecycleBatchReport:
    """从 JSON 文件读取清理审计批次报告。"""
    path = Path(audit_path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    entries = [RecycledFileEntry(**e) for e in raw.get("entries", [])]
    return RecycleBatchReport(
        batch_id=str(raw["batch_id"]),
        timestamp=str(raw["timestamp"]),
        dry_run=bool(raw.get("dry_run", False)),
        requested_count=int(raw.get("requested_count", len(entries))),
        recycled_count=int(raw.get("recycled_count", 0)),
        recycled_bytes=int(raw.get("recycled_bytes", 0)),
        failed_count=int(raw.get("failed_count", 0)),
        recycle_bin_before_items=raw.get("recycle_bin_before_items"),
        recycle_bin_before_bytes=raw.get("recycle_bin_before_bytes"),
        recycle_bin_after_items=raw.get("recycle_bin_after_items"),
        recycle_bin_after_bytes=raw.get("recycle_bin_after_bytes"),
        audit_file=str(path),
        entries=entries,
    )


class RecycleExecutor:
    """阶段 3 批量移入回收站执行器。"""

    def __init__(
        self,
        *,
        audit_base_dir: str | Path | None = None,
        recycle_fn: Callable[[str | Path], tuple[bool, str | None]] | None = None,
        rb_query_fn: Callable[[], tuple[int, int] | None] | None = None,
    ) -> None:
        self.audit_dir = get_audit_dir(audit_base_dir)
        self._recycle_fn = recycle_fn or move_file_to_recycle_bin
        self._rb_query_fn = rb_query_fn or query_recycle_bin_stats

    def execute(
        self,
        decisions: Iterable[ReviewDecision],
        *,
        dry_run: bool = False,
        cancel_event: threading.Event | None = None,
        progress_callback: Callable[[int, int], None] | None = None,
    ) -> RecycleBatchReport:
        """执行批量移入回收站并生成持久化审计清单。"""
        decision_list = list(decisions)
        batch_id = (
            datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
        )

        rb_before = None if dry_run else self._rb_query_fn()
        report = RecycleBatchReport(
            batch_id=batch_id,
            timestamp=now_iso(),
            dry_run=dry_run,
            requested_count=len(decision_list),
            recycled_count=0,
            recycled_bytes=0,
            failed_count=0,
            recycle_bin_before_items=rb_before[0] if rb_before else None,
            recycle_bin_before_bytes=rb_before[1] if rb_before else None,
        )

        total = len(decision_list)
        for idx, dec in enumerate(decision_list, start=1):
            if cancel_event is not None and cancel_event.is_set():
                break

            eff_size = (
                dec.live_size_bytes
                if dec.live_size_bytes is not None
                else dec.item.size_bytes
            )

            # 二次硬防线：即使调用方传入了未复查通过或 L0/L1 项，也绝不执行
            if (
                not dec.approved_for_recycle
                or dec.final_level in (SecurityLevel.L0_CRITICAL, SecurityLevel.L1_IMPORTANT)
            ):
                report.entries.append(
                    RecycledFileEntry(
                        full_path=dec.item.full_path,
                        size_bytes=eff_size,
                        original_level=dec.original_level.code,
                        final_level=dec.final_level.code,
                        category=dec.item.category,
                        reason=dec.item.reason,
                        status="skipped",
                        error=dec.blocked_reason or "未通过阶段 2 安全复查",
                    )
                )
                continue

            if dry_run:
                report.recycled_count += 1
                report.recycled_bytes += eff_size
                report.entries.append(
                    RecycledFileEntry(
                        full_path=dec.item.full_path,
                        size_bytes=eff_size,
                        original_level=dec.original_level.code,
                        final_level=dec.final_level.code,
                        category=dec.item.category,
                        reason=dec.item.reason,
                        status="dry_run",
                    )
                )
            else:
                ok, err = self._recycle_fn(dec.item.full_path)
                if ok:
                    report.recycled_count += 1
                    report.recycled_bytes += eff_size
                    report.entries.append(
                        RecycledFileEntry(
                            full_path=dec.item.full_path,
                            size_bytes=eff_size,
                            original_level=dec.original_level.code,
                            final_level=dec.final_level.code,
                            category=dec.item.category,
                            reason=dec.item.reason,
                            status="recycled",
                        )
                    )
                else:
                    report.failed_count += 1
                    report.entries.append(
                        RecycledFileEntry(
                            full_path=dec.item.full_path,
                            size_bytes=eff_size,
                            original_level=dec.original_level.code,
                            final_level=dec.final_level.code,
                            category=dec.item.category,
                            reason=dec.item.reason,
                            status="failed",
                            error=err,
                        )
                    )

            if progress_callback is not None and (idx % 20 == 0 or idx == total):
                progress_callback(idx, total)

        if not dry_run:
            rb_after = self._rb_query_fn()
            if rb_after:
                report.recycle_bin_after_items = rb_after[0]
                report.recycle_bin_after_bytes = rb_after[1]

        # 保存清理审计清单
        self.audit_dir.mkdir(parents=True, exist_ok=True)
        audit_path = self.audit_dir / f"batch_{batch_id}.json"
        report.audit_file = str(audit_path)
        tmp = audit_path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps(report.to_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp, audit_path)

        return report
