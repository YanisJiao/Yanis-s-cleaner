"""Yanis's Cleaner 核心数据模型与常量定义。

四级安全分类模型（安全默认原则：未知文件一律受保护）：
- L0 CRITICAL : 系统核心、凭据密钥、被占用文件、用户白名单 —— 严禁清理
- L1 IMPORTANT: 个人文档/源码/媒体、活跃工作区、未命中垃圾规则的未知文件 —— 默认保护
- L2 REVIEW   : 构建产物、安装包、大日志、需人工复核的冗余候选 —— 需人工确认
- L3 SAFE_JUNK: 明确命中规则库的缓存、临时文件、崩溃转储 —— 复查通过后可移入回收站
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import IntEnum
import os
from pathlib import Path
import sys
from typing import Any


class SecurityLevel(IntEnum):
    """文件安全等级（数值越小越重要，越不可清理）。"""

    L0_CRITICAL = 0
    L1_IMPORTANT = 1
    L2_REVIEW = 2
    L3_SAFE_JUNK = 3

    @property
    def code(self) -> str:
        return {
            SecurityLevel.L0_CRITICAL: "L0",
            SecurityLevel.L1_IMPORTANT: "L1",
            SecurityLevel.L2_REVIEW: "L2",
            SecurityLevel.L3_SAFE_JUNK: "L3",
        }[self]

    @property
    def label(self) -> str:
        return {
            SecurityLevel.L0_CRITICAL: "L0 绝对保护",
            SecurityLevel.L1_IMPORTANT: "L1 重要文件",
            SecurityLevel.L2_REVIEW: "L2 需人工确认",
            SecurityLevel.L3_SAFE_JUNK: "L3 可安全清理",
        }[self]

    @property
    def description(self) -> str:
        return {
            SecurityLevel.L0_CRITICAL: "系统核心/密钥凭据/锁定文件/用户白名单（禁止清理）",
            SecurityLevel.L1_IMPORTANT: "个人重要数据、源码工作区及默认受保护的未知文件",
            SecurityLevel.L2_REVIEW: "构建产物、安装包、日志等可再生或需确认文件",
            SecurityLevel.L3_SAFE_JUNK: "明确命中的临时文件、缓存、崩溃转储（经复查后可清理）",
        }[self]


LEVEL_FROM_CODE: dict[str, SecurityLevel] = {
    "L0": SecurityLevel.L0_CRITICAL,
    "L1": SecurityLevel.L1_IMPORTANT,
    "L2": SecurityLevel.L2_REVIEW,
    "L3": SecurityLevel.L3_SAFE_JUNK,
}


def format_size(size_bytes: int) -> str:
    """将字节数格式化为人类可读体积字符串。"""
    value = float(max(0, size_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} TB"


def normalize_win_path(path: str | Path) -> str:
    """规范化 Windows 路径用于大小写不敏感匹配。"""
    text = str(path).replace("/", "\\")
    while "\\\\" in text and not text.startswith("\\\\"):
        text = text.replace("\\\\", "\\")
    if len(text) > 3 and text.endswith("\\"):
        text = text.rstrip("\\")
    return text.lower() if os.name == "nt" else text


def get_cleaner_data_dir() -> Path:
    """返回 Yanis's Cleaner 本地配置与审计日志目录。"""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "YanisCleaner"
    return Path.home() / ".yanis_cleaner"


def get_searcher_data_dir() -> Path:
    """返回 Yanis's Searcher 默认本地数据目录（用于联动读取索引与搜索历史）。"""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "QuickFileSearcher"
    return Path.home() / ".quick_file_searcher"


def resolve_bundled_file(filename: str) -> Path:
    """按 打包后 exe 同级目录 -> PyInstaller _MEIPASS -> 源码目录 顺序定位随附资源文件。"""
    candidates: list[Path] = []
    if getattr(sys, "frozen", False):
        candidates.append(Path(sys.executable).resolve().parent / filename)
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            candidates.append(Path(meipass) / filename)
    candidates.append(Path(__file__).resolve().parent / filename)
    for p in candidates:
        if p.is_file():
            return p
    return candidates[-1]


def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


@dataclass(frozen=True)
class FileRecord:
    """扫描或从 Searcher SQLite 索引读取的原始文件记录。"""

    full_path: str
    directory: str
    name: str
    extension: str
    size_bytes: int
    dir_mtime_ns: int = 0
    file_mtime_ns: int | None = None


@dataclass
class ClassifiedFile:
    """阶段 1（初筛分类）产出的带分级标签文件项。"""

    full_path: str
    directory: str
    name: str
    extension: str
    size_bytes: int
    level: SecurityLevel
    category: str
    rule_id: str
    reason: str
    importance_score: int  # 0（纯垃圾）~ 100（绝对重要）
    dir_mtime_ns: int = 0
    history_boost: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["level"] = self.level.code
        return data

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "ClassifiedFile":
        lvl_raw = raw.get("level", "L1")
        level = (
            LEVEL_FROM_CODE.get(str(lvl_raw).upper(), SecurityLevel.L1_IMPORTANT)
            if not isinstance(lvl_raw, int)
            else SecurityLevel(lvl_raw)
        )
        return cls(
            full_path=str(raw["full_path"]),
            directory=str(raw["directory"]),
            name=str(raw["name"]),
            extension=str(raw.get("extension", "")),
            size_bytes=int(raw.get("size_bytes", 0)),
            level=level,
            category=str(raw.get("category", "unknown")),
            rule_id=str(raw.get("rule_id", "")),
            reason=str(raw.get("reason", "")),
            importance_score=int(raw.get("importance_score", 80)),
            dir_mtime_ns=int(raw.get("dir_mtime_ns", 0)),
            history_boost=bool(raw.get("history_boost", False)),
        )


@dataclass
class ClassificationSummary:
    """阶段 1 分类汇总统计。"""

    source: str
    total_files: int = 0
    total_bytes: int = 0
    level_counts: dict[str, int] = field(
        default_factory=lambda: {"L0": 0, "L1": 0, "L2": 0, "L3": 0}
    )
    level_bytes: dict[str, int] = field(
        default_factory=lambda: {"L0": 0, "L1": 0, "L2": 0, "L3": 0}
    )
    category_counts: dict[str, int] = field(default_factory=dict)
    category_bytes: dict[str, int] = field(default_factory=dict)
    elapsed_seconds: float = 0.0
    history_signal_dirs: int = 0
    cancelled: bool = False


@dataclass
class ReviewDecision:
    """阶段 2（实时复查）对单个候选文件的复核结论。"""

    item: ClassifiedFile
    original_level: SecurityLevel
    final_level: SecurityLevel
    approved_for_recycle: bool
    checks_passed: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    blocked_reason: str | None = None
    live_size_bytes: int | None = None
    live_mtime_iso: str | None = None
    is_reparse_point: bool = False
    is_cloud_placeholder: bool = False
    is_locked: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "full_path": self.item.full_path,
            "name": self.item.name,
            "size_bytes": self.live_size_bytes
            if self.live_size_bytes is not None
            else self.item.size_bytes,
            "original_level": self.original_level.code,
            "final_level": self.final_level.code,
            "approved_for_recycle": self.approved_for_recycle,
            "category": self.item.category,
            "rule_id": self.item.rule_id,
            "reason": self.item.reason,
            "checks_passed": list(self.checks_passed),
            "warnings": list(self.warnings),
            "blocked_reason": self.blocked_reason,
            "live_mtime_iso": self.live_mtime_iso,
            "is_reparse_point": self.is_reparse_point,
            "is_cloud_placeholder": self.is_cloud_placeholder,
            "is_locked": self.is_locked,
        }


@dataclass
class ReviewReport:
    """阶段 2 复查阶段整体报告。"""

    total_reviewed: int = 0
    approved_count: int = 0
    approved_bytes: int = 0
    blocked_count: int = 0
    blocked_bytes: int = 0
    upgraded_count: int = 0
    missing_count: int = 0
    elapsed_seconds: float = 0.0
    decisions: list[ReviewDecision] = field(default_factory=list)


@dataclass
class RecycledFileEntry:
    """阶段 3 单条移入回收站的审计记录。"""

    full_path: str
    size_bytes: int
    original_level: str
    final_level: str
    category: str
    reason: str
    status: str  # "recycled" | "dry_run" | "failed" | "skipped"
    error: str | None = None


@dataclass
class RecycleBatchReport:
    """阶段 3 批量移入回收站的审计报告（持久化保存供阶段 4 安全检测使用）。"""

    batch_id: str
    timestamp: str
    dry_run: bool
    requested_count: int
    recycled_count: int
    recycled_bytes: int
    failed_count: int
    recycle_bin_before_items: int | None = None
    recycle_bin_before_bytes: int | None = None
    recycle_bin_after_items: int | None = None
    recycle_bin_after_bytes: int | None = None
    audit_file: str | None = None
    entries: list[RecycledFileEntry] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "batch_id": self.batch_id,
            "timestamp": self.timestamp,
            "dry_run": self.dry_run,
            "requested_count": self.requested_count,
            "recycled_count": self.recycled_count,
            "recycled_bytes": self.recycled_bytes,
            "failed_count": self.failed_count,
            "recycle_bin_before_items": self.recycle_bin_before_items,
            "recycle_bin_before_bytes": self.recycle_bin_before_bytes,
            "recycle_bin_after_items": self.recycle_bin_after_items,
            "recycle_bin_after_bytes": self.recycle_bin_after_bytes,
            "audit_file": self.audit_file,
            "entries": [asdict(e) for e in self.entries],
        }


@dataclass
class SafetyCheckItem:
    """阶段 4（移入回收站后安全性检测）的单项检查结果。"""

    check_id: str
    title: str
    status: str  # "PASS" | "WARN" | "FAIL" | "SKIP"
    summary: str
    details: list[str] = field(default_factory=list)


@dataclass
class SafetyCheckReport:
    """阶段 4 后置安全性检测完整报告。"""

    batch_id: str
    checked_at: str
    overall_status: str  # "PASS" | "WARN" | "FAIL"
    recommendation: str
    checks: list[SafetyCheckItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "batch_id": self.batch_id,
            "checked_at": self.checked_at,
            "overall_status": self.overall_status,
            "recommendation": self.recommendation,
            "checks": [asdict(c) for c in self.checks],
        }
