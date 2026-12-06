"""阶段 1：文件初筛分类引擎。

能力特性：
1. 直接兼容读取 Yanis's Searcher 的 SQLite 索引库（V2 紧凑范式与 V1 旧版均支持，只读打开绝不修改原库）。
2. 支持直接扫描指定目录（os.scandir 迭代，自动跳过符号链接/联接点防死循环）。
3. 自动联动读取 Yanis's Searcher 的 search_history.json，将用户高频打开/搜索的工作区提升保护权重。
4. 基于外置 cleaner_rules.json + 用户自定义白名单，实现 L0/L1/L2/L3 四级分类，严格遵循“未知文件默认保护”。
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import fnmatch
import heapq
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Callable, Iterable, Iterator

from cleaner_models import (
    ClassificationSummary,
    ClassifiedFile,
    FileRecord,
    SecurityLevel,
    get_cleaner_data_dir,
    get_searcher_data_dir,
    normalize_win_path,
    resolve_bundled_file,
)

DEFAULT_RULES_PATH = resolve_bundled_file("cleaner_rules.json")


def get_user_config_path() -> Path:
    return get_cleaner_data_dir() / "user_config.json"


@dataclass
class UserCleanerConfig:
    """用户持久化偏好（白名单目录、Searcher 索引库路径、冷却时间等）。"""

    whitelist_paths: list[str] = field(default_factory=list)
    searcher_db_path: str = ""
    search_history_path: str = ""
    cooldown_hours: int = 24
    large_file_review_mb: int = 100


def load_user_config(config_path: str | Path | None = None) -> UserCleanerConfig:
    path = Path(config_path) if config_path is not None else get_user_config_path()
    if not path.is_file():
        return UserCleanerConfig()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return UserCleanerConfig()
    if not isinstance(raw, dict):
        return UserCleanerConfig()
    whitelist = [
        str(p).strip()
        for p in raw.get("whitelist_paths", [])
        if isinstance(p, str) and p.strip()
    ]
    return UserCleanerConfig(
        whitelist_paths=whitelist,
        searcher_db_path=str(raw.get("searcher_db_path", "")).strip(),
        search_history_path=str(raw.get("search_history_path", "")).strip(),
        cooldown_hours=max(0, int(raw.get("cooldown_hours", 24))),
        large_file_review_mb=max(1, int(raw.get("large_file_review_mb", 100))),
    )


def save_user_config(
    config: UserCleanerConfig, config_path: str | Path | None = None
) -> None:
    path = Path(config_path) if config_path is not None else get_user_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "whitelist_paths": list(dict.fromkeys(config.whitelist_paths)),
        "searcher_db_path": config.searcher_db_path,
        "search_history_path": config.search_history_path,
        "cooldown_hours": config.cooldown_hours,
        "large_file_review_mb": config.large_file_review_mb,
    }
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


@dataclass
class SearchHistorySignals:
    """从 Yanis's Searcher 搜索历史中提取的用户活跃工作区信号。"""

    hit_files: set[str] = field(default_factory=set)
    active_dirs: set[str] = field(default_factory=set)
    source_path: str | None = None

    def is_hit_file(self, norm_full_path: str) -> bool:
        return norm_full_path in self.hit_files

    def is_in_active_dir(self, norm_dir: str) -> bool:
        if norm_dir in self.active_dirs:
            return True
        # 检查父目录是否为高频目录
        for active in self.active_dirs:
            if norm_dir.startswith(active + "\\"):
                return True
        return False


def load_search_history_signals(
    history_path: str | Path | None = None,
) -> SearchHistorySignals:
    """读取 Yanis's Searcher 的 search_history.json，提取高频工作区信号。"""
    candidate = (
        Path(history_path)
        if history_path is not None and str(history_path).strip()
        else get_searcher_data_dir() / "search_history.json"
    )
    if not candidate.is_file():
        return SearchHistorySignals()

    try:
        raw = json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return SearchHistorySignals()
    if not isinstance(raw, dict):
        return SearchHistorySignals()

    hit_files: set[str] = set()
    active_dirs: set[str] = set()

    for hit in raw.get("file_hits", []):
        if not isinstance(hit, dict):
            continue
        fp = hit.get("file_path")
        dp = hit.get("directory")
        if isinstance(fp, str) and fp.strip():
            hit_files.add(normalize_win_path(fp))
        if isinstance(dp, str) and dp.strip():
            active_dirs.add(normalize_win_path(dp))

    for rec in raw.get("searches", []):
        if not isinstance(rec, dict):
            continue
        for sd in rec.get("sample_dirs", []):
            if isinstance(sd, str) and sd.strip():
                active_dirs.add(normalize_win_path(sd))

    return SearchHistorySignals(
        hit_files=hit_files,
        active_dirs=active_dirs,
        source_path=str(candidate),
    )


def _match_prefix(norm_path: str, prefix: str) -> bool:
    return norm_path == prefix or norm_path.startswith(prefix + "\\")


def _extract_dir_segments(norm_dir: str) -> list[str]:
    return [seg for seg in norm_dir.split("\\") if seg]


class FileClassifier:
    """四级文件安全分类引擎（L0 绝对保护 / L1 重要 / L2 需确认 / L3 可安全清理）。"""

    def __init__(
        self,
        rules_path: str | Path | None = None,
        extra_whitelist: Iterable[str] = (),
        history_signals: SearchHistorySignals | None = None,
        large_file_review_mb: int | None = None,
    ) -> None:
        self.rules_path = Path(rules_path) if rules_path else DEFAULT_RULES_PATH
        self.raw_rules: dict[str, Any] = json.loads(
            self.rules_path.read_text(encoding="utf-8")
        )
        self.history_signals = history_signals or SearchHistorySignals()

        self.cooldown_hours: int = int(self.raw_rules.get("cooldown_hours", 24))
        mb = (
            large_file_review_mb
            if large_file_review_mb is not None
            else int(self.raw_rules.get("large_file_review_mb", 100))
        )
        self.large_file_threshold_bytes: int = max(1, mb) * 1024 * 1024

        # 预处理 L0 绝对保护集合
        self.l0_prefixes: tuple[str, ...] = tuple(
            normalize_win_path(p)
            for p in self.raw_rules.get("l0_protected_path_prefixes", [])
        )
        rule_wl = [
            normalize_win_path(p)
            for p in self.raw_rules.get("user_whitelist_paths", [])
            if str(p).strip()
        ]
        extra_wl = [
            normalize_win_path(p) for p in extra_whitelist if str(p).strip()
        ]
        self.user_whitelist: tuple[str, ...] = tuple(dict.fromkeys(rule_wl + extra_wl))

        self.l0_exact_names: frozenset[str] = frozenset(
            s.lower() for s in self.raw_rules.get("l0_protected_exact_filenames", [])
        )
        self.l0_extensions: frozenset[str] = frozenset(
            s.lower() for s in self.raw_rules.get("l0_protected_extensions", [])
        )
        self.l0_dir_names: frozenset[str] = frozenset(
            s.lower() for s in self.raw_rules.get("l0_protected_dir_names", [])
        )
        self.l0_name_patterns: tuple[str, ...] = tuple(
            s.lower()
            for s in self.raw_rules.get("l0_protected_filename_patterns", [])
        )

        # 预处理 L1 重要特征集合
        self.l1_dir_names: frozenset[str] = frozenset(
            s.lower() for s in self.raw_rules.get("l1_important_dir_names", [])
        )
        self.l1_extensions: frozenset[str] = frozenset(
            s.lower() for s in self.raw_rules.get("l1_important_extensions", [])
        )
        self.project_markers: frozenset[str] = frozenset(
            s.lower() for s in self.raw_rules.get("project_marker_names", [])
        )

        # 预处理 L3 安全垃圾规则
        self.l3_rules: list[dict[str, Any]] = []
        for rule in self.raw_rules.get("l3_safe_junk_rules", []):
            self.l3_rules.append(
                {
                    "id": str(rule.get("id", "l3_rule")),
                    "label": str(rule.get("label", "可安全清理缓存")),
                    "path_prefixes": tuple(
                        normalize_win_path(p) for p in rule.get("path_prefixes", [])
                    ),
                    "path_prefixes": tuple(
                        normalize_win_path(p) for p in rule.get("path_prefixes", [])
                    ),
                    "path_contains": tuple(
                        p.lower().replace("/", "\\")
                        for p in rule.get("path_contains", [])
                    ),
                    "exact_filenames": frozenset(
                        s.lower() for s in rule.get("exact_filenames", [])
                    ),
                    "filename_patterns": tuple(
                        s.lower() for s in rule.get("filename_patterns", [])
                    ),
                    "extensions": frozenset(
                        s.lower() for s in rule.get("extensions", [])
                    ),
                    "exclude_important_dirs": bool(
                        rule.get("exclude_important_dirs", False)
                    ),
                }
            )

        # 预处理 L2 需确认规则
        self.l2_rules: list[dict[str, Any]] = []
        for rule in self.raw_rules.get("l2_review_rules", []):
            self.l2_rules.append(
                {
                    "id": str(rule.get("id", "l2_rule")),
                    "label": str(rule.get("label", "需人工确认文件")),
                    "dir_names": frozenset(
                        s.lower() for s in rule.get("dir_names", [])
                    ),
                    "generic_dir_names": frozenset(
                        s.lower()
                        for s in rule.get(
                            "require_project_context_for_generic_dirs", []
                        )
                    ),
                    "path_prefixes": tuple(
                        normalize_win_path(p) for p in rule.get("path_prefixes", [])
                    ),
                    "path_contains": tuple(
                        p.lower().replace("/", "\\")
                        for p in rule.get("path_contains", [])
                    ),
                    "extensions": frozenset(
                        s.lower() for s in rule.get("extensions", [])
                    ),
                }
            )

        # 已检测到的项目根目录集合（规范化小写路径）
        self._project_roots: set[str] = set()
        # 目录级别缓存，避免同一目录下成千上万文件重复计算目录语义
        self._dir_context_cache: dict[str, tuple[bool, bool, bool]] = {}

    def register_project_roots(self, roots: Iterable[str]) -> None:
        """注册预扫描发现的项目根目录（如包含 .git / package.json 的目录）。"""
        for root in roots:
            norm = normalize_win_path(root)
            if norm:
                self._project_roots.add(norm)
        self._dir_context_cache.clear()

    def _is_under_project_root(self, norm_dir: str) -> bool:
        if not self._project_roots:
            return False
        cur = norm_dir
        while True:
            if cur in self._project_roots:
                return True
            idx = cur.rfind("\\")
            if idx <= 2:
                return False
            cur = cur[:idx]

    def _get_dir_flags(self, norm_dir: str) -> tuple[bool, bool, bool]:
        """返回 (is_important_dir, is_project_dir, is_history_active_dir)。"""
        cached = self._dir_context_cache.get(norm_dir)
        if cached is not None:
            return cached

        segments = _extract_dir_segments(norm_dir)
        is_important = any(seg in self.l1_dir_names for seg in segments)
        is_project = self._is_under_project_root(norm_dir)
        is_history = self.history_signals.is_in_active_dir(norm_dir)

        res = (is_important, is_project, is_history)
        self._dir_context_cache[norm_dir] = res
        return res

    def classify_record(self, rec: FileRecord) -> ClassifiedFile:
        """对单条文件记录执行 L0 -> L3 -> L2 -> L1 四级分类判定。"""
        norm_full = normalize_win_path(rec.full_path)
        norm_dir = normalize_win_path(rec.directory)
        name_lower = rec.name.lower()
        ext_lower = rec.extension.lower()
        if ext_lower and not ext_lower.startswith("."):
            ext_lower = "." + ext_lower

        # ===== 第 1 层：L0 绝对保护红线（最高优先级，绝不覆盖） =====
        for wl in self.user_whitelist:
            if _match_prefix(norm_full, wl):
                return self._build(
                    rec,
                    SecurityLevel.L0_CRITICAL,
                    "user_whitelist",
                    "l0_user_whitelist",
                    f"命中用户白名单保护路径: {wl}",
                    100,
                )

        for prefix in self.l0_prefixes:
            if _match_prefix(norm_full, prefix):
                return self._build(
                    rec,
                    SecurityLevel.L0_CRITICAL,
                    "system_protected_path",
                    "l0_system_prefix",
                    f"位于受保护的系统/程序目录: {prefix}",
                    100,
                )

        # Windows 根目录下的可执行/系统模块保护（排除 Temp / SoftwareDistribution）
        if norm_dir == "c:\\windows" and ext_lower in (".exe", ".dll", ".ini", ".bin"):
            return self._build(
                rec,
                SecurityLevel.L0_CRITICAL,
                "system_root_binary",
                "l0_windows_root",
                "位于 Windows 核心根目录的系统文件",
                100,
            )

        dir_segments = _extract_dir_segments(norm_dir)
        for seg in dir_segments:
            if seg in self.l0_dir_names:
                return self._build(
                    rec,
                    SecurityLevel.L0_CRITICAL,
                    "credential_or_system_dir",
                    "l0_protected_dir",
                    f"位于受保护目录 ({seg})",
                    100,
                )

        if name_lower in self.l0_exact_names:
            return self._build(
                rec,
                SecurityLevel.L0_CRITICAL,
                "critical_system_or_browser_db",
                "l0_exact_filename",
                f"关键系统/浏览器核心数据文件 ({rec.name})",
                100,
            )

        if ext_lower in self.l0_extensions:
            return self._build(
                rec,
                SecurityLevel.L0_CRITICAL,
                "driver_or_secret_key",
                "l0_protected_ext",
                f"系统驱动或密钥凭据类型 ({ext_lower})",
                100,
            )

        for pat in self.l0_name_patterns:
            if fnmatch.fnmatch(name_lower, pat):
                return self._build(
                    rec,
                    SecurityLevel.L0_CRITICAL,
                    "secret_config_file",
                    "l0_name_pattern",
                    f"敏感环境/密钥配置文件 ({pat})",
                    100,
                )

        # 获取目录上下文语义 + 搜索历史信号
        is_important_dir, is_project_dir, is_history_dir = self._get_dir_flags(norm_dir)
        is_history_hit = self.history_signals.is_hit_file(norm_full)
        history_boost = is_history_hit or is_history_dir

        # 若文件本身被用户通过 Searcher 显式打开/命中过，直接保护为 L1
        if is_history_hit:
            return self._build(
                rec,
                SecurityLevel.L1_IMPORTANT,
                "searcher_recent_hit",
                "l1_history_hit",
                "在 Yanis's Searcher 访问历史中被打开/定位过",
                96,
                history_boost=True,
            )

        # ===== 第 2 层：L3 明确可安全清理规则库 =====
        # 路径包含检查统一在规范化路径前后补分隔符
        norm_full_padded = norm_full if norm_full.endswith("\\") else norm_full
        for rule in self.l3_rules:
            matched = False
            if rule["path_contains"] and rule["filename_patterns"]:
                if any(frag in norm_full_padded for frag in rule["path_contains"]) and any(
                    fnmatch.fnmatch(name_lower, pat) for pat in rule["filename_patterns"]
                ):
                    matched = True
            elif rule["path_prefixes"] and any(
                _match_prefix(norm_full, p) for p in rule["path_prefixes"]
            ):
                matched = True
            elif rule["path_contains"] and any(
                frag in norm_full_padded for frag in rule["path_contains"]
            ):
                matched = True
            elif rule["exact_filenames"] and name_lower in rule["exact_filenames"]:
                matched = True
            elif rule["extensions"] and ext_lower in rule["extensions"]:
                matched = True

            if not matched:
                continue

            # 若规则要求排除重要个人目录，则降级为 L2（需人工确认），绝不自动归入 L3
            if rule["exclude_important_dirs"] and (
                is_important_dir or is_project_dir or history_boost
            ):
                return self._build(
                    rec,
                    SecurityLevel.L2_REVIEW,
                    "temp_in_important_dir",
                    rule["id"] + "_downgraded",
                    f"{rule['label']}（位于重要/项目目录内，转为人工确认）",
                    40,
                    history_boost=history_boost,
                )

            # Office 正在编辑生成的临时锁文件（~$开头）转为 L2，交由复查阶段测文件锁
            if name_lower.startswith("~$"):
                return self._build(
                    rec,
                    SecurityLevel.L2_REVIEW,
                    "office_temp_lock",
                    "l2_office_lock",
                    "Office 临时锁文件（需复查是否正在被占用）",
                    35,
                    history_boost=history_boost,
                )

            return self._build(
                rec,
                SecurityLevel.L3_SAFE_JUNK,
                rule["id"],
                rule["id"],
                rule["label"],
                10,
                history_boost=False,
            )

        # ===== 第 3 层：L2 需人工确认规则库 =====
        for rule in self.l2_rules:
            if rule["dir_names"]:
                matched_seg = None
                for seg in dir_segments:
                    if seg in rule["dir_names"]:
                        # 通用目录名（bin/obj/target/dist/build）需处于项目上下文内，避免误伤普通目录
                        if (
                            seg in rule["generic_dir_names"]
                            and not is_project_dir
                        ):
                            continue
                        matched_seg = seg
                        break
                if matched_seg is not None:
                    return self._build(
                        rec,
                        SecurityLevel.L2_REVIEW,
                        rule["id"],
                        rule["id"],
                        f"{rule['label']}（命中目录: {matched_seg}）",
                        25,
                        history_boost=history_boost,
                    )

            if rule["path_prefixes"] and rule["extensions"]:
                if (
                    any(_match_prefix(norm_full, p) for p in rule["path_prefixes"])
                    and ext_lower in rule["extensions"]
                ):
                    return self._build(
                        rec,
                        SecurityLevel.L2_REVIEW,
                        rule["id"],
                        rule["id"],
                        f"{rule['label']} ({ext_lower})",
                        35,
                        history_boost=history_boost,
                    )

            if rule["path_contains"] and rule["extensions"]:
                if (
                    any(frag in norm_full_padded for frag in rule["path_contains"])
                    and ext_lower in rule["extensions"]
                ):
                    return self._build(
                        rec,
                        SecurityLevel.L2_REVIEW,
                        rule["id"],
                        rule["id"],
                        f"{rule['label']} ({ext_lower})",
                        35,
                        history_boost=history_boost,
                    )
            elif rule["path_contains"] and not rule["extensions"]:
                if any(frag in norm_full_padded for frag in rule["path_contains"]):
                    return self._build(
                        rec,
                        SecurityLevel.L2_REVIEW,
                        rule["id"],
                        rule["id"],
                        rule["label"],
                        30,
                        history_boost=history_boost,
                    )
            elif rule["extensions"] and not rule["path_contains"] and not rule["path_prefixes"]:
                if ext_lower in rule["extensions"]:
                    # 项目内重要日志仍标 L2 供确认，附带更高分值提醒
                    score = 45 if (is_important_dir or is_project_dir) else 30
                    return self._build(
                        rec,
                        SecurityLevel.L2_REVIEW,
                        rule["id"],
                        rule["id"],
                        f"{rule['label']} ({ext_lower})",
                        score,
                        history_boost=history_boost,
                    )

        # ===== 第 4 层：L1 重要文件与启发式评分（安全默认兜底） =====
        if is_project_dir:
            score = 92 if history_boost else 88
            return self._build(
                rec,
                SecurityLevel.L1_IMPORTANT,
                "project_workspace",
                "l1_project_context",
                "位于开发/文档项目仓库内",
                score,
                history_boost=history_boost,
            )

        if history_boost:
            return self._build(
                rec,
                SecurityLevel.L1_IMPORTANT,
                "searcher_active_dir",
                "l1_history_dir",
                "位于 Yanis's Searcher 高频搜索/访问目录",
                90,
                history_boost=True,
            )

        if is_important_dir and ext_lower in self.l1_extensions:
            return self._build(
                rec,
                SecurityLevel.L1_IMPORTANT,
                "personal_important_file",
                "l1_dir_and_ext",
                f"位于个人重要目录且属于高价值文件类型 ({ext_lower})",
                92,
            )

        if is_important_dir:
            return self._build(
                rec,
                SecurityLevel.L1_IMPORTANT,
                "personal_important_dir",
                "l1_important_dir",
                "位于个人核心目录（桌面/文档/学习资料等）",
                85,
            )

        if ext_lower in self.l1_extensions:
            return self._build(
                rec,
                SecurityLevel.L1_IMPORTANT,
                "important_extension",
                "l1_important_ext",
                f"高价值文档/源码/媒体/数据库类型 ({ext_lower})",
                82,
            )

        # 非重要目录且非高价值类型的超大未知文件（默认 >= 100MB）标为 L2 供用户检查空间大户
        if rec.size_bytes >= self.large_file_threshold_bytes:
            return self._build(
                rec,
                SecurityLevel.L2_REVIEW,
                "large_unknown_file",
                "l2_large_file",
                f"超大未知文件（>= {self.large_file_threshold_bytes // (1024 * 1024)} MB），建议人工核查是否冗余",
                50,
            )

        # Fail-Safe 兜底：任何未命中垃圾规则的未知文件一律保护为 L1
        return self._build(
            rec,
            SecurityLevel.L1_IMPORTANT,
            "default_protected",
            "l1_fail_safe_default",
            "未命中明确清理规则，按安全默认原则保护",
            75,
        )

    @staticmethod
    def _build(
        rec: FileRecord,
        level: SecurityLevel,
        category: str,
        rule_id: str,
        reason: str,
        importance_score: int,
        history_boost: bool = False,
    ) -> ClassifiedFile:
        return ClassifiedFile(
            full_path=rec.full_path,
            directory=rec.directory,
            name=rec.name,
            extension=rec.extension,
            size_bytes=rec.size_bytes,
            level=level,
            category=category,
            rule_id=rule_id,
            reason=reason,
            importance_score=importance_score,
            dir_mtime_ns=rec.dir_mtime_ns,
            history_boost=history_boost,
        )


def _open_sqlite_readonly(db_path: Path) -> sqlite3.Connection:
    """以只读方式打开 Searcher 的 SQLite 数据库，绝不写入或破坏原索引。"""
    if not db_path.is_file():
        raise FileNotFoundError(f"找不到索引数据库文件: {db_path}")
    try:
        uri = db_path.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=15.0)
    except sqlite3.OperationalError:
        # 某些只读介质或无 WAL 创建权限目录回退到 immutable 只读模式
        uri = db_path.resolve().as_uri() + "?mode=ro&immutable=1"
        conn = sqlite3.connect(uri, uri=True, timeout=15.0)
    # 防止数据库中存在异常编码字节导致解码崩溃
    conn.text_factory = lambda b: b.decode("utf-8", errors="replace") if isinstance(b, (bytes, bytearray)) else str(b)
    return conn


def _detect_searcher_schema(conn: sqlite3.Connection) -> str:
    tables = {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    if "files" not in tables:
        raise ValueError("该 SQLite 数据库不包含 Yanis's Searcher 的 files 表。")
    cols = {row[1] for row in conn.execute("PRAGMA table_info(files)").fetchall()}
    if "dir_id" in cols and "ext_id" in cols and "directories" in tables and "extensions" in tables:
        return "2"
    if "dir_path" in cols and "ext" in cols:
        return "1"
    raise ValueError("无法识别的索引表结构。")


def _detect_project_roots_from_sqlite(
    conn: sqlite3.Connection,
    schema_version: str,
    project_markers: frozenset[str],
) -> set[str]:
    """利用 SQL 一次性从索引库中发现全盘项目根目录（如包含 .git / package.json 的目录）。"""
    roots: set[str] = set()
    if schema_version == "2":
        # 1. 目录名本身是 .git / .svn / .hg / .obsidian -> 其父目录为项目根
        for (dir_path,) in conn.execute("SELECT dir_path FROM directories"):
            norm = normalize_win_path(dir_path)
            idx = norm.rfind("\\")
            if idx > 2:
                leaf = norm[idx + 1 :]
                if leaf in (".git", ".svn", ".hg", ".obsidian"):
                    roots.add(norm[:idx])

        # 2. 文件名是项目标志文件（package.json / pyproject.toml / Cargo.toml 等）
        file_markers = [m for m in project_markers if not m.startswith(".")]
        if file_markers:
            placeholders = ",".join("?" for _ in file_markers)
            sql = f"""
                SELECT DISTINCT d.dir_path
                FROM files f
                JOIN directories d ON d.dir_id = f.dir_id
                WHERE lower(f.name) IN ({placeholders})
            """
            for (dir_path,) in conn.execute(sql, file_markers):
                roots.add(normalize_win_path(dir_path))
    else:
        for (dir_path,) in conn.execute("SELECT DISTINCT dir_path FROM files"):
            norm = normalize_win_path(dir_path)
            idx = norm.rfind("\\")
            if idx > 2 and norm[idx + 1 :] in (".git", ".svn", ".hg", ".obsidian"):
                roots.add(norm[:idx])
    return roots


def iter_records_from_searcher_db(
    db_path: str | Path,
    classifier: FileClassifier | None = None,
    path_filter_prefix: str | None = None,
    cancel_event: threading.Event | None = None,
) -> Iterator[FileRecord]:
    """流式读取 Yanis's Searcher 的 file_index.db（支持 V2 与 V1）。"""
    path = Path(db_path)
    conn = _open_sqlite_readonly(path)
    try:
        schema_ver = _detect_searcher_schema(conn)
        if classifier is not None:
            detected_roots = _detect_project_roots_from_sqlite(
                conn, schema_ver, classifier.project_markers
            )
            classifier.register_project_roots(detected_roots)

        norm_filter = (
            normalize_win_path(path_filter_prefix)
            if path_filter_prefix and path_filter_prefix.strip()
            else None
        )

        if schema_ver == "2":
            sql = """
                SELECT d.dir_path, f.name, e.ext, f.size_bytes, d.mtime_ns
                FROM files f
                JOIN directories d ON d.dir_id = f.dir_id
                JOIN extensions e ON e.ext_id = f.ext_id
            """
            cursor = conn.execute(sql)
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    break
                batch = cursor.fetchmany(5000)
                if not batch:
                    break
                for dir_path, name, ext, size_bytes, dir_mtime_ns in batch:
                    if norm_filter:
                        norm_dir = normalize_win_path(dir_path)
                        if not _match_prefix(norm_dir, norm_filter):
                            continue
                    sep = "" if dir_path.endswith(("\\", "/")) else "\\"
                    yield FileRecord(
                        full_path=f"{dir_path}{sep}{name}",
                        directory=dir_path,
                        name=name,
                        extension=ext or "",
                        size_bytes=int(size_bytes or 0),
                        dir_mtime_ns=int(dir_mtime_ns or 0),
                    )
        else:
            sql = "SELECT dir_path, name, ext, size_bytes FROM files"
            cursor = conn.execute(sql)
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    break
                batch = cursor.fetchmany(5000)
                if not batch:
                    break
                for dir_path, name, ext, size_bytes in batch:
                    if norm_filter:
                        norm_dir = normalize_win_path(dir_path)
                        if not _match_prefix(norm_dir, norm_filter):
                            continue
                    sep = "" if dir_path.endswith(("\\", "/")) else "\\"
                    yield FileRecord(
                        full_path=f"{dir_path}{sep}{name}",
                        directory=dir_path,
                        name=name,
                        extension=ext or "",
                        size_bytes=int(size_bytes or 0),
                    )
    finally:
        conn.close()


def _is_symlink_or_reparse(entry: os.DirEntry[str]) -> bool:
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & 0x0400)  # FILE_ATTRIBUTE_REPARSE_POINT
    except OSError:
        return True


def iter_records_from_directories(
    roots: Iterable[str | Path],
    classifier: FileClassifier | None = None,
    cancel_event: threading.Event | None = None,
) -> Iterator[FileRecord]:
    """实时扫描指定目录生成 FileRecord（不跟随符号链接/联接点，安全防环）。"""
    queue: deque[str] = deque()
    for r in roots:
        p = str(Path(r))
        if os.path.isdir(p):
            queue.append(p)

    markers = classifier.project_markers if classifier is not None else frozenset()

    while queue:
        if cancel_event is not None and cancel_event.is_set():
            break
        current_dir = queue.popleft()
        try:
            dir_stat = os.stat(current_dir)
            dir_mtime_ns = dir_stat.st_mtime_ns
        except OSError:
            dir_mtime_ns = 0

        entries_files: list[FileRecord] = []
        found_marker = False
        try:
            with os.scandir(current_dir) as it:
                for entry in it:
                    if cancel_event is not None and cancel_event.is_set():
                        return
                    name = entry.name
                    name_lower = name.lower()
                    if name_lower in markers:
                        found_marker = True
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if not _is_symlink_or_reparse(entry):
                                queue.append(entry.path)
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        st = entry.stat(follow_symlinks=False)
                        ext = os.path.splitext(name)[1].lower()
                        entries_files.append(
                            FileRecord(
                                full_path=entry.path,
                                directory=current_dir,
                                name=name,
                                extension=ext,
                                size_bytes=int(st.st_size),
                                dir_mtime_ns=dir_mtime_ns,
                                file_mtime_ns=int(st.st_mtime_ns),
                            )
                        )
                    except OSError:
                        continue
        except OSError:
            continue

        if found_marker and classifier is not None:
            classifier.register_project_roots([current_dir])

        yield from entries_files


def run_classification(
    records: Iterable[FileRecord],
    classifier: FileClassifier,
    *,
    source_label: str,
    keep_levels: set[SecurityLevel] | None = None,
    max_items_per_level: int | None = None,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, ClassificationSummary], None] | None = None,
) -> tuple[ClassificationSummary, list[ClassifiedFile]]:
    """执行阶段 1 批量分类，返回汇总统计与保留的明细列表。

    为应对百万级全盘索引的内存占用，可指定 keep_levels（例如仅保留 L2/L3 候选）
    或 max_items_per_level（使用最小堆优先保留体积最大的前 N 项）。
    """
    start = time.perf_counter()
    summary = ClassificationSummary(
        source=source_label,
        history_signal_dirs=len(classifier.history_signals.active_dirs),
    )
    kept_unlimited: list[ClassifiedFile] = []
    # 每个安全等级维护一个 (size_bytes, seq, ClassifiedFile) 最小堆，确保保留体积最大的前 N 项
    heaps: dict[SecurityLevel, list[tuple[int, int, ClassifiedFile]]] = {
        lvl: [] for lvl in SecurityLevel
    }

    for idx, rec in enumerate(records, start=1):
        if cancel_event is not None and cancel_event.is_set():
            summary.cancelled = True
            break

        classified = classifier.classify_record(rec)
        lvl_code = classified.level.code

        summary.total_files += 1
        summary.total_bytes += classified.size_bytes
        summary.level_counts[lvl_code] = summary.level_counts.get(lvl_code, 0) + 1
        summary.level_bytes[lvl_code] = (
            summary.level_bytes.get(lvl_code, 0) + classified.size_bytes
        )
        summary.category_counts[classified.category] = (
            summary.category_counts.get(classified.category, 0) + 1
        )
        summary.category_bytes[classified.category] = (
            summary.category_bytes.get(classified.category, 0) + classified.size_bytes
        )

        if keep_levels is None or classified.level in keep_levels:
            if max_items_per_level is None:
                kept_unlimited.append(classified)
            elif max_items_per_level > 0:
                h = heaps[classified.level]
                entry = (classified.size_bytes, idx, classified)
                if len(h) < max_items_per_level:
                    heapq.heappush(h, entry)
                elif classified.size_bytes > h[0][0]:
                    heapq.heapreplace(h, entry)

        if progress_callback is not None and idx % 5000 == 0:
            summary.elapsed_seconds = time.perf_counter() - start
            progress_callback(idx, summary)

    if max_items_per_level is None:
        kept = kept_unlimited
    else:
        kept = []
        for lvl in SecurityLevel:
            kept.extend(item for _, _, item in heaps[lvl])

    summary.elapsed_seconds = time.perf_counter() - start
    if progress_callback is not None:
        progress_callback(summary.total_files, summary)
    return summary, kept
