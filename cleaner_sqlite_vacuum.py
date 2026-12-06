"""无损 SQLite 数据库瘦身模块（借鉴 PrivaZer 的 SQLite 压缩机制）。

安全原则：
1. 仅针对明确非敏感的常规 SQLite 数据库（排除密码库/Cookie 等高敏库）。
2. 先校验 16 字节 SQLite 魔数头（"SQLite format 3\\0"），避免误触非 SQLite 文件。
3. 执行前通过 Windows 句柄探测确认未被浏览器/软件占用；若正被占用直接跳过。
4. 先自动备份原文件（含 -wal/-shm 旁路文件）到 %LOCALAPPDATA%\\YanisCleaner\\sqlite_backups\\，
   再执行 PRAGMA wal_checkpoint(TRUNCATE) + VACUUM；
   瘦身完成后执行 PRAGMA quick_check 完整性验证，若失败则自动从备份回滚！
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
import os
from pathlib import Path
import shutil
import sqlite3
import threading
import time
from typing import Callable, Iterable
import uuid

from cleaner_models import get_cleaner_data_dir, get_searcher_data_dir
from cleaner_reviewer import _check_windows_file_lock

SQLITE_MAGIC = b"SQLite format 3\x00"

# 绝对不触碰的高敏凭据数据库（与 PrivaZer 默认关闭项对齐）
SENSITIVE_SQLITE_NAMES = frozenset(
    {
        "login data",
        "login data for account",
        "cookies",
        "network cookies",
        "key4.db",
        "cert9.db",
        "logins.json",
        "webaccountstore.db",
        "ntuser.dat",
        "usrclass.dat",
    }
)

# 常见浏览器/应用无扩展名但属于 SQLite 且易产生碎片膨胀的安全库名
KNOWN_SAFE_EXTENSIONLESS_SQLITE = frozenset(
    {
        "history",
        "favicons",
        "top sites",
        "shortcuts",
        "network action predictor",
        "web data",
        "visited links",
        "media history",
    }
)

SQLITE_EXTENSIONS = frozenset({".db", ".sqlite", ".sqlite3"})


@dataclass
class SqliteCandidate:
    """扫描发现的可瘦身 SQLite 数据库候选。"""

    full_path: str
    app_label: str
    size_bytes: int
    wal_bytes: int
    freelist_pages: int
    page_size: int
    estimated_reclaim_bytes: int
    is_locked: bool = False
    lock_detail: str | None = None

    @property
    def total_bytes(self) -> int:
        return self.size_bytes + self.wal_bytes


@dataclass
class SqliteVacuumResult:
    """单个 SQLite 数据库的瘦身结果。"""

    full_path: str
    app_label: str
    before_bytes: int
    after_bytes: int
    saved_bytes: int
    status: str  # "vacuumed" | "dry_run" | "skipped_locked" | "skipped_small" | "rolled_back" | "failed"
    message: str
    backup_path: str | None = None


@dataclass
class SqliteVacuumReport:
    """批量 SQLite 瘦身报告。"""

    batch_id: str
    dry_run: bool
    processed_count: int = 0
    vacuumed_count: int = 0
    skipped_count: int = 0
    failed_count: int = 0
    total_before_bytes: int = 0
    total_after_bytes: int = 0
    total_saved_bytes: int = 0
    elapsed_seconds: float = 0.0
    backup_dir: str | None = None
    results: list[SqliteVacuumResult] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "batch_id": self.batch_id,
            "dry_run": self.dry_run,
            "processed_count": self.processed_count,
            "vacuumed_count": self.vacuumed_count,
            "skipped_count": self.skipped_count,
            "failed_count": self.failed_count,
            "total_before_bytes": self.total_before_bytes,
            "total_after_bytes": self.total_after_bytes,
            "total_saved_bytes": self.total_saved_bytes,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "backup_dir": self.backup_dir,
            "results": [asdict(r) for r in self.results],
        }


def is_sqlite_file(path: Path) -> bool:
    """通过读取前 16 字节魔数判断是否为有效 SQLite3 文件。"""
    try:
        if not path.is_file():
            return False
        with path.open("rb") as fh:
            return fh.read(16) == SQLITE_MAGIC
    except OSError:
        return False


def _sidecar_bytes(db_path: Path) -> int:
    total = 0
    for suffix in ("-wal", "-shm", "-journal"):
        p = Path(str(db_path) + suffix)
        try:
            if p.is_file():
                total += p.stat().st_size
        except OSError:
            pass
    return total


def get_default_sqlite_scan_roots() -> list[tuple[str, Path]]:
    """返回常见浏览器与桌面应用的默认 SQLite 数据目录（存在才纳入）。"""
    roots: list[tuple[str, Path]] = []
    local_app = Path(os.environ.get("LOCALAPPDATA", "")) if os.environ.get("LOCALAPPDATA") else None
    roam_app = Path(os.environ.get("APPDATA", "")) if os.environ.get("APPDATA") else None

    candidates: list[tuple[str, Path | None]] = [
        (
            "Google Chrome",
            local_app / "Google" / "Chrome" / "User Data" if local_app else None,
        ),
        (
            "Microsoft Edge",
            local_app / "Microsoft" / "Edge" / "User Data" if local_app else None,
        ),
        (
            "Brave Browser",
            local_app / "BraveSoftware" / "Brave-Browser" / "User Data"
            if local_app
            else None,
        ),
        (
            "Mozilla Firefox",
            roam_app / "Mozilla" / "Firefox" / "Profiles" if roam_app else None,
        ),
        (
            "Opera",
            roam_app / "Opera Software" if roam_app else None,
        ),
        (
            "Yanis's Searcher 索引",
            get_searcher_data_dir(),
        ),
    ]
    for label, p in candidates:
        if p is not None and p.is_dir():
            roots.append((label, p))
    return roots


def _inspect_sqlite_candidate(
    db_path: Path, app_label: str, min_size_bytes: int
) -> SqliteCandidate | None:
    name_lower = db_path.name.lower()
    if name_lower in SENSITIVE_SQLITE_NAMES:
        return None
    ext = db_path.suffix.lower()
    if ext not in SQLITE_EXTENSIONS and name_lower not in KNOWN_SAFE_EXTENSIONLESS_SQLITE:
        return None
    # 跳过备份目录和缓存碎片
    low_str = str(db_path).lower()
    if "\\sqlite_backups\\" in low_str or "\\cache\\" in low_str or "\\gpucache\\" in low_str:
        return None

    try:
        st = db_path.stat()
    except OSError:
        return None

    wal_bytes = _sidecar_bytes(db_path)
    if st.st_size + wal_bytes < min_size_bytes:
        return None

    if not is_sqlite_file(db_path):
        return None

    is_locked, is_denied, detail = _check_windows_file_lock(str(db_path))
    if is_locked or is_denied:
        return SqliteCandidate(
            full_path=str(db_path),
            app_label=app_label,
            size_bytes=int(st.st_size),
            wal_bytes=wal_bytes,
            freelist_pages=0,
            page_size=4096,
            estimated_reclaim_bytes=wal_bytes,
            is_locked=True,
            lock_detail=detail or "数据库正被应用占用（请先关闭对应软件）",
        )

    freelist = 0
    page_size = 4096
    try:
        uri = db_path.resolve().as_uri() + "?mode=ro&immutable=1"
        conn = sqlite3.connect(uri, uri=True, timeout=3.0)
        try:
            row_f = conn.execute("PRAGMA freelist_count;").fetchone()
            row_p = conn.execute("PRAGMA page_size;").fetchone()
            if row_f:
                freelist = int(row_f[0] or 0)
            if row_p:
                page_size = int(row_p[0] or 4096)
        finally:
            conn.close()
    except sqlite3.Error:
        return None

    est_reclaim = freelist * page_size + wal_bytes
    return SqliteCandidate(
        full_path=str(db_path),
        app_label=app_label,
        size_bytes=int(st.st_size),
        wal_bytes=wal_bytes,
        freelist_pages=freelist,
        page_size=page_size,
        estimated_reclaim_bytes=est_reclaim,
        is_locked=False,
    )


def scan_sqlite_candidates(
    custom_roots: Iterable[tuple[str, str | Path]] | None = None,
    *,
    min_size_bytes: int = 256 * 1024,
    max_depth: int = 3,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[str], None] | None = None,
) -> list[SqliteCandidate]:
    """扫描浏览器/应用或自定义目录下的可瘦身 SQLite 数据库（只读扫描）。"""
    roots: list[tuple[str, Path]] = (
        [(lbl, Path(p)) for lbl, p in custom_roots]
        if custom_roots is not None
        else get_default_sqlite_scan_roots()
    )

    found: list[SqliteCandidate] = []
    seen: set[str] = set()

    for app_label, root in roots:
        if cancel_event is not None and cancel_event.is_set():
            break
        if not root.is_dir():
            continue
        if progress_callback:
            progress_callback(f"扫描 SQLite 数据库: {app_label} ({root})")

        stack: list[tuple[Path, int]] = [(root, 0)]
        while stack:
            if cancel_event is not None and cancel_event.is_set():
                break
            cur_dir, depth = stack.pop()
            try:
                with os.scandir(cur_dir) as it:
                    for entry in it:
                        if cancel_event is not None and cancel_event.is_set():
                            break
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                if depth < max_depth and not entry.is_symlink():
                                    low_name = entry.name.lower()
                                    if low_name not in (
                                        "cache",
                                        "code cache",
                                        "gpucache",
                                        "shadercache",
                                        "indexeddb",
                                        "extensions",
                                        "sqlite_backups",
                                    ):
                                        stack.append((Path(entry.path), depth + 1))
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            norm = os.path.normcase(os.path.abspath(entry.path))
                            if norm in seen:
                                continue
                            cand = _inspect_sqlite_candidate(
                                Path(entry.path), app_label, min_size_bytes
                            )
                            if cand is not None:
                                seen.add(norm)
                                found.append(cand)
                        except OSError:
                            continue
            except OSError:
                continue

    found.sort(key=lambda c: (-c.estimated_reclaim_bytes, -c.total_bytes))
    return found


def vacuum_sqlite_databases(
    candidates: Iterable[SqliteCandidate],
    *,
    dry_run: bool = False,
    backup_base_dir: str | Path | None = None,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, int, SqliteVacuumResult], None] | None = None,
) -> SqliteVacuumReport:
    """对勾选的 SQLite 候选执行安全备份 + 无损 VACUUM + 完整性校验。"""
    start = time.perf_counter()
    cand_list = list(candidates)
    batch_id = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
    backup_root = (
        Path(backup_base_dir)
        if backup_base_dir is not None
        else get_cleaner_data_dir() / "sqlite_backups"
    )
    batch_backup_dir = backup_root / batch_id

    report = SqliteVacuumReport(
        batch_id=batch_id,
        dry_run=dry_run,
        backup_dir=None if dry_run else str(batch_backup_dir),
    )

    total = len(cand_list)
    for idx, cand in enumerate(cand_list, start=1):
        if cancel_event is not None and cancel_event.is_set():
            break

        db_path = Path(cand.full_path)
        if db_path.name.lower() in SENSITIVE_SQLITE_NAMES:
            res = SqliteVacuumResult(
                full_path=cand.full_path,
                app_label=cand.app_label,
                before_bytes=cand.total_bytes,
                after_bytes=cand.total_bytes,
                saved_bytes=0,
                status="skipped_locked",
                message="高敏凭据库已硬拦截，禁止操作",
            )
            report.results.append(res)
            report.skipped_count += 1
            report.processed_count += 1
            if progress_callback:
                progress_callback(idx, total, res)
            continue

        if not db_path.is_file():
            res = SqliteVacuumResult(
                full_path=cand.full_path,
                app_label=cand.app_label,
                before_bytes=cand.total_bytes,
                after_bytes=0,
                saved_bytes=0,
                status="failed",
                message="数据库文件已不存在",
            )
            report.results.append(res)
            report.failed_count += 1
            report.processed_count += 1
            if progress_callback:
                progress_callback(idx, total, res)
            continue

        before_bytes = db_path.stat().st_size + _sidecar_bytes(db_path)
        report.total_before_bytes += before_bytes

        # 实时复核文件锁
        is_locked, is_denied, detail = _check_windows_file_lock(str(db_path))
        if is_locked or is_denied:
            res = SqliteVacuumResult(
                full_path=cand.full_path,
                app_label=cand.app_label,
                before_bytes=before_bytes,
                after_bytes=before_bytes,
                saved_bytes=0,
                status="skipped_locked",
                message=detail or "数据库正被应用占用，已安全跳过",
            )
            report.results.append(res)
            report.skipped_count += 1
            report.total_after_bytes += before_bytes
            report.processed_count += 1
            if progress_callback:
                progress_callback(idx, total, res)
            continue

        if dry_run:
            est_after = max(0, before_bytes - cand.estimated_reclaim_bytes)
            res = SqliteVacuumResult(
                full_path=cand.full_path,
                app_label=cand.app_label,
                before_bytes=before_bytes,
                after_bytes=est_after,
                saved_bytes=cand.estimated_reclaim_bytes,
                status="dry_run",
                message=f"演练模式：预计可回收 {cand.estimated_reclaim_bytes:,} 字节（{cand.freelist_pages} 个空闲页）",
            )
            report.results.append(res)
            report.vacuumed_count += 1
            report.total_after_bytes += est_after
            report.total_saved_bytes += cand.estimated_reclaim_bytes
            report.processed_count += 1
            if progress_callback:
                progress_callback(idx, total, res)
            continue

        # 实际执行：先完整备份 -> WAL 截断 + VACUUM -> quick_check -> 失败自动回滚
        batch_backup_dir.mkdir(parents=True, exist_ok=True)
        bak_name = f"{idx:03d}_{db_path.name}"
        bak_path = batch_backup_dir / bak_name
        sidecar_backups: list[tuple[Path, Path]] = []

        try:
            shutil.copy2(db_path, bak_path)
            for suffix in ("-wal", "-shm", "-journal"):
                sc = Path(str(db_path) + suffix)
                if sc.is_file():
                    sc_bak = Path(str(bak_path) + suffix)
                    shutil.copy2(sc, sc_bak)
                    sidecar_backups.append((sc, sc_bak))
        except OSError as exc:
            res = SqliteVacuumResult(
                full_path=cand.full_path,
                app_label=cand.app_label,
                before_bytes=before_bytes,
                after_bytes=before_bytes,
                saved_bytes=0,
                status="failed",
                message=f"瘦身前备份失败，已中止操作: {exc}",
            )
            report.results.append(res)
            report.failed_count += 1
            report.total_after_bytes += before_bytes
            report.processed_count += 1
            if progress_callback:
                progress_callback(idx, total, res)
            continue

        try:
            conn = sqlite3.connect(str(db_path), timeout=5.0)
            try:
                conn.isolation_level = None
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                conn.execute("VACUUM;")
                chk = conn.execute("PRAGMA quick_check(1);").fetchone()
                if not chk or str(chk[0]).lower() != "ok":
                    raise sqlite3.DatabaseError(f"quick_check 未通过: {chk}")
            finally:
                conn.close()

            after_bytes = db_path.stat().st_size + _sidecar_bytes(db_path)
            saved = max(0, before_bytes - after_bytes)
            res = SqliteVacuumResult(
                full_path=cand.full_path,
                app_label=cand.app_label,
                before_bytes=before_bytes,
                after_bytes=after_bytes,
                saved_bytes=saved,
                status="vacuumed",
                message="VACUUM 瘦身成功且通过完整性校验",
                backup_path=str(bak_path),
            )
            report.results.append(res)
            report.vacuumed_count += 1
            report.total_after_bytes += after_bytes
            report.total_saved_bytes += saved
        except Exception as exc:
            # 自动从备份回滚
            rollback_note = ""
            try:
                shutil.copy2(bak_path, db_path)
                for orig_sc, sc_bak in sidecar_backups:
                    shutil.copy2(sc_bak, orig_sc)
                rollback_note = "（已自动从备份无损回滚）"
            except OSError as rb_exc:
                rollback_note = f"（回滚异常，备份位于 {bak_path}: {rb_exc}）"

            after_bytes = db_path.stat().st_size + _sidecar_bytes(db_path)
            res = SqliteVacuumResult(
                full_path=cand.full_path,
                app_label=cand.app_label,
                before_bytes=before_bytes,
                after_bytes=after_bytes,
                saved_bytes=0,
                status="rolled_back",
                message=f"VACUUM 异常: {exc} {rollback_note}",
                backup_path=str(bak_path),
            )
            report.results.append(res)
            report.failed_count += 1
            report.total_after_bytes += after_bytes

        report.processed_count += 1
        if progress_callback:
            progress_callback(idx, total, res)

    report.elapsed_seconds = time.perf_counter() - start
    return report
