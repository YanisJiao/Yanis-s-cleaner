"""专项复查器：无效快捷方式（.lnk）与长期未用 Prefetch（默认 >180 天）。

借鉴 PrivaZer 的精细策略：
- SYS8 / HISTO3：只清理目标确已失效的本地断链快捷方式，自动避开 UWP 应用快捷方式与未挂载的移动/网络盘符。
- HISTO23：绝不暴力清空 C:\\Windows\\Prefetch，仅筛选超过指定天数（默认 180 天 / 6 个月）未活跃的陈旧 .pf 文件。
所有命中的条目均产出标准 ClassifiedFile（L2 人工确认），统一进入回收站与安全审计链路。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import os
from pathlib import Path
import re
import subprocess
import time
from typing import Callable, Iterable

from cleaner_models import ClassifiedFile, SecurityLevel

PREFETCH_NAME_RE = re.compile(r"^(.+)-([0-9A-Fa-f]{8})\.pf$")


@dataclass(frozen=True)
class BrokenShortcutItem:
    """扫描发现的无效本地快捷方式条目。"""

    lnk_path: str
    lnk_name: str
    location_label: str
    target_path: str
    size_bytes: int
    status: str  # "broken" | "offline_drive" | "readonly_location"
    reason: str

    def to_classified_file(self) -> ClassifiedFile:
        p = Path(self.lnk_path)
        return ClassifiedFile(
            full_path=self.lnk_path,
            directory=str(p.parent),
            name=p.name,
            extension=".lnk",
            size_bytes=self.size_bytes,
            level=SecurityLevel.L2_REVIEW,
            category="broken_shortcut",
            rule_id="special_broken_shortcut",
            reason=f"无效快捷方式（目标缺失: {self.target_path}）",
            importance_score=20,
        )


@dataclass
class BrokenShortcutScanReport:
    scanned_count: int = 0
    valid_count: int = 0
    uwp_or_special_skipped: int = 0
    offline_drive_skipped: int = 0
    broken_items: list[BrokenShortcutItem] = field(default_factory=list)
    elapsed_seconds: float = 0.0


@dataclass(frozen=True)
class StalePrefetchItem:
    """超过指定未活跃天数的陈旧 Prefetch 预读文件。"""

    full_path: str
    file_name: str
    app_name: str
    size_bytes: int
    last_used_iso: str
    inactive_days: int

    def to_classified_file(self) -> ClassifiedFile:
        p = Path(self.full_path)
        return ClassifiedFile(
            full_path=self.full_path,
            directory=str(p.parent),
            name=p.name,
            extension=".pf",
            size_bytes=self.size_bytes,
            level=SecurityLevel.L2_REVIEW,
            category="win_prefetch_stale",
            rule_id="special_stale_prefetch",
            reason=f"长期未用 Prefetch（{self.app_name}，已 {self.inactive_days} 天未活跃）",
            importance_score=22,
        )


@dataclass
class StalePrefetchScanReport:
    prefetch_dir: str
    min_inactive_days: int
    access_denied: bool = False
    error_message: str | None = None
    total_pf_count: int = 0
    active_pf_count: int = 0
    stale_items: list[StalePrefetchItem] = field(default_factory=list)
    stale_total_bytes: int = 0
    elapsed_seconds: float = 0.0


def get_default_shortcut_scan_dirs() -> list[tuple[str, Path]]:
    """返回用户桌面与开始菜单快捷方式目录。"""
    dirs: list[tuple[str, Path]] = []
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA", "")) if os.environ.get("APPDATA") else None

    candidates: list[tuple[str, Path | None]] = [
        ("用户桌面", home / "Desktop"),
        (
            "当前用户开始菜单",
            appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs"
            if appdata
            else None,
        ),
        (
            "任务栏快速启动",
            appdata
            / "Microsoft"
            / "Internet Explorer"
            / "Quick Launch"
            / "User Pinned"
            / "TaskBar"
            if appdata
            else None,
        ),
    ]
    for label, path in candidates:
        if path is not None and path.is_dir():
            dirs.append((label, path))
    return dirs


def _batch_resolve_lnk_targets(lnk_paths: list[Path]) -> dict[str, str]:
    """调用 Windows WScript.Shell 批量只读解析 .lnk 的 TargetPath。"""
    if os.name != "nt" or not lnk_paths:
        return {}

    joined = "\n".join(str(p) for p in lnk_paths)
    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$sh = New-Object -ComObject WScript.Shell; "
        "$input | ForEach-Object { "
        "  if ($_ -and (Test-Path -LiteralPath $_)) { "
        "    try { "
        "      $sc = $sh.CreateShortcut($_); "
        "      Write-Output ($_ + '||' + ($sc.TargetPath)) "
        "    } catch {} "
        "  } "
        "}"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            input=joined,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return {}

    mapping: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "||" in line:
            src, dst = line.split("||", 1)
            mapping[src.strip()] = dst.strip()
    return mapping


def scan_broken_shortcuts(
    custom_dirs: Iterable[tuple[str, str | Path]] | None = None,
    *,
    resolver_fn: Callable[[list[Path]], dict[str, str]] | None = None,
    progress_callback: Callable[[str], None] | None = None,
) -> BrokenShortcutScanReport:
    """扫描用户桌面/开始菜单中的无效断链快捷方式（自动排除 UWP 与离线盘符）。"""
    start = time.perf_counter()
    report = BrokenShortcutScanReport()
    dirs = (
        [(lbl, Path(p)) for lbl, p in custom_dirs]
        if custom_dirs is not None
        else get_default_shortcut_scan_dirs()
    )

    lnk_entries: list[tuple[str, Path]] = []
    for label, d in dirs:
        if not d.is_dir():
            continue
        if progress_callback:
            progress_callback(f"收集快捷方式: {label} ({d})")
        try:
            for p in d.rglob("*.lnk"):
                if p.is_file():
                    lnk_entries.append((label, p))
        except OSError:
            continue

    report.scanned_count = len(lnk_entries)
    if not lnk_entries:
        report.elapsed_seconds = time.perf_counter() - start
        return report

    if progress_callback:
        progress_callback(f"正在解析 {len(lnk_entries)} 个快捷方式目标...")

    resolve = resolver_fn or _batch_resolve_lnk_targets
    targets = resolve([p for _, p in lnk_entries])

    for label, lnk_path in lnk_entries:
        target = targets.get(str(lnk_path), "").strip()
        # 目标为空多为 Windows UWP / 应用商店 / 系统特殊壳快捷方式，绝不误判为断链
        if not target:
            report.uwp_or_special_skipped += 1
            continue

        # 网络共享路径（UNC）不判为断链，避免离线误删
        if target.startswith("\\\\"):
            report.offline_drive_skipped += 1
            continue

        # 展开环境变量（如 %SystemRoot%\...）
        expanded = os.path.expandvars(target)
        # 检查所在盘符当前是否已挂载（防止误删拔出 U 盘/移动硬盘的快捷方式）
        drive, _ = os.path.splitdrive(expanded)
        if drive and not os.path.exists(drive + "\\"):
            report.offline_drive_skipped += 1
            continue

        if os.path.exists(expanded):
            report.valid_count += 1
            continue

        try:
            sz = lnk_path.stat().st_size
        except OSError:
            sz = 0

        report.broken_items.append(
            BrokenShortcutItem(
                lnk_path=str(lnk_path),
                lnk_name=lnk_path.name,
                location_label=label,
                target_path=expanded,
                size_bytes=int(sz),
                status="broken",
                reason=f"目标不存在: {expanded}",
            )
        )

    report.elapsed_seconds = time.perf_counter() - start
    return report


def _parse_prefetch_app_name(filename: str) -> str:
    m = PREFETCH_NAME_RE.match(filename)
    if m:
        return m.group(1)
    return Path(filename).stem


def scan_stale_prefetch(
    prefetch_dir: str | Path | None = None,
    *,
    min_inactive_days: int = 180,
    now_timestamp: float | None = None,
    progress_callback: Callable[[str], None] | None = None,
) -> StalePrefetchScanReport:
    """扫描超过 min_inactive_days（默认 180 天）未使用的陈旧 Windows Prefetch 文件。"""
    start = time.perf_counter()
    target_dir = (
        Path(prefetch_dir)
        if prefetch_dir is not None
        else Path(os.environ.get("WINDIR", r"C:\Windows")) / "Prefetch"
    )
    report = StalePrefetchScanReport(
        prefetch_dir=str(target_dir),
        min_inactive_days=max(1, int(min_inactive_days)),
    )

    if not target_dir.exists():
        report.error_message = f"目录不存在: {target_dir}"
        report.elapsed_seconds = time.perf_counter() - start
        return report

    if progress_callback:
        progress_callback(f"扫描 Prefetch 预读目录: {target_dir}")

    now_ts = now_timestamp if now_timestamp is not None else time.time()
    cutoff_seconds = report.min_inactive_days * 86400

    try:
        entries = list(os.scandir(target_dir))
    except PermissionError:
        report.access_denied = True
        report.error_message = (
            "读取 C:\\Windows\\Prefetch 需要管理员权限（可右键以管理员身份运行本程序后再扫描）。"
        )
        report.elapsed_seconds = time.perf_counter() - start
        return report
    except OSError as exc:
        report.error_message = f"读取 Prefetch 目录失败: {exc}"
        report.elapsed_seconds = time.perf_counter() - start
        return report

    for entry in entries:
        if not entry.name.lower().endswith(".pf"):
            continue
        try:
            if not entry.is_file(follow_symlinks=False):
                continue
            st = entry.stat(follow_symlinks=False)
        except OSError:
            continue

        report.total_pf_count += 1
        age_sec = max(0.0, now_ts - st.st_mtime)
        if age_sec < cutoff_seconds:
            report.active_pf_count += 1
            continue

        days = int(age_sec // 86400)
        item = StalePrefetchItem(
            full_path=entry.path,
            file_name=entry.name,
            app_name=_parse_prefetch_app_name(entry.name),
            size_bytes=int(st.st_size),
            last_used_iso=datetime.fromtimestamp(st.st_mtime).isoformat(
                timespec="seconds"
            ),
            inactive_days=days,
        )
        report.stale_items.append(item)
        report.stale_total_bytes += item.size_bytes

    report.stale_items.sort(key=lambda x: (-x.inactive_days, -x.size_bytes))
    report.elapsed_seconds = time.perf_counter() - start
    return report
