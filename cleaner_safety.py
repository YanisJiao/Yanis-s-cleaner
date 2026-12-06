"""阶段 4：移入回收站后的安全性检测（Post-Recycle Safety Check）。

设计思路：
文件移入回收站后，并非“删完就结束”，而是先处于“回收站隔离观察期”并立即执行多维度回归检测：
1. 回收站落地核验：确认原路径已移出，且回收站项目计数未出现“被绕过直接永久删除”的异常。
2. 核心系统与用户目录冒烟检查：核验 System32、explorer.exe、用户主目录/桌面/文档等核心节点完好。
3. 快捷方式（.lnk）断链检测：检查桌面/开始菜单快捷方式目标是否因本次清理导致失效。
4. 工作区与 Git 仓库健康检查：检查本次清理涉及的父目录与 Searcher 活跃工作区的项目核心标志文件是否完好。
5. Windows 事件日志异常抽查：只读检索清理时间点之后是否突发应用崩溃或文件缺失类错误事件。
"""

from __future__ import annotations

from datetime import datetime
import os
from pathlib import Path
import subprocess
from typing import Iterable

from cleaner_classifier import SearchHistorySignals
from cleaner_models import (
    RecycleBatchReport,
    SafetyCheckItem,
    SafetyCheckReport,
    normalize_win_path,
    now_iso,
)

WORKSPACE_CRITICAL_MARKERS = (
    ".git/HEAD",
    "package.json",
    "pyproject.toml",
    "Cargo.toml",
    "go.mod",
    "CMakeLists.txt",
)


def _check_recycle_bin_landing(batch: RecycleBatchReport) -> SafetyCheckItem:
    """检查 1：核验清理项原路径已移出且实际落入回收站。"""
    if batch.dry_run:
        return SafetyCheckItem(
            check_id="recycle_landing",
            title="回收站落地核验",
            status="SKIP",
            summary="本次为演练模式（dry-run），未实际移动文件。",
        )

    recycled_entries = [e for e in batch.entries if e.status == "recycled"]
    if not recycled_entries:
        return SafetyCheckItem(
            check_id="recycle_landing",
            title="回收站落地核验",
            status="PASS",
            summary="本次批次无实际移入回收站的文件。",
        )

    still_exists: list[str] = []
    for entry in recycled_entries:
        if os.path.lexists(entry.full_path):
            still_exists.append(entry.full_path)

    details: list[str] = []
    status = "PASS"

    if still_exists:
        status = "WARN"
        details.append(
            f"有 {len(still_exists)} 个已标记移入回收站的文件仍在原路径存在（可能被程序瞬间重建）："
        )
        details.extend(f"  - {p}" for p in still_exists[:10])

    if (
        batch.recycle_bin_before_items is not None
        and batch.recycle_bin_after_items is not None
    ):
        delta = batch.recycle_bin_after_items - batch.recycle_bin_before_items
        details.append(
            f"回收站项目数变化: {batch.recycle_bin_before_items} -> "
            f"{batch.recycle_bin_after_items}（净增 {delta}，本次移入 {len(recycled_entries)}）"
        )
        if delta <= 0 and len(recycled_entries) > 0:
            status = "WARN"
            details.append(
                "警告：回收站项目数未增长，可能该盘符关闭了回收站或文件体积超出回收站上限。"
            )
    else:
        details.append("未获取到回收站前后快照统计（已跳过回收站增量比对）。")

    if status == "PASS":
        summary = f"全部 {len(recycled_entries)} 个文件已安全移出原路径并落入回收站。"
    else:
        summary = "回收站落地状态存在告警，请展开详情核查。"

    return SafetyCheckItem(
        check_id="recycle_landing",
        title="回收站落地核验",
        status=status,
        summary=summary,
        details=details,
    )


def _check_critical_system_smoke() -> SafetyCheckItem:
    """检查 2：核心系统与用户关键目录完整性冒烟检查。"""
    targets: list[tuple[str, Path]] = []
    if os.name == "nt":
        windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
        targets.extend(
            [
                ("Windows 目录", windir),
                ("System32 目录", windir / "System32"),
                ("Explorer 主程序", windir / "explorer.exe"),
                ("CMD 解释器", windir / "System32" / "cmd.exe"),
            ]
        )
    home = Path.home()
    targets.append(("当前用户主目录", home))
    for sub in ("Desktop", "Documents"):
        p = home / sub
        if p.parent.exists():
            targets.append((f"用户 {sub} 目录", p))

    missing: list[str] = []
    checked_ok = 0
    for label, path in targets:
        if path.exists():
            checked_ok += 1
        else:
            # Desktop/Documents 在某些自定义路径下可能被重定向，仅对核心系统路径判 FAIL
            missing.append(f"{label}: {path}")

    core_missing = [m for m in missing if "Windows" in m or "System32" in m or "Explorer" in m or "CMD" in m]
    if core_missing:
        return SafetyCheckItem(
            check_id="system_smoke",
            title="系统核心与用户目录完整性检查",
            status="FAIL",
            summary=f"发现 {len(core_missing)} 项关键系统节点缺失！请立即停止操作并还原回收站。",
            details=core_missing,
        )
    if missing:
        return SafetyCheckItem(
            check_id="system_smoke",
            title="系统核心与用户目录完整性检查",
            status="WARN",
            summary=f"核心系统完好，但有 {len(missing)} 个默认用户目录未找到（可能已重定向）。",
            details=missing,
        )
    return SafetyCheckItem(
        check_id="system_smoke",
        title="系统核心与用户目录完整性检查",
        status="PASS",
        summary=f"已核验 {checked_ok} 项系统核心与用户关键路径，全部正常。",
    )


def _resolve_lnk_targets_windows(lnk_paths: list[Path]) -> dict[str, str]:
    """通过 Windows PowerShell WScript.Shell 只读解析 .lnk 目标路径。"""
    if os.name != "nt" or not lnk_paths:
        return {}
    # 限制最多抽查 120 个快捷方式，确保秒级完成
    sample = lnk_paths[:120]
    joined = "\n".join(str(p) for p in sample)
    ps_script = (
        "$sh = New-Object -ComObject WScript.Shell; "
        "$input | ForEach-Object { "
        "  if ($_ -and (Test-Path -LiteralPath $_)) { "
        "    try { $t = $sh.CreateShortcut($_).TargetPath; if ($t) { Write-Output ($_ + '|' + $t) } } catch {} "
        "  } "
        "}"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            input=joined,
            capture_output=True,
            text=True,
            timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return {}

    result: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "|" in line:
            src, dst = line.split("|", 1)
            if dst.strip():
                result[src.strip()] = dst.strip()
    return result


def _check_shortcuts_integrity(
    batch: RecycleBatchReport,
    extra_shortcut_dirs: Iterable[Path] = (),
) -> SafetyCheckItem:
    """检查 3：检查桌面与开始菜单快捷方式是否被本次清理误伤导致断链。"""
    recycled_norms = {
        normalize_win_path(e.full_path)
        for e in batch.entries
        if e.status in ("recycled", "dry_run")
    }
    if not recycled_norms:
        return SafetyCheckItem(
            check_id="shortcut_integrity",
            title="快捷方式断链检测",
            status="PASS",
            summary="无清理项，快捷方式未受影响。",
        )

    scan_dirs: list[Path] = list(extra_shortcut_dirs)
    if os.name == "nt" and not scan_dirs:
        home = Path.home()
        appdata = Path(os.environ.get("APPDATA", "")) if os.environ.get("APPDATA") else None
        for d in (
            home / "Desktop",
            appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs"
            if appdata
            else None,
        ):
            if d and d.is_dir():
                scan_dirs.append(d)

    lnk_files: list[Path] = []
    for d in scan_dirs:
        try:
            for p in d.rglob("*.lnk"):
                lnk_files.append(p)
                if len(lnk_files) >= 120:
                    break
        except OSError:
            continue

    if not lnk_files:
        return SafetyCheckItem(
            check_id="shortcut_integrity",
            title="快捷方式断链检测",
            status="PASS",
            summary="未发现需核验的快捷方式，无断链风险。",
        )

    targets = _resolve_lnk_targets_windows(lnk_files)
    if not targets:
        return SafetyCheckItem(
            check_id="shortcut_integrity",
            title="快捷方式断链检测",
            status="SKIP",
            summary=f"发现 {len(lnk_files)} 个快捷方式，当前环境跳过 COM 目标解析。",
        )

    hit_broken: list[str] = []
    for lnk, target in targets.items():
        norm_t = normalize_win_path(target)
        if norm_t in recycled_norms:
            hit_broken.append(f"{Path(lnk).name} -> {target}（命中本次清理项！）")

    if hit_broken:
        return SafetyCheckItem(
            check_id="shortcut_integrity",
            title="快捷方式断链检测",
            status="FAIL",
            summary=f"严重告警：发现 {len(hit_broken)} 个快捷方式指向本次清理的文件！",
            details=hit_broken,
        )

    return SafetyCheckItem(
        check_id="shortcut_integrity",
        title="快捷方式断链检测",
        status="PASS",
        summary=f"已抽检 {len(targets)} 个常用快捷方式，均未受本次清理影响。",
    )


def _check_workspace_integrity(
    batch: RecycleBatchReport,
    history_signals: SearchHistorySignals | None = None,
) -> SafetyCheckItem:
    """检查 4：抽检关联工作区与 Searcher 活跃目录的关键项目文件完整性。"""
    recycled_norms = {
        normalize_win_path(e.full_path)
        for e in batch.entries
        if e.status in ("recycled", "dry_run")
    }
    candidate_dirs: set[Path] = set()
    for entry in batch.entries:
        p = Path(entry.full_path).parent
        # 向上检查最多 3 层是否属于项目仓库
        cur = p
        for _ in range(3):
            if cur.is_dir():
                candidate_dirs.add(cur)
            if cur.parent == cur:
                break
            cur = cur.parent

    if history_signals is not None:
        for d in list(history_signals.active_dirs)[:50]:
            dp = Path(d)
            if dp.is_dir():
                candidate_dirs.add(dp)

    checked_markers = 0
    damaged: list[str] = []
    for d in candidate_dirs:
        for rel in WORKSPACE_CRITICAL_MARKERS:
            marker_path = d / rel
            norm_m = normalize_win_path(marker_path)
            if norm_m in recycled_norms:
                damaged.append(f"关键项目标志文件被纳入清理: {marker_path}")
            elif marker_path.exists():
                checked_markers += 1

    if damaged:
        return SafetyCheckItem(
            check_id="workspace_integrity",
            title="活跃工作区与 Git 仓库健康检查",
            status="FAIL",
            summary=f"发现 {len(damaged)} 个项目核心标志文件被清理，请立即还原！",
            details=damaged,
        )

    return SafetyCheckItem(
        check_id="workspace_integrity",
        title="活跃工作区与 Git 仓库健康检查",
        status="PASS",
        summary=f"已核验 {checked_markers} 个项目核心标志文件（.git/HEAD、配置文件等），全部完好。",
    )


def _check_windows_event_log(batch: RecycleBatchReport) -> SafetyCheckItem:
    """检查 5：只读抽查清理时间点之后的 Windows Application 错误事件。"""
    if os.name != "nt":
        return SafetyCheckItem(
            check_id="windows_event_log",
            title="Windows 事件日志异常抽查",
            status="SKIP",
            summary="非 Windows 环境，跳过事件日志检查。",
        )
    if batch.dry_run:
        return SafetyCheckItem(
            check_id="windows_event_log",
            title="Windows 事件日志异常抽查",
            status="SKIP",
            summary="演练模式跳过系统事件日志检查。",
        )

    try:
        start_dt = datetime.fromisoformat(batch.timestamp)
    except ValueError:
        start_dt = datetime.now()

    ps_time = start_dt.strftime("%Y-%m-%dT%H:%M:%S")
    ps_script = (
        f"$t = [datetime]::Parse('{ps_time}'); "
        "$ev = Get-WinEvent -FilterHashtable @{LogName='Application'; Level=1,2; StartTime=$t} "
        "-MaxEvents 10 -ErrorAction SilentlyContinue; "
        "if ($ev) { $ev | ForEach-Object { Write-Output ($_.TimeCreated.ToString('s') + ' | ' + $_.ProviderName + ' | ' + ($_.Message -replace '[\\r\\n]+',' ').Substring(0, [Math]::Min(120, ($_.Message -replace '[\\r\\n]+',' ').Length))) } }"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return SafetyCheckItem(
            check_id="windows_event_log",
            title="Windows 事件日志异常抽查",
            status="SKIP",
            summary="当前环境无法查询 Windows 事件日志（权限或超时），已跳过。",
        )

    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if lines:
        return SafetyCheckItem(
            check_id="windows_event_log",
            title="Windows 事件日志异常抽查",
            status="WARN",
            summary=f"清理时间点之后检测到 {len(lines)} 条应用程序错误事件，请确认是否与本次清理有关。",
            details=lines,
        )

    return SafetyCheckItem(
        check_id="windows_event_log",
        title="Windows 事件日志异常抽查",
        status="PASS",
        summary="清理时间点之后未检测到新的应用程序严重错误/崩溃事件。",
    )


def run_post_recycle_safety_check(
    batch: RecycleBatchReport,
    *,
    history_signals: SearchHistorySignals | None = None,
    check_event_log: bool = True,
    extra_shortcut_dirs: Iterable[Path] = (),
) -> SafetyCheckReport:
    """执行阶段 4 全部后置安全性检测，返回汇总报告与处置建议。"""
    checks = [
        _check_recycle_bin_landing(batch),
        _check_critical_system_smoke(),
        _check_shortcuts_integrity(batch, extra_shortcut_dirs=extra_shortcut_dirs),
        _check_workspace_integrity(batch, history_signals=history_signals),
    ]
    if check_event_log:
        checks.append(_check_windows_event_log(batch))

    statuses = {c.status for c in checks}
    if "FAIL" in statuses:
        overall = "FAIL"
        recommendation = (
            "检测到严重安全告警！请立即打开 Windows 回收站，依据审计清单还原受影响文件。"
        )
    elif "WARN" in statuses:
        overall = "WARN"
        recommendation = (
            "存在部分提示性告警，建议先展开核查详情并正常使用软件观察数日，确认无异常后再清空回收站。"
        )
    else:
        overall = "PASS"
        recommendation = (
            "全部安全检测通过！文件当前安全暂存在回收站中，建议正常使用 3~7 天后再视情况清空回收站。"
        )

    return SafetyCheckReport(
        batch_id=batch.batch_id,
        checked_at=now_iso(),
        overall_status=overall,
        recommendation=recommendation,
        checks=checks,
    )
