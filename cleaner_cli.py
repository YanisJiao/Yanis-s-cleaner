"""Yanis's Cleaner 命令行工具（极速应用定向分析 + 四阶段安全清理 + 专项优化 + Windows 官方协同）。

示例用法：
  0. 极速应用定向分析（免全盘扫描，按本机应用各存储环节分类 C 盘占用）：
     python cleaner_cli.py app-scan
     python cleaner_cli.py app-scan --export app_candidates.json

  1. 阶段 1 - 从 Searcher 索引库初筛分类并导出候选：
     python cleaner_cli.py classify --db "%LOCALAPPDATA%\\QuickFileSearcher\\file_index.db" --export candidates.json

  2. 阶段 2 - 对候选执行实时磁盘复查：
     python cleaner_cli.py review --input candidates.json --export reviewed.json

  3. 阶段 3 + 4 - 移入回收站（默认演练模式；加 --execute 才实际移动）并自动做安全性检测：
     python cleaner_cli.py recycle --input reviewed.json
     python cleaner_cli.py recycle --input reviewed.json --execute

  4. 专项优化：
     python cleaner_cli.py sqlite-vacuum
     python cleaner_cli.py special-scan --inactive-days 180

  5. Windows 自带磁盘清理协同：
     python cleaner_cli.py win-cleanup --info
     python cleaner_cli.py win-cleanup --drive C:
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from cleaner_app_profiles import (
    collect_files_for_segments,
    scan_app_space_profiles,
)
from cleaner_classifier import (
    FileClassifier,
    iter_records_from_directories,
    iter_records_from_searcher_db,
    load_search_history_signals,
    load_user_config,
    run_classification,
)
from cleaner_executor import (
    RecycleExecutor,
    list_audit_batches,
    load_audit_batch,
)
from cleaner_models import (
    ClassifiedFile,
    LEVEL_FROM_CODE,
    ReviewDecision,
    SecurityLevel,
    format_size,
    now_iso,
)
from cleaner_reviewer import FileReviewer
from cleaner_safety import run_post_recycle_safety_check
from cleaner_special_audit import scan_broken_shortcuts, scan_stale_prefetch
from cleaner_sqlite_vacuum import scan_sqlite_candidates, vacuum_sqlite_databases
from windows_disk_cleanup import (
    get_windows_cleanup_summary,
    launch_cleanmgr_drive,
    launch_cleanmgr_sagerun,
    launch_cleanmgr_sageset,
    list_windows_cleanmgr_handlers,
    open_recycle_bin,
    open_windows_storage_sense,
)


def _cmd_app_scan(args: argparse.Namespace) -> int:
    report = scan_app_space_profiles(
        auto_discover_appdata=not args.no_auto_discover,
        auto_discover_min_mb=args.min_mb,
    )
    print("=" * 72)
    print(
        f"[应用定向 C 盘分析完成] 命中应用: {report.total_apps} 个 | 环节: {report.total_segments} 个 | "
        f"耗时: {report.elapsed_seconds:.2f}s"
    )
    print(
        f"  L3 可安全清理: {format_size(report.l3_bytes)} | "
        f"L2 需人工确认: {format_size(report.l2_bytes)} | "
        f"L0/L1 受保护: {format_size(report.l0_bytes + report.l1_bytes)}"
    )
    print("-" * 72)
    for app in report.apps:
        print(
            f"\n[{app.category}] {app.app_name}  "
            f"(总计 {format_size(app.total_bytes)} | L3 {format_size(app.l3_bytes)} | L2 {format_size(app.l2_bytes)})"
        )
        for seg in app.segments:
            print(
                f"  - [{seg.level.code}] {seg.segment_name:<34} "
                f"{seg.file_count:>7,} 个 | {format_size(seg.total_bytes):>10}"
            )

    if args.export:
        target_levels = (
            {SecurityLevel.L3_SAFE_JUNK, SecurityLevel.L2_REVIEW}
            if args.include_l2
            else {SecurityLevel.L3_SAFE_JUNK}
        )
        chosen_segs = [
            seg
            for app in report.apps
            for seg in app.segments
            if seg.level in target_levels
        ]
        items = collect_files_for_segments(chosen_segs)
        out_path = Path(args.export)
        payload = {
            "generated_at": now_iso(),
            "source": "app_profiles_targeted_scan",
            "items": [it.to_dict() for it in items],
        }
        out_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(f"\n已定向导出 {len(items):,} 条候选文件到: {out_path}")
    return 0


def _cmd_classify(args: argparse.Namespace) -> int:
    user_cfg = load_user_config()
    whitelist = list(user_cfg.whitelist_paths) + list(args.whitelist or [])
    history = (
        load_search_history_signals(args.history or user_cfg.search_history_path or None)
        if not args.no_history
        else None
    )
    classifier = FileClassifier(
        rules_path=args.rules,
        extra_whitelist=whitelist,
        history_signals=history,
        large_file_review_mb=args.large_mb,
    )

    if args.db:
        records = iter_records_from_searcher_db(
            args.db, classifier=classifier, path_filter_prefix=args.prefix
        )
        source_label = f"Searcher SQLite: {args.db}"
    elif args.dir:
        records = iter_records_from_directories(args.dir, classifier=classifier)
        source_label = f"实时目录扫描: {', '.join(args.dir)}"
    else:
        print("错误：请通过 --db 指定 Searcher 索引库，或通过 --dir 指定扫描目录。", file=sys.stderr)
        return 2

    keep_levels: set[SecurityLevel] | None = None
    if args.export_levels:
        keep_levels = {
            LEVEL_FROM_CODE[c.upper()]
            for c in args.export_levels
            if c.upper() in LEVEL_FROM_CODE
        }
    else:
        keep_levels = {SecurityLevel.L2_REVIEW, SecurityLevel.L3_SAFE_JUNK}

    summary, kept = run_classification(
        records,
        classifier,
        source_label=source_label,
        keep_levels=keep_levels,
        max_items_per_level=args.max_items,
    )

    print("=" * 68)
    print(f"[阶段 1：初筛分类完成] 数据源: {summary.source}")
    print(
        f"总文件数: {summary.total_files:,} | 总体积: {format_size(summary.total_bytes)} "
        f"| 耗时: {summary.elapsed_seconds:.2f}s | 搜索历史信号目录: {summary.history_signal_dirs}"
    )
    print("-" * 68)
    for lvl in (
        SecurityLevel.L0_CRITICAL,
        SecurityLevel.L1_IMPORTANT,
        SecurityLevel.L2_REVIEW,
        SecurityLevel.L3_SAFE_JUNK,
    ):
        cnt = summary.level_counts.get(lvl.code, 0)
        sz = summary.level_bytes.get(lvl.code, 0)
        print(f"  {lvl.label:<14} : {cnt:>10,} 个文件 | {format_size(sz):>12}")
    print("-" * 68)
    print("体积排名前 10 的分类标签:")
    top_cats = sorted(
        summary.category_bytes.items(), key=lambda kv: kv[1], reverse=True
    )[:10]
    for cat, sz in top_cats:
        cnt = summary.category_counts.get(cat, 0)
        print(f"  - {cat:<30} : {cnt:>8,} 个 | {format_size(sz):>12}")

    if args.export:
        out_path = Path(args.export)
        payload = {
            "generated_at": now_iso(),
            "source": summary.source,
            "summary": {
                "total_files": summary.total_files,
                "total_bytes": summary.total_bytes,
                "level_counts": summary.level_counts,
                "level_bytes": summary.level_bytes,
            },
            "items": [item.to_dict() for item in kept],
        }
        out_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(f"\n已导出 {len(kept):,} 条候选记录到: {out_path}")
    return 0


def _cmd_review(args: argparse.Namespace) -> int:
    in_path = Path(args.input)
    raw = json.loads(in_path.read_text(encoding="utf-8"))
    items = [ClassifiedFile.from_dict(r) for r in raw.get("items", [])]

    user_cfg = load_user_config()
    whitelist = list(user_cfg.whitelist_paths) + list(args.whitelist or [])
    reviewer = FileReviewer(
        cooldown_hours=args.cooldown_hours,
        whitelist_paths=whitelist,
        allow_l2=args.allow_l2,
        check_file_lock=not args.no_lock_check,
    )
    report = reviewer.review_batch(items)

    print("=" * 68)
    print(f"[阶段 2：实时复查完成] 复查总数: {report.total_reviewed:,} | 耗时: {report.elapsed_seconds:.2f}s")
    print(
        f"  放行移入回收站: {report.approved_count:,} 个 ({format_size(report.approved_bytes)})"
    )
    print(
        f"  复查拦截/保护 : {report.blocked_count:,} 个 ({format_size(report.blocked_bytes)}) "
        f"| 权限/安全升级: {report.upgraded_count:,} | 已不存在: {report.missing_count:,}"
    )

    if args.export:
        out_path = Path(args.export)
        payload = {
            "reviewed_at": now_iso(),
            "cooldown_hours": args.cooldown_hours,
            "allow_l2": args.allow_l2,
            "approved_count": report.approved_count,
            "approved_bytes": report.approved_bytes,
            "blocked_count": report.blocked_count,
            "decisions": [d.to_dict() for d in report.decisions],
        }
        out_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(f"\n已导出复查结果到: {out_path}")
    return 0


def _load_decisions_from_json(path: Path) -> list[ReviewDecision]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    decisions: list[ReviewDecision] = []
    for d in raw.get("decisions", []):
        orig_lvl = LEVEL_FROM_CODE.get(str(d.get("original_level", "L1")), SecurityLevel.L1_IMPORTANT)
        final_lvl = LEVEL_FROM_CODE.get(str(d.get("final_level", "L1")), SecurityLevel.L1_IMPORTANT)
        full_path = str(d["full_path"])
        item = ClassifiedFile(
            full_path=full_path,
            directory=str(Path(full_path).parent),
            name=str(d.get("name", Path(full_path).name)),
            extension=Path(full_path).suffix.lower(),
            size_bytes=int(d.get("size_bytes", 0)),
            level=orig_lvl,
            category=str(d.get("category", "")),
            rule_id=str(d.get("rule_id", "")),
            reason=str(d.get("reason", "")),
            importance_score=10 if final_lvl == SecurityLevel.L3_SAFE_JUNK else 50,
        )
        decisions.append(
            ReviewDecision(
                item=item,
                original_level=orig_lvl,
                final_level=final_lvl,
                approved_for_recycle=bool(d.get("approved_for_recycle", False)),
                checks_passed=list(d.get("checks_passed", [])),
                warnings=list(d.get("warnings", [])),
                blocked_reason=d.get("blocked_reason"),
                live_size_bytes=int(d.get("size_bytes", 0)),
                live_mtime_iso=d.get("live_mtime_iso"),
                is_reparse_point=bool(d.get("is_reparse_point", False)),
                is_cloud_placeholder=bool(d.get("is_cloud_placeholder", False)),
                is_locked=bool(d.get("is_locked", False)),
            )
        )
    return decisions


def _print_safety_report(report) -> None:
    print("=" * 68)
    print(f"[阶段 4：移入回收站后安全性检测] 批次: {report.batch_id} | 总体结论: {report.overall_status}")
    for c in report.checks:
        print(f"  [{c.status:<4}] {c.title}: {c.summary}")
        for line in c.details[:8]:
            print(f"         {line}")
    print("-" * 68)
    print(f"建议: {report.recommendation}")


def _cmd_recycle(args: argparse.Namespace) -> int:
    decisions = _load_decisions_from_json(Path(args.input))
    dry_run = not args.execute
    executor = RecycleExecutor(audit_base_dir=args.audit_dir)
    batch = executor.execute(decisions, dry_run=dry_run)

    mode_str = "演练模式 (dry-run，未实际移动文件)" if dry_run else "实际执行（已移入 Windows 回收站）"
    print("=" * 68)
    print(f"[阶段 3：移入回收站] 模式: {mode_str} | 批次 ID: {batch.batch_id}")
    print(
        f"  成功/模拟: {batch.recycled_count:,} 个 ({format_size(batch.recycled_bytes)}) "
        f"| 失败: {batch.failed_count:,} | 审计清单: {batch.audit_file}"
    )

    if not args.skip_safety_check:
        history = load_search_history_signals()
        safety = run_post_recycle_safety_check(batch, history_signals=history)
        _print_safety_report(safety)
    return 0


def _cmd_safety_check(args: argparse.Namespace) -> int:
    if args.batch:
        audit_path = Path(args.batch)
    else:
        batches = list_audit_batches(base_dir=args.audit_dir)
        if not batches:
            print("未找到任何清理审计批次记录。", file=sys.stderr)
            return 1
        audit_path = batches[0]
    batch = load_audit_batch(audit_path)
    history = load_search_history_signals()
    safety = run_post_recycle_safety_check(batch, history_signals=history)
    _print_safety_report(safety)
    return 0


def _cmd_win_cleanup(args: argparse.Namespace) -> int:
    if args.info:
        summary = get_windows_cleanup_summary()
        print("=" * 68)
        print(f"Windows cleanmgr 可用: {summary['cleanmgr_available']} ({summary['cleanmgr_path']})")
        print("本地磁盘空间:")
        for d in summary["drives"]:
            print(
                f"  {d['drive']} 已用 {format_size(d['used_bytes'])} / "
                f"总计 {format_size(d['total_bytes'])} ({d['used_percent']}%) | "
                f"可用 {format_size(d['free_bytes'])}"
            )
        handlers = list_windows_cleanmgr_handlers()
        print(f"\n已注册的官方系统清理模块 ({len(handlers)} 项):")
        for h in handlers:
            print(f"  - {h.display_name} ({h.key_name})")
        return 0

    if args.drive:
        ok, msg = launch_cleanmgr_drive(args.drive)
        print(msg)
        return 0 if ok else 1
    if args.sageset is not None:
        ok, msg = launch_cleanmgr_sageset(args.sageset)
        print(msg)
        return 0 if ok else 1
    if args.sagerun is not None:
        ok, msg = launch_cleanmgr_sagerun(args.sagerun)
        print(msg)
        return 0 if ok else 1
    if args.storage_sense:
        ok, msg = open_windows_storage_sense()
        print(msg)
        return 0 if ok else 1
    if args.recycle_bin:
        ok, msg = open_recycle_bin()
        print(msg)
        return 0 if ok else 1

    print("请指定 --info / --drive / --sageset / --sagerun / --storage-sense / --recycle-bin 之一。")
    return 2


def _cmd_sqlite_vacuum(args: argparse.Namespace) -> int:
    custom_roots = [("自定义目录", d) for d in args.dir] if args.dir else None
    candidates = scan_sqlite_candidates(
        custom_roots=custom_roots,
        min_size_bytes=max(1, args.min_kb) * 1024,
    )
    print("=" * 68)
    print(f"[无损 SQLite 瘦身扫描] 发现 {len(candidates)} 个候选数据库:")
    total_est = 0
    for c in candidates:
        total_est += c.estimated_reclaim_bytes
        lock_tag = " [被占用]" if c.is_locked else ""
        print(
            f"  - [{c.app_label}] {Path(c.full_path).name:<24} "
            f"当前 {format_size(c.total_bytes):>10} | 预计可瘦身 {format_size(c.estimated_reclaim_bytes):>10}{lock_tag}"
        )
    print(f"合计预计可回收: {format_size(total_est)}")

    if not args.run_vacuum:
        return 0

    dry_run = not args.execute
    report = vacuum_sqlite_databases(
        candidates,
        dry_run=dry_run,
        backup_base_dir=args.backup_dir,
    )
    mode = "演练模式 (dry-run)" if dry_run else "实际执行（已自动备份并校验）"
    print("-" * 68)
    print(
        f"[SQLite VACUUM 完成] 模式: {mode} | 成功: {report.vacuumed_count} | "
        f"跳过: {report.skipped_count} | 失败: {report.failed_count} | "
        f"释放空间: {format_size(report.total_saved_bytes)}"
    )
    if report.backup_dir:
        print(f"备份目录: {report.backup_dir}")
    return 0


def _cmd_special_scan(args: argparse.Namespace) -> int:
    print("=" * 68)
    if not args.prefetch_only:
        custom_dirs = [("自定义目录", d) for d in args.shortcut_dir] if args.shortcut_dir else None
        sc_rep = scan_broken_shortcuts(custom_dirs=custom_dirs)
        print(
            f"[无效快捷方式扫描] 共检 {sc_rep.scanned_count} 个 | 正常 {sc_rep.valid_count} | "
            f"UWP/特殊跳过 {sc_rep.uwp_or_special_skipped} | 离线盘跳过 {sc_rep.offline_drive_skipped} | "
            f"确认断链 {len(sc_rep.broken_items)}"
        )
        for item in sc_rep.broken_items[:30]:
            print(f"  - [{item.location_label}] {item.lnk_name} -> 缺失目标: {item.target_path}")

    if not args.shortcuts_only:
        pf_rep = scan_stale_prefetch(
            prefetch_dir=args.prefetch_dir,
            min_inactive_days=args.inactive_days,
        )
        print("-" * 68)
        if pf_rep.access_denied or pf_rep.error_message:
            print(f"[长期未用 Prefetch 扫描] {pf_rep.error_message}")
        else:
            print(
                f"[长期未用 Prefetch 扫描] 目录: {pf_rep.prefetch_dir} | 总数 {pf_rep.total_pf_count} | "
                f"活跃 {pf_rep.active_pf_count} | 超过 {pf_rep.min_inactive_days} 天未用: "
                f"{len(pf_rep.stale_items)} 个 ({format_size(pf_rep.stale_total_bytes)})"
            )
            for item in pf_rep.stale_items[:20]:
                print(
                    f"  - {item.app_name:<28} 未用 {item.inactive_days:>4} 天 | "
                    f"{format_size(item.size_bytes):>10} | {item.last_used_iso}"
                )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cleaner_cli.py",
        description="Yanis's Cleaner — 应用定向分析、四阶段安全磁盘清理与 Windows 官方磁盘清理协同工具",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # app-scan
    p_app = sub.add_parser("app-scan", help="极速应用定向分析：按本机应用各存储环节分类 C 盘占用")
    p_app.add_argument("--no-auto-discover", action="store_true", help="关闭未收录 AppData 应用自动发现")
    p_app.add_argument("--min-mb", type=int, default=30, help="自动发现未知应用的最小体积阈值 (MB)")
    p_app.add_argument("--include-l2", action="store_true", help="导出时同时包含 L2 需确认环节")
    p_app.add_argument("--export", help="将定向扫描出的 L3(及可选 L2) 文件导出为阶段 2 复查 JSON")
    p_app.set_defaults(func=_cmd_app_scan)

    # classify
    p_cls = sub.add_parser("classify", help="阶段 1：从 Searcher 索引库或目录执行初筛分类")
    p_cls.add_argument("--db", help="Yanis's Searcher 的 file_index.db 路径")
    p_cls.add_argument("--dir", action="append", help="实时扫描目录（可多次指定）")
    p_cls.add_argument("--prefix", help="仅分析指定路径前缀（配合 --db 使用）")
    p_cls.add_argument("--rules", help="自定义 cleaner_rules.json 路径")
    p_cls.add_argument("--history", help="自定义 search_history.json 路径")
    p_cls.add_argument("--no-history", action="store_true", help="不读取 Searcher 搜索历史信号")
    p_cls.add_argument("--whitelist", action="append", help="附加 L0 保护白名单路径")
    p_cls.add_argument("--large-mb", type=int, default=None, help="大文件人工复核阈值 (MB)")
    p_cls.add_argument(
        "--export-levels",
        nargs="+",
        choices=["L0", "L1", "L2", "L3"],
        help="导出到 JSON 的安全等级（默认 L2 L3）",
    )
    p_cls.add_argument("--max-items", type=int, default=50000, help="每个级别最多导出条数")
    p_cls.add_argument("--export", help="导出初筛候选清单 JSON 路径")
    p_cls.set_defaults(func=_cmd_classify)

    # review
    p_rev = sub.add_parser("review", help="阶段 2：对初筛候选执行实时磁盘复查")
    p_rev.add_argument("--input", required=True, help="阶段 1 导出的候选 JSON")
    p_rev.add_argument("--cooldown-hours", type=int, default=24, help="最近修改冷却保护期（小时）")
    p_rev.add_argument("--allow-l2", action="store_true", help="允许对 L2 项进行放行复查")
    p_rev.add_argument("--no-lock-check", action="store_true", help="跳过 Windows 文件锁探测")
    p_rev.add_argument("--whitelist", action="append", help="附加保护白名单路径")
    p_rev.add_argument("--export", help="导出复查结果 JSON 路径")
    p_rev.set_defaults(func=_cmd_review)

    # recycle
    p_rec = sub.add_parser("recycle", help="阶段 3+4：安全移入回收站并执行后置安全性检测")
    p_rec.add_argument("--input", required=True, help="阶段 2 导出的复查 JSON")
    p_rec.add_argument(
        "--execute",
        action="store_true",
        help="实际移入 Windows 回收站（默认不加此参数时仅执行 dry-run 演练）",
    )
    p_rec.add_argument("--audit-dir", default=None, help="自定义清理审计日志存放根目录")
    p_rec.add_argument("--skip-safety-check", action="store_true", help="跳过阶段 4 安全性检测")
    p_rec.set_defaults(func=_cmd_recycle)

    # safety-check
    p_safe = sub.add_parser("safety-check", help="阶段 4：对清理审计批次执行安全性检测")
    p_safe.add_argument("--batch", help="指定审计 JSON 文件路径（省略则检测最近一次批次）")
    p_safe.add_argument("--audit-dir", default=None, help="自定义清理审计日志存放根目录")
    p_safe.set_defaults(func=_cmd_safety_check)

    # win-cleanup
    p_win = sub.add_parser("win-cleanup", help="Windows 自带磁盘清理（cleanmgr/存储感知）协同")
    p_win.add_argument("--info", action="store_true", help="查看磁盘空间与官方清理模块")
    p_win.add_argument("--drive", help="打开指定盘符的 Windows 磁盘清理（如 C:）")
    p_win.add_argument("--sageset", type=int, help="配置 cleanmgr 高级预设方案号（如 64）")
    p_win.add_argument("--sagerun", type=int, help="运行已保存的 cleanmgr 预设方案号")
    p_win.add_argument("--storage-sense", action="store_true", help="打开 Windows 存储感知设置")
    p_win.add_argument("--recycle-bin", action="store_true", help="打开 Windows 回收站")
    p_win.set_defaults(func=_cmd_win_cleanup)

    # sqlite-vacuum
    p_sql = sub.add_parser("sqlite-vacuum", help="无损 SQLite 瘦身（扫描与自动备份后 VACUUM）")
    p_sql.add_argument("--dir", action="append", help="指定扫描目录（默认扫描主流浏览器与 Searcher 目录）")
    p_sql.add_argument("--min-kb", type=int, default=256, help="最小数据库体积阈值 (KB)")
    p_sql.add_argument("--run-vacuum", action="store_true", help="扫描后执行瘦身（默认演练模式）")
    p_sql.add_argument("--execute", action="store_true", help="配合 --run-vacuum 实际执行备份+VACUUM")
    p_sql.add_argument("--backup-dir", default=None, help="自定义 SQLite 瘦身备份根目录")
    p_sql.set_defaults(func=_cmd_sqlite_vacuum)

    # special-scan
    p_spc = sub.add_parser("special-scan", help="专项复查：无效快捷方式 (.lnk) 与长期未用 Prefetch")
    p_spc.add_argument("--shortcut-dir", action="append", help="自定义快捷方式扫描目录")
    p_spc.add_argument("--prefetch-dir", default=None, help="自定义 Prefetch 目录")
    p_spc.add_argument("--inactive-days", type=int, default=180, help="Prefetch 未活跃天数阈值（默认 180 天）")
    p_spc.add_argument("--shortcuts-only", action="store_true", help="仅扫描无效快捷方式")
    p_spc.add_argument("--prefetch-only", action="store_true", help="仅扫描长期未用 Prefetch")
    p_spc.set_defaults(func=_cmd_special_scan)

    return parser


def _ensure_utf8_stdio() -> None:
    """在英文 Windows (cp1252) 或管道重定向环境下安全启用 UTF-8 / 容错输出，防止中文打印报错。"""
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
