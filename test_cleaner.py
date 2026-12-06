"""Yanis's Cleaner 单元测试（覆盖四级分类、Searcher V2 索引读取、实时复查、回收站执行与后置安全检测）。"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest

from cleaner_app_profiles import (
    collect_files_for_segments,
    scan_app_space_profiles,
)
from cleaner_classifier import (
    FileClassifier,
    SearchHistorySignals,
    iter_records_from_directories,
    iter_records_from_searcher_db,
    load_search_history_signals,
    run_classification,
)
import cleaner_cli
from cleaner_executor import RecycleExecutor, load_audit_batch
from cleaner_models import (
    ClassifiedFile,
    FileRecord,
    RecycleBatchReport,
    RecycledFileEntry,
    ReviewDecision,
    SecurityLevel,
)
from cleaner_reviewer import FileReviewer
from cleaner_safety import run_post_recycle_safety_check
from cleaner_special_audit import scan_broken_shortcuts, scan_stale_prefetch
from cleaner_sqlite_vacuum import scan_sqlite_candidates, vacuum_sqlite_databases
from windows_disk_cleanup import (
    get_windows_cleanup_summary,
    launch_cleanmgr_drive,
    list_local_drives,
)


def _make_record(full_path: str, size_bytes: int = 1024) -> FileRecord:
    p = Path(full_path)
    return FileRecord(
        full_path=full_path,
        directory=str(p.parent),
        name=p.name,
        extension=p.suffix.lower(),
        size_bytes=size_bytes,
    )


class TestStage1Classification(unittest.TestCase):
    def setUp(self) -> None:
        self.signals = SearchHistorySignals(
            hit_files={r"d:\misc\hot_file.dat"},
            active_dirs={r"d:\active_work"},
        )
        self.classifier = FileClassifier(
            extra_whitelist=[r"e:\my_vault"],
            history_signals=self.signals,
        )
        self.classifier.register_project_roots([r"f:\code\demo_app"])

    def test_l0_critical_protections(self) -> None:
        cases = [
            r"C:\Windows\System32\kernel32.dll",
            r"C:\Program Files\Git\bin\git.exe",
            r"C:\Users\Yanis\.ssh\id_rsa",
            r"F:\code\demo_app\.env",
            r"F:\certs\server.pem",
            r"C:\Users\Yanis\AppData\Local\Google\Chrome\User Data\Default\Login Data",
            r"E:\my_vault\anything.tmp",  # 用户白名单优先于临时扩展名
            r"C:\Users\Yanis\AppData\Local\QuickFileSearcher\file_index.db",  # 保护 Searcher 索引库
            r"D:\VMs\ubuntu.vmdk",  # 保护虚拟机镜像
        ]
        for path in cases:
            res = self.classifier.classify_record(_make_record(path))
            self.assertEqual(res.level, SecurityLevel.L0_CRITICAL, msg=f"应为 L0: {path}")

    def test_l1_important_and_fail_safe_default(self) -> None:
        cases = [
            r"C:\Users\Yanis\Documents\thesis.docx",
            r"F:\Studyfiles\notes\algo.md",
            r"F:\code\demo_app\src\main.py",
            r"D:\misc\hot_file.dat",  # Searcher 访问历史命中
            r"D:\active_work\unknown_blob.xyz",  # Searcher 活跃目录
            r"D:\random_folder\mystery_file.xyz",  # 未知文件遵循 Fail-Safe 保护
        ]
        for path in cases:
            res = self.classifier.classify_record(_make_record(path))
            self.assertEqual(res.level, SecurityLevel.L1_IMPORTANT, msg=f"应为 L1: {path}")

    def test_l2_review_needed_rules(self) -> None:
        # 项目内构建目录、下载安装包、日志、超大未知文件
        cases = [
            (r"F:\code\demo_app\node_modules\lodash\index.js", 4096),
            (r"F:\code\demo_app\__pycache__\app.cpython-313.pyc", 2048),
            (r"F:\code\demo_app\target\debug\app.bin", 8192),
            (r"C:\Users\Yanis\Downloads\setup_tool.exe", 50 * 1024 * 1024),
            (r"D:\logs\service.log", 2048),
            (r"D:\archive\huge_unknown.bin", 150 * 1024 * 1024),
            # 重要目录下的 .tmp 应降级为 L2 人工确认，而非直接 L3
            (r"C:\Users\Yanis\Documents\draft.tmp", 512),
            # 创意软件媒体缓存与 Prefetch 需确认
            (r"C:\Users\Yanis\AppData\Roaming\Adobe\Common\Media Cache Files\clip.pek", 4096),
            (r"C:\Windows\Prefetch\PYTHON.EXE-1234ABCD.pf", 2048),
        ]
        for path, sz in cases:
            res = self.classifier.classify_record(_make_record(path, sz))
            self.assertEqual(res.level, SecurityLevel.L2_REVIEW, msg=f"应为 L2: {path}")

    def test_l3_safe_junk_rules(self) -> None:
        cases = [
            r"C:\Users\Yanis\AppData\Local\Temp\installer_123.tmp",
            r"C:\Windows\Temp\diag.etl",
            r"C:\Users\Yanis\AppData\Local\Google\Chrome\User Data\Default\GPUCache\data_0",
            r"C:\Users\Yanis\AppData\Local\pip\cache\http-v2\abc.whl",
            r"C:\Users\Yanis\AppData\Local\CrashDumps\app.exe.1234.dmp",
            r"C:\Users\Yanis\AppData\Local\D3DSCache\abc123.bin",
            r"C:\Users\Yanis\AppData\Local\Microsoft\Windows\Explorer\thumbcache_256.db",
            r"C:\Users\Yanis\AppData\LocalLow\Microsoft\CryptnetUrlCache\Content\abc",
            r"D:\scratch\leftover.tmp",
        ]
        for path in cases:
            res = self.classifier.classify_record(_make_record(path))
            self.assertEqual(res.level, SecurityLevel.L3_SAFE_JUNK, msg=f"应为 L3: {path}")

    def test_read_searcher_v2_sqlite_database(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "file_index.db"
            conn = sqlite3.connect(str(db_path))
            conn.executescript(
                """
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE directories (
                    dir_id INTEGER PRIMARY KEY,
                    dir_path TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    mtime_ns INTEGER NOT NULL
                );
                CREATE TABLE extensions (
                    ext_id INTEGER PRIMARY KEY,
                    ext TEXT NOT NULL UNIQUE
                );
                CREATE TABLE files (
                    dir_id INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    ext_id INTEGER NOT NULL,
                    size_bytes INTEGER NOT NULL
                );
                """
            )
            conn.execute("INSERT INTO meta VALUES ('schema_version', '2')")
            conn.executemany(
                "INSERT INTO directories (dir_id, dir_path, mtime_ns) VALUES (?, ?, ?)",
                [
                    (1, r"F:\MyRepo", 1000),
                    (2, r"F:\MyRepo\build", 1000),
                    (3, r"C:\Users\Yanis\AppData\Local\Temp", 1000),
                    (4, r"C:\Windows\System32", 1000),
                ],
            )
            conn.executemany(
                "INSERT INTO extensions (ext_id, ext) VALUES (?, ?)",
                [(1, ".toml"), (2, ".obj"), (3, ".tmp"), (4, ".dll")],
            )
            conn.executemany(
                "INSERT INTO files (dir_id, name, ext_id, size_bytes) VALUES (?, ?, ?, ?)",
                [
                    (1, "pyproject.toml", 1, 500),
                    (2, "main.obj", 2, 4096),
                    (3, "cache_a.tmp", 3, 2048),
                    (4, "ntdll.dll", 4, 102400),
                ],
            )
            conn.commit()
            conn.close()

            cls = FileClassifier()
            records = iter_records_from_searcher_db(db_path, classifier=cls)
            summary, items = run_classification(
                records, cls, source_label=str(db_path), keep_levels=None
            )
            self.assertEqual(summary.total_files, 4)
            by_name = {it.name: it for it in items}
            self.assertEqual(by_name["ntdll.dll"].level, SecurityLevel.L0_CRITICAL)
            self.assertEqual(by_name["pyproject.toml"].level, SecurityLevel.L1_IMPORTANT)
            self.assertEqual(by_name["main.obj"].level, SecurityLevel.L2_REVIEW)
            self.assertEqual(by_name["cache_a.tmp"].level, SecurityLevel.L3_SAFE_JUNK)

    def test_load_search_history_signals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hp = Path(tmp) / "search_history.json"
            hp.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "searches": [{"sample_dirs": [r"F:\Studyfiles\Lab1"]}],
                        "file_hits": [
                            {
                                "file_path": r"F:\Studyfiles\Lab1\report.pdf",
                                "directory": r"F:\Studyfiles\Lab1",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            sig = load_search_history_signals(hp)
            self.assertTrue(sig.is_hit_file(r"f:\studyfiles\lab1\report.pdf"))
            self.assertTrue(sig.is_in_active_dir(r"f:\studyfiles\lab1\sub"))


class TestStage2ReviewAndStage34Safety(unittest.TestCase):
    def test_stage2_cooldown_and_whitelist_and_approval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            temp_cache_dir = Path(tmp) / "AppData" / "Local" / "Temp"
            temp_cache_dir.mkdir(parents=True)

            old_junk = temp_cache_dir / "old_file.tmp"
            old_junk.write_bytes(b"x" * 2048)
            old_ts = time.time() - 48 * 3600
            os.utime(old_junk, (old_ts, old_ts))

            recent_junk = temp_cache_dir / "recent_file.tmp"
            recent_junk.write_bytes(b"y" * 1024)

            missing_junk = temp_cache_dir / "gone.tmp"

            cls = FileClassifier()
            items = [
                cls.classify_record(_make_record(str(old_junk), 2048)),
                cls.classify_record(_make_record(str(recent_junk), 1024)),
                cls.classify_record(_make_record(str(missing_junk), 512)),
            ]
            for it in items:
                self.assertEqual(it.level, SecurityLevel.L3_SAFE_JUNK)

            reviewer = FileReviewer(cooldown_hours=24, allow_l2=False)
            report = reviewer.review_batch(items)
            self.assertEqual(report.total_reviewed, 3)
            self.assertEqual(report.approved_count, 1)
            self.assertEqual(report.blocked_count, 2)
            self.assertEqual(report.missing_count, 1)

            by_name = {d.item.name: d for d in report.decisions}
            self.assertTrue(by_name["old_file.tmp"].approved_for_recycle)
            self.assertFalse(by_name["recent_file.tmp"].approved_for_recycle)
            self.assertIn("冷却保护期", by_name["recent_file.tmp"].blocked_reason or "")
            self.assertFalse(by_name["gone.tmp"].approved_for_recycle)

    def test_stage3_hard_guard_and_stage4_safety_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            junk = root / "AppData" / "Local" / "Temp" / "old.tmp"
            junk.parent.mkdir(parents=True)
            junk.write_bytes(b"123456")

            # 构造一个伪造“放行”的 L0 决策，验证阶段 3 二次硬防线绝不放过 L0
            l0_item = ClassifiedFile(
                full_path=str(root / "secret.pem"),
                directory=str(root),
                name="secret.pem",
                extension=".pem",
                size_bytes=100,
                level=SecurityLevel.L0_CRITICAL,
                category="driver_or_secret_key",
                rule_id="l0_protected_ext",
                reason="密钥",
                importance_score=100,
            )
            fake_l0_dec = ReviewDecision(
                item=l0_item,
                original_level=SecurityLevel.L0_CRITICAL,
                final_level=SecurityLevel.L0_CRITICAL,
                approved_for_recycle=True,
            )

            l3_item = ClassifiedFile(
                full_path=str(junk),
                directory=str(junk.parent),
                name=junk.name,
                extension=".tmp",
                size_bytes=6,
                level=SecurityLevel.L3_SAFE_JUNK,
                category="win_user_temp",
                rule_id="win_user_temp",
                reason="用户临时文件",
                importance_score=10,
            )
            l3_dec = ReviewDecision(
                item=l3_item,
                original_level=SecurityLevel.L3_SAFE_JUNK,
                final_level=SecurityLevel.L3_SAFE_JUNK,
                approved_for_recycle=True,
                live_size_bytes=6,
            )

            # 模拟回收站移动（移到临时隔离目录，不污染用户真实回收站）
            rb_store = root / "_mock_recycle_bin"
            rb_store.mkdir()
            rb_counter = {"items": 10, "bytes": 1000}

            def mock_recycle(p: str | Path) -> tuple[bool, str | None]:
                src = Path(p)
                sz = src.stat().st_size
                src.rename(rb_store / src.name)
                rb_counter["items"] += 1
                rb_counter["bytes"] += sz
                return True, None

            def mock_rb_query() -> tuple[int, int]:
                return rb_counter["items"], rb_counter["bytes"]

            executor = RecycleExecutor(
                audit_base_dir=root / "audit_root",
                recycle_fn=mock_recycle,
                rb_query_fn=mock_rb_query,
            )
            batch = executor.execute([fake_l0_dec, l3_dec], dry_run=False)

            self.assertEqual(batch.recycled_count, 1)
            self.assertEqual(batch.failed_count, 0)
            self.assertFalse(junk.exists())
            self.assertTrue((rb_store / "old.tmp").exists())
            self.assertIsNotNone(batch.audit_file)

            # 持久化审计文件可读回
            loaded = load_audit_batch(batch.audit_file)  # type: ignore[arg-type]
            self.assertEqual(loaded.batch_id, batch.batch_id)

            # 执行阶段 4 后置安全检测
            safety = run_post_recycle_safety_check(
                loaded,
                check_event_log=False,
                extra_shortcut_dirs=[root],
            )
            self.assertEqual(safety.overall_status, "PASS")

    def test_stage4_detects_damaged_workspace_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            marker = repo / "pyproject.toml"
            batch = RecycleBatchReport(
                batch_id="test_fail",
                timestamp="2026-12-06T10:00:00",
                dry_run=False,
                requested_count=1,
                recycled_count=1,
                recycled_bytes=120,
                failed_count=0,
                recycle_bin_before_items=1,
                recycle_bin_after_items=2,
                entries=[
                    RecycledFileEntry(
                        full_path=str(marker),
                        size_bytes=120,
                        original_level="L2",
                        final_level="L2",
                        category="bad",
                        reason="test",
                        status="recycled",
                    )
                ],
            )
            safety = run_post_recycle_safety_check(
                batch, check_event_log=False, extra_shortcut_dirs=[Path(tmp)]
            )
            self.assertEqual(safety.overall_status, "FAIL")


class TestWindowsCleanupAndCLI(unittest.TestCase):
    def test_windows_cleanup_helpers(self) -> None:
        summary = get_windows_cleanup_summary()
        self.assertIn("cleanmgr_available", summary)
        self.assertGreaterEqual(len(list_local_drives()), 1)
        ok, msg = launch_cleanmgr_drive("INVALID_DRIVE!!!")
        self.assertFalse(ok)
        self.assertIn("无效盘符", msg)

    def test_cli_end_to_end_dry_run_pipeline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            temp_dir = root / "AppData" / "Local" / "Temp"
            temp_dir.mkdir(parents=True)
            old_tmp = temp_dir / "stale.tmp"
            old_tmp.write_bytes(b"abcdef" * 100)
            old_ts = time.time() - 72 * 3600
            os.utime(old_tmp, (old_ts, old_ts))

            cls_json = root / "stage1.json"
            rev_json = root / "stage2.json"

            rc1 = cleaner_cli.main(
                [
                    "classify",
                    "--dir",
                    str(root),
                    "--no-history",
                    "--export",
                    str(cls_json),
                ]
            )
            self.assertEqual(rc1, 0)
            self.assertTrue(cls_json.is_file())

            rc2 = cleaner_cli.main(
                [
                    "review",
                    "--input",
                    str(cls_json),
                    "--cooldown-hours",
                    "24",
                    "--export",
                    str(rev_json),
                ]
            )
            self.assertEqual(rc2, 0)
            self.assertTrue(rev_json.is_file())

            # 默认演练模式，不删除原文件
            rc3 = cleaner_cli.main(
                [
                    "recycle",
                    "--input",
                    str(rev_json),
                    "--audit-dir",
                    str(root / "audit_out"),
                    "--skip-safety-check",
                ]
            )
            self.assertEqual(rc3, 0)
            self.assertTrue(old_tmp.exists())


class TestSqliteVacuumAndSpecialAudit(unittest.TestCase):
    def test_sqlite_vacuum_reclaims_freelist_with_backup_and_skips_sensitive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. 构造一个高敏凭据库（应被完全忽略）
            login_db = root / "Login Data"
            c1 = sqlite3.connect(str(login_db))
            c1.execute("CREATE TABLE t (x TEXT)")
            c1.executemany("INSERT INTO t VALUES (?)", [("a" * 1000,) for _ in range(300)])
            c1.commit()
            c1.close()

            # 2. 构造一个安全且存在大量空闲页的 History 数据库
            hist_db = root / "History"
            c2 = sqlite3.connect(str(hist_db))
            c2.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, body TEXT)")
            c2.executemany(
                "INSERT INTO urls (body) VALUES (?)",
                [("payload_" + "x" * 1000,) for _ in range(500)],
            )
            c2.commit()
            # 删除 95% 数据制造真实 freelist 碎片
            c2.execute("DELETE FROM urls WHERE id > 25")
            c2.commit()
            c2.close()

            before_size = hist_db.stat().st_size
            cands = scan_sqlite_candidates(
                custom_roots=[("TestApp", root)],
                min_size_bytes=64 * 1024,
            )
            names = [Path(c.full_path).name for c in cands]
            self.assertIn("History", names)
            self.assertNotIn("Login Data", names)

            target = next(c for c in cands if Path(c.full_path).name == "History")
            self.assertGreater(target.freelist_pages, 0)
            self.assertGreater(target.estimated_reclaim_bytes, 0)

            rep = vacuum_sqlite_databases(
                [target],
                dry_run=False,
                backup_base_dir=root / "backups",
            )
            self.assertEqual(rep.vacuumed_count, 1)
            self.assertEqual(rep.failed_count, 0)
            self.assertGreater(rep.total_saved_bytes, 100 * 1024)
            self.assertLess(hist_db.stat().st_size, before_size)
            self.assertTrue(Path(rep.results[0].backup_path or "").is_file())

            # 验证剩余数据 100% 完好无损
            c3 = sqlite3.connect(str(hist_db))
            remain = c3.execute("SELECT COUNT(*) FROM urls").fetchone()[0]
            c3.close()
            self.assertEqual(remain, 25)

    def test_broken_shortcuts_scanner_filters_uwp_and_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            valid_exe = root / "alive.exe"
            valid_exe.write_bytes(b"MZ")

            lnk_valid = root / "alive.lnk"
            lnk_uwp = root / "calc.lnk"
            lnk_unc = root / "nas.lnk"
            lnk_broken = root / "dead.lnk"
            for p in (lnk_valid, lnk_uwp, lnk_unc, lnk_broken):
                p.write_bytes(b"LNK")

            fake_targets = {
                str(lnk_valid): str(valid_exe),
                str(lnk_uwp): "",  # UWP 空 TargetPath 不应误判
                str(lnk_unc): r"\\192.168.1.10\share\tool.exe",  # UNC 网络路径跳过
                str(lnk_broken): str(root / "deleted_app.exe"),
            }
            rep = scan_broken_shortcuts(
                custom_dirs=[("测试桌面", root)],
                resolver_fn=lambda _paths: fake_targets,
            )
            self.assertEqual(rep.scanned_count, 4)
            self.assertEqual(rep.valid_count, 1)
            self.assertEqual(rep.uwp_or_special_skipped, 1)
            self.assertEqual(rep.offline_drive_skipped, 1)
            self.assertEqual(len(rep.broken_items), 1)
            self.assertEqual(rep.broken_items[0].lnk_name, "dead.lnk")
            cf = rep.broken_items[0].to_classified_file()
            self.assertEqual(cf.level, SecurityLevel.L2_REVIEW)

    def test_stale_prefetch_scanner_180_days(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            now_ts = time.time()

            active_pf = root / "PYTHON.EXE-1234ABCD.pf"
            active_pf.write_bytes(b"pf1" * 100)
            os.utime(active_pf, (now_ts - 5 * 86400, now_ts - 5 * 86400))

            stale_pf = root / "OLDGAME.EXE-DEADBEEF.pf"
            stale_pf.write_bytes(b"pf2" * 200)
            os.utime(stale_pf, (now_ts - 220 * 86400, now_ts - 220 * 86400))

            rep = scan_stale_prefetch(
                prefetch_dir=root, min_inactive_days=180, now_timestamp=now_ts
            )
            self.assertFalse(rep.access_denied)
            self.assertEqual(rep.total_pf_count, 2)
            self.assertEqual(rep.active_pf_count, 1)
            self.assertEqual(len(rep.stale_items), 1)
            self.assertEqual(rep.stale_items[0].app_name, "OLDGAME.EXE")
            self.assertGreaterEqual(rep.stale_items[0].inactive_days, 219)


class TestAppProfilesAndHardening(unittest.TestCase):
    def test_app_profiles_targeted_scan_and_l0_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "DemoApp" / "Cache"
            media_dir = root / "DemoApp" / "Media"
            msg_dir = root / "DemoApp" / "Msg"
            for d in (cache_dir, media_dir, msg_dir):
                d.mkdir(parents=True)

            (cache_dir / "c1.bin").write_bytes(b"a" * 4096)
            (media_dir / "v1.mp4").write_bytes(b"b" * 8192)
            (msg_dir / "chat.db").write_bytes(b"c" * 2048)

            profiles_file = root / "test_profiles.json"
            profiles_file.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "apps": [
                            {
                                "id": "demo_app",
                                "name": "DemoApp",
                                "category": "测试应用",
                                "segments": [
                                    {
                                        "id": "cache",
                                        "name": "缓存",
                                        "level": "L3",
                                        "paths": [str(cache_dir)],
                                        "description": "安全缓存",
                                    },
                                    {
                                        "id": "media",
                                        "name": "媒体",
                                        "level": "L2",
                                        "paths": [str(media_dir)],
                                        "description": "媒体缓存",
                                    },
                                    {
                                        "id": "msg",
                                        "name": "数据库",
                                        "level": "L0",
                                        "paths": [str(msg_dir)],
                                        "description": "核心数据库",
                                    },
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            rep = scan_app_space_profiles(
                profiles_path=profiles_file,
                auto_discover_appdata=False,
            )
            self.assertEqual(rep.total_apps, 1)
            self.assertEqual(rep.l3_bytes, 4096)
            self.assertEqual(rep.l2_bytes, 8192)
            self.assertEqual(rep.l0_bytes, 2048)

            # 即使把全部 segment 传给 collect_files_for_segments，L0 也必须被硬拦截
            all_segs = rep.apps[0].segments
            collected = collect_files_for_segments(all_segs)
            names = {it.name for it in collected}
            self.assertEqual(names, {"c1.bin", "v1.mp4"})
            self.assertNotIn("chat.db", names)

    def test_tk_safe_strips_non_bmp_and_surrogates(self) -> None:
        import gui_cleaner

        raw = "C:\\Users\\🛡test\ud800\x01_ok.txt"
        sanitized = gui_cleaner._tk_safe(raw)
        self.assertTrue(all(ord(ch) <= 0xFFFF for ch in sanitized))
        self.assertNotIn("\ud800", sanitized)
        self.assertNotIn("\x01", sanitized)
        self.assertTrue(sanitized.endswith("_ok.txt"))

    def test_run_classification_keeps_top_largest_items(self) -> None:
        cls = FileClassifier()
        recs = [
            _make_record(rf"C:\Users\Yanis\AppData\Local\Temp\f_{i}.tmp", size_bytes=i * 100)
            for i in range(1, 21)
        ]
        summary, kept = run_classification(
            recs,
            cls,
            source_label="mem",
            keep_levels={SecurityLevel.L3_SAFE_JUNK},
            max_items_per_level=5,
        )
        self.assertEqual(summary.total_files, 20)
        self.assertEqual(len(kept), 5)
        kept_sizes = sorted(it.size_bytes for it in kept)
        self.assertEqual(kept_sizes, [1600, 1700, 1800, 1900, 2000])

    def test_resolve_bundled_file_finds_configs(self) -> None:
        from cleaner_models import resolve_bundled_file

        self.assertTrue(resolve_bundled_file("cleaner_rules.json").is_file())
        self.assertTrue(resolve_bundled_file("app_profiles.json").is_file())
        self.assertTrue(resolve_bundled_file("app_icon.ico").is_file())


if __name__ == "__main__":
    unittest.main()
