"""Yanis's Cleaner 桌面端（现代化浅色 Tkinter GUI + PrivaZer 风格进程可视化 + 极速应用定向清理）。

稳定性与防闪退加固：
- 启用 faulthandler 与全局异常捕获（sys.excepthook / threading.excepthook / Tk.report_callback_exception），
  任何异常均写入 crash.log 而不是静默闪退
- 所有写入 Tkinter 控件的字符串统一经 _tk_safe 过滤非 BMP 字符与控制字符，规避 Windows Tk 8.6 GDI 字体回退崩溃
- _poll_queue 采用消息节流合并 + 单条 try/except + finally 保底重调度，避免百万级索引回调堵塞主线程
- 所有 Treeview 行使用安全自增 IID，杜绝重复路径引发的 TclError

核心界面特性：
- 顶部四阶段可视化步进条 + PrivaZer 风格实时进程可视化仪表板
- 默认首页为「应用定向清理（极速）」：按本机已安装应用的各存储环节精准划分 L0/L1/L2/L3，免全盘扫描秒级定位 C 盘大户
- 完整保留「全盘/索引初筛」「实时复查」「回收站与安全检测」「专项优化」「Windows 官方磁盘清理」五大协同模块
"""

from __future__ import annotations

import ctypes
from datetime import datetime
import faulthandler
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import traceback
from typing import Any

from cleaner_app_profiles import (
    AppProfileScanReport,
    AppSegmentScan,
    collect_files_for_segments,
    scan_app_space_profiles,
)
from cleaner_classifier import (
    FileClassifier,
    SearchHistorySignals,
    UserCleanerConfig,
    iter_records_from_directories,
    iter_records_from_searcher_db,
    load_search_history_signals,
    load_user_config,
    run_classification,
    save_user_config,
)
from cleaner_executor import (
    RecycleExecutor,
    get_audit_dir,
    list_audit_batches,
    load_audit_batch,
)
from cleaner_models import (
    ClassificationSummary,
    ClassifiedFile,
    RecycleBatchReport,
    ReviewReport,
    SafetyCheckReport,
    SecurityLevel,
    format_size,
    get_cleaner_data_dir,
    get_searcher_data_dir,
    resolve_bundled_file,
)
from cleaner_reviewer import FileReviewer
from cleaner_safety import run_post_recycle_safety_check
from cleaner_special_audit import (
    BrokenShortcutItem,
    BrokenShortcutScanReport,
    StalePrefetchItem,
    StalePrefetchScanReport,
    scan_broken_shortcuts,
    scan_stale_prefetch,
)
from cleaner_sqlite_vacuum import (
    SqliteCandidate,
    SqliteVacuumReport,
    SqliteVacuumResult,
    scan_sqlite_candidates,
    vacuum_sqlite_databases,
)
from windows_disk_cleanup import (
    find_cleanmgr_executable,
    launch_cleanmgr_drive,
    launch_cleanmgr_sagerun,
    launch_cleanmgr_sageset,
    list_local_drives,
    list_windows_cleanmgr_handlers,
    open_recycle_bin,
    open_windows_storage_sense,
)

# --- 视觉规范（延续 Yanis's Searcher 浅色现代体系 + PrivaZer 高对比度状态色） ---
BG_APP = "#F3F4F6"
BG_CARD = "#FFFFFF"
BG_SUBTLE = "#F9FAFB"
BORDER_CARD = "#E5E7EB"

PRIMARY = "#0078D4"
PRIMARY_HOVER = "#106EBE"
PRIMARY_SOFT = "#DBEAFE"

SUCCESS = "#059669"
SUCCESS_SOFT = "#D1FAE5"

WARN = "#D97706"
WARN_SOFT = "#FEF3C7"

DANGER = "#DC2626"
DANGER_SOFT = "#FEE2E2"

COLOR_L0 = "#1E3A8A"
COLOR_L1 = "#0284C7"
COLOR_L2 = "#D97706"
COLOR_L3 = "#059669"

TEXT_TITLE = "#111827"
TEXT_BODY = "#374151"
TEXT_MUTED = "#6B7280"

FONT_HEADER = ("Microsoft YaHei UI", 12, "bold")
FONT_KPI = ("Segoe UI", 18, "bold")
FONT_TITLE = ("Microsoft YaHei UI", 10, "bold")
FONT_BODY = ("Microsoft YaHei UI", 9)
FONT_MUTED = ("Microsoft YaHei UI", 8)
FONT_MONO = ("Consolas", 9)

MAX_GUI_DISPLAY_ITEMS = 5000
_CRASH_LOG_HANDLE = None


def _resolve_crash_log_path() -> Path:
    for candidate in (
        get_cleaner_data_dir() / "crash.log",
        Path(__file__).resolve().parent / "cleaner_crash.log",
    ):
        try:
            candidate.parent.mkdir(parents=True, exist_ok=True)
            with candidate.open("a", encoding="utf-8"):
                pass
            return candidate
        except OSError:
            continue
    return Path("cleaner_crash.log")


def _write_crash_log(title: str, exc_text: str) -> None:
    try:
        log_path = _resolve_crash_log_path()
        with log_path.open("a", encoding="utf-8", errors="replace") as fh:
            fh.write(f"\n=== [{datetime.now().isoformat(timespec='seconds')}] {title} ===\n")
            fh.write(exc_text)
            fh.write("\n")
    except OSError:
        pass


def install_global_crash_guards() -> None:
    """启用 faulthandler 与全局异常日志，防止静默闪退。"""
    global _CRASH_LOG_HANDLE
    try:
        log_path = _resolve_crash_log_path()
        _CRASH_LOG_HANDLE = log_path.open("a", encoding="utf-8", errors="replace")
        faulthandler.enable(file=_CRASH_LOG_HANDLE, all_threads=True)
    except Exception:
        pass

    def _sys_hook(exc_type, exc_value, exc_tb) -> None:
        txt = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        _write_crash_log("Uncaught Main Exception", txt)

    def _thread_hook(args: threading.ExceptHookArgs) -> None:
        txt = "".join(
            traceback.format_exception(args.exc_type, args.exc_value, args.exc_traceback)
        )
        _write_crash_log(f"Uncaught Thread Exception ({args.thread})", txt)

    sys.excepthook = _sys_hook
    threading.excepthook = _thread_hook


def _tk_safe(text: Any) -> str:
    """清理可能导致 Windows Tk 8.6 GDI 渲染崩溃的非 BMP 字符、孤立代理项与控制字符。"""
    s = str(text)
    cleaned: list[str] = []
    for ch in s:
        code = ord(ch)
        if code > 0xFFFF or (0xD800 <= code <= 0xDFFF):
            cleaned.append("?")
        elif code < 0x20 and ch not in ("\n", "\t"):
            cleaned.append(" ")
        else:
            cleaned.append(ch)
    return "".join(cleaned)


def enable_windows_dpi_awareness() -> None:
    if os.name != "nt":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def set_windows_app_id(app_id: str = "Yanis.DiskCleaner.Desktop.1") -> None:
    if os.name != "nt":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
    except Exception:
        pass


def resolve_app_icon_path() -> Path | None:
    candidate = resolve_bundled_file("app_icon.ico")
    return candidate if candidate.is_file() else None


def detect_default_searcher_db() -> str:
    candidates = [
        get_searcher_data_dir() / "file_index.db",
        Path(__file__).resolve().parent.parent / "searcher database" / "file_index.db",
    ]
    for p in candidates:
        if p.is_file():
            return str(p)
    return str(candidates[0])


def reveal_in_explorer(path: str) -> None:
    if os.name != "nt":
        return
    try:
        if os.path.exists(path):
            subprocess.Popen(["explorer", "/select,", os.path.abspath(path)])
        else:
            parent = os.path.dirname(path)
            if os.path.isdir(parent):
                subprocess.Popen(["explorer", parent])
    except OSError:
        pass


def _shorten_path(path: str, max_len: int = 84) -> str:
    safe = _tk_safe(path)
    if len(safe) <= max_len:
        return safe
    head = max_len // 2 - 2
    tail = max_len - head - 3
    return safe[:head] + "..." + safe[-tail:]


class YanisCleanerApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Yanis's Cleaner - 应用定向清理与四阶段安全可视化工具")
        self.geometry("1240x850")
        self.minsize(1040, 720)
        self.configure(bg=BG_APP)

        icon_path = resolve_app_icon_path()
        if icon_path is not None and os.name == "nt":
            try:
                self.iconbitmap(default=str(icon_path))
            except Exception:
                pass

        self.user_cfg: UserCleanerConfig = load_user_config()
        self.history_signals: SearchHistorySignals = load_search_history_signals(
            self.user_cfg.search_history_path or None
        )

        # 后台任务与可视化状态
        self._cancel_event = threading.Event()
        self._ui_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._worker_thread: threading.Thread | None = None
        self._is_busy = False
        self._bar_mode = "determinate"
        self._bar_percent = 0.0
        self._bar_pulse_pos = 0.0
        self._bar_color = PRIMARY
        self._breakdown_bytes = {"L0": 0, "L1": 0, "L2": 0, "L3": 0}
        self._feed_visible = False

        # 应用定向画像状态
        self.app_report: AppProfileScanReport | None = None
        self.app_seg_by_iid: dict[str, AppSegmentScan] = {}
        self.app_seg_checked: dict[str, bool] = {}  # unique_key -> bool

        # 四阶段业务状态
        self.stage1_summary: ClassificationSummary | None = None
        self.stage1_items: list[ClassifiedFile] = []
        self.stage2_report: ReviewReport | None = None
        self.stage2_checked: dict[str, bool] = {}  # full_path -> bool
        self.stage2_iid_to_path: dict[str, str] = {}
        self.stage3_batch: RecycleBatchReport | None = None
        self.stage4_safety: SafetyCheckReport | None = None

        # 专项优化状态
        self.sqlite_candidates: list[SqliteCandidate] = []
        self.sqlite_checked: dict[str, bool] = {}
        self.sql_iid_to_path: dict[str, str] = {}
        self.special_shortcuts: list[BrokenShortcutItem] = []
        self.special_prefetch: list[StalePrefetchItem] = []
        self.special_checked: dict[str, bool] = {}
        self.special_iid_to_path: dict[str, str] = {}

        self._setup_styles()
        self._build_layout()
        self._refresh_win_cleanup_tab()
        self._load_latest_audit_hint()
        self._draw_visual_progress_bar()
        self._draw_breakdown_bar()
        self.after(80, self._poll_queue)
        self.after(70, self._animate_progress_loop)

    def report_callback_exception(self, exc, val, tb) -> None:  # type: ignore[override]
        txt = "".join(traceback.format_exception(exc, val, tb))
        _write_crash_log("Tk Callback Exception", txt)
        try:
            self._append_feed(f"[异常已捕获] {exc.__name__}: {val}", "err")
        except Exception:
            pass

    def _safe_save_config(self) -> None:
        try:
            save_user_config(self.user_cfg)
        except OSError:
            pass

    def _setup_styles(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("TFrame", background=BG_APP)
        style.configure("TNotebook", background=BG_APP, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            font=FONT_TITLE,
            padding=(11, 7),
            background="#E5E7EB",
            foreground=TEXT_BODY,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", BG_CARD)],
            foreground=[("selected", PRIMARY)],
        )
        style.configure(
            "Primary.TButton",
            font=FONT_TITLE,
            background=PRIMARY,
            foreground="#FFFFFF",
            padding=(12, 5),
            borderwidth=0,
        )
        style.map(
            "Primary.TButton",
            background=[("active", PRIMARY_HOVER), ("disabled", "#CBD5E1")],
        )
        style.configure(
            "Secondary.TButton",
            font=FONT_BODY,
            background=BG_CARD,
            foreground=TEXT_BODY,
            padding=(10, 4),
        )
        style.configure(
            "Treeview",
            font=FONT_BODY,
            rowheight=25,
            background=BG_CARD,
            fieldbackground=BG_CARD,
            foreground=TEXT_BODY,
        )
        style.configure(
            "Treeview.Heading",
            font=FONT_TITLE,
            background=BG_SUBTLE,
            foreground=TEXT_TITLE,
            relief="flat",
        )

    def _build_layout(self) -> None:
        # 1. 顶部标题栏 + 四阶段步进指示器
        header = tk.Frame(
            self, bg=BG_CARD, highlightbackground=BORDER_CARD, highlightthickness=1
        )
        header.pack(fill=tk.X, padx=12, pady=(8, 4))

        top_bar = tk.Frame(header, bg=BG_CARD)
        top_bar.pack(fill=tk.X, padx=12, pady=(8, 4))

        tk.Label(
            top_bar, text="Yanis's Cleaner", font=FONT_HEADER, fg=PRIMARY, bg=BG_CARD
        ).pack(side=tk.LEFT)
        tk.Label(
            top_bar,
            text="  应用定向清理 · 四阶段安全闭环 · 进程实时可视化",
            font=FONT_BODY,
            fg=TEXT_MUTED,
            bg=BG_CARD,
        ).pack(side=tk.LEFT)

        right_btns = tk.Frame(top_bar, bg=BG_CARD)
        right_btns.pack(side=tk.RIGHT)
        ttk.Button(
            right_btns,
            text="保护白名单管理",
            style="Secondary.TButton",
            command=self._open_whitelist_dialog,
        ).pack(side=tk.LEFT, padx=3)
        ttk.Button(
            right_btns,
            text="打开回收站",
            style="Secondary.TButton",
            command=lambda: self._notify_action(open_recycle_bin()),
        ).pack(side=tk.LEFT, padx=3)

        # 四阶段可视化步进条（全 BMP 安全字符）
        stepper = tk.Frame(header, bg=BG_CARD)
        stepper.pack(fill=tk.X, padx=12, pady=(2, 8))
        self._stage_pills: dict[int, tuple[tk.Frame, tk.Label, tk.Label]] = {}
        stage_defs = [
            (1, "1. 应用定向 / 初筛分类", "待执行", 0),
            (2, "2. 实时磁盘复查", "待执行", 2),
            (3, "3. 安全移入回收站", "待执行", 3),
            (4, "4. 后置安全检测", "待执行", 3),
        ]
        for idx, (stage_no, title, state_txt, tab_idx) in enumerate(stage_defs):
            pill = tk.Frame(
                stepper,
                bg=BG_SUBTLE,
                highlightbackground=BORDER_CARD,
                highlightthickness=1,
                cursor="hand2",
            )
            pill.pack(side=tk.LEFT, fill=tk.X, expand=True)
            lbl_t = tk.Label(
                pill, text=title, font=FONT_TITLE, fg=TEXT_BODY, bg=BG_SUBTLE, cursor="hand2"
            )
            lbl_t.pack(side=tk.LEFT, padx=(10, 6), pady=5)
            lbl_s = tk.Label(
                pill, text=state_txt, font=FONT_MUTED, fg=TEXT_MUTED, bg=BG_SUBTLE, cursor="hand2"
            )
            lbl_s.pack(side=tk.RIGHT, padx=(4, 10), pady=5)

            for w in (pill, lbl_t, lbl_s):
                w.bind("<Button-1>", lambda _e, ti=tab_idx: self.notebook.select(ti))

            self._stage_pills[stage_no] = (pill, lbl_t, lbl_s)
            if idx < len(stage_defs) - 1:
                tk.Label(
                    stepper, text=" -> ", font=FONT_TITLE, fg="#9CA3AF", bg=BG_CARD
                ).pack(side=tk.LEFT)

        # 2. PrivaZer 风格「实时清理进程可视化仪表板」
        self._build_visual_dashboard()

        # 3. 六大功能标签页（首页即“极速应用定向清理”）
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=12, pady=(4, 8))

        self.tab_apps = ttk.Frame(self.notebook)
        self.tab_stage1 = ttk.Frame(self.notebook)
        self.tab_stage2 = ttk.Frame(self.notebook)
        self.tab_stage34 = ttk.Frame(self.notebook)
        self.tab_special = ttk.Frame(self.notebook)
        self.tab_win = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_apps, text=" 0. 应用定向清理 (极速) ")
        self.notebook.add(self.tab_stage1, text=" 1. 全盘/索引初筛 ")
        self.notebook.add(self.tab_stage2, text=" 2. 复查分类 ")
        self.notebook.add(self.tab_stage34, text=" 3 & 4. 回收站与安全检测 ")
        self.notebook.add(self.tab_special, text=" 专项优化 (SQLite/断链) ")
        self.notebook.add(self.tab_win, text=" Windows 官方清理 ")

        self._build_app_targeted_tab()
        self._build_stage1_tab()
        self._build_stage2_tab()
        self._build_stage34_tab()
        self._build_special_tab()
        self._build_win_cleanup_tab()

    # ================= PrivaZer 风格可视化进程仪表板 =================
    def _build_visual_dashboard(self) -> None:
        dash = tk.Frame(
            self, bg=BG_CARD, highlightbackground=BORDER_CARD, highlightthickness=1
        )
        dash.pack(fill=tk.X, padx=12, pady=(2, 4))

        body = tk.Frame(dash, bg=BG_CARD)
        body.pack(fill=tk.X, padx=12, pady=8)

        left = tk.Frame(body, bg=BG_CARD)
        left.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 14))

        title_row = tk.Frame(left, bg=BG_CARD)
        title_row.pack(fill=tk.X)
        self.dash_phase_var = tk.StringVar(
            value="就绪 · 推荐先使用「应用定向清理 (极速)」秒级定位 C 盘应用缓存大户"
        )
        tk.Label(
            title_row,
            textvariable=self.dash_phase_var,
            font=FONT_TITLE,
            fg=TEXT_TITLE,
            bg=BG_CARD,
            anchor="w",
        ).pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.dash_metrics_var = tk.StringVar(value="速率: - | 耗时: 0.0s")
        tk.Label(
            title_row,
            textvariable=self.dash_metrics_var,
            font=FONT_MUTED,
            fg=TEXT_MUTED,
            bg=BG_CARD,
        ).pack(side=tk.RIGHT)

        self.progress_canvas = tk.Canvas(
            left, height=22, bg="#E5E7EB", highlightthickness=0
        )
        self.progress_canvas.pack(fill=tk.X, pady=(5, 4))
        self.progress_canvas.bind("<Configure>", lambda _e: self._draw_visual_progress_bar())

        path_row = tk.Frame(left, bg=BG_CARD)
        path_row.pack(fill=tk.X)
        self.dash_current_item_var = tk.StringVar(
            value=f"Searcher 搜索历史信号目录: {len(self.history_signals.active_dirs)} 个"
        )
        tk.Label(
            path_row,
            textvariable=self.dash_current_item_var,
            font=FONT_MONO,
            fg=TEXT_MUTED,
            bg=BG_CARD,
            anchor="w",
        ).pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.btn_toggle_feed = ttk.Button(
            path_row,
            text="展开实时进程流 ▼",
            style="Secondary.TButton",
            command=self._toggle_live_feed,
        )
        self.btn_toggle_feed.pack(side=tk.RIGHT, padx=(6, 0))

        self.btn_global_stop = ttk.Button(
            path_row,
            text="停止任务",
            style="Secondary.TButton",
            command=self._cancel_task,
            state=tk.DISABLED,
        )
        self.btn_global_stop.pack(side=tk.RIGHT)

        right = tk.Frame(
            body,
            bg=BG_SUBTLE,
            highlightbackground=BORDER_CARD,
            highlightthickness=1,
            width=310,
        )
        right.pack(side=tk.RIGHT, fill=tk.Y)
        right.pack_propagate(False)

        self.kpi_title_var = tk.StringVar(value="预计可安全清理 (L3)")
        tk.Label(
            right,
            textvariable=self.kpi_title_var,
            font=FONT_MUTED,
            fg=TEXT_MUTED,
            bg=BG_SUBTLE,
            anchor="w",
        ).pack(fill=tk.X, padx=10, pady=(6, 0))

        self.kpi_value_var = tk.StringVar(value="0 B")
        tk.Label(
            right,
            textvariable=self.kpi_value_var,
            font=FONT_KPI,
            fg=SUCCESS,
            bg=BG_SUBTLE,
            anchor="w",
        ).pack(fill=tk.X, padx=10)

        self.kpi_sub_var = tk.StringVar(value="L2 需确认: 0 B | 已保护: 0 B")
        tk.Label(
            right,
            textvariable=self.kpi_sub_var,
            font=FONT_MUTED,
            fg=TEXT_MUTED,
            bg=BG_SUBTLE,
            anchor="w",
        ).pack(fill=tk.X, padx=10, pady=(0, 4))

        self.breakdown_canvas = tk.Canvas(
            right, height=10, bg="#E5E7EB", highlightthickness=0
        )
        self.breakdown_canvas.pack(fill=tk.X, padx=10, pady=(0, 6))
        self.breakdown_canvas.bind("<Configure>", lambda _e: self._draw_breakdown_bar())

        self.feed_frame = tk.Frame(dash, bg=BG_SUBTLE)
        self.feed_text = tk.Text(
            self.feed_frame,
            height=6,
            font=FONT_MONO,
            bg="#111827",
            fg="#E5E7EB",
            relief="flat",
            wrap=tk.NONE,
            padx=8,
            pady=4,
            state=tk.DISABLED,
        )
        feed_ysb = ttk.Scrollbar(
            self.feed_frame, orient=tk.VERTICAL, command=self.feed_text.yview
        )
        self.feed_text.configure(yscrollcommand=feed_ysb.set)
        self.feed_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        feed_ysb.pack(side=tk.RIGHT, fill=tk.Y)

        self.feed_text.tag_configure("info", foreground="#93C5FD")
        self.feed_text.tag_configure("ok", foreground="#34D399")
        self.feed_text.tag_configure("warn", foreground="#FBBF24")
        self.feed_text.tag_configure("err", foreground="#F87171")
        self.feed_text.tag_configure("muted", foreground="#9CA3AF")

    def _toggle_live_feed(self, force: bool | None = None) -> None:
        show = (not self._feed_visible) if force is None else force
        if show == self._feed_visible:
            return
        self._feed_visible = show
        if show:
            self.feed_frame.pack(fill=tk.X, padx=12, pady=(0, 8))
            self.btn_toggle_feed.configure(text="收起实时进程流 ▲")
        else:
            self.feed_frame.pack_forget()
            self.btn_toggle_feed.configure(text="展开实时进程流 ▼")

    def _append_feed(self, message: str, tag: str = "info") -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        safe_msg = _tk_safe(message)
        self.feed_text.configure(state=tk.NORMAL)
        lines = int(self.feed_text.index("end-1c").split(".")[0])
        if lines > 350:
            self.feed_text.delete("1.0", "80.0")
        self.feed_text.insert(tk.END, f"[{ts}] ", "muted")
        self.feed_text.insert(tk.END, safe_msg + "\n", tag)
        self.feed_text.see(tk.END)
        self.feed_text.configure(state=tk.DISABLED)

    def _set_stage_pill(self, stage_no: int, status: str, label_text: str) -> None:
        pill, lbl_t, lbl_s = self._stage_pills[stage_no]
        palette = {
            "pending": (BG_SUBTLE, BORDER_CARD, TEXT_BODY, TEXT_MUTED),
            "running": (PRIMARY_SOFT, PRIMARY, PRIMARY, PRIMARY),
            "done": (SUCCESS_SOFT, SUCCESS, "#065F46", SUCCESS),
            "warn": (WARN_SOFT, WARN, "#92400E", WARN),
            "error": (DANGER_SOFT, DANGER, "#991B1B", DANGER),
        }
        bg, border, fg_t, fg_s = palette.get(status, palette["pending"])
        pill.configure(bg=bg, highlightbackground=border)
        lbl_t.configure(bg=bg, fg=fg_t)
        lbl_s.configure(bg=bg, fg=fg_s, text=_tk_safe(label_text))

    def _draw_visual_progress_bar(self) -> None:
        c = self.progress_canvas
        c.delete("all")
        w = max(1, c.winfo_width())
        h = max(1, c.winfo_height())
        c.create_rectangle(0, 0, w, h, fill="#E5E7EB", outline="#D1D5DB")

        if self._bar_mode == "indeterminate" and self._is_busy:
            seg_w = max(60, int(w * 0.28))
            x0 = int((self._bar_pulse_pos % 1.3 - 0.3) * w)
            c.create_rectangle(
                max(0, x0), 0, min(w, x0 + seg_w), h, fill=self._bar_color, outline=""
            )
            c.create_text(
                w // 2,
                h // 2,
                text="实时扫描分析中...",
                font=("Microsoft YaHei UI", 8, "bold"),
                fill="#111827",
            )
        else:
            pct = max(0.0, min(100.0, self._bar_percent))
            fill_w = int(w * pct / 100.0)
            if fill_w > 0:
                c.create_rectangle(0, 0, fill_w, h, fill=self._bar_color, outline="")
            txt_color = "#FFFFFF" if pct >= 52 else "#111827"
            c.create_text(
                w // 2,
                h // 2,
                text=f"{pct:.1f}%",
                font=("Segoe UI", 9, "bold"),
                fill=txt_color,
            )

    def _draw_breakdown_bar(self) -> None:
        c = self.breakdown_canvas
        c.delete("all")
        w = max(1, c.winfo_width())
        h = max(1, c.winfo_height())
        c.create_rectangle(0, 0, w, h, fill="#E5E7EB", outline="")
        total = sum(self._breakdown_bytes.values())
        if total <= 0:
            return
        colors = [
            ("L0", COLOR_L0),
            ("L1", COLOR_L1),
            ("L2", COLOR_L2),
            ("L3", COLOR_L3),
        ]
        x = 0.0
        for code, color in colors:
            val = self._breakdown_bytes.get(code, 0)
            if val <= 0:
                continue
            seg = max(2.0, (val / total) * w)
            c.create_rectangle(x, 0, min(w, x + seg), h, fill=color, outline="")
            x += seg

    def _animate_progress_loop(self) -> None:
        try:
            if self._is_busy and self._bar_mode == "indeterminate":
                self._bar_pulse_pos = (self._bar_pulse_pos + 0.05) % 1.3
                self._draw_visual_progress_bar()
        finally:
            self.after(70, self._animate_progress_loop)

    # ================= 0. 极速应用定向清理 =================
    def _build_app_targeted_tab(self) -> None:
        top = tk.Frame(
            self.tab_apps, bg=BG_CARD, highlightbackground=BORDER_CARD, highlightthickness=1
        )
        top.pack(fill=tk.X, padx=6, pady=6)

        r1 = tk.Frame(top, bg=BG_CARD)
        r1.pack(fill=tk.X, padx=12, pady=(8, 4))
        tk.Label(
            r1,
            text="本机 C 盘应用占用定向分析（免全盘扫描，按应用各存储环节精准分 L0/L1/L2/L3 清理）",
            font=FONT_TITLE,
            fg=PRIMARY,
            bg=BG_CARD,
        ).pack(side=tk.LEFT)

        r2 = tk.Frame(top, bg=BG_CARD)
        r2.pack(fill=tk.X, padx=12, pady=(2, 8))

        self.app_auto_discover_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            r2,
            text="同时自动探测未收录的大体积 AppData 应用",
            variable=self.app_auto_discover_var,
            bg=BG_CARD,
            font=FONT_BODY,
        ).pack(side=tk.LEFT)

        tk.Label(r2, text="阈值(MB):", bg=BG_CARD, font=FONT_BODY).pack(
            side=tk.LEFT, padx=(12, 4)
        )
        self.app_min_mb_var = tk.IntVar(value=30)
        ttk.Spinbox(
            r2, from_=5, to=2048, textvariable=self.app_min_mb_var, width=6
        ).pack(side=tk.LEFT)

        self.btn_scan_apps = ttk.Button(
            r2,
            text="极速扫描本机 C 盘应用占用",
            style="Primary.TButton",
            command=self._start_app_profile_scan,
        )
        self.btn_scan_apps.pack(side=tk.RIGHT)

        # 应用-环节层级树
        tree_wrap = tk.Frame(self.tab_apps, bg=BG_CARD)
        tree_wrap.pack(fill=tk.BOTH, expand=True, padx=6, pady=3)
        cols = ("chk", "level", "size", "files", "desc")
        self.app_tree = ttk.Treeview(tree_wrap, columns=cols, show="tree headings")
        self.app_tree.heading("#0", text="应用程序 / C 盘存储占用环节")
        self.app_tree.column("#0", width=330, anchor="w")
        app_headers = {
            "chk": ("清理?", 62, "center"),
            "level": ("安全级别", 95, "center"),
            "size": ("占用体积", 98, "e"),
            "files": ("文件数", 82, "e"),
            "desc": ("环节作用说明 / 实际路径", 470, "w"),
        }
        for c, (text, width, anchor) in app_headers.items():
            self.app_tree.heading(c, text=text)
            self.app_tree.column(c, width=width, anchor=anchor)

        self.app_tree.tag_configure("app_parent", font=FONT_TITLE, foreground=TEXT_TITLE)
        self.app_tree.tag_configure("lvl_L3", foreground=COLOR_L3)
        self.app_tree.tag_configure("lvl_L2", foreground=COLOR_L2)
        self.app_tree.tag_configure("lvl_L1", foreground=COLOR_L1)
        self.app_tree.tag_configure("lvl_L0", foreground=COLOR_L0)

        ysb = ttk.Scrollbar(tree_wrap, orient=tk.VERTICAL, command=self.app_tree.yview)
        self.app_tree.configure(yscrollcommand=ysb.set)
        self.app_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        ysb.pack(side=tk.RIGHT, fill=tk.Y)
        self.app_tree.bind("<Double-1>", self._toggle_app_segment_checked)

        self.app_menu = tk.Menu(self, tearoff=0)
        self.app_menu.add_command(
            label="在资源管理器中打开该环节目录", command=self._reveal_selected_app_segment
        )
        self.app_tree.bind("<Button-3>", self._on_app_right_click)

        bottom = tk.Frame(self.tab_apps, bg=BG_APP)
        bottom.pack(fill=tk.X, padx=6, pady=(4, 6))
        ttk.Button(
            bottom,
            text="全选 L3 安全缓存",
            style="Secondary.TButton",
            command=lambda: self._bulk_select_app_segments("L3"),
        ).pack(side=tk.LEFT)
        ttk.Button(
            bottom,
            text="取消全选",
            style="Secondary.TButton",
            command=lambda: self._bulk_select_app_segments("NONE"),
        ).pack(side=tk.LEFT, padx=6)
        tk.Label(
            bottom,
            text="提示：双击 L3/L2 环节切换勾选；L0/L1 核心数据永久禁止勾选。",
            font=FONT_MUTED,
            fg=TEXT_MUTED,
            bg=BG_APP,
        ).pack(side=tk.LEFT, padx=8)

        ttk.Button(
            bottom,
            text="定向送入阶段 2 实时复查 ->",
            style="Primary.TButton",
            command=self._send_app_segments_to_stage2,
        ).pack(side=tk.RIGHT)

    def _start_app_profile_scan(self) -> None:
        self._cancel_event.clear()
        self._toggle_live_feed(True)
        self._set_stage_pill(1, "running", "应用定向扫描中...")
        self._set_stage_pill(2, "pending", "待执行")
        self._set_stage_pill(3, "pending", "待执行")
        self._set_stage_pill(4, "pending", "待执行")
        self._set_busy(
            True,
            mode="determinate",
            bar_color=PRIMARY,
            phase_text="极速应用定向分析 · 正在定位本机应用各 C 盘占用环节...",
        )
        self.kpi_title_var.set("应用可安全清理 (L3)")
        self._append_feed("启动极速应用定向扫描（跳过无关系统文件，仅分析应用占用环节）", "info")

        auto_disc = self.app_auto_discover_var.get()
        min_mb = int(self.app_min_mb_var.get())

        def worker() -> None:
            try:
                start = time.perf_counter()

                def on_prog(step: int, total: int, msg: str) -> None:
                    self._ui_queue.put(
                        ("app_prog", (step, total, msg, time.perf_counter() - start))
                    )

                rep = scan_app_space_profiles(
                    auto_discover_appdata=auto_disc,
                    auto_discover_min_mb=min_mb,
                    cancel_event=self._cancel_event,
                    progress_callback=on_prog,
                )
                self._ui_queue.put(("app_scan_done", rep))
            except Exception as exc:
                self._ui_queue.put(("error", (1, f"应用定向扫描失败: {exc}")))

        self._worker_thread = threading.Thread(target=worker, daemon=True)
        self._worker_thread.start()

    def _render_app_tree(self) -> None:
        self.app_tree.delete(*self.app_tree.get_children())
        self.app_seg_by_iid.clear()
        if not self.app_report:
            return

        seq = 0
        for app in self.app_report.apps:
            seq += 1
            p_iid = f"app_{seq}"
            summary_desc = (
                f"分类: {app.category} | L3 安全: {format_size(app.l3_bytes)} | "
                f"L2 确认: {format_size(app.l2_bytes)} | 保护: {format_size(app.protected_bytes)}"
            )
            self.app_tree.insert(
                "",
                tk.END,
                iid=p_iid,
                text=_tk_safe(app.app_name),
                open=(app.l3_bytes > 0 or app.l2_bytes > 0),
                tags=("app_parent",),
                values=(
                    "-",
                    f"{len(app.segments)} 环节",
                    format_size(app.total_bytes),
                    f"{app.file_count:,}",
                    _tk_safe(summary_desc),
                ),
            )
            for seg in app.segments:
                seq += 1
                s_iid = f"seg_{seq}"
                self.app_seg_by_iid[s_iid] = seg
                if seg.is_cleanable:
                    chk = self.app_seg_checked.get(seg.unique_key, False)
                    chk_txt = "[✓]" if chk else "[ ]"
                else:
                    chk_txt = "受保护"
                first_path = seg.resolved_paths[0] if seg.resolved_paths else ""
                desc_txt = f"{seg.description} ({first_path})"
                self.app_tree.insert(
                    p_iid,
                    tk.END,
                    iid=s_iid,
                    text=_tk_safe(seg.segment_name),
                    tags=(f"lvl_{seg.level.code}",),
                    values=(
                        chk_txt,
                        seg.level.label,
                        format_size(seg.total_bytes),
                        f"{seg.file_count:,}",
                        _tk_safe(desc_txt),
                    ),
                )

    def _toggle_app_segment_checked(self, _event: tk.Event) -> None:
        sel = self.app_tree.selection()
        if not sel:
            return
        iid = sel[0]
        seg = self.app_seg_by_iid.get(iid)
        if seg is None or not seg.is_cleanable:
            return
        new_val = not self.app_seg_checked.get(seg.unique_key, False)
        self.app_seg_checked[seg.unique_key] = new_val
        vals = list(self.app_tree.item(iid, "values"))
        vals[0] = "[✓]" if new_val else "[ ]"
        self.app_tree.item(iid, values=vals)

    def _bulk_select_app_segments(self, mode: str) -> None:
        for iid, seg in self.app_seg_by_iid.items():
            if not seg.is_cleanable:
                continue
            checked = mode == "L3" and seg.level == SecurityLevel.L3_SAFE_JUNK
            self.app_seg_checked[seg.unique_key] = checked
            vals = list(self.app_tree.item(iid, "values"))
            vals[0] = "[✓]" if checked else "[ ]"
            self.app_tree.item(iid, values=vals)

    def _on_app_right_click(self, event: tk.Event) -> None:
        iid = self.app_tree.identify_row(event.y)
        if iid and iid in self.app_seg_by_iid:
            self.app_tree.selection_set(iid)
            self.app_menu.tk_popup(event.x_root, event.y_root)

    def _reveal_selected_app_segment(self) -> None:
        sel = self.app_tree.selection()
        if not sel:
            return
        seg = self.app_seg_by_iid.get(sel[0])
        if seg and seg.resolved_paths:
            reveal_in_explorer(seg.resolved_paths[0])

    def _send_app_segments_to_stage2(self) -> None:
        chosen = [
            seg
            for seg in self.app_seg_by_iid.values()
            if seg.is_cleanable and self.app_seg_checked.get(seg.unique_key, False)
        ]
        if not chosen:
            messagebox.showinfo("提示", "请先扫描并勾选至少一个 L3 或 L2 应用占用环节。")
            return

        has_l2 = any(seg.level == SecurityLevel.L2_REVIEW for seg in chosen)
        self._cancel_event.clear()
        self._toggle_live_feed(True)
        self._set_busy(
            True,
            mode="indeterminate",
            bar_color=PRIMARY,
            phase_text=f"正在定向枚举 {len(chosen)} 个勾选环节的文件...",
        )
        self._append_feed(
            f"开始定向收集 {len(chosen)} 个应用环节的文件（共预估 {format_size(sum(s.total_bytes for s in chosen))}）",
            "info",
        )

        def worker() -> None:
            try:
                items = collect_files_for_segments(chosen, cancel_event=self._cancel_event)
                self._ui_queue.put(("app_collect_done", (items, has_l2)))
            except Exception as exc:
                self._ui_queue.put(("error", (2, f"定向枚举环节文件失败: {exc}")))

        self._worker_thread = threading.Thread(target=worker, daemon=True)
        self._worker_thread.start()

    # ================= 1. 全盘 / Searcher 索引初筛 =================
    def _build_stage1_tab(self) -> None:
        card = tk.Frame(
            self.tab_stage1, bg=BG_CARD, highlightbackground=BORDER_CARD, highlightthickness=1
        )
        card.pack(fill=tk.X, padx=6, pady=6)

        row1 = tk.Frame(card, bg=BG_CARD)
        row1.pack(fill=tk.X, padx=12, pady=(8, 4))

        self.source_mode_var = tk.StringVar(value="db")
        tk.Radiobutton(
            row1,
            text="读取 Yanis's Searcher 索引库 (file_index.db)",
            variable=self.source_mode_var,
            value="db",
            bg=BG_CARD,
            font=FONT_BODY,
        ).pack(side=tk.LEFT)
        tk.Radiobutton(
            row1,
            text="实时扫描指定目录",
            variable=self.source_mode_var,
            value="dir",
            bg=BG_CARD,
            font=FONT_BODY,
        ).pack(side=tk.LEFT, padx=(16, 0))

        self.use_history_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            row1,
            text="联动 Searcher 搜索历史保护高频工作区",
            variable=self.use_history_var,
            bg=BG_CARD,
            font=FONT_BODY,
            fg=PRIMARY,
        ).pack(side=tk.RIGHT)

        row2 = tk.Frame(card, bg=BG_CARD)
        row2.pack(fill=tk.X, padx=12, pady=3)
        tk.Label(row2, text="目标路径:", bg=BG_CARD, font=FONT_BODY).pack(side=tk.LEFT)
        default_db = self.user_cfg.searcher_db_path or detect_default_searcher_db()
        self.source_path_var = tk.StringVar(value=default_db)
        ttk.Entry(row2, textvariable=self.source_path_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=8
        )
        ttk.Button(
            row2, text="浏览...", style="Secondary.TButton", command=self._browse_source
        ).pack(side=tk.LEFT)

        row3 = tk.Frame(card, bg=BG_CARD)
        row3.pack(fill=tk.X, padx=12, pady=(3, 8))
        tk.Label(row3, text="路径前缀过滤(可选，如 C:\\):", bg=BG_CARD, font=FONT_BODY).pack(
            side=tk.LEFT
        )
        self.prefix_filter_var = tk.StringVar(value="")
        ttk.Entry(row3, textvariable=self.prefix_filter_var, width=32).pack(
            side=tk.LEFT, padx=8
        )
        self.btn_start_s1 = ttk.Button(
            row3,
            text="开始全盘/索引初筛分类",
            style="Primary.TButton",
            command=self._start_stage1,
        )
        self.btn_start_s1.pack(side=tk.RIGHT)

        stats_row = tk.Frame(self.tab_stage1, bg=BG_APP)
        stats_row.pack(fill=tk.X, padx=6, pady=3)
        self.level_card_labels: dict[str, tk.Label] = {}
        card_defs = [
            ("L0", "L0 绝对保护", COLOR_L0, "#EFF6FF"),
            ("L1", "L1 重要文件（默认保护）", COLOR_L1, "#F0F9FF"),
            ("L2", "L2 需人工确认", COLOR_L2, "#FFFBEB"),
            ("L3", "L3 可安全清理候选", COLOR_L3, "#ECFDF5"),
        ]
        for code, title, fg_c, bg_c in card_defs:
            box = tk.Frame(
                stats_row,
                bg=bg_c,
                highlightbackground=BORDER_CARD,
                highlightthickness=1,
                cursor="hand2",
            )
            box.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=3)
            t_lbl = tk.Label(box, text=title, font=FONT_TITLE, fg=fg_c, bg=bg_c, cursor="hand2")
            t_lbl.pack(anchor="w", padx=10, pady=(5, 1))
            v_lbl = tk.Label(
                box, text="0 个文件 | 0 B", font=FONT_BODY, fg=TEXT_TITLE, bg=bg_c, cursor="hand2"
            )
            v_lbl.pack(anchor="w", padx=10, pady=(0, 5))
            for w in (box, t_lbl, v_lbl):
                w.bind("<Button-1>", lambda _e, c=code: self._select_s1_level(c))
            self.level_card_labels[code] = v_lbl

        filter_bar = tk.Frame(self.tab_stage1, bg=BG_APP)
        filter_bar.pack(fill=tk.X, padx=6, pady=3)
        tk.Label(filter_bar, text="查看等级:", bg=BG_APP, font=FONT_BODY).pack(side=tk.LEFT)
        self.s1_filter_level = tk.StringVar(value="L3")
        for opt in ("L3", "L2", "L1", "L0", "ALL"):
            tk.Radiobutton(
                filter_bar,
                text=opt,
                variable=self.s1_filter_level,
                value=opt,
                bg=BG_APP,
                font=FONT_BODY,
                command=self._render_stage1_tree,
            ).pack(side=tk.LEFT, padx=4)

        tk.Label(filter_bar, text="关键词:", bg=BG_APP, font=FONT_BODY).pack(
            side=tk.LEFT, padx=(12, 4)
        )
        self.s1_search_var = tk.StringVar()
        self.s1_search_var.trace_add("write", lambda *_: self._render_stage1_tree())
        ttk.Entry(filter_bar, textvariable=self.s1_search_var, width=24).pack(side=tk.LEFT)

        ttk.Button(
            filter_bar,
            text="进入阶段 2：实时复查候选 ->",
            style="Primary.TButton",
            command=self._goto_stage2,
        ).pack(side=tk.RIGHT)

        tree_wrap = tk.Frame(self.tab_stage1, bg=BG_CARD)
        tree_wrap.pack(fill=tk.BOTH, expand=True, padx=6, pady=(2, 6))
        cols = ("level", "score", "size", "category", "reason", "path")
        self.s1_tree = ttk.Treeview(tree_wrap, columns=cols, show="headings")
        headers = {
            "level": ("等级", 54, "center"),
            "score": ("重要分", 60, "center"),
            "size": ("体积", 92, "e"),
            "category": ("分类标签", 155, "w"),
            "reason": ("判定理由", 240, "w"),
            "path": ("完整路径", 470, "w"),
        }
        for c, (text, width, anchor) in headers.items():
            self.s1_tree.heading(c, text=text)
            self.s1_tree.column(c, width=width, anchor=anchor)

        ysb = ttk.Scrollbar(tree_wrap, orient=tk.VERTICAL, command=self.s1_tree.yview)
        self.s1_tree.configure(yscrollcommand=ysb.set)
        self.s1_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        ysb.pack(side=tk.RIGHT, fill=tk.Y)

        self.s1_menu = tk.Menu(self, tearoff=0)
        self.s1_menu.add_command(label="在资源管理器中定位", command=self._s1_reveal_selected)
        self.s1_menu.add_command(
            label="将所在目录加入 L0 永久保护白名单",
            command=self._s1_whitelist_selected_dir,
        )
        self.s1_tree.bind("<Button-3>", self._on_s1_right_click)

    # ================= 2. 实时复查分类 =================
    def _build_stage2_tab(self) -> None:
        top = tk.Frame(
            self.tab_stage2, bg=BG_CARD, highlightbackground=BORDER_CARD, highlightthickness=1
        )
        top.pack(fill=tk.X, padx=6, pady=6)

        r1 = tk.Frame(top, bg=BG_CARD)
        r1.pack(fill=tk.X, padx=12, pady=8)

        self.s2_include_l2 = tk.BooleanVar(value=False)
        tk.Checkbutton(
            r1,
            text="同时复查 L2 需人工确认项（含应用媒体缓存/断链/旧预读/构建产物）",
            variable=self.s2_include_l2,
            bg=BG_CARD,
            font=FONT_BODY,
        ).pack(side=tk.LEFT)

        tk.Label(r1, text="冷却保护期(小时):", bg=BG_CARD, font=FONT_BODY).pack(
            side=tk.LEFT, padx=(16, 4)
        )
        self.s2_cooldown_var = tk.IntVar(value=self.user_cfg.cooldown_hours)
        ttk.Spinbox(r1, from_=0, to=720, textvariable=self.s2_cooldown_var, width=6).pack(
            side=tk.LEFT
        )

        self.btn_run_s2 = ttk.Button(
            r1,
            text="开始阶段 2 实时磁盘复查",
            style="Primary.TButton",
            command=self._start_stage2,
        )
        self.btn_run_s2.pack(side=tk.RIGHT)

        self.s2_summary_var = tk.StringVar(
            value="等待执行阶段 2 实时复查（逐项核验：存在性、冷却期、NTFS 属性/云占位、进程锁与项目上下文）。"
        )
        tk.Label(
            top,
            textvariable=self.s2_summary_var,
            font=FONT_BODY,
            fg=TEXT_MUTED,
            bg=BG_CARD,
            anchor="w",
        ).pack(fill=tk.X, padx=12, pady=(0, 8))

        tree_wrap = tk.Frame(self.tab_stage2, bg=BG_CARD)
        tree_wrap.pack(fill=tk.BOTH, expand=True, padx=6, pady=3)
        cols = ("checked", "status", "levels", "size", "mtime", "detail", "path")
        self.s2_tree = ttk.Treeview(tree_wrap, columns=cols, show="headings")
        headers = {
            "checked": ("移入?", 56, "center"),
            "status": ("复查结论", 76, "center"),
            "levels": ("等级变化", 80, "center"),
            "size": ("实时体积", 88, "e"),
            "mtime": ("最后修改时间", 142, "center"),
            "detail": ("复查说明 / 拦截原因", 280, "w"),
            "path": ("文件路径", 390, "w"),
        }
        for c, (text, width, anchor) in headers.items():
            self.s2_tree.heading(c, text=text)
            self.s2_tree.column(c, width=width, anchor=anchor)

        self.s2_tree.tag_configure("approved", foreground="#065F46")
        self.s2_tree.tag_configure("blocked", foreground="#92400E")

        ysb = ttk.Scrollbar(tree_wrap, orient=tk.VERTICAL, command=self.s2_tree.yview)
        self.s2_tree.configure(yscrollcommand=ysb.set)
        self.s2_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        ysb.pack(side=tk.RIGHT, fill=tk.Y)
        self.s2_tree.bind("<Double-1>", self._toggle_s2_checked)

        bottom = tk.Frame(self.tab_stage2, bg=BG_APP)
        bottom.pack(fill=tk.X, padx=6, pady=(4, 6))
        tk.Label(
            bottom,
            text="提示：双击“放行”行可手动取消/重新勾选；所有操作仅移入回收站，绝不永久删除。",
            font=FONT_MUTED,
            fg=TEXT_MUTED,
            bg=BG_APP,
        ).pack(side=tk.LEFT)

        ttk.Button(
            bottom,
            text="执行阶段 3：安全移入回收站 ->",
            style="Primary.TButton",
            command=lambda: self._start_stage3(dry_run=False),
        ).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(
            bottom,
            text="演练测试 (Dry-Run)",
            style="Secondary.TButton",
            command=lambda: self._start_stage3(dry_run=True),
        ).pack(side=tk.RIGHT)

    # ================= 3 & 4. 回收站与后置安全性检测 =================
    def _build_stage34_tab(self) -> None:
        top = tk.Frame(
            self.tab_stage34, bg=BG_CARD, highlightbackground=BORDER_CARD, highlightthickness=1
        )
        top.pack(fill=tk.X, padx=6, pady=6)

        self.s3_summary_var = tk.StringVar(value="尚未执行清理批次。")
        tk.Label(
            top,
            textvariable=self.s3_summary_var,
            font=FONT_TITLE,
            fg=TEXT_TITLE,
            bg=BG_CARD,
            anchor="w",
        ).pack(fill=tk.X, padx=12, pady=(8, 4))

        btn_bar = tk.Frame(top, bg=BG_CARD)
        btn_bar.pack(fill=tk.X, padx=12, pady=(2, 8))
        ttk.Button(
            btn_bar,
            text="重新执行阶段 4 安全性检测",
            style="Primary.TButton",
            command=self._run_stage4_manual,
        ).pack(side=tk.LEFT)
        ttk.Button(
            btn_bar,
            text="打开 Windows 回收站（检查/还原）",
            style="Secondary.TButton",
            command=lambda: self._notify_action(open_recycle_bin()),
        ).pack(side=tk.LEFT, padx=8)
        ttk.Button(
            btn_bar,
            text="打开清理审计日志目录",
            style="Secondary.TButton",
            command=self._open_audit_folder,
        ).pack(side=tk.LEFT)

        self.s4_lights_frame = tk.Frame(self.tab_stage34, bg=BG_APP)
        self.s4_lights_frame.pack(fill=tk.X, padx=6, pady=(0, 4))
        self._s4_light_labels: dict[str, tuple[tk.Frame, tk.Label, tk.Label]] = {}
        check_defs = [
            ("recycle_landing", "回收站落地"),
            ("system_smoke", "系统完整性"),
            ("shortcut_integrity", "快捷方式断链"),
            ("workspace_integrity", "工作区/Git 健康"),
            ("windows_event_log", "事件日志抽查"),
        ]
        for cid, title in check_defs:
            box = tk.Frame(
                self.s4_lights_frame,
                bg=BG_CARD,
                highlightbackground=BORDER_CARD,
                highlightthickness=1,
            )
            box.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=3)
            lt = tk.Label(box, text=title, font=FONT_MUTED, fg=TEXT_MUTED, bg=BG_CARD)
            lt.pack(anchor="w", padx=8, pady=(4, 0))
            ls = tk.Label(box, text="待检测", font=FONT_TITLE, fg=TEXT_BODY, bg=BG_CARD)
            ls.pack(anchor="w", padx=8, pady=(0, 4))
            self._s4_light_labels[cid] = (box, lt, ls)

        report_card = tk.Frame(
            self.tab_stage34, bg=BG_CARD, highlightbackground=BORDER_CARD, highlightthickness=1
        )
        report_card.pack(fill=tk.BOTH, expand=True, padx=6, pady=(2, 6))

        self.s4_text = tk.Text(
            report_card,
            font=FONT_MONO,
            bg=BG_SUBTLE,
            fg=TEXT_TITLE,
            relief="flat",
            wrap=tk.WORD,
            padx=10,
            pady=8,
            state=tk.DISABLED,
        )
        self.s4_text.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

    # ================= 专项优化：无损 SQLite 瘦身 + 断链/旧预读 =================
    def _build_special_tab(self) -> None:
        paned = ttk.PanedWindow(self.tab_special, orient=tk.VERTICAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

        sql_card = tk.Frame(
            paned, bg=BG_CARD, highlightbackground=BORDER_CARD, highlightthickness=1
        )
        paned.add(sql_card, weight=1)

        s_bar = tk.Frame(sql_card, bg=BG_CARD)
        s_bar.pack(fill=tk.X, padx=10, pady=(8, 4))
        tk.Label(
            s_bar,
            text="A. 无损 SQLite 数据库瘦身（自动备份 -> WAL 截断 + VACUUM -> 完整性校验，失败自动回滚）",
            font=FONT_TITLE,
            fg=PRIMARY,
            bg=BG_CARD,
        ).pack(side=tk.LEFT)

        s_ctrl = tk.Frame(sql_card, bg=BG_CARD)
        s_ctrl.pack(fill=tk.X, padx=10, pady=(0, 6))
        self.btn_scan_sql = ttk.Button(
            s_ctrl,
            text="扫描浏览器与 Searcher 库",
            style="Primary.TButton",
            command=lambda: self._start_sqlite_scan(custom_dir=None),
        )
        self.btn_scan_sql.pack(side=tk.LEFT)
        ttk.Button(
            s_ctrl,
            text="扫描自定义目录...",
            style="Secondary.TButton",
            command=self._browse_and_scan_sqlite,
        ).pack(side=tk.LEFT, padx=6)

        ttk.Button(
            s_ctrl,
            text="备份并执行 VACUUM 瘦身",
            style="Primary.TButton",
            command=lambda: self._start_sqlite_vacuum(dry_run=False),
        ).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(
            s_ctrl,
            text="瘦身演练 (Dry-Run)",
            style="Secondary.TButton",
            command=lambda: self._start_sqlite_vacuum(dry_run=True),
        ).pack(side=tk.RIGHT)

        sql_wrap = tk.Frame(sql_card, bg=BG_CARD)
        sql_wrap.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 8))
        s_cols = ("chk", "app", "name", "size", "reclaim", "state", "path")
        self.sql_tree = ttk.Treeview(sql_wrap, columns=s_cols, show="headings", height=6)
        s_headers = {
            "chk": ("瘦身?", 52, "center"),
            "app": ("来源应用", 130, "w"),
            "name": ("数据库名", 145, "w"),
            "size": ("当前体积", 88, "e"),
            "reclaim": ("预计可回收", 95, "e"),
            "state": ("占用状态", 130, "center"),
            "path": ("完整路径", 420, "w"),
        }
        for c, (text, width, anchor) in s_headers.items():
            self.sql_tree.heading(c, text=text)
            self.sql_tree.column(c, width=width, anchor=anchor)
        s_ysb = ttk.Scrollbar(sql_wrap, orient=tk.VERTICAL, command=self.sql_tree.yview)
        self.sql_tree.configure(yscrollcommand=s_ysb.set)
        self.sql_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        s_ysb.pack(side=tk.RIGHT, fill=tk.Y)
        self.sql_tree.bind("<Double-1>", self._toggle_sql_checked)

        spc_card = tk.Frame(
            paned, bg=BG_CARD, highlightbackground=BORDER_CARD, highlightthickness=1
        )
        paned.add(spc_card, weight=1)

        p_bar = tk.Frame(spc_card, bg=BG_CARD)
        p_bar.pack(fill=tk.X, padx=10, pady=(8, 4))
        tk.Label(
            p_bar,
            text="B. 无效快捷方式 (.lnk) 与长期未用 Prefetch 专项复查（自动排除 UWP 与离线盘符）",
            font=FONT_TITLE,
            fg=PRIMARY,
            bg=BG_CARD,
        ).pack(side=tk.LEFT)

        p_ctrl = tk.Frame(spc_card, bg=BG_CARD)
        p_ctrl.pack(fill=tk.X, padx=10, pady=(0, 6))
        tk.Label(p_ctrl, text="Prefetch 未活跃天数阈值:", bg=BG_CARD, font=FONT_BODY).pack(
            side=tk.LEFT
        )
        self.prefetch_days_var = tk.IntVar(value=180)
        ttk.Spinbox(
            p_ctrl, from_=30, to=1095, textvariable=self.prefetch_days_var, width=6
        ).pack(side=tk.LEFT, padx=(6, 12))

        self.btn_scan_special = ttk.Button(
            p_ctrl,
            text="一键扫描断链与旧预读",
            style="Primary.TButton",
            command=self._start_special_scan,
        )
        self.btn_scan_special.pack(side=tk.LEFT)

        ttk.Button(
            p_ctrl,
            text="将勾选项送入阶段 2 复查清理 ->",
            style="Primary.TButton",
            command=self._send_special_to_stage2,
        ).pack(side=tk.RIGHT)

        self.special_summary_var = tk.StringVar(
            value="点击「一键扫描断链与旧预读」检查桌面/开始菜单断链与超过 180 天未使用的 Prefetch 文件。"
        )
        tk.Label(
            spc_card,
            textvariable=self.special_summary_var,
            font=FONT_MUTED,
            fg=TEXT_MUTED,
            bg=BG_CARD,
            anchor="w",
        ).pack(fill=tk.X, padx=10, pady=(0, 4))

        spc_wrap = tk.Frame(spc_card, bg=BG_CARD)
        spc_wrap.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 8))
        p_cols = ("chk", "kind", "name", "size", "detail", "path")
        self.special_tree = ttk.Treeview(spc_wrap, columns=p_cols, show="headings", height=6)
        p_headers = {
            "chk": ("选定?", 52, "center"),
            "kind": ("类型", 115, "center"),
            "name": ("名称 / 程序", 170, "w"),
            "size": ("体积", 80, "e"),
            "detail": ("判定详情", 310, "w"),
            "path": ("文件路径", 360, "w"),
        }
        for c, (text, width, anchor) in p_headers.items():
            self.special_tree.heading(c, text=text)
            self.special_tree.column(c, width=width, anchor=anchor)
        p_ysb = ttk.Scrollbar(spc_wrap, orient=tk.VERTICAL, command=self.special_tree.yview)
        self.special_tree.configure(yscrollcommand=p_ysb.set)
        self.special_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        p_ysb.pack(side=tk.RIGHT, fill=tk.Y)
        self.special_tree.bind("<Double-1>", self._toggle_special_checked)

    # ================= Windows 自带磁盘清理协同 =================
    def _build_win_cleanup_tab(self) -> None:
        info = tk.Frame(
            self.tab_win, bg=BG_CARD, highlightbackground=BORDER_CARD, highlightthickness=1
        )
        info.pack(fill=tk.X, padx=6, pady=6)
        tk.Label(
            info,
            text="Windows 自带磁盘清理（cleanmgr.exe）与存储感知协同",
            font=FONT_TITLE,
            fg=PRIMARY,
            bg=BG_CARD,
            anchor="w",
        ).pack(fill=tk.X, padx=12, pady=(8, 3))
        tk.Label(
            info,
            text=(
                "系统组件级深度清理（Windows Update 旧版本、WinSxS、传递优化文件、以前的 Windows 安装等）"
                "交由微软官方 cleanmgr.exe 执行最为安全可靠。"
            ),
            font=FONT_BODY,
            fg=TEXT_MUTED,
            bg=BG_CARD,
            anchor="w",
            wraplength=980,
            justify=tk.LEFT,
        ).pack(fill=tk.X, padx=12, pady=(0, 8))

        ctrl = tk.Frame(
            self.tab_win, bg=BG_CARD, highlightbackground=BORDER_CARD, highlightthickness=1
        )
        ctrl.pack(fill=tk.X, padx=6, pady=4)
        row = tk.Frame(ctrl, bg=BG_CARD)
        row.pack(fill=tk.X, padx=12, pady=8)

        tk.Label(row, text="选择目标盘符:", bg=BG_CARD, font=FONT_BODY).pack(side=tk.LEFT)
        self.win_drive_var = tk.StringVar(value="C:")
        self.win_drive_combo = ttk.Combobox(
            row, textvariable=self.win_drive_var, width=8, state="readonly"
        )
        self.win_drive_combo.pack(side=tk.LEFT, padx=8)

        ttk.Button(
            row,
            text="启动磁盘清理 (cleanmgr /d)",
            style="Primary.TButton",
            command=lambda: self._notify_action(
                launch_cleanmgr_drive(self.win_drive_var.get())
            ),
        ).pack(side=tk.LEFT, padx=4)
        ttk.Button(
            row,
            text="配置高级清理预设 (/sageset:64)",
            style="Secondary.TButton",
            command=lambda: self._notify_action(launch_cleanmgr_sageset(64)),
        ).pack(side=tk.LEFT, padx=4)
        ttk.Button(
            row,
            text="执行高级预设 (/sagerun:64)",
            style="Secondary.TButton",
            command=lambda: self._notify_action(launch_cleanmgr_sagerun(64)),
        ).pack(side=tk.LEFT, padx=4)
        ttk.Button(
            row,
            text="打开系统存储感知",
            style="Secondary.TButton",
            command=lambda: self._notify_action(open_windows_storage_sense()),
        ).pack(side=tk.RIGHT)

        self.win_info_text = tk.Text(
            self.tab_win,
            font=FONT_MONO,
            bg=BG_CARD,
            fg=TEXT_TITLE,
            relief="solid",
            borderwidth=1,
            padx=12,
            pady=10,
        )
        self.win_info_text.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

    # ================= 通用任务控制 =================
    def _browse_source(self) -> None:
        if self.source_mode_var.get() == "db":
            path = filedialog.askopenfilename(
                title="选择 Yanis's Searcher 索引库",
                filetypes=[("SQLite 数据库", "*.db"), ("所有文件", "*.*")],
            )
        else:
            path = filedialog.askdirectory(title="选择要扫描分类的目录")
        if path:
            self.source_path_var.set(path)

    def _cancel_task(self) -> None:
        self._cancel_event.set()
        self.dash_phase_var.set("正在停止当前任务...")
        self._append_feed("用户请求停止当前任务...", "warn")

    def _set_busy(
        self,
        busy: bool,
        *,
        mode: str = "determinate",
        bar_color: str = PRIMARY,
        phase_text: str | None = None,
    ) -> None:
        self._is_busy = busy
        state = tk.DISABLED if busy else tk.NORMAL
        for btn in (
            self.btn_scan_apps,
            self.btn_start_s1,
            self.btn_run_s2,
            self.btn_scan_sql,
            self.btn_scan_special,
        ):
            btn.configure(state=state)
        self.btn_global_stop.configure(state=tk.NORMAL if busy else tk.DISABLED)
        self._bar_mode = mode
        self._bar_color = bar_color
        if busy and mode == "determinate":
            self._bar_percent = 0.0
        if phase_text:
            self.dash_phase_var.set(_tk_safe(phase_text))
        self._draw_visual_progress_bar()

    def _select_s1_level(self, code: str) -> None:
        self.s1_filter_level.set(code)
        self._render_stage1_tree()

    # ================= 阶段 1 执行 =================
    def _start_stage1(self) -> None:
        src = self.source_path_var.get().strip()
        mode = self.source_mode_var.get()
        if not src:
            messagebox.showwarning("提示", "请先选择索引库或目录路径。")
            return
        if mode == "db" and not Path(src).is_file():
            messagebox.showerror("找不到文件", f"索引库不存在:\n{src}")
            return
        if mode == "dir" and not Path(src).is_dir():
            messagebox.showerror("找不到目录", f"目录不存在:\n{src}")
            return

        if mode == "db":
            self.user_cfg.searcher_db_path = src
            self._safe_save_config()

        self._cancel_event.clear()
        self._set_stage_pill(1, "running", "全盘分类中...")
        self._set_stage_pill(2, "pending", "待执行")
        self._set_stage_pill(3, "pending", "待执行")
        self._set_stage_pill(4, "pending", "待执行")
        self._set_busy(
            True,
            mode="indeterminate",
            bar_color=PRIMARY,
            phase_text="阶段 1 · 正在高速执行四级初筛分类...",
        )
        self.kpi_title_var.set("预计可安全清理 (L3)")
        self._append_feed(f"启动阶段 1 初筛分类 | 数据源: {src}", "info")

        prefix = self.prefix_filter_var.get().strip() or None
        use_hist = self.use_history_var.get()

        def worker() -> None:
            try:
                signals = self.history_signals if use_hist else SearchHistorySignals()
                classifier = FileClassifier(
                    extra_whitelist=self.user_cfg.whitelist_paths,
                    history_signals=signals,
                    large_file_review_mb=self.user_cfg.large_file_review_mb,
                )
                if mode == "db":
                    records = iter_records_from_searcher_db(
                        src,
                        classifier=classifier,
                        path_filter_prefix=prefix,
                        cancel_event=self._cancel_event,
                    )
                    label = f"Searcher DB: {src}"
                else:
                    records = iter_records_from_directories(
                        [src],
                        classifier=classifier,
                        cancel_event=self._cancel_event,
                    )
                    label = f"实时目录: {src}"

                def on_prog(cnt: int, summ: ClassificationSummary) -> None:
                    self._ui_queue.put(
                        (
                            "s1_prog",
                            (
                                cnt,
                                dict(summ.level_counts),
                                dict(summ.level_bytes),
                                summ.elapsed_seconds,
                            ),
                        )
                    )

                summary, items = run_classification(
                    records,
                    classifier,
                    source_label=label,
                    keep_levels=None,
                    max_items_per_level=MAX_GUI_DISPLAY_ITEMS,
                    cancel_event=self._cancel_event,
                    progress_callback=on_prog,
                )
                items.sort(key=lambda x: (x.level, -x.size_bytes))
                self._ui_queue.put(("stage1_done", (summary, items)))
            except Exception as exc:
                _write_crash_log("Stage 1 Worker Error", traceback.format_exc())
                self._ui_queue.put(("error", (1, f"阶段 1 分类失败: {exc}")))

        self._worker_thread = threading.Thread(target=worker, daemon=True)
        self._worker_thread.start()

    def _render_stage1_tree(self) -> None:
        self.s1_tree.delete(*self.s1_tree.get_children())
        want_lvl = self.s1_filter_level.get()
        kw = self.s1_search_var.get().strip().lower()

        shown = 0
        for item in self.stage1_items:
            if want_lvl != "ALL" and item.level.code != want_lvl:
                continue
            if kw and kw not in item.full_path.lower() and kw not in item.reason.lower():
                continue
            self.s1_tree.insert(
                "",
                tk.END,
                values=(
                    item.level.code,
                    item.importance_score,
                    format_size(item.size_bytes),
                    _tk_safe(item.category),
                    _tk_safe(item.reason),
                    _tk_safe(item.full_path),
                ),
            )
            shown += 1
            if shown >= 2000:
                break

    def _on_s1_right_click(self, event: tk.Event) -> None:
        iid = self.s1_tree.identify_row(event.y)
        if iid:
            self.s1_tree.selection_set(iid)
            self.s1_menu.tk_popup(event.x_root, event.y_root)

    def _s1_reveal_selected(self) -> None:
        sel = self.s1_tree.selection()
        if not sel:
            return
        vals = self.s1_tree.item(sel[0], "values")
        if vals and len(vals) >= 6:
            reveal_in_explorer(str(vals[5]))

    def _s1_whitelist_selected_dir(self) -> None:
        sel = self.s1_tree.selection()
        if not sel:
            return
        vals = self.s1_tree.item(sel[0], "values")
        if not vals or len(vals) < 6:
            return
        parent_dir = str(Path(str(vals[5])).parent)
        if parent_dir not in self.user_cfg.whitelist_paths:
            self.user_cfg.whitelist_paths.append(parent_dir)
            self._safe_save_config()
            self._append_feed(f"已将目录加入 L0 永久保护白名单: {parent_dir}", "ok")
            messagebox.showinfo(
                "已加入白名单",
                f"已将目录加入 L0 绝对保护白名单：\n{parent_dir}\n\n下次分类或进入阶段 2 复查时将自动拦截该目录。",
            )

    def _goto_stage2(self) -> None:
        if not self.stage1_items:
            messagebox.showinfo("提示", "请先在「应用定向清理」或「全盘/索引初筛」生成候选。")
            return
        self.notebook.select(self.tab_stage2)

    # ================= 阶段 2 执行 =================
    def _start_stage2(self) -> None:
        if not self.stage1_items:
            messagebox.showinfo("提示", "请先选择应用定向环节或执行初筛分类。")
            return

        include_l2 = self.s2_include_l2.get()
        target_levels = (
            {SecurityLevel.L3_SAFE_JUNK, SecurityLevel.L2_REVIEW}
            if include_l2
            else {SecurityLevel.L3_SAFE_JUNK}
        )
        candidates = [it for it in self.stage1_items if it.level in target_levels]
        if not candidates:
            messagebox.showinfo("提示", "当前没有符合条件的待复查候选文件。")
            return

        cooldown = int(self.s2_cooldown_var.get())
        self.user_cfg.cooldown_hours = cooldown
        self._safe_save_config()

        self._cancel_event.clear()
        self._toggle_live_feed(True)
        self._set_stage_pill(2, "running", "复查中...")
        self._set_busy(
            True,
            mode="determinate",
            bar_color=PRIMARY,
            phase_text=f"阶段 2 · 正在对 {len(candidates):,} 个候选执行实时磁盘安全复查...",
        )
        self.kpi_title_var.set("阶段 2 复查已放行")
        self._append_feed(
            f"开始阶段 2 实时复查（候选 {len(candidates):,} 项，冷却期 {cooldown}h，包含 L2={include_l2}）",
            "info",
        )

        def worker() -> None:
            try:
                reviewer = FileReviewer(
                    cooldown_hours=cooldown,
                    whitelist_paths=self.user_cfg.whitelist_paths,
                    allow_l2=include_l2,
                    check_file_lock=True,
                )
                start = time.perf_counter()
                report = ReviewReport()
                total = len(candidates)

                for idx, item in enumerate(candidates, start=1):
                    if self._cancel_event.is_set():
                        break
                    dec = reviewer.review_one(item)
                    report.decisions.append(dec)
                    report.total_reviewed += 1
                    eff_size = (
                        dec.live_size_bytes
                        if dec.live_size_bytes is not None
                        else item.size_bytes
                    )
                    if dec.approved_for_recycle:
                        report.approved_count += 1
                        report.approved_bytes += eff_size
                    else:
                        report.blocked_count += 1
                        report.blocked_bytes += eff_size
                        if dec.blocked_reason and "已不存在" in dec.blocked_reason:
                            report.missing_count += 1
                        if dec.final_level < dec.original_level:
                            report.upgraded_count += 1

                    if idx % 30 == 0 or idx == total or idx <= 6:
                        self._ui_queue.put(
                            (
                                "s2_prog",
                                (
                                    idx,
                                    total,
                                    item.full_path,
                                    report.approved_bytes,
                                    report.blocked_bytes,
                                    dec.approved_for_recycle,
                                    dec.blocked_reason,
                                    time.perf_counter() - start,
                                ),
                            )
                        )

                report.elapsed_seconds = time.perf_counter() - start
                self._ui_queue.put(("stage2_done", report))
            except Exception as exc:
                _write_crash_log("Stage 2 Worker Error", traceback.format_exc())
                self._ui_queue.put(("error", (2, f"阶段 2 复查失败: {exc}")))

        self._worker_thread = threading.Thread(target=worker, daemon=True)
        self._worker_thread.start()

    def _render_stage2_tree(self) -> None:
        self.s2_tree.delete(*self.s2_tree.get_children())
        self.stage2_iid_to_path.clear()
        if not self.stage2_report:
            return
        ordered = sorted(
            self.stage2_report.decisions,
            key=lambda d: (
                not d.approved_for_recycle,
                -(d.live_size_bytes or d.item.size_bytes),
            ),
        )
        for idx, dec in enumerate(ordered[:2500], start=1):
            fp = dec.item.full_path
            iid = f"s2_{idx}"
            self.stage2_iid_to_path[iid] = fp
            checked = self.stage2_checked.get(fp, False)
            chk_mark = "[✓]" if checked else ("[ ]" if dec.approved_for_recycle else "禁止")
            status_txt = "放行" if dec.approved_for_recycle else "已拦截"
            lvl_txt = (
                dec.original_level.code
                if dec.original_level == dec.final_level
                else f"{dec.original_level.code}->{dec.final_level.code}"
            )
            detail = (
                dec.blocked_reason
                if dec.blocked_reason
                else ("；".join(dec.warnings) if dec.warnings else "全部实时安全核验通过")
            )
            eff_size = (
                dec.live_size_bytes
                if dec.live_size_bytes is not None
                else dec.item.size_bytes
            )
            self.s2_tree.insert(
                "",
                tk.END,
                iid=iid,
                tags=("approved" if dec.approved_for_recycle else "blocked",),
                values=(
                    chk_mark,
                    status_txt,
                    lvl_txt,
                    format_size(eff_size),
                    dec.live_mtime_iso or "-",
                    _tk_safe(detail),
                    _tk_safe(fp),
                ),
            )

    def _toggle_s2_checked(self, _event: tk.Event) -> None:
        sel = self.s2_tree.selection()
        if not sel:
            return
        iid = sel[0]
        fp = self.stage2_iid_to_path.get(iid)
        if not fp or fp not in self.stage2_checked:
            return
        self.stage2_checked[fp] = not self.stage2_checked[fp]
        vals = list(self.s2_tree.item(iid, "values"))
        vals[0] = "[✓]" if self.stage2_checked[fp] else "[ ]"
        self.s2_tree.item(iid, values=vals)

    # ================= 阶段 3 & 4 执行 =================
    def _start_stage3(self, *, dry_run: bool) -> None:
        if not self.stage2_report:
            messagebox.showinfo("提示", "请先执行阶段 2 实时复查。")
            return
        selected_decisions = [
            d
            for d in self.stage2_report.decisions
            if d.approved_for_recycle and self.stage2_checked.get(d.item.full_path, False)
        ]
        if not selected_decisions:
            messagebox.showinfo("提示", "没有已放行且勾选的文件可供移入回收站。")
            return

        total_bytes = sum(
            d.live_size_bytes if d.live_size_bytes is not None else d.item.size_bytes
            for d in selected_decisions
        )
        if not dry_run:
            ok = messagebox.askyesno(
                "确认移入回收站",
                f"即将把 {len(selected_decisions):,} 个通过复查的文件（共 {format_size(total_bytes)}）"
                f"安全移入 Windows 回收站，并立即执行阶段 4 安全性检测。\n\n"
                f"所有文件均不会永久删除，可随时从回收站还原。是否继续？",
            )
            if not ok:
                return

        self._cancel_event.clear()
        self._toggle_live_feed(True)
        self._set_stage_pill(3, "running", "演练中..." if dry_run else "移入中...")
        self._set_stage_pill(4, "pending", "待检测")
        self._set_busy(
            True,
            mode="determinate",
            bar_color=SUCCESS,
            phase_text=(
                "阶段 3 · 演练模式 (Dry-Run) 模拟移入回收站..."
                if dry_run
                else "阶段 3 · 正在安全移入 Windows 回收站..."
            ),
        )
        self.kpi_title_var.set("演练拟释放空间" if dry_run else "已释放至回收站")
        self._append_feed(
            f"启动阶段 3（{'演练' if dry_run else '真实移入回收站'}），共 {len(selected_decisions):,} 项",
            "info",
        )

        def worker() -> None:
            try:
                start = time.perf_counter()
                executor = RecycleExecutor()

                def on_prog(done: int, total: int) -> None:
                    dec = selected_decisions[done - 1]
                    running_freed = sum(
                        d.live_size_bytes if d.live_size_bytes is not None else d.item.size_bytes
                        for d in selected_decisions[:done]
                    )
                    self._ui_queue.put(
                        (
                            "s3_prog",
                            (
                                done,
                                total,
                                dec.item.full_path,
                                running_freed,
                                dry_run,
                                time.perf_counter() - start,
                            ),
                        )
                    )

                batch = executor.execute(
                    selected_decisions,
                    dry_run=dry_run,
                    cancel_event=self._cancel_event,
                    progress_callback=on_prog,
                )
                self._ui_queue.put(("s4_begin", batch))
                safety = run_post_recycle_safety_check(
                    batch, history_signals=self.history_signals
                )
                self._ui_queue.put(("stage34_done", (batch, safety)))
            except Exception as exc:
                _write_crash_log("Stage 3/4 Worker Error", traceback.format_exc())
                self._ui_queue.put(("error", (3, f"执行清理/安全检测失败: {exc}")))

        self._worker_thread = threading.Thread(target=worker, daemon=True)
        self._worker_thread.start()

    def _run_stage4_manual(self) -> None:
        if self.stage3_batch is None:
            batches = list_audit_batches()
            if not batches:
                messagebox.showinfo("提示", "尚未找到任何清理审计批次记录。")
                return
            self.stage3_batch = load_audit_batch(batches[0])
        self._set_stage_pill(4, "running", "检测中...")
        safety = run_post_recycle_safety_check(
            self.stage3_batch, history_signals=self.history_signals
        )
        self.stage4_safety = safety
        self._render_stage34()

    def _render_stage34(self) -> None:
        if self.stage3_batch:
            b = self.stage3_batch
            mode = "演练模式 (Dry-Run)" if b.dry_run else "真实移入回收站"
            self.s3_summary_var.set(
                f"批次 {b.batch_id} [{mode}] | 成功: {b.recycled_count:,} 个 "
                f"({format_size(b.recycled_bytes)}) | 失败: {b.failed_count:,} 个"
            )

        status_style = {
            "PASS": (SUCCESS_SOFT, SUCCESS, "✓ 通过"),
            "WARN": (WARN_SOFT, WARN, "! 告警"),
            "FAIL": (DANGER_SOFT, DANGER, "X 异常"),
            "SKIP": (BG_SUBTLE, TEXT_MUTED, "- 跳过"),
        }

        lines: list[str] = []
        if self.stage4_safety:
            r = self.stage4_safety
            pill_state = (
                "done"
                if r.overall_status == "PASS"
                else ("warn" if r.overall_status == "WARN" else "error")
            )
            self._set_stage_pill(4, pill_state, f"结论: {r.overall_status}")

            lines.append(f"检测时间: {r.checked_at}")
            lines.append(f"批次编号: {r.batch_id}")
            lines.append(f"综合安全结论: [{r.overall_status}]")
            lines.append(f"处置建议: {r.recommendation}")
            lines.append("=" * 76)
            for item in r.checks:
                if item.check_id in self._s4_light_labels:
                    box, lt, ls = self._s4_light_labels[item.check_id]
                    bg, fg, txt = status_style.get(item.status, (BG_CARD, TEXT_BODY, item.status))
                    box.configure(bg=bg, highlightbackground=fg)
                    lt.configure(bg=bg)
                    ls.configure(bg=bg, fg=fg, text=txt)
                lines.append(f"\n[{item.status}] {item.title}")
                lines.append(f"  结论: {item.summary}")
                for d in item.details:
                    lines.append(f"  {_tk_safe(d)}")
            if self.stage3_batch and self.stage3_batch.audit_file:
                lines.append("\n" + "-" * 76)
                lines.append(f"完整审计清单文件: {self.stage3_batch.audit_file}")

        self.s4_text.configure(state=tk.NORMAL)
        self.s4_text.delete("1.0", tk.END)
        self.s4_text.insert("1.0", _tk_safe("\n".join(lines)))
        self.s4_text.configure(state=tk.DISABLED)

    # ================= 专项优化执行 =================
    def _browse_and_scan_sqlite(self) -> None:
        d = filedialog.askdirectory(title="选择包含 SQLite 数据库的目录")
        if d:
            self._start_sqlite_scan(custom_dir=d)

    def _start_sqlite_scan(self, custom_dir: str | None) -> None:
        self._cancel_event.clear()
        self._toggle_live_feed(True)
        self._set_busy(
            True,
            mode="indeterminate",
            bar_color=PRIMARY,
            phase_text="专项优化 · 正在扫描可无损瘦身的 SQLite 数据库...",
        )
        self._append_feed(
            f"开始扫描 SQLite 数据库（{'自定义: ' + custom_dir if custom_dir else '主流浏览器与 Searcher 目录'}）",
            "info",
        )

        def worker() -> None:
            try:
                roots = [("自定义目录", custom_dir)] if custom_dir else None
                cands = scan_sqlite_candidates(
                    custom_roots=roots,
                    cancel_event=self._cancel_event,
                    progress_callback=lambda msg: self._ui_queue.put(("feed_item", (msg, "muted"))),
                )
                self._ui_queue.put(("sql_scan_done", cands))
            except Exception as exc:
                self._ui_queue.put(("error", (0, f"SQLite 扫描失败: {exc}")))

        self._worker_thread = threading.Thread(target=worker, daemon=True)
        self._worker_thread.start()

    def _render_sqlite_tree(self) -> None:
        self.sql_tree.delete(*self.sql_tree.get_children())
        self.sql_iid_to_path.clear()
        for idx, c in enumerate(self.sqlite_candidates, start=1):
            iid = f"sql_{idx}"
            self.sql_iid_to_path[iid] = c.full_path
            chk = self.sqlite_checked.get(c.full_path, False)
            chk_txt = "占用" if c.is_locked else ("[✓]" if chk else "[ ]")
            state_txt = "被应用占用(跳过)" if c.is_locked else f"可瘦身 ({c.freelist_pages} 空闲页)"
            self.sql_tree.insert(
                "",
                tk.END,
                iid=iid,
                values=(
                    chk_txt,
                    _tk_safe(c.app_label),
                    _tk_safe(Path(c.full_path).name),
                    format_size(c.total_bytes),
                    format_size(c.estimated_reclaim_bytes),
                    state_txt,
                    _tk_safe(c.full_path),
                ),
            )

    def _toggle_sql_checked(self, _event: tk.Event) -> None:
        sel = self.sql_tree.selection()
        if not sel:
            return
        iid = sel[0]
        fp = self.sql_iid_to_path.get(iid)
        if not fp or fp not in self.sqlite_checked:
            return
        self.sqlite_checked[fp] = not self.sqlite_checked[fp]
        vals = list(self.sql_tree.item(iid, "values"))
        vals[0] = "[✓]" if self.sqlite_checked[fp] else "[ ]"
        self.sql_tree.item(iid, values=vals)

    def _start_sqlite_vacuum(self, *, dry_run: bool) -> None:
        selected = [
            c
            for c in self.sqlite_candidates
            if not c.is_locked and self.sqlite_checked.get(c.full_path, False)
        ]
        if not selected:
            messagebox.showinfo("提示", "请先扫描并勾选未被占用的 SQLite 数据库。")
            return
        if not dry_run:
            ok = messagebox.askyesno(
                "确认无损 SQLite 瘦身",
                f"即将对 {len(selected)} 个 SQLite 数据库执行无损 VACUUM 瘦身。\n\n"
                f"安全保障：每个数据库都会先自动备份到 YanisCleaner\\sqlite_backups\\，"
                f"压缩后自动执行完整性校验，若异常自动回滚。是否继续？",
            )
            if not ok:
                return

        self._cancel_event.clear()
        self._toggle_live_feed(True)
        self._set_busy(
            True,
            mode="determinate",
            bar_color=SUCCESS,
            phase_text=(
                "专项优化 · SQLite 瘦身演练 (Dry-Run)..."
                if dry_run
                else "专项优化 · 正在备份并执行无损 SQLite VACUUM..."
            ),
        )
        self.kpi_title_var.set("SQLite 瘦身释放空间")

        def worker() -> None:
            try:
                start = time.perf_counter()
                running_saved = 0

                def on_prog(done: int, total: int, res: SqliteVacuumResult) -> None:
                    nonlocal running_saved
                    running_saved += res.saved_bytes
                    self._ui_queue.put(
                        (
                            "sql_vac_prog",
                            (done, total, res, running_saved, time.perf_counter() - start),
                        )
                    )

                rep = vacuum_sqlite_databases(
                    selected,
                    dry_run=dry_run,
                    cancel_event=self._cancel_event,
                    progress_callback=on_prog,
                )
                self._ui_queue.put(("sql_vac_done", rep))
            except Exception as exc:
                self._ui_queue.put(("error", (0, f"SQLite 瘦身失败: {exc}")))

        self._worker_thread = threading.Thread(target=worker, daemon=True)
        self._worker_thread.start()

    def _start_special_scan(self) -> None:
        days = int(self.prefetch_days_var.get())
        self._cancel_event.clear()
        self._toggle_live_feed(True)
        self._set_busy(
            True,
            mode="indeterminate",
            bar_color=PRIMARY,
            phase_text=f"专项优化 · 正在扫描无效快捷方式与超过 {days} 天未用 Prefetch...",
        )
        self._append_feed(f"开始扫描断链快捷方式与超过 {days} 天未用 Prefetch...", "info")

        def worker() -> None:
            try:
                sc_rep = scan_broken_shortcuts(
                    progress_callback=lambda m: self._ui_queue.put(("feed_item", (m, "muted")))
                )
                pf_rep = scan_stale_prefetch(
                    min_inactive_days=days,
                    progress_callback=lambda m: self._ui_queue.put(("feed_item", (m, "muted"))),
                )
                self._ui_queue.put(("special_scan_done", (sc_rep, pf_rep)))
            except Exception as exc:
                self._ui_queue.put(("error", (0, f"专项扫描失败: {exc}")))

        self._worker_thread = threading.Thread(target=worker, daemon=True)
        self._worker_thread.start()

    def _render_special_tree(self) -> None:
        self.special_tree.delete(*self.special_tree.get_children())
        self.special_iid_to_path.clear()
        seq = 0
        for sc in self.special_shortcuts:
            seq += 1
            iid = f"spc_{seq}"
            self.special_iid_to_path[iid] = sc.lnk_path
            chk = self.special_checked.get(sc.lnk_path, True)
            self.special_tree.insert(
                "",
                tk.END,
                iid=iid,
                values=(
                    "[✓]" if chk else "[ ]",
                    f"断链 ({sc.location_label})",
                    _tk_safe(sc.lnk_name),
                    format_size(sc.size_bytes),
                    _tk_safe(sc.reason),
                    _tk_safe(sc.lnk_path),
                ),
            )
        for pf in self.special_prefetch:
            seq += 1
            iid = f"spc_{seq}"
            self.special_iid_to_path[iid] = pf.full_path
            chk = self.special_checked.get(pf.full_path, True)
            self.special_tree.insert(
                "",
                tk.END,
                iid=iid,
                values=(
                    "[✓]" if chk else "[ ]",
                    "旧 Prefetch",
                    _tk_safe(pf.app_name),
                    format_size(pf.size_bytes),
                    f"已 {pf.inactive_days} 天未活跃 (最后使用: {pf.last_used_iso})",
                    _tk_safe(pf.full_path),
                ),
            )

    def _toggle_special_checked(self, _event: tk.Event) -> None:
        sel = self.special_tree.selection()
        if not sel:
            return
        iid = sel[0]
        fp = self.special_iid_to_path.get(iid)
        if not fp or fp not in self.special_checked:
            return
        self.special_checked[fp] = not self.special_checked[fp]
        vals = list(self.special_tree.item(iid, "values"))
        vals[0] = "[✓]" if self.special_checked[fp] else "[ ]"
        self.special_tree.item(iid, values=vals)

    def _send_special_to_stage2(self) -> None:
        items: list[ClassifiedFile] = []
        for sc in self.special_shortcuts:
            if self.special_checked.get(sc.lnk_path, False):
                items.append(sc.to_classified_file())
        for pf in self.special_prefetch:
            if self.special_checked.get(pf.full_path, False):
                items.append(pf.to_classified_file())
        if not items:
            messagebox.showinfo("提示", "请先扫描并勾选至少一项断链或陈旧 Prefetch。")
            return

        existing_paths = {it.full_path for it in self.stage1_items}
        added = 0
        for it in items:
            if it.full_path not in existing_paths:
                self.stage1_items.append(it)
                existing_paths.add(it.full_path)
                added += 1

        self.s2_include_l2.set(True)
        self._append_feed(
            f"已将 {len(items)} 项专项优化候选（新增 {added} 项）送入阶段 2 安全复查队列",
            "ok",
        )
        self.notebook.select(self.tab_stage2)
        self._start_stage2()

    # ================= 辅助功能与异常安全的队列轮询 =================
    def _load_latest_audit_hint(self) -> None:
        batches = list_audit_batches()
        if batches:
            try:
                self.stage3_batch = load_audit_batch(batches[0])
                b = self.stage3_batch
                self.s3_summary_var.set(
                    f"最近一次记录: 批次 {b.batch_id} ({b.timestamp}) | "
                    f"处理 {b.recycled_count:,} 个 ({format_size(b.recycled_bytes)})"
                )
            except Exception:
                pass

    def _open_audit_folder(self) -> None:
        d = get_audit_dir()
        d.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            try:
                os.startfile(str(d))  # type: ignore[attr-defined]
            except OSError:
                pass

    def _refresh_win_cleanup_tab(self) -> None:
        drives = list_local_drives()
        drive_names = [d.drive for d in drives]
        self.win_drive_combo["values"] = drive_names
        if drive_names and self.win_drive_var.get() not in drive_names:
            self.win_drive_var.set(drive_names[0])

        exe = find_cleanmgr_executable()
        handlers = list_windows_cleanmgr_handlers()
        lines = [
            f"cleanmgr.exe 路径: {exe if exe else '未检测到'}",
            "",
            "=== 本地磁盘空间概览 ===",
        ]
        for d in drives:
            lines.append(
                f"  {d.drive:<4} 已用 {format_size(d.used_bytes):>10} / "
                f"总计 {format_size(d.total_bytes):>10} ({d.used_percent:5.1f}%) | "
                f"剩余 {format_size(d.free_bytes):>10}"
            )
        lines.append("")
        lines.append(f"=== 系统已注册的 Windows 官方磁盘清理模块 ({len(handlers)} 项) ===")
        for h in handlers:
            lines.append(f"  - {_tk_safe(h.display_name)}  [{_tk_safe(h.key_name)}]")

        self.win_info_text.configure(state=tk.NORMAL)
        self.win_info_text.delete("1.0", tk.END)
        self.win_info_text.insert("1.0", "\n".join(lines))
        self.win_info_text.configure(state=tk.DISABLED)

    def _open_whitelist_dialog(self) -> None:
        win = tk.Toplevel(self)
        win.title("L0 永久保护白名单目录管理")
        win.geometry("620x380")
        win.configure(bg=BG_APP)

        tk.Label(
            win,
            text="以下目录及其子文件将强制标记为 L0 绝对保护，永不进入清理候选：",
            font=FONT_BODY,
            bg=BG_APP,
            fg=TEXT_BODY,
        ).pack(anchor="w", padx=12, pady=(10, 6))

        listbox = tk.Listbox(win, font=FONT_BODY)
        listbox.pack(fill=tk.BOTH, expand=True, padx=12, pady=4)
        for p in self.user_cfg.whitelist_paths:
            listbox.insert(tk.END, _tk_safe(p))

        bar = tk.Frame(win, bg=BG_APP)
        bar.pack(fill=tk.X, padx=12, pady=10)

        def add_dir() -> None:
            d = filedialog.askdirectory(title="选择要永久保护的目录")
            if d and d not in self.user_cfg.whitelist_paths:
                self.user_cfg.whitelist_paths.append(d)
                self._safe_save_config()
                listbox.insert(tk.END, _tk_safe(d))

        def remove_dir() -> None:
            sel = listbox.curselection()
            if not sel:
                return
            idx = sel[0]
            val = listbox.get(idx)
            listbox.delete(idx)
            self.user_cfg.whitelist_paths = [
                p for p in self.user_cfg.whitelist_paths if _tk_safe(p) != val
            ]
            self._safe_save_config()

        ttk.Button(bar, text="添加保护目录", style="Primary.TButton", command=add_dir).pack(
            side=tk.LEFT
        )
        ttk.Button(bar, text="移除选中项", style="Secondary.TButton", command=remove_dir).pack(
            side=tk.LEFT, padx=8
        )
        ttk.Button(bar, text="关闭", style="Secondary.TButton", command=win.destroy).pack(
            side=tk.RIGHT
        )

    def _notify_action(self, result: tuple[bool, str]) -> None:
        ok, msg = result
        self.dash_current_item_var.set(_tk_safe(msg))
        self._append_feed(msg, "ok" if ok else "warn")
        if not ok:
            messagebox.showwarning("提示", msg)

    def _poll_queue(self) -> None:
        try:
            # 每次最多处理 60 条消息并合并高频 s1_prog，防止 GDI 重绘风暴
            latest_s1_prog = None
            processed = 0
            while processed < 60:
                try:
                    kind, payload = self._ui_queue.get_nowait()
                except queue.Empty:
                    break
                processed += 1
                if kind == "s1_prog":
                    latest_s1_prog = payload
                    continue
                try:
                    self._handle_queue_message(kind, payload)
                except Exception as exc:
                    _write_crash_log(
                        f"UI Queue Handler Error ({kind})", traceback.format_exc()
                    )
                    self._append_feed(f"[界面消息异常] {kind}: {exc}", "err")

            if latest_s1_prog is not None:
                try:
                    self._handle_queue_message("s1_prog", latest_s1_prog)
                except Exception as exc:
                    _write_crash_log("s1_prog Handler Error", traceback.format_exc())
        finally:
            self.after(70, self._poll_queue)

    def _handle_queue_message(self, kind: str, payload: Any) -> None:
        if kind == "feed_item":
            msg, tag = payload
            self.dash_current_item_var.set(_shorten_path(msg))
            self._append_feed(msg, tag)

        elif kind == "error":
            stage_no, err_msg = payload
            self._set_busy(False, bar_color=DANGER, phase_text=err_msg)
            if stage_no in self._stage_pills:
                self._set_stage_pill(stage_no, "error", "执行异常")
            self._append_feed(err_msg, "err")
            messagebox.showerror("执行出错", _tk_safe(err_msg))

        elif kind == "app_prog":
            step, total, msg, elapsed = payload
            self._bar_percent = (step / max(1, total)) * 100.0
            self._draw_visual_progress_bar()
            self.dash_metrics_var.set(f"进度: {step}/{total} | 耗时: {elapsed:.1f}s")
            self.dash_current_item_var.set(_shorten_path(msg))
            self._append_feed(msg, "muted")

        elif kind == "app_scan_done":
            rep: AppProfileScanReport = payload
            self.app_report = rep
            self.app_seg_checked = {}
            for app in rep.apps:
                for seg in app.segments:
                    if seg.is_cleanable:
                        # 默认仅勾选 L3 可安全清理，L2 需人工显式勾选
                        self.app_seg_checked[seg.unique_key] = (
                            seg.level == SecurityLevel.L3_SAFE_JUNK
                        )
            self._bar_percent = 100.0
            self._set_busy(
                False,
                mode="determinate",
                bar_color=SUCCESS,
                phase_text=(
                    f"极速应用分析完成 · 命中 {rep.total_apps} 个应用 / "
                    f"{rep.total_segments} 个占用环节 ({rep.elapsed_seconds:.2f}s)"
                ),
            )
            self._set_stage_pill(1, "done", f"✓ {rep.total_apps} 应用")
            self._breakdown_bytes = {
                "L0": rep.l0_bytes,
                "L1": rep.l1_bytes,
                "L2": rep.l2_bytes,
                "L3": rep.l3_bytes,
            }
            self._draw_breakdown_bar()
            self.kpi_title_var.set("应用可安全清理 (L3)")
            self.kpi_value_var.set(format_size(rep.l3_bytes))
            self.kpi_sub_var.set(
                f"L2 需确认: {format_size(rep.l2_bytes)} | 已保护: {format_size(rep.l0_bytes + rep.l1_bytes)}"
            )
            self.dash_metrics_var.set(
                f"文件数: {rep.total_files:,} | 耗时: {rep.elapsed_seconds:.2f}s"
            )
            self._render_app_tree()
            self._append_feed(
                f"极速应用分析完成：L3 安全缓存 {format_size(rep.l3_bytes)} | "
                f"L2 需确认 {format_size(rep.l2_bytes)} | 已保护 {format_size(rep.l0_bytes + rep.l1_bytes)}",
                "ok",
            )

        elif kind == "app_collect_done":
            items, has_l2 = payload
            self._set_busy(False, mode="determinate", bar_color=PRIMARY)
            if not items:
                messagebox.showinfo("提示", "所选环节当前没有可清理的常规文件。")
                return
            self.stage1_items = items
            self.s2_include_l2.set(has_l2)
            self._append_feed(
                f"已定向收集 {len(items):,} 个应用环节文件，立即进入阶段 2 实时复查...",
                "ok",
            )
            self.notebook.select(self.tab_stage2)
            self._start_stage2()

        elif kind == "s1_prog":
            cnt, lvl_counts, lvl_bytes, elapsed = payload
            rate = int(cnt / max(0.01, elapsed))
            self.dash_metrics_var.set(
                f"已扫描: {cnt:,} 项 | 速率: {rate:,} 项/秒 | 耗时: {elapsed:.1f}s"
            )
            self._breakdown_bytes = lvl_bytes
            self._draw_breakdown_bar()
            self.kpi_value_var.set(format_size(lvl_bytes.get("L3", 0)))
            prot = lvl_bytes.get("L0", 0) + lvl_bytes.get("L1", 0)
            self.kpi_sub_var.set(
                f"L2 需确认: {format_size(lvl_bytes.get('L2', 0))} | 已保护: {format_size(prot)}"
            )
            for code, lbl in self.level_card_labels.items():
                lbl.configure(
                    text=f"{lvl_counts.get(code, 0):,} 个文件 | {format_size(lvl_bytes.get(code, 0))}"
                )

        elif kind == "stage1_done":
            summary, items = payload
            self.stage1_summary = summary
            self.stage1_items = items
            self._bar_percent = 100.0
            self._set_busy(
                False,
                mode="determinate",
                bar_color=SUCCESS,
                phase_text=(
                    f"阶段 1 完成 · 共分析 {summary.total_files:,} 个文件"
                    f" ({format_size(summary.total_bytes)})"
                ),
            )
            self._set_stage_pill(1, "done", f"✓ L3:{summary.level_counts['L3']:,}")
            self._breakdown_bytes = dict(summary.level_bytes)
            self._draw_breakdown_bar()
            self.kpi_title_var.set("预计可安全清理 (L3)")
            self.kpi_value_var.set(format_size(summary.level_bytes.get("L3", 0)))
            prot = summary.level_bytes.get("L0", 0) + summary.level_bytes.get("L1", 0)
            self.kpi_sub_var.set(
                f"L2 需确认: {format_size(summary.level_bytes.get('L2', 0))} | 已保护: {format_size(prot)}"
            )
            rate = int(summary.total_files / max(0.01, summary.elapsed_seconds))
            self.dash_metrics_var.set(
                f"总计: {summary.total_files:,} 项 | 速率: {rate:,} 项/秒 | 耗时: {summary.elapsed_seconds:.2f}s"
            )
            self.dash_current_item_var.set(f"完成数据源: {_shorten_path(summary.source)}")
            for code, lbl in self.level_card_labels.items():
                cnt = summary.level_counts.get(code, 0)
                sz = summary.level_bytes.get(code, 0)
                lbl.configure(text=f"{cnt:,} 个文件 | {format_size(sz)}")
            self._render_stage1_tree()
            self._append_feed(
                f"阶段 1 完成：L0={summary.level_counts['L0']:,}, L1={summary.level_counts['L1']:,}, "
                f"L2={summary.level_counts['L2']:,}, L3={summary.level_counts['L3']:,} ({format_size(summary.level_bytes['L3'])})",
                "ok",
            )

        elif kind == "s2_prog":
            done, total, path, app_b, blk_b, approved, blk_reason, elapsed = payload
            self._bar_percent = (done / max(1, total)) * 100.0
            self._draw_visual_progress_bar()
            rate = int(done / max(0.01, elapsed))
            self.dash_metrics_var.set(
                f"复查: {done:,}/{total:,} | 速率: {rate:,} 项/秒 | 耗时: {elapsed:.1f}s"
            )
            self.dash_current_item_var.set(f"正在复查: {_shorten_path(path)}")
            self.kpi_value_var.set(format_size(app_b))
            self.kpi_sub_var.set(f"已安全拦截: {format_size(blk_b)}")
            if approved:
                self._append_feed(f"[放行] {_shorten_path(path, 76)}", "ok")
            else:
                self._append_feed(
                    f"[拦截] {_shorten_path(path, 58)} -> {blk_reason}", "warn"
                )

        elif kind == "stage2_done":
            report: ReviewReport = payload
            self.stage2_report = report
            self.stage2_checked = {
                d.item.full_path: True
                for d in report.decisions
                if d.approved_for_recycle
            }
            self._bar_percent = 100.0
            self._set_busy(
                False,
                mode="determinate",
                bar_color=SUCCESS,
                phase_text=(
                    f"阶段 2 复查完成 · 放行 {report.approved_count:,} 个"
                    f" / 拦截 {report.blocked_count:,} 个"
                ),
            )
            self._set_stage_pill(2, "done", f"✓ 放行 {report.approved_count:,}")
            self.kpi_title_var.set("复查通过 · 可移入回收站")
            self.kpi_value_var.set(format_size(report.approved_bytes))
            self.kpi_sub_var.set(
                f"已安全拦截: {report.blocked_count:,} 个 ({format_size(report.blocked_bytes)})"
            )
            self.s2_summary_var.set(
                f"复查完成 ({report.elapsed_seconds:.2f}s) | 复查 {report.total_reviewed:,} 项："
                f"放行 {report.approved_count:,} 个 ({format_size(report.approved_bytes)})，"
                f"拦截 {report.blocked_count:,} 个（安全升级 {report.upgraded_count:,}，已不存在 {report.missing_count:,}）"
            )
            self._render_stage2_tree()
            self._append_feed(
                f"阶段 2 完成：放行 {report.approved_count:,} 个 ({format_size(report.approved_bytes)})，"
                f"拦截 {report.blocked_count:,} 个",
                "ok",
            )

        elif kind == "s3_prog":
            done, total, path, freed_b, dry_run, elapsed = payload
            self._bar_percent = (done / max(1, total)) * 100.0
            self._draw_visual_progress_bar()
            self.dash_metrics_var.set(
                f"处理: {done:,}/{total:,} | 耗时: {elapsed:.1f}s"
            )
            self.dash_current_item_var.set(
                f"{'演练' if dry_run else '移入回收站'}: {_shorten_path(path)}"
            )
            self.kpi_value_var.set(format_size(freed_b))
            self._append_feed(
                f"[{'演练' if dry_run else '回收'}] {_shorten_path(path, 76)}",
                "ok",
            )

        elif kind == "s4_begin":
            batch: RecycleBatchReport = payload
            self._set_stage_pill(
                3,
                "done" if batch.failed_count == 0 else "warn",
                f"✓ {batch.recycled_count:,} 项",
            )
            self._set_stage_pill(4, "running", "检测中...")
            self.dash_phase_var.set("阶段 4 · 正在执行移入回收站后安全性检测...")
            self._append_feed(
                "开始阶段 4：回收站落地 / 系统完整性 / 快捷方式 / 工作区 / 事件日志检测...",
                "info",
            )

        elif kind == "stage34_done":
            batch, safety = payload
            self.stage3_batch = batch
            self.stage4_safety = safety
            self._bar_percent = 100.0
            bar_c = (
                SUCCESS
                if safety.overall_status == "PASS"
                else (WARN if safety.overall_status == "WARN" else DANGER)
            )
            self._set_busy(
                False,
                mode="determinate",
                bar_color=bar_c,
                phase_text=f"阶段 3 & 4 完成 · 安全性检测结论: {safety.overall_status}",
            )
            self.kpi_value_var.set(format_size(batch.recycled_bytes))
            self.kpi_sub_var.set(
                f"成功 {batch.recycled_count:,} 个 | 失败 {batch.failed_count:,} 个 | 安全结论: {safety.overall_status}"
            )
            self._render_stage34()
            self.notebook.select(self.tab_stage34)
            self._append_feed(
                f"阶段 4 安全检测完成：[{safety.overall_status}] {safety.recommendation}",
                "ok" if safety.overall_status == "PASS" else "warn",
            )

        elif kind == "sql_scan_done":
            cands: list[SqliteCandidate] = payload
            self.sqlite_candidates = cands
            self.sqlite_checked = {
                c.full_path: (not c.is_locked and c.estimated_reclaim_bytes > 0)
                for c in cands
            }
            self._bar_percent = 100.0
            self._set_busy(
                False,
                mode="determinate",
                bar_color=SUCCESS,
                phase_text=f"SQLite 扫描完成 · 发现 {len(cands)} 个数据库",
            )
            est_total = sum(c.estimated_reclaim_bytes for c in cands if not c.is_locked)
            self.kpi_title_var.set("SQLite 预计可无损瘦身")
            self.kpi_value_var.set(format_size(est_total))
            locked_n = sum(1 for c in cands if c.is_locked)
            self.kpi_sub_var.set(f"候选 {len(cands)} 个 | 正被应用占用 {locked_n} 个")
            self._render_sqlite_tree()
            self._append_feed(
                f"SQLite 扫描完成：共 {len(cands)} 个库，预计可无损回收 {format_size(est_total)}",
                "ok",
            )

        elif kind == "sql_vac_prog":
            done, total, res, saved_total, elapsed = payload
            self._bar_percent = (done / max(1, total)) * 100.0
            self._draw_visual_progress_bar()
            self.dash_metrics_var.set(
                f"SQLite: {done}/{total} | 耗时: {elapsed:.1f}s"
            )
            self.dash_current_item_var.set(_shorten_path(res.full_path))
            self.kpi_value_var.set(format_size(saved_total))
            tag = "ok" if res.status in ("vacuumed", "dry_run") else "warn"
            self._append_feed(
                f"[瘦身:{res.status}] {Path(res.full_path).name} (-{format_size(res.saved_bytes)}) | {res.message}",
                tag,
            )

        elif kind == "sql_vac_done":
            rep: SqliteVacuumReport = payload
            self._bar_percent = 100.0
            self._set_busy(
                False,
                mode="determinate",
                bar_color=SUCCESS if rep.failed_count == 0 else WARN,
                phase_text=(
                    f"SQLite 无损瘦身完成 · 释放 {format_size(rep.total_saved_bytes)}"
                ),
            )
            self.kpi_value_var.set(format_size(rep.total_saved_bytes))
            self.kpi_sub_var.set(
                f"成功 {rep.vacuumed_count} | 跳过 {rep.skipped_count} | 失败 {rep.failed_count}"
            )
            if rep.backup_dir:
                self._append_feed(f"SQLite 瘦身前原库已备份至: {rep.backup_dir}", "info")

        elif kind == "special_scan_done":
            sc_rep, pf_rep = payload
            assert isinstance(sc_rep, BrokenShortcutScanReport)
            assert isinstance(pf_rep, StalePrefetchScanReport)
            self.special_shortcuts = sc_rep.broken_items
            self.special_prefetch = pf_rep.stale_items
            self.special_checked = {}
            for sc in self.special_shortcuts:
                self.special_checked[sc.lnk_path] = True
            for pf in self.special_prefetch:
                self.special_checked[pf.full_path] = True

            self._bar_percent = 100.0
            self._set_busy(
                False,
                mode="determinate",
                bar_color=SUCCESS,
                phase_text="专项扫描完成 · 无效快捷方式与陈旧 Prefetch",
            )
            pf_note = (
                pf_rep.error_message
                if (pf_rep.access_denied or pf_rep.error_message)
                else f"超过 {pf_rep.min_inactive_days} 天未用 Prefetch: {len(pf_rep.stale_items)} 个 ({format_size(pf_rep.stale_total_bytes)})"
            )
            self.special_summary_var.set(
                f"快捷方式共检 {sc_rep.scanned_count} 个（确认断链 {len(sc_rep.broken_items)}，已跳过 UWP {sc_rep.uwp_or_special_skipped} / 离线盘 {sc_rep.offline_drive_skipped}） | {pf_note}"
            )
            self._render_special_tree()
            self._append_feed(self.special_summary_var.get(), "ok")


def main() -> None:
    install_global_crash_guards()
    enable_windows_dpi_awareness()
    set_windows_app_id()
    app = YanisCleanerApp()
    app.mainloop()


if __name__ == "__main__":
    main()
