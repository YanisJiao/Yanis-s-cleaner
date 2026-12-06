"""Windows 自带磁盘清理工具（cleanmgr.exe）与存储感知协同模块。

为什么配合 Windows 自带磁盘清理：
涉及系统组件级深度清理（Windows Update 旧版本、DirectX 着色器缓存、传递优化文件、
Windows 升级日志文件、旧 Windows 安装 Windows.old 等）时，直接调用微软官方
cleanmgr.exe 与系统存储感知（Storage Sense）最安全，避免第三方脚本破坏 WinSxS 或系统权限。
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
import string
from typing import Any


def _resolve_indirect_mui_string(raw: str, fallback: str) -> str:
    """将 Windows 注册表中的 @dll,-id 资源引用解析为系统本地化中文名称。"""
    if not raw.startswith("@"):
        return raw
    if os.name != "nt":
        return fallback
    try:
        shlwapi = ctypes.WinDLL("shlwapi", use_last_error=True)
        shlwapi.SHLoadIndirectString.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_uint,
            ctypes.c_void_p,
        ]
        shlwapi.SHLoadIndirectString.restype = ctypes.c_long
        buf = ctypes.create_unicode_buffer(512)
        hr = shlwapi.SHLoadIndirectString(raw, buf, len(buf), None)
        if hr == 0 and buf.value.strip():
            return buf.value.strip()
    except Exception:
        pass
    return fallback


@dataclass(frozen=True)
class DriveSpaceInfo:
    """本地磁盘盘符空间占用信息。"""

    drive: str
    total_bytes: int
    used_bytes: int
    free_bytes: int

    @property
    def used_percent(self) -> float:
        if self.total_bytes <= 0:
            return 0.0
        return (self.used_bytes / self.total_bytes) * 100.0


@dataclass(frozen=True)
class CleanmgrHandlerInfo:
    """Windows 注册表 VolumeCaches 中注册的官方磁盘清理项。"""

    key_name: str
    display_name: str
    description: str


def find_cleanmgr_executable() -> Path | None:
    """定位 Windows 自带 cleanmgr.exe 路径。"""
    if os.name != "nt":
        return None
    windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
    candidate = windir / "System32" / "cleanmgr.exe"
    if candidate.is_file():
        return candidate
    found = shutil.which("cleanmgr.exe")
    return Path(found) if found else None


def list_local_drives() -> list[DriveSpaceInfo]:
    """列出当前 Windows 所有可用磁盘及其空间占用。"""
    drives: list[DriveSpaceInfo] = []
    if os.name == "nt":
        for letter in string.ascii_uppercase:
            root = f"{letter}:\\"
            if os.path.exists(root):
                try:
                    usage = shutil.disk_usage(root)
                    drives.append(
                        DriveSpaceInfo(
                            drive=f"{letter}:",
                            total_bytes=usage.total,
                            used_bytes=usage.used,
                            free_bytes=usage.free,
                        )
                    )
                except OSError:
                    continue
    else:
        usage = shutil.disk_usage("/")
        drives.append(
            DriveSpaceInfo(
                drive="/",
                total_bytes=usage.total,
                used_bytes=usage.used,
                free_bytes=usage.free,
            )
        )
    return drives


def list_windows_cleanmgr_handlers() -> list[CleanmgrHandlerInfo]:
    """只读读取 Windows 注册表 VolumeCaches，列出官方支持的系统清理项。"""
    if os.name != "nt":
        return []
    try:
        import winreg
    except ImportError:
        return []

    handlers: list[CleanmgrHandlerInfo] = []
    base_key_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_key_path) as base_key:
            index = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(base_key, index)
                except OSError:
                    break
                index += 1
                display = sub_name
                desc = ""
                try:
                    with winreg.OpenKey(base_key, sub_name) as sub_key:
                        try:
                            val, _ = winreg.QueryValueEx(sub_key, "Display")
                            if isinstance(val, str) and val.strip():
                                display = _resolve_indirect_mui_string(
                                    val.strip(), sub_name
                                )
                        except OSError:
                            pass
                        try:
                            val, _ = winreg.QueryValueEx(sub_key, "Description")
                            if isinstance(val, str) and val.strip():
                                desc = _resolve_indirect_mui_string(val.strip(), "")
                        except OSError:
                            pass
                except OSError:
                    pass
                handlers.append(
                    CleanmgrHandlerInfo(
                        key_name=sub_name,
                        display_name=display,
                        description=desc,
                    )
                )
    except OSError:
        return []
    return handlers


def launch_cleanmgr_drive(drive: str = "C:") -> tuple[bool, str]:
    """以交互模式打开 Windows 自带磁盘清理工具（cleanmgr.exe /d <盘符>）。"""
    exe = find_cleanmgr_executable()
    if exe is None:
        return False, "未找到 Windows 自带的 cleanmgr.exe。"

    clean_drive = drive.strip().rstrip("\\").upper()
    if len(clean_drive) == 1 and clean_drive.isalpha():
        clean_drive += ":"
    if len(clean_drive) != 2 or not clean_drive[0].isalpha() or clean_drive[1] != ":":
        return False, f"无效盘符: {drive}"

    try:
        subprocess.Popen([str(exe), "/d", clean_drive])
        return True, f"已启动 Windows 磁盘清理工具（目标盘符 {clean_drive}）。"
    except OSError as exc:
        return False, f"启动 cleanmgr 失败: {exc}"


def launch_cleanmgr_sageset(profile_id: int = 64) -> tuple[bool, str]:
    """打开 Windows 磁盘清理高级预设配置界面（cleanmgr.exe /sageset:<n>）。"""
    exe = find_cleanmgr_executable()
    if exe is None:
        return False, "未找到 Windows 自带的 cleanmgr.exe。"
    pid = max(0, min(65535, int(profile_id)))
    try:
        subprocess.Popen([str(exe), f"/sageset:{pid}"])
        return True, f"已打开磁盘清理预设配置（方案号 {pid}），勾选完成后可用于一键执行。"
    except OSError as exc:
        return False, f"启动 cleanmgr /sageset 失败: {exc}"


def launch_cleanmgr_sagerun(profile_id: int = 64) -> tuple[bool, str]:
    """按用户已保存的预设方案运行 Windows 磁盘清理（cleanmgr.exe /sagerun:<n>）。"""
    exe = find_cleanmgr_executable()
    if exe is None:
        return False, "未找到 Windows 自带的 cleanmgr.exe。"
    pid = max(0, min(65535, int(profile_id)))
    try:
        subprocess.Popen([str(exe), f"/sagerun:{pid}"])
        return True, f"已按方案 {pid} 启动 Windows 官方磁盘清理。"
    except OSError as exc:
        return False, f"启动 cleanmgr /sagerun 失败: {exc}"


def open_windows_storage_sense() -> tuple[bool, str]:
    """打开 Windows 设置 -> 存储感知（Storage Sense）页面。"""
    if os.name != "nt":
        return False, "仅支持 Windows 系统。"
    try:
        os.startfile("ms-settings:storagesense")  # type: ignore[attr-defined]
        return True, "已打开 Windows「存储感知」设置页。"
    except OSError as exc:
        return False, f"打开存储感知设置失败: {exc}"


def open_recycle_bin() -> tuple[bool, str]:
    """打开 Windows 回收站窗口（用于查看或恢复已隔离文件）。"""
    if os.name != "nt":
        return False, "仅支持 Windows 系统。"
    try:
        subprocess.Popen(["explorer.exe", "shell:RecycleBinFolder"])
        return True, "已打开 Windows 回收站。"
    except OSError as exc:
        return False, f"打开回收站失败: {exc}"


def get_windows_cleanup_summary() -> dict[str, Any]:
    """返回当前机器 Windows 磁盘清理环境摘要。"""
    exe = find_cleanmgr_executable()
    return {
        "cleanmgr_available": exe is not None,
        "cleanmgr_path": str(exe) if exe else None,
        "drives": [
            {
                "drive": d.drive,
                "total_bytes": d.total_bytes,
                "used_bytes": d.used_bytes,
                "free_bytes": d.free_bytes,
                "used_percent": round(d.used_percent, 1),
            }
            for d in list_local_drives()
        ],
        "registered_handlers_count": len(list_windows_cleanmgr_handlers()),
    }
