"""编译生成可直接双击启动的 Windows GUI 可执行文件：Yanis's cleaner.exe。

与 Yanis's Searcher 采用一致的轻量原生方案：
- 使用 Windows 自带的 .NET Framework C# 编译器 (csc.exe /target:winexe) 生成原生无黑框启动器
- 内嵌自定义翠绿渐变 + 白色安全盾牌对勾多尺寸 .ico 图标（app_icon.ico）
- 体积小、秒启动、无需解包临时目录、自动同步后续对 Python 代码的所有修改
"""

from __future__ import annotations

import math
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

LAUNCHER_EXE_NAME = "Yanis's cleaner.exe"

CSC_CANDIDATES = (
    Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"),
    Path(r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"),
)

CS_LAUNCHER_TEMPLATE = r'''
using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows.Forms;

internal static class Program
{
    private const string DefaultPythonW = @"__DEFAULT_PYTHONW__";

    private static string QuoteArg(string arg)
    {
        if (string.IsNullOrEmpty(arg))
        {
            return "\"\"";
        }
        bool needQuotes = false;
        foreach (char c in arg)
        {
            if (char.IsWhiteSpace(c) || c == '"')
            {
                needQuotes = true;
                break;
            }
        }
        if (!needQuotes)
        {
            return arg;
        }
        var sb = new StringBuilder();
        sb.Append('"');
        int backslashes = 0;
        foreach (char c in arg)
        {
            if (c == '\\')
            {
                backslashes++;
            }
            else if (c == '"')
            {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }
                sb.Append(c);
            }
        }
        if (backslashes > 0)
        {
            sb.Append('\\', backslashes * 2);
        }
        sb.Append('"');
        return sb.ToString();
    }

    private static string FindOnPath(string fileName)
    {
        string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (string rawDir in pathEnv.Split(Path.PathSeparator))
        {
            string dir = rawDir.Trim().Trim('"');
            if (string.IsNullOrEmpty(dir))
            {
                continue;
            }
            try
            {
                string candidate = Path.Combine(dir, fileName);
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
            catch
            {
            }
        }
        return null;
    }

    private static string ResolvePythonW()
    {
        if (!string.IsNullOrEmpty(DefaultPythonW) && File.Exists(DefaultPythonW))
        {
            return DefaultPythonW;
        }
        string[] names = { "pythonw.exe", "pyw.exe", "python.exe" };
        foreach (string name in names)
        {
            string found = FindOnPath(name);
            if (!string.IsNullOrEmpty(found))
            {
                return found;
            }
        }
        return null;
    }

    [STAThread]
    private static void Main(string[] args)
    {
        string baseDir = AppDomain.CurrentDomain.BaseDirectory;
        string scriptPath = Path.Combine(baseDir, "gui_cleaner.py");
        if (!File.Exists(scriptPath))
        {
            MessageBox.Show(
                "未找到 gui_cleaner.py，请将本程序与项目文件放在同一目录下。\n当前目录：" + baseDir,
                "Yanis's Cleaner",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error
            );
            return;
        }

        string pythonExe = ResolvePythonW();
        if (string.IsNullOrEmpty(pythonExe))
        {
            MessageBox.Show(
                "未检测到 Python 运行环境（pythonw.exe）。\n请确认已安装 Python 或重新运行 build_launcher.py。",
                "Yanis's Cleaner",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error
            );
            return;
        }

        var argBuilder = new StringBuilder();
        argBuilder.Append(QuoteArg(scriptPath));
        foreach (string rawArg in args)
        {
            argBuilder.Append(' ');
            argBuilder.Append(QuoteArg(rawArg));
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = pythonExe,
                Arguments = argBuilder.ToString(),
                WorkingDirectory = baseDir,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            Process.Start(psi);
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                "启动磁盘清理工具失败：\n" + ex.Message,
                "Yanis's Cleaner",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error
            );
        }
    }
}
'''


def resolve_pythonw() -> Path:
    """优先使用当前 Python 解释器同目录下的 pythonw.exe。"""
    exe = Path(sys.executable).resolve()
    sibling = exe.with_name("pythonw.exe")
    if sibling.is_file():
        return sibling
    found = shutil.which("pythonw.exe")
    if found:
        return Path(found).resolve()
    return exe


def _point_seg_dist(
    px: float, py: float, x0: float, y0: float, x1: float, y1: float
) -> float:
    vx, vy = x1 - x0, y1 - y0
    l2 = vx * vx + vy * vy
    if l2 <= 1e-9:
        return math.hypot(px - x0, py - y0)
    t = max(0.0, min(1.0, ((px - x0) * vx + (py - y0) * vy) / l2))
    return math.hypot(px - (x0 + t * vx), py - (y0 + t * vy))


def _create_dib_ico_image(size: int) -> bytes:
    """绘制 Fluent 翠绿-青蓝渐变圆角底 + 抗锯齿白色安全盾牌对勾图标帧。"""
    pixels = bytearray(size * size * 4)
    radius = size * 0.22
    margin = size * 0.04
    stroke_half = max(0.9, size * 0.048)

    # 盾牌轮廓关键点（归一化坐标）
    shield_pts = [
        (0.50 * size, 0.20 * size),
        (0.75 * size, 0.30 * size),
        (0.72 * size, 0.56 * size),
        (0.50 * size, 0.79 * size),
        (0.28 * size, 0.56 * size),
        (0.25 * size, 0.30 * size),
    ]
    # 盾牌内部对勾（安全清理象征）
    chk0 = (0.38 * size, 0.50 * size)
    chk1 = (0.47 * size, 0.59 * size)
    chk2 = (0.64 * size, 0.40 * size)

    def _clamp01(val: float) -> float:
        return 0.0 if val < 0.0 else (1.0 if val > 1.0 else val)

    for y in range(size):
        src_y = size - 1 - y
        for x in range(size):
            px = x + 0.5
            py = src_y + 0.5

            rx0, ry0 = margin + radius, margin + radius
            rx1, ry1 = size - margin - radius, size - margin - radius
            dx = max(rx0 - px, 0.0, px - rx1)
            dy = max(ry0 - py, 0.0, py - ry1)
            corner_dist = math.hypot(dx, dy)

            tile_alpha = _clamp01((radius + 0.6 - corner_dist) / 1.2)
            if tile_alpha <= 0.0:
                r, g, b, a = 0, 0, 0, 0
            else:
                t = py / size
                # 翠绿到清澈青蓝渐变（与 Searcher 蓝区分且同属 Fluent 体系）
                bg_r = 10.0 + 6.0 * (1.0 - t)
                bg_g = 168.0 - 38.0 * t
                bg_b = 122.0 + 48.0 * t

                # 计算到盾牌边框的最短距离
                min_d = 1e9
                n = len(shield_pts)
                for i in range(n):
                    x0, y0 = shield_pts[i]
                    x1, y1 = shield_pts[(i + 1) % n]
                    d = _point_seg_dist(px, py, x0, y0, x1, y1)
                    if d < min_d:
                        min_d = d

                # 计算到对勾的最短距离
                d_chk = min(
                    _point_seg_dist(px, py, chk0[0], chk0[1], chk1[0], chk1[1]),
                    _point_seg_dist(px, py, chk1[0], chk1[1], chk2[0], chk2[1]),
                )
                fg = max(
                    _clamp01((stroke_half + 0.6 - min_d) / 1.2),
                    _clamp01((stroke_half * 1.05 + 0.6 - d_chk) / 1.2),
                )

                r = int(round(bg_r * (1.0 - fg) + 255.0 * fg))
                g = int(round(bg_g * (1.0 - fg) + 255.0 * fg))
                b = int(round(bg_b * (1.0 - fg) + 255.0 * fg))
                a = int(round(255.0 * tile_alpha))

            idx = (y * size + x) * 4
            pixels[idx] = b
            pixels[idx + 1] = g
            pixels[idx + 2] = r
            pixels[idx + 3] = a

    and_row_bytes = ((size + 31) // 32) * 4
    and_mask = bytes(and_row_bytes * size)

    header = struct.pack(
        "<IiiHHIIiiII",
        40,
        size,
        size * 2,
        1,
        32,
        0,
        len(pixels) + len(and_mask),
        0,
        0,
        0,
        0,
    )
    return header + bytes(pixels) + and_mask


def generate_app_icon(ico_path: Path) -> Path:
    """生成包含 16/32/48/64/128 五种尺寸的抗锯齿安全盾牌 .ico 图标文件。"""
    sizes = (16, 32, 48, 64, 128)
    frames = [_create_dib_ico_image(s) for s in sizes]
    ico_header = struct.pack("<HHH", 0, 1, len(sizes))

    offset = 6 + 16 * len(sizes)
    entries = bytearray()
    for s, frame in zip(sizes, frames):
        dim = 0 if s >= 256 else s
        entries.extend(
            struct.pack(
                "<BBBBHHII",
                dim,
                dim,
                0,
                0,
                1,
                32,
                len(frame),
                offset,
            )
        )
        offset += len(frame)

    ico_path.parent.mkdir(parents=True, exist_ok=True)
    ico_path.write_bytes(ico_header + bytes(entries) + b"".join(frames))
    return ico_path


def find_csc() -> Path:
    for candidate in CSC_CANDIDATES:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("未找到 Windows .NET C# 编译器 csc.exe。")


def build_exe(output_path: Path | None = None) -> Path:
    project_dir = Path(__file__).resolve().parent
    exe_path = (
        Path(output_path).resolve()
        if output_path is not None
        else (project_dir / LAUNCHER_EXE_NAME)
    )
    ico_file = project_dir / "app_icon.ico"
    generate_app_icon(ico_file)

    csc_exe = find_csc()
    pythonw = resolve_pythonw()

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        cs_file = tmp_dir / "launcher.cs"

        cs_source = CS_LAUNCHER_TEMPLATE.replace(
            "__DEFAULT_PYTHONW__", str(pythonw).replace('"', '""')
        )
        cs_file.write_text(cs_source, encoding="utf-8")

        cmd = [
            str(csc_exe),
            "/nologo",
            "/target:winexe",
            "/optimize+",
            f"/win32icon:{ico_file}",
            "/r:System.Windows.Forms.dll",
            f"/out:{exe_path}",
            str(cs_file),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(
                f"编译失败 (exit {proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
            )

    return exe_path


if __name__ == "__main__":
    out = build_exe()
    print(f"已生成启动器：{out} ({out.stat().st_size} bytes)")
