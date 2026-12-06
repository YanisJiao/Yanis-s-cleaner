# Yanis's Cleaner

一款专为 Windows 设计的安全磁盘清理工具，与 [Yanis's Searcher](https://github.com/SLavKepters/Yanis-s-searcher) 深度配套。完全基于 Python 标准库开发（**零第三方依赖**），提供现代化浅色 Tkinter 桌面界面、实时进程可视化仪表板与完整命令行工具。

## 核心特性

- **极速应用定向清理（免全盘扫描）**
  - 内置主流 Windows 应用 C 盘占用画像库（[app_profiles.json](app_profiles.json)），覆盖 Windows 系统缓存、Chrome/Edge/Firefox、微信（自动读取注册表 `FileSavePath`）/QQ、VS Code/Cursor/JetBrains、`pip`/`uv`/`npm`/`pnpm`/`Gradle`/`Cargo`、NVIDIA/AMD/Intel 显卡缓存、Adobe/剪映、WPS/Office、Steam/网盘等，按 **应用 → 存储环节** 精准标注 L0/L1/L2/L3。
  - 自动探测 `%LOCALAPPDATA%` / `%APPDATA%` / `LocalLow` 中未收录的大体积应用，并按目录语义拆分缓存与受保护数据。
- **安全默认原则（Fail-Safe）与四级安全模型**
  - **L0 绝对保护**：系统核心路径、驱动与密钥凭据（`.pem`/`.key`/`.kdbx`/`.env`/`.ssh`）、杀毒软件、虚拟机镜像、浏览器核心库、搜索/清理索引库、进程占用文件、用户自定义白名单。
  - **L1 重要文件**：个人核心目录、Git/代码仓库、`Yanis's Searcher` 搜索历史高频工作区、文档/源码/原图，以及**所有未命中明确垃圾规则的未知文件**。
  - **L2 需人工确认**：开发构建产物（`node_modules`/`__pycache__`/`target` 等）、应用媒体缓存、下载目录安装包、日志备份、超大未知文件。
  - **L3 可安全清理**：明确命中的临时目录、浏览器/GPU/包管理器缓存、崩溃转储、缩略图/证书缓存等。
- **四阶段安全闭环**
  1. **阶段 1（初筛分类 / 应用定向）**：支持极速应用定向分析、只读读取 `Yanis's Searcher` SQLite 索引库（V2/V1 兼容）或实时扫盘，并联动 `search_history.json` 提升高频工作区保护权重。
  2. **阶段 2（实时磁盘复查）**：在移入回收站前逐项核验存在性、24 小时冷却保护期、符号链接/重解析点/OneDrive 云占位、NTFS 属性、Windows `CreateFileW` 句柄占用与项目上下文。
  3. **阶段 3（安全移入回收站）**：二次硬拦截 L0/L1，仅调用 Windows `SHFileOperationW (FOF_ALLOWUNDO)` 移入回收站（绝不硬删除），支持 Dry-Run 演练并生成持久化 JSON 审计清单。
  4. **阶段 4（移入回收站后安全性检测）**：自动核验回收站落地增量、系统与用户关键目录冒烟、快捷方式（`.lnk`）断链、项目/Git 仓库健康度与 Windows 事件日志异常抽查。
- **专项优化模块**
  - **无损 SQLite 数据库瘦身**：自动排除密码/Cookie 等高敏库，先探测文件锁并自动备份原库，再执行 `WAL 截断 + VACUUM` 与 `PRAGMA quick_check` 校验，失败自动回滚。
  - **无效快捷方式与长期未用 Prefetch 复查**：自动避开 UWP 与离线盘符，只筛超过 180 天未活跃的陈旧 `.pf` 文件，并统一接入阶段 2–4 安全闭环。
- **进程可视化与 Windows 官方磁盘清理协同**
  - 桌面端内置四阶段顶部步进条、Canvas 进度条与四级空间构成比例条、醒目空间收益 KPI 及彩色实时进程流。
  - 原生协同调用 Windows 自带 `cleanmgr.exe`（`/d`、`/sageset`、`/sagerun`）与系统「存储感知」，系统级底层清理交由微软官方工具完成。

## 下载与安装（普通用户推荐，无需安装 Python）

前往 [Releases 页面](https://github.com/SLavKepters/Yanis-s-cleaner/releases) 下载最新版：

- **安装版（推荐）**：下载 `YanisCleaner_Setup_v*.exe`，双击一路下一步即可安装，支持勾选创建桌面快捷方式与系统一键卸载。
- **便携版**：下载 `YanisCleaner_Portable_v*.zip`，解压后直接双击 `YanisCleaner.exe` 运行。

> 提示：由于安装包尚未购买商业代码签名，首次运行时 Windows SmartScreen 可能会提示「Windows 已保护你的电脑」，点击 **「更多信息」→「仍要运行」** 即可。

## 快速开始（开发者从源码运行）

### 环境要求

- Windows 10 / 11
- Python 3.10+（仅依赖内置 `tkinter` / `sqlite3` / `ctypes`，无需 `pip install`）

### 1. 运行桌面端

```powershell
python gui_cleaner.py
```

### 2. （可选）生成双击启动器 `.exe`

```powershell
python build_launcher.py
```

运行后会在项目目录生成带自定义安全盾牌图标的无黑框启动器 `Yanis's cleaner.exe`，双击即可启动界面。

### 3. 命令行用法

```powershell
# 极速应用定向分析（推荐）
python cleaner_cli.py app-scan
python cleaner_cli.py app-scan --export app_candidates.json

# 阶段 1：从 Yanis's Searcher 索引库初筛分类
python cleaner_cli.py classify --db "%LOCALAPPDATA%\QuickFileSearcher\file_index.db" --export stage1.json

# 阶段 2：对候选执行实时磁盘复查
python cleaner_cli.py review --input stage1.json --cooldown-hours 24 --export stage2.json

# 阶段 3 + 4：先演练（默认 dry-run，不移动文件）；确认无误加 --execute 移入回收站并自动做安全检测
python cleaner_cli.py recycle --input stage2.json
python cleaner_cli.py recycle --input stage2.json --execute

# 随时对最近一次清理批次执行阶段 4 安全性检测
python cleaner_cli.py safety-check

# 专项优化：无损 SQLite 瘦身 / 断链与旧 Prefetch 扫描
python cleaner_cli.py sqlite-vacuum
python cleaner_cli.py sqlite-vacuum --run-vacuum --execute
python cleaner_cli.py special-scan --inactive-days 180

# Windows 官方磁盘清理协同
python cleaner_cli.py win-cleanup --info
python cleaner_cli.py win-cleanup --drive C:
```

## 项目结构

```text
.
├── .github/workflows/
│   ├── ci.yml                 # GitHub Actions Windows 自动测试工作流
│   └── release.yml            # GitHub Actions 自动打包并发布到 Releases
├── installer/
│   ├── setup.iss              # Inno Setup 6 Windows 安装程序脚本
│   └── build_release.ps1      # 本地/CI 一键打包脚本（PyInstaller + Inno Setup）
├── app_profiles.json          # 本机主流应用 C 盘占用环节画像库
├── cleaner_rules.json         # 四级安全分类外置规则表
├── cleaner_models.py          # 核心安全等级与四阶段数据模型
├── cleaner_app_profiles.py    # 极速应用定向分析与未知 AppData 自动发现引擎
├── cleaner_classifier.py      # 阶段 1：全盘/Searcher SQLite 索引初筛分类引擎
├── cleaner_reviewer.py        # 阶段 2：实时磁盘安全复查引擎
├── cleaner_executor.py        # 阶段 3：Windows 回收站执行器与审计日志
├── cleaner_safety.py          # 阶段 4：移入回收站后五项安全性检测
├── cleaner_sqlite_vacuum.py   # 无损 SQLite 数据库备份与 VACUUM 瘦身模块
├── cleaner_special_audit.py   # 无效快捷方式与长期未用 Prefetch 专项复查器
├── windows_disk_cleanup.py    # Windows 官方 cleanmgr / 存储感知协同模块
├── gui_cleaner.py             # Tkinter 桌面端主程序与进程可视化仪表板
├── cleaner_cli.py             # 命令行入口
├── build_launcher.py          # Windows 原生无黑框 EXE 启动器编译脚本
├── test_cleaner.py            # 单元测试套件
├── app_icon.ico               # 自定义应用图标
├── LICENSE                    # MIT 开源协议
└── README.md                  # 项目说明文档
```

## 发布新版本安装包（GitHub Release）

- **方式一（GitHub 网页一键触发，最简单）**：打开仓库的 **Actions** → **Build and Release Windows Installer** → 点击 **Run workflow**，输入版本号（如 `1.0.0`）并运行，等待约 2~3 分钟后自动发布到 Releases 页面。
- **方式二（命令行打标签自动发版）**：
  ```powershell
  git tag v1.0.0
  git push origin v1.0.0
  ```
- **方式三（本机离线打包）**：安装 `pip install pyinstaller` 与 Inno Setup 6 后运行：
  ```powershell
  powershell -ExecutionPolicy Bypass -File installer\build_release.ps1 -Version 1.0.0
  ```

## 运行测试

```powershell
python -m unittest test_cleaner.py -v
```

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
