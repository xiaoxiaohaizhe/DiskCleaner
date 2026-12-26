# DiskCleaner 项目说明

> 磁盘空间回收与垃圾清理工具，设计参照 Dism++（CBS 空间回收）、360 清理（规则库）与悟空安全（智能/深度分层、0 打扰）。
> 平台：Windows 10/11 x64；工具链：MinGW-w64 GCC 16.2；日期：2026-12-26。

## 1. 项目概览

| 项目 | 内容 |
|---|---|
| 主程序 | `D:\Tools\DiskCleaner\DiskCleaner.exe`（约 235 KB，单文件无运行依赖） |
| 源码与构建 | `D:\Tools\DiskCleaner\src\`（`DiskCleaner.cpp`、`gen_icon.py`、`icon.rc`、`build.bat`、`verify.py`） |
| 配置与日志 | `%APPDATA%\DiskCleaner\config.ini`、`cleaner.log`、`pending.txt`、`last_clean.txt` |
| 单实例保护 | 命名互斥体 `Local\DiskCleaner_SingleInstance` |
| 安全模型 | **先扫描预览 → 逐项勾选 → 二次确认 → 清理**；不自动删除个人文档 |

![DiskCleaner 主界面](screenshot.png)

## 2. 功能与界面

单窗口 GUI（990×680），工具栏按钮：

| 按钮 | 作用 |
|---|---|
| 扫描垃圾 | 遍历全部规则，统计每个清理项的文件数与大小，填入带复选框列表 |
| 清理选中 | 汇总勾选项目，弹二次确认后删除；含系统级项时按需 UAC 提权 |
| DISM 组件清理 ▾ | 标准组件清理 / 深度清理（含 `/ResetBase`），均需二次确认 |
| 大文件 / 重复文件 | 切换到分析视图，扫描指定目录（默认 `%USERPROFILE%`）中 >100 MB 大文件与 >10 MB 重复副本 |
| 全选安全项 | 只勾选风险为「安全」的项目 |
| 以管理员运行 | 重新以管理员权限启动，避免重复提权 |

列表列：分类、清理项 / 文件、大小、文件数、风险（安全 / 注意 / 高风险）、说明；底部显示选中空间与上次已释放量，以及实时日志。

## 3. 清理规则库（20 项）

### 系统与用户垃圾

| ID | 名称 | 路径 | 风险 | 管理员 | 默认勾选 |
|---|---|---|---|---|---|
| 1 | 用户临时文件 | `%LOCALAPPDATA%\Temp` | 安全 | 否 | 是 |
| 2 | 系统临时文件 | `%WINDIR%\Temp` | 安全 | 是 | 是 |
| 3 | Windows 更新下载缓存 | `SoftwareDistribution\Download` | 注意 | 是 | 否 |
| 4 | 缩略图缓存 | `Explorer\thumbcache_*.db` | 安全 | 否 | 是 |
| 5 | Windows 错误报告 | `Microsoft\Windows\WER` | 安全 | 否 | 是 |
| 6 | 崩溃转储 | `CrashDumps` | 安全 | 否 | 是 |
| 7 | 传递优化缓存 | `DeliveryOptimization\Cache` | 安全 | 否 | 是 |
| 8 | DirectX 着色器缓存 | `DirectX\UserStateManagement` | 安全 | 否 | 是 |
| 9 | 事件日志 | `winevt\Logs\*.evtx` | 注意 | 是 | 否 |
| 10 | 预取文件 | `Prefetch\*.pf` | 注意 | 是 | 否 |
| 11 | 回收站 | `SHQueryRecycleBin` / `SHEmptyRecycleBin` | 注意 | 否 | 否 |

### 浏览器与软件缓存

| ID | 名称 | 路径 | 风险 | 默认勾选 |
|---|---|---|---|---|
| 20 | Edge 浏览器缓存 | `Edge\User Data\Default\Cache` | 安全 | 是 |
| 21 | Chrome 浏览器缓存 | `Chrome\User Data\Default\Cache` | 安全 | 是 |
| 22 | Firefox 缓存 | `Firefox\Profiles\*\cache2` | 安全 | 是 |
| 23 | pip 缓存 | `pip\Cache` | 安全 | 是 |
| 24 | npm 缓存 | `npm-cache` | 安全 | 是 |
| 25 | NuGet 包缓存 | `.nuget\packages` | 注意 | 否 |
| 26 | WPS 缓存 | `WPS Office\*\cache` | 安全 | 是 |
| 27 | QQ 缓存 | `Tencent\QQ\Cache` | 安全 | 否 |
| 28 | 微信文件缓存 | `WeChat\FileStorage\Cache` | 注意 | 否 |

路径模板支持 `%ENV%` 展开与目录段通配符 `*`（如 Firefox / WPS 的多配置文件路径）；扫描跳过重解析点（junction / symlink），避免跟随链接越界。

## 4. DISM 组件清理与按需提权

- **标准组件清理**：`Dism.exe /Online /Cleanup-Image /StartComponentCleanup`，清理 WinSxS 中被取代的组件版本（参照 Dism++ 空间回收的底层机制，不直接删除 WinSxS 文件）。
- **深度组件清理**：额外加 `/ResetBase`，释放更多空间但**不可逆**，此后无法卸载已安装更新。
- 系统级清理在 **UI 线程**发起 `ShellExecuteW("runas", ...)`（避免在工作线程弹 UAC 触发 `AppHangB1`），子实例在单实例互斥体之前分发 `/cleanlist`（按待删清单删除并回写结果）或 `/dism <0|1>`；`/cleanlist` 完成后通过 `WM_CLEAN_DONE` 主动通知父窗口读取结果并重新扫描，父进程不轮询等待。

## 5. 大文件与重复文件分析

- 扫描输入框指定的目录（默认 `%USERPROFILE%`，可填 `D:\`），上限 20 万文件以防全盘扫描过久。
- **大文件**：≥ 100 MB 的文件；**重复副本**：≥ 10 MB 的文件按「大小 + 文件名」分组，再对首/尾各 64 KB 计算 FNV 哈希确认，每组保留首份、其余列为「重复副本」。
- 该视图默认**全部不勾选**，仅当用户手动勾选并二次确认后才删除。

## 6. 适用边界与已知问题

- **不可逆性**：所有删除均不可恢复；清理更新缓存后无法卸载对应补丁；清理浏览器缓存后首次访问站点变慢；`ResetBase` 影响更新回滚。
- **权限限制**：普通权限下部分系统目录无法完整扫描，列表说明会标注「需管理员」；点击清理时自动请求提权。
- **性能**：目录扫描约 2 秒；大文件分析遍历 20 万文件约 17–40 秒（受磁盘类型与缓存影响）。所有耗时任务（扫描、分析、清理、提权等待、DISM）均运行在后台工作线程，UI 线程只处理消息；任务执行期间按钮禁用、日志通过消息通知刷新，避免 Windows `AppHangB1` 无响应检测。
- **占用中文件**：正在被程序使用的缓存文件会跳过并计入「失败（占用中）」，下次重启后再扫可清理。
- **规则维护**：规则库为静态数组，新增清理项需改 `g_rules[]` 并重编译；软件版本路径变动可能使个别规则失效。

## 7. 构建与验证

```bash
cd /d/Tools/DiskCleaner/src
python gen_icon.py
windres -i icon.rc -o icon.res -O coff
g++ -municode -mwindows -O2 -std=c++17 DiskCleaner.cpp icon.res -o ../DiskCleaner.exe \
    -lcomctl32 -lshell32 -lshlwapi -ladvapi32
```

或直接运行 `build.bat`。`verify.py` 可枚举窗口、列表行数与汇总文本，辅助只读验证。

**2026-12-26 只读验证记录**：20 项规则扫描完成（约 2 秒），发现 1.28 GB 可清理数据，默认勾选 13 项 / 920.4 MB；大文件分析扫描 200,032 个候选，列出 34 项 / 12.53 GB，默认 0 勾选。未执行任何删除操作。

## 8. 许可证

本项目采用 [MIT License](LICENSE)，Copyright (c) 2026 xiaoxiaohaizhe。可自由使用、修改、分发与商用，只需保留版权声明与许可文本；软件按「现状」提供，不附带任何担保。许可范围覆盖本仓库内独立编写的源码、构建脚本、文档与 `DiskCleaner.exe`；不包含 Windows 操作系统及其组件服务（CBS/DISM）的权利。
