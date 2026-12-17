# NetWatch Portable 使用说明

适用版本：**NetWatch Portable 2.2.8 · rev5**（Windows 10/11 x64）

## 1. 先安装抓包环境

公开版发布包**不包含 Wireshark 和 Npcap**：

1. 打开 <https://www.wireshark.org/download.html> 下载并安装 Wireshark。推荐版本 **4.6.10**；安装向导中保留 **Install Npcap** 勾选（如果系统已装 Npcap，可跳过）。
2. 若安装 Wireshark 时没有选择 Npcap，可另行从 <https://npcap.com/> 安装。
3. 安装完成后，在 PowerShell 中确认：

   ```powershell
   & 'C:\Program Files\Wireshark\tshark.exe' --version
   ```

   第一行应包含 `TShark (Wireshark) 4.6.10` 或更高版本。

> 没有 Npcap 时程序不会崩溃：仍可在 SOCKET 模式下查看真实连接表和网卡速率，但不会出现数据包解析和协议占比。
>
> NetWatch 与 Wireshark 官方、Nmap Project 均无隶属关系；Wireshark/Npcap 的许可与再分发限制见 [NOTICE.md](../NOTICE.md)。

## 2. 首次启动

1. 将 Release ZIP **完整解压**到可写目录，例如 `D:\tools\NetWatch-Portable`。不要只把 `NetWatch.exe` 复制出来。
2. 双击 **`Start-NetWatch.cmd`**。
   - 启动器会自动在 `%ProgramFiles%\Wireshark`、`%LOCALAPPDATA%\Programs\Wireshark` 和 `PATH` 中寻找 `tshark.exe` / `Wireshark.exe`。
   - 首次启动会创建 `portable-data\NetWatch` 配置与缓存，随后显示入场标题并进入全屏界面。
   - 等待约 5–15 秒，终端自动执行 `netwatch`，出现 `LIVE NETWORK TELEMETRY` 即启动成功。
3. 不确定环境时，先双击 **`Check-Environment.cmd`**，按输出检查 Windows、应用文件、Wireshark、Npcap 和活动网卡。

直接运行 `NetWatch.exe` 不会自动启动 HUD；若直接运行，请在终端里手工输入 `netwatch`。

### Wireshark 安装位置不在默认目录？

启动前在同一个命令行窗口设置（路径换成你的实际安装位置）：

```powershell
$env:EDEX_NETOPS_TSHARK = 'D:\Apps\Wireshark\tshark.exe'
$env:EDEX_NETOPS_WIRESHARK = 'D:\Apps\Wireshark\Wireshark.exe'
.\Start-NetWatch.cmd
```

`Start-NetWatch.cmd` 会优先使用这两个环境变量指向的路径。

## 3. 界面说明

### MAIN 终端 HUD

- 顶部：网卡、Wireshark 版本、抓包时长、总帧数、当前目标、实时下载/上传/包速率、TCP 套接字数量
- `LIVE PACKET STREAM`：实时解析的数据包流（时间、方向、协议、长度、源/目的、协议信息）
- `TCP CONNECTIONS`：活动 TCP 连接（Established / Listen / All）
- `LIVE FLOW RADAR / PROTOCOL MIX`：当前最忙 flow 和按包数统计的协议占比

### CAPTURE INTELLIGENCE（左下）

整轮抓包的汇总甲板：

| 区域 | 含义 |
|---|---|
| Captured Frames / Capture Volume / Session Time / Live Throughput | 本轮帧数、总字节、时长与当前速率 |
| Traffic Mix | 按**字节占比**排序的协议分布 |
| Top Conversations | 按总字节排序的会话；行内显示进程、TCP/UDP、本地端口 → 远端端点；**可点击选中** |
| Packet Signals | DNS 查询、TLS Client Hello、HTTP 请求、TCP Reset、重传、ICMP 错误计数 |
| Recent Highlights | 去重后的最近事件；点击 `C` 时一并清零 |
| Quick Read | 当前主协议、最忙会话与异常数量的一句话总结 |

### WIRESHARK ADDRESS DETAILS（选中地址详情）

位于 MAIN 终端 HUD 下方的空余行内。选中地址后显示：

- `地址 / 范围 / DNS PTR / TLS SNI / OWNER`
- `WIRESHARK ENDPOINT COUNTERS`
  - Packets、Bytes 及占本次抓包的比例
  - Last Seen、First Seen、持续时间
  - `PEER → LOCAL`（对端发来）与 `LOCAL → PEER`（本机发去）的包数与字节数
- `GEOIP / ASN`：本地 GeoLite2 提供的国家、城市/地区、ASN、组织
- `SERVICES · PROTOCOLS · DISPLAY FILTER`：协议占比、Top Ports/服务名、Wireshark 显示过滤器
- `COPY`：复制显示过滤器（例如 `ip.addr == 203.0.113.10`）
- `WIRESHARK ↗`：打开带 `host <当前地址>` 抓包过滤器的原生 Wireshark 窗口

**如何切换目标：**

1. 点击右侧 `ACTIVE ENDPOINTS` 的任意一行；
2. 或点击左下 `TOP CONVERSATIONS` 的任意一行（选中行变黄色）；
3. 或在 HUD 中按 `Tab` / `↑` / `↓`。

切换后，右侧目标详情、HUD 高亮与底部地址详情会同步更新。退出 `netwatch`（`Q`）后地址详情自动隐藏；窗口过小、没有 Npcap、或处于 SOCKET 模式时也会自动隐藏，不遮挡 HUD。

### 右侧面板

- **NETWORK STATUS**：活动网卡、本地 WLAN IP（或查询到的公网出口 IP）、TCP 建连时延
- **WORLD VIEW**：点阵旋转地球与端点位置点（来自本地 GeoLite2）
- **NETWORK TRAFFIC**：实时上下行曲线与累计字节
- **IP INTELLIGENCE DECK**：可点击活动端点列表、目标详情与 Wireshark 快捷按钮

### 左侧面板

- 时钟、系统信息、CPU/内存图表、TOP PROCESSES
- 点击 `TOP PROCESSES` 可打开完整 Active Processes 列表，并可点击表头排序

## 4. HUD 快捷键

| 按键 | 动作 |
|---|---|
| `W` | 为当前目标 IP 启动 Wireshark GUI（`host <ip>` 抓包过滤器） |
| `L` | 切换 socket 视图：ESTABLISHED → LISTEN → ALL |
| `Tab` / `Shift+Tab` | 在活动目标间前后循环 |
| `↑` / `↓` | 在活动目标间前后循环 |
| `C` | 清零本轮计数器、流量窗口、flow、协议统计和信号计数 |
| `Q` 或 `Ctrl+C` | 退出 HUD，回到 PowerShell 提示符 |

普通 PowerShell 状态下：输入 `netwatch` 可重新启动 HUD；`Q` 退出后按 `Alt+F4` 关闭主窗口。

## 5. 两种运行模式

### 完整抓包模式

需要 Wireshark/TShark + 正在运行的 Npcap 服务。终端自动选取一个处于 Up 状态的非回环活动网卡并进行实时抓包。

### SOCKET MODE

当 Npcap 未安装/未运行/权限不足时自动回退：

- 仍显示真实 Windows TCP/UDP 套接字、进程归属、状态；
- 仍显示网卡实时收发速率与右侧三块面板的基础信息；
- 不显示原始数据包、协议解码、左下抓包甲板、底部地址详情；
- 修复 Npcap 后，退出 HUD 并重新运行 `netwatch` 即可回到完整模式。

## 6. 数据、隐私与重置

- 应用目录内 `portable-data\` 保存所有设置、缓存、日志、`netops\live.json`、`selection.json`；不会写入系统 AppData 的用户配置。
- `live.json` 只是本机临时状态文件，**不要手工编辑**；它是右侧、左下和底部面板的数据来源。
- 应用没有账号、云端后台、遥测或分析 SDK。为显示公网出口 IP，会尝试访问 `api.ip.sb`、`ipinfo.io`、`myip.ipip.net`；失败时显示本地 IP，不上传端点列表。
- 原 eDEX-UI 的更新检查会访问 GitHub API；除此之外无应用级上报。
- **重置**：退出程序 → 删除整个 `portable-data\` 目录 → 再运行 `Start-NetWatch.cmd`，会从 `portable-seed\` 重新生成。
- **迁移**：退出程序后复制整个文件夹（或只复制 Release ZIP）。

## 7. 故障排查

| 现象 | 处理 |
|---|---|
| 终端报「未找到 tshark.exe」 | 安装 Wireshark，或设置 `EDEX_NETOPS_TSHARK` / `EDEX_NETOPS_WIRESHARK` 后重新运行 `Start-NetWatch.cmd` |
| 出现 `SOCKET MODE`、没有数据包流 | 确认 `Get-Service npcap` 为 Running；重开终端/重装 Wireshark 并启用 Npcap；部分 Win10 需重启一次 |
| 左下抓包甲板显示 SOCKET MODE 提示 | 无 Npcap 时的正常降级说明，安装/启用 Npcap 后重启 HUD |
| 底部地址详情不显示 | 确认终端窗口足够大（Main 终端至少有 40 行高度/184 列左右，即 2560×1440 全屏）；或先点击一个端点/会话行 |
| `WIRESHARK ↗` 无反应 | 没找到 `Wireshark.exe`；按「Wireshark 安装位置不在默认目录」设置变量，或直接手动打开 Wireshark |
| 左侧 TOP PROCESSES 为空 | 运行 `Check-Environment.cmd`；确认便携包完整、未被杀毒软件隔离其中的 `PowerShell` 调用 |
| 窗口不是预期的全屏 | 关闭程序，编辑 `portable-data\NetWatch\settings.json` 的 `forceFullscreen` / `allowWindowed` 后重启 |
| 想恢复默认设置 | 退出程序后删除 `portable-data\`（会丢失自定义主题、键盘等便携配置） |

## 8. 手动验证命令

```powershell
# 版本
Get-Item .\NetWatch.exe | Select-Object -ExpandProperty VersionInfo | Select-Object ProductVersion,FileVersion

# 查看 HUD 脚本语法（Windows PowerShell 5.1）
powershell.exe -NoProfile -Command "$t=$null; $e=$null; [void][Management.Automation.Language.Parser]::ParseFile((Resolve-Path '.\NetOps\Watch-Network.ps1'),[ref]$t,[ref]$e); if($e){$e; exit 1}else{'syntax ok'}"

# 仅做一轮采样并打印 HUD（可选；不进入交互式循环）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\NetOps\Watch-Network.ps1 -Once -Width 151 -Height 33
```

如项目对你有帮助，欢迎在 GitHub 点 Star、提交 Issue 或 PR。
