# NetWatch Portable

**面向 Windows 的便携式实时网络观测工作台** —— 把终端 HUD、抓包情报甲板、IP 端点情报和 Wireshark 地址详情放进同一块屏幕。

- 平台：Windows 10 / 11 x64
- 版本：NetWatch Portable 2.2.8 · rev5
- 许可证：[GNU GPL v3.0](LICENSE)
- 上游基础：[eDEX-UI](https://github.com/GitSquared/edex-ui)（GPL-3.0），本项目做了大量二次开发
- 发布包：[GitHub Releases](https://github.com/Kacumoto386/NetWatch-Portable/releases)

![NetWatch 界面结构示意（示例数据）](docs/assets/netwatch-demo.svg)

> 图中为界面布局示意；真实运行时所有地址、流量和进程来自本机当前会话。

---

## 功能亮点

### 1. MAIN 终端 HUD

使用外部安装的 **Wireshark / TShark** 实时抓取活动网卡（Npcap 驱动）：

- 实时数据包流（时间、方向、协议、长度、源/目的地址、Wireshark 协议信息）
- 下载 / 上传速率、PPS、TCP 连接表、活跃 flow 排行、协议占比
- `W` 直接拉起带 `host <当前目标IP>` 过滤器的原生 Wireshark
- 没有 Npcap 时自动回退到 **SOCKET MODE**：真实 TCP/UDP 套接字 + 网卡计数/速率仍可用

### 2. CAPTURE INTELLIGENCE（左下抓包情报甲板）

取代默认的文件浏览器，展示整轮抓包的关键上下文：

- 已抓帧数、抓包总量、会话时长、实时吞吐
- **Traffic Mix**：按字节占比排序的协议分布
- **Top Conversations**：最忙的 TCP/UDP 会话，含本地端口 → 远端端点、所属进程、流量条；**点击任一行即可设为当前目标**
- **Packet Signals**：DNS 查询、TLS Client Hello、HTTP 请求、TCP Reset、重传、ICMP 错误计数及去重后的最近事件
- **Quick Read**：自动提炼当前主协议、最忙会话与异常数量

### 3. WIRESHARK ADDRESS DETAILS（终端底部地址详情）

选中右下列表或左下会话行，或在 HUD 中按 `Tab / ↑↓` 后，终端 HUD 下方的地址详情面板会随目标实时更新：

- 地址范围、反向 DNS PTR、TLS Client Hello 中观察到的 SNI、所属进程、socket 数量与 TCP 状态
- Wireshark 风格端点计数：Packets、Bytes、占抓包比例、First / Last Seen、持续时间
- `PEER → LOCAL` 与 `LOCAL → PEER` 两个方向的包数和字节数
- 本地 GeoLite2 City / ASN：国家、城市/地区、ASN、组织
- 协议占比、端口与服务名
- 可一键复制的 Wireshark 显示过滤器（`ip.addr == …` / `ipv6.addr == …`）
- `WIRESHARK ↗` 打开原生 Wireshark 并按当前地址定向抓包

### 4. 其他面板

- **IP INTELLIGENCE DECK（右下）**：活动端点列表、当前目标详情、进程、协议、端口、服务
- **NETWORK STATUS**：活动网卡、公网出口 IPv4、TCP 连接时延
- **WORLD VIEW**：点阵旋转地球与端点 GeoIP 标记
- **NETWORK TRAFFIC**：实时上下行曲线与累计
- **TOP PROCESSES**：真实进程排行；点击可打开完整进程列表（按列排序）

---

## 快速开始

> 公开版发布包**不分发 Wireshark 和 Npcap**。这是为了遵守 Npcap 的再分发许可；请像安装普通工具一样，从官方安装它们。

### 1. 环境要求

- Windows 10 / 11 x64，自带 Windows PowerShell 5.1
- [Wireshark](https://www.wireshark.org/download.html)（测试版本 **4.6.10**；安装时保留 **Npcap** 选项，或另行从 [npcap.com](https://npcap.com/) 安装）
- 无需安装 Node.js、Python、.NET SDK 或配置系统 PowerShell Profile

### 2. 下载并运行

1. 打开 [Releases](https://github.com/Kacumoto386/NetWatch-Portable/releases)，下载 `NetWatch-Portable-v2.2.8-rev5-win-x64.zip`。
2. **完整解压**到任意本地可写目录，例如 `D:\tools\NetWatch-Portable`（不要只复制 exe）。
3. 如尚未安装，先按上面的「环境要求」安装 Wireshark / Npcap。
4. 双击包根目录的 **`Start-NetWatch.cmd`**（不要先双击 `NetWatch.exe`）。
5. 首次启动会创建 `portable-data\NetWatch`，等待约 5–15 秒后进入全屏界面并自动运行 `netwatch`。
6. 若环境不确定，双击 `Check-Environment.cmd` 查看 Windows、应用文件、Wireshark、Npcap、网卡检查结果。

也可以从 PowerShell 运行（便于查看提示）：

```powershell
.\Check-Environment.cmd
.\Start-NetWatch.cmd
```

### 3. 常用操作

| 操作 | 说明 |
|---|---|
| 点击右侧 `ACTIVE ENDPOINTS` 行 | 选中目标；终端焦点、右下详情、底部 Wireshark 地址详情同步更新 |
| 点击左下 `TOP CONVERSATIONS` 行 | 同样选中该会话的远端地址 |
| `Tab` / `↑` / `↓` | 在 HUD 中循环切换目标 IP |
| `W` | 用原生 Wireshark 抓取当前目标（显示过滤器 `host <IP>`） |
| `L` | 在 `ESTABLISHED` / `LISTEN` / `ALL` socket 视图间切换 |
| `C` | 清零本轮抓包计数、flow 和面板统计 |
| `Q` | 退出 `netwatch` HUD，回到普通 PowerShell |
| 底部 `COPY` | 复制 `ip.addr == …` 显示过滤器，可直接粘贴到 Wireshark |
| 底部 `WIRESHARK ↗` | 等价于 `W`，为当前地址打开原生 Wireshark 实时抓包 |

更完整的界面说明、模式差异、故障排查见 **[使用说明](docs/USAGE.md)**。

---

## 两种抓包模式

| 模式 | 条件 | 可用内容 |
|---|---|---|
| **完整抓包模式** | 已安装 Wireshark + 正在运行的 Npcap | 数据包流、协议混排、Wireshark 地址详情、会话排行、信号计数、Wireshark GUI |
| **SOCKET MODE** | 没有或无法加载 Npcap | 真实活动 TCP/UDP 套接字、进程归属、网卡收发速率；协议解析 / 原始包 / 抓包信号不可用 |

`Start-NetWatch.cmd` 会在常见位置（`%ProgramFiles%\Wireshark`、`%LOCALAPPDATA%\Programs\Wireshark`、`PATH`）寻找 `tshark.exe` / `Wireshark.exe`，也支持在启动前设置：

```powershell
$env:EDEX_NETOPS_TSHARK = 'C:\Program Files\Wireshark\tshark.exe'
$env:EDEX_NETOPS_WIRESHARK = 'C:\Program Files\Wireshark\Wireshark.exe'
```

---

## 从源码与仓库结构

仓库只保存源码、脚本和说明文档；Electron 运行时、字体/数据库等大文件由 Releases 提供，不写入 Git 历史。

```text
NetWatch-Portable/
├─ app/                      # resources/app.asar 解包后的前端/主进程源码（不含 node_modules）
├─ NetOps/                   # PowerShell HUD、遥测状态交换、SOCKET MODE、连接表
├─ packaging/                # 公开版启动器、环境检查（不包含任何 Npcap 安装器）
├─ portable-seed/            # 默认配置、主题、键盘布局；GeoLite2 数据库在 Release 中提供
├─ docs/                     # 使用说明、构建说明、界面示意图
├─ licenses/                 # GeoLite2 EULA、CC BY-SA 4.0 等
├─ NOTICE.md                 # 开源声明、上游归属、第三方组件与商标声明
├─ LICENSE                   # GNU GPL v3.0
└─ VERSION.txt               # 版本与 app.asar 校验值
```

- **前端源码**：[`app/`](app)
- **终端 HUD / 抓包脚本**：[`NetOps/Watch-Network.ps1`](NetOps/Watch-Network.ps1)、[`NetOps/PortableShell.ps1`](NetOps/PortableShell.ps1)
- **公开版启动器**：[`packaging/Start-NetWatch.cmd`](packaging/Start-NetWatch.cmd)
- **构建 / 重打包说明**：[`docs/BUILDING.md`](docs/BUILDING.md)

本项目的修改部分以 **GPL-3.0** 发布；原 eDEX-UI 的版权与许可证、第三方组件、GeoLite2 署名、Wireshark/Npcap 商标声明见 **[NOTICE.md](NOTICE.md)**。

---

## 数据与隐私

- 本工具是本地桌面应用，没有账号、云端后台、遥测或分析 SDK。
- 运行数据仅保存在本目录 `portable-data\`；`netops\live.json` 是本机实时抓包的 JSON 快照，由本机的右侧/左下/底部面板读取。
- 为显示「NETWORK STATUS」公网 IP，程序会按顺序尝试 `api.ip.sb`、`ipinfo.io`、`myip.ipip.net` 的公开 IP 查询；不会上传端点列表。失败时回退到本地 WLAN IP。
- 原 eDEX-UI 的更新检查会访问 GitHub API；不参与任何数据采集。
- 卸载 / 重置：退出程序后删除整个 `portable-data\` 目录（下次启动会从 `portable-seed` 重新生成）。
- 发布包中的 `GeoLite2-City.mmdb`、`GeoLite2-ASN.mmdb` 来自 [MaxMind GeoLite2](https://www.maxmind.com/)，遵循其 EULA 与 CC BY-SA 4.0；署名见 NOTICE.md。

---

## 开源声明（摘要）

- **Project license**: [GNU General Public License v3.0](LICENSE)（SPDX：`GPL-3.0-only`）。
- **Based on**: eDEX-UI — Copyright (C) Gabriel “Squared” Saillard and contributors；GPL-3.0；<https://github.com/GitSquared/edex-ui>。
- **NetWatch modifications**: Copyright (C) 2026 Kacumoto386 and contributors。
- **Wireshark / TShark**: 由用户自行安装的独立程序，GPL-2.0-or-later；本项目不包含其二进制或源码，与 Wireshark 官方无隶属或背书关系。
- **Npcap**: Nmap Software LLC 的专有软件；本项目不包含、不自动安装、不再分发 Npcap。请自行从官方渠道获取。
- **GeoLite2**: “This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com”。数据库以 CC BY-SA 4.0 提供，详见 `licenses/GeoLite2-EULA.txt` 与 `licenses/CC-BY-SA-4.0.txt`。
- **完整声明**：[NOTICE.md](NOTICE.md)

本软件按“现状”提供，不附带任何明示或暗示的担保；详见 GPL-3.0 及 `NOTICE.md`。

---

## 贡献与问题反馈

欢迎在 [Issues](https://github.com/Kacumoto386/NetWatch-Portable/issues) 反馈问题或提交 Pull Request。提交代码即表示你同意以 GPL-3.0 授权你的贡献。

如果这个项目对你有帮助，欢迎给个 Star。
