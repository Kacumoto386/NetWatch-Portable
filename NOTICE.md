# NetWatch Portable — 开源声明与第三方声明

## 1. 项目许可证

除另有明确说明的第三方组件外，本仓库中的 NetWatch 新增与修改代码、文档和资源以 **GNU General Public License v3.0（GPL-3.0-only）** 发布。

- 许可证全文：[LICENSE](LICENSE)（SPDX-License-Identifier: `GPL-3.0-only`）
- 你可以依照 GPL-3.0 使用、研究、修改和再分发本软件；分发衍生作品时须保留相同许可证并提供对应源代码。
- 本软件按“现状”提供，**不附带任何明示或暗示的担保**，包括但不限于适销性、特定用途适用性及不侵权担保。完整免责条款以 GPL-3.0 正文为准。

Copyright (C) 2026 Kacumoto386 and NetWatch contributors.

## 2. 上游项目：eDEX-UI

NetWatch Portable 基于 **eDEX-UI** 的代码与界面体系进行了大量修改：

- 项目：eDEX-UI — <https://github.com/GitSquared/edex-ui>
- 作者：Gabriel “Squared” Saillard 及贡献者
- 许可证：GNU GPL v3.0（GitHub 识别为 `GPL-3.0`）
- 原项目许可证：<https://github.com/GitSquared/edex-ui/blob/master/LICENSE>

本仓库保留了上游的 GPL 许可证和版权归属。NetWatch 的新增与修改部分（包括但不限于抓包情报甲板、Wireshark 地址详情、IP 情报联动、进程数据修复、公开版启动脚本等）同样以 GPL-3.0 发布。

> eDEX-UI 目前在上游仓库已归档；本项目是一个独立的社区衍生版本，与原作者无隶属关系。

## 3. 对应源代码

本仓库即 GPL 对应源代码：

- `app/`：`resources/app.asar` 中包含的前端、主进程与多线程 worker 源码（`node_modules` 不重复入库；依赖版本锁定在 `app/package.json`）。
- `NetOps/`：终端 HUD、实时抓包状态交换、TCP/UDP 连接表、SOCKET MODE、历史与信号统计。
- `packaging/`：公开版 Windows 启动器、环境检查与 Npcap 检查脚本。
- `portable-seed/`：首次启动使用的默认主题、字体、键盘布局和配置（GeoLite2 数据库因体积放于 Release 附件中，同样适用第 6 节声明）。

若你取得的是预编译 Release，可通过 `resources/app.asar` 中的 `package.json` 与 `VERSION.txt` 核对版本；将发布包中 `app.asar` 解包并移除 `node_modules` 后，应与 `app/` 的对应版本一致。

## 4. 第三方运行环境与抓包工具（由用户另行安装或随 Electron 提供）

### Wireshark / TShark

- Wireshark 是 Wireshark Foundation 的商标；本项目与 Wireshark 官方无隶属、合作或背书关系。
- 公开版仓库和 Release **不再分发** Wireshark / TShark 二进制；用户需自行从 <https://www.wireshark.org/download.html> 安装。
- 本项目仅通过命令行调用用户自行安装的 `tshark.exe`，并通过 `Wireshark.exe` 启动独立抓包窗口。
- Wireshark 本身主要按 GNU GPL v2 或更高版本（GPL-2.0-or-later）发布，其源码与许可证见 <https://www.wireshark.org/> 与 <https://gitlab.com/wireshark/wireshark>。

### Npcap

- Npcap 是 Nmap Software LLC（The Nmap Project）的**专有软件**，并非开源软件，其免费版对安装数量及再分发有许可限制。
- 公开版仓库和 Release **不包含** Npcap 安装器、驱动或二进制文件，启动脚本也不会自动下载或安装 Npcap。
- 请自行从 <https://npcap.com/> 下载安装，或在安装 Wireshark 时选择其官方提供的 Npcap 安装选项。
- 若无 Npcap，NetWatch 仍会进入 SOCKET MODE；完整抓包功能不可用。Npcap 的许可原文以 Nmap 官方为准。

### Electron / Chromium

- NetWatch 便携运行时使用 Electron 12.2.2，包含 Chromium 与 FFmpeg 等组件。
- Electron 以 MIT License 发布；Chromium 及其他第三方组件保留各自许可证。
- 发布包根目录随附 `LICENSE.electron.txt` 与 `LICENSES.chromium.html`；对应源码与版本信息见 <https://github.com/electron/electron/releases/tag/v12.2.2>。

## 5. Node / npm 依赖

`app/package.json` 中列出的依赖保留各自许可证，主要包括：

| 组件 | 版本（锁定于 app/package.json） | 许可证 / 项目 |
|---|---|---|
| `xterm`、`xterm-addon-attach`、`xterm-addon-fit`、`xterm-addon-ligatures`、`xterm-addon-webgl` | 4.14.1 / 0.6.0 / 0.5.0 / 0.5.1 / 0.11.2 | MIT · <https://github.com/xtermjs/xterm.js> |
| `node-pty` | 0.10.1 | MIT · <https://github.com/microsoft/node-pty> |
| `systeminformation` | 5.33.34 | MIT · <https://github.com/sebhildebrandt/systeminformation> |
| `ws` | 7.5.5 | MIT · <https://github.com/websockets/ws> |
| `@electron/remote` | 1.2.2 | MIT · <https://github.com/electron/remote> |
| `smoothie`、`howler`、`nanoid`、`signale`、`which`、`tail` 等 | 见 `app/package.json` | 各自保留原始许可证；详见 npm 包中的 `LICENSE` 文件 |

发布包内 `resources/app.asar` 及 `app.asar.unpacked/` 中保留了相应依赖的代码与许可证声明。`node-pty` 的 Windows 原生二进制来自其上游 MIT 项目；其来源与构建说明见上游仓库。

## 6. GeoLite2 数据（MaxMind）

发布包中的 `portable-seed/NetWatch/geoIPcache/` 包含下列未修改的 MaxMind GeoLite2 数据库：

- `GeoLite2-City.mmdb`
- `GeoLite2-ASN.mmdb`
- `GeoLite2-Country.mmdb`

**Attribution（required by MaxMind）：**

> This product includes GeoLite2 data created by MaxMind, available from <https://www.maxmind.com>.

- GeoLite2 End User License Agreement：`licenses/GeoLite2-EULA.txt`（原文 <https://www.maxmind.com/en/geolite2/eula>）
- Creative Commons Attribution-ShareAlike 4.0 International（CC BY-SA 4.0）：`licenses/CC-BY-SA-4.0.txt` 及 <https://creativecommons.org/licenses/by-sa/4.0/>
- GeoLite2 数据库未经修改，遵循 CC BY-SA 4.0 及其 EULA；本项目仅将其作为离线数据文件随 Release 提供。仓库源码不重复存放二进制数据库，可从同一 Release 附件获取。
- GeoLite2 数据仅用于大致地理定位展示，**不得**用于识别或定位具体家庭、个人或街道地址，也不得用于 FCRA 目的（详见 EULA）。

## 7. 其他资源

- 字体 `Fira Mono` / `Fira Code`、`United Sans` 等来自 eDEX-UI 资源集合，遵循各自原始许可证；相关字体文件位于 `app/assets/fonts/`。
- 图标映射数据 `app/assets/icons/file-icons.json` 基于 Font Awesome Free 5.15.4（图标 CC BY 4.0，字体 SIL OFL 1.1，代码 MIT），文件内保留原始注释。
- 地球数据 `app/assets/misc/grid.json` 等资源来自 eDEX-UI 上游，遵循上游仓库许可证。

## 8. 商标与免责声明

- “Wireshark” 是其权利人的商标，本项目仅在说明兼容性与调用方式时使用该名称。
- “Npcap”“Nmap” 是 Nmap Software LLC 的商标/名称，本项目不声称得到其认可或合作。
- GeoLite2 是 MaxMind, Inc. 的产品名称。
- 其他产品名称可能是其各自所有者的商标。

## 9. 安全与使用边界

- 仅在你拥有网络或已获得明确授权的环境中使用抓包功能。
- NetWatch 仅绑定本机回环地址 `127.0.0.1` 的终端通信端口（默认 3000，额外标签页使用后续端口）；**不要把终端端口暴露到公网**。
- 本项目是本地观测与教学分析工具，不保证抓包数据的完整性、准确性或适用于任何特定目的。

---

**English summary:** NetWatch Portable is free software licensed under GPL-3.0-only, derived from eDEX-UI (GPL-3.0). It does not bundle Wireshark or Npcap; install them separately from their official sources. GeoLite2 databases, when included in a release, are provided under MaxMind's GeoLite2 EULA and CC BY-SA 4.0, with the attribution above. See `LICENSE` and this file for details.
