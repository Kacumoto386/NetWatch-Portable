# Changelog

## v2.2.8-rev5 — 2026-12-17

- 新增 **WIRESHARK ADDRESS DETAILS**：MAIN 终端 HUD 下方空闲行内的地址详情面板
  - 地址范围、反向 DNS PTR、TLS SNI、owner 进程、socket 数量与状态
  - 端点总计（Packets / Bytes / 占抓包比例 / First Seen / Last Seen）以及双向包数、字节数
  - GeoLite2 City / ASN：国家、城市、地区、ASN、组织
  - 协议占比、Top Ports、可复制 Wireshark 显示过滤器、原生 Wireshark 快捷按钮
- **TOP CONVERSATIONS** 行可点击选中，与右下端点列表、HUD `Tab/↑↓` 保持同步；选中行黄色高亮。
- 修复 HUD 帧下方旧 footer/notice 文字残留（`ESC[J` 清屏）。
- `live.json` host 记录新增 `packetsSent / packetsRecv / sni`；`Watch-Network.ps1` 版本 1.3。
- 反向 DNS 超时提高至 5s；失败结果 10s 后重试，避免启动初期偶发解析失败长期不更新。
- 公开版启动器不再捆绑或自动安装 Npcap；Wireshark / Npcap 由用户从官方渠道安装（见 NOTICE.md）。

## v2.2.8-rev4 — 2026-12-17

- 左下文件夹浏览器替换为 **CAPTURE INTELLIGENCE / 抓包情报甲板**
  - 4 个抓包 KPI、按字节协议分布、Top Conversations、Packet Signals、Quick Read
  - 整轮协议字节/包数、Top Flows、DNS/TLS/HTTP/TCP Reset/Retransmit/ICMP Error 统计
- 修复 `TOP PROCESSES` 和 `TASKS` 无数据
  - `systeminformation` 5.9.7 → 5.33.34（Windows 11 无 `wmic` 导致旧版返回空列表）
  - 过滤 PID 0 `System Idle Process`，保留同名进程聚合与完整进程弹窗
- 修复窄终端首帧 HUD 启动错误（`Fit-Plain '─' * $usable` 需要括号）
- 保留无 Npcap 的 SOCKET MODE；更新使用说明与预览图

## v2.2.8-rev3 — 2026-12-17

- 品牌清理为 NetWatch；便携目录内保存 `portable-data`
- 集成 Wireshark 4.6.10、Npcap 自动引导与 SOCKET MODE 回退（此历史版本曾捆绑第三方安装包；rev5 公开版已移除）
- 新增右侧 IP INTELLIGENCE DECK、实时端点列表与目标联动

> rev5 是首个公开仓库版本。旧 rev3 / rev4 中可能包含的 Wireshark/Npcap 二进制不会进入公开 Release；如需历史完整包，请遵守 [NOTICE.md](NOTICE.md) 中第三方许可自行取得。
