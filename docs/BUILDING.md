# 构建与重新打包

仓库中的 `app/` 是实际 `resources/app.asar` 的可读源代码（不含 `node_modules`）。  
`NetWatch.exe`、Electron/Chromium 运行时、编译后的 `node-pty` 原生模块、GeoLite2 数据库等二进制体积较大或属于第三方，不进入 Git 历史，而是随 [Releases](https://github.com/Kacumoto386/NetWatch-Portable/releases) 提供。

## 方式 A：直接使用 Release（推荐给普通用户）

下载 `NetWatch-Portable-v2.2.8-rev5-win-x64.zip`，完整解压后运行 `Start-NetWatch.cmd`。详见 [USAGE.md](USAGE.md)。

## 方式 B：在已发布版本上重打包修改后的源码（给贡献者）

需要 Node.js（仅用于 `@electron/asar` 打包）和 Windows PowerShell。以下示例在仓库根目录的上一级创建 `_build` 临时目录；请先安装/解压一份 Release 作为基础运行时。

```powershell
# 0) 变量：改成你的实际路径
$repo = 'D:\src\NetWatch-Portable'
$build = 'D:\src\_build'
$baseZip = "$env:USERPROFILE\Downloads\NetWatch-Portable-v2.2.8-rev5-win-x64.zip"

# 1) 准备打包工具和工作目录
New-Item -ItemType Directory -Force "$build\tool", "$build\base" | Out-Null
npm install --prefix "$build\tool" @electron/asar@3.4.1 --no-audit --no-fund
Expand-Archive -LiteralPath $baseZip -DestinationPath "$build\base" -Force
$asar = "$build\tool\node_modules\.bin\asar.cmd"

# 2) 解包基础 app.asar（保留其中的 node_modules / node-pty）
& $asar extract "$build\base\resources\app.asar" "$build\app-extracted"

# 3) 用仓库的可读源码覆盖 app/（不覆盖 node_modules）
robocopy "$repo\app" "$build\app-extracted" /E /XD node_modules /NFL /NDL /NJH /NJS /NP

# 4) 重新生成 app.asar；node-pty 原生二进制保持在 unpacked 目录
& $asar pack "$build\app-extracted" "$build\app-new.asar" --unpack-dir node_modules/node-pty
if ($LASTEXITCODE -ne 0) { throw 'asar pack failed' }
Copy-Item "$build\app-new.asar" "$build\base\resources\app.asar" -Force
if (Test-Path "$build\app-new.asar.unpacked") {
    Copy-Item "$build\app-new.asar.unpacked\*" "$build\base\resources\app.asar.unpacked" -Recurse -Force
}

# 5) 同步 HUD 脚本与公开启动器
Copy-Item "$repo\NetOps\*" "$build\base\NetOps\" -Force
Copy-Item "$repo\packaging\Start-NetWatch.cmd", "$repo\packaging\Check-Environment.cmd" "$build\base\" -Force
Copy-Item "$repo\packaging\tools\*" "$build\base\tools\" -Force
```

完成后从 `_build\base\Start-NetWatch.cmd` 启动测试即可。该流程不需要 Wireshark 的构建环境，因为 Wireshark 由用户自行安装，仅通过进程调用。

## 发布包内容

构建公开 Release ZIP 时：

1. 基础运行时从上一版 `NetWatch-Portable` 获取，并使用本仓库的 `packaging/` 覆盖启动器。
2. **不要**放入 `runtime\wireshark\` 或任何 Npcap 安装器；公开版不分发它们（见 [NOTICE.md](../NOTICE.md) 第 4 节）。
3. **不要**放入 `portable-data\`、`backup\` 或任何真实抓包/个人配置。
4. 可放入 `portable-seed\NetWatch\geoIPcache\*.mmdb`（随 Release 提供时须保留 MaxMind 署名与 `licenses/GeoLite2-EULA.txt`、`licenses/CC-BY-SA-4.0.txt`）。
5. 保留根目录的 `LICENSE.electron.txt`、`LICENSES.chromium.html`、`licenses/` 与 `LICENSE` / `NOTICE.md`。
6. 生成 SHA-256 清单并随 Release 发布。

## 修改前端时的快速调试

- 开发时可直接用 `npx @electron/asar extract` 解包已安装版本，覆盖修改后的 `app/` 文件再用 `asar pack` 回写。
- 渲染进程可用 Electron 的 `--remote-debugging-port` 调试；正式发布前请关闭调试端口。
- PowerShell HUD 脚本 `NetOps/Watch-Network.ps1` 保存为 **UTF-8 with BOM**，以确保 Windows PowerShell 5.1 正确解析其中的中文与制表符。修改后务必用 PowerShell 5.1 做语法检查：

```powershell
$tokens = $null
$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path '.\NetOps\Watch-Network.ps1'), [ref]$tokens, [ref]$errors)
if ($errors) { $errors | ForEach-Object { Write-Output ("{0} @ line {1}" -f $_.Message, $_.Extent.StartLineNumber) }; exit 1 }
'Syntax OK'
```

## 测试的最小范围

- `Check-Environment.cmd`：Wireshark/TShark 是否被识别、Npcap 服务状态、种子 GeoIP 文件是否存在。
- 冷启动 HUD 后是否进入 `LIVE CAPTURE`；`Q` 后底部地址详情是否隐藏；重新输入 `netwatch` 后是否恢复。
- 依次点击右下端点、左下 `TOP CONVERSATIONS` 行、按 `Tab/↑↓`，确认底部 `WIRESHARK ADDRESS DETAILS` 的 IP 同步变化。
- 按 `C` 后计数归零；`COPY` 按钮能否写入显示过滤器；`WIRESHARK ↗` 是否打开原生 Wireshark。
- 将窗口缩小到不足 40 行/184 列左右时，地址详情自动隐藏、不遮挡 HUD。

---

遇到构建问题请开 Issue，并附上 `VERSION.txt`、`app/package.json` 和错误输出。
