# NetWatch portable PowerShell 5.1 startup profile.
# Loaded by the bundled shell runtime; it does not modify the user's PowerShell profile.

$global:EDEX_NETWATCH_SCRIPT = Join-Path $PSScriptRoot 'Watch-Network.ps1'

function global:netwatch {
    # If the capture driver is missing, offer a one-time UAC install attempt.
    # Declining it is non-fatal: Watch-Network.ps1 falls back to SOCKET MODE.
    $ensure = Join-Path (Split-Path -Parent $global:EDEX_NETWATCH_SCRIPT) 'tools\Ensure-Npcap.ps1'
    if ($env:EDEX_NETWATCH_SKIP_AUTOENSURE -ne '1' -and (Test-Path -LiteralPath $ensure)) {
        $npcap = Get-Service -Name 'npcap' -ErrorAction SilentlyContinue
        if (-not ($npcap -and $npcap.Status -eq 'Running')) {
            try { & powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $ensure } catch { }
        }
    }
    & $global:EDEX_NETWATCH_SCRIPT @args
}

try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }
$OutputEncoding = New-Object System.Text.UTF8Encoding($false)

Write-Host ''
Write-Host '  NETWATCH // PORTABLE NETWORK OPERATIONS CONSOLE' -ForegroundColor Cyan
Write-Host ('  Windows PowerShell {0}  |  Packet HUD + IP Deck + Live Right Panel' -f $PSVersionTable.PSVersion) -ForegroundColor DarkGray
Write-Host '  Type ' -NoNewline -ForegroundColor DarkGray
Write-Host 'netwatch' -NoNewline -ForegroundColor Cyan
Write-Host ' and press Enter to start live network telemetry.' -ForegroundColor DarkGray
Write-Host ''

if ($env:EDEX_NETWATCH_AUTORUN -eq '1') {
    if (Test-Path -LiteralPath $global:EDEX_NETWATCH_SCRIPT) {
        Write-Host '  Starting NetWatch telemetry...' -ForegroundColor Green
        Start-Sleep -Milliseconds 450
        netwatch
    }
}
