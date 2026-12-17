$ErrorActionPreference = 'SilentlyContinue'
$root = Split-Path -Parent $PSScriptRoot

function Write-Check {
    param([string]$Label, [bool]$Ok, [string]$Detail = '', [bool]$WarnOnly = $false)
    $tag = 'FAIL'
    $color = 'Red'
    if ($Ok) { $tag = ' OK '; $color = 'Green' }
    elseif ($WarnOnly) { $tag = 'INFO'; $color = 'Yellow' }
    Write-Host ("[{0}] {1,-28} {2}" -f $tag, $Label, $Detail) -ForegroundColor $color
}

function Find-ExternalTool {
    param([string]$Name, [string]$EnvVar)
    $candidates = @()
    if ($EnvVar) { $envValue = [Environment]::GetEnvironmentVariable($EnvVar); if ($envValue) { $candidates += $envValue } }
    if ($env:ProgramFiles) { $candidates += (Join-Path $env:ProgramFiles ('Wireshark\' + $Name)) }
    if ($env:LOCALAPPDATA) { $candidates += (Join-Path $env:LOCALAPPDATA ('Programs\Wireshark\' + $Name)) }
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { $candidates += $cmd.Source }
    foreach ($file in $candidates) { if ($file -and (Test-Path -LiteralPath $file)) { return $file } }
    return ''
}

Write-Host ''
Write-Host '  NETWATCH PORTABLE - ENVIRONMENT CHECK (PUBLIC BUILD)' -ForegroundColor Cyan
Write-Host '  ==============================================================' -ForegroundColor DarkCyan
Write-Host ("  Bundle root: {0}" -f $root)
Write-Host ("  Checked at : {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Host ''

$os = Get-CimInstance Win32_OperatingSystem
$is64 = [Environment]::Is64BitOperatingSystem
Write-Check 'Windows x64' ($is64 -and $PSVersionTable.PSVersion.Major -ge 5) ("{0} ({1})" -f $os.Caption, $os.Version)
Write-Check 'Windows PowerShell' ($PSVersionTable.PSVersion.Major -eq 5) ("{0}" -f $PSVersionTable.PSVersion)

$exe = Join-Path $root 'NetWatch.exe'
$asar = Join-Path $root 'resources\app.asar'
$mmdb = Join-Path $root 'portable-seed\NetWatch\geoIPcache\GeoLite2-City.mmdb'
$mmdbAsn = Join-Path $root 'portable-seed\NetWatch\geoIPcache\GeoLite2-ASN.mmdb'
$shellScript = Join-Path $root 'NetOps\PortableShell.ps1'
$netwatch = Join-Path $root 'NetOps\Watch-Network.ps1'

Write-Host ''
Write-Host '  Application files' -ForegroundColor DarkCyan
Write-Check 'NetWatch.exe' (Test-Path -LiteralPath $exe) $(if (Test-Path -LiteralPath $exe) { "{0:N1} MB" -f ((Get-Item -LiteralPath $exe).Length / 1MB) } else { 'missing' })
Write-Check 'resources\app.asar' (Test-Path -LiteralPath $asar) $(if (Test-Path -LiteralPath $asar) { "{0:N1} MB" -f ((Get-Item -LiteralPath $asar).Length / 1MB) } else { 'missing' })
Write-Check 'NetOps\Watch-Network.ps1' (Test-Path -LiteralPath $netwatch)
Write-Check 'NetOps\PortableShell.ps1' (Test-Path -LiteralPath $shellScript)
Write-Check 'GeoLite2-City.mmdb' (Test-Path -LiteralPath $mmdb)
Write-Check 'GeoLite2-ASN.mmdb' (Test-Path -LiteralPath $mmdbAsn)

Write-Host ''
Write-Host '  System capture stack (not bundled)' -ForegroundColor DarkCyan
$tshark = Find-ExternalTool -Name 'tshark.exe' -EnvVar 'EDEX_NETOPS_TSHARK'
$wireshark = Find-ExternalTool -Name 'Wireshark.exe' -EnvVar 'EDEX_NETOPS_WIRESHARK'
Write-Check 'Wireshark / TShark' ([bool]$tshark) $(if ($tshark) { $tshark } else { 'not found - install from https://www.wireshark.org/download.html' })
if ($tshark) {
    $verLine = (& $tshark --version 2>$null | Select-Object -First 1)
    Write-Check 'tshark version' ($verLine -match 'Wireshark') $verLine
}
Write-Check 'Wireshark GUI' ([bool]$wireshark) $(if ($wireshark) { $wireshark } else { 'not found - optional W button will be unavailable' }) $true

$npcapService = Get-Service -Name 'npcap' -ErrorAction SilentlyContinue
$npcapReady = [bool]($npcapService -and $npcapService.Status -eq 'Running')
if ($npcapReady) {
    Write-Check 'Npcap capture driver' $true ("service 'npcap' is {0}" -f $npcapService.Status)
} else {
    Write-Check 'Npcap capture driver' $false 'not running - SOCKET MODE still works' $true
}

Write-Host ''
Write-Host '  Network adapters / portable state' -ForegroundColor DarkCyan
$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
if ($adapters.Count -gt 0) {
    $adapterText = ($adapters | ForEach-Object { '{0} ({1})' -f $_.Name, $_.LinkSpeed }) -join ', '
    Write-Check 'Active network adapter' $true $adapterText
} else {
    Write-Check 'Active network adapter' $false 'no connected adapter reported'
}
$portableUserData = Join-Path $root 'portable-data\NetWatch\settings.json'
$firstRun = -not (Test-Path -LiteralPath $portableUserData)
Write-Check 'Portable profile' $true $(if ($firstRun) { 'not initialized yet - Start-NetWatch.cmd will create it' } else { 'initialized in portable-data\NetWatch' })

Write-Host ''
Write-Host '  Summary' -ForegroundColor DarkCyan
$coreOk = (Test-Path -LiteralPath $exe) -and (Test-Path -LiteralPath $asar) -and (Test-Path -LiteralPath $netwatch)
if ($coreOk) {
    Write-Host '[ OK ] Core portable files look complete. Start with Start-NetWatch.cmd.' -ForegroundColor Green
} else {
    Write-Host '[FAIL] Core files missing. Extract the whole release ZIP again.' -ForegroundColor Red
}
if ($tshark -and $npcapReady) {
    Write-Host '[ OK ] Full capture ready: Start-NetWatch.cmd auto-starts NetWatch after the intro.' -ForegroundColor Green
} elseif ($tshark) {
    Write-Host '[INFO] Wireshark found; install Npcap for live packet capture, or use SOCKET MODE.' -ForegroundColor Yellow
    Write-Host '       https://npcap.com/ (or rerun the Wireshark installer with Npcap enabled).' -ForegroundColor Yellow
} else {
    Write-Host '[INFO] Install Wireshark from https://www.wireshark.org/download.html (keep Npcap enabled).' -ForegroundColor Yellow
    Write-Host '       Then rerun Start-NetWatch.cmd. The baseline UI still opens without it.' -ForegroundColor Yellow
}
Write-Host ''
