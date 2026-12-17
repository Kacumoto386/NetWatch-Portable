$ErrorActionPreference = 'SilentlyContinue'
$service = Get-Service -Name 'npcap' -ErrorAction SilentlyContinue
if ($service -and $service.Status -eq 'Running') { exit 0 }

Write-Host ''
Write-Host '  [NETWATCH] Npcap capture driver is not running.' -ForegroundColor Yellow
Write-Host '  This public build does not bundle or install Npcap.' -ForegroundColor DarkGray
Write-Host '  Install Wireshark from https://www.wireshark.org/download.html and keep the Npcap option enabled,' -ForegroundColor DarkGray
Write-Host '  or download Npcap from https://npcap.com/ and install it yourself.' -ForegroundColor DarkGray
Write-Host '  Without Npcap, NetWatch still runs in SOCKET MODE (real TCP/UDP sockets + adapter rates).' -ForegroundColor DarkGray
Write-Host ''
exit 1
