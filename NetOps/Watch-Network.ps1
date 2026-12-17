<#
    NETWATCH - live network operations HUD for Windows PowerShell 5.1
    Runs inside the NetWatch terminal, using the installed Wireshark tshark
    for live packet capture and Windows TCP/UDP tables for connection state.
#>
[CmdletBinding()]
param(
    [string]$Interface = '',
    [string]$TsharkPath = '',
    [string]$WiresharkPath = '',
    [int]$RefreshMs = 500,
    [int]$WarmupSeconds = 2,
    [switch]$Once,
    [int]$Width = 0,
    [int]$Height = 0
)

$script:VERSION = '1.3'
$script:ESC = [char]27
$script:RESET = "$($script:ESC)[0m"
$script:PALETTE = @{
    titleBar   = '1;38;2;225;250;255;48;2;0;82;105'
    cyan       = '38;2;0;229;255'
    cyanBold   = '1;38;2;90;242;255'
    cyanSoft   = '38;2;100;215;225'
    teal       = '38;2;0;170;185'
    tealSoft   = '38;2;70;180;190'
    dim        = '38;2;85;135;148'
    dimmer     = '38;2;52;92;105'
    green      = '38;2;60;245;160'
    greenBold  = '1;38;2;70;255;170'
    white      = '38;2;205;240;248'
    whiteBold  = '1;38;2;230;250;255'
    muted      = '38;2;140;190;205'
    yellow     = '38;2;255;215;100'
    orange     = '38;2;255;160;70'
    red        = '38;2;255;90;120'
    redBold    = '1;38;2;255;100;130'
    magenta    = '38;2;222;125;255'
    magentaBold= '1;38;2;235;140;255'
    purple     = '38;2;170;135;255'
    blue       = '38;2;105;175;255'
}

function Paint {
    param([string]$Text, [string]$Style = 'white')
    $code = $script:PALETTE[$Style]
    if (-not $code) { $code = $script:PALETTE['white'] }
    if ($null -eq $Text) { $Text = '' }
    return $script:ESC + '[' + $code + 'm' + $Text + $script:RESET
}

function Strip-Ansi {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    return [regex]::Replace($Text, '\x1B\[[0-9;?]*[A-Za-z]', '')
}

function Get-PlainLength {
    param([string]$Text)
    return (Strip-Ansi $Text).Length
}

function Fit-Plain {
    param([AllowNull()][string]$Text, [int]$Width)
    if ($Width -le 0) { return '' }
    if ($null -eq $Text) { $Text = '' }
    $clean = [regex]::Replace([string]$Text, '[\x00-\x1F\x7F]+', ' ')
    if ($clean.Length -gt $Width) {
        if ($Width -eq 1) { return '…' }
        return $clean.Substring(0, $Width - 1) + '…'
    }
    return $clean.PadRight($Width)
}

function Pad-Colored {
    param([string]$Colored, [int]$Width)
    $len = Get-PlainLength $Colored
    if ($len -ge $Width) { return $Colored }
    return $Colored + (' ' * ($Width - $len))
}

function Format-Rate {
    param([double]$BytesPerSecond)
    if ($BytesPerSecond -ge 1GB) { return ('{0:0.00} GB/s' -f ($BytesPerSecond / 1GB)) }
    if ($BytesPerSecond -ge 1MB) { return ('{0:0.00} MB/s' -f ($BytesPerSecond / 1MB)) }
    if ($BytesPerSecond -ge 1KB) { return ('{0:0.0} KB/s' -f ($BytesPerSecond / 1KB)) }
    return ('{0:0} B/s' -f $BytesPerSecond)
}

function Format-ShortBytes {
    param([double]$Bytes)
    if ($Bytes -ge 1GB) { return ('{0:0.0}G' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) {
        $v = $Bytes / 1MB
        if ($v -ge 100) { return ('{0:0}M' -f $v) }
        return ('{0:0.0}M' -f $v)
    }
    if ($Bytes -ge 1KB) {
        $v = $Bytes / 1KB
        if ($v -ge 100) { return ('{0:0}K' -f $v) }
        return ('{0:0.0}K' -f $v)
    }
    return ('{0:0}B' -f $Bytes)
}

function Format-Endpoint {
    param([AllowNull()][string]$Address, [AllowNull()][string]$Port)
    if ([string]::IsNullOrWhiteSpace($Address)) { return '*' }
    if ([string]::IsNullOrWhiteSpace($Port)) { return $Address }
    if ($Address.Contains(':')) { return ('[{0}]:{1}' -f $Address, $Port) }
    return ('{0}:{1}' -f $Address, $Port)
}

function Get-ProtoColor {
    param([string]$Protocol)
    $p = ([string]$Protocol).ToUpperInvariant()
    if ($p -eq 'TCP') { return 'cyan' }
    if ($p -match 'TLS|SSL|QUIC|HTTP|HTTPS') { return 'green' }
    if ($p -match '^DNS$|MDNS|LLMNR|NBNS') { return 'purple' }
    if ($p -match 'ICMP') { return 'yellow' }
    if ($p -match '^ARP$') { return 'orange' }
    if ($p -match '^UDP$') { return 'blue' }
    if ($p -match 'DHCP|BOOTP') { return 'magenta' }
    if ($p -match 'TCP|ACK|SYN') { return 'cyanSoft' }
    return 'muted'
}

function Get-StateColor {
    param([string]$State)
    switch ($State) {
        'Established' { return 'greenBold' }
        'Listen' { return 'cyan' }
        'TimeWait' { return 'dim' }
        'CloseWait' { return 'yellow' }
        'FinWait1' { return 'orange' }
        'FinWait2' { return 'orange' }
        'LastAck' { return 'orange' }
        'Closing' { return 'red' }
        'Bound' { return 'dimmer' }
        default { return 'muted' }
    }
}

function Find-Tshark {
    param([string]$Preferred)
    $candidates = New-Object System.Collections.ArrayList
    if (-not [string]::IsNullOrWhiteSpace($Preferred)) { [void]$candidates.Add($Preferred) }
    if ($env:EDEX_NETOPS_TSHARK) { [void]$candidates.Add($env:EDEX_NETOPS_TSHARK) }
    if ($PSScriptRoot) { [void]$candidates.Add((Join-Path $PSScriptRoot '..\runtime\wireshark\tshark.exe')) }
    if ($env:ProgramFiles) { [void]$candidates.Add((Join-Path $env:ProgramFiles 'Wireshark\tshark.exe')) }
    $cmd = Get-Command 'tshark.exe' -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { [void]$candidates.Add($cmd.Source) }
    [void]$candidates.Add('E:\Program Files\Wireshark\tshark.exe')
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate)) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }
    throw '未找到 tshark.exe。请确认便携包 runtime\wireshark\tshark.exe 完整，或本机已安装 Wireshark。'
}

function Get-TsharkVersion {
    param([string]$Tshark)
    try {
        $line = & $Tshark --version 2>$null | Select-Object -First 1
        if ($line -match 'TShark \(Wireshark\)\s+([^\s]+)') { return $Matches[1] }
    } catch { }
    return 'unknown'
}

function Resolve-CaptureInterface {
    param([string]$Tshark, [string]$Requested)
    $lines = @()
    try { $lines = @(& $Tshark -D 2>$null) } catch { throw "无法列出 Wireshark 抓包接口: $($_.Exception.Message)" }
    $candidates = New-Object System.Collections.ArrayList
    foreach ($line in $lines) {
        if ($line -match '^\s*(\d+)\.\s+(\S+)\s+\((.+)\)\s*$') {
            $item = [pscustomobject]@{ Index = $Matches[1]; Device = $Matches[2]; Name = $Matches[3] }
            if ($item.Device -like '\Device\NPF_*') { [void]$candidates.Add($item) }
        }
    }
    if ($env:EDEX_NETWATCH_SOCKET_ONLY -eq '1') { $candidates.Clear() }
    if ($candidates.Count -eq 0) {
        # Npcap is unavailable (not installed, driver stopped, or no permission).
        # Keep the HUD usable in a real, clearly-labelled socket mode based on
        # Windows TCP/UDP tables and adapter byte counters instead of aborting.
        $fallbackNic = $null
        try {
            $fallbackNics = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object {
                $_.OperationalStatus -eq [System.Net.NetworkInformation.OperationalStatus]::Up -and
                $_.NetworkInterfaceType -ne [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback
            })
            if (-not [string]::IsNullOrWhiteSpace($Requested)) {
                $fallbackNic = $fallbackNics | Where-Object { $_.Name -eq $Requested } | Select-Object -First 1
            }
            if (-not $fallbackNic) { $fallbackNic = $fallbackNics | Select-Object -First 1 }
        } catch { }
        $fallbackName = 'SYSTEM'
        if ($fallbackNic -and $fallbackNic.Name) { $fallbackName = [string]$fallbackNic.Name }
        return [pscustomobject]@{ Index = '0'; Device = ''; Name = $fallbackName; Nic = $fallbackNic; Mode = 'socket' }
    }

    $selected = $null
    if (-not [string]::IsNullOrWhiteSpace($Requested)) {
        $selected = $candidates | Where-Object { $_.Index -eq $Requested -or $_.Name -eq $Requested -or $_.Device -eq $Requested } | Select-Object -First 1
        if (-not $selected) { throw "找不到指定抓包接口: $Requested" }
    } else {
        $upNics = @()
        try {
            $upNics = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object {
                $_.OperationalStatus -eq [System.Net.NetworkInformation.OperationalStatus]::Up -and
                $_.NetworkInterfaceType -ne [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback
            })
        } catch { }
        foreach ($nic in $upNics) {
            $match = $candidates | Where-Object { $_.Name -eq $nic.Name } | Select-Object -First 1
            if ($match) { $selected = $match; $adapter = $nic; break }
        }
        if (-not $selected) {
            $selected = $candidates | Where-Object { $_.Name -notmatch 'Loopback|蓝牙' } | Select-Object -First 1
        }
    }
    if (-not $selected) { throw '无法自动选择活动网卡，请用 -Interface 指定 tshark -D 中的编号或名称。' }

    if (-not $adapter) {
        try {
            $adapter = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.Name -eq $selected.Name } | Select-Object -First 1
        } catch { }
    }
    return [pscustomobject]@{ Index = $selected.Index; Device = $selected.Device; Name = $selected.Name; Nic = $adapter; Mode = 'packet' }
}

function Get-TermSize {
    if ($script:ForcedWidth -gt 0 -and $script:ForcedHeight -gt 0) {
        return @([int]$script:ForcedWidth, [int]$script:ForcedHeight)
    }
    try {
        $w = 0; $h = 0
        if ([int]::TryParse([string][Console]::WindowWidth, [ref]$w) -and [int]::TryParse([string][Console]::WindowHeight, [ref]$h)) {
            if ($w -ge 80 -and $h -ge 20) { return @([int]$w, [int]$h) }
        }
    } catch { }
    try {
        $size = $Host.UI.RawUI.WindowSize
        $w = 0; $h = 0
        if ([int]::TryParse([string]$size.Width, [ref]$w) -and [int]::TryParse([string]$size.Height, [ref]$h)) {
            if ($w -ge 80 -and $h -ge 20) { return @([int]$w, [int]$h) }
        }
    } catch { }
    return @(151, 33)
}

function Start-PacketCapture {
    param([string]$Tshark, [pscustomobject]$CaptureInterface)
    $fieldNames = @(
        'frame.time_epoch', 'frame.len', 'eth.src', 'eth.dst', 'ip.src', 'ip.dst',
        'ipv6.src', 'ipv6.dst', '_ws.col.Protocol', '_ws.col.Info',
        'tcp.srcport', 'tcp.dstport', 'udp.srcport', 'udp.dstport'
    )
    $args = @('-n', '-l', '-i', [string]$CaptureInterface.Index, '-T', 'fields', '-E', 'separator=/t', '-E', 'occurrence=f')
    foreach ($fieldName in $fieldNames) { $args += '-e'; $args += $fieldName }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Tshark
    $psi.Arguments = ($args -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $false
    $psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $psi.StandardErrorEncoding = New-Object System.Text.UTF8Encoding($false)
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    if (-not $proc.Start()) { throw '无法启动 tshark 抓包进程。' }
    $script:CaptureProc = $proc
    $script:CaptureStarted = Get-Date
    $script:CaptureStartedUtc = [DateTime]::UtcNow
    $script:ErrorTask = $proc.StandardError.ReadToEndAsync()
    $script:ReadTask = $proc.StandardOutput.ReadLineAsync()
    $script:CaptureError = ''
    $script:CaptureRunning = $true
}

function Update-Flow {
    param(
        [string]$Transport, [string]$LocalPort, [string]$RemoteAddress, [string]$RemotePort,
        [string]$Direction, [int]$Length, [DateTime]$NowUtc
    )
    $key = ('{0}|{1}|{2}|{3}' -f $Transport, $LocalPort, $RemoteAddress, $RemotePort).ToLowerInvariant()
    $flow = $script:Flows[$key]
    if (-not $flow) {
        $flow = [pscustomobject]@{
            Key = $key; Protocol = $Transport; LocalPort = [int]$LocalPort;
            RemoteAddress = $RemoteAddress; RemotePort = [int]$RemotePort;
            Sent = [long]0; Recv = [long]0; Packets = 0; LastSeen = $NowUtc
        }
        $script:Flows[$key] = $flow
    }
    if ($Direction -eq 'OUT') { $flow.Sent = [long]$flow.Sent + $Length } else { $flow.Recv = [long]$flow.Recv + $Length }
    $flow.Packets = [int]$flow.Packets + 1
    $flow.LastSeen = $NowUtc
}

function Test-TraceableRemoteIp {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip)) { return $false }
    $value = $Ip.Trim()
    if ($value -match '^(127\.|0\.0\.0\.0$|::1$|::$|255\.255\.255\.255$|169\.254\.|22[4-9]\.|23[0-9]\.|ff[0-9a-f]{2}:|fe80:)') { return $false }
    return $true
}

function Get-IpScope {
    param([string]$Ip)
    if ($Ip.Contains(':')) {
        if ($Ip -match '^(fc|fd)') { return 'PRIVATE' }
        return 'PUBLIC'
    }
    $octets = $Ip.Split('.')
    if ($octets.Length -ne 4) { return 'PUBLIC' }
    $a = [int]$octets[0]; $b = [int]$octets[1]
    if ($a -eq 10 -or ($a -eq 172 -and $b -ge 16 -and $b -le 31) -or ($a -eq 192 -and $b -eq 168)) { return 'PRIVATE' }
    if ($a -eq 100 -and $b -ge 64 -and $b -le 127) { return 'CARRIER' }
    return 'PUBLIC'
}

function Get-OrCreateHost {
    param([string]$Ip)
    if (-not (Test-TraceableRemoteIp $Ip)) { return $null }
    $key = $Ip.ToLowerInvariant()
    $hostEntry = $script:Hosts[$key]
    if (-not $hostEntry) {
        $now = [DateTime]::UtcNow
        $hostEntry = [pscustomobject]@{
            Ip = $Ip; Sent = [long]0; Recv = [long]0; Packets = 0; PacketsSent = 0; PacketsRecv = 0;
            SniNames = @{};
            FirstSeen = $now; LastSeen = $now; ProtocolCounts = @{}; PortCounts = @{};
            Spark = (New-Object System.Collections.ArrayList); LastPacket = $null
        }
        $script:Hosts[$key] = $hostEntry
    }
    return $hostEntry
}

function Add-CaptureSignal {
    param(
        [string]$Kind,
        [string]$Detail,
        [string]$TimeText,
        [string]$Counter
    )
    if ($Counter) {
        $script:SignalCounts[$Counter] = [long]$script:SignalCounts[$Counter] + 1
    }
    $clean = [regex]::Replace([string]$Detail, '[\x00-\x1F\x7F]+', ' ').Trim()
    if ($clean.Length -gt 120) { $clean = $clean.Substring(0, 117) + '...' }
    # Bursty protocols (mDNS/QU, repeated retransmits) often emit the same
    # event several times per second. Keep the counters exact but de-duplicate
    # consecutive event-feed entries for a few seconds.
    $signalKey = ([string]$Kind) + '|' + $clean
    if ($script:SignalLastSeen.ContainsKey($signalKey)) {
        if (((Get-Date) - $script:SignalLastSeen[$signalKey]).TotalSeconds -lt 4) { return }
    }
    $script:SignalLastSeen[$signalKey] = Get-Date
    if ($script:Signals.Count -ge 24) { $script:Signals.RemoveAt(0) }
    $clock = [string]$TimeText
    if ($clock.Length -gt 8) { $clock = $clock.Substring(0, 8) }
    [void]$script:Signals.Add([pscustomobject]@{ time = $clock; kind = $Kind; detail = $clean })
}

function Update-CaptureSignal {
    param(
        [string]$Protocol,
        [string]$Info,
        [string]$SrcEndpoint,
        [string]$DstEndpoint,
        [string]$TimeText
    )
    $proto = [string]$Protocol
    $infoText = [string]$Info
    if ($proto -eq 'TCP') {
        if ($infoText.Contains('[RST')) {
            Add-CaptureSignal -Kind 'RST' -Detail ("TCP reset  {0} -> {1}" -f $SrcEndpoint, $DstEndpoint) -TimeText $TimeText -Counter 'tcpReset'
        } elseif ($infoText -match '\[TCP (?:Fast |Spurious )?Retransmission') {
            Add-CaptureSignal -Kind 'RETRY' -Detail ("TCP retransmit  {0} -> {1}" -f $SrcEndpoint, $DstEndpoint) -TimeText $TimeText -Counter 'tcpRetry'
        }
        return
    }
    if ($proto -match '^(TLS|SSL)') {
        if ($infoText -match 'Client Hello') {
            $sni = ''
            if ($infoText -match '(?i)SNI=([^)\s,]+)') { $sni = $Matches[1] }
            $detail = ($proto + ' Client Hello')
            if ($sni) { $detail += ('  ' + $sni) }
            Add-CaptureSignal -Kind 'TLS' -Detail $detail -TimeText $TimeText -Counter 'tlsHello'
        }
        return
    }
    if ($proto -match '^HTTP') {
        if ($infoText -match '^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\s+(\S+)') {
            Add-CaptureSignal -Kind 'HTTP' -Detail ("{0} {1}" -f $Matches[1], $Matches[2]) -TimeText $TimeText -Counter 'httpReq'
        }
        return
    }
    if ($proto -eq 'DNS') {
        if ($infoText -match '^(Standard query|Multicast query|Query)\s+' -and $infoText -notmatch '^Standard query response') {
            $detail = $infoText -replace '^(Standard query|Multicast query|Query)\s+', ''
            if ($detail.Length -gt 96) { $detail = $detail.Substring(0, 96) }
            Add-CaptureSignal -Kind 'DNS' -Detail $detail.Trim() -TimeText $TimeText -Counter 'dns'
        }
        return
    }
    if ($proto -match '^ICMP') {
        if ($infoText -match 'unreachable|Time-to-live|Redirect|Fragmentation needed|Parameter problem') {
            Add-CaptureSignal -Kind 'ICMP' -Detail ("{0}  {1} -> {2}" -f $proto, $SrcEndpoint, $DstEndpoint) -TimeText $TimeText -Counter 'icmpErrors'
        }
    }
}

function Add-CapturedPacket {
    param([string]$Line)
    if ([string]::IsNullOrWhiteSpace($Line)) { return }
    $p = $Line -split "`t"
    if ($p.Length -lt 14) { return }

    $len = 0
    [void][int]::TryParse($p[1], [ref]$len)
    $frameTimeText = ''
    try {
        $sec = [double]::Parse($p[0], [System.Globalization.CultureInfo]::InvariantCulture)
        $frameTimeText = [DateTimeOffset]::FromUnixTimeMilliseconds([long][Math]::Round($sec * 1000)).LocalDateTime.ToString('HH:mm:ss.fff')
    } catch {
        $frameTimeText = (Get-Date).ToString('HH:mm:ss.fff')
    }

    $srcIp = $p[4]; if ([string]::IsNullOrEmpty($srcIp)) { $srcIp = $p[6] }
    $dstIp = $p[5]; if ([string]::IsNullOrEmpty($dstIp)) { $dstIp = $p[7] }
    $protocol = $p[8].Trim(); if ([string]::IsNullOrEmpty($protocol)) { $protocol = '?' }
    $info = $p[9]
    $tcpSrc = $p[10]; $tcpDst = $p[11]; $udpSrc = $p[12]; $udpDst = $p[13]
    $srcPort = ''; $dstPort = ''
    if ($tcpSrc -or $tcpDst) { $srcPort = $tcpSrc; $dstPort = $tcpDst }
    elseif ($udpSrc -or $udpDst) { $srcPort = $udpSrc; $dstPort = $udpDst }

    $srcLocal = $false; $dstLocal = $false
    if ($srcIp) { $srcLocal = $script:LocalIps.ContainsKey($srcIp.ToLowerInvariant()) }
    if ($dstIp) { $dstLocal = $script:LocalIps.ContainsKey($dstIp.ToLowerInvariant()) }
    $direction = 'OTHER'
    if ($srcLocal -and -not $dstLocal) { $direction = 'OUT' }
    elseif ($dstLocal -and -not $srcLocal) { $direction = 'IN' }
    elseif ($srcLocal -and $dstLocal) { $direction = 'LOCAL' }

    $dirGlyph = '◆'
    if ($direction -eq 'IN') { $dirGlyph = '▼' }
    elseif ($direction -eq 'OUT') { $dirGlyph = '▲' }
    elseif ($direction -eq 'LOCAL') { $dirGlyph = '↔' }
    elseif ($protocol -match 'ARP') { $dirGlyph = '◇' }

    $remoteIp = ''; $remotePort = ''
    if ($direction -eq 'OUT') { $remoteIp = $dstIp; $remotePort = $dstPort }
    elseif ($direction -eq 'IN') { $remoteIp = $srcIp; $remotePort = $srcPort }

    $srcAddress = $srcIp; if (-not $srcAddress) { $srcAddress = $p[2] }
    $dstAddress = $dstIp; if (-not $dstAddress) { $dstAddress = $p[3] }
    $srcEndpoint = Format-Endpoint $srcAddress $srcPort
    $dstEndpoint = Format-Endpoint $dstAddress $dstPort

    $pkt = [pscustomobject]@{
        Time = $frameTimeText; Dir = $direction; DirGlyph = $dirGlyph; Proto = $protocol;
        Length = $len; Source = $srcEndpoint; Destination = $dstEndpoint; Info = $info;
        SrcIp = $srcIp; DstIp = $dstIp; RemoteIp = $remoteIp
    }
    [void]$script:Packets.Add($pkt)
    if ($script:Packets.Count -gt 300) { $script:Packets.RemoveRange(0, $script:Packets.Count - 300) }

    $script:TotalPackets = [long]$script:TotalPackets + 1
    $script:TotalBytes = [long]$script:TotalBytes + $len
    if ($direction -eq 'IN') { $script:TotalInBytes = [long]$script:TotalInBytes + $len }
    elseif ($direction -eq 'OUT') { $script:TotalOutBytes = [long]$script:TotalOutBytes + $len }
    $script:ProtoCounts[$protocol] = [int]$script:ProtoCounts[$protocol] + 1
    $script:ProtoBytes[$protocol] = [long]$script:ProtoBytes[$protocol] + [long]$len
    Update-CaptureSignal -Protocol $protocol -Info $info -SrcEndpoint $srcEndpoint -DstEndpoint $dstEndpoint -TimeText $frameTimeText

    $nowUtc = [DateTime]::UtcNow
    if ($direction -eq 'IN' -or $direction -eq 'OUT') {
        [void]$script:Window.Add([pscustomobject]@{ Time = $nowUtc; Bytes = $len; Dir = $direction; RemoteIp = $remoteIp })
        if (Test-TraceableRemoteIp $remoteIp) {
            $hostEntry = Get-OrCreateHost $remoteIp
            if ($hostEntry) {
                if ($direction -eq 'IN') {
                    $hostEntry.Recv = [long]$hostEntry.Recv + $len
                    $hostEntry.PacketsRecv = [int]$hostEntry.PacketsRecv + 1
                } else {
                    $hostEntry.Sent = [long]$hostEntry.Sent + $len
                    $hostEntry.PacketsSent = [int]$hostEntry.PacketsSent + 1
                }
                $hostEntry.Packets = [int]$hostEntry.Packets + 1
                $hostEntry.LastSeen = $nowUtc
                $hostEntry.ProtocolCounts[$protocol] = [int]$hostEntry.ProtocolCounts[$protocol] + 1
                if ($remotePort) { $hostEntry.PortCounts[$remotePort] = [int]$hostEntry.PortCounts[$remotePort] + 1 }
                if ($info -match '(?i)SNI=([^)\s,]+)') { $hostEntry.SniNames[$Matches[1]] = $true }
                $hostEntry.LastPacket = [pscustomobject]@{ Time = $frameTimeText; Dir = $direction; Proto = $protocol; Length = $len; Info = $info }
            }
        }
        $transport = ''
        if ($tcpSrc -or $tcpDst) { $transport = 'TCP' }
        elseif ($udpSrc -or $udpDst) { $transport = 'UDP' }
        if ($transport) {
            $localPort = ''; $remoteAddr = ''; $remotePort = ''
            if ($direction -eq 'OUT') { $localPort = $srcPort; $remoteAddr = $dstIp; $remotePort = $dstPort }
            else { $localPort = $dstPort; $remoteAddr = $srcIp; $remotePort = $srcPort }
            if ($localPort -and $remoteAddr -and $remotePort) {
                Update-Flow -Transport $transport -LocalPort $localPort -RemoteAddress $remoteAddr -RemotePort $remotePort -Direction $direction -Length $len -NowUtc $nowUtc
            }
        }
    }
}

function Read-CapturedPackets {
    param([int]$MaxLines = 600)
    if (-not $script:CaptureProc) { return }
    $processed = 0
    while ($script:ReadTask -and $script:ReadTask.IsCompleted -and $processed -lt $MaxLines) {
        $line = $null
        try { $line = $script:ReadTask.Result } catch {
            $script:CaptureError = $_.Exception.Message
            $script:CaptureRunning = $false
            break
        }
        if ($null -eq $line) {
            $script:CaptureRunning = $false
            $script:ReadTask = $null
            if ($script:ErrorTask -and $script:ErrorTask.IsCompleted) {
                try {
                    $errText = ($script:ErrorTask.Result -replace '\s+', ' ').Trim()
                    if ($errText) { $script:CaptureError = $errText }
                } catch { }
            }
            break
        }
        Add-CapturedPacket $line
        $processed++
        try { $script:ReadTask = $script:CaptureProc.StandardOutput.ReadLineAsync() }
        catch { $script:ReadTask = $null; $script:CaptureRunning = $false; break }
    }
    if ($script:CaptureProc.HasExited -and -not $script:ReadTask) { $script:CaptureRunning = $false }
}

function Get-ProcessLabel {
    param([int]$ProcessId)
    if ($ProcessId -eq 0) { return 'Idle' }
    if ($ProcessId -eq 4) { return 'System' }
    if ($script:ProcCache.ContainsKey($ProcessId)) { return $script:ProcCache[$ProcessId] }
    $label = "PID $ProcessId"
    try {
        $procObj = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($procObj) { $label = $procObj.ProcessName }
    } catch { }
    $script:ProcCache[$ProcessId] = $label
    return $label
}

function Update-Sockets {
    $list = New-Object System.Collections.ArrayList
    $lookup = @{}
    $byPort = @{}
    $portPriority = @{}
    try {
        $raw = @(Get-NetTCPConnection -ErrorAction SilentlyContinue)
        foreach ($c in $raw) {
            $state = [string]$c.State
            $procLabel = Get-ProcessLabel ([int]$c.OwningProcess)
            $localEp = Format-Endpoint $c.LocalAddress ([string]$c.LocalPort)
            if ($state -eq 'Listen') {
                $remoteEp = '*'
            } else {
                $remoteEp = Format-Endpoint $c.RemoteAddress ([string]$c.RemotePort)
            }
            $key = ('tcp|{0}|{1}|{2}' -f [int]$c.LocalPort, $c.RemoteAddress, [int]$c.RemotePort).ToLowerInvariant()
            $portKey = ('tcp|{0}' -f [int]$c.LocalPort)
            if ($state -eq 'Established') {
                $lookup[$key] = $procLabel
                $script:OwnerMemory[$key] = $procLabel
                $script:OwnerMemory[$portKey] = $procLabel
            }
            $priority = 1
            if ($state -eq 'Established') { $priority = 3 }
            elseif ($state -eq 'Listen') { $priority = 2 }
            if ($priority -ge 2 -and (-not $byPort.ContainsKey($portKey) -or $priority -gt $portPriority[$portKey])) {
                $byPort[$portKey] = $procLabel
                $portPriority[$portKey] = $priority
            }
            [void]$list.Add([pscustomobject]@{
                LocalAddress = [string]$c.LocalAddress; LocalPort = [int]$c.LocalPort;
                RemoteAddress = [string]$c.RemoteAddress; RemotePort = [int]$c.RemotePort;
                State = $state; OwningProcess = [int]$c.OwningProcess; ProcessName = $procLabel;
                LocalEndpoint = $localEp; RemoteEndpoint = $remoteEp; FlowKey = $key
            })
        }
    } catch { }
    $udpOwner = @{}
    try {
        foreach ($u in @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue)) {
            $udpOwner[('udp|{0}' -f [int]$u.LocalPort)] = Get-ProcessLabel ([int]$u.OwningProcess)
        }
    } catch { }
    $script:TcpConnections = $list
    $script:TcpOwnerByFlow = $lookup
    $script:TcpOwnerByPort = $byPort
    $script:UdpOwner = $udpOwner
    $script:EstablishedCount = @($list | Where-Object { $_.State -eq 'Established' }).Count
    $script:ListenCount = @($list | Where-Object { $_.State -eq 'Listen' }).Count
    $script:TimeWaitCount = @($list | Where-Object { $_.State -eq 'TimeWait' }).Count
}

function Get-FlowOwner {
    param([pscustomobject]$Flow)
    if ($Flow.Protocol -eq 'TCP') {
        if ($script:TcpOwnerByFlow.ContainsKey($Flow.Key)) { return $script:TcpOwnerByFlow[$Flow.Key] }
        if ($script:OwnerMemory.ContainsKey($Flow.Key)) { return $script:OwnerMemory[$Flow.Key] }
        $portKey = ('tcp|{0}' -f $Flow.LocalPort)
        if ($script:TcpOwnerByPort.ContainsKey($portKey)) { return $script:TcpOwnerByPort[$portKey] }
        if ($script:OwnerMemory.ContainsKey($portKey)) { return $script:OwnerMemory[$portKey] }
    } else {
        $portKey = ('udp|{0}' -f $Flow.LocalPort)
        if ($script:UdpOwner.ContainsKey($portKey)) { return $script:UdpOwner[$portKey] }
    }
    return 'unknown'
}

function Get-AdapterSample {
    # Native Windows adapter counters used only by socket mode (no Npcap).
    try {
        $s = Get-NetAdapterStatistics -Name $script:InterfaceName -ErrorAction Stop
        [long]$rxPkts = 0; [long]$txPkts = 0
        foreach ($prop in @('ReceivedUnicastPackets','ReceivedMulticastPackets','ReceivedBroadcastPackets')) {
            try { $rxPkts += [long]$s.$prop } catch { }
        }
        foreach ($prop in @('SentUnicastPackets','SentMulticastPackets','SentBroadcastPackets')) {
            try { $txPkts += [long]$s.$prop } catch { }
        }
        return [pscustomobject]@{ RxTotal = [long]$s.ReceivedBytes; TxTotal = [long]$s.SentBytes; RxPackets = $rxPkts; TxPackets = $txPkts }
    } catch { return $null }
}

function Get-Rates {
    if ($script:CaptureMode -eq 'socket') {
        $sample = Get-AdapterSample
        $zero = [pscustomobject]@{ Down = 0.0; Up = 0.0; PacketsPerSecond = 0.0; RxTotal = [long]0; TxTotal = [long]0; Mode = 'socket' }
        if (-not $sample) { if ($script:AdapterLastRates) { return $script:AdapterLastRates }; return $zero }
        $zero.RxTotal = [long]$sample.RxTotal; $zero.TxTotal = [long]$sample.TxTotal
        $nowUtc = [DateTime]::UtcNow
        if ($null -eq $script:AdapterPrevAt) {
            $script:AdapterPrevAt = $nowUtc; $script:AdapterPrevRx = [long]$sample.RxTotal; $script:AdapterPrevTx = [long]$sample.TxTotal
            $script:AdapterPrevPkts = [long]($sample.RxPackets + $sample.TxPackets); $script:AdapterLastRates = $zero
            return $zero
        }
        $dt = ($nowUtc - $script:AdapterPrevAt).TotalSeconds
        if ($dt -lt 0.2 -and $script:AdapterLastRates) { return $script:AdapterLastRates }
        if ($dt -le 0) { return $zero }
        [long]$dRx = [long]$sample.RxTotal - [long]$script:AdapterPrevRx
        [long]$dTx = [long]$sample.TxTotal - [long]$script:AdapterPrevTx
        [long]$dPk = [long]($sample.RxPackets + $sample.TxPackets) - [long]$script:AdapterPrevPkts
        if ($dRx -lt 0) { $dRx = [long]$sample.RxTotal }
        if ($dTx -lt 0) { $dTx = [long]$sample.TxTotal }
        if ($dPk -lt 0) { $dPk = 0 }
        $rates = [pscustomobject]@{
            Down = [double]($dRx / $dt); Up = [double]($dTx / $dt); PacketsPerSecond = [double]($dPk / $dt);
            RxTotal = [long]$sample.RxTotal; TxTotal = [long]$sample.TxTotal; Mode = 'socket'
        }
        $script:AdapterPrevAt = $nowUtc; $script:AdapterPrevRx = [long]$sample.RxTotal; $script:AdapterPrevTx = [long]$sample.TxTotal
        $script:AdapterPrevPkts = [long]($sample.RxPackets + $sample.TxPackets); $script:AdapterLastRates = $rates
        return $rates
    }
    $nowUtc = [DateTime]::UtcNow
    $cutoff = $nowUtc.AddSeconds(-3)
    while ($script:Window.Count -gt 0 -and $script:Window[0].Time -lt $cutoff) { $script:Window.RemoveAt(0) }
    $cut2 = $nowUtc.AddSeconds(-2)
    [long]$inBytes = 0; [long]$outBytes = 0; $packets = 0
    foreach ($entry in $script:Window) {
        if ($entry.Time -ge $cut2) {
            $packets++
            if ($entry.Dir -eq 'IN') { $inBytes += [long]$entry.Bytes }
            elseif ($entry.Dir -eq 'OUT') { $outBytes += [long]$entry.Bytes }
        }
    }
    $elapsed = ($nowUtc - $script:CaptureStartedUtc).TotalSeconds
    $denom = [Math]::Max(0.5, [Math]::Min(2.0, $elapsed))
    return [pscustomobject]@{ Down = ($inBytes / $denom); Up = ($outBytes / $denom); PacketsPerSecond = ($packets / $denom) }
}

function Add-HistorySample {
    $rates = Get-Rates
    [void]$script:History.Add([double]($rates.Down + $rates.Up))
    if ($script:History.Count -gt 30) { $script:History.RemoveAt(0) }
}

function Get-Sparkline {
    param([int]$Width = 28)
    $blocks = @('▁','▂','▃','▄','▅','▆','▇','█')
    if ($script:History.Count -eq 0) { return (Paint (('·' * $Width)) 'dimmer') }
    $count = [Math]::Min($Width, $script:History.Count)
    $start = $script:History.Count - $count
    $vals = @()
    for ($i = $start; $i -lt $script:History.Count; $i++) { $vals += [double]$script:History[$i] }
    $max = ($vals | Measure-Object -Maximum).Maximum
    $prefix = ' ' * ($Width - $count)
    if ($max -le 0) { return (Paint ($prefix + ('·' * $count)) 'dimmer') }
    $out = $prefix
    foreach ($v in $vals) {
        if ($v -le 0) { $idx = 0 } else { $idx = [int][Math]::Floor(($v / $max) * 7) }
        if ($idx -lt 0) { $idx = 0 }; if ($idx -gt 7) { $idx = 7 }
        $pct = $v / $max
        $style = 'green'
        if ($pct -ge 0.78) { $style = 'red' }
        elseif ($pct -ge 0.55) { $style = 'yellow' }
        elseif ($pct -ge 0.3) { $style = 'cyan' }
        $out += Paint $blocks[$idx] $style
    }
    return $out
}

function ConvertTo-UnixMs {
    param([DateTime]$Utc)
    return [long](([DateTimeOffset]$Utc).ToUnixTimeMilliseconds())
}

function Read-HudSelection {
    if (-not $script:HudSelectionPath -or -not (Test-Path -LiteralPath $script:HudSelectionPath)) { return '' }
    try {
        $raw = [IO.File]::ReadAllText($script:HudSelectionPath, [Text.Encoding]::UTF8)
        $obj = $raw | ConvertFrom-Json
        if ($obj -and $obj.ip) { return [string]$obj.ip }
    } catch { }
    return ''
}

function Write-HudSelection {
    param([string]$Ip)
    if (-not $script:HudSelectionPath) { return }
    try {
        $payload = [ordered]@{ ip = $Ip; source = 'edex-netwatch'; updatedAtMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
        $json = $payload | ConvertTo-Json -Compress
        $tmp = $script:HudSelectionPath + '.tmp'
        [IO.File]::WriteAllText($tmp, $json, $script:Utf8NoBom)
        if (Test-Path -LiteralPath $script:HudSelectionPath) { Remove-Item -LiteralPath $script:HudSelectionPath -Force -ErrorAction SilentlyContinue }
        Move-Item -LiteralPath $tmp -Destination $script:HudSelectionPath -Force -ErrorAction SilentlyContinue
    } catch { }
}

function Select-NextHost {
    param([int]$Step = 1)
    $ips = @($script:LastHostIps)
    if ($ips.Count -eq 0) { $script:Notice = 'No active remote endpoints yet - waiting for network traffic.'; return }
    $currentIndex = -1
    for ($i = 0; $i -lt $ips.Count; $i++) { if ($ips[$i] -ieq $script:SelectedIp) { $currentIndex = $i; break } }
    if ($currentIndex -lt 0) { $next = 0 }
    else { $next = ($currentIndex + $Step + $ips.Count) % $ips.Count }
    $script:SelectedIp = [string]$ips[$next]
    Write-HudSelection $script:SelectedIp
    $script:Notice = "TARGET LOCKED -> $($script:SelectedIp)  ($($next + 1)/$($ips.Count))  ·  Details panel synced  ·  W launches Wireshark for this target."
}

function Publish-HudState {
    if (-not $script:HudStatePath -or $Once) { return }
    try {
        $nowUtc = [DateTime]::UtcNow
        $nowMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        $rates = Get-Rates
        $cut2 = $nowUtc.AddSeconds(-2)
        $recent = @{}
        foreach ($entry in $script:Window) {
            if ($entry.Time -ge $cut2 -and $entry.RemoteIp) {
                $key = $entry.RemoteIp.ToLowerInvariant()
                $stat = $recent[$key]
                if (-not $stat) { $stat = @{ Down = [long]0; Up = [long]0 }; $recent[$key] = $stat }
                if ($entry.Dir -eq 'IN') { $stat.Down = [long]$stat.Down + [long]$entry.Bytes } else { $stat.Up = [long]$stat.Up + [long]$entry.Bytes }
            }
        }
        $elapsed = ($nowUtc - $script:CaptureStartedUtc).TotalSeconds
        $denom = [Math]::Max(0.5, [Math]::Min(2.0, $elapsed))

        $connByHost = @{}
        $connOut = New-Object System.Collections.ArrayList
        foreach ($c in $script:TcpConnections) {
            if ($c.State -in @('Listen', 'Bound', 'TimeWait', 'Closed')) { continue }
            if (-not (Test-TraceableRemoteIp $c.RemoteAddress)) { continue }
            $hostEntry = Get-OrCreateHost $c.RemoteAddress
            if (-not $hostEntry) { continue }
            $hostEntry.LastSeen = $nowUtc
            $hk = $c.RemoteAddress.ToLowerInvariant()
            $ci = $connByHost[$hk]
            if (-not $ci) {
                $ci = @{ Sockets = 0; States = @{}; Processes = @{}; Connections = (New-Object System.Collections.ArrayList) }
                $connByHost[$hk] = $ci
            }
            $ci.Sockets = [int]$ci.Sockets + 1
            $ci.States[$c.State] = [int]$ci.States[$c.State] + 1
            $ci.Processes[$c.ProcessName] = $true
            $connReport = [pscustomobject]@{ process = $c.ProcessName; remoteIp = $c.RemoteAddress; remotePort = $c.RemotePort; localPort = $c.LocalPort; state = $c.State }
            [void]$ci.Connections.Add($connReport)
            [void]$connOut.Add($connReport)
        }

        $flowProcesses = @{}
        foreach ($flow in $script:Flows.Values) {
            if (($nowUtc - $flow.LastSeen).TotalSeconds -le 180 -and (Test-TraceableRemoteIp $flow.RemoteAddress)) {
                $fk = $flow.RemoteAddress.ToLowerInvariant()
                $fp = $flowProcesses[$fk]
                if (-not $fp) { $fp = @{}; $flowProcesses[$fk] = $fp }
                $owner = Get-FlowOwner $flow
                if ($owner -and $owner -ne 'unknown') { $fp[$owner] = $true }
            }
        }

        $hostReports = New-Object System.Collections.ArrayList
        foreach ($hostEntry in @($script:Hosts.Values)) {
            $hk = $hostEntry.Ip.ToLowerInvariant()
            $stat = $recent[$hk]
            [long]$recentDown = 0; [long]$recentUp = 0
            if ($stat) { $recentDown = [long]$stat.Down; $recentUp = [long]$stat.Up }
            $downRate = $recentDown / $denom
            $upRate = $recentUp / $denom
            [void]$hostEntry.Spark.Add([double]($downRate + $upRate))
            if ($hostEntry.Spark.Count -gt 30) { $hostEntry.Spark.RemoveAt(0) }

            $ci = $connByHost[$hk]
            $processSet = @{}
            if ($ci) { foreach ($pname in $ci.Processes.Keys) { $processSet[$pname] = $true } }
            $fp = $flowProcesses[$hk]
            if ($fp) { foreach ($pname in $fp.Keys) { $processSet[$pname] = $true } }
            $processList = @($processSet.Keys | Sort-Object)

            $portTotals = @{}
            foreach ($pe in $hostEntry.PortCounts.GetEnumerator()) { $portTotals[[string]$pe.Key] = [int]$pe.Value }
            if ($ci) {
                foreach ($co in $ci.Connections) {
                    if ($co.remotePort -gt 0) {
                        $pk = [string]$co.remotePort
                        $portTotals[$pk] = [int]$portTotals[$pk] + 1
                    }
                }
            }
            $portsOut = @()
            foreach ($pp in ($portTotals.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First 6)) {
                $portsOut += [pscustomobject]@{ port = [string]$pp.Key; count = [int]$pp.Value }
            }
            $protosOut = @()
            foreach ($pp in ($hostEntry.ProtocolCounts.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First 6)) {
                $protosOut += [pscustomobject]@{ name = [string]$pp.Key; count = [int]$pp.Value }
            }
            $statesOut = @()
            if ($ci) { $statesOut = @($ci.States.Keys) }
            $sockets = 0
            if ($ci) { $sockets = [int]$ci.Sockets }
            $ageLast = ($nowUtc - $hostEntry.LastSeen).TotalSeconds
            if ($sockets -eq 0 -and $hostEntry.Packets -gt 0 -and $ageLast -gt 90) { $script:Hosts.Remove($hk); continue }
            if ($sockets -eq 0 -and $hostEntry.Packets -eq 0) { $script:Hosts.Remove($hk); continue }
            # Stable ranking: recently observed traffic hosts first (by cumulative bytes),
            # then socket-only endpoints (by live socket count, then IP).
            # Never rank by instantaneous rate - the clickable list must not jump under the pointer.
            if ($hostEntry.Packets -gt 0) {
                $score = 1000000000000.0 + [double]$hostEntry.Sent + [double]$hostEntry.Recv
            } else {
                $score = [double]$sockets * 1000000000.0
            }
            $sparkOut = @($hostEntry.Spark.ToArray())
            $report = [pscustomobject]@{
                ip = $hostEntry.Ip; scope = (Get-IpScope $hostEntry.Ip); packets = [int]$hostEntry.Packets;
                bytesSent = [long]$hostEntry.Sent; bytesRecv = [long]$hostEntry.Recv;
                packetsSent = [int]$hostEntry.PacketsSent; packetsRecv = [int]$hostEntry.PacketsRecv;
                sni = @($hostEntry.SniNames.Keys | Sort-Object | Select-Object -First 4);
                downRate = [Math]::Round($downRate, 1); upRate = [Math]::Round($upRate, 1);
                activeSockets = $sockets; processes = $processList; states = $statesOut;
                protocols = $protosOut; ports = $portsOut; spark = $sparkOut;
                firstSeenMs = (ConvertTo-UnixMs $hostEntry.FirstSeen); lastSeenMs = (ConvertTo-UnixMs $hostEntry.LastSeen);
                lastPacket = $hostEntry.LastPacket; score = $score
            }
            [void]$hostReports.Add($report)
        }
        $sortedHosts = @($hostReports | Sort-Object -Property @{Expression = { $_.score }; Descending = $true }, @{Expression = { $_.ip }; Descending = $false })
        $activeIps = @($sortedHosts | ForEach-Object { $_.ip })
        $script:LastHostIps = $activeIps

        # Capture intelligence: whole-session protocol mix, busiest flows and
        # protocol-level signals for the lower-left analysis deck.
        $protoReports = New-Object System.Collections.ArrayList
        $protoRanked = @($script:ProtoCounts.GetEnumerator() | ForEach-Object {
            $pk = [string]$_.Key
            [long]$pb = 0
            if ($script:ProtoBytes.ContainsKey($pk)) { $pb = [long]$script:ProtoBytes[$pk] }
            [pscustomobject]@{ Name = $pk; Count = [int]$_.Value; Bytes = $pb }
        } | Sort-Object -Property @{ Expression = { $_.Bytes }; Descending = $true }, @{ Expression = { $_.Count }; Descending = $true } | Select-Object -First 10)
        foreach ($pr in $protoRanked) {
            [void]$protoReports.Add([pscustomobject]@{ name = $pr.Name; count = [int]$pr.Count; bytes = [long]$pr.Bytes })
        }

        $flowRanked = @($script:Flows.Values | Where-Object { $_.Packets -gt 0 } | ForEach-Object {
            [pscustomobject]@{ Flow = $_; Total = ([long]$_.Sent + [long]$_.Recv) }
        } | Sort-Object -Property Total -Descending | Select-Object -First 8)
        $flowReports = New-Object System.Collections.ArrayList
        foreach ($fr in $flowRanked) {
            $fl = $fr.Flow
            [void]$flowReports.Add([pscustomobject]@{
                protocol = [string]$fl.Protocol; localPort = [int]$fl.LocalPort;
                remoteAddress = [string]$fl.RemoteAddress; remotePort = [int]$fl.RemotePort;
                sent = [long]$fl.Sent; recv = [long]$fl.Recv; total = [long]$fr.Total;
                packets = [int]$fl.Packets; process = [string](Get-FlowOwner $fl);
                lastSeenMs = (ConvertTo-UnixMs $fl.LastSeen)
            })
        }

        $signalReports = New-Object System.Collections.ArrayList
        foreach ($sig in $script:Signals) { [void]$signalReports.Add($sig) }

        $requested = Read-HudSelection
        $picked = ''
        if ($requested) { $picked = $activeIps | Where-Object { $_ -ieq $requested } | Select-Object -First 1 }
        if (-not $picked -and $script:SelectedIp) { $picked = $activeIps | Where-Object { $_ -ieq $script:SelectedIp } | Select-Object -First 1 }
        if (-not $picked -and $activeIps.Count -gt 0) { $picked = $activeIps[0] }
        $script:SelectedIp = [string]$picked
        if ($script:SelectedIp -and $script:SelectedIp -ne $requested) { Write-HudSelection $script:SelectedIp }

        $alive = ($script:CaptureMode -eq 'socket') -or ($script:CaptureProc -and -not $script:CaptureProc.HasExited)
        $captureSec = [Math]::Round(([DateTime]::UtcNow - $script:CaptureStartedUtc).TotalSeconds, 1)
        [long]$publishedIn = [long]$script:TotalInBytes
        [long]$publishedOut = [long]$script:TotalOutBytes
        if ($script:CaptureMode -eq 'socket' -and $rates.Mode -eq 'socket') { $publishedOut = [long]$rates.TxTotal; $publishedIn = [long]$rates.RxTotal }
        $captureInfo = [ordered]@{
            running = [bool]$alive; interface = $script:InterfaceName; interfaceIndex = [int]$script:CaptureInterfaceIndex;
            mode = $script:CaptureMode; localIp = $script:PrimaryIp; tshark = $script:TsharkVersion; captureSeconds = $captureSec;
            totalPackets = [long]$script:TotalPackets; totalBytes = [long]$script:TotalBytes;
            totalInBytes = $publishedIn; totalOutBytes = $publishedOut;
            downRate = [Math]::Round($rates.Down, 1); upRate = [Math]::Round($rates.Up, 1);
            packetsPerSec = [Math]::Round($rates.PacketsPerSecond, 1);
            established = [int]$script:EstablishedCount; listen = [int]$script:ListenCount;
            selectedIp = $script:SelectedIp; wiresharkGui = $script:WiresharkGui
        }
        $state = [ordered]@{
            schema = 1; engine = 'netwatch'; version = $script:VERSION; active = $true; updatedAtMs = $nowMs;
            capture = $captureInfo;
            insights = [ordered]@{
                protocols = @($protoReports.ToArray()); topFlows = @($flowReports.ToArray());
                signalCounts = [ordered]@{
                    dns = [long]$script:SignalCounts['dns']; tlsHello = [long]$script:SignalCounts['tlsHello'];
                    httpReq = [long]$script:SignalCounts['httpReq']; tcpReset = [long]$script:SignalCounts['tcpReset'];
                    tcpRetry = [long]$script:SignalCounts['tcpRetry']; icmpErrors = [long]$script:SignalCounts['icmpErrors']
                };
                signals = @($signalReports.ToArray())
            };
            hosts = @($sortedHosts); connections = @($connOut.ToArray())
        }
        $json = $state | ConvertTo-Json -Depth 8 -Compress
        [IO.File]::WriteAllText($script:HudStateTemp, $json, $script:Utf8NoBom)
        try {
            if (Test-Path -LiteralPath $script:HudStatePath) { [IO.File]::Replace($script:HudStateTemp, $script:HudStatePath, $null) }
            else { [IO.File]::Move($script:HudStateTemp, $script:HudStatePath) }
        } catch {
            try { [IO.File]::Copy($script:HudStateTemp, $script:HudStatePath, $true); Remove-Item -LiteralPath $script:HudStateTemp -Force -ErrorAction SilentlyContinue } catch { }
        }
    } catch { }
}

function Build-KpiCard {
    param([string]$Label, [string]$Value, [int]$Width, [string]$LabelStyle, [string]$ValueStyle)
    $gap = $Width - $Label.Length - $Value.Length
    if ($gap -lt 1) {
        $valueWidth = [Math]::Max(1, $Width - $Label.Length - 1)
        $Value = Fit-Plain $Value $valueWidth
        $gap = $Width - $Label.Length - $Value.Length
    }
    return (Paint $Label $LabelStyle) + (' ' * $gap) + (Paint $Value $ValueStyle)
}

function Get-SocketRows {
    $view = $script:SocketView
    $items = @()
    foreach ($c in $script:TcpConnections) {
        $visible = $false
        if ($view -eq 'ESTABLISHED' -and $c.State -eq 'Established') { $visible = $true }
        elseif ($view -eq 'LISTEN' -and $c.State -eq 'Listen') { $visible = $true }
        elseif ($view -eq 'ALL') { $visible = $true }
        if (-not $visible) { continue }
        $flow = $script:Flows[$c.FlowKey]
        $total = 0.0; $active = $false
        if ($flow) {
            $total = [double]$flow.Sent + [double]$flow.Recv
            if (([DateTime]::UtcNow - $flow.LastSeen).TotalSeconds -lt 2.5) { $active = $true }
        }
        $items += [pscustomobject]@{ Conn = $c; Total = $total; ProcessName = $c.ProcessName; Active = $active }
    }
    if ($items.Count -eq 0) { return @() }
    return @($items | Sort-Object -Property @{Expression = { $_.Total }; Descending = $true }, @{Expression = { $_.ProcessName }; Descending = $false }, @{Expression = { $_.Conn.RemoteEndpoint }; Descending = $false })
}

function Build-SimpleFrame {
    param([int]$W, [int]$H)
    $usable = [Math]::Max(40, $W - 1)
    $lines = New-Object System.Collections.ArrayList
    $rates = Get-Rates
    $viewRows = @(Get-SocketRows)
    [void]$lines.Add((Paint (Fit-Plain ("◢ NETWATCH  LIVE NETWORK TELEMETRY") $usable) 'cyanBold'))
    [void]$lines.Add((Paint (Fit-Plain ("▼ {0}   ▲ {1}   ◆ {2}/s   ● {3} EST / {4} LISTEN" -f (Format-Rate $rates.Down), (Format-Rate $rates.Up), $rates.PacketsPerSecond.ToString('0.0'), $script:EstablishedCount, $script:ListenCount) $usable) 'white'))
    [void]$lines.Add((Paint (Fit-Plain ('─' * $usable)) 'teal'))
    [void]$lines.Add((Paint (Fit-Plain 'LIVE PACKETS' $usable) 'dim'))
    $shown = 0
    for ($i = $script:Packets.Count - 1; $i -ge 0 -and $shown -lt [Math]::Max(4, $H - 12); $i--) {
        $pkt = $script:Packets[$i]
        $restWidth = [Math]::Max(10, $usable - 15)
        $rest = Fit-Plain ("{0,-8} {1,5} {2} → {3}  {4}" -f $pkt.Proto, $pkt.Length, $pkt.Source, $pkt.Destination, $pkt.Info) $restWidth
        [void]$lines.Add((Paint ($pkt.Time + ' ') 'dim') + (Paint ($pkt.DirGlyph + ' ') (Get-ProtoColor $pkt.Proto)) + (Paint $rest 'white'))
        $shown++
    }
    [void]$lines.Add((Paint (Fit-Plain 'TCP CONNECTIONS' $usable) 'dim'))
    $shownConn = 0
    foreach ($item in $viewRows) {
        if ($shownConn -ge 5) { break }
        $c = $item.Conn
        $row = '{0}  {1} → {2}  {3}' -f $c.ProcessName, $c.LocalEndpoint, $c.RemoteEndpoint, $c.State
        [void]$lines.Add((Paint (Fit-Plain $row $usable) (Get-StateColor $c.State)))
        $shownConn++
    }
    [void]$lines.Add((Paint (Fit-Plain ('─' * $usable)) 'teal'))
    [void]$lines.Add((Paint (Fit-Plain '[W] Wireshark GUI  [L] Socket view  [C] Reset  [Q] Quit  ·  enlarge terminal for the full HUD' $usable) 'cyanSoft'))
    return @($lines)
}

function Build-Frame {
    param([int]$W, [int]$H)
    if ($W -lt 128 -or $H -lt 30) { return (Build-SimpleFrame $W $H) }
    $usable = $W - 1
    $now = Get-Date
    $rates = Get-Rates
    $lines = New-Object System.Collections.ArrayList

    # 00 - title bar
    $modeHeadline = 'LIVE NETWORK TELEMETRY'
    if ($script:CaptureMode -eq 'socket') { $modeHeadline = 'SOCKET MODE  /  ADAPTER TELEMETRY' }
    $titleLeft = '◢ NETWATCH  ▸  ' + $modeHeadline
    $titleRight = 'NETOPS HUD  //  ' + $now.ToString('yyyy-MM-dd HH:mm:ss')
    $titleGap = [Math]::Max(1, $usable - $titleLeft.Length - $titleRight.Length)
    $titlePlain = $titleLeft + (' ' * $titleGap) + $titleRight
    if ($titlePlain.Length -lt $usable) { $titlePlain = $titlePlain.PadRight($usable) }
    if ($titlePlain.Length -gt $usable) { $titlePlain = $titlePlain.Substring(0, $usable) }
    [void]$lines.Add((Paint $titlePlain 'titleBar'))

    # 01 - status and traffic pulse
    $sep = Paint ' │ ' 'dimmer'
    if ($script:CaptureMode -eq 'socket') { $live = Paint '◉ SOCKET MODE' 'yellowBold' }
    elseif ($script:CaptureProc -and -not $script:CaptureProc.HasExited) { $live = Paint '● LIVE' 'greenBold' }
    else { $live = Paint '○ OFFLINE' 'redBold' }
    $captureAge = $now - $script:CaptureStarted
    if ($captureAge.TotalSeconds -lt 0) { $captureAge = [TimeSpan]::Zero }
    $statusLeft = @(
        $live,
        ((Paint 'IF ' 'dim') + (Paint $script:InterfaceName 'cyanBold') + (Paint ' · ' 'dimmer') + (Paint $script:PrimaryIp 'white')),
        ((Paint 'TSHARK ' 'dim') + (Paint $script:TsharkVersion 'white')),
        ((Paint 'CAPTURE ' 'dim') + (Paint ($captureAge.ToString('hh\:mm\:ss')) 'white')),
        ((Paint 'FRAMES ' 'dim') + (Paint ($script:TotalPackets.ToString('N0')) 'greenBold'))
    ) -join $sep
    if ($script:SelectedIp) {
        $focusLabel = Fit-Plain $script:SelectedIp 18
        $statusLeft += $sep + (Paint 'FOCUS ' 'dim') + (Paint $focusLabel.TrimEnd() 'yellow')
    }
    $spark = (Paint 'PULSE ' 'dim') + (Get-Sparkline 28)
    $gap = $usable - (Get-PlainLength $statusLeft) - (Get-PlainLength $spark)
    if ($gap -lt 1) { $gap = 1 }
    $statusLine = $statusLeft + (' ' * $gap) + $spark
    [void]$lines.Add($statusLine)

    # 02..04 - KPI cards
    [void]$lines.Add((Paint ('╭' + ('─' * ($usable - 2)) + '╮') 'teal'))
    $cardCount = 4
    $cardW = [int][Math]::Floor(($usable - 2 - ($cardCount - 1)) / $cardCount)
    $remaining = ($usable - 2) - ($cardW * $cardCount) - ($cardCount - 1)
    $card1 = Build-KpiCard -Label ' ▼ DOWNLOAD' -Value (Format-Rate $rates.Down) -Width $cardW -LabelStyle 'greenBold' -ValueStyle 'whiteBold'
    $card2 = Build-KpiCard -Label ' ▲ UPLOAD' -Value (Format-Rate $rates.Up) -Width $cardW -LabelStyle 'cyanBold' -ValueStyle 'whiteBold'
    $card3 = Build-KpiCard -Label ' ◆ PACKETS/s' -Value (('{0:0.0}/s' -f $rates.PacketsPerSecond)) -Width $cardW -LabelStyle 'yellow' -ValueStyle 'whiteBold'
    $card4 = Build-KpiCard -Label ' ● TCP SOCKETS' -Value ("$($script:EstablishedCount) EST · $($script:ListenCount) LST") -Width $cardW -LabelStyle 'magentaBold' -ValueStyle 'whiteBold'
    $inner = $card1 + (Paint '│' 'teal') + $card2 + (Paint '│' 'teal') + $card3 + (Paint '│' 'teal') + $card4 + (' ' * $remaining)
    [void]$lines.Add((Paint '│' 'teal') + $inner + (Paint '│' 'teal'))
    [void]$lines.Add((Paint ('╰' + ('─' * ($usable - 2)) + '╯') 'teal'))
    [void]$lines.Add('')

    # 05..18 - live packet stream
    $packetTitle = (Paint '◢ LIVE PACKET STREAM' 'cyanBold') + (Paint '  //  ' 'dimmer') + (Paint 'TSHARK WIRE CAPTURE' 'cyan') + (Paint '  ·  ' 'dimmer') + (Paint ("BUFFER $($script:Packets.Count) FRAMES") 'muted')
    if ($script:CaptureMode -eq 'socket') { $packetTitle = (Paint '◢ PACKET STREAM UNAVAILABLE' 'yellowBold') + (Paint '  //  ' 'dimmer') + (Paint 'NPCAP DRIVER NOT DETECTED' 'yellow') + (Paint '  ·  ' 'dimmer') + (Paint 'SOCKET MODE ACTIVE  ·  TCP/UDP TABLE + ADAPTER COUNTERS ARE REAL-TIME' 'tealSoft') }
    elseif (-not ($script:CaptureProc -and -not $script:CaptureProc.HasExited)) {
        if ($script:CaptureError) { $packetTitle += (Paint '  ·  CAPTURE ERROR' 'redBold') } else { $packetTitle += (Paint '  ·  OFFLINE' 'redBold') }
    }
    [void]$lines.Add($packetTitle)

    $timeW = 12; $dirW = 1; $protoW = 8; $lenW = 5
    $flowW = [Math]::Min(24, [Math]::Max(12, [int][Math]::Floor(($usable - 32) * 0.17)))
    $srcW = $flowW; $dstW = $flowW
    $infoW = $usable - (($timeW + $dirW + $protoW + $lenW + $srcW + $dstW) + 6)
    if ($infoW -lt 12) { $infoW = 12 }
    $pktSp = ' '
    $pktHeader = (Paint (Fit-Plain 'TIME' $timeW) 'dim') + $pktSp + (Paint (Fit-Plain '⇅' $dirW) 'dim') + $pktSp + (Paint (Fit-Plain 'PROTO' $protoW) 'dim') + $pktSp + (Paint ('LEN'.PadLeft($lenW)) 'dim') + $pktSp + (Paint (Fit-Plain 'SOURCE' $srcW) 'dim') + $pktSp + (Paint (Fit-Plain 'DESTINATION' $dstW) 'dim') + $pktSp + (Paint (Fit-Plain 'WIRESHARK / PROTOCOL INFO' $infoW) 'dim')
    [void]$lines.Add($pktHeader)
    $packetRows = 11
    if ($script:Packets.Count -eq 0) {
        for ($i = 0; $i -lt $packetRows; $i++) {
            if ($i -eq 5) {
                $msg = '◌  WAITING FOR NETWORK FRAMES...'
                if ($script:CaptureMode -eq 'socket') { $msg = '◌  NO NP CAP DRIVER  ·  SOCKET MODE DELIVERS REAL CONNECTIONS + ADAPTER RATES BELOW' }
                $leftPad = [Math]::Max(0, [int](($usable - $msg.Length) / 2))
                [void]$lines.Add((' ' * $leftPad) + (Paint $msg 'tealSoft'))
            } else { [void]$lines.Add('') }
        }
    } else {
        for ($i = 0; $i -lt $packetRows; $i++) {
            $idx = $script:Packets.Count - 1 - $i
            if ($idx -lt 0) { [void]$lines.Add(''); continue }
            $pkt = $script:Packets[$idx]
            $isNew = ($i -eq 0)
            $isSelected = ($script:SelectedIp -and $pkt.RemoteIp -and ($pkt.RemoteIp -ieq $script:SelectedIp))
            $timeColor = 'dim'; if ($isNew) { $timeColor = 'whiteBold' }
            $dirColor = 'dim'
            if ($pkt.Dir -eq 'IN') { $dirColor = 'greenBold' } elseif ($pkt.Dir -eq 'OUT') { $dirColor = 'cyanBold' } elseif ($pkt.Dir -eq 'OTHER') { $dirColor = 'muted' }
            $protoColor = Get-ProtoColor $pkt.Proto
            $bodyColor = 'muted'; if ($isNew) { $bodyColor = 'white' }
            $srcColor = 'cyanSoft'; if ($isNew) { $srcColor = 'cyan' }
            $dstColor = 'tealSoft'; if ($isNew) { $dstColor = 'cyanSoft' }
            if ($isSelected) {
                $timeColor = 'yellow'; $bodyColor = 'whiteBold'
                if ($pkt.Dir -eq 'OUT') { $srcColor = 'cyanBold'; $dstColor = 'yellow' }
                else { $srcColor = 'yellow'; $dstColor = 'cyanSoft' }
            }
            $rowLine = (Paint (Fit-Plain $pkt.Time $timeW) $timeColor) + $pktSp + (Paint (Fit-Plain $pkt.DirGlyph $dirW) $dirColor) + $pktSp + (Paint (Fit-Plain $pkt.Proto $protoW) $protoColor) + $pktSp + (Paint (Fit-Plain $pkt.Length.ToString().PadLeft($lenW) $lenW) $bodyColor) + $pktSp + (Paint (Fit-Plain $pkt.Source $srcW) $srcColor) + $pktSp + (Paint (Fit-Plain $pkt.Destination $dstW) $dstColor) + $pktSp + (Paint (Fit-Plain $pkt.Info $infoW) $bodyColor)
            [void]$lines.Add($rowLine)
        }
    }
    [void]$lines.Add('')

    # 20..29 - bottom split: TCP connections + live flow radar
    $leftW = [int][Math]::Floor(($usable - 1) * 2 / 3)
    $gapW = 1
    $rightW = $usable - $leftW - $gapW
    $viewRows = @(Get-SocketRows)
    $viewName = $script:SocketView
    $leftTitleText = (Paint '◢ TCP CONNECTIONS' 'cyanBold')
    $leftTitleText += (Paint '  //  ' 'dimmer') + (Paint $viewName 'greenBold') + (Paint ("  ·  $($viewRows.Count) sockets") 'muted')
    $flowsCutoff = [DateTime]::UtcNow.AddSeconds(-180)
    $activeFlows = @($script:Flows.Values | Where-Object { $_.LastSeen -ge $flowsCutoff } | Sort-Object -Property @{Expression = { $_.Sent + $_.Recv }; Descending = $true } | Select-Object -First 4)
    $rightTitleText = (Paint '◢ LIVE FLOW RADAR' 'magentaBold') + (Paint '  ·  ' 'dimmer') + (Paint 'TOP BYTES' 'muted')
    $leftTitle = Pad-Colored $leftTitleText $leftW
    $rightTitle = Pad-Colored $rightTitleText $rightW
    [void]$lines.Add($leftTitle + (' ' * $gapW) + $rightTitle)

    $procW = [Math]::Max(12, [int][Math]::Floor($leftW * 0.17))
    if ($procW -gt 20) { $procW = 20 }
    $stateW = 11
    $localW = [Math]::Max(15, [int][Math]::Floor(($leftW - $procW - $stateW - 3) * 0.37))
    $remoteW = $leftW - $procW - $localW - $stateW - 3
    if ($remoteW -lt 12) { $remoteW = 12 }
    $leftHeader = (Paint (Fit-Plain 'PROCESS' $procW) 'dim') + ' ' + (Paint (Fit-Plain 'LOCAL' $localW) 'dim') + ' ' + (Paint (Fit-Plain 'REMOTE' $remoteW) 'dim') + ' ' + (Paint (Fit-Plain 'STATE' $stateW) 'dim')
    $leftHeader = Pad-Colored $leftHeader $leftW
    $rankW = 2; $flowProcW = 12; $trafficW = 13
    $flowRemoteW = $rightW - $rankW - $flowProcW - $trafficW - 2
    if ($flowRemoteW -lt 8) { $flowRemoteW = 8 }
    $rightHeader = (Paint (Fit-Plain '  PROCESS' ($rankW + $flowProcW)) 'dim') + ' ' + (Paint (Fit-Plain 'REMOTE' $flowRemoteW) 'dim') + ' ' + (Paint (Fit-Plain '  ↓RX    ↑TX' $trafficW) 'dim')
    $rightHeader = Pad-Colored $rightHeader $rightW
    [void]$lines.Add($leftHeader + (' ' * $gapW) + $rightHeader)

    $topProtocols = @($script:ProtoCounts.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First 3)
    for ($r = 0; $r -lt 8; $r++) {
        # left: socket row
        $leftRow = ''
        if ($r -lt $viewRows.Count) {
            $item = $viewRows[$r]
            $c = $item.Conn
            $procStyle = 'white'; if ($item.Active) { $procStyle = 'yellow' }
            if ($c.State -eq 'Established' -and -not $item.Active) { $procStyle = 'white' }
            if ($c.State -eq 'Listen') { $procStyle = 'cyanSoft' }
            $remoteStyle = 'cyanSoft'
            if ($script:SelectedIp -and $c.RemoteAddress -ieq $script:SelectedIp) { $procStyle = 'yellow'; $remoteStyle = 'yellow' }
            $leftRow = (Paint (Fit-Plain $c.ProcessName $procW) $procStyle) + ' ' + (Paint (Fit-Plain $c.LocalEndpoint $localW) 'tealSoft') + ' ' + (Paint (Fit-Plain $c.RemoteEndpoint $remoteW) $remoteStyle) + ' ' + (Paint (Fit-Plain $c.State.ToUpperInvariant() $stateW) (Get-StateColor $c.State))
            $leftRow = Pad-Colored $leftRow $leftW
        } else {
            $leftRow = ' ' * $leftW
        }

        # right: first four flow rows, then protocol bars
        $rightRow = ''
        if ($r -lt 4) {
            if ($r -lt $activeFlows.Count) {
                $flow = $activeFlows[$r]
                $owner = Get-FlowOwner $flow
                $rankStyles = @('greenBold','cyanBold','yellow','magenta')
                $rankText = ('{0} ' -f ($r + 1))
                $remoteText = Format-Endpoint $flow.RemoteAddress ([string]$flow.RemotePort)
                $rx = Format-ShortBytes $flow.Recv
                $tx = Format-ShortBytes $flow.Sent
                $trafficColored = (Paint ('↓' + $rx) 'green') + ' ' + (Paint ('↑' + $tx) 'cyan')
                $flowRemoteStyle = 'cyanSoft'
                if ($script:SelectedIp -and $flow.RemoteAddress -ieq $script:SelectedIp) { $flowRemoteStyle = 'yellow' }
                $rightRow = (Paint $rankText $rankStyles[$r]) + (Paint (Fit-Plain $owner $flowProcW) 'white') + ' ' + (Paint (Fit-Plain $remoteText $flowRemoteW) $flowRemoteStyle) + ' ' + (Pad-Colored $trafficColored $trafficW)
                $rightRow = Pad-Colored $rightRow $rightW
            } else {
                $rightRow = ' ' * $rightW
            }
        } elseif ($r -eq 4) {
            $mixLine = '┄ PROTOCOL MIX ' + ('┄' * [Math]::Max(1, $rightW - 16))
            $rightRow = Paint (Fit-Plain $mixLine $rightW) 'dimmer'
        } else {
            $protoIdx = $r - 5
            if ($protoIdx -lt $topProtocols.Count) {
                $entry = $topProtocols[$protoIdx]
                $protoName = [string]$entry.Key
                $pct = 0.0
                if ($script:TotalPackets -gt 0) { $pct = ([double]$entry.Value / [double]$script:TotalPackets) * 100.0 }
                $protoFieldW = 8
                $barW = [Math]::Max(8, $rightW - $protoFieldW - 1 - 6)
                $filled = [int][Math]::Round(($pct / 100.0) * $barW)
                if ($filled -lt 1 -and $entry.Value -gt 0) { $filled = 1 }
                if ($filled -gt $barW) { $filled = $barW }
                $pStyle = Get-ProtoColor $protoName
                $bar = (Paint ('█' * $filled) $pStyle) + (Paint ('░' * ($barW - $filled)) 'dimmer')
                $pctText = ('{0:0.0}%' -f $pct).PadLeft(6)
                $rightRow = (Paint (Fit-Plain $protoName $protoFieldW) $pStyle) + ' ' + $bar + (Paint $pctText 'white')
                $rightRow = Pad-Colored $rightRow $rightW
            } else {
                $rightRow = ' ' * $rightW
            }
        }
        [void]$lines.Add($leftRow + (' ' * $gapW) + $rightRow)
    }

    # 30..32 - footer
    [void]$lines.Add((Paint ('─' * $usable) 'dimmer'))
    $hint = (Paint '[W]' 'cyanBold') + (Paint ' Wireshark   ' 'white') + (Paint '[L]' 'cyanBold') + (Paint ' Socket view   ' 'white') + (Paint '[Tab/↑↓]' 'cyanBold') + (Paint ' Target IP   ' 'white') + (Paint '[C]' 'cyanBold') + (Paint ' Reset   ' 'white') + (Paint '[Q]' 'cyanBold') + (Paint ' Quit' 'white')
    $hintRight = Paint ('v' + $script:VERSION + '  ·  Ctrl+C also exits') 'dimmer'
    $hgap = $usable - (Get-PlainLength $hint) - (Get-PlainLength $hintRight)
    if ($hgap -lt 1) { $hgap = 1 }
    [void]$lines.Add($hint + (' ' * $hgap) + $hintRight)
    $notice = $script:Notice
    if (-not $notice) {
        if ($script:CaptureMode -eq 'socket') { $notice = 'SOCKET MODE: real TCP/UDP table + adapter rates. Npcap missing - run Install-Npcap.cmd, then restart netwatch for packet stream.' }
        elseif ($script:CaptureError) { $notice = 'Capture error: ' + $script:CaptureError } else { $notice = 'Click any IP in the bottom-right INTELLIGENCE panel  ·  Tab / ↑ ↓ cycle targets  ·  W launches Wireshark for the selected IP' }
    }
    [void]$lines.Add((Paint (Fit-Plain $notice $usable) 'tealSoft'))

    # Pad to terminal height, but never write into the final cell of the last row.
    $targetLines = [Math]::Min($H, 33)
    while ($lines.Count -lt $targetLines) { [void]$lines.Add('') }
    if ($lines.Count -gt $targetLines) { $lines.RemoveRange($targetLines, $lines.Count - $targetLines) }
    return @($lines)
}

function Launch-WiresharkGui {
    if ($script:CaptureMode -eq 'socket') {
        $script:Notice = 'Wireshark packet capture needs Npcap. Socket mode is still live below. Run Install-Npcap.cmd, then restart netwatch.'
        return
    }
    if (-not $script:WiresharkGui -or -not (Test-Path -LiteralPath $script:WiresharkGui)) {
        $script:Notice = 'Wireshark GUI not found at the expected path.'
        return
    }
    try {
        if ($script:SelectedIp -and $script:CaptureInterfaceIndex) {
            $filterArg = '"host ' + $script:SelectedIp + '"'
            $gui = Start-Process -FilePath $script:WiresharkGui -ArgumentList @('-i', [string]$script:CaptureInterfaceIndex, '-f', $filterArg, '-k', '-n') -PassThru
            $script:Notice = "Wireshark GUI launched for target $($script:SelectedIp) (PID $($gui.Id)) - live capture filtered to this IP; Alt+Tab to switch."
        } else {
            $gui = Start-Process -FilePath $script:WiresharkGui -WorkingDirectory (Split-Path -Parent $script:WiresharkGui) -PassThru
            $script:Notice = "Wireshark GUI launched as a separate window (PID $($gui.Id)) - use Alt+Tab to switch; dashboard keeps capturing here."
        }
    } catch {
        $script:Notice = 'Could not launch Wireshark GUI: ' + $_.Exception.Message
    }
}

function Stop-PacketCapture {
    if ($script:CaptureProc) {
        try {
            if (-not $script:CaptureProc.HasExited) {
                $script:CaptureProc.Kill()
                [void]$script:CaptureProc.WaitForExit(1500)
            }
        } catch { }
        try { $script:CaptureProc.Dispose() } catch { }
        $script:CaptureProc = $null
    }
    $script:CaptureRunning = $false
    $script:ReadTask = $null
    $script:ErrorTask = $null
}

# ============================================================================
# Main
# ============================================================================
$script:ForcedWidth = 0
$script:ForcedHeight = 0
if ($Width -gt 0 -and $Height -gt 0) { $script:ForcedWidth = $Width; $script:ForcedHeight = $Height }
elseif ($Once) { $script:ForcedWidth = 151; $script:ForcedHeight = 33 }
$script:Packets = New-Object System.Collections.ArrayList
$script:Window = New-Object System.Collections.ArrayList
$script:History = New-Object System.Collections.ArrayList
$script:Flows = @{}
$script:ProtoCounts = @{}
$script:ProtoBytes = @{}
$script:SignalCounts = @{ dns = 0; tlsHello = 0; httpReq = 0; tcpReset = 0; tcpRetry = 0; icmpErrors = 0 }
$script:Signals = New-Object System.Collections.ArrayList
$script:SignalLastSeen = @{}
$script:ProcCache = @{}
$script:TcpConnections = New-Object System.Collections.ArrayList
$script:TcpOwnerByFlow = @{}
$script:TcpOwnerByPort = @{}
$script:UdpOwner = @{}
$script:OwnerMemory = @{}
$script:TotalPackets = [long]0
$script:TotalBytes = [long]0
$script:TotalInBytes = [long]0
$script:TotalOutBytes = [long]0
$script:EstablishedCount = 0; $script:ListenCount = 0; $script:TimeWaitCount = 0
$script:SocketView = 'ESTABLISHED'
$script:CaptureProc = $null
$script:CaptureError = ''
$script:CaptureRunning = $false
$script:CaptureMode = 'packet'
$script:AdapterPrevAt = $null
$script:AdapterPrevRx = [long]0
$script:AdapterPrevTx = [long]0
$script:AdapterPrevPkts = [long]0
$script:AdapterLastRates = $null
$script:Notice = ''
$script:Hosts = @{}
$script:LastHostIps = @()
$script:SelectedIp = ''
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$script:HudStateDir = ''
$script:HudStatePath = ''
$script:HudStateTemp = ''
$script:HudSelectionPath = ''
if (-not $Once) {
    try {
        $script:HudStateDir = Join-Path (Join-Path $env:APPDATA 'NetWatch') 'netops'
        [void][IO.Directory]::CreateDirectory($script:HudStateDir)
        $script:HudStatePath = Join-Path $script:HudStateDir 'live.json'
        $script:HudStateTemp = Join-Path $script:HudStateDir 'live.json.tmp'
        $script:HudSelectionPath = Join-Path $script:HudStateDir 'selection.json'
    } catch { }
}
$enteredAlt = $false
$fatalError = $null

try {
    try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }
    if (-not $Once) {
        try {
            [Console]::Out.Write("$($script:ESC)[?1049h$($script:ESC)[?25l$($script:ESC)[2J$($script:ESC)[H")
            $enteredAlt = $true
            $bootLines = @(
                '',
                '',
                (Paint '   ◢ NETWATCH' 'cyanBold'),
                (Paint '   INITIALIZING LIVE TELEMETRY CORE' 'tealSoft'),
                '',
                (Paint '   ▸ locating Wireshark tshark ..........' 'dim'),
                (Paint '   ▸ enumerating capture interfaces .....' 'dim'),
                (Paint '   ▸ attaching live packet capture ......' 'dim'),
                (Paint '   ▸ synchronizing Windows socket table ..' 'dim')
            )
            [Console]::Out.Write(($bootLines -join "`r`n"))
            [Console]::Out.Flush()
        } catch { }
    }
    $script:Tshark = Find-Tshark -Preferred $TsharkPath
    $script:TsharkVersion = Get-TsharkVersion $script:Tshark
    $captureInterface = Resolve-CaptureInterface -Tshark $script:Tshark -Requested $Interface
    $script:InterfaceName = $captureInterface.Name
    $script:CaptureInterfaceIndex = [int]$captureInterface.Index
    if ($captureInterface.Mode -eq 'socket') { $script:CaptureMode = 'socket' }
    $script:LocalIps = @{}
    $ips = @()
    if ($captureInterface.Nic) {
        try {
            foreach ($unicast in $captureInterface.Nic.GetIPProperties().UnicastAddresses) {
                $addressText = $unicast.Address.IPAddressToString
                if ($addressText -notmatch '^(127\.|169\.254\.|fe80:|::1$)') { $ips += $addressText }
            }
        } catch { }
    }
    foreach ($ip in $ips) { $script:LocalIps[$ip.ToLowerInvariant()] = $true }
    $script:PrimaryIp = $ips | Where-Object { $_ -notmatch ':' } | Select-Object -First 1
    if (-not $script:PrimaryIp) { $script:PrimaryIp = $ips | Select-Object -First 1 }
    if (-not $script:PrimaryIp) { $script:PrimaryIp = 'local' }

    if (-not [string]::IsNullOrWhiteSpace($WiresharkPath)) { $script:WiresharkGui = $WiresharkPath }
    elseif ($env:EDEX_NETOPS_WIRESHARK -and (Test-Path -LiteralPath $env:EDEX_NETOPS_WIRESHARK)) { $script:WiresharkGui = $env:EDEX_NETOPS_WIRESHARK }
    elseif ($PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot '..\runtime\wireshark\Wireshark.exe'))) { $script:WiresharkGui = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\runtime\wireshark\Wireshark.exe')).Path }
    elseif ($env:ProgramFiles -and (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Wireshark\Wireshark.exe'))) { $script:WiresharkGui = Join-Path $env:ProgramFiles 'Wireshark\Wireshark.exe' }
    elseif (Test-Path -LiteralPath 'E:\Program Files\Wireshark\Wireshark.exe') { $script:WiresharkGui = 'E:\Program Files\Wireshark\Wireshark.exe' }
    else { $script:WiresharkGui = '' }

    try {
        foreach ($procItem in @(Get-Process -ErrorAction SilentlyContinue)) {
            if (-not $script:ProcCache.ContainsKey([int]$procItem.Id)) { $script:ProcCache[[int]$procItem.Id] = $procItem.ProcessName }
        }
    } catch { }
    Update-Sockets
    if ($script:CaptureMode -eq 'packet') {
        Start-PacketCapture -Tshark $script:Tshark -CaptureInterface $captureInterface
    } else {
        $script:CaptureStarted = Get-Date
        $script:CaptureStartedUtc = [DateTime]::UtcNow
        $script:CaptureError = ''
        $script:CaptureRunning = $false
        [void](Get-Rates)
        $script:Notice = 'SOCKET MODE: real TCP/UDP table + adapter rates. Npcap missing - run Install-Npcap.cmd, then restart netwatch for packet stream.'
    }

    if ($Once) {
        $warm = [Math]::Max(1, $WarmupSeconds)
        $deadline = (Get-Date).AddSeconds($warm)
        $nextSample = Get-Date
        $nextSock = (Get-Date).AddMilliseconds(900)
        while ((Get-Date) -lt $deadline) {
            Read-CapturedPackets 800
            if ((Get-Date) -ge $nextSock) { Update-Sockets; $nextSock = (Get-Date).AddMilliseconds(1100) }
            if ((Get-Date) -ge $nextSample) { Add-HistorySample; $nextSample = (Get-Date).AddMilliseconds(250) }
            Start-Sleep -Milliseconds 25
        }
        Read-CapturedPackets 1200
        Update-Sockets
        $size = Get-TermSize
        $frameLines = @(Build-Frame -W $size[0] -H $size[1])
        $plain = @()
        foreach ($ln in $frameLines) { $plain += (Strip-Ansi $ln) }
        [Console]::Out.WriteLine(($plain -join "`r`n"))
    } else {
        [Console]::Out.Write("$($script:ESC)[?1049h$($script:ESC)[?25l$($script:ESC)[2J$($script:ESC)[H")
        [Console]::Out.Flush()
        $enteredAlt = $true
        $nextFrame = Get-Date
        $nextSocketRefresh = (Get-Date).AddMilliseconds(1100)
        $keepRunning = $true
        while ($keepRunning) {
            Read-CapturedPackets 900
            $tick = Get-Date
            if ($tick -ge $nextSocketRefresh) {
                Update-Sockets
                $nextSocketRefresh = $tick.AddMilliseconds(1200)
            }
            if ($tick -ge $nextFrame) {
                Add-HistorySample
                $size = Get-TermSize
                $frameLines = @(Build-Frame -W $size[0] -H $size[1])
                $sb = New-Object System.Text.StringBuilder
                [void]$sb.Append("$($script:ESC)[H")
                for ($li = 0; $li -lt $frameLines.Count; $li++) {
                    [void]$sb.Append($frameLines[$li])
                    [void]$sb.Append("$($script:ESC)[0m$($script:ESC)[K")
                    if ($li -lt $frameLines.Count - 1) { [void]$sb.Append("`r`n") }
                }
                # Clear any rows below the 33-row HUD frame so old footer/notice
                # lines can never leak into the address-details dock.
                [void]$sb.Append("$($script:ESC)[J")
                [Console]::Out.Write($sb.ToString())
                [Console]::Out.Flush()
                Publish-HudState
                $nextFrame = $tick.AddMilliseconds([Math]::Max(200, $RefreshMs))
            }

            try {
                while ([Console]::KeyAvailable) {
                    $key = [Console]::ReadKey($true)
                    $ch = [char]::ToUpperInvariant($key.KeyChar)
                    if ($key.Key -eq [ConsoleKey]::Tab) {
                        $step = 1
                        if (($key.Modifiers -band [ConsoleModifiers]::Shift) -ne 0) { $step = -1 }
                        Select-NextHost $step
                        continue
                    }
                    if ($key.Key -eq [ConsoleKey]::UpArrow) { Select-NextHost -1; continue }
                    if ($key.Key -eq [ConsoleKey]::DownArrow) { Select-NextHost 1; continue }
                    if ($ch -eq 'Q') { $keepRunning = $false; break }
                    elseif ($ch -eq 'L') {
                        if ($script:SocketView -eq 'ESTABLISHED') { $script:SocketView = 'LISTEN' }
                        elseif ($script:SocketView -eq 'LISTEN') { $script:SocketView = 'ALL' }
                        else { $script:SocketView = 'ESTABLISHED' }
                        $script:Notice = "Socket view switched to $($script:SocketView). Press L to cycle."
                    } elseif ($ch -eq 'C') {
                        $script:Packets.Clear(); $script:Window.Clear(); $script:History.Clear(); $script:Flows = @{}; $script:ProtoCounts = @{}; $script:Hosts = @{}
                        $script:ProtoBytes = @{}; $script:Signals.Clear()
                        $script:SignalLastSeen = @{}
                        foreach ($signalKey in @($script:SignalCounts.Keys)) { $script:SignalCounts[$signalKey] = [long]0 }
                        $script:TotalPackets = [long]0; $script:TotalBytes = [long]0
                        $script:TotalInBytes = [long]0; $script:TotalOutBytes = [long]0
                        $script:CaptureStarted = Get-Date; $script:CaptureStartedUtc = [DateTime]::UtcNow
                        $script:Notice = 'Live packet counters and flow table cleared.'
                    } elseif ($ch -eq 'W') {
                        Launch-WiresharkGui
                    }
                }
            } catch { }
            Start-Sleep -Milliseconds 35
        }
    }
} catch {
    $fatalError = $_
} finally {
    Stop-PacketCapture
    if ($script:HudStatePath) {
        try { if (Test-Path -LiteralPath $script:HudStatePath) { Remove-Item -LiteralPath $script:HudStatePath -Force -ErrorAction SilentlyContinue } } catch { }
        try { if ($script:HudStateTemp -and (Test-Path -LiteralPath $script:HudStateTemp)) { Remove-Item -LiteralPath $script:HudStateTemp -Force -ErrorAction SilentlyContinue } } catch { }
    }
    if ($enteredAlt) {
        try {
            [Console]::Out.Write("$($script:ESC)[0m$($script:ESC)[?25h$($script:ESC)[?1049l")
            [Console]::Out.Flush()
        } catch { }
    }
}
if ($fatalError) {
    $msg = 'NetWatch error: ' + $fatalError.Exception.Message
    if ($env:EDEX_NETWATCH_DEBUG -eq '1') { $msg += "`n" + $fatalError.ScriptStackTrace }
    try { [Console]::Error.WriteLine($msg) } catch { Write-Host $msg -ForegroundColor Red }
}
