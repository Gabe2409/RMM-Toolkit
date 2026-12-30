#Requires -Version 5.1
<#
.SYNOPSIS
    The whole job through the window, the way a technician does it: scan, preview, one
    click, and the toolkit does the rest: offline, remove, check, scan, online again.
    Takes the PC off the internet for about two minutes. For THROW-AWAY Windows machines only.
.PARAMETER KeepLink
    For machines that are given up when they can't be reached: the test takes the gateway
    away, which is what the window looks at, but keeps the connection itself. So the
    toolkit finds this PC offline already and doesn't switch anything off.
#>
param([switch]$KeepLink)
. (Join-Path $PSScriptRoot 'PcState.ps1')
. (Join-Path $PSScriptRoot 'UseWindow.ps1')
$ping = "$env:SystemRoot\System32\PING.EXE"
$copy = { param($dir, $name) New-Item -ItemType Directory $dir -Force | Out-Null; Copy-Item $ping "$dir\$name"; "$dir\$name" }
$run = { param($exe) Start-Process $exe -ArgumentList '-t', '127.0.0.1' -WindowStyle Hidden -PassThru }

# Two that were never asked for: a ScreenConnect client, and a MeshAgent that hides from the installed programs. One the customer may want: TightVNC.
$scDir = "${env:ProgramFiles(x86)}\ScreenConnect Client (0123456789abcdef)"; $sc = & $copy $scDir 'ScreenConnect.ClientService.exe'
New-Service -Name 'ScreenConnect Client (0123456789abcdef)' -BinaryPathName "`"$sc`" `"?e=Access&y=Guest&h=relay.example.test&p=8041&s=11111111-2222-3333-4444-555555555555&k=BgIAAACkAABSU0ExAAgAAAEAAQD`"" -StartupType Automatic | Out-Null
$meshDir = "$env:ProgramFiles\Mesh Agent"; $mesh = & $copy $meshDir 'MeshAgent.exe'
New-Service -Name 'Mesh Agent' -BinaryPathName "`"$mesh`"" -StartupType Automatic | Out-Null
$un = New-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\MeshFake' -Force
New-ItemProperty $un.PSPath -Name DisplayName -Value 'Mesh Agent' | Out-Null; New-ItemProperty $un.PSPath -Name InstallLocation -Value $meshDir | Out-Null; New-ItemProperty $un.PSPath -Name SystemComponent -Value 1 -PropertyType DWord | Out-Null
$vncDir = "$env:ProgramFiles\TightVNC"; $vnc = & $copy $vncDir 'tvnserver.exe'; New-Service -Name tvnserver -BinaryPathName "`"$vnc`" -service" | Out-Null
foreach ($x in $vnc, $vncDir) { $i = Get-Item $x; $i.CreationTime = $i.LastWriteTime = (Get-Date).AddYears(-1) }      # tools that arrive together with others are ticked on purpose
$programs = @((& $run $sc), (& $run $mesh)); $keep = & $run $vnc

# Off the internet = no gateway. A second process puts it back, whatever happens to this one.
$routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0', '::/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -notin '0.0.0.0', '::' } | Select-Object DestinationPrefix, NextHop, InterfaceIndex, RouteMetric)
$back = ($routes | ForEach-Object { "New-NetRoute -DestinationPrefix '$($_.DestinationPrefix)' -NextHop '$($_.NextHop)' -InterfaceIndex $($_.InterfaceIndex) -RouteMetric $($_.RouteMetric) -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null" }) -join '; '
$cards = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | ForEach-Object { $_.Name })
$on = "Enable-NetAdapter -Name $(@($cards | ForEach-Object { "'$_'" }) -join ',') -Confirm:`$false"
$guard = Start-Process powershell.exe -ArgumentList "-NoProfile -Command `"Start-Sleep 420; $on; $back`"" -PassThru -WindowStyle Hidden
$ui = Join-Path $env:TEMP 'rmmtk-window'
# GitHub switches the virus protection off on some of its machines, and the toolkit rightly offers to switch it on
$off = try { -not (Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled } catch { $false }
# Where Windows can do it, ScreenConnect is blocked as well
foreach ($m in 'Common', 'Block', 'OneClick') { Import-Module (Join-Path $root "lib\RMMToolkit.$m.psm1") -DisableNameChecking }
$block = -not (Test-BlockSupport); $n = 2 + [int]$off; $all = $n + [int]$block
try {
    Use-Window $ui {
        [void](& $wait 'Scan this PC' 20); & $click 'BtnMain'
        Check ((& $wait 'remote access found' 180) -match 'Unwanted') 'window: scan finds unwanted remote access'
        Check ((& $text 'BtnMain') -eq "Clean this PC ($all items)") "window: ticks the two unwanted ones, not TightVNC ($(& $text 'BtnMain'))"
        $box = $win.Find('id', 'ChkBlock'); Check ([bool]$box -eq $block) "window: offers to block ScreenConnect: $([bool]$box)"
        if ($box) {
            $box.Toggle(); Start-Sleep 1; Check ((& $text 'BtnMain') -eq "Clean this PC ($n items)") "window: without the block ($(& $text 'BtnMain'))"
            $box.Toggle(); Start-Sleep 1; Check ((& $text 'BtnMain') -eq "Clean this PC ($all items)") 'window: with it again'
        }
        & $click 'BtnAlso'      # preview first
        for ($i = 0; $i -lt 180 -and -not ((& $text 'TxtShown') -match 'Preview'); $i++) { Start-Sleep -Milliseconds 500 }
        Check ((& $text 'TxtShown') -match 'Preview' -and (& $text 'BtnMain') -eq "Clean this PC ($all items)" -and -not (& $text 'BtnAlso')) "window: preview shown ($(& $text 'TxtShown'))"
        & $click 'BtnMain'
        Check (& $answer 2) 'window: asks before it removes'
        Start-Sleep 2
        Check ((& $text 'BtnMain') -match '^Clean this PC' -and (Test-Path $sc) -and (Test-Path $mesh) -and @(Get-OnlineAdapters) -and -not (Get-OneClickJob -OutputRoot $ui)) 'window: Cancel changes nothing'
        if ($KeepLink) {
            $r = $routes | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' } | Select-Object -First 1
            foreach ($half in '0.0.0.0/1', '128.0.0.0/1') { New-NetRoute -DestinationPrefix $half -NextHop $r.NextHop -InterfaceIndex $r.InterfaceIndex -PolicyStore ActiveStore | Out-Null }
            foreach ($r in $routes) { Remove-NetRoute -DestinationPrefix $r.DestinationPrefix -NextHop $r.NextHop -InterfaceIndex $r.InterfaceIndex -Confirm:$false }
            for ($i = 0; $i -lt 40 -and (& $text 'TxtNet') -ne 'Offline'; $i++) { Start-Sleep -Milliseconds 500 }
        }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        & $click 'BtnMain'; [void](& $answer 1)
        $title = & $wait 'Restart while|still there|Disconnect this PC' 240
        $gone = Get-NetworkOff -OutputRoot $ui
        Check ($title -match 'Restart while' -and -not @(Get-OnlineAdapters)) "window: went offline and removed everything by itself ($title, $([int]$clock.Elapsed.TotalSeconds) s)"
        Check ([bool]$gone -ne $KeepLink) "window: knows what it switched off: $(@($gone.Adapters | ForEach-Object { $_.Name }) -join ', ')"
        & $click 'BtnAlso'      # go on without a restart
        $title = & $wait '^Check with the customer|^No unwanted|still there|^Unwanted' 300
        Check ($title -match '^Check with|^No unwanted') "window: checked, scanned again, finished ($title, $([int]$clock.Elapsed.TotalSeconds) s)"
        for ($i = 0; $i -lt 60 -and -not (@(Get-OnlineAdapters) -and -not (Get-NetworkOff -OutputRoot $ui)); $i++) { Start-Sleep 1; if ($KeepLink -and $i -eq 1) { & ([scriptblock]::Create($back)) } }
        Check (@(Get-OnlineAdapters) -and -not (Get-NetworkOff -OutputRoot $ui)) 'window: the PC is online again'
        Check ((Get-OneClickJob -OutputRoot $ui).Done -and (& $text 'BtnMain') -eq 'Open the report') "window: the job is over ($(& $text 'BtnMain'))"
    }
    # A job left unfinished yesterday: nothing goes on before somebody says so
    Save-OneClickJob -OutputRoot $ui -Job (New-OneClickJob -Keys 'tightvnc' -Now (Get-Date).AddHours(-30))
    Use-Window $ui {
        Start-Sleep 3; $asked = -not (Get-OneClickJob -OutputRoot $ui).Done -and @(Get-OnlineAdapters); $no = & $answer 7; Start-Sleep 3
        Check ($asked -and $no -and (Get-OneClickJob -OutputRoot $ui).Done -and @(Get-OnlineAdapters) -and -not $keep.HasExited) 'window: asks before it goes on with an old job, and No ends it'
    }
    $page = @(Get-ChildItem $ui -Recurse -Filter report.html | Sort-Object LastWriteTime)[-1]; $page = if ($page) { Get-Content -Raw -Encoding UTF8 $page.FullName } else { '' }
    Check ($page -match 'Cleaned up and checked' -and $page -match '(?s)<h2>Removed</h2>.*ScreenConnect.*<h2>' -and $page -match '(?s)<h2>Left on this PC</h2>.*TightVNC') 'window: the report was made, with what is gone and what was left'
} catch {
    # Nothing left behind for the tests that come after this one
    @($programs) + $keep | Where-Object { -not $_.HasExited } | ForEach-Object { $_.Kill() }
    foreach ($s in 'ScreenConnect Client (0123456789abcdef)', 'Mesh Agent', 'tvnserver') { & sc.exe delete $s *> $null }
    Start-Sleep 1; Remove-Item $scDir, $meshDir, $vncDir, $un.PSPath -Recurse -Force -ErrorAction SilentlyContinue
    throw
} finally { & ([scriptblock]::Create($on)); & ([scriptblock]::Create($back)); if (-not $guard.HasExited) { $guard.Kill() } }
foreach ($d in $scDir, $meshDir) { Check (-not (Test-Path $d)) "removed through the window: $d" }
Check (-not (Get-Service 'ScreenConnect Client (0123456789abcdef)', 'Mesh Agent' -ErrorAction SilentlyContinue) -and -not (Test-Path $un.PSPath) -and -not @($programs | Where-Object { -not $_.HasExited }).Count) 'removed through the window: services, programs and the hidden entry'
Check ((Get-Service tvnserver -ErrorAction SilentlyContinue).StartType -eq 'Automatic' -and (Test-Path $vnc) -and -not $keep.HasExited) 'left alone: TightVNC, which was not ticked'
Get-ChildItem $ui -Recurse -Filter technician-log.txt -ErrorAction SilentlyContinue | ForEach-Object { Get-Content $_.FullName | Where-Object { $_ -match '\[(ERROR|WARN) *\]|FAILED' } | ForEach-Object { Write-Host "  $_" } }
if ($block) {
    $s = Get-BlockState; Check ($s.InForce -and "$($s.Tools)" -eq 'screenconnect') "blocked through the window: $($s.Tools)"
    Check (-not (Set-BlockRules)) 'block lifted again'
}
# Leave the PC clean for whatever is tested on it next
if (-not $keep.HasExited) { $keep.Kill(); $null = $keep.WaitForExit(5000) }; & sc.exe delete tvnserver *> $null; Remove-Item $vncDir -Recurse -Force -ErrorAction SilentlyContinue
Complete-Test
