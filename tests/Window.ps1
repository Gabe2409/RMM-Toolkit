#Requires -Version 5.1
<#
.SYNOPSIS
    The whole job through the window, the way a technician does it: scan, preview,
    go offline, remove, verify. Takes the PC off the internet for about a minute.
    For THROW-AWAY Windows machines only.
.PARAMETER KeepLink
    For machines that are given up when they can't be reached: takes the gateway
    away, which is what the window looks at, but keeps the connection itself.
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
$guard = Start-Process powershell.exe -ArgumentList "-NoProfile -Command `"Start-Sleep 300; $back`"" -PassThru -WindowStyle Hidden
$ui = Join-Path $env:TEMP 'rmmtk-window'
# GitHub switches the virus protection off on some of its machines, and the toolkit rightly offers to switch it on
$off = try { -not (Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled } catch { $false }
$button = if ($off) { 'Preview changes (3 items)' } else { 'Preview removal (2 items)' }; $ready = if ($off) { 'Ready to remove and fix 3 items' } else { 'Ready to remove 2 items' }
# Where Windows can do it, ScreenConnect is blocked as well
foreach ($m in 'Common', 'Block') { Import-Module (Join-Path $root "lib\RMMToolkit.$m.psm1") -DisableNameChecking }
$block = -not (Test-BlockSupport); $n = 3 + [int]$off; $also = "Preview changes ($n items)"; if ($block) { $ready = "Ready to remove and fix $n items" }
try {
    Use-Window $ui {
        [void](& $wait 'Scan this PC' 20); & $click 'BtnMain'
        Check ((& $wait 'remote access found' 180) -match 'Unwanted') 'window: scan finds unwanted remote access'
        Check ((& $text 'BtnMain') -eq $button) "window: ticks the two unwanted ones, not TightVNC ($(& $text 'BtnMain'))"
        $box = $win.Find('id', 'ChkBlock'); Check ([bool]$box -eq $block) "window: offers to block what gets removed: $([bool]$box)"
        if ($box) { $box.Toggle(); Start-Sleep 1; Check ((& $text 'BtnMain') -eq $also) "window: counts the block ($(& $text 'BtnMain'))" }
        & $click 'BtnMain'
        $title = & $wait 'Disconnect this PC' 90
        Check ($title -match 'Disconnect this PC' -and (& $text 'BtnMain') -notmatch 'Remove') "window: no removal while online ($title)"
        if ($KeepLink) {
            $r = $routes | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' } | Select-Object -First 1
            foreach ($half in '0.0.0.0/1', '128.0.0.0/1') { New-NetRoute -DestinationPrefix $half -NextHop $r.NextHop -InterfaceIndex $r.InterfaceIndex -PolicyStore ActiveStore | Out-Null }
        }
        foreach ($r in $routes) { Remove-NetRoute -DestinationPrefix $r.DestinationPrefix -NextHop $r.NextHop -InterfaceIndex $r.InterfaceIndex -Confirm:$false }
        $clock = [Diagnostics.Stopwatch]::StartNew(); $title = & $wait 'Ready to remove' 30
        Check ($title -eq $ready) "window: notices by itself that the PC is offline ($title, $([int]$clock.Elapsed.TotalSeconds) s)"
        & $click 'BtnMain'
        Check (& $answer 2) 'window: asks before it removes'
        Start-Sleep 2
        Check ((& $text 'TxtTitle') -match 'Ready to remove' -and (Test-Path $sc) -and (Test-Path $mesh)) 'window: Cancel changes nothing'
        & $click 'BtnMain'; [void](& $answer 1)
        $title = & $wait 'Restart while|still there' 200
        Check ($title -match 'Restart while') "window: removed, asks for a restart ($title)"
        & ([scriptblock]::Create($back))        # GitHub gives up on a machine it can't reach for long
        & $click 'BtnAlso'
        $title = & $wait 'is gone|still there' 120
        Check ($title -match 'is gone') "window: verified ($title)"
    }
} catch {
    # Nothing left behind for the tests that come after this one
    @($programs) + $keep | Where-Object { -not $_.HasExited } | ForEach-Object { $_.Kill() }
    foreach ($s in 'ScreenConnect Client (0123456789abcdef)', 'Mesh Agent', 'tvnserver') { & sc.exe delete $s *> $null }
    Start-Sleep 1; Remove-Item $scDir, $meshDir, $vncDir, $un.PSPath -Recurse -Force -ErrorAction SilentlyContinue
    throw
} finally { & ([scriptblock]::Create($back)); if (-not $guard.HasExited) { $guard.Kill() } }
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
