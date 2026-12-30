#Requires -Version 5.1
<#
.SYNOPSIS
    The one-click job with a real restart in the middle: the toolkit takes the PC offline and
    removes, the technician clicks "Restart", and after the sign-in the window opens by itself,
    checks, scans, goes back online and makes the report. Nobody touches it after the restart.
    For THROW-AWAY Windows machines that can restart; tests\vm runs it in a virtual machine.
.PARAMETER Step
    1 = plant and click, up to the restart (which whoever runs this has to do). 2 = after it.
#>
param([Parameter(Mandatory)][ValidateSet(1, 2)][int]$Step)
. (Join-Path $PSScriptRoot 'PcState.ps1')
. (Join-Path $PSScriptRoot 'UseWindow.ps1')
foreach ($m in 'Common', 'OneClick') { Import-Module (Join-Path $root "lib\RMMToolkit.$m.psm1") -DisableNameChecking }
$out = 'C:\Users\Public\RMM-Triage'      # where the window looks that opens by itself
$name = 'ScreenConnect Client (0123456789abcdef)'; $dir = "${env:ProgramFiles(x86)}\$name"; $exe = "$dir\ScreenConnect.ClientService.exe"
$once = "Registry::HKEY_USERS\$(Get-DesktopUser)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
function Get-Once { [string](Get-ItemProperty $once -ErrorAction SilentlyContinue).'RMM Toolkit' }

if ($Step -eq 1) {
    Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory $dir -Force | Out-Null
    Add-Type -OutputType ConsoleApplication -OutputAssembly $exe -ReferencedAssemblies System.ServiceProcess -TypeDefinition 'public class Program : System.ServiceProcess.ServiceBase { public static void Main() { System.ServiceProcess.ServiceBase.Run(new Program()); } }'
    New-Service $name -BinaryPathName "`"$exe`" `"?e=Access&y=Guest&h=relay.example.test&p=8041&s=11111111-2222-3333-4444-555555555555&k=BgIAAACkAABSU0ExAAgAAAEAAQD`"" -StartupType Automatic | Start-Service
    'x' | Set-Content "$dir\held.dat"      # held open by something else, so only the restart finishes it
    Start-Process powershell.exe -WindowStyle Hidden -ArgumentList "-NoProfile -Command `"`$f = [IO.File]::Open('$dir\held.dat', 'Open', 'Read', 'None'); Start-Sleep 900`""
    Start-Sleep 3
    Check ((Get-Service $name).Status -eq 'Running' -and @(Get-OnlineAdapters)) "planted: a service that runs, on a PC that is online ($(@(Get-OnlineAdapters) -join ', '))"
    Use-Window $out {
        [void](& $wait 'Scan this PC' 30); & $click 'BtnMain'
        Check ((& $wait 'remote access found' 300) -match 'Unwanted') 'window: scan finds it'
        & $click 'BtnMain'; Check (& $answer 1) 'window: approved once'
        $title = & $wait 'Restart while|still there|Disconnect this PC' 300
        $off = Get-NetworkOff -OutputRoot $out
        Check ($title -match 'Restart while' -and -not @(Get-OnlineAdapters) -and $off) "window: offline and removed by itself ($title; switched off: $(@($off.Adapters | ForEach-Object { $_.Name }) -join ', '))"
        Check (-not (Get-Service $name -ErrorAction SilentlyContinue) -and (Test-Path "$dir\held.dat")) 'removal: the service is gone, a file in use still there'
        & $click 'BtnMain'; Check (& $answer 1) 'window: asks before it restarts'
        # Called off again, so that this output can be saved first. That it can be called off shows that it was ordered.
        for ($i = 0; $i -lt 15; $i++) { & "$env:SystemRoot\System32\shutdown.exe" /a *> $null; if (-not $LASTEXITCODE) { break }; Start-Sleep -Milliseconds 300 }
        Check ($LASTEXITCODE -eq 0) 'window: ordered the restart'
    }
    Check ((Get-Once) -eq "`"$root\Launch.bat`"") "opens again after the sign-in: $(Get-Once)"
}
if ($Step -eq 2) {
    for ($i = 0; $i -lt 480; $i++) { $j = Get-OneClickJob -OutputRoot $out; if ($j.Done -and -not (Get-NetworkOff -OutputRoot $out) -and @(Get-OnlineAdapters)) { break }; Start-Sleep 1 }
    $w = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -match 'Toolkit-GUI\.ps1' })
    Check ($w.Count -eq 1) 'after the restart: the window opened by itself'
    Check ([bool]$j.Done) "after the restart: the job went on and finished by itself ($i s; removed $($j.Tries) time(s), offline $($j.Cuts), checked $($j.Checks))"
    Check (-not (Get-NetworkOff -OutputRoot $out) -and @(Get-OnlineAdapters)) "back online: $(@(Get-OnlineAdapters) -join ', ')"
    Check (-not (Test-Path $dir) -and -not (Get-Service $name -ErrorAction SilentlyContinue)) 'the tool is gone, the file that was in use too'
    Check (-not (Get-Once)) 'Windows will not open it again next time'
    $r = @(Get-ToolkitResults -OutputRoot $out | Sort-Object { [datetime]$_.Time }); Write-Host "  $(@($r | ForEach-Object { "$($_.Tool) $($_.Verdict)" }) -join ', ')"
    foreach ($f in @($r[-1].Findings | Where-Object { $_.Severity -eq 'High' })) { Write-Host "  [High] $($f.Category): $($f.Title) | $($f.Detail) (past: $([bool](Get-Prop $f 'Past')), known: $([bool](Get-Prop $f 'Told')))" }
    Check ($r[-1].Tool -eq 'Triage' -and @($r | Where-Object { $_.Tool -eq 'Verify' })[-1].Verdict -eq 'Green') 'checked, and scanned once more'
    for ($i = 0; $i -lt 20 -and -not ($page = @(Get-ChildItem $out -Recurse -Filter report.html | ForEach-Object { Get-Content -Raw -Encoding UTF8 $_.FullName })[-1]); $i++) { Start-Sleep 1 }
    # What earlier tests left on this PC may still be open, and then the report has to say so
    Check ($page -match 'Cleaned up and checked|Remote access removed, other findings open' -and $page -match '(?s)<h2>Removed</h2>.*ScreenConnect') "the report was made ($([regex]::Match($page, '<strong>(.+?)</strong>').Groups[1].Value))"
    foreach ($p in $w) { & taskkill.exe /PID $p.ProcessId /T /F *> $null }
    # Whatever happened: whoever runs this needs the network
    [void](Enable-Internet -OutputRoot $out); if (-not @(Get-OnlineAdapters)) { Get-NetAdapter | Enable-NetAdapter -Confirm:$false; Start-Sleep 15 }
}
Complete-Test
