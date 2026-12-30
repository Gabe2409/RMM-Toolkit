<#
    Runs inside the virtual machine at every sign-in: one step, report, restart, next step.
    Results go to the small web server that run.sh keeps on the other side (10.0.2.2).
#>
$ProgressPreference = 'SilentlyContinue'
$host1 = 'http://10.0.2.2:8099'; $kit = 'C:\kit'; $env:RMMTK_THROWAWAY_PC = 'yes'
function Send([string]$Name, [string]$File) { for ($i = 0; $i -lt 10; $i++) { try { Invoke-WebRequest "$host1/$Name" -Method Put -InFile $File -UseBasicParsing | Out-Null; return } catch { Start-Sleep 3 } } }
function Say([string]$Name, [string]$Text) { $Text | Set-Content "C:\say.txt" -Encoding UTF8; Send $Name 'C:\say.txt' }
function Run([string]$Name, [string[]]$Command) {
    # Says when it starts, and never waits longer than 15 minutes: what was printed until then comes out anyway
    Say 'now.txt' "$(Get-Date -Format 'HH:mm:ss') starting $Name"
    $sw = [Diagnostics.Stopwatch]::StartNew(); $f = "C:\$Name.txt"; '' | Set-Content $f
    $p = Start-Process powershell.exe -PassThru -NoNewWindow -RedirectStandardOutput "C:\out.txt" -RedirectStandardError "C:\err.txt" -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File ' + (@($Command | ForEach-Object { "`"$_`"" }) -join ' '))
    $null = $p.Handle; $late = -not $p.WaitForExit(900000)
    if ($late) { & taskkill.exe /PID $p.Id /T /F *> $null; Start-Sleep 2 }
    $code = if ($late) { 1 } else { $p.WaitForExit(); $p.ExitCode }
    $lines = @(Get-Content 'C:\out.txt' -ErrorAction SilentlyContinue) + @(Get-Content 'C:\err.txt' -ErrorAction SilentlyContinue | Where-Object { $_.Trim() }) + @(if ($late) { "FAIL  $Name was still busy after 15 minutes" }) + "exit $code, $([int]$sw.Elapsed.TotalSeconds) s"
    $lines | Set-Content $f -Encoding UTF8; Send "$Name.txt" $f; $code
}
if (-not (Test-Path $kit)) {
    # Windows runs this before the desktop is there. Prepare, restart, and test after an ordinary sign-in.
    Copy-Item (Join-Path $PSScriptRoot 'kit') $kit -Recurse; & attrib.exe -r "$kit\*" /s /d
    Copy-Item $PSCommandPath 'C:\Guest.ps1'; [IO.File]::WriteAllText('C:\step.txt', '0'); if (Test-Path (Join-Path $PSScriptRoot 'only.txt')) { Copy-Item (Join-Path $PSScriptRoot 'only.txt') C:\only.txt }
    Register-ScheduledTask -TaskName 'rmmtk-vm' -RunLevel Highest -Trigger (New-ScheduledTaskTrigger -AtLogOn) -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\Guest.ps1') -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 2)) | Out-Null
    Register-ScheduledTask -TaskName 'rmmtk-watch' -User SYSTEM -RunLevel Highest -Trigger (New-ScheduledTaskTrigger -AtStartup) -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -ExecutionPolicy Bypass -File $kit\tests\vm\Watch.ps1") | Out-Null
    # No updates: after an hour the restart would install years of them and never come back in time
    & reg.exe add 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' /v NoAutoUpdate /t REG_DWORD /d 1 /f | Out-Null; foreach ($s in 'wuauserv', 'UsoSvc') { & sc.exe stop $s | Out-Null; & sc.exe config $s start= disabled | Out-Null }
    & reg.exe add 'HKCU\SOFTWARE\Microsoft\ServerManager' /v DoNotOpenServerManagerAtLogon /t REG_DWORD /d 1 /f | Out-Null
    $os = Get-CimInstance Win32_OperatingSystem; $net = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Version
    Say 'info.txt' "$($os.Caption) $($os.Version), PowerShell $($PSVersionTable.PSVersion), .NET $net, virus protection on: $(try { (Get-MpComputerStatus).RealTimeProtectionEnabled } catch { 'unknown' })"
    Restart-Computer -Force; return
}
$step = [int](Get-Content C:\step.txt)
$only = @(if (Test-Path C:\only.txt) { (Get-Content -Raw C:\only.txt).Trim() -split '\s*,\s*' })      # empty = everything
if ($step -eq 0) {
    for ($i = 0; $i -lt 60 -and -not (Get-Process explorer -ErrorAction SilentlyContinue); $i++) { Start-Sleep 2 }; Start-Sleep 20
    foreach ($t in @('probe', "$kit\tests\vm\Probe.ps1"), @('window', "$kit\tests\Run-Guarded.ps1", 'Window.ps1'), @('update', "$kit\tests\Run-Guarded.ps1", 'Update.ps1'), @('unit', "$kit\tests\Run-Tests.ps1"), @('fixes', "$kit\tests\Run-Guarded.ps1", 'Fixes.ps1'), @('awkward', "$kit\tests\Run-Guarded.ps1", 'Awkward.ps1'), @('end-to-end', "$kit\tests\Run-Guarded.ps1", 'Integration.ps1')) { if ($only.Count -and $only -notcontains $t[0]) { continue }; if (Run $t[0] $t[1..9]) { 'x' | Set-Content C:\bad.txt } }
    if ($only.Count -and $only -notcontains 'restart' -and $only -notcontains 'oneclick') { Say 'done' "$([int](Test-Path C:\bad.txt))"; Stop-Computer -Force; return }
    $step = if ($only.Count -and $only -notcontains 'restart') { 4 } else { 1 }
}
# 1 to 3: files in use and a tool that comes back. 4 and 5: the one-click job, which goes on by itself after the restart
$code = if ($step -le 3) { Run "restart-$step" @("$kit\tests\Run-Guarded.ps1", 'Restart.ps1', '-Step', "$step") } else { Run "oneclick-$($step - 3)" @("$kit\tests\Run-Guarded.ps1", 'OneClick.ps1', '-Step', "$($step - 3)") }
if ($code) { 'x' | Set-Content C:\bad.txt }       # go on: one round shows as much as possible
if ($step -ge 5) { Send 'oneclick-1.txt' 'C:\oneclick-1.txt' }      # that part ended offline
if ($step -ge 5 -or ($step -eq 3 -and $only.Count -and $only -notcontains 'oneclick')) { Say 'done' "$([int](Test-Path C:\bad.txt))"; Stop-Computer -Force; return }
[IO.File]::WriteAllText('C:\step.txt', "$($step + 1)")
Say 'now.txt' "$(Get-Date -Format 'HH:mm:ss') restarting: $(try { Restart-Computer -Force -ErrorAction Stop; 'accepted' } catch { "refused, $($_.Exception.Message)" })"
Start-Sleep 120; Say 'now.txt' "$(Get-Date -Format 'HH:mm:ss') still here two minutes later; once more: $(& shutdown.exe /r /f /t 0 2>&1)"
