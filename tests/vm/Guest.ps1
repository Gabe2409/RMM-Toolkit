<#
    Runs inside the virtual machine at every sign-in: one step, report, restart, next step.
    Results go to the small web server that run.sh keeps on the other side (10.0.2.2).
#>
$ProgressPreference = 'SilentlyContinue'
$host1 = 'http://10.0.2.2:8099'; $kit = 'C:\kit'; $env:RMMTK_THROWAWAY_PC = 'yes'
function Send([string]$Name, [string]$File) { for ($i = 0; $i -lt 10; $i++) { try { Invoke-WebRequest "$host1/$Name" -Method Put -InFile $File -UseBasicParsing | Out-Null; return } catch { Start-Sleep 3 } } }
function Say([string]$Name, [string]$Text) { $Text | Set-Content "C:\say.txt" -Encoding UTF8; Send $Name 'C:\say.txt' }
function Run([string]$Name, [string[]]$Command) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File @Command *>&1 | ForEach-Object { "$_" } | Set-Content "C:\$Name.txt" -Encoding UTF8
    $code = $LASTEXITCODE; "exit $code, $([int]$sw.Elapsed.TotalSeconds) s" | Add-Content "C:\$Name.txt" -Encoding UTF8
    Send "$Name.txt" "C:\$Name.txt"; $code
}
if (-not (Test-Path $kit)) {
    Copy-Item (Join-Path $PSScriptRoot 'kit') $kit -Recurse; & attrib.exe -r "$kit\*" /s /d
    Copy-Item $PSCommandPath 'C:\Guest.ps1'
    Register-ScheduledTask -TaskName 'rmmtk-vm' -RunLevel Highest -Trigger (New-ScheduledTaskTrigger -AtLogOn) -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\Guest.ps1') -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 2)) | Out-Null
    & reg.exe add 'HKCU\SOFTWARE\Microsoft\ServerManager' /v DoNotOpenServerManagerAtLogon /t REG_DWORD /d 1 /f | Out-Null
    $os = Get-CimInstance Win32_OperatingSystem
    Say 'info.txt' "$($os.Caption) $($os.Version), PowerShell $($PSVersionTable.PSVersion), virus protection on: $(try { (Get-MpComputerStatus).RealTimeProtectionEnabled } catch { 'unknown' })"
    foreach ($t in @('unit', "$kit\tests\Run-Tests.ps1"), @('fixes', "$kit\tests\Run-Guarded.ps1", 'Fixes.ps1'), @('awkward', "$kit\tests\Run-Guarded.ps1", 'Awkward.ps1'), @('window', "$kit\tests\Run-Guarded.ps1", 'Window.ps1'), @('end-to-end', "$kit\tests\Run-Guarded.ps1", 'Integration.ps1')) { [void](Run $t[0] $t[1..9]) }
    $step = 1
} else { $step = [int](Get-Content C:\step.txt) }
$code = Run "restart-$step" @("$kit\tests\Restart.ps1", '-Step', "$step")
if ($step -ge 3 -or $code) { Say 'done' "$code"; Stop-Computer -Force; return }
[IO.File]::WriteAllText('C:\step.txt', "$($step + 1)")
Restart-Computer -Force
