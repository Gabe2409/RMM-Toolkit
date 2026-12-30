#Requires -Version 5.1
<#
.SYNOPSIS
    What only a real restart can show: files in use really go, half-deleted services
    vanish, and a tool that something puts back while Windows starts is noticed. Where
    Windows can block a tool: Windows still starts with the block, and it still holds.
    For THROW-AWAY Windows machines that can restart; tests\vm runs it in a virtual machine.
.PARAMETER Step
    1 = plant, remove, restart. 2 = the tool came back: find out why, remove again, restart. 3 = all gone.
    Exit code 0 = go on with a restart (or finished), 1 = failed.
#>
param([Parameter(Mandatory)][ValidateSet(1, 2, 3)][int]$Step)
. (Join-Path $PSScriptRoot 'PcState.ps1')
. (Join-Path $PSScriptRoot 'UseWindow.ps1')
$outRoot = 'C:\rmmtk-restart'
$vnc = "$env:ProgramFiles\TightVNC"; $mesh = "$env:ProgramFiles\Mesh Agent"; $back = "$env:ProgramData\SysHelper"
$uac = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$svcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services'
function Show-Bad($Run) { $Run.Text | Where-Object { $_ -match '\[(ERROR|WARN|HIGH) *\]|FAILED|RESTART|REMAINING|FullyQ' } | ForEach-Object { Write-Host "  $_" } }
function Get-Title { $script:title = ''; [void](Use-Window $outRoot { [void](& $wait 'Restart|Check that|still there|is gone|Scan this' 30); Start-Sleep 1; $script:title = & $text 'TxtTitle' }); $script:title }

# Can Windows block here, and does it? The copy has another name, as attackers do it.
foreach ($m in 'Common', 'Block') { Import-Module (Join-Path $root "lib\RMMToolkit.$m.psm1") -DisableNameChecking }
$canBlock = -not (Test-BlockSupport); $copy = 'C:\rmmtk-copy\Invitation.exe'; if (-not $canBlock) { Write-Host "  Blocking: $(Test-BlockSupport)" }
function Test-CopyStarts {
    $i = New-Object Diagnostics.ProcessStartInfo $copy; $i.UseShellExecute = $false
    try { $p = [Diagnostics.Process]::Start($i); if (-not $p.WaitForExit(3000)) { $p.Kill() }; $true } catch { Write-Host "  $($_.Exception.Message)"; $false }
}

# A small program that is a proper Windows service, so it really runs again after a restart
function New-ServiceExe([string]$Path) {
    New-Item -ItemType Directory (Split-Path $Path) -Force | Out-Null
    Add-Type -OutputType ConsoleApplication -OutputAssembly $Path -ReferencedAssemblies System.ServiceProcess -TypeDefinition @"
public class Program : System.ServiceProcess.ServiceBase { public static void Main() { System.ServiceProcess.ServiceBase.Run(new Program()); } }
"@
}

if ($Step -eq 1) {
    Get-Process tvnserver, MeshAgent -ErrorAction SilentlyContinue | Stop-Process -Force; foreach ($x in 'tvnserver', 'Mesh Agent') { & sc.exe delete $x *> $null }      # left over when an earlier test failed
    Remove-Item $outRoot, $vnc, $mesh -Recurse -Force -ErrorAction SilentlyContinue
    New-ServiceExe "$vnc\tvnserver.exe"; New-ServiceExe "$mesh\MeshAgent.exe"
    New-Service tvnserver -BinaryPathName "`"$vnc\tvnserver.exe`"" -StartupType Automatic | Start-Service
    New-Service 'Mesh Agent' -BinaryPathName "`"$mesh\MeshAgent.exe`"" -StartupType Automatic | Start-Service
    Check ((Get-Service tvnserver, 'Mesh Agent' | Where-Object Status -eq 'Running').Count -eq 2) 'planted: two services that really run'
    # Puts the second one back while Windows starts, the way rogue tools protect themselves
    New-Item -ItemType Directory "$back\files" -Force | Out-Null; Copy-Item "$mesh\MeshAgent.exe" "$back\files"
    "@echo off`r`nmkdir `"$mesh`" 2>nul`r`ncopy /y `"$back\files\MeshAgent.exe`" `"$mesh\`" >nul`r`nsc.exe create `"Mesh Agent`" binPath= `"\`"$mesh\MeshAgent.exe\`"`" start= auto`r`nsc.exe start `"Mesh Agent`"`r`n" | Set-Content "$back\helper.cmd" -Encoding ASCII
    Register-ScheduledTask -TaskName 'System Helper' -User SYSTEM -RunLevel Highest -Trigger (New-ScheduledTaskTrigger -AtStartup) -Action (New-ScheduledTaskAction -Execute "$back\helper.cmd") | Out-Null
    New-ItemProperty $uac -Name EnableLUA -Value 0 -PropertyType DWord -Force | Out-Null
    # Held open by programs that are not part of the tool, as an antivirus or Explorer would do
    'x' | Set-Content "$vnc\held.dat"
    $hold = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList "-NoProfile -Command `"`$f = [IO.File]::Open('$vnc\held.dat', 'Open', 'Read', 'None'); Start-Sleep 900`""
    $type = Add-Type -PassThru -Namespace Rmmtk -Name Scm -MemberDefinition '[DllImport("advapi32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr OpenSCManager(string m, string d, uint a); [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr OpenService(IntPtr s, string n, uint a);'
    $open = $type::OpenService($type::OpenSCManager([NullString]::Value, [NullString]::Value, 1), 'tvnserver', 4)
    Start-Sleep 3

    $r = Invoke-Toolkit 'RMM-Triage.ps1' ''; Show-Bad $r
    $f = @($r.Result.Findings)
    New-Item -ItemType Directory (Split-Path $copy) -Force | Out-Null; Copy-Item "$vnc\tvnserver.exe" $copy
    $lua = @($f | Where-Object { $_.Title -match 'User Account Control' })[0]
    Check ($r.Exit -eq 2 -and $lua.Fix.Id) "scan: finds the tools and the switched-off setting (exit $($r.Exit))"
    $r = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool tightvnc,meshagent -Force'; Show-Bad $r
    Check ($r.Exit -eq 0 -and $r.Result.NextStep -match 'while Windows restarts') "removal: says that the restart finishes it (exit $($r.Exit): $($r.Result.NextStep))"
    Write-Host "  handle to the service: $open; held file there: $(Test-Path "$vnc\held.dat"), service entry there: $(Test-Path "$svcKey\tvnserver"), other tool there: $(Test-Path $mesh)"
    Check ((Test-Path "$vnc\held.dat") -and (Test-Path "$svcKey\tvnserver") -and -not (Test-Path $mesh)) 'removal: file and service in use are still there, everything else is gone'
    $r = Invoke-Toolkit 'RMM-Fix.ps1' "-Id $($lua.Fix.Id) -Force"; Show-Bad $r
    Check ($r.Exit -eq 0 -and (Get-ItemProperty $uac).EnableLUA -eq 1) "fix: User Account Control on again (exit $($r.Exit))"
    if ($canBlock) {
        Check (Test-CopyStarts) 'block: a copy of the removed tool still starts'
        $r = Invoke-Toolkit 'RMM-Fix.ps1' "-Id $(Get-FixId 'Block' 'tightvnc') -Force"; Show-Bad $r
        Check ($r.Exit -eq 0 -and -not (Test-CopyStarts)) "block: refused at once (exit $($r.Exit))"
    }
    $t = Get-Title; Check ($t -match '^Restart') "window: asks for the restart ($t)"
}
if ($Step -eq 2) {
    if ($canBlock) { Check (-not (Test-CopyStarts) -and (Get-BlockState).InForce) 'block: Windows started with it, and it still holds' }
    $t = Get-Title; Check ($t -match '^Check that') "window: noticed the restart ($t)"
    Check (-not (Test-Path $vnc) -and -not (Test-Path "$svcKey\tvnserver")) 'after the restart: file, folder and service that were in use are gone'
    Check (((& whoami.exe /groups) -join ' ') -match 'Mandatory Label' -and (Get-ItemProperty $uac).EnableLUA -eq 1) 'after the restart: User Account Control is on'
    for ($i = 0; $i -lt 30 -and -not (Get-Service 'Mesh Agent' -ErrorAction SilentlyContinue); $i++) { Start-Sleep 2 }
    $r = Invoke-Toolkit 'RMM-Cleanup.ps1' '-VerifyOnly'; Show-Bad $r
    Check ($r.Exit -eq 1 -and $r.Result.Verdict -eq 'Red' -and "$($r.Result.Findings | ForEach-Object Title)" -match 'MeshAgent' -and "$($r.Result.Findings | ForEach-Object Title)" -notmatch 'TightVNC') 'verify: the tool that came back is noticed, the other one is gone'
    $r = Invoke-Toolkit 'RMM-Fix.ps1' '-VerifyOnly'; Show-Bad $r      # the window's own Verify checks both, too
    Check ($r.Exit -eq 0 -and $r.Result.Verdict -eq 'Green') "verify: the setting stayed right (exit $($r.Exit), $($r.Result.Verdict))"
    $t = Get-Title; Check ($t -match 'still there') "window: says so ($t)"
    $r = Invoke-Toolkit 'RMM-Triage.ps1' ''; Show-Bad $r
    $task = @($r.Result.Findings | Where-Object { $_.Title -match 'System Helper' })[0]
    Write-Host "  what brings it back: $($task.Severity) | $($task.Title) | $($task.Detail)"
    Check ([bool]$task.Fix.Id) 'scan: finds the task that brings it back, and offers to remove it'
    $r = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool meshagent -Force'; Show-Bad $r
    Check ($r.Exit -eq 0) "removal: again (exit $($r.Exit))"
    $r = Invoke-Toolkit 'RMM-Fix.ps1' "-Id $($task.Fix.Id) -Force"; Show-Bad $r
    Check ($r.Exit -eq 0 -and -not (Get-ScheduledTask 'System Helper' -ErrorAction SilentlyContinue)) "fix: the task is gone (exit $($r.Exit))"
}
if ($Step -eq 3) {
    Start-Sleep 30
    foreach ($x in @('RMM-Cleanup.ps1', '-VerifyOnly'), @('RMM-Fix.ps1', '-VerifyOnly')) { $r = Invoke-Toolkit $x[0] $x[1]; Show-Bad $r; Check ($r.Exit -eq 0 -and $r.Result.Verdict -eq 'Green') "verify, $($x[0]): stays gone after the second restart (exit $($r.Exit), $($r.Result.Verdict))" }
    $t = Get-Title; Check ($t -match 'is gone') "window: finished ($t)"
    $r = Invoke-Toolkit 'RMM-Triage.ps1' ''; Show-Bad $r
    # That it was installed and ran here once is worth knowing and stays listed
    $left = @($r.Result.Findings | Where-Object { $_.Title -match 'MeshAgent|TightVNC|System Helper|User Account Control' }); $left | ForEach-Object { Write-Host "  [$($_.Severity)] $($_.Category): $($_.Title)" }
    Check (@($left | Where-Object { $_.Category -ne 'Ran earlier' -and -not ($_.Category -eq 'New service' -and $_.Severity -eq 'Low') -and -not ($_.Category -eq 'Keep out' -and $_.Severity -in 'Low', 'Info') }).Count -eq 0) 'scan: nothing left to report about any of it, except that it was here'
    Check (-not @($r.Result.Findings | Where-Object { $_.Category -eq 'Program rules' }).Count) 'scan: the toolkit''s own rules are not taken for somebody else''s'
    if ($canBlock) {
        Check (-not (Test-CopyStarts)) 'block: holds after the second restart too'
        $r = Invoke-Toolkit 'RMM-Fix.ps1' "-Undo -Id $(Get-FixId 'Block' 'tightvnc') -Force"; Show-Bad $r
        Check ($r.Exit -eq 0 -and (Test-CopyStarts) -and -not (Get-BlockState).There) "block: lifted, starts again (exit $($r.Exit))"
    }
}
Complete-Test
