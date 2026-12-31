#Requires -Version 5.1
<#
.SYNOPSIS
    The toolkit on a PC that doesn't cooperate: files in use, very long and odd
    paths, a removal that is killed halfway, no administrator rights, broken WMI.
    For THROW-AWAY Windows machines only.
#>
. (Join-Path $PSScriptRoot 'PcState.ps1')
$dir = "$env:ProgramFiles\TightVNC"; $exe = "$dir\tvnserver.exe"; $svcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\tvnserver'
function New-Fake {
    # A copy of ping.exe under a remote tool's name, installed as a service and running
    New-Item -ItemType Directory $dir -Force | Out-Null; Copy-Item "$env:SystemRoot\System32\PING.EXE" $exe
    New-Service -Name tvnserver -BinaryPathName "`"$exe`" -service" | Out-Null
    Start-Process $exe -ArgumentList '-t', '127.0.0.1' -WindowStyle Hidden -PassThru
}
function Show-Steps($Run) { $Run.Text | Where-Object { $_ -match ' \| |RESTART|REMAINING|Could not|Read in|FullyQ' } | ForEach-Object { Write-Host "  $_" } }
function Get-OurHives { @([Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -like '*.rmmtk*' }) }

# An earlier test leaves TightVNC alone on purpose, so it may still be here
Get-Process tvnserver -ErrorAction SilentlyContinue | Stop-Process -Force; & sc.exe stop tvnserver *> $null; Start-Sleep 1; & sc.exe delete tvnserver *> $null; Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue

# A second user, neither administrator nor signed in
$cred = New-Object Management.Automation.PSCredential('rmmtk-other', (New-Object Net.NetworkCredential('', ('Aa1!' + [guid]::NewGuid().ToString('N')))).SecurePassword)
New-LocalUser $cred.UserName -Password $cred.Password | Out-Null
Start-Process cmd.exe -ArgumentList '/c exit' -Credential $cred -LoadUserProfile -WorkingDirectory $env:SystemRoot -Wait -WindowStyle Hidden

# ---------------------------------------------------------------------------
Write-Host "`n##### Long and odd paths"
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name LongPathsEnabled -Value 0      # Windows' default
$p = New-Fake
$long = $dir + ('\' + 'x' * 60) * 5; & cmd.exe /c "mkdir `"\\?\$long`"" ; & cmd.exe /c "echo a> `"\\?\$long\deep.txt`""
foreach ($n in 'a [1].txt', "caf$([char]0xe9) $([char]0x65e5).txt", 'x & y ''z''.txt', '.hidden', '%TEMP%.txt') { [IO.File]::WriteAllText("$dir\$n", 'x') }
& cmd.exe /c "echo a> `"\\?\$dir\ends with dot.`""; & attrib.exe +r +h +s "$dir\.hidden"
$r = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool tightvnc -Force'; Show-Steps $r
Check ($r.Exit -eq 0 -and -not (Test-Path $dir)) "odd paths: folder gone (exit $($r.Exit))"
Check ($r.Errors -eq 0) 'odd paths: no PowerShell errors'
& cmd.exe /c "rd /s /q `"\\?\$dir`" 2>nul"

# ---------------------------------------------------------------------------
Write-Host "`n##### A file that stays in use"
if (-not (Test-Path $svcKey)) { $p = New-Fake }; 'x' | Set-Content "$dir\held.dat"
$held = [IO.File]::Open("$dir\held.dat", 'Open', 'Read', 'None')
$entry = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TightVNC_is1'; New-Item $entry -Force | Out-Null
foreach ($x in @('DisplayName', 'TightVNC 2.8'), @('InstallLocation', "$dir\"), @('UninstallString', "`"$dir\unins000.exe`"")) { New-ItemProperty $entry -Name $x[0] -Value $x[1] -Force | Out-Null }
$menu = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\TightVNC"; New-Item -ItemType Directory $menu -Force | Out-Null
$l = (New-Object -ComObject WScript.Shell).CreateShortcut("$menu\Read Me.lnk"); $l.TargetPath = "$env:SystemRoot\System32\notepad.exe"; $l.Arguments = 'README.txt'; $l.WorkingDirectory = $dir; $l.Save()
$r = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool tightvnc -Force'; Show-Steps $r
$queue = @((Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').GetValue('PendingFileRenameOperations')) -join "`n"
Check ($r.Exit -eq 0 -and $r.Result.Verdict -eq 'Amber' -and $r.Result.NextStep -match 'while Windows restarts') "file in use: says that the restart finishes it (exit $($r.Exit), $($r.Result.Verdict))"
Check (-not (Test-Path $entry) -and -not (Test-Path "$menu\Read Me.lnk")) 'file in use: its line in the installed programs and its "Read Me" are gone already'
Check ($queue -match 'TightVNC\\held\.dat' -and $queue -match '(?m)TightVNC\r?$') 'file in use: Windows was told to delete file and folder'
$held.Dispose()
$r = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool tightvnc -Force'
Check ($r.Exit -eq 0 -and -not (Test-Path $dir)) 'file in use: gone once nothing holds it'

# ---------------------------------------------------------------------------
Write-Host "`n##### No administrator rights"
$p = New-Fake
$copy = 'C:\Users\Public\rmmtk-copy'; $lim = 'C:\Users\Public\rmmtk-lim'; New-Item -ItemType Directory $copy, $lim -Force | Out-Null
foreach ($x in 'lib', 'config', 'RMM-Triage.ps1', 'RMM-Cleanup.ps1', 'ScreenConnect-Cleanup.ps1') { Copy-Item (Join-Path $root $x) $copy -Recurse -Force }
& icacls.exe $lim /grant '*S-1-5-32-545:(OI)(CI)M' /q | Out-Null
$codes = @{}
foreach ($x in 'RMM-Triage.ps1', 'RMM-Cleanup.ps1', 'ScreenConnect-Cleanup.ps1') {
    $a = switch ($x) { 'RMM-Cleanup.ps1' { '-Tool tightvnc -Force' } 'ScreenConnect-Cleanup.ps1' { '-AllInstances -Force' } default { '' } }
    $j = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File $copy\$x -OutputRoot $lim $a" -Credential $cred -WorkingDirectory $copy -PassThru -WindowStyle Hidden -RedirectStandardError "$env:TEMP\$x.err" -RedirectStandardOutput "$env:TEMP\$x.out"
    [void]$j.Handle; if (-not $j.WaitForExit(120000)) { $j.Kill() }; $codes[$x] = $j.ExitCode
    Get-Content "$env:TEMP\$x.err" -ErrorAction SilentlyContinue | Select-Object -First 8 | ForEach-Object { Write-Host "  !! $_" }
    Write-Host "  $x -> exit $($j.ExitCode)"; Get-Content "$env:TEMP\$x.out" -ErrorAction SilentlyContinue | Where-Object { $_ -match 'Not checked|Remote tool|hides|Administrator' } | ForEach-Object { Write-Host "  $_" }
}
$scan = Get-ChildItem $lim -Recurse -Filter result.json -ErrorAction SilentlyContinue | ForEach-Object { [IO.File]::ReadAllText($_.FullName) | ConvertFrom-Json } | Where-Object { $_.Tool -eq 'Triage' } | Select-Object -First 1
Check ([bool]($scan -and @($scan.Tools | Where-Object { $_.Key -eq 'tightvnc' -and $_.Running }).Count)) 'without rights: the scan still finds the tool'
Check ([bool]($scan -and @($scan.Findings | Where-Object { $_.Title -match 'Not run as administrator' }).Count)) 'without rights: the scan says what is missing'
Check ([bool]($scan -and @($scan.Findings | Where-Object { $_.Title -match 'hides from the Windows' }).Count -eq 0)) 'without rights: nothing is wrongly called hidden'
Check ($codes['RMM-Cleanup.ps1'] -eq 10 -and $codes['ScreenConnect-Cleanup.ps1'] -eq 10 -and (Test-Path $exe)) 'without rights: a removal refuses and changes nothing'

# ---------------------------------------------------------------------------
Write-Host "`n##### A removal that is killed halfway"
$log = "$env:TEMP\rmmtk-killed.txt"
$j = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$root\RMM-Cleanup.ps1`" -OutputRoot `"$outRoot`" -Tool tightvnc -Force" -PassThru -WindowStyle Hidden -RedirectStandardOutput $log
for ($i = 0; $i -lt 300 -and -not $j.HasExited; $i++) { Start-Sleep -Milliseconds 100; if ((Get-Service tvnserver -ErrorAction SilentlyContinue).StartType -eq 'Disabled') { break } }
& taskkill.exe /PID $j.Id /T /F *> $null; Start-Sleep 1
Write-Host "  killed; service: $((Get-Service tvnserver -ErrorAction SilentlyContinue).StartType), folder there: $(Test-Path $dir), left open: $((Get-OurHives) -join ', ')"
$r = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool tightvnc -Force'; Show-Steps $r
Check ($r.Exit -eq 0 -and -not (Test-Path $dir) -and -not (Test-Path $svcKey)) "killed: the next run finishes the job (exit $($r.Exit))"
Check (@(Get-OurHives).Count -eq 0) 'killed: the registry of the other user is closed again'
$signIn = Start-Process cmd.exe -ArgumentList '/c exit 7' -Credential $cred -LoadUserProfile -WorkingDirectory $env:SystemRoot -Wait -WindowStyle Hidden -PassThru
Check ($signIn.ExitCode -eq 7) 'killed: that user can still sign in'

# ---------------------------------------------------------------------------
Write-Host "`n##### Another program keeps looking into the other user's registry"
$looker = "$env:ProgramData\rmmtk-looker.exe"
Add-Type -OutputType ConsoleApplication -OutputAssembly $looker -TypeDefinition @'
using Microsoft.Win32;
public class Looker { public static void Main() { for (;;) { foreach (string n in Registry.Users.GetSubKeyNames()) if (n.EndsWith(".rmmtk")) { RegistryKey k = Registry.Users.OpenSubKey(n + "\\Software"); if (k != null) { System.Threading.Thread.Sleep(600000); System.GC.KeepAlive(k); } } System.Threading.Thread.Sleep(20); } } }
'@
$p = New-Fake; $j = Start-Process $looker -PassThru -WindowStyle Hidden; Start-Sleep 1
$r = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool tightvnc -Force'; Show-Steps $r
$r.Text | Where-Object { $_ -match 'registry of a user|could not be closed' } | ForEach-Object { Write-Host "  $_" }
Check ($r.Exit -eq 0 -and -not (Test-Path $dir)) "held registry: removal works (exit $($r.Exit))"
Check (-not $j.HasExited -and @(Get-OurHives).Count -eq 0 -and "$($r.Text)" -match 'still held by [^.]*rmmtk-looker') 'held registry: closed all the same, and the log names who held it'
if (-not $j.HasExited) { $j.Kill(); $j.WaitForExit() }; Remove-Item $looker -Force -ErrorAction SilentlyContinue
$signIn = Start-Process cmd.exe -ArgumentList '/c exit 7' -Credential $cred -LoadUserProfile -WorkingDirectory $env:SystemRoot -Wait -WindowStyle Hidden -PassThru
Check ($signIn.ExitCode -eq 7) 'held registry: that user can still sign in'

# ---------------------------------------------------------------------------
Write-Host "`n##### A remote tool that nobody knows, and InfraSync with the tasks that bring it back"
$new = "$env:ProgramData\Desk Helper\deskhelper.exe"; $sync = "$env:ProgramData\InfraSync\infra-sync-agent.exe"
foreach ($x in $new, $sync) { New-Item -ItemType Directory (Split-Path $x) -Force | Out-Null }
Add-Type -OutputType ConsoleApplication -ReferencedAssemblies System.ServiceProcess -OutputAssembly $new -TypeDefinition @'
using System.Net.Sockets; using System.Threading;
public class Helper : System.ServiceProcess.ServiceBase {
    static void Work() { for (;;) { try { using (var c = new TcpClient("github.com", 443)) Thread.Sleep(20000); } catch { Thread.Sleep(500); } } }
    protected override void OnStart(string[] a) { var t = new Thread(Work); t.IsBackground = true; t.Start(); }
    public static void Main() { Run(new Helper()); } }
'@
Copy-Item $env:SystemRoot\System32\PING.EXE $sync
New-Service deskhelper -BinaryPathName "`"$new`"" -StartupType Automatic | Out-Null; & sc.exe failure deskhelper reset= 0 actions= restart/500 | Out-Null; Start-Service deskhelper
foreach ($x in 'Maintenance', 'Recovery') { Register-ScheduledTask $x -Action (New-ScheduledTaskAction -Execute $sync -Argument '-t 127.0.0.1') -Trigger (New-ScheduledTaskTrigger -Daily -At 3am) -User SYSTEM -Force | Out-Null }; Start-ScheduledTask Recovery; Start-Sleep 3
$r = Invoke-Toolkit 'RMM-Triage.ps1' '-SkipFileSweep'; $r.Result.Findings | Where-Object { $_.Category -eq 'Possible remote tool' } | ForEach-Object { Write-Host "  $($_.Severity) $($_.Title) | $($_.Detail)" }
$f = @($r.Result.Findings | Where-Object { $_.Category -eq 'Possible remote tool' -and $_.Title -like '*deskhelper.exe' })[0]
Check ($f -and $f.Severity -eq 'Medium' -and $f.Fix -and -not $f.Fix.On -and $f.Detail -match "service 'deskhelper'") 'unknown remote tool: shown, not ticked'
$t = $r.Result.Tools | Where-Object { $_.Key -eq 'infrasync' }; Check ($t -and $t.Pick -and "$($t.Items)" -match 'Maintenance' -and "$($t.Items)" -match 'Recovery') 'InfraSync: found with both tasks, ticked'
$r = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool infrasync -Force'; Show-Steps $r
Check ($r.Exit -eq 0 -and -not (Test-Path (Split-Path $sync)) -and -not (Get-ScheduledTask Maintenance, Recovery -ErrorAction SilentlyContinue)) "InfraSync: gone, and nothing brings it back (exit $($r.Exit))"
Stop-Service deskhelper; $r = Invoke-Toolkit 'RMM-Triage.ps1' '-SkipFileSweep'; Check (@($r.Result.Findings | Where-Object { $_.Title -eq $f.Title }).Count -eq 1) 'unknown remote tool: still shown when it is not connected any more'; Start-Service deskhelper
$r = Invoke-Toolkit 'RMM-Fix.ps1' "-Id $($f.Fix.Id) -Force"; Show-Steps $r; Start-Sleep 2
Check ($r.Exit -eq 0 -and -not (Test-Path $new) -and -not (Get-Process deskhelper -ErrorAction SilentlyContinue)) "unknown remote tool: stopped and moved away (exit $($r.Exit))"
$r = Invoke-Toolkit 'RMM-Fix.ps1' "-Undo -Id $($f.Fix.Id) -Force"; Check ($r.Exit -eq 0 -and (Test-Path $new)) 'unknown remote tool: undo brings it back'
& sc.exe stop deskhelper *> $null; & sc.exe delete deskhelper *> $null; Start-Sleep 1; Get-Process deskhelper -ErrorAction SilentlyContinue | Stop-Process -Force; Remove-Item (Split-Path $new) -Recurse -Force -ErrorAction SilentlyContinue

# ---------------------------------------------------------------------------
Write-Host "`n##### Windows Management Instrumentation broken"
$p = New-Fake
& sc.exe config winmgmt start= disabled | Out-Null; Stop-Service winmgmt -Force -ErrorAction SilentlyContinue; Get-Process WmiPrvSE -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Write-Host "WMI is $((Get-Service winmgmt).Status)"
$r = Invoke-Toolkit 'RMM-Triage.ps1' '-SkipFileSweep'
$r.Text | Where-Object { $_ -match 'Not checked|Remote tool|hides|Read in' } | ForEach-Object { Write-Host "  $_" }
$t = $r.Result.Tools | Where-Object { $_.Key -eq 'tightvnc' }
Check ([bool]$t -and $t.Running -and ($t.Items -join ' ') -match 'Service: tvnserver') 'without WMI: the tool, its service and its program are found'
Check (@($r.Result.Findings | Where-Object { $_.Title -match 'hides from the Windows' }).Count -eq 0) 'without WMI: nothing is wrongly called hidden'
$r = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool tightvnc -Force'; Show-Steps $r
Check (-not (Test-Path $dir) -and -not (Test-Path $svcKey) -and $p.HasExited) 'without WMI: removal works'
& sc.exe config winmgmt start= auto | Out-Null; Start-Service winmgmt -ErrorAction SilentlyContinue
Complete-Test
