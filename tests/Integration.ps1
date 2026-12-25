#Requires -Version 5.1
<#
.SYNOPSIS
    End-to-end test for a THROW-AWAY Windows machine (GitHub Actions runner or a VM).
    Plants harmless fake remote tools, then runs scan, preview, removal and verify
    against them. The fakes are copies of ping.exe and never talk to anyone.

    Refuses to run unless RMMTK_THROWAWAY_PC=yes, because it creates and removes
    services, tasks and registry entries.
#>
$ErrorActionPreference = 'Stop'
if ($env:RMMTK_THROWAWAY_PC -ne 'yes') { throw 'Only for throw-away machines. Set RMMTK_THROWAWAY_PC=yes to run it.' }
$root = Split-Path -Parent $PSScriptRoot
$outRoot = Join-Path $env:TEMP 'rmmtk-it'; Remove-Item $outRoot -Recurse -Force -ErrorAction SilentlyContinue
$script:fail = 0
Import-Module (Join-Path $root 'lib\RMMToolkit.Common.psm1') -DisableNameChecking
function Check([bool]$Ok, [string]$Name) { if ($Ok) { Write-Host "PASS  $Name" -ForegroundColor Green } else { Write-Host "FAIL  $Name" -ForegroundColor Red; $script:fail++ } }
function Invoke-Toolkit([string]$Script, [string]$Arguments) {
    $progress = Join-Path $env:TEMP "rmmtk-progress-$([guid]::NewGuid().ToString('N')).txt"
    $before = @(Get-ChildItem $outRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $ErrorActionPreference = 'Continue'     # error text of the script under test must not stop the test itself
    $text = & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& '$root\$Script' -OutputRoot '$outRoot' -ProgressFile '$progress' $Arguments; exit `$LASTEXITCODE" 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $dir = Get-ChildItem $outRoot -Directory | Where-Object { $before -notcontains $_.Name } | Select-Object -First 1
    $file = Join-Path $dir.FullName 'result.json'
    $r = if (Test-Path $file) { Get-Content -Raw $file | ConvertFrom-Json }
    Write-Host "`n===== $Script $Arguments -> exit $code, $([int]$sw.Elapsed.TotalSeconds) s ====="
    $text | Where-Object { $_ -match 'Exception|At .*:\d+ char|cannot |Cannot |FullyQualifiedErrorId|CategoryInfo' } | Select-Object -First 30 | ForEach-Object { Write-Host "  !! $_" }
    [pscustomobject]@{ Exit = $code; Text = $text; Result = $r; Dir = $dir.FullName; Progress = @(Get-Content $progress -ErrorAction SilentlyContinue); Errors = @($text | Where-Object { $_ -match 'FullyQualifiedErrorId' }).Count }
}

# Clicks through the real window from outside, the way a person would (UI Automation)
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
function Use-Window([string]$OutputRoot, [scriptblock]$Steps) {
    $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$root\Toolkit-GUI.ps1`" -OutputRoot `"$OutputRoot`"" -PassThru
    try {
        $find = { param($from, $prop, $value, $scope) $from.FindFirst($scope, (New-Object Windows.Automation.PropertyCondition($prop, $value))) }
        $id = [Windows.Automation.AutomationElement]::AutomationIdProperty
        $win = $null
        for ($i = 0; $i -lt 60 -and -not $win; $i++) { Start-Sleep -Milliseconds 500; $win = & $find ([Windows.Automation.AutomationElement]::RootElement) ([Windows.Automation.AutomationElement]::NameProperty) "RMM Toolkit - $env:COMPUTERNAME" 'Children' }
        if (-not $win) { throw 'the window did not open' }
        $text  = { param($name) $e = & $find $win $id $name 'Descendants'; if ($e) { $e.Current.Name } }
        $click = { param($name) $e = & $find $win $id $name 'Descendants'; $e.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke() }
        $wait  = { param($pattern, $seconds) $t = ''; for ($i = 0; $i -lt $seconds * 2; $i++) { $t = & $text 'TxtTitle'; if ($t -match $pattern) { break }; Start-Sleep -Milliseconds 500 }; $t }
        & $Steps
    } finally { if (-not $p.HasExited) { & taskkill.exe /PID $p.Id /T /F *> $null } }
}

# ---------------------------------------------------------------------------
# Plant the fakes
# ---------------------------------------------------------------------------
$pf86 = ${env:ProgramFiles(x86)}; $pf = $env:ProgramFiles; $ping = "$env:SystemRoot\System32\PING.EXE"
$fake = { param($dir, $name) New-Item -ItemType Directory -Path $dir -Force | Out-Null; Copy-Item $ping (Join-Path $dir $name); Join-Path $dir $name }
$start = { param($exe) Start-Process $exe -ArgumentList '-t', '127.0.0.1' -WindowStyle Hidden -PassThru }
$q = '?e=Access&y=Guest&h={0}&p=8041&s={1}&k=BgIAAACkAABSU0ExAAgAAAEAAQD&c=Test&c=&t='

$scDir = "$pf86\ScreenConnect Client (0123456789abcdef)"
$svcExe = & $fake $scDir 'ScreenConnect.ClientService.exe'
New-Service -Name 'ScreenConnect Client (0123456789abcdef)' -BinaryPathName "`"$svcExe`" `"$($q -f 'relay.example.test', '11111111-2222-3333-4444-555555555555')`"" -StartupType Automatic | Out-Null
$p1 = & $start (& $fake $scDir 'ScreenConnect.WindowsClient.exe')
$rbDir = "$pf86\Support Helper (fedcba9876543210)"
$svcExe2 = & $fake $rbDir 'Helper.ClientService.exe'
New-Service -Name 'Support Helper (fedcba9876543210)' -BinaryPathName "`"$svcExe2`" `"$($q -f 'bad.example.test', '99999999-2222-3333-4444-555555555555')`"" -StartupType Automatic | Out-Null

$meshDir = "$pf\Mesh Agent"
$mesh = & $fake $meshDir 'MeshAgent.exe'
"MeshName=x`r`nMeshServer=wss://mesh.example.test:443/agent.ashx`r`n" | Set-Content "$meshDir\MeshAgent.msh"
New-Service -Name 'Mesh Agent' -BinaryPathName "`"$mesh`"" -StartupType Automatic | Out-Null
$p2 = & $start $mesh
New-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'HelperUpdate' -Value "`"$mesh`" -run" -Force | Out-Null
Register-ScheduledTask -TaskName 'Helper Update' -Action (New-ScheduledTaskAction -Execute $mesh -Argument '-task') -Trigger (New-ScheduledTaskTrigger -AtLogOn) | Out-Null
$un = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\MeshFake'; New-Item $un -Force | Out-Null
foreach ($kv in @{ DisplayName = 'Mesh Agent'; UninstallString = "$env:TEMP\evil.exe /S"; InstallLocation = $meshDir }.GetEnumerator()) { New-ItemProperty $un -Name $kv.Key -Value $kv.Value | Out-Null }
New-ItemProperty $un -Name SystemComponent -Value 1 -PropertyType DWord | Out-Null
New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\Mesh Agent' -Force | Out-Null
# Two real services that start each other again within a second. One may not be changed by administrators, the other hides from them.
$guard = "$meshDir\MeshGuard.exe"
Add-Type -OutputType ConsoleApplication -OutputAssembly $guard -ReferencedAssemblies System.ServiceProcess -TypeDefinition @'
using System; using System.ServiceProcess; using System.Threading;
public class Guard : ServiceBase {
    string other; Thread t; volatile bool stop;
    public Guard(string name, string peer) { ServiceName = name; other = peer; CanStop = true; }
    protected override void OnStart(string[] a) { t = new Thread(Run); t.IsBackground = true; t.Start(); }
    protected override void OnStop() { stop = true; }
    void Run() { while (!stop) { try { using (var c = new ServiceController(other)) if (c.Status == ServiceControllerStatus.Stopped) c.Start(); } catch { } Thread.Sleep(300); } }
    public static void Main(string[] a) { ServiceBase.Run(new Guard(a[0], a[1])); }
}
'@
foreach ($pair in @('Mesh Agent Guard A', 'Mesh Agent Guard B'), @('Mesh Agent Guard B', 'Mesh Agent Guard A')) {
    New-Service -Name $pair[0] -BinaryPathName "`"$guard`" `"$($pair[0])`" `"$($pair[1])`"" -StartupType Automatic | Out-Null
    & sc.exe failure $pair[0] reset= 0 actions= restart/500/restart/500/restart/500 | Out-Null
    Start-Service $pair[0]
}
& sc.exe sdset 'Mesh Agent Guard A' 'D:(D;;DCWPWDWO;;;BA)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)' | Write-Host
& sc.exe sdset 'Mesh Agent Guard B' 'D:(D;;DCLCWPDTSD;;;IU)(D;;DCLCWPDTSD;;;SU)(D;;DCLCWPDTSD;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)' | Write-Host
Write-Host "Guard B is $(if (Get-Service 'Mesh Agent Guard B' -ErrorAction SilentlyContinue) { 'visible' } else { 'hidden' }) for Get-Service"
# A scheduled task without its permissions value: it runs, but Task Scheduler no longer shows it. Only SYSTEM may do that, so another task does it.
Register-ScheduledTask -TaskName 'Mesh Watch' -TaskPath '\Helper\' -Action (New-ScheduledTaskAction -Execute $mesh -Argument '-watch') -Trigger (New-ScheduledTaskTrigger -Daily -At 3am) -User SYSTEM | Out-Null
$tree = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
Register-ScheduledTask -TaskName 'rmmtk-hide' -Action (New-ScheduledTaskAction -Execute reg.exe -Argument "delete `"HKLM\$tree\Helper\Mesh Watch`" /v SD /f") -User SYSTEM | Out-Null
Start-ScheduledTask 'rmmtk-hide'; for ($i = 0; $i -lt 20 -and (Get-ItemProperty "HKLM:\$tree\Helper\Mesh Watch").PSObject.Properties['SD']; $i++) { Start-Sleep -Milliseconds 500 }
Unregister-ScheduledTask 'rmmtk-hide' -Confirm:$false
Write-Host "Task 'Mesh Watch' is $(if (Get-ScheduledTask 'Mesh Watch' -ErrorAction SilentlyContinue) { 'visible' } else { 'hidden' }) for Get-ScheduledTask"
# The registry must say the same as Windows about every task that starts a program
$wrong = @(foreach ($t in (Get-ScheduledTask | Where-Object { $_.Actions.Count -eq 1 -and $_.Actions[0].CimClass.CimClassName -eq 'MSFT_TaskExecAction' })) {
    $id = (Get-ItemProperty -LiteralPath "HKLM:\$tree$($t.TaskPath)$($t.TaskName)" -ErrorAction SilentlyContinue).Id; if (-not $id) { continue }
    $says = @(ConvertFrom-TaskActions (Get-RegValues HKLM "SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\$id")['Actions']) -join '|'
    if ($says -ne "$($t.Actions[0].Execute) $($t.Actions[0].Arguments)".Trim()) { "$($t.TaskName): '$says'" }
})
Check ($wrong.Count -eq 0) "tasks: the registry reader agrees with Windows ($(@($wrong | Select-Object -First 3) -join '; '))"
# A folder only Windows itself may change, with a link inside
$lock = "$meshDir\locked"; New-Item -ItemType Directory $lock -Force | Out-Null; 'x' | Set-Content "$lock\data.db"
New-Item -ItemType Directory "$env:SystemDrive\rmmtk-linked2" -Force | Out-Null; 'keep' | Set-Content "$env:SystemDrive\rmmtk-linked2\c.txt"
New-Item -ItemType Junction -Path "$lock\link" -Value "$env:SystemDrive\rmmtk-linked2" | Out-Null
$aclBefore = (Get-Acl "$env:SystemDrive\rmmtk-linked2\c.txt").Sddl
& icacls.exe $lock /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-1-0:(OI)(CI)RX' /q | Out-Null; & icacls.exe "$lock\data.db" /inheritance:r /grant '*S-1-5-18:F' '*S-1-1-0:RX' /q | Out-Null
& icacls.exe $lock /setowner '*S-1-5-18' /q | Out-Null; & icacls.exe "$lock\data.db" /setowner '*S-1-5-18' /q | Out-Null

# What Windows remembers about it
$guid = '{5D6B4A5C-1B0E-4C58-9C5B-6A1E7C0D9F11}'; $guidKeep = '{5D6B4A5C-1B0E-4C58-9C5B-6A1E7C0D9F12}'
$reg = { param($key, $values) [void](New-Item "Registry::$key" -Force); foreach ($v in $values.GetEnumerator()) { if ($v.Key) { New-ItemProperty -LiteralPath "Registry::$key" -Name $v.Key -Value $v.Value -Force | Out-Null } else { Set-Item -LiteralPath "Registry::$key" -Value $v.Value } } }
$lm = 'HKEY_LOCAL_MACHINE'; $cls = "$lm\SOFTWARE\Classes"; $cv = "$lm\SOFTWARE\Microsoft\Windows\CurrentVersion"
New-NetFirewallRule -Name 'rmmtk-mesh' -DisplayName 'Helper' -Direction Inbound -Program $mesh -Action Allow | Out-Null
New-NetFirewallRule -Name 'rmmtk-keep' -DisplayName 'Mesh Agent look-alike' -Direction Inbound -Program "$pf\Other\other.exe" -Action Allow | Out-Null
& $reg "$cls\meshlink\shell\open\command" @{ '' = "`"$mesh`" `"%1`"" }; & $reg "$cls\.meshlink" @{ '' = 'meshlink' }
& $reg "$cls\CLSID\$guid\InprocServer32" @{ '' = "$meshDir\provider.dll" }; & $reg "$cv\Authentication\Credential Providers\$guid" @{ '' = 'Mesh sign-in' }
& $reg "$cls\CLSID\$guidKeep\InprocServer32" @{ '' = "$pf\Other\other.dll" }
& $reg "$cv\App Paths\meshlink.exe" @{ '' = $mesh }
& $reg "$lm\SYSTEM\CurrentControlSet\Services\EventLog\Application\Mesh Agent" @{ EventMessageFile = $mesh }
& $reg "$lm\SOFTWARE\Open Source\Mesh Agent" @{ x = '1' }; & $reg "$lm\SOFTWARE\Open Source\Something Else" @{ x = '1' }
$menu = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Helper Tools"; New-Item -ItemType Directory $menu -Force | Out-Null
$sh = New-Object -ComObject WScript.Shell; $l = $sh.CreateShortcut("$menu\Helper.lnk"); $l.TargetPath = $mesh; $l.Save()
# Starts through a shortcut instead of naming the program
$l = $sh.CreateShortcut("$env:ProgramData\rmmtk-start.lnk"); $l.TargetPath = $mesh; $l.Arguments = '-hidden'; $l.Save()
New-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Notes' -Value "$env:ProgramData\rmmtk-start.lnk /min" -Force | Out-Null
$defender = try { Add-MpPreference -ExclusionPath $meshDir -ErrorAction Stop; [bool]@((Get-MpPreference).ExclusionPath -contains $meshDir).Count } catch { $false }
Write-Host "Defender exclusion planted: $defender"
# ScreenConnect's own link handler and sign-in add-on
& $reg "$cls\sc-0123456789abcdef\shell\open\command" @{ '' = "`"$scDir\ScreenConnect.WindowsClient.exe`" `"%1`"" }
& $reg "$cls\sc-fedcba9876543210\shell\open\command" @{ '' = "`"$rbDir\Helper.WindowsClient.exe`" `"%1`"" }
$guidSc = '{6FF59A85-BC37-4CD4-0123-456789ABCDEF}'
& $reg "$cls\CLSID\$guidSc\InprocServer32" @{ '' = "$scDir\ScreenConnect.WindowsCredentialProvider.dll" }; & $reg "$cv\Authentication\Credential Providers\$guidSc" @{ '' = 'ScreenConnect Credential Provider' }

# Another user who isn't signed in and has the tool in their startup entries
$other = 'rmmtk-other'; $pw = (New-Object Net.NetworkCredential('', ('Aa1!' + [guid]::NewGuid().ToString('N')))).SecurePassword
$otherSid = ''; $otherDir = ''
try {
    New-LocalUser $other -Password $pw -ErrorAction Stop | Out-Null
    Start-Process cmd.exe -ArgumentList '/c exit' -Credential (New-Object Management.Automation.PSCredential($other, $pw)) -LoadUserProfile -WorkingDirectory $env:SystemRoot -Wait -WindowStyle Hidden
    $otherSid = (Get-LocalUser $other).SID.Value; $otherDir = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$otherSid").ProfileImagePath
    for ($i = 0; $i -lt 20 -and (Test-Path "Registry::HKEY_USERS\$otherSid"); $i++) { Start-Sleep -Milliseconds 500 }
    & reg.exe load HKU\rmmtk-plant "$otherDir\NTUSER.DAT" | Out-Null
    & reg.exe add 'HKU\rmmtk-plant\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' /v HelperOther /d "\`"$mesh\`" -user" /f | Out-Null
    & reg.exe add 'HKU\rmmtk-plant\SOFTWARE\Open Source\Mesh Agent' /v x /d 1 /f | Out-Null
    [GC]::Collect(); & reg.exe unload HKU\rmmtk-plant | Out-Null
} catch { Write-Host "  second user: $($_.Exception.Message)"; $otherSid = '' }
function Read-OtherUser {
    # What that user's own registry says, or $null when it can't be opened
    & reg.exe load HKU\rmmtk-look "$otherDir\NTUSER.DAT" *> $null
    if ($LASTEXITCODE) { return $null }
    $t = "$(& reg.exe query HKU\rmmtk-look\SOFTWARE\Microsoft\Windows\CurrentVersion\Run 2>$null) | $(& reg.exe query 'HKU\rmmtk-look\SOFTWARE\Open Source' 2>$null)"
    & reg.exe unload HKU\rmmtk-look *> $null
    return $t
}
Write-Host "Second user: '$otherSid' $(if ($otherSid) { Read-OtherUser })"

# Things that must survive: a folder with a similar name, and data behind a link inside the tool's folder
$keep = "$pf\Mesh Agent Backup"; New-Item -ItemType Directory $keep -Force | Out-Null; 'keep' | Set-Content "$keep\a.txt"
$linked = "$env:SystemDrive\rmmtk-linked"; New-Item -ItemType Directory $linked -Force | Out-Null; 'keep' | Set-Content "$linked\b.txt"
New-Item -ItemType Junction -Path "$meshDir\link" -Value $linked | Out-Null

# A renamed copy: the file says AnyDesk, its name says invitation
$down = "$env:USERPROFILE\Downloads"; New-Item -ItemType Directory $down -Force | Out-Null
$inv = "$down\Party_Invitation.exe"
Add-Type -OutputType ConsoleApplication -OutputAssembly $inv -TypeDefinition '[assembly: System.Reflection.AssemblyProduct("AnyDesk")] [assembly: System.Reflection.AssemblyTitle("AnyDesk")] public class P { public static void Main() { System.Threading.Thread.Sleep(600000); } }'
$p3 = Start-Process $inv -WindowStyle Hidden -PassThru
New-Item -ItemType Directory "$env:ProgramData\AnyDesk" -Force | Out-Null
[IO.File]::WriteAllText("$env:ProgramData\AnyDesk\connection_trace.txt", "Incoming `t$((Get-Date).AddDays(-1).ToString('yyyy-MM-dd, HH:mm')) `tPasswd `t123456789 `t123456789`r`n", (New-Object Text.UnicodeEncoding($false, $false)))
$cat = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DomotzFake'; New-Item $cat -Force | Out-Null; New-ItemProperty $cat -Name DisplayName -Value 'Domotz Pro' | Out-Null
'x' | Set-Content "$env:PUBLIC\HideUL_x64.exe"
Start-Sleep 2

# ---------------------------------------------------------------------------
# Scan
# ---------------------------------------------------------------------------
$t = Invoke-Toolkit 'RMM-Triage.ps1' '-IncludeBrowser'
$t.Text | Select-Object -First 400 | ForEach-Object { Write-Host "  $_" }
$r = $t.Result
Check ($t.Exit -eq 2) 'scan: exit 2 (high findings)'
Check ($t.Errors -eq 0) 'scan: no PowerShell errors'
Check (@($r.Instances).Count -eq 2) 'scan: both ScreenConnect clients found'
Check (@($r.Instances | Where-Object { $_.Id -eq 'fedcba9876543210' -and $_.CallbackHost -eq 'bad.example.test' }).Count -eq 1) 'scan: rebranded client recognised, with its address'
$m = $r.Tools | Where-Object Key -eq 'meshagent'
Check ([bool]$m -and $m.Severity -eq 'High' -and $m.Why -match 'hidden') 'scan: MeshAgent High because it is hidden'
Check ([bool]$m -and $m.Why -match 'hides its service' -and ($m.Items -join ' ') -match 'Mesh Agent Guard B') 'scan: finds the service that hides from the service list'
Check (@($r.Findings | Where-Object { $_.Category -eq 'Hiding' -and $_.Title -match 'Service hides' }).Count -eq 1) "scan: no other service is called hidden ($(@($r.Findings | Where-Object { $_.Title -match 'Service hides' } | ForEach-Object { $_.Title }) -join '; '))"
Check ([bool]$m -and $m.Why -match 'hides its scheduled task' -and ($m.Items -join ' ') -match 'Mesh Watch') 'scan: finds the scheduled task that hides'
Check (($m.Items -join ' ') -match 'CurrentVersion\\Run\\Notes') 'scan: follows a startup entry through a shortcut'
Check (@($r.Findings | Where-Object { $_.Title -match 'Scheduled task hides' }).Count -eq 1) 'scan: no other task is called hidden'
if ($otherSid) {
    Check (($m.Items -join ' ') -match 'HelperOther') 'scan: startup entry of a user who is not signed in'
    Check (-not (Test-Path "Registry::HKEY_USERS\$otherSid.rmmtk")) 'scan: closes that user''s registry again'
}
Check ([bool]$m -and $m.Controller -match 'mesh\.example\.test') 'scan: MeshAgent controller read'
Check ([bool]$m -and $m.Why -match 'Safe Mode') 'scan: Safe Mode start noticed'
$a = $r.Tools | Where-Object Key -eq 'anydesk'
Check ([bool]$a -and $a.Severity -eq 'High' -and $a.Why -match 'renamed') 'scan: renamed AnyDesk recognised'
Check (@($r.Findings | Where-Object { $_.Category -eq 'Download' -and $_.Title -match 'Party_Invitation' -and $_.Severity -eq 'High' }).Count -eq 1) 'scan: bait download reported'
Check (@($r.Tools | Where-Object { $_.Name -match 'Domotz' -and -not $_.Removable }).Count -eq 1) 'scan: less common tool from the catalog, report only'
Check (@($r.Sessions | Where-Object { $_.Tool -eq 'AnyDesk' -and $_.Who -match '123456789' }).Count -eq 1) 'scan: AnyDesk session history'
Check (@($r.Findings | Where-Object { $_.Category -eq 'Hiding' -and $_.Title -match 'HideUL' }).Count -ge 1) 'scan: hiding tool found'
Check (@($t.Progress | Where-Object { $_ -match '^P\|\d+\|' }).Count -gt 5 -and $t.Progress[-1] -match '^(P\|100|L\|)') 'scan: progress reported'
Check ((Get-Service 'Mesh Agent') -and (Test-Path $inv)) 'scan: changed nothing'

# ---------------------------------------------------------------------------
# Preview changes nothing, removal removes exactly what was named
# ---------------------------------------------------------------------------
$d1 = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' '-ClientId 0123456789abcdef -WhatIf'
Check ($d1.Exit -eq 0 -and $d1.Result.DryRun -and @($d1.Result.Targets) -contains 'sc:0123456789abcdef' -and @($d1.Result.Findings | Where-Object Category -eq 'Will do').Count -ge 3) 'SC preview: lists steps and what it covers'
$d2 = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool meshagent,anydesk -WhatIf'
Check ($d2.Exit -eq 0 -and (@($d2.Result.Targets) -join ',') -eq 'meshagent,anydesk') 'tools preview: covers both'
$will = @($d2.Result.Findings | Where-Object Category -eq 'Will do' | ForEach-Object { $_.Title }) -join "`n"
$d2.Result.Findings | ForEach-Object { Write-Host "  $($_.Title)" }
foreach ($x in 'firewall rule', 'sign-in add-on', 'link handler', 'file type', 'app path', 'shortcut', 'event-log source', 'settings key', 'Safe Mode', 'component') { Check ($will -match $x) "tools preview: announces the $x" }
Check ((Get-Service 'ScreenConnect Client (0123456789abcdef)').StartType -eq 'Automatic' -and (Get-Service 'Mesh Agent').StartType -eq 'Automatic' -and (Get-Process -Id $p2.Id) -and (Test-Path $inv)) 'previews: changed nothing'

# The window, drawn from the results so far (Windows PowerShell 5.1 and .NET Framework WPF)
$shots = if ($env:RMMTK_SHOTS) { $env:RMMTK_SHOTS } else { Join-Path $env:TEMP 'rmmtk-shots' }; New-Item -ItemType Directory $shots -Force | Out-Null
foreach ($tab in 'Tools', 'Find', 'Who', 'Log') {
    $png = Join-Path $shots "$tab.png"
    $text = & { $ErrorActionPreference = 'Continue'; & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$root\Toolkit-GUI.ps1" -OutputRoot $outRoot -SavePicture $png -PictureTab $tab 2>&1 | ForEach-Object { "$_" } }
    if (-not (Test-Path $png)) { $text | ForEach-Object { Write-Host "  $_" } }
    Check ((Test-Path $png) -and (Get-Item $png).Length -gt 20kb) "window: $tab tab draws"
}

# Scan button on a PC without results, then the preview of everything ticked
Use-Window (Join-Path $env:TEMP 'rmmtk-ui') {
    Check ((& $wait 'Scan this PC' 10) -match 'Scan this PC') 'window: starts at the scan step'
    & $click 'BtnMain'; Start-Sleep 2
    Check ((& $text 'TxtTitle') -eq 'Scanning' -and (& $text 'TxtBusy') -match '\(\d+ s\)') 'window: shows progress while scanning'
    Check ((& $wait 'remote access found' 120) -match 'Unwanted') 'window: scan leads to the review step'
}
Use-Window $outRoot {
    Check ((& $text 'BtnMain') -eq 'Preview removal (4 items)') "window: ticks both ScreenConnect clients, MeshAgent and AnyDesk ($(& $text 'BtnMain'))"
    & $click 'BtnMain'
    $title = & $wait 'Disconnect this PC' 60
    Check ($title -match 'Disconnect this PC') "window: preview of all four, then asks to go offline ($title)"
}
Check ((Get-Service 'Mesh Agent').StartType -eq 'Automatic' -and (Test-Path $inv)) 'window: preview changed nothing'

$c1 = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' '-ClientId 0123456789abcdef -Force'
$c1.Text | ForEach-Object { Write-Host "  $_" }
Check ($c1.Exit -eq 0 -and $c1.Errors -eq 0) 'SC removal: clean result'
Check (-not (Get-Service 'ScreenConnect Client (0123456789abcdef)' -ErrorAction SilentlyContinue) -and -not (Test-Path $scDir) -and $p1.HasExited) 'SC removal: service, folder and program gone'
Check ((Get-Service 'Support Helper (fedcba9876543210)') -and (Test-Path $rbDir)) 'SC removal: the other client was left alone'
Check (-not (Test-Path "Registry::$cls\sc-0123456789abcdef") -and (Test-Path "Registry::$cls\sc-fedcba9876543210")) 'SC removal: its link handler gone, the other client''s kept'
Check (-not (Test-Path "Registry::$cv\Authentication\Credential Providers\$guidSc") -and -not (Test-Path "Registry::$cls\CLSID\$guidSc")) 'SC removal: sign-in add-on gone'
$v0 = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' '-VerifyOnly -ClientId 0123456789abcdef'
Check ($v0.Exit -eq 0 -and $v0.Errors -eq 0) 'SC verify: a client left on purpose does not fail the check'
$c1b = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' '-ClientId fedcba9876543210 -Force'
Check ($c1b.Exit -eq 0 -and -not (Test-Path $rbDir) -and -not (Get-Service 'Support Helper (fedcba9876543210)' -ErrorAction SilentlyContinue)) 'SC removal: rebranded client gone'

$c2 = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool meshagent,anydesk -Force'
$c2.Text | ForEach-Object { Write-Host "  $_" }
Check ($c2.Exit -eq 0 -and $c2.Errors -eq 0) 'tools removal: clean result'
Check (-not (Get-Service 'Mesh Agent' -ErrorAction SilentlyContinue) -and -not (Test-Path $meshDir) -and $p2.HasExited) 'tools removal: MeshAgent service, folder, program gone'
Check (-not (Get-ScheduledTask 'Helper Update' -ErrorAction SilentlyContinue)) 'tools removal: task gone'
Check (-not (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run').PSObject.Properties['HelperUpdate']) 'tools removal: startup entry gone'
Check (-not (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\Mesh Agent') -and -not (Test-Path $un)) 'tools removal: Safe Mode entry and uninstall line gone'
Check (-not (Get-Service 'Mesh Agent Guard A' -ErrorAction SilentlyContinue) -and @(Get-ChildItem 'Registry::HKLM\SYSTEM\CurrentControlSet\Services' | Where-Object { $_.PSChildName -like 'Mesh Agent*' }).Count -eq 0) 'tools removal: services that restart each other, refuse changes or hide are gone'
Check (-not (Test-Path "HKLM:\$tree\Helper\Mesh Watch") -and -not (Test-Path "$env:SystemRoot\System32\Tasks\Helper\Mesh Watch")) 'tools removal: hidden scheduled task gone, registry and file'
Check (@(Get-Process MeshGuard, MeshAgent -ErrorAction SilentlyContinue).Count -eq 0) 'tools removal: none of its programs runs again'
$left = @("$cls\meshlink", "$cls\.meshlink", "$cls\CLSID\$guid", "$cv\Authentication\Credential Providers\$guid", "$cv\App Paths\meshlink.exe", "$lm\SYSTEM\CurrentControlSet\Services\EventLog\Application\Mesh Agent", "$lm\SOFTWARE\Open Source\Mesh Agent" | Where-Object { Test-Path "Registry::$_" })
Check ($left.Count -eq 0) "tools removal: link handler, component, sign-in add-on, app path, event source and settings gone ($($left -join ', '))"
Check (-not (Get-NetFirewallRule -Name 'rmmtk-mesh' -ErrorAction SilentlyContinue) -and (Get-NetFirewallRule -Name 'rmmtk-keep' -ErrorAction SilentlyContinue)) 'tools removal: its firewall rule gone, the other kept'
Check (-not (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run').PSObject.Properties['Notes']) 'tools removal: startup entry through a shortcut gone'
Check (-not (Test-Path $menu)) 'tools removal: shortcut and its empty Start menu folder gone'
Check ((Test-Path "Registry::$cls\CLSID\$guidKeep") -and (Test-Path "Registry::$lm\SOFTWARE\Open Source\Something Else")) 'tools removal: components and settings of other programs kept'
if ($defender) { Check (@((Get-MpPreference).ExclusionPath) -notcontains $meshDir) 'tools removal: antivirus exclusion gone' }
Check ((Test-Path "$env:SystemDrive\rmmtk-linked2\c.txt") -and (Get-Acl "$env:SystemDrive\rmmtk-linked2\c.txt").Sddl -eq $aclBefore) 'tools removal: data behind a link in a locked folder keeps its content and permissions'
if ($otherSid) {
    Check (-not (Test-Path "Registry::HKEY_USERS\$otherSid.rmmtk")) 'tools removal: closes the registry of the user who is not signed in'
    $o = Read-OtherUser; Check ($null -ne $o -and $o -notmatch 'HelperOther|Mesh Agent') "tools removal: their startup entry and settings are gone too ($o)"
}
Check (-not (Test-Path $inv) -and @(Get-ChildItem "$($c2.Dir)\evidence\removed-files" -Filter 'Party_Invitation*').Count -eq 1) 'tools removal: renamed AnyDesk moved to evidence'
Check ((Test-Path "$keep\a.txt") -and (Test-Path "$linked\b.txt")) 'tools removal: similar folder and linked data untouched'
Check (($c2.Text -join ' ') -match 'folder anyone can change') 'tools removal: untrusted uninstaller not run'
Check (@(Get-ChildItem "$($c2.Dir)\evidence" -Filter '*.reg').Count -ge 1 -and (Test-Path "$($c2.Dir)\evidence\program-folders.zip")) 'tools removal: evidence saved'

Use-Window $outRoot {
    $title = & $wait 'Restart while' 10
    Check ($title -match 'Restart while') "window: asks for a restart after the removal ($title)"
    & $click 'BtnAlso'
    $title = & $wait 'is gone' 60
    Check ($title -match 'is gone') "window: verify confirms everything is gone ($title)"
}
$v1 = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' '-VerifyOnly'
Check ($v1.Errors -eq 0) 'SC verify: no PowerShell errors'
$v2 = Invoke-Toolkit 'RMM-Cleanup.ps1' '-VerifyOnly'
Check ($v1.Exit -eq 0 -and $v2.Exit -eq 0 -and (@($v2.Result.Targets) -join ',') -eq 'meshagent,anydesk') 'verify: both clean, tools taken from the last removal'
$bad = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool nosuchtool -Force'
Check ($bad.Exit -eq 14) 'unknown tool: refused'
$t2 = Invoke-Toolkit 'RMM-Triage.ps1' ''
Check (@($t2.Result.Instances).Count -eq 0 -and -not ($t2.Result.Tools | Where-Object { $_.Key -in 'meshagent', 'anydesk', 'sc:*' })) 'rescan: nothing of them left'
Check ($t2.Errors -eq 0) 'rescan: no PowerShell errors'
$t2.Text | Where-Object { $_ -match '\[(HIGH|WARN) *\]|Read in|Done in' } | ForEach-Object { Write-Host "  $_" }

# A file that stays in use: finished at the restart, and said so
$uvDir = "$pf\TightVNC"; $uv = & $fake $uvDir 'tvnserver.exe'; 'x' | Set-Content "$uvDir\held.dat"
$held = [IO.File]::Open("$uvDir\held.dat", 'Open', 'Read', 'None')
$h1 = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool tightvnc -Force'
$h1.Text | Where-Object { $_ -match ' \| |RESTART|REMAINING' } | ForEach-Object { Write-Host "  $_" }
$queue = @((Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').GetValue('PendingFileRenameOperations')) -join "`n"
Check ($h1.Exit -eq 0 -and $h1.Result.Verdict -eq 'Amber' -and $h1.Result.NextStep -match 'while Windows restarts') "file in use: says that the restart finishes it (exit $($h1.Exit), $($h1.Result.Verdict))"
Check ($queue -match 'TightVNC\\held\.dat' -and $queue -match '(?m)TightVNC\r?$') 'file in use: Windows was told to delete file and folder'
$held.Dispose()
$h2 = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool tightvnc -Force'
Check ($h2.Exit -eq 0 -and -not (Test-Path $uvDir)) 'file in use: gone once nothing holds it'

# Windows Management Instrumentation broken: the scan still works, without inventing or missing anything
$uv = & $fake $uvDir 'tvnserver.exe'; New-Service -Name tvnserver -BinaryPathName "`"$uv`" -service" | Out-Null; $p4 = & $start $uv
& sc.exe config winmgmt start= disabled | Out-Null; Stop-Service winmgmt -Force -ErrorAction SilentlyContinue; Get-Process WmiPrvSE -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Write-Host "WMI is $((Get-Service winmgmt).Status)"
$w = Invoke-Toolkit 'RMM-Triage.ps1' '-SkipFileSweep'
$w.Text | Where-Object { $_ -match 'Not checked|Remote tool|hides|Read in' } | ForEach-Object { Write-Host "  $_" }
$wt = $w.Result.Tools | Where-Object Key -eq 'tightvnc'
Check ([bool]$wt -and $wt.Running -and ($wt.Items -join ' ') -match 'Service: tvnserver') 'without WMI: the tool, its service and its program are found'
Check (@($w.Result.Findings | Where-Object { $_.Title -match 'Service hides' }).Count -eq 0) 'without WMI: no service is wrongly called hidden'
$w2 = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool tightvnc -Force'
$w2.Text | Where-Object { $_ -match ' \| |RESTART|REMAINING|Could not' } | ForEach-Object { Write-Host "  $_" }
Check (-not (Test-Path $uvDir) -and -not (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\tvnserver') -and $p4.HasExited) 'without WMI: removal works'
& sc.exe config winmgmt start= auto | Out-Null; Start-Service winmgmt -ErrorAction SilentlyContinue

foreach ($x in $p1, $p2, $p3) { if (-not $x.HasExited) { $x.Kill() } }
if ($script:fail) { Write-Host "`n$($script:fail) check(s) failed" -ForegroundColor Red; exit 1 } else { Write-Host "`nAll checks passed" -ForegroundColor Green; exit 0 }
