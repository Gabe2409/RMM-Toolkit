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

foreach ($x in $p1, $p2, $p3) { if (-not $x.HasExited) { $x.Kill() } }
if ($script:fail) { Write-Host "`n$($script:fail) check(s) failed" -ForegroundColor Red; exit 1 } else { Write-Host "`nAll checks passed" -ForegroundColor Green; exit 0 }
