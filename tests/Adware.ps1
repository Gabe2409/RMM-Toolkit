#Requires -Version 5.1
<#
.SYNOPSIS
    A look-alike Wave Browser on a THROW-AWAY Windows machine: found, its bookmarks saved,
    removed with the entries it made as a browser. A cleaner next to it is only a question.
#>
. (Join-Path $PSScriptRoot 'PcState.ps1')
Remove-Item $outRoot -Recurse -Force -ErrorAction SilentlyContinue
$ping = "$env:SystemRoot\System32\PING.EXE"; $utf = New-Object Text.UTF8Encoding $false
$put = { param($key, $values) [void](New-Item "Registry::$key" -Force); foreach ($v in $values.GetEnumerator()) { if ($v.Key) { New-ItemProperty -LiteralPath "Registry::$key" -Name $v.Key -Value $v.Value -Force | Out-Null } else { Set-Item -LiteralPath "Registry::$key" -Value $v.Value } } }
$cu = 'HKEY_CURRENT_USER\SOFTWARE'; $un = 'Microsoft\Windows\CurrentVersion\Uninstall'

$wave = "$env:LOCALAPPDATA\WaveBrowser"; $prof = "$wave\User Data\Default"; $app = "$env:USERPROFILE\Wavesor Software\SWUpdater"
New-Item -ItemType Directory $prof, $app, "$env:ProgramFiles\PC Cleaner" -Force | Out-Null
Copy-Item $ping "$wave\wavebrowser.exe"; Copy-Item $ping "$app\SWUpdater.exe"; Copy-Item $ping "$env:ProgramFiles\PC Cleaner\PCCleaner.exe"
[IO.File]::WriteAllText("$prof\Bookmarks", '{"roots":{"bookmark_bar":{"children":[{"id":"5","name":"Kept & <fine>","type":"url","url":"https://kept.example.test/?a=1&b=2"}],"id":"1","name":"Bookmarks bar","type":"folder"},"other":{"children":[],"id":"2","name":"Other","type":"folder"}},"version":1}', $utf)
[IO.File]::WriteAllText("$prof\Login Data", "SQLite format 3`0 https://bank.example.test/login pat", $utf)
& $put "$cu\$un\WaveBrowser" @{ DisplayName = 'Wave Browser'; Publisher = 'Wavesor Software'; InstallLocation = $wave; UninstallString = "`"$wave\gone.exe`" --uninstall" }
& $put "HKEY_LOCAL_MACHINE\SOFTWARE\$un\PC Cleaner_is1" @{ DisplayName = 'PC Cleaner v9'; Publisher = 'PC Cleaner'; InstallLocation = "$env:ProgramFiles\PC Cleaner" }
& $put "$cu\WaveBrowser" @{ x = '1' }; & $put "$cu\Something Else" @{ x = '1' }
foreach ($k in "$cu\Microsoft\Windows\CurrentVersion\Run", "$cu\RegisteredApplications") { if (-not (Test-Path "Registry::$k")) { [void](New-Item "Registry::$k") } }      # a new user has neither
New-ItemProperty "Registry::$cu\Microsoft\Windows\CurrentVersion\Run" -Name 'Wavesor SWUpdater' -Value "`"$app\SWUpdater.exe`" /c" -Force | Out-Null
& $put "$cu\Clients\StartMenuInternet\WaveBrowser.ABC" @{ '' = 'WaveBrowser' }; & $put "$cu\Clients\StartMenuInternet\WaveBrowser.ABC\shell\open\command" @{ '' = "`"$wave\wavebrowser.exe`"" }
New-ItemProperty "Registry::$cu\RegisteredApplications" -Name 'WaveBrowser.ABC' -Value 'Software\Clients\StartMenuInternet\WaveBrowser.ABC\Capabilities' -Force | Out-Null
Register-ScheduledTask -TaskName 'Wavesor SWUpdater Core' -Action (New-ScheduledTaskAction -Execute "$app\SWUpdater.exe" -Argument '/c') -Trigger (New-ScheduledTaskTrigger -Daily -At 3am) | Out-Null
$desk = [Environment]::GetFolderPath('Desktop'); [void](New-Item -ItemType Directory $desk -Force); $l = (New-Object -ComObject WScript.Shell).CreateShortcut("$desk\WaveBrowser.lnk"); $l.TargetPath = "$wave\wavebrowser.exe"; $l.Save()
$run = Start-Process "$wave\wavebrowser.exe" '-t 127.0.0.1' -WindowStyle Hidden -PassThru

$t = Invoke-Toolkit 'RMM-Triage.ps1' '-IncludeBrowser'
$t.Result.Findings | Where-Object { $_.Severity -in 'High', 'Medium' } | ForEach-Object { Write-Host "  $($_.Severity) $($_.Category): $($_.Title) | $($_.Detail)" }
$w = @($t.Result.Tools | Where-Object { $_.Key -eq 'ad-wavebrowser' })[0]; $c = @($t.Result.Tools | Where-Object { $_.Key -eq 'ad-pccleaner' })[0]
Check ($w -and $w.Pick -and $w.Severity -eq 'Medium' -and $w.Passwords) "Wave Browser: found, ticked, passwords in it noticed ($($w.Severity), $($w.Why))"
Check ($c -and -not $c.Pick -and -not $c.Passwords) 'PC Cleaner: found, not ticked'
Check (-not @($t.Result.Findings | Where-Object { $_.Category -eq 'Snooping' }).Count) 'its own password file is no stolen one'
if (@($t.Result.Blockable).Count) { Check (@($t.Result.Blockable | Where-Object { $_.Key -eq 'ad-wavebrowser' -and $_.Auto }).Count -eq 1 -and -not @($t.Result.Blockable | Where-Object { $_.Key -eq 'ad-pccleaner' -and $_.Auto }).Count) 'block: on for Wave Browser, not for the cleaner' } else { Write-Host 'SKIP  this Windows has no blocking' }

$x = Invoke-Toolkit 'RMM-Cleanup.ps1' '-Tool ad-wavebrowser -Force'; $x.Text | Where-Object { $_ -match '\[(ERROR|WARN|ACTION) *\]' } | ForEach-Object { Write-Host "  $_" }
$page = "$desk\Bookmarks from Wave Browser.html"
Check ($x.Exit -eq 0 -and "$($x.Result.NextStep)" -notmatch 'offline|eboot') "removed, no restart ($($x.Result.NextStep))"
Check ((Test-Path $page) -and [IO.File]::ReadAllText($page).Contains('HREF="https://kept.example.test/?a=1&amp;b=2"') -and [IO.File]::ReadAllText($page).Contains('Kept &amp; &lt;fine&gt;')) 'its bookmarks are on the desktop'
$rest = @($wave, "$env:USERPROFILE\Wavesor Software", "$desk\WaveBrowser.lnk", "Registry::$cu\$un\WaveBrowser", "Registry::$cu\WaveBrowser", "Registry::$cu\Clients\StartMenuInternet\WaveBrowser.ABC" | Where-Object { Test-Path -LiteralPath $_ })
if (Get-ScheduledTask 'Wavesor SWUpdater Core' -ErrorAction SilentlyContinue) { $rest += 'the task' }; if (-not $run.HasExited) { $rest += 'running' }
foreach ($p in @("$cu\Microsoft\Windows\CurrentVersion\Run", 'Wavesor SWUpdater'), @("$cu\RegisteredApplications", 'WaveBrowser.ABC')) { if ((Get-Item -LiteralPath "Registry::$($p[0])").GetValue($p[1])) { $rest += $p[1] } }
Check (-not $rest) "nothing of it is left $($rest -join '; ')"
Check ((Test-Path "$env:ProgramFiles\PC Cleaner\PCCleaner.exe") -and (Test-Path "Registry::$cu\Something Else")) 'left alone: PC Cleaner and the rest'
Check ((Invoke-Toolkit 'RMM-Cleanup.ps1' '-VerifyOnly -Tool ad-wavebrowser').Exit -eq 0) 'check: clean'
$t = Invoke-Toolkit 'RMM-Triage.ps1' '-IncludeBrowser -SkipFileSweep'; Check (-not @($t.Result.Tools | Where-Object { $_.Key -eq 'ad-wavebrowser' -and $_.Severity -in 'High', 'Medium' }).Count) 'a new scan does not list it any more'
Complete-Test
