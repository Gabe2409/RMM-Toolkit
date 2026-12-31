#Requires -Version 5.1
<#
.SYNOPSIS
    A real Firefox on a THROW-AWAY Windows machine gets another search engine, start
    page and pop-up sites through its own functions, is cleaned by the toolkit while
    it is open, and is asked afterwards what it uses now. Also a visit to a fake virus alert.
#>
. (Join-Path $PSScriptRoot 'PcState.ps1')
$js = Join-Path $PSScriptRoot 'firefox.js'; $exe = "$env:ProgramFiles\Mozilla Firefox\firefox.exe"
$prof = "$env:APPDATA\Mozilla\Firefox\Profiles\test01.default-release"
Get-Process firefox -ErrorAction SilentlyContinue | Stop-Process -Force; Remove-Item $prof, $outRoot -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $prof -Force | Out-Null
foreach ($m in 'Common', 'Settings', 'Browser') { Import-Module (Join-Path $root "lib\RMMToolkit.$m.psm1") -DisableNameChecking }
$ask = { param($What) $t = "$(& node $js $exe $prof $What)"; Write-Host "  $t"; for ($i = 0; $i -lt 30 -and (Test-BrowserOpen $prof); $i++) { Start-Sleep -Milliseconds 500 }; try { $t | ConvertFrom-Json } catch { } }
$show = { param($t) $f = @($t.Result.Findings | Where-Object { $_.Category -in 'Browser', 'Not checked' }); $f | ForEach-Object { Write-Host "  $($_.Severity) $(if ($_.Fix -and $_.Fix.On) { '[x]' } elseif ($_.Fix) { '[ ]' } else { '   ' }) $($_.Title) | $($_.Detail)" }; $f }

# An update in the middle of the test would restart Firefox while it is being asked
Remove-Item "$env:ProgramFiles\Mozilla Firefox\updater.exe" -Force -ErrorAction SilentlyContinue

# ---- Hijack
[void](& $ask 'set'); $b = & $ask 'show'
Check ($b.engine -eq 'Quick Search' -and $b.home -match 'quick-search' -and $b.pop1 -eq 1 -and $b.kept) 'hijacked: search, start page and pop-up sites, still so after a restart of Firefox'
# An extension that takes over the search. Firefox takes only signed ones, so its files are put there.
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$xpi = "$prof\extensions\quick@example.test.xpi"; New-Item -ItemType Directory "$prof\extensions" -Force | Out-Null
$zip = [IO.Compression.ZipFile]::Open($xpi, 'Create'); $w = New-Object IO.StreamWriter $zip.CreateEntry('manifest.json').Open()
$w.Write('{"name":"Quick Helper","chrome_settings_overrides":{"search_provider":{"name":"x","search_url":"https://quick-search.example.test/?q={searchTerms}"}}}'); $w.Dispose(); $zip.Dispose(); [IO.File]::Copy($xpi, "$env:TEMP\quick.xpi", $true)
[IO.File]::WriteAllText("$prof\extensions.json", (ConvertTo-Json -Depth 5 @{ schemaVersion = 37; addons = @(@{ id = 'quick@example.test'; type = 'extension'; location = 'app-profile'; active = $true; signedState = 2; path = $xpi; defaultLocale = @{ name = 'Quick Helper' }; installDate = 1760000000000 }) }))
[IO.File]::AppendAllText("$prof\user.js", "user_pref(`"browser.startup.homepage`", `"http://quick-search.example.test/home`");`n")

# ---- Scan, clean while it is open
Start-Process $exe -ArgumentList '-profile', "`"$prof`"", '-no-remote', 'about:blank'
for ($i = 0; $i -lt 60 -and -not (Test-BrowserOpen $prof); $i++) { Start-Sleep -Milliseconds 500 }; Start-Sleep 8; Check (Test-BrowserOpen $prof) 'Firefox is open'
if (-not (Select-String -LiteralPath "$prof\extensions.json" -Pattern 'quick@example' -Quiet)) { Write-Host '  Firefox threw the unsigned extension out of its list' }
$t = Invoke-Toolkit 'RMM-Triage.ps1' '-IncludeBrowser -SkipFileSweep'; $f = @(& $show $t); $on = @($f | Where-Object { $_.Fix -and $_.Fix.On })
foreach ($x in 'searches with Quick Search \(quick-search\.example\.test\)', 'opens at start: quick-search\.example\.test', 'notifications: https://pop1', 'notifications: https://pop2', 'lets every site ask') { Check (@($on | Where-Object { $_.Title -match $x }).Count -eq 1) "found and ticked: $x" }
Check (-not @($f | Where-Object { $_.Category -eq 'Not checked' -and $_.Severity -ne 'Info' }).Count) 'everything could be read while it is open'
Check (@($on | Where-Object { $_.Title -match 'mail\.google' }).Count -eq 0) 'the mail stays'
$a = @($t.Result.Timeline | Where-Object { $_.Source -eq 'Fake virus alert' }); $a | ForEach-Object { Write-Host "  $($_.Time) $($_.Message)" }
Check ($a.Count -eq 1 -and $a[0].Message -match '^Microsoft Virus Alert \(werrx01\.web\.core\.windows\.net, in Firefox\)$' -and "$($t.Result.Story)" -match 'fake virus alert') 'the fake virus alert is part of what happened'
Check (-not @(Get-ChildItem $outRoot -Recurse -File | Where-Object { $_.Length -lt 20MB -and (Select-String -LiteralPath $_.FullName -Pattern 'My diary|private\.example' -Quiet) }).Count) 'nothing else of the history is written down'
$x = Invoke-Toolkit 'RMM-Fix.ps1' "-Id $(@($on | ForEach-Object { $_.Fix.Id }) -join ',') -Force"; $x.Text | Where-Object { $_ -match '\[(ERROR|WARN|ACTION) *\]' } | ForEach-Object { Write-Host "  $_" }
Check ($x.Exit -eq 0 -and "$($x.Text)" -match 'Browser \| Firefox.*Closed' -and -not (Get-Process firefox -ErrorAction SilentlyContinue)) 'cleaned, Firefox was closed for it'

# ---- What does Firefox say?
$c = & $ask 'show'; $c = & $ask 'show'
Check ($c.engine -and $c.engine -ne 'Quick Search' -and $c.engines -gt 1) "Firefox: its own search engine ($($c.engine)), also the second time"
Check ($c.home -notmatch 'quick-search') "Firefox: its own start page ($($c.home))"
Check ($c.pop1 -eq 2 -and $c.quiet -eq 2 -and $c.mail -eq 1) 'Firefox: pop-up sites blocked, no site can ask, the mail still may'
Check ($c.kept -and $c.camera -eq 1) 'Firefox: bookmark and other permissions are still there'
$t = Invoke-Toolkit 'RMM-Triage.ps1' '-IncludeBrowser -SkipFileSweep'; Check (-not @(& $show $t | Where-Object { $_.Fix -and $_.Fix.On }).Count) 'a new scan finds nothing to remove'

# ---- Undo, and the extension with Firefox out of the way (it forgets unsigned ones when it starts)
$ids = @($on | Where-Object { $_.Title -match 'pop1|every site' } | ForEach-Object { $_.Fix.Id }) -join ','
$u = Invoke-Toolkit 'RMM-Fix.ps1' "-Undo -Id $ids -Force"; $u.Text | Where-Object { $_ -match '\] Undo \|' } | ForEach-Object { Write-Host "  $_" }; $c = & $ask 'show'; Check ($u.Exit -eq 0 -and $c.pop1 -eq 1 -and $c.quiet -eq 0) 'undo: the site may send again, sites can ask again'
if (-not (Test-Path $xpi)) { Write-Host '  Firefox deleted the file of the extension; put back'; [IO.File]::Copy("$env:TEMP\quick.xpi", $xpi) }
[IO.File]::WriteAllText("$prof\extensions.json", (ConvertTo-Json -Depth 5 @{ addons = @(@{ id = 'quick@example.test'; type = 'extension'; location = 'app-profile'; active = $true; signedState = 2; path = $xpi; defaultLocale = @{ name = 'Quick Helper' } }) }))
$e = @(Get-FirefoxItems $prof | Where-Object { $_.Kind -eq 'extension' })[0]; $t = Invoke-Toolkit 'RMM-Triage.ps1' '-IncludeBrowser -SkipFileSweep'; $h = @(& $show $t | Where-Object { $_.Title -match 'sends every search to quick-search\.example\.test: Quick Helper' })[0]
Check ($e -and $h -and $h.Fix -and $h.Fix.On) 'an extension that takes over the search: found and ticked'
if ($h) { $x = Invoke-Toolkit 'RMM-Fix.ps1' "-Id $($h.Fix.Id) -Force"; Check ($x.Exit -eq 0 -and -not (Test-Path $xpi)) 'the extension is gone' }
$c = & $ask 'show'; Check ($c.engine -and $c.engine -ne 'x') 'Firefox starts without it'
Remove-Item $prof -Recurse -Force -ErrorAction SilentlyContinue
Complete-Test
