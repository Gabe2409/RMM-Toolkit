#Requires -Version 5.1
<#
.SYNOPSIS
    A real Chrome or Edge on a THROW-AWAY Windows machine is hijacked the way adware
    does it (search engine, start page, extension, pop-up sites), cleaned by the toolkit while it
    is open, and asked afterwards what it uses now.
#>
param([ValidateSet('Chrome', 'Edge')][string]$Only = 'Chrome')
. (Join-Path $PSScriptRoot 'PcState.ps1')
$js = Join-Path $PSScriptRoot 'browser.js'; $fake = 'http://quick-search.example.test/'
if ($Only -eq 'Chrome') { $exe = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"; $maker = 'Google\Chrome'; $ext = 'ddkjiahejlhfcafbddmgiahcphecmpfh'; $good = 'eimadpbcbfnmbkopoojfekhnkhdbieeh'; $store = 'https://clients2.google.com/service/update2/crx' }
else { $exe = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"; $maker = 'Microsoft\Edge'; $ext = 'odfafepnkmbhccpbejgmiehpchacaeak'; $good = 'ifoakfbpdcdoeenechcleahebpibofpc'; $store = 'https://edge.microsoft.com/extensionwebstorebase/v1/crx' }
$proc = [IO.Path]::GetFileNameWithoutExtension($exe)
$real = "$env:LOCALAPPDATA\$maker\User Data"; $lab = "C:\rmmtk-lab\$Only"; $prefs = "$real\Default\Preferences"
Get-Process $proc -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep 2
if (Test-Path $lab) { [IO.Directory]::Delete($lab) }; Remove-Item $real, $outRoot -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $real, (Split-Path $lab) -Force | Out-Null
# The browser refuses to be driven in its usual folder, so it gets there by another name
New-Item -ItemType Junction $lab -Target $real | Out-Null
$ask = { param([string[]]$What, $Stay = 0) $env:STAY = "$Stay"; $t = "$(& node $js $exe $lab @What)"; Write-Host "  $t"; for ($i = 0; $i -lt 20 -and (Get-Process $proc -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }; Get-Process $proc -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep 1; if ($t -match '^\{') { $t | ConvertFrom-Json } }
$show = { param($t, $cat = 'Browser') $f = @($t.Result.Findings | Where-Object { $_.Category -eq $cat }); $f | ForEach-Object { Write-Host "  $($_.Severity) $(if ($_.Fix -and $_.Fix.On) { '[x]' } elseif ($_.Fix) { '[ ]' } else { '   ' }) $($_.Title)" }; $f }

# ---- Hijack
$order = "HKLM:\SOFTWARE\WOW6432Node\$maker\Extensions\$ext"
foreach ($k in $order, ($order -replace $ext, $good)) { New-Item $k -Force | Set-ItemProperty -Name update_url -Value $store }
$list = Join-Path $root 'config\bad-extensions.txt'; $listBefore = [IO.File]::ReadAllBytes($list); [IO.File]::AppendAllText($list, "$ext`n")
$a = & $ask 'set', $fake, "$ext,$good" 45
$b = & $ask 'show', $fake, "$ext,$good"
Check ($b.extensions -match $ext -and $b.extensions -match $good -and "$($b.startTabs)" -match 'quick-search' -and ($Only -eq 'Edge' -or ($b.engine -eq 'Quick Search' -and $b.newtab -match 'third-party'))) 'hijacked: start page, a bad and a good extension, and in Chrome the search and the new tab'
$ed = [IO.File]::ReadAllText($prefs); Import-Module (Join-Path $root 'lib\RMMToolkit.Common.psm1'), (Join-Path $root 'lib\RMMToolkit.Settings.psm1'), (Join-Path $root 'lib\RMMToolkit.Browser.psm1') -DisableNameChecking
foreach ($s in 'https://pop1.example.test:443,*', 'https://pop2.example.test:443,*', 'https://mail.google.com:443,*') { $ed = Edit-JsonMember $ed 'profile', 'content_settings', 'exceptions', 'notifications', $s -To '{"last_modified":"13442693423014008","setting":1}' -Add }
[IO.File]::WriteAllText($prefs, $ed, (New-Object Text.UTF8Encoding $false))
if (-not (Test-Path "$real\Default\Bookmarks")) { [IO.File]::WriteAllText("$real\Default\Bookmarks", '{"roots":{"bookmark_bar":{"children":[{"id":"5","name":"Kept","type":"url","url":"https://kept.example.test/"}],"id":"1","name":"Bookmarks bar","type":"folder"},"other":{"children":[],"id":"2","name":"Other","type":"folder"},"synced":{"children":[],"id":"3","name":"Mobile","type":"folder"}},"version":1}') }

# A visit to a fake virus alert, and one that is nobody's business
$now = [long]([datetime]::UtcNow.ToFileTimeUtc() / 10)
foreach ($v in @(901, 'https://werrx01.web.core.windows.net/index.html?ph0n=1-888-555-0100', 'Microsoft Virus Alert'), @(902, 'https://private.example.test/diary', 'My diary')) {
    [void](Invoke-Sqlite "$real\Default\History" "INSERT INTO urls (id, url, title, visit_count, typed_count, last_visit_time, hidden) VALUES ($($v[0]), ?, ?, 1, 0, $now, 0)" $v[1], $v[2] -Write)
    [void](Invoke-Sqlite "$real\Default\History" "INSERT INTO visits (id, url, visit_time, from_visit, transition, segment_id, visit_duration) VALUES ($($v[0]), $($v[0]), $now, 0, 805306368, 0, 0)" -Write)
}

# ---- Scan, clean while it is open
# With the same folder name as before: under another one the browser has another key and throws out all protected settings
Start-Process $exe -ArgumentList "--user-data-dir=$lab", '--no-first-run', '--no-default-browser-check', 'about:blank'
for ($i = 0; $i -lt 60 -and -not (Test-BrowserOpen $real); $i++) { Start-Sleep -Milliseconds 500 }; Start-Sleep 5
Check (Test-BrowserOpen $real) "$Only is open"
$t = Invoke-Toolkit 'RMM-Triage.ps1' '-IncludeBrowser -SkipFileSweep'
$resets = { @(foreach ($n in 'Secure Preferences', 'Preferences') { $o = ConvertFrom-JsonText (Read-SharedText "$real\Default\$n"); Get-Node $o 'prefs' 'tracked_preferences_reset' }) }; $reset = @(& $resets)
foreach ($n in 'Secure Preferences', 'Preferences') { $o = ConvertFrom-JsonText (Read-SharedText "$real\Default\$n"); Write-Host "  $n while open: start $(Get-Node $o 'session' 'restore_on_startup') $(Get-Node $o 'session' 'startup_urls'), home $(Get-Node $o 'homepage') $(Get-Node $o 'homepage_is_newtabpage'), search $(Get-Node $o 'default_search_provider_data' 'template_url_data' 'url'), reset $(Get-Node $o 'prefs' 'preference_reset_time'), extension $([bool](Get-Node $o 'extensions' 'settings' $ext))" }
$story = @($t.Result.Timeline | Where-Object { $_.Source -eq 'Fake virus alert' }); Check ($story.Count -eq 1 -and $story[0].Message -match "werrx01.*in $Only") "the fake virus alert is part of what happened: $(@($story)[0].Message)"
$f = @(& $show $t); $on = @($f | Where-Object { $_.Fix -and $_.Fix.On })
foreach ($x in @(if ($Only -eq 'Chrome') { 'searches with Quick Search \(quick-search\.example\.test\)' }) + 'opens at start: quick-search\.example\.test', 'has the start page quick-search\.example\.test', 'extension known to be malicious', 'notifications: https://pop1', 'notifications: https://pop2', 'lets every site ask') {
    # Without the search as proof, a page is only a question
    $must = -not ($Only -eq 'Edge' -and $x -match 'quick-search'); Check (@($(if ($must) { $on } else { $f }) | Where-Object { $_.Title -match $x }).Count -eq 1) "found$(if ($must) { ' and ticked' }): $x"
}
Check (@($on | Where-Object { $_.Title -match 'mail\.google' }).Count -eq 0) 'the mail stays'
$ids = @($f | Where-Object { $_.Fix -and ($_.Fix.On -or $_.Title -match 'quick-search') } | ForEach-Object { $_.Fix.Id })
$x = Invoke-Toolkit 'RMM-Fix.ps1' "-Id $($ids -join ',') -Force"; $x.Text | Where-Object { $_ -match '\[(ERROR|WARN|ACTION) *\]' } | ForEach-Object { Write-Host "  $_" }
Check ($x.Exit -eq 0 -and "$($x.Text)" -match "Browser \| .*Closed" -and -not (Get-Process $proc -ErrorAction SilentlyContinue)) "cleaned, $Only was closed for it"
Check (-not (Test-Path $order)) 'the order to install the extension again is gone'
$v = Invoke-Toolkit 'RMM-Fix.ps1' "-VerifyOnly -Id $($ids -join ',')"; Check ($v.Exit -eq 0) 'check: all of it is gone'

# ---- What does the browser say?
$c = & $ask 'show', $fake, "$ext,$good" 25; $c = & $ask 'show', $fake, "$ext,$good"
Check ("$($c.startTabs)$($c.newtab)$($c.prefs.homepage)" -notmatch 'quick-search|third-party' -and $c.newtab) 'the browser: its own new tab and start page, also the second time'
Check ($c -and $c.extensions -notmatch $ext) 'the browser: the bad extension is gone and does not come back'
Check ($c.extensions -match $good) 'the browser: the good one is still there'
# An extension that is gone is a change to the browser: it notes that one, and must not touch the others
$new = @(& $resets | Where-Object { $_ -and $reset -notcontains $_ -and $_ -notmatch "$ext$" }); Check (-not $new.Count) "the browser: did not throw out other settings $new"
if ($Only -eq 'Chrome') {
    Check ($c.engine -eq 'Google') 'the browser: its own search engine'
    Check ($c.notify -eq 'block') 'the browser: no site can ask for notifications'
    Check ($c.passwords -eq 'pat') 'the browser: saved password is still there'
}
$t = Invoke-Toolkit 'RMM-Triage.ps1' '-IncludeBrowser -SkipFileSweep'; Check (-not @(& $show $t | Where-Object { $_.Fix -and $_.Fix.On }).Count) 'a new scan finds nothing to remove'

# ---- The last resort
$last = @(& $show $t 'Last resort' | Where-Object { $_.Title -like "$Only *" }); Check ($last.Count -eq 1 -and $last[0].Fix -and -not $last[0].Fix.On) 'fresh profile is offered, never ticked'
[IO.File]::WriteAllText("$real\Default\old-one.txt", 'x')
$x = Invoke-Toolkit 'RMM-Fix.ps1' "-Id $($last[0].Fix.Id) -Force"; $x.Text | Where-Object { $_ -match '\[(ERROR|WARN|ACTION) *\]' } | ForEach-Object { Write-Host "  $_" }
Check ($x.Exit -eq 0 -and -not (Test-Path "$real\Default\old-one.txt") -and @(Get-ChildItem $real -Directory -Filter 'Old Default *').Count -eq 1) 'fresh profile: made, the old one is kept'
$c = & $ask 'show', $fake, "$ext,$good"
Check ([IO.File]::ReadAllText("$real\Default\Bookmarks") -match 'kept\.example\.test' -and ($Only -eq 'Edge' -or $c.passwords -eq 'pat')) 'fresh profile: bookmarks and saved passwords are there'
$u = Invoke-Toolkit 'RMM-Fix.ps1' "-Undo -Id $($last[0].Fix.Id) -Force"; Check ($u.Exit -eq 0 -and (Test-Path "$real\Default\old-one.txt")) 'undo: the old profile is back'
[IO.File]::WriteAllBytes($list, $listBefore)
Complete-Test
