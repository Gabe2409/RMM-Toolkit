#Requires -Version 5.1
<#
.SYNOPSIS
    Installs everyday software on a THROW-AWAY Windows machine and checks that the
    toolkit calls none of it a remote tool, and that a preview of removing every
    tool it knows would not touch a single thing.
.PARAMETER Packages
    Chocolatey package names, separated by commas. What can't be installed is skipped.
#>
param([Parameter(Mandatory)][string]$Packages)
. (Join-Path $PSScriptRoot 'PcState.ps1')

$ok = @()
foreach ($p in ($Packages -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $j = Start-Process choco.exe -ArgumentList "install $p -y --no-progress --ignore-checksums --limit-output --execution-timeout 240" -PassThru -WindowStyle Hidden
    [void]$j.Handle
    if (-not $j.WaitForExit(260000)) { & taskkill.exe /PID $j.Id /T /F *> $null; Write-Host "  $p took too long"; continue }
    Write-Host "  $p -> exit $($j.ExitCode), $([int]$clock.Elapsed.TotalSeconds) s"
    if ($j.ExitCode -in 0, 3010, 1641) { $ok += $p }
}
Write-Host "Installed $($ok.Count): $($ok -join ', ')"
Start-Sleep 10

# Browsers write their settings when they are used for the first time
$opened = @{}
if ($Packages -match 'chrome') {
    $places = @{ Chrome = 'Google\Chrome\Application\chrome.exe'; Edge = 'Microsoft\Edge\Application\msedge.exe'; Brave = 'BraveSoftware\Brave-Browser\Application\brave.exe'
                 Vivaldi = 'Vivaldi\Application\vivaldi.exe'; Opera = 'Opera\opera.exe'; Firefox = 'Mozilla Firefox\firefox.exe' }
    $exe = @{}
    foreach ($b in $places.Keys) { foreach ($at in $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA, "$env:LOCALAPPDATA\Programs") { if (-not $exe[$b] -and (Test-Path "$at\$($places[$b])")) { $exe[$b] = "$at\$($places[$b])" } } }
    foreach ($b in $exe.Keys) { $opened[$b] = (Split-Path $exe[$b] -Leaf); Start-Process $exe[$b] $(if ($b -eq 'Firefox') { 'about:blank' } else { '--no-first-run --no-default-browser-check about:blank' }) }
    Import-Module (Join-Path $root 'lib\RMMToolkit.Common.psm1'), (Join-Path $root 'lib\RMMToolkit.Browser.psm1') -DisableNameChecking
    $look = & (Get-Module RMMToolkit.Browser) { $script:Browsers }
    # A slow PC needs longer than others: wait until every one has written its settings, 4 minutes at most. One that never does fails below
    $settings = { param($b)
        $at = if ($b -eq 'Firefox') { 'AppData\Roaming\Mozilla\Firefox\Profiles\*\extensions.json' } else { @($look | Where-Object { $_[0] -eq $b })[0][1] }
        foreach ($n in $(if ($b -eq 'Firefox') { '' } else { '\Preferences', '\Default\Preferences' })) { Get-Item "$env:USERPROFILE\$at$n" -ErrorAction SilentlyContinue }
    }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalSeconds -lt 240 -and @($opened.Keys | Where-Object { -not (& $settings $_) })) { Start-Sleep 5 }
    Write-Host "Ready after $([int]$clock.Elapsed.TotalSeconds) s"; Start-Sleep ([Math]::Max(10, 40 - [int]$clock.Elapsed.TotalSeconds))
    # Chrome fetches its own extension in the background, some time after the start
    $folders = { Get-Item "$env:LOCALAPPDATA\*\*\User Data\Default\Extensions\*\*\manifest.json", "$env:LOCALAPPDATA\*\User Data\Default\Extensions\*\*\manifest.json", "$env:APPDATA\Opera Software\*\Default\Extensions\*\*\manifest.json" -ErrorAction SilentlyContinue | Where-Object { $_.Directory.Parent.Name -match '^[a-p]{32}$' } }
    for ($i = 0; $i -lt 24 -and -not (& $folders); $i++) { Start-Sleep 5 }
    $held = { @($opened.Keys | Where-Object { $b = $_; $at = @($look | Where-Object { $_[0] -eq $b })[0]; $at -and (Test-BrowserOpen (Join-Path $env:USERPROFILE $at[1])) } | Sort-Object) -join ', ' }
    $running = @($opened.Keys | Where-Object { $_ -ne 'Firefox' -and (Get-Process ($opened[$_] -replace '\.exe$') -ErrorAction SilentlyContinue) } | Sort-Object) -join ', '; $is = & $held
    Check ($is -eq $running) "notices which browsers are open ($is; running: $running)"
    foreach ($x in $opened.Values) { & taskkill.exe /IM $x *> $null }; Start-Sleep 8
    foreach ($x in $opened.Values) { & taskkill.exe /IM $x /F *> $null }; Start-Sleep 3
    Write-Host "Opened once: $($opened.Keys -join ', ')"
    # Does each one keep its settings where the toolkit looks?
    $is = & $held; Check (-not $is) "notices that they are closed ($is)"
    foreach ($b in $opened.Keys) {
        $f = @(& $settings $b)
        Check ($f.Count -gt 0) "$b keeps its settings where the toolkit looks ($(@($f | ForEach-Object { $_.FullName.Substring($env:USERPROFILE.Length) }) -join ', '))"
    }
    foreach ($b in 'Chrome', 'Edge', 'Brave', 'Vivaldi', 'Opera', 'Firefox') { if (-not $opened.Contains($b)) { Write-Host "  not opened: $b" } }
}
# Dropbox takes out its own updater 9 to 10 minutes after the installation, also when the toolkit is never started. Not during the test, please
if ($ok -contains 'dropbox') {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalMinutes -lt 12 -and (Get-Service dbupdate, dbupdatem -ErrorAction SilentlyContinue)) { Start-Sleep 10 }
    Write-Host "Waited $([int]$clock.Elapsed.TotalSeconds) s for Dropbox to finish"; Start-Sleep 20
}
$before = Get-PcState

$t = Invoke-Toolkit 'RMM-Triage.ps1' '-IncludeBrowser'
$t.Text | Where-Object { $_ -match 'Read in|Looked through|Done in|FullyQualifiedErrorId' } | ForEach-Object { Write-Host "  $_" }
$t.Result.Findings | Where-Object { $_.Severity -in 'High', 'Medium' } | ForEach-Object { Write-Host "  [$($_.Severity)] $($_.Category): $($_.Title) | $("$($_.Detail)".Substring(0, [Math]::Min(200, "$($_.Detail)".Length)))" }
Write-Host "  Low: $(@($t.Result.Findings | Where-Object Severity -eq 'Low').Count), Info: $(@($t.Result.Findings | Where-Object Severity -eq 'Info').Count)"
$t.Result.Findings | Where-Object { $_.Severity -eq 'Low' } | Select-Object -First 25 | ForEach-Object { Write-Host "  [Low] $($_.Category): $($_.Title)" }
Check (@($t.Result.Tools).Count -eq 0) "nothing is called a remote tool $(@($t.Result.Tools | ForEach-Object { "$($_.Name) ($($_.Items -join '; '))" }) -join ' / ')"
Check (@($t.Result.Instances).Count -eq 0) 'no ScreenConnect client'
Check (@($t.Result.Findings | Where-Object { $_.Title -match 'hides from the Windows' }).Count -eq 0) 'no service or scheduled task is called hidden'
$odd = @($t.Result.Findings | Where-Object { $_.Title -like 'Hidden start*' -or $_.Title -like 'Rules keep*' -or $_.Category -in 'Known attack', 'Device management' }); $odd | ForEach-Object { Write-Host "  [$($_.Severity)] $($_.Title) | $($_.Detail)" }
Check (@($odd | Where-Object { $_.Severity -in 'High', 'Medium' }).Count -eq 0) "no everyday program stands out in a hidden startup place ($($odd.Count) mentioned)"
foreach ($p in @(Get-ChildItem "$env:LOCALAPPDATA\*\Default\Login Data", "$env:APPDATA\*\Login Data" -Force -ErrorAction SilentlyContinue)) { Write-Host "  $($p.DirectoryName) holds: $(@(Get-ChildItem $p.DirectoryName -Force | ForEach-Object { "$($_.Name)$(if ($_.PSIsContainer) { '\' })" }) -join ', ')" }
Check (@($t.Result.Findings | Where-Object { $_.Severity -eq 'High' -and $_.Category -ne 'Defender' }).Count -eq 0) 'no High finding'
$ticked = @($t.Result.Findings | Where-Object { $_.Fix -and $_.Fix.On -and $_.Fix.Kind -ne 'Defender' })      # GitHub switches Defender off on its machines
Check ($ticked.Count -eq 0) "nothing is ticked for fixing $(@($ticked | ForEach-Object { $_.Title }) -join ' / ')"
$t.Result.Findings | Where-Object { $_.Fix } | ForEach-Object { Write-Host "  could be fixed: $($_.Title)" }
Check ($t.Errors -eq 0) 'no PowerShell errors'
if ($opened.Count) {
    $web = @(Import-Csv (Join-Path $t.Dir 'browser.csv') -ErrorAction SilentlyContinue)
    $web | ForEach-Object { Write-Host "  $($_.Browser) [$($_.Profile)] $($_.Kind): $($_.Name) | from $($_.From), added $($_.Added), active $($_.Active)" }
    # Left out on purpose: what a browser's own settings call a part of the browser (5, 10), and folders no profile knows, which nothing loads
    foreach ($b in $look) { foreach ($n in 'Secure Preferences', 'Preferences') {
        $f = "$env:USERPROFILE\$($b[1])\Default\$n"; if (-not (Test-Path $f)) { continue }
        $o = Get-Node (ConvertFrom-JsonText ([IO.File]::ReadAllText($f))) 'extensions'
        if ($o) { Write-Host "  $($b[0]) $n, extensions: $(@($o.Keys | ForEach-Object { "$_$(if ($o[$_] -is [Collections.IDictionary]) { "($(@($o[$_].Keys | Where-Object { $_ -match '^[a-p]{32}$' }).Count))" })" }) -join ', ')" }
    } }
    $on = @(& $folders); $known = @($web | ForEach-Object { "$($_.Browser) $($_.Id)" }); $missed = @()
    foreach ($m in $on) {
        $id = $m.Directory.Parent.Name; $prof = $m.Directory.Parent.Parent.Parent.FullName; $of = @($look | Where-Object { $prof -like "*\$($_[1])\*" })[0][0]
        if ($known -contains "$of $id") { continue }
        $loc = @(foreach ($n in 'Secure Preferences', 'Preferences') { if (Test-Path "$prof\$n") { $o = ConvertFrom-JsonText ([IO.File]::ReadAllText("$prof\$n")); foreach ($l in 'settings', 'opsettings') { Get-Node $o 'extensions' $l $id 'location' } } }) | Where-Object { $null -ne $_ } | Select-Object -First 1
        $what = "$of $id '$((Get-Content -Raw $m.FullName -Encoding UTF8 | ConvertFrom-Json).name)', $(if ($null -eq $loc) { 'in no settings' } else { "location $loc" })"
        Write-Host "  not listed: $what"; if ($null -ne $loc -and $loc -notin 5, 10) { $missed += $what }
    }
    if ($on) { Check (-not $missed) "every extension on the disk is listed, except parts of the browsers ($($on.Count) folders, listed: $(@($web | Where-Object Kind -eq 'extension').Count))$(if ($missed) { ", missed: $($missed -join '; ')" })" }
    else { Write-Host 'SKIP  no browser brought an extension along this time' }
    Check (@($web | Where-Object Kind -eq 'unreadable').Count -eq 0) 'every profile could be read'
    Check (@($t.Result.Findings | Where-Object { $_.Category -eq 'Browser' }).Count -eq 0) "nothing in a new browser stands out $(@($t.Result.Findings | Where-Object { $_.Category -eq 'Browser' } | ForEach-Object { $_.Title }) -join ' / ')"
}

# Every tool the toolkit can remove, previewed on a PC that has none of them
$keys = @((Get-Content -Raw (Join-Path $root 'config\rmm-signatures.json') | ConvertFrom-Json).vendors | Where-Object { $_.key -ne 'screenconnect' } | ForEach-Object { $_.key }) -join ','
$c = Invoke-Toolkit 'RMM-Cleanup.ps1' "-Tool $keys -WhatIf"
$steps = @($c.Text | Where-Object { $_ -match 'WHATIF' })
$steps | ForEach-Object { Write-Host "  $_" }
Check ($c.Exit -eq 0 -and $c.Errors -eq 0) "preview of all $(($keys -split ',').Count) tools works"
Check ($steps.Count -eq 0) 'preview would remove nothing at all'

# A real browser keeps what the fix wrote
$prefs = "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Preferences"
if ($opened['Chrome'] -and (Test-Path $prefs)) {
    $utf = New-Object Text.UTF8Encoding $false; $site = 'https://pop.example.test:443,*'
    $o = ConvertFrom-JsonText ([IO.File]::ReadAllText($prefs)); $at = $o
    foreach ($k in 'profile', 'content_settings', 'exceptions', 'notifications') {
        if (-not $at.ContainsKey($k)) { Write-Host "  Chrome's settings have no '$k' yet, only: $($at.Keys -join ', ')"; $at[$k] = @{} }
        $at = $at[$k]
    }
    $at[$site] = @{ last_modified = '13442693423014008'; setting = 1 }
    $js = New-Object Web.Script.Serialization.JavaScriptSerializer; $js.MaxJsonLength = [int]::MaxValue; $js.RecursionLimit = 1000
    [IO.File]::WriteAllText($prefs, $js.Serialize($o), $utf)
    $t = Invoke-Toolkit 'RMM-Triage.ps1' '-IncludeBrowser -SkipFileSweep'
    $f = @($t.Result.Findings | Where-Object { $_.Title -match 'Chrome lets this site send notifications: https://pop\.example\.test' })
    Check ($f.Count -eq 1 -and $f[0].Fix) 'Chrome: site with notifications found'
    if ($f) {
        $start = { Start-Process $exe['Chrome'] '--no-first-run --no-default-browser-check about:blank'; Start-Sleep 12 }
        $stop = { & taskkill.exe /IM chrome.exe *> $null; Start-Sleep 5; & taskkill.exe /IM chrome.exe /F *> $null; Start-Sleep 2 }
        & $start; $x = Invoke-Toolkit 'RMM-Fix.ps1' "-Id $($f[0].Fix.Id) -Force"; $x.Text | Where-Object { $_ -match 'Fix|ERROR' } | ForEach-Object { Write-Host "  $_" }
        Check ($x.Exit -eq 0 -and $x.Errors -eq 0 -and "$($x.Text)" -match 'Browser \| Chrome \| Closed') 'Chrome: closed, site blocked'
        & $start; & $stop
        $o = Get-Node (ConvertFrom-JsonText ([IO.File]::ReadAllText($prefs))) 'profile' 'content_settings' 'exceptions' 'notifications' $site 'setting'
        Check ($o -eq 2) "Chrome: still blocked after it ran again ($o)"
    }
}
# Opera keeps its extensions under a name of its own: is one from a folder found there?
if ($exe -and $exe['Opera']) {
    $dir = 'C:\Users\Public\rmmtk-ext'; [void](New-Item -ItemType Directory $dir -Force)
    '{"manifest_version":3,"name":"Rmmtk Helper","version":"1.0"}' | Set-Content "$dir\manifest.json" -Encoding ASCII
    Start-Process $exe['Opera'] "--no-first-run --no-default-browser-check --load-extension=$dir about:blank"; Start-Sleep 25
    & taskkill.exe /IM opera.exe *> $null; Start-Sleep 6; & taskkill.exe /IM opera.exe /F *> $null; Start-Sleep 2
    $has = @('Secure Preferences', 'Preferences' | Where-Object { $f = "$env:APPDATA\Opera Software\Opera Stable\Default\$_"; (Test-Path $f) -and [IO.File]::ReadAllText($f).Contains('rmmtk-ext') })
    if ($has) {
        $t = Invoke-Toolkit 'RMM-Triage.ps1' '-IncludeBrowser -SkipFileSweep'
        $f = @($t.Result.Findings | Where-Object { $_.Title -match '^Opera extension from outside the store: Rmmtk Helper' })
        Check ($f.Count -eq 1) "Opera: extension from a folder found (written in $($has -join ', '))"
    } else { Write-Host 'SKIP  Opera did not keep an extension loaded from a folder' }
    Remove-Item $dir -Recurse -Force
}
$s = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' '-AllInstances -WhatIf'
$s.Text | Where-Object { $_ -match 'WHATIF|FullyQ' } | ForEach-Object { Write-Host "  $_" }
Check (@($s.Text | Where-Object { $_ -match 'WHATIF' }).Count -eq 0) 'preview of ScreenConnect would remove nothing'
$lost = Compare-State (Get-PcState) $before
$lost | ForEach-Object { Write-Host "  LOST $_ $($script:owner[$_])" }
Check ($lost.Count -eq 0) 'nothing was changed'
Complete-Test
