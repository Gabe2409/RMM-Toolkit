#Requires -Version 5.1
<#
.SYNOPSIS
    Installs one REAL remote tool on a THROW-AWAY Windows machine, lets the toolkit
    find and remove it, and compares the PC with how it was before the install.

    The comparison doesn't use the toolkit's own signatures, so it shows what they miss.

.PARAMETER Source
    Where to get it, tried in order: 'choco:<id>' or 'winget:<id>', separated by |
    Or an installer of your own: 'file:C:\path\client.msi' (an .exe gets /S)
.PARAMETER Key
    The tool's key in config\rmm-signatures.json. screenconnect uses ScreenConnect-Cleanup.ps1
.PARAMETER BreakInstaller
    Deletes Windows Installer's cached setup file first, so the normal uninstall is bound to fail
#>
param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Key, [switch]$BreakInstaller)
. (Join-Path $PSScriptRoot 'PcState.ps1')

# ---------------------------------------------------------------------------
$clean = Get-PcState
$worked = ''
# The second time from the same place as the first, and not for ever: a refused installer may wait for a click
function Invoke-Limited([string]$File, [string]$Arguments) {
    $o = Join-Path $env:TEMP 'rmmtk-again.txt'; $p = Start-Process $File -ArgumentList $Arguments -PassThru -NoNewWindow -RedirectStandardOutput $o; $null = $p.Handle
    if ($p.WaitForExit(100000)) { $code = $p.ExitCode } else { & taskkill.exe /PID $p.Id /T /F *> $null; $code = -1; Write-Host '  still waiting after 100 s, ended' }
    Get-Content $o -ErrorAction SilentlyContinue | Where-Object { $_ -match '\w' } | Select-Object -Last 6 | ForEach-Object { Write-Host "  $_" }; $global:LASTEXITCODE = $code
}
function Install-Tool([string]$Again = '') {
  foreach ($s in $(if ($Again) { $worked } else { $Source -split '\|' })) {
    $how, $id = $s -split ':', 2
    Write-Host "Installing $s"
    if ($how -eq 'file') {
        $x = if ($id -like '*.msi') { Start-Process msiexec.exe -ArgumentList "/i `"$id`" /qn /norestart" -Wait -PassThru } else { Start-Process $id -ArgumentList '/S' -Wait -PassThru }
        $global:LASTEXITCODE = $x.ExitCode
    }
    elseif ($Again) { if ($how -eq 'choco') { Invoke-Limited 'choco.exe' "install $id --force -y --no-progress --ignore-checksums --limit-output" } else { Invoke-Limited 'winget.exe' "install --id $id -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity" } }
    elseif ($how -eq 'choco') { & choco.exe install $id -y --no-progress --ignore-checksums --limit-output 2>&1 | Select-Object -Last 6 | ForEach-Object { Write-Host "  $_" } }
    else { & winget.exe install --id $id -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity 2>&1 | Select-Object -Last 6 | ForEach-Object { Write-Host "  $_" } }
    if ($LASTEXITCODE -in 0, 3010, 1641) { $script:worked = $s; return $true }
    Write-Host "  exit $LASTEXITCODE"
  }
  return $false
}
$installed = Install-Tool
if (-not $installed) {
    $word = ($Source -split '[:.|]')[2]
    Write-Host "--- Not installed. What the stores offer for '$word' / '$Key' ---"
    foreach ($w in $word, $Key) { & winget.exe search $w --accept-source-agreements --disable-interactivity 2>&1 | Select-Object -Last 12 | ForEach-Object { Write-Host "  $_" }; & choco.exe search $w --limit-output 2>&1 | Select-Object -First 12 | ForEach-Object { Write-Host "  $_" } }
}
Start-Sleep 12
$with = Get-PcState
$added = Compare-State $clean $with
Write-Host "`n--- What the install added ($($added.Count)) ---"
$added | Select-Object -First 120 | ForEach-Object { Write-Host "  + $_" }
if (-not $installed -and $added.Count -lt 3) { Write-Host "SKIP  $Source could not be installed here"; exit 0 }

foreach ($u in ($added | Where-Object { $_ -match '^(FOLDER)\s+(.+)$' } | ForEach-Object { $Matches[2] })) { Write-Host "  in ${u}: $((Get-ChildItem -LiteralPath $u -Force -ErrorAction SilentlyContinue | Select-Object -First 12 | ForEach-Object { $_.Name }) -join ', ')" }
foreach ($u in ($added | Where-Object { $_ -match '^(REGKEY )\s*(.+)$' } | ForEach-Object { $Matches[2] })) { $k = Get-Item -LiteralPath "Registry::$u" -ErrorAction SilentlyContinue; if ($k) { Write-Host "  in ${u}: keys $($k.GetSubKeyNames() -join ', ') | values $($k.GetValueNames() -join ', ')" } }
if ($BreakInstaller) {
    foreach ($p in (Get-ChildItem 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products')) {
        $i = Get-ItemProperty -LiteralPath "Registry::$($p.Name)\InstallProperties" -ErrorAction SilentlyContinue
        if ($i -and @($added | Where-Object { $_ -match "Installer\\Products\\$($p.PSChildName)$" }).Count) { Write-Host "Breaking the uninstall of $($i.DisplayName): deleting $($i.LocalPackage)"; Remove-Item -LiteralPath $i.LocalPackage -Force }
    }
    Remove-Item "$env:TEMP\chocolatey", "$env:TEMP\WinGet", "$env:ProgramData\chocolatey\lib\*\tools\*.msi" -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host "`n--- What its files say about themselves ---"
foreach ($d in ($added | Where-Object { $_ -match '^FOLDER\s+(.+)$' } | ForEach-Object { $Matches[1] } | Select-Object -Unique -First 6)) {
    Get-ChildItem -LiteralPath $d -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -eq '.exe' } | Select-Object -First 25 | ForEach-Object {
        $sig = Get-AuthenticodeSignature -LiteralPath $_.FullName; $cn = if ($sig.SignerCertificate) { ($sig.SignerCertificate.Subject -split ', ')[0] }
        Write-Host "  $($_.FullName) | $($sig.Status) $cn | product '$($_.VersionInfo.ProductName)' | $($_.VersionInfo.FileDescription)" }
}
foreach ($u in ($added | Where-Object { $_ -match '^UNINST\s+(.+)$' } | ForEach-Object { $Matches[1] })) { $k = Get-Item -LiteralPath "Registry::$u"; Write-Host "  UNINSTALL '$($k.GetValue('DisplayName'))' by '$($k.GetValue('Publisher'))': $($k.GetValue('UninstallString')) | quiet: $($k.GetValue('QuietUninstallString'))" }
foreach ($n in ($added | Where-Object { $_ -match '^(SERVICE|DRIVER)\s+(.+)$' } | ForEach-Object { $Matches[2] })) { $k = Get-Item -LiteralPath "Registry::HKLM\SYSTEM\CurrentControlSet\Services\$n"; Write-Host "  SERVICE $n '$($k.GetValue('DisplayName'))': $($k.GetValue('ImagePath'))" }

# ---------------------------------------------------------------------------
$t = Invoke-Toolkit 'RMM-Triage.ps1' '-SkipFileSweep'
$t.Text | Where-Object { $_ -match 'Remote tool|ScreenConnect|Read in|!!|FullyQualifiedErrorId' } | Select-Object -First 25 | ForEach-Object { Write-Host "  $_" }
$row = if ($Key -eq 'screenconnect') { $t.Result.Instances | Select-Object -First 1 | ForEach-Object { [pscustomobject]@{ Key = $Key; Severity = ''; Name = "ScreenConnect client $($_.Id)"; Why = ''; Signer = ''; Controller = $_.CallbackHost; Items = @() } } } else { $t.Result.Tools | Where-Object { $_.Key -eq $Key } }
$script, $pick = if ($Key -eq 'screenconnect') { 'ScreenConnect-Cleanup.ps1', '-AllInstances' } else { 'RMM-Cleanup.ps1', "-Tool $Key" }
Check ([bool]$row) "scan: finds it"
if ($row) { Write-Host "  [$($row.Severity)] $($row.Name): $($row.Why) | signer '$($row.Signer)' | controller '$($row.Controller)'"; $row.Items | ForEach-Object { Write-Host "    $_" } }
$others = @($t.Result.Tools | Where-Object { $_.Key -ne $Key } | ForEach-Object { "$($_.Name) ($($_.Items -join '; '))" })
Check ($others.Count -eq 0) "scan: reports nothing else as a remote tool $($others -join ' / ')"
Check ($t.Errors -eq 0) 'scan: no PowerShell errors'

$p = Invoke-Toolkit $script "$pick -WhatIf"
$p.Text | Where-Object { $_ -match 'WHATIF|not run' } | ForEach-Object { Write-Host "  $_" }
Check ($p.Exit -eq 0 -and $p.Errors -eq 0) 'preview: works'
Check ((Compare-State (Get-PcState) $with).Count -eq 0) 'preview: changed nothing'

$c = Invoke-Toolkit $script "$pick -Force"
$c.Text | Where-Object { $_ -match ' \| |REMAINING|AT THE RESTART|FullyQualified|^At |Exception' } | ForEach-Object { Write-Host "  $_" }
Check ($c.Exit -eq 0) "removal: nothing left by its own check (exit $($c.Exit))"
Check ($c.Errors -eq 0) 'removal: no PowerShell errors'
$waits = Compare-WithBefore $clean
$v = Invoke-Toolkit $script '-VerifyOnly'
$v.Text | Where-Object { $_ -match 'REMAINING' } | ForEach-Object { Write-Host "  $_" }
Check ($v.Exit -eq 0 -or $waits.Count) "verify: clean (exit $($v.Exit))"

# ---------------------------------------------------------------------------
# The next call: the tool is blocked now, and somebody installs it once more
$b = @($t.Result.Blockable | Where-Object { $_ -and $_.Key -eq $Key })[0]
Check ([bool]$b) 'block: can be blocked'
if ($b -and -not $BreakInstaller) {
    $b.Rules | ForEach-Object { Write-Host "  $($_.Kind) '$($_.Name)' $($_.Tbs)" }
    Import-Module (Join-Path $root 'lib\RMMToolkit.Common.psm1') -DisableNameChecking
    $id = Get-FixId 'Block' $Key
    $x = Invoke-Toolkit 'RMM-Fix.ps1' "-Id $id -Force"; $x.Text | Where-Object { $_ -match '\[Fix\]|Check:|FullyQualified' } | ForEach-Object { Write-Host "  $_" }
    Check ($x.Exit -eq 0 -and $x.Errors -eq 0 -and $x.Text -match '\[Fix\].*Done') 'block: put in place'
    $quiet = Get-PcState; $from = Get-Date
    Write-Host "  installed again: $(Install-Tool 'again')"
    Start-Sleep 12
    $new = Compare-State $quiet (Get-PcState); Write-Host "  the new install left $($new.Count) things"
    $dirs = @($added | Where-Object { $_ -match '^FOLDER\s+(.+)$' } | ForEach-Object { $Matches[1] })
    $alive = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $p = $_.Path; $p -and @($dirs | Where-Object { $p -like "$_\*" }).Count } | ForEach-Object { $_.Path })
    Check ($alive.Count -eq 0) "block: nothing of it runs $($alive -join ', ')"
    $names = @($added | Where-Object { $_ -match '^SERVICE\s+(.+)$' } | ForEach-Object { $Matches[1] })
    foreach ($s in @(Get-Service -Name $names -ErrorAction SilentlyContinue)) { if ($s.Status -ne 'Running') { Start-Service $s.Name -ErrorAction SilentlyContinue }; $s.Refresh(); Check ($s.Status -ne 'Running') "block: its service can't start: $($s.Name)" }
    foreach ($f in @($dirs | ForEach-Object { Get-ChildItem -LiteralPath $_ -Recurse -File -Filter *.exe -ErrorAction SilentlyContinue } | Where-Object { $_.Name -notmatch '^unins' } | Select-Object -First 25)) {      # an uninstaller would wait for a click and hold its files
        $i = New-Object Diagnostics.ProcessStartInfo $f.FullName; $i.UseShellExecute = $false
        try { $q = [Diagnostics.Process]::Start($i); Write-Host "  RUNS    $($f.FullName) '$($f.VersionInfo.ProductName)' '$($f.VersionInfo.OriginalFilename)'"; if (-not $q.WaitForExit(1500)) { $q.Kill() } } catch { Write-Host "  refused $($f.FullName): $(("$($_.Exception.InnerException.Message)" -split '\.')[0])" }
    }
    foreach ($l in 'Microsoft-Windows-AppLocker/MSI and Script', 'Microsoft-Windows-CodeIntegrity/Operational', 'Application') {
        Get-WinEvent -FilterHashtable @{ LogName = $l; StartTime = $from } -ErrorAction SilentlyContinue | Where-Object { $l -ne 'Application' -or $_.ProviderName -eq 'MsiInstaller' } | Select-Object -First 8 | ForEach-Object { Write-Host "  EVENT $l $($_.Id): $($_.ToXml() -replace '(?s)^.*?<(EventData|UserData)', '<$1')" }
    }
    $t = Invoke-Toolkit 'RMM-Triage.ps1' '-SkipFileSweep'
    $t.Result.Findings | Where-Object { $_.Category -in 'Keep out', 'Blocked start', 'Remote tool', 'Program rules', 'Not checked' } | ForEach-Object { Write-Host "  [$($_.Severity)] $($_.Category): $($_.Title) | $($_.Detail)" }
    Check (@($t.Result.Findings | Where-Object { $_.Category -eq 'Keep out' -and $_.Title -match 'is blocked' }).Count -eq 1 -and $t.Errors -eq 0) 'block: the scan says it is blocked'
    if (@($t.Result.Tools | Where-Object { $_.Key -eq $Key }).Count) {
        # Its own uninstaller may be refused as well, the removal has to cope
        $c = Invoke-Toolkit $script "$pick -Force"; $c.Text | Where-Object { $_ -match ' \| |REMAINING|AT THE RESTART|FullyQualified|^At |Exception' } | ForEach-Object { Write-Host "  $_" }
        Check ($c.Exit -eq 0 -and $c.Errors -eq 0) "block: the half install is removed (exit $($c.Exit))"
        $null = Compare-WithBefore $clean
    }
    $x = Invoke-Toolkit 'RMM-Fix.ps1' "-Undo -Id $id -Force"
    Check ($x.Exit -eq 0 -and $x.Errors -eq 0) 'block: undone'
    Import-Module (Join-Path $root 'lib\RMMToolkit.Block.psm1') -DisableNameChecking
    $s = Get-BlockState; Check (-not $s.There -and -not $s.Tools.Count) 'block: nothing of it stays on the PC'
}
Complete-Test
