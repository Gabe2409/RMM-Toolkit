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
$installed = $false
foreach ($s in ($Source -split '\|')) {
    $how, $id = $s -split ':', 2
    Write-Host "Installing $s"
    if ($how -eq 'file') {
        $x = if ($id -like '*.msi') { Start-Process msiexec.exe -ArgumentList "/i `"$id`" /qn /norestart" -Wait -PassThru } else { Start-Process $id -ArgumentList '/S' -Wait -PassThru }
        $global:LASTEXITCODE = $x.ExitCode
    }
    elseif ($how -eq 'choco') { & choco.exe install $id -y --no-progress --ignore-checksums --limit-output 2>&1 | Select-Object -Last 6 | ForEach-Object { Write-Host "  $_" } }
    else { & winget.exe install --id $id -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity 2>&1 | Select-Object -Last 6 | ForEach-Object { Write-Host "  $_" } }
    if ($LASTEXITCODE -in 0, 3010, 1641) { $installed = $true; break }
    Write-Host "  exit $LASTEXITCODE"
}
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
Complete-Test
