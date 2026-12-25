#Requires -Version 5.1
<#
.SYNOPSIS
    Installs one REAL remote tool on a THROW-AWAY Windows machine, lets the toolkit
    find and remove it, and compares the PC with how it was before the install.

    The comparison doesn't use the toolkit's own signatures, so it shows what they miss.

.PARAMETER Source
    Where to get it, tried in order: 'choco:<id>' or 'winget:<id>', separated by |
.PARAMETER Key
    The tool's key in config\rmm-signatures.json
.PARAMETER BreakInstaller
    Deletes Windows Installer's cached setup file first, so the normal uninstall is bound to fail
#>
param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Key, [switch]$BreakInstaller)
$ErrorActionPreference = 'Continue'
if ($env:RMMTK_THROWAWAY_PC -ne 'yes') { throw 'Only for throw-away machines. Set RMMTK_THROWAWAY_PC=yes to run it.' }
$root = Split-Path -Parent $PSScriptRoot
$outRoot = Join-Path $env:TEMP 'rmmtk-real'
$script:fail = 0
function Check([bool]$Ok, [string]$Name) { if ($Ok) { Write-Host "PASS  $Name" -ForegroundColor Green } else { Write-Host "FAIL  $Name" -ForegroundColor Red; $script:fail++ } }

function Get-PcState {
    # One line per thing Windows knows about. Deliberately simple and independent of the toolkit.
    $s = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $sub = { param($label, $key) if (Test-Path -LiteralPath "Registry::$key") { foreach ($n in (Get-Item -LiteralPath "Registry::$key").GetSubKeyNames()) { [void]$s.Add("$label $key\$n") } } }
    $val = { param($label, $key) if (Test-Path -LiteralPath "Registry::$key") { $k = Get-Item -LiteralPath "Registry::$key"; foreach ($n in $k.GetValueNames()) { [void]$s.Add("$label $key\$n = $($k.GetValue($n))") } } }
    foreach ($n in (Get-Item 'Registry::HKLM\SYSTEM\CurrentControlSet\Services').GetSubKeyNames()) {
        $k = Get-Item -LiteralPath "Registry::HKLM\SYSTEM\CurrentControlSet\Services\$n" -ErrorAction SilentlyContinue
        if ($k -and $k.GetValue('ImagePath')) { [void]$s.Add("$(if ($k.GetValue('Type') -in 1, 2) { 'DRIVER ' } else { 'SERVICE' }) $n") }
    }
    foreach ($m in 'Minimal', 'Network') { & $sub 'SAFEBOOT' "HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\$m" }
    foreach ($h in 'HKLM\SOFTWARE', "HKU\$sid\SOFTWARE", 'HKU\.DEFAULT\SOFTWARE') {
        & $sub 'REGKEY ' $h; & $sub 'REGKEY ' "$h\WOW6432Node"
        foreach ($w in $h, "$h\WOW6432Node") {
            & $sub 'UNINST ' "$w\Microsoft\Windows\CurrentVersion\Uninstall"; & $val 'RUN    ' "$w\Microsoft\Windows\CurrentVersion\Run"; & $sub 'APPPATH' "$w\Microsoft\Windows\CurrentVersion\App Paths"
        }
    }
    foreach ($c in 'HKLM\SOFTWARE\Classes', "HKU\${sid}_Classes", 'HKLM\SOFTWARE\Classes\Installer\Products') { & $sub 'CLASS  ' $c }
    & $sub 'CREDPRV' 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers'
    foreach ($l in 'Application', 'System') { & $sub 'EVTSRC ' "HKLM\SYSTEM\CurrentControlSet\Services\EventLog\$l" }
    & $val 'FIREWAL' 'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
    & $sub 'PRINTER' 'HKLM\SYSTEM\CurrentControlSet\Control\Print\Printers'
    foreach ($t in (Get-ScheduledTask -ErrorAction SilentlyContinue)) { [void]$s.Add("TASK    $($t.TaskPath)$($t.TaskName)") }
    foreach ($d in $env:ProgramFiles, ${env:ProgramFiles(x86)}, "$env:ProgramFiles\Common Files", "${env:ProgramFiles(x86)}\Common Files", $env:ProgramData, $env:LOCALAPPDATA, $env:APPDATA, "$env:LOCALAPPDATA\Programs", 'C:\', $env:SystemRoot,
            "$env:SystemRoot\System32\config\systemprofile\AppData\Local", "$env:SystemRoot\System32\config\systemprofile\AppData\Roaming", "$env:SystemRoot\SysWOW64\config\systemprofile\AppData\Local", "$env:SystemRoot\SysWOW64\config\systemprofile\AppData\Roaming",
            "$env:SystemRoot\ServiceProfiles\LocalService\AppData\Local", "$env:SystemRoot\ServiceProfiles\LocalService\AppData\Roaming") {
        foreach ($x in (Get-ChildItem -LiteralPath $d -Force -Directory -ErrorAction SilentlyContinue)) { [void]$s.Add("FOLDER  $($x.FullName)") }
    }
    foreach ($d in "$env:SystemRoot\System32", "$env:SystemRoot\SysWOW64", "$env:SystemRoot\System32\drivers", $env:SystemRoot) { foreach ($x in (Get-ChildItem -LiteralPath $d -Force -File -ErrorAction SilentlyContinue)) { [void]$s.Add("SYSFILE $($x.FullName)") } }
    foreach ($d in "$env:ProgramData\Microsoft\Windows\Start Menu", "$env:APPDATA\Microsoft\Windows\Start Menu", "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch", "$env:USERPROFILE\Desktop", 'C:\Users\Public\Desktop') { foreach ($x in (Get-ChildItem -LiteralPath $d -Recurse -Force -File -ErrorAction SilentlyContinue)) { [void]$s.Add("LINK    $($x.FullName)") } }
    foreach ($u in (Get-LocalUser -ErrorAction SilentlyContinue)) { [void]$s.Add("USER    $($u.Name)") }
    foreach ($st in 'Root', 'TrustedPublisher', 'CA') { foreach ($x in (Get-ChildItem "Cert:\LocalMachine\$st" -ErrorAction SilentlyContinue)) { [void]$s.Add("CERT    $st $($x.Thumbprint) $($x.Subject)") } }
    foreach ($n in (Get-Item 'Registry::HKLM\SYSTEM\CurrentControlSet\Control\Lsa').GetValue('Authentication Packages')) { [void]$s.Add("LSAPKG  $n") }
    $cur = ''; foreach ($l in (& pnputil.exe /enum-drivers)) { if ($l -match '^Published Name:\s+(\S+)') { $cur = $Matches[1] } elseif ($l -match '^Provider Name:\s+(.+)$') { [void]$s.Add("DRVPKG  $cur $($Matches[1])") } }
    return ,$s
}
# Things that change by themselves or belong to the package manager
$noise = 'chocolatey|\\Temp\b|ChocolateyGui|\\winget|WinGet|Microsoft\.DesktopAppInstaller|\\Microsoft\\(EdgeUpdate|Windows Defender)|MicrosoftEdge|\\Package Cache|C:\\Windows\\(Prefetch|SoftwareDistribution|Logs|CbsTemp)|\\USOShared|perf[ch]\d{3}\.dat|PerfStringBackup|\\Installer$|GoogleUpdater|Windows Error Reporting' +
    '|Classes\\(\.all|AppX\w+|AppUserModelId|windowsdefender)$|(?-i:Mana|mana_bus|mana)(\.sys)?$|Microsoft-Azure|SOFTWARE\\SendMenu|PeerDistRepub|C:\\Config\.Msi|AppData\\Local\\Programs(\\Common)?$|CERT .*Microsoft|\\SOFTWARE\\(WOW6432Node\\)?Caphyon' +
    '|SOFTWARE\\Apple Inc\.|wintun|WireGuard LLC'      # shared parts other programs use as well: left on purpose
function Compare-State($Before, $After) { @($After | Where-Object { -not $Before.Contains($_) -and $_ -notmatch $noise } | Sort-Object) }

function Invoke-Toolkit([string]$Script, [string]$Arguments) {
    $before = @(Get-ChildItem $outRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $text = & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& '$root\$Script' -OutputRoot '$outRoot' $Arguments; exit `$LASTEXITCODE" 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $dir = Get-ChildItem $outRoot -Directory | Where-Object { $before -notcontains $_.Name } | Select-Object -First 1
    $r = if ($dir) { try { [IO.File]::ReadAllText((Join-Path $dir.FullName 'result.json')) | ConvertFrom-Json } catch { } }
    Write-Host "`n===== $Script $Arguments -> exit $code, $([int]$sw.Elapsed.TotalSeconds) s ====="
    [pscustomobject]@{ Exit = $code; Text = @($text); Result = $r; Dir = $dir.FullName; Errors = @($text | Where-Object { $_ -match 'FullyQualifiedErrorId' }).Count }
}

# ---------------------------------------------------------------------------
$clean = Get-PcState
$installed = $false
foreach ($s in ($Source -split '\|')) {
    $how, $id = $s -split ':', 2
    Write-Host "Installing $s"
    if ($how -eq 'choco') { & choco.exe install $id -y --no-progress --ignore-checksums --limit-output 2>&1 | Select-Object -Last 6 | ForEach-Object { Write-Host "  $_" } }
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
$row = $t.Result.Tools | Where-Object { $_.Key -eq $Key }
Check ([bool]$row) "scan: finds it"
if ($row) { Write-Host "  [$($row.Severity)] $($row.Name): $($row.Why) | signer '$($row.Signer)' | controller '$($row.Controller)'"; $row.Items | ForEach-Object { Write-Host "    $_" } }
$others = @($t.Result.Tools | Where-Object { $_.Key -ne $Key } | ForEach-Object { "$($_.Name) ($($_.Items -join '; '))" })
Check ($others.Count -eq 0) "scan: reports nothing else as a remote tool $($others -join ' / ')"
Check ($t.Errors -eq 0) 'scan: no PowerShell errors'

$p = Invoke-Toolkit 'RMM-Cleanup.ps1' "-Tool $Key -WhatIf"
$p.Text | Where-Object { $_ -match 'WHATIF|not run' } | ForEach-Object { Write-Host "  $_" }
Check ($p.Exit -eq 0 -and $p.Errors -eq 0) 'preview: works'
Check ((Compare-State (Get-PcState) $with).Count -eq 0) 'preview: changed nothing'

$c = Invoke-Toolkit 'RMM-Cleanup.ps1' "-Tool $Key -Force"
$c.Text | Where-Object { $_ -match ' \| |REMAINING|AT THE RESTART|FullyQualified|^At |Exception' } | ForEach-Object { Write-Host "  $_" }
Check ($c.Exit -eq 0) "removal: nothing left by its own check (exit $($c.Exit))"
Check ($c.Errors -eq 0) 'removal: no PowerShell errors'
Start-Sleep 5
$now = Get-PcState
$left = Compare-State $clean $now
# Files in use that Windows deletes while it starts. This machine can't restart, so they are listed apart.
$queue = @((Get-ItemProperty 'Registry::HKLM\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations | Where-Object { $_ } | ForEach-Object { $_ -replace '^!?\\\?\?\\', '' })
$gone = @(Get-ChildItem 'Registry::HKLM\SYSTEM\CurrentControlSet\Services' | Where-Object { $_.GetValue('DeleteFlag') -eq 1 } | ForEach-Object { $_.PSChildName })
$waits = @($left | Where-Object { $x = $_; ($x -match '^(FOLDER|SYSFILE|LINK)\s+(.+)$' -and $queue -contains $Matches[2]) -or ($x -match '^(SERVICE|DRIVER)\s+(.+)$' -and $gone -contains $Matches[2]) })
$left = @($left | Where-Object { $waits -notcontains $_ })
Write-Host "`n--- What is left on the PC ($($left.Count)), and what goes at the restart ($($waits.Count)) ---"
$left | ForEach-Object { Write-Host "  LEFT $_" }
$waits | ForEach-Object { Write-Host "  WAIT $_" }
foreach ($d in (@($left) + @($waits) | Where-Object { $_ -match '^FOLDER\s+(.+)$' } | ForEach-Object { $Matches[1] })) {
    Get-ChildItem -LiteralPath $d -Recurse -Force -File -ErrorAction SilentlyContinue | Select-Object -First 15 | ForEach-Object { Write-Host "    $($_.FullName) [$($_.Attributes)]" }
    & icacls.exe $d 2>&1 | Select-Object -First 8 | ForEach-Object { Write-Host "    $_" }
    Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$d\*" -or @($_.Modules | Where-Object { $_.FileName -like "$d\*" }).Count } | ForEach-Object { Write-Host "    held by $($_.Name) PID $($_.Id) $($_.Path)" }
}
foreach ($k in ($left | Where-Object { $_ -match '^(CLASS|REGKEY|EVTSRC|CREDPRV)\s+(.+)$' } | ForEach-Object { $Matches[2] } | Select-Object -First 15)) { & reg.exe query $k /s 2>&1 | Where-Object { $_ } | Select-Object -First 6 | ForEach-Object { Write-Host "    $_" } }
$lost = @($clean | Where-Object { $_ -notmatch $noise -and -not $now.Contains($_) })
$lost | ForEach-Object { Write-Host "  LOST $_" }
Check ($lost.Count -eq 0) 'removal: nothing that was there before is missing'
Check (@($left | Where-Object { $_ -match '^(SERVICE|RUN|TASK|UNINST|SAFEBOOT|CREDPRV|FOLDER|FIREWAL|DRIVER|LSAPKG|USER|CERT)' }).Count -eq 0) 'removal: no service, driver, task, startup entry, firewall rule, account, program folder or uninstall entry left'
Check ($left.Count -eq 0) 'removal: nothing at all left'
$v = Invoke-Toolkit 'RMM-Cleanup.ps1' '-VerifyOnly'
$v.Text | Where-Object { $_ -match 'REMAINING' } | ForEach-Object { Write-Host "  $_" }
Check ($v.Exit -eq 0 -or $waits.Count) "verify: clean (exit $($v.Exit))"
if ($script:fail) { Write-Host "`n$($script:fail) check(s) failed" -ForegroundColor Red; exit 1 } else { Write-Host "`nAll checks passed" -ForegroundColor Green; exit 0 }
