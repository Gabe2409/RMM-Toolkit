#Requires -Version 5.1
<#
    Shared by RealTool.ps1, FalseAlarms.ps1 and Awkward.ps1: takes a list of everything a
    program can leave on a PC, runs the toolkit, and compares the PC with an
    earlier list. Knows nothing about the toolkit's own signatures, so it shows
    what those miss. For THROW-AWAY machines only.
#>
$ErrorActionPreference = 'Continue'
if ($env:RMMTK_THROWAWAY_PC -ne 'yes') { throw 'Only for throw-away machines. Set RMMTK_THROWAWAY_PC=yes to run it.' }
$root = Split-Path -Parent $PSScriptRoot
$outRoot = Join-Path $env:TEMP 'rmmtk-real'
$script:fail = 0; $script:owner = @{}; $script:pointer = @{}
function Check($Ok, [string]$Name) { if ($Ok) { Write-Host "PASS  $Name" -ForegroundColor Green } else { Write-Host "FAIL  $Name" -ForegroundColor Red; $script:fail++ } }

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
    foreach ($c in 'CLSID', 'TypeLib', 'Interface') { & $sub 'COMPONE' "HKLM\SOFTWARE\Classes\$c"; & $sub 'COMPONE' "HKLM\SOFTWARE\Classes\WOW6432Node\$c"; & $sub 'COMPONE' "HKU\${sid}_Classes\$c" }
    # Whose class is it? Noted at first sight: once it is gone, its number tells nobody anything
    foreach ($key in 'HKLM\SOFTWARE\Classes\CLSID', 'HKLM\SOFTWARE\Classes\WOW6432Node\CLSID', "HKU\${sid}_Classes\CLSID") {
        $k = Get-Item -LiteralPath "Registry::$key" -ErrorAction SilentlyContinue; if (-not $k) { continue }
        foreach ($n in $k.GetSubKeyNames()) {
            $line = "COMPONE $key\$n"; if ($script:owner.ContainsKey($line)) { continue }
            $x = try { $k.OpenSubKey($n) } catch { }; if (-not $x) { continue }
            $script:owner[$line] = @(@($x.GetValue('')) + @(foreach ($y in 'InprocServer32', 'LocalServer32', 'TreatAs') { $z = try { $x.OpenSubKey($y) } catch { }; if ($z) { "$y $($z.GetValue(''))"; $z.Close() } }) + @("holds $($x.GetSubKeyNames() -join ' ')") | Where-Object { $_ }) -join ' | '
            if ($app = [string]$x.GetValue('AppID')) {
                $a = Get-Item -LiteralPath "Registry::HKLM\SOFTWARE\Classes\AppID\$app" -ErrorAction SilentlyContinue
                $script:owner[$line] += " | AppID $app$(if ($a) { " '$($a.GetValue(''))' $(foreach ($v in 'LocalService', 'DllSurrogate', 'RunAs') { if ($null -ne $a.GetValue($v)) { "$v=$($a.GetValue($v))" } })" } else { ', which is not there' })"
                if (-not $a -and -not $x.SubKeyCount -and $x.ValueCount -eq 1) { $script:pointer[$line] = $key; Write-Host "  $line $($script:owner[$line])" }
            }
            $x.Close()
        }
    }
    # Two classes with random numbers that hold nothing but a pointer to an AppID that isn't there belong to Windows Update: its
    # service makes them when it starts and deletes them when it stops (seen in the audit log). Two are normal, so is none; a third is somebody else's.
    $count = @{}
    foreach ($line in $script:pointer.Keys) { if ($s.Remove($line)) { $key = $script:pointer[$line]; $count[$key] = 1 + [int]$count[$key]; if ($count[$key] -gt 2) { [void]$s.Add("COMPONE $key, a pointer to nothing, number $($count[$key])") } } }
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
$noise = 'chocolatey|\\AppData\\Local\\tw-[0-9a-f-]+\.tmp|\\Temp\b|ChocolateyGui|\\winget|WinGet|Microsoft\.DesktopAppInstaller|\\Microsoft\\(EdgeUpdate|Windows Defender)|MicrosoftEdge|\\Package Cache|C:\\Windows\\(Prefetch|SoftwareDistribution|Logs|CbsTemp)|\\USOShared|perf[ch]\d{3}\.dat|PerfStringBackup|\\Installer$|GoogleUpdater|Windows Error Reporting' +
    '|Classes\\(\.all|AppX\w+|AppUserModelId|windowsdefender)$|(?-i:Mana|mana_bus|mana)(\.sys)?$|\bKslD(\.sys)?$|SOFTWARE\\volatile$|\\Mozilla$|Microsoft-Azure|SOFTWARE\\SendMenu|PeerDistRepub|C:\\Config\.Msi|AppData\\Local\\Programs(\\Common)?$|CERT .*Microsoft|\\SOFTWARE\\(WOW6432Node\\)?Caphyon' +
    '|\\Uninstall\\\{0f419cc6-8ba2-43e7-94cb-71ee59abb08b\}$' +      # an empty marker without a name that NoMachine's installer leaves
    '|_Classes\\(\.fh|feedback-hub|insiderhub|windows-feedback)$|HKU\\S-[\d-]+\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\wsl\.exe$' +      # Windows' own Feedback Hub and WSL, which the Store sets up whenever it likes
    '|EventLog\\Application\\Service1$|SOFTWARE\\Apple Inc\.|wintun|WireGuard LLC'      # shared parts other programs use as well: left on purpose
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


function Compare-WithBefore($Clean) {
    # After a removal: what is left, what goes at the restart, what is missing that shouldn't be. Returns the items that wait for the restart.
    Start-Sleep 5
    $now = Get-PcState
    $left = Compare-State $Clean $now
    # Files in use that Windows deletes while it starts. This machine can't restart, so they are listed apart.
    $queue = @((Get-Item 'Registry::HKLM\SYSTEM\CurrentControlSet\Control\Session Manager').GetValue('PendingFileRenameOperations') | Where-Object { $_ } | ForEach-Object { $_ -replace '^!?\\\?\?\\', '' })
    $gone = @(Get-ChildItem 'Registry::HKLM\SYSTEM\CurrentControlSet\Services' | Where-Object { $_.GetValue('DeleteFlag') -eq 1 } | ForEach-Object { $_.PSChildName })
    $waits = @($left | Where-Object { $x = $_; ($x -match '^(FOLDER|SYSFILE|LINK)\s+(.+)$' -and $queue -contains $Matches[2]) -or ($x -match '^(SERVICE|DRIVER)\s+(.+)$' -and $gone -contains $Matches[2]) })
    $left = @($left | Where-Object { $waits -notcontains $_ })
    Write-Host "`n--- What is left on the PC ($($left.Count)), and what goes at the restart ($($waits.Count)) ---"
    $left | Select-Object -First 60 | ForEach-Object { Write-Host "  LEFT $_ $($script:owner[$_])" }
    $waits | ForEach-Object { Write-Host "  WAIT $_" }
    foreach ($d in (@($left) + @($waits) | Where-Object { $_ -match '^FOLDER\s+(.+)$' } | ForEach-Object { $Matches[1] })) {
        Get-ChildItem -LiteralPath $d -Recurse -Force -File -ErrorAction SilentlyContinue | Select-Object -First 15 | ForEach-Object { Write-Host "    $($_.FullName) [$($_.Attributes)]" }
        & icacls.exe $d /t /c 2>&1 | Select-Object -First 24 | ForEach-Object { Write-Host "    $_" }
        Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$d\*" -or @($_.Modules | Where-Object { $_.FileName -like "$d\*" }).Count } | ForEach-Object { Write-Host "    held by $($_.Name) PID $($_.Id) $($_.Path)" }
    }
    foreach ($f in ($left | Where-Object { $_ -match '^SYSFILE\s+(.+)$' } | ForEach-Object { $Matches[1] })) { $i = Get-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue; if ($i) { Write-Host "    $f $($i.Length) bytes, $($i.CreationTime), '$($i.VersionInfo.ProductName)' '$($i.VersionInfo.CompanyName)'" } }
    foreach ($k in ($left | Where-Object { $_ -match '^(UNINST|CLASS|REGKEY|EVTSRC|CREDPRV|COMPONE)\s+(.+)$' } | ForEach-Object { $Matches[2] } | Select-Object -First 15)) { & reg.exe query $k /s 2>&1 | Where-Object { $_ } | Select-Object -First 6 | ForEach-Object { Write-Host "    $_" } }
    $lost = @($Clean | Where-Object { $_ -notmatch $noise -and -not $now.Contains($_) })
    $lost | ForEach-Object { Write-Host "  LOST $_ $($script:owner[$_])" }
    Check ($lost.Count -eq 0) 'removal: nothing that was there before is missing'
    Check (@($left | Where-Object { $_ -match '^(SERVICE|RUN|TASK|UNINST|SAFEBOOT|CREDPRV|FOLDER|FIREWAL|DRIVER|LSAPKG|USER|CERT)' }).Count -eq 0) 'removal: no service, driver, task, startup entry, firewall rule, account, program folder or uninstall entry left'
    Check ($left.Count -eq 0) 'removal: nothing at all left'
    return ,$waits
}

function Complete-Test { if ($script:fail) { Write-Host "`n$($script:fail) check(s) failed" -ForegroundColor Red; exit 1 } else { Write-Host "`nAll checks passed" -ForegroundColor Green; exit 0 } }
