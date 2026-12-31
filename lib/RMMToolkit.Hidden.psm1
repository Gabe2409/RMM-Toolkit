<#
.SYNOPSIS
    Three things that keep strangers on a PC without any remote tool in sight:
      1. less known places from which Windows starts something by itself,
      2. device management: the PC enrolled at a server that can install anything on it,
      3. traces of known attacks, by name.
    Read-only. Which places are worth a look was checked against the lists of
    PersistenceSniper and Trawler; the code is our own.
#>
Set-StrictMode -Version 2.0

$script:NT = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'; $script:Ctl = 'SYSTEM\CurrentControlSet\Control'; $script:Svc = 'SYSTEM\CurrentControlSet\Services'
<#
    Hive   HKLM, HKU (every user) or Both; Wow = also in the 32-bit part
    Sub    the value is in each key below Path
    Names  '*' = every value, '' = the key's own (default) value
    Ok     what Windows itself puts there; a list is judged item by item
    Rare   normally there is nothing at all, so whatever is there gets mentioned
    Dll    a bare name is a file in System32 (or in Dir)
    To     what a fix writes: $null deletes the value. No To = report only, because
           a mistake there stops Windows, printing or signing in.
#>
$script:Places = @(
    @{ What = 'old Load/Run entry';            Hive = 'Both'; Path = "$NT\Windows"; Names = 'Load', 'Run'; Rare = $true; To = $null }
    @{ What = 'loaded into every program';     Hive = 'HKLM'; Wow = $true; Path = "$NT\Windows"; Names = @('AppInit_DLLs'); Rare = $true; Dll = $true; Split = '[\s,]+'; To = '' }
    @{ What = 'loaded into every program';     Hive = 'HKLM'; Path = "$Ctl\Session Manager\AppCertDlls"; Names = '*'; Rare = $true; Dll = $true; To = $null }
    @{ What = 'with every command prompt';     Hive = 'Both'; Wow = $true; Path = 'SOFTWARE\Microsoft\Command Processor'; Names = @('AutoRun'); Rare = $true; To = $null }
    @{ What = 'sign-in script';                Hive = 'HKU';  Path = 'Environment'; Names = @('UserInitMprLogonScript'); Rare = $true; To = $null }
    @{ What = 'screen saver';                  Hive = 'HKU';  Path = 'Control Panel\Desktop'; Names = @('SCRNSAVE.EXE'); Ok = '^\(none\)$'; Dll = $true; To = $null }
    @{ What = 'when another program ends';     Hive = 'HKLM'; Path = "$NT\SilentProcessExit"; Sub = $true; Names = @('MonitorProcess'); Rare = $true; To = $null }
    @{ What = 'when a program crashes';        Hive = 'HKLM'; Wow = $true; Path = "$NT\AeDebug"; Names = @('Debugger'); To = $null }
    @{ What = 'when a program hangs';          Hive = 'HKLM'; Path = 'SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs'; Names = 'Debugger', 'ReflectDebugger'; Rare = $true; To = $null }
    @{ What = 'once for every user';           Hive = 'HKLM'; Wow = $true; Path = 'SOFTWARE\Microsoft\Active Setup\Installed Components'; Sub = $true; Names = @('StubPath'); To = $null }
    @{ What = 'RunOnceEx entry';               Hive = 'HKLM'; Path = 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx'; Sub = $true; Names = '*'; Rare = $true; To = $null }
    @{ What = 'with the Task Manager key';     Hive = 'HKLM'; Path = "$NT\Winlogon"; Names = @('Taskman'); Rare = $true; To = $null }
    @{ What = 'at every sign-in';              Hive = 'HKLM'; Path = "$NT\Winlogon"; Names = @('mpnotify'); Ok = '^mpnotify\.exe$'; Rare = $true; To = $null }
    @{ What = 'in safe mode';                  Hive = 'HKLM'; Path = "$Ctl\SafeBoot"; Names = @('AlternateShell'); Ok = '^cmd\.exe$'; Rare = $true; Dll = $true; To = 'cmd.exe' }
    @{ What = 'with every remote desktop session'; Hive = 'HKLM'; Path = "$Ctl\Terminal Server\Wds\rdpwd"; Names = @('StartupPrograms'); Ok = '^rdpclip(\.exe)?$'; Rare = $true; Dll = $true; Split = '\s*,\s*'; To = 'rdpclip' }
    @{ What = 'with every remote desktop session'; Hive = 'HKLM'; Path = "$Ctl\Terminal Server\WinStations\RDP-Tcp"; Names = @('InitialProgram'); Rare = $true; To = '' }
    @{ What = 'with every remote desktop session'; Hive = 'HKLM'; Path = 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Names = @('InitialProgram'); Rare = $true; To = $null }
    @{ What = 'with network programs';         Hive = 'HKLM'; Path = "$Svc\WinSock2\Parameters"; Names = @('AutodialDLL'); Ok = '^([A-Z]:\\Windows|%SystemRoot%)\\system32\\rasadhlp\.dll$'; Rare = $true; Dll = $true; To = "$env:SystemRoot\System32\rasadhlp.dll" }
    @{ What = 'after every start of Windows';  Hive = 'HKLM'; Path = "$Ctl\BootVerificationProgram"; Names = @('ImagePath'); Rare = $true; To = $null }
    @{ What = 'with the DNS server';           Hive = 'HKLM'; Path = "$Svc\DNS\Parameters"; Names = @('ServerLevelPluginDll'); Rare = $true; Dll = $true; To = $null }
    @{ What = 'with every Office program';     Hive = 'Both'; Path = 'SOFTWARE\Microsoft\Office test\Special\Perf'; Names = @(''); Rare = $true; Dll = $true; To = $null }
    @{ What = 'with the netsh command';        Hive = 'HKLM'; Wow = $true; Path = 'SOFTWARE\Microsoft\NetSh'; Names = '*'; Dll = $true; To = $null }
    @{ What = 'before Windows starts';         Hive = 'HKLM'; Path = "$Ctl\Session Manager"; Names = 'BootExecute', 'BootExecuteNoPnpSync', 'SetupExecute', 'SetupExecuteNoPnpSync', 'PlatformExecute'; Ok = '^autocheck autochk( .*)?$'; Rare = $true; Dll = $true }
    @{ What = 'with the print service';        Hive = 'HKLM'; Path = "$Ctl\Print\Monitors"; Sub = $true; Names = @('Driver'); Dll = $true }
    @{ What = 'with the print service';        Hive = 'HKLM'; Path = "$Ctl\Print\Environments\Windows x64\Print Processors"; Sub = $true; Names = @('Driver'); Dll = $true; Dir = 'spool\prtprocs\x64' }
    @{ What = 'with the clock service';        Hive = 'HKLM'; Path = "$Svc\W32Time\TimeProviders"; Sub = $true; Names = @('DllName'); Dll = $true }
    @{ What = 'gets every new password';       Hive = 'HKLM'; Path = "$Ctl\Lsa"; Names = @('Notification Packages'); Ok = '^(scecli|rassfm|kdcsvc|wdigest|fpnwclnt)$|ScreenConnect'; Rare = $true; Dll = $true }
    @{ What = 'part of signing in';            Hive = 'HKLM'; Path = "$Ctl\Lsa"; Names = @('Security Packages'); Ok = '^(""|kerberos|msv1_0|schannel|wdigest|tspkg|pku2u|cloudap|livessp|negoexts)$|ScreenConnect'; Rare = $true; Dll = $true }
    @{ What = 'part of signing in';            Hive = 'HKLM'; Path = "$Ctl\Lsa\OSConfig"; Names = @('Security Packages'); Ok = '^(""|kerberos|msv1_0|schannel|wdigest|tspkg|pku2u|cloudap|livessp|negoexts)$'; Rare = $true; Dll = $true }
    @{ What = 'part of signing in';            Hive = 'HKLM'; Path = "$Ctl\LsaExtensionConfig\LsaSrv"; Names = @('Extensions'); Dll = $true }
    @{ What = 'with a tool of the control panel'; Hive = 'HKLM'; Path = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer'; Sub = $true; Names = @('') }
    @{ What = 'with Windows'' own diagnostics'; Hive = 'HKLM'; Path = "$NT\AppCompatFlags\TelemetryController"; Sub = $true; Names = @('Command') }
)

function Resolve-StartFile {
    # The file behind an entry. Bare names belong to System32, with or without .dll / .exe.
    param([string]$Command, [bool]$Dll, [string]$Dir = '')
    $path = Get-CommandTargetPath $Command
    if ($path -match '\\' -or -not $path) { return $path }
    if (-not $Dll) { $first = ($Command.Trim('"') -split '\s')[0] } else { $first = $path }
    $base = [IO.Path]::Combine("$env:SystemRoot\System32", $Dir)
    foreach ($n in $first, "$first.dll", "$first.exe") { $f = Join-Path $base $n; if ([IO.File]::Exists($f)) { return $f } }
    return $path
}

function Get-StartPlaceEntries {
    # Pure except for -Read and -Keys: everything found in the places above that Windows did not put there itself
    param([string[]]$Sids = @(), [scriptblock]$Read = { param($h, $p) Get-RegValues $h $p }, [scriptblock]$Keys = { param($h, $p) Get-RegSubKeyNames $h $p })
    foreach ($p in $script:Places) {
        $roots = @(if ($p.Hive -in 'HKLM', 'Both') { ,@('HKLM', $p.Path); if ($p['Wow']) { ,@('HKLM', ($p.Path -replace '^SOFTWARE\\', 'SOFTWARE\WOW6432Node\')) } }
                   if ($p.Hive -in 'HKU', 'Both') { foreach ($s in $Sids) { ,@('HKU', "$s\$($p.Path)") } })
        foreach ($r in $roots) {
            $paths = if ($p['Sub']) { @(& $Keys $r[0] $r[1] | Where-Object { $_ } | ForEach-Object { "$($r[1])\$_" }) } else { @($r[1]) }
            foreach ($path in $paths) {
                $v = & $Read $r[0] $path; if (-not $v) { continue }
                foreach ($n in $(if ($p.Names -is [string]) { @($v.Keys) } else { $p.Names })) {
                    if (-not $v.ContainsKey($n)) { continue }
                    $whole = $v[$n]; $items = @(if ($whole -is [array]) { $whole } elseif ($p['Split']) { [string]$whole -split $p.Split } else { [string]$whole })
                    foreach ($c in $items) {
                        $c = ([string]$c).Trim()
                        if (-not $c -or ($p['Ok'] -and $c -match $p.Ok)) { continue }
                        [pscustomobject]@{ What = $p.What; Hive = $r[0]; Path = $path; Name = [string]$n; Command = $c; Whole = (@($whole) -join ' | '); Rare = [bool]$p['Rare']; Dll = [bool]$p['Dll']; Dir = [string]$p['Dir']; CanFix = $p.ContainsKey('To'); To = $p['To']; File = '' }
                    }
                }
            }
        }
    }
}

function Get-StartRating {
    # Pure: how bad is it? Severity '' = nothing to report.
    param([bool]$Rare, [bool]$Suspicious, $Facts, [string]$Path, [datetime]$Since)
    $sev = ''; $why = ''
    if ($Suspicious) { return [pscustomobject]@{ Severity = 'High'; Why = 'runs a suspicious command' } }
    if ($Facts) { $r = Get-AutostartRating -Path $Path -Created $Facts.Created -SignatureStatus $Facts.Status -Since $Since; $sev = $r.Severity; $why = $r.Why }
    if ($Rare -and $sev -in '', 'Low') {
        $sev = 'Low'; $why = if (-not $Facts -and $Path -match '^[A-Za-z]:\\') { 'its program is not there' } elseif ($Facts -and $Facts.Status -eq 'Valid') { "hardly any program uses this place; signed by $(Get-CommonName $Facts.Signer)" } else { 'hardly any program uses this place' }
    } elseif (-not $Rare -and $sev -eq 'Low') { $sev = ''; $why = '' }      # a signed program that is merely new
    [pscustomobject]@{ Severity = $sev; Why = $why }
}

function Get-HiddenStartTitle($Entry) { "Hidden start, $($Entry.What): $(if ($Entry.Command.Length -gt 160) { $Entry.Command.Substring(0, 160) + '...' } else { $Entry.Command })" }

function New-HiddenStartFix {
    param($Entry, [switch]$On)
    if ($Entry.File) { return New-FileFix $Entry.File 'Move it to the evidence folder' -On:$On }
    if (-not $Entry.CanFix) { return $null }
    $c = @{ Hive = $Entry.Hive; Path = $Entry.Path; Name = $Entry.Name; To = $Entry.To }; if ($null -ne $Entry.To) { $c.Type = 'String' }
    New-Fix -Kind 'Registry' -Target "$($Entry.Hive)\$($Entry.Path)\$($Entry.Name)" -Value $Entry.Whole -Text $(if ($Entry.To) { 'Put Windows'' own value back' } else { 'Keep it from starting' }) -Data @{ Changes = @($c) } -On:$On
}

function Get-ProfileScripts {
    # Scripts PowerShell runs whenever it starts: for everybody and for each user
    $dirs = @("$env:SystemRoot\System32\WindowsPowerShell\v1.0", "$env:SystemRoot\SysWOW64\WindowsPowerShell\v1.0", "$env:ProgramFiles\PowerShell\7") +
            @(foreach ($u in (Get-UserProfileFolders)) {
                $docs = @("$u\Documents") + @(try { [IO.Directory]::GetDirectories($u, 'OneDrive*') | ForEach-Object { "$_\Documents" } } catch { })      # also 'OneDrive - Company'
                foreach ($d in $docs) { "$d\WindowsPowerShell"; "$d\PowerShell" }
            })
    foreach ($d in $dirs) { if ([IO.Directory]::Exists($d)) { try { [IO.Directory]::GetFiles($d, '*profile.ps1') } catch { } } }
}

function Get-ProfileCommand {
    # The first line of a PowerShell profile that fetches something and runs it, or ''
    param([string]$File, [string[]]$Patterns)
    try { if ((New-Object IO.FileInfo $File).Length -gt 1MB) { return '' }; $lines = [IO.File]::ReadAllLines($File) } catch { return '' }
    foreach ($l in $lines) { $t = $l.Trim(); if ($t -and $t[0] -ne '#' -and (Test-PatternMatch -Text $t -Patterns $Patterns)) { return $t } }
    return ''
}

function Get-HiddenStarts {
    <#
        Everything from the places above and a few that are not a single value:
        PowerShell profiles, the DLLs of services, objects a user's registry puts in
        front of Windows' own, virus-check add-ons and download jobs that start a program.
        -All: for the fix step, which picks by id and does not judge again.
    #>
    param($Watchlist, [datetime]$Since = (Get-Date).AddDays(-30), [switch]$All)
    $bad = { param($t) Test-PatternMatch -Text $t -Patterns @($Watchlist.suspiciousCommandPatterns) }
    $sids = @(Get-UserHiveSids); $seen = @{}
    $tell = { param($e, $sev, $why) $e | Add-Member -NotePropertyName Severity -NotePropertyValue $sev; $e | Add-Member -NotePropertyName Why -NotePropertyValue $why; $e }
    foreach ($e in (Get-StartPlaceEntries -Sids $sids)) {
        if ($All) { $e; continue }
        $path = Resolve-StartFile $e.Command $e.Dll $e.Dir
        $r = Get-StartRating -Rare $e.Rare -Suspicious (& $bad $e.Command) -Facts (Get-FileFacts $path $Since) -Path $path -Since $Since
        if ($r.Severity) { & $tell $e $r.Severity $r.Why }
    }
    $make = { param($what, $hive, $path, $name, $cmd, $file = '') [pscustomobject]@{ What = $what; Hive = $hive; Path = $path; Name = $name; Command = $cmd; Whole = $cmd; Rare = $false; Dll = $true; Dir = ''; CanFix = $false; To = $null; File = $file } }
    foreach ($f in (Get-ProfileScripts)) {
        $line = Get-ProfileCommand -File $f -Patterns @($Watchlist.typedRunPatterns)
        if ($line) { & $tell (& $make 'whenever PowerShell starts' '' $f '' $line $f) 'Medium' 'fetches something from the internet and runs it. Developers do that on purpose' }
    }
    if ($All) { return }
    $f = "$env:SystemRoot\Setup\Scripts\ErrorHandler.cmd"
    if ([IO.File]::Exists($f)) { $odd = & $bad ([IO.File]::ReadAllText($f)); & $tell (& $make 'when a Windows installation fails' '' $f '' $f) $(if ($odd) { 'High' } else { 'Low' }) $(if ($odd) { 'runs a suspicious command' } else { 'hardly any program uses this place' }) }

    # Windows' own files are as new as the last big update. Only what came later, or lies where anyone can write, needs a look at its signature.
    $v = Get-RegValues HKLM $script:NT; $from = $Since
    if ($v -and $v['InstallDate']) { $day = ([datetime]'1970-01-01').AddSeconds([int]$v['InstallDate']).ToLocalTime().AddDays(1); if ($day -gt $from) { $from = $day } }
    $todo = [System.Collections.Generic.List[object]]::new()
    $judge = { param($what, $hive, $path, $name, $cmd) $todo.Add([pscustomobject]@{ File = (Resolve-StartFile $cmd $true); Args = @($what, $hive, $path, $name, $cmd) }) }
    foreach ($n in (Get-RegSubKeyNames HKLM $script:Svc)) {
        foreach ($p in "$script:Svc\$n\Parameters", "$script:Svc\$n") { $v = Get-RegValues HKLM $p; if ($v -and $v['ServiceDll']) { & $judge "part of the service '$n'" 'HKLM' $p 'ServiceDll' ([string]$v['ServiceDll']); break } }
    }
    foreach ($g in (Get-RegSubKeyNames HKLM 'SOFTWARE\Microsoft\AMSI\Providers')) {
        $p = "SOFTWARE\Classes\CLSID\$g\InprocServer32"; $v = Get-RegValues HKLM $p; if ($v -and $v['']) { & $judge 'part of the virus check for scripts' 'HKLM' $p '' ([string]$v['']) }
    }
    foreach ($sid in $sids) {
        foreach ($g in (Get-RegSubKeyNames HKU "$sid\SOFTWARE\Classes\CLSID")) {
            $p = "$sid\SOFTWARE\Classes\CLSID\$g\InprocServer32"; $v = Get-RegValues HKU $p
            if ($v -and $v[''] -and (Get-RegValues HKLM "SOFTWARE\Classes\CLSID\$g\InprocServer32")) { & $judge 'in place of a part of Windows' 'HKU' $p '' ([string]$v['']) }
        }
    }
    Read-FactsAhead @($todo | ForEach-Object { $_.File }) $from
    foreach ($x in $todo) {
        $file = $x.File; $in = $x.Args
        if (-not $seen.ContainsKey($file)) { $seen[$file] = Get-StartRating -Rare $false -Suspicious $false -Facts (Get-FileFacts $file $from) -Path $file -Since $from }
        if ($seen[$file].Severity) { & $tell (& $make @in) $seen[$file].Severity $seen[$file].Why }
    }
    $bits = Get-Service BITS -ErrorAction SilentlyContinue
    if ($bits -and $bits.Status -eq 'Running') {
        foreach ($j in @(try { Get-BitsTransfer -AllUsers -ErrorAction Stop } catch { })) {
            $cmd = @(Get-Prop $j 'NotifyCmdLine' | Where-Object { $_ }) -join ' '; if (-not $cmd) { continue }
            & $tell (& $make 'when a download ends' '' "download job '$($j.DisplayName)'" '' $cmd) $(if (& $bad $cmd) { 'High' } else { 'Medium' }) 'a background download that starts a program'
        }
    }
}

# ---------------------------------------------------------------------------
# Device management
# ---------------------------------------------------------------------------
function Get-ManagementRating {
    <#
        Pure. Whoever runs the management server can install programs, change
        settings and wipe the PC, without any remote tool. Since 2026 scammers use
        that, with a page that looks like the update of a meeting program.
        Company = settings found on this PC may be a company's own.
    #>
    param([string]$Server, [bool]$New, [bool]$Joined, [bool]$Trusted)
    $intune = $Server -match '(^|\.)(manage\.microsoft\.(com|us|cn)|microsoftonline\.(com|us)|windows\.net|partner\.outlook\.cn)$'
    $sev = if ($Trusted) { 'Info' }
           elseif ($Joined) { if ($intune -and -not $New) { 'Info' } elseif ($intune -or -not $New) { 'Low' } else { 'Medium' } }
           elseif (-not $intune -and $New) { 'High' } elseif (-not $intune -or $New) { 'Medium' } else { 'Low' }
    [pscustomobject]@{ Severity = $sev; Company = ($sev -in 'Info', 'Low'); Microsoft = [bool]$intune }
}

function Get-ManagementEnrollments {
    # The servers that may manage this PC. Windows also keeps entries of its own here; those name neither an account nor a server.
    param([scriptblock]$Read = { param($h, $p) Get-RegValues $h $p }, [scriptblock]$Keys = { param($h, $p) Get-RegSubKeyNames $h $p }, [scriptblock]$Time = { param($h, $p) Get-RegKeyTime $h $p })
    $root = 'SOFTWARE\Microsoft\Enrollments'
    foreach ($id in (& $Keys 'HKLM' $root)) {
        $v = & $Read 'HKLM' "$root\$id"
        if (-not $v -or -not $v['ProviderID'] -or -not ($v['UPN'] -or $v['DiscoveryServiceFullURL'])) { continue }
        $server = if ([string]$v['DiscoveryServiceFullURL'] -match '^\s*(?:https?://)?([^/:\s]+)') { $Matches[1].ToLowerInvariant() } elseif ([string]$v['ProviderID'] -eq 'MS DM Server') { 'manage.microsoft.com' } else { '' }
        [pscustomobject]@{ Id = $id; Provider = [string]$v['ProviderID']; Account = [string]$v['UPN']; Server = $server; Added = (& $Time 'HKLM' "$root\$id") }
    }
}

function Get-ManagementState {
    # Every enrolment with its rating. New = within the last 30 days, the same for the scan and the fixes.
    param($Watchlist, $Enrollments = @(Get-ManagementEnrollments), $Joined = $null)
    if (-not @($Enrollments).Count) { return }
    if ($null -eq $Joined) { $Joined = (Test-DomainPC) -or [bool]@(Get-RegSubKeyNames HKLM 'SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo').Count }
    foreach ($e in $Enrollments) {
        $r = Get-ManagementRating -Server $e.Server -New ([bool]($e.Added -and $e.Added -ge (Get-Date).AddDays(-30))) -Joined $Joined -Trusted (Test-HostListed $e.Server @(Get-Prop $Watchlist 'trustedTenantHosts') -Trusted)
        foreach ($n in 'Severity', 'Company', 'Microsoft') { $e | Add-Member -NotePropertyName $n -NotePropertyValue $r.$n -Force }
        $e
    }
}

function Test-DomainPC { $c = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue; [bool]($c -and $c.PartOfDomain) }

function Test-ManagedPC {
    <#
        Run by a company? Then policies are its business, not a sign of trouble.
        A server nobody has heard of doesn't count: a scammer who manages the PC
        must not get everything else he changed explained away.
    #>
    param($Watchlist)
    $all = @(Get-ManagementState -Watchlist $Watchlist)
    if (@($all | Where-Object { -not $_.Company }).Count) { return $false }
    return ($all.Count -gt 0) -or (Test-DomainPC)
}

function Get-ManagementFindings {
    param($Watchlist)
    foreach ($e in (Get-ManagementState -Watchlist $Watchlist)) {
        $who = if ($e.Account) { " ($($e.Account))" } else { '' }
        $title = if (-not $e.Microsoft -and $e.Severity -in 'High', 'Medium') { "An unknown server manages this PC: $(if ($e.Server) { $e.Server } else { $e.Provider })$who" } else { "This PC is managed by a company or school: $(if ($e.Server) { $e.Server } else { $e.Provider })$who" }
        $text = "Whoever runs it can install programs, change settings and erase this PC, without any remote tool.$(if ($e.Added) { " Set up or renewed $($e.Added.ToString('yyyy-MM-dd HH:mm'))." }) "
        $text += if ($e.Severity -eq 'Info') { 'Expected on a company''s PC.' } else { 'Does the customer know it? If not: Settings > Accounts > Access work or school > choose the account > Disconnect, restart, scan again. If it is yours, put its address on your trusted list (Settings of the toolkit).' }
        [pscustomobject]@{ Severity = $e.Severity; Title = $title; Detail = $text; Added = $e.Added; Server = $e.Server }
    }
}

# ---------------------------------------------------------------------------
# Known attacks
# ---------------------------------------------------------------------------
function Get-KnownClient {
    # The name of the attack a ScreenConnect client ID belongs to, or ''
    param($Watchlist, [string]$ClientId)
    foreach ($a in @(Get-Prop $Watchlist 'knownAttacks')) { if ($a -and $ClientId -and @(Get-Prop $a 'clientIds') -contains $ClientId.ToLower()) { return $a.name } }
    return ''
}

function Test-OldVersion {
    # Pure: is this version older than the safe one? Something that isn't a version number never is.
    param([string]$Version, [string]$Safe)
    $a = $null; $b = $null
    if (-not [version]::TryParse(($Version -replace '[^\d.].*$', ''), [ref]$a) -or -not [version]::TryParse($Safe, [ref]$b)) { return $false }
    return $a -lt $b
}

function Get-KnownAttackTraces {
    # Pure except for -Exists: what of a known attack is on this PC? One entry per trace; Origin = what a fix needs.
    param($Watchlist, $Tasks = @(), $RunKeys = @(), $Processes = @(), $Connections = @(), $Instances = @(), $Events = @(), [scriptblock]$Exists = { param($p) [IO.Directory]::Exists($p) })
    foreach ($a in @(Get-Prop $Watchlist 'knownAttacks')) {
        if (-not $a) { continue }
        $give = { param($kind, $text, $origin) [pscustomobject]@{ Attack = $a.name; Advice = $a.advice; First = [string](Get-Prop $a 'first'); Kind = $kind; Text = $text; Origin = $origin } }
        $any = { param($text, $list) $text -and (Test-PatternMatch -Text ([string]$text) -Patterns @(Get-Prop $a $list | Where-Object { $_ })) }
        foreach ($t in $Tasks) { if (& $any $t.TaskName 'tasks') { & $give 'Task' "scheduled task $($t.TaskPath)$($t.TaskName)" $t } }
        foreach ($r in $RunKeys) { if (& $any $r.Name 'runValues') { & $give 'Run' "startup entry $($r.Name)" $r } }
        foreach ($f in @(Get-Prop $a 'folders')) { if ($f) { $p = [Environment]::ExpandEnvironmentVariables($f); if (& $Exists $p) { & $give 'Folder' "folder $p" $p } } }
        foreach ($p in $Processes) { if (& $any $p.Name 'processes') { & $give 'Process' "running program $($p.Name) (PID $($p.ProcessId))" $p } }
        foreach ($i in $Instances) { if (@(Get-Prop $a 'clientIds') -contains "$($i.ClientId)".ToLower() -or (& $any $i.CallbackHost 'hosts') -or (& $any $i.ImagePath 'commands')) { & $give 'Client' "ScreenConnect client $($i.ClientId) ($($i.CallbackHost))" $i } }
        foreach ($c in ($Connections | Where-Object { & $any $_.RemoteAddress 'hosts' } | Select-Object -Property RemoteAddress -Unique)) { & $give 'Connection' "connection to $($c.RemoteAddress)" $c }
        foreach ($e in $Events) { if ((& $any $e.Message 'events')) { & $give 'Event' "$($e.Source) $($e.Time.ToString('yyyy-MM-dd HH:mm')): $($e.Message)" $e } }
    }
}

Export-ModuleMember -Function *
