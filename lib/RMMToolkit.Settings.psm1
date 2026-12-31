#Requires -Version 5.1
<#
    RMMToolkit.Settings.psm1
    ------------------------
    READ-ONLY. Settings a visitor may have changed (hosts file, proxy, DNS,
    browser policies, protections that were switched off), commands somebody was
    told to paste, and the list of everything RMM-Fix.ps1 can put right.
    Needs RMMToolkit.Common.psm1 to be imported first.

    Every check returns findings: Severity, Category, Title, Detail, Fix.
    The reading and the judging are apart, so the judging is unit tested.
#>

Set-StrictMode -Version 2.0

function New-SettingFinding {
    param([string]$Severity, [string]$Category, [string]$Title, [string]$Detail = '', $Fix = $null)
    [pscustomobject]@{ Severity = $Severity; Category = $Category; Title = $Title; Detail = $Detail; Fix = $Fix }
}

function Get-SidUser([string]$Sid) {
    # The user's folder name; the account itself may be gone
    $v = Get-RegValues HKLM "SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$($Sid -replace '\.rmmtk$', '')"
    if ($v -and $v['ProfileImagePath']) { return ([string]$v['ProfileImagePath'] -split '\\')[-1] }
    return $Sid
}

# ---------------------------------------------------------------------------
# Commands somebody was told to paste ("press Windows+R, paste, press Enter")
# ---------------------------------------------------------------------------

function Get-TypedCommands {
    # What was typed into the Run box, the address bar of File Explorer and PowerShell. Newest first within one place.
    foreach ($sid in (Get-UserHiveSids)) {
        $user = Get-SidUser $sid
        $key = "$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"
        $v = Get-RegValues HKU "$key\RunMRU"
        if ($v) {
            $first = $true
            foreach ($c in ([string]$v['MRUList']).ToCharArray()) {
                if (-not $v["$c"]) { continue }
                [pscustomobject]@{ User = $user; Where = 'Run box'; Command = ([string]$v["$c"] -replace '\\1$', ''); Key = $(if ($first) { "$key\RunMRU" } else { '' }) }
                $first = $false
            }
        }
        $v = Get-RegValues HKU "$key\TypedPaths"
        if ($v) { foreach ($n in 1..25) { if ($v["url$n"]) { [pscustomobject]@{ User = $user; Where = 'File Explorer address bar'; Command = [string]$v["url$n"]; Key = $(if ($n -eq 1) { "$key\TypedPaths" } else { '' }) } } } }
    }
    foreach ($dir in (Get-UserProfileFolders)) {
        $f = Join-Path $dir 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
        if (-not [IO.File]::Exists($f)) { continue }
        try { $lines = @(Get-Content -LiteralPath $f -Tail 500 -ErrorAction Stop) } catch { continue }
        [array]::Reverse($lines)
        $first = $true
        foreach ($l in $lines) { if ($l.Trim()) { [pscustomobject]@{ User = ($dir -split '\\')[-1]; Where = 'PowerShell'; Command = $l; Key = $(if ($first) { $f } else { '' }) }; $first = $false } }
    }
}

function Get-TypedCommandRating {
    <#
        Pure: people type "cmd" or "\\server\share" into the Run box, never a
        command that fetches something. In PowerShell technicians and developers
        do that too, so there it only counts when it also runs what it fetched.
    #>
    param([string]$Command, [string]$Where, [string[]]$Patterns, [string[]]$RunPatterns, [string[]]$LurePatterns)
    $fetches = Test-PatternMatch -Text $Command -Patterns $Patterns; $runs = Test-PatternMatch -Text $Command -Patterns $RunPatterns
    if ($Where -ne 'PowerShell') { if ($fetches -or $runs -or (Test-PatternMatch -Text $Command -Patterns $LurePatterns)) { return 'High' }; return '' }
    if ($runs) { if (Test-PatternMatch -Text $Command -Patterns $LurePatterns) { return 'High' }; return 'Medium' }
    return ''
}

function Get-SuspiciousTypedCommands {
    # Only the ones that matter leave this function: a command history can hold passwords.
    # Windows doesn't record when each was typed; the last write tells it for the newest one.
    param([string[]]$Patterns, [string[]]$RunPatterns, [string[]]$LurePatterns)
    foreach ($c in (Get-TypedCommands)) {
        $sev = Get-TypedCommandRating -Command $c.Command -Where $c.Where -Patterns $Patterns -RunPatterns $RunPatterns -LurePatterns $LurePatterns
        if (-not $sev) { continue }
        $time = if (-not $c.Key) { $null } elseif ($c.Where -eq 'PowerShell') { [IO.File]::GetLastWriteTime($c.Key) } else { Get-RegKeyTime HKU $c.Key }
        [pscustomobject]@{ Severity = $sev; User = $c.User; Where = $c.Where; Command = $c.Command; Time = $time }
    }
}

function Get-RegKeyTime([string]$Hive, [string]$Path) {
    # When a registry key was last written to. Windows keeps this per key, not per value.
    if (-not ('RmmToolkit.KeyTime' -as [type])) {
        Add-Type -Namespace RmmToolkit -Name KeyTime -MemberDefinition @'
[DllImport("advapi32.dll")] static extern int RegQueryInfoKeyW(Microsoft.Win32.SafeHandles.SafeRegistryHandle k, IntPtr a, IntPtr b, IntPtr c, IntPtr d, IntPtr e, IntPtr f, IntPtr g, IntPtr h, IntPtr i, IntPtr j, out long time);
public static long Get(Microsoft.Win32.SafeHandles.SafeRegistryHandle k) { long t; IntPtr z = IntPtr.Zero; return RegQueryInfoKeyW(k, z, z, z, z, z, z, z, z, z, z, out t) == 0 ? t : 0; }
'@
    }
    try { $k = (Get-RegistryHive $Hive).OpenSubKey($Path) } catch { return $null }
    if (-not $k) { return $null }
    try { $t = [RmmToolkit.KeyTime]::Get($k.Handle); if ($t) { return [datetime]::FromFileTime($t) } } finally { $k.Dispose() }
    return $null
}

# ---------------------------------------------------------------------------
# Hosts file
# ---------------------------------------------------------------------------

function Get-HostsPath {
    $v = Get-RegValues HKLM 'SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
    $dir = if ($v -and $v['DataBasePath']) { [Environment]::ExpandEnvironmentVariables([string]$v['DataBasePath']) } else { "$env:SystemRoot\System32\drivers\etc" }
    return Join-Path $dir 'hosts'
}

function Test-PrivateAddress([string]$Address) {
    # Inside the building, or this PC itself
    return $Address -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|127\.|0\.|::1?$|f[cd][0-9a-f]{2}:|fe80:)'
}

function Get-HostsFindings {
    # Pure: what the lines of a hosts file do. Protected = sites a PC needs to stay safe (updates, antivirus).
    param([AllowEmptyCollection()][AllowEmptyString()][string[]]$Lines = @(), [string[]]$Protected = @(), [string]$Path = 'hosts')
    $blocked = [System.Collections.Generic.List[object]]::new(); $sent = [System.Collections.Generic.List[object]]::new(); $others = 0
    foreach ($l in $Lines) {
        if ($l -notmatch '^\s*([0-9a-fA-F:.%]+)\s+([^#]+)') { continue }
        $ip = $Matches[1]
        foreach ($name in ($Matches[2].Trim() -split '\s+')) {
            if ($name -match '^(localhost|broadcasthost|ip6-.*|[^.]+|[\d.]+)$|\.(localhost|local|localdomain|test|internal|lan|home|arpa)$') { continue }
            $x = [pscustomobject]@{ Name = $name; Address = $ip; Line = $l }
            if ($ip -match '^(127\.|0\.|::1?$)') { if (Test-PatternMatch -Text $name -Patterns $Protected) { $blocked.Add($x) } else { $others++ } }
            elseif (-not (Test-PrivateAddress $ip)) { $sent.Add($x) }
        }
    }
    $some = { param($list) (@($list | Select-Object -First 6 | ForEach-Object { $_ }) -join ', ') + $(if (@($list).Count -gt 6) { " and $(@($list).Count - 6) more" }) }
    $fix = { param($set) $rows = @($set | ForEach-Object { $_.Line } | Select-Object -Unique); New-Fix -Kind 'Hosts' -Target $Path -Value ($rows -join "`n") -Text "Remove $(if ($rows.Count -eq 1) { 'this line' } else { "these $($rows.Count) lines" }) from the hosts file" -Data @{ Path = $Path; Lines = $rows } }
    if ($blocked.Count) { New-SettingFinding 'Medium' 'Internet settings' "Updates or antivirus sites are blocked in the hosts file: $(& $some @($blocked | ForEach-Object { $_.Name }))" "$Path. This keeps the PC from protecting itself." (& $fix $blocked) }
    if ($sent.Count) { New-SettingFinding 'Medium' 'Internet settings' "The hosts file sends websites to another address: $(& $some @($sent | ForEach-Object { "$($_.Name) -> $($_.Address)" }))" "$Path. A copy of a website can look exactly like the real one. Some company programs do this on purpose." (& $fix $sent) }
    if ($others) { New-SettingFinding 'Info' 'Internet settings' "The hosts file blocks $others other site$(if ($others -ne 1) { 's' })" "$Path. Usual with ad blockers." }
}

# ---------------------------------------------------------------------------
# Proxy, DNS
# ---------------------------------------------------------------------------

function Get-ProxyFindings {
    # Pure: Values = one user's (or the PC's) "Internet Settings". Whoever runs the proxy sees where the traffic goes.
    param([hashtable]$Values, [string]$Hive, [string]$Path, [string]$User)
    if (-not $Values) { return }
    foreach ($kind in 'proxy', 'script') {
        $value = if ($kind -eq 'proxy') { if ($Values['ProxyEnable'] -eq 1) { [string]$Values['ProxyServer'] } } else { [string]$Values['AutoConfigURL'] }
        if (-not $value) { continue }
        $changes = @(if ($kind -eq 'proxy') { @{ Hive = $Hive; Path = $Path; Name = 'ProxyEnable'; To = 0; Type = 'DWord' } } else { @{ Hive = $Hive; Path = $Path; Name = 'AutoConfigURL'; To = $null } })
        # Windows keeps the same switches a second time, as bits: 2 = proxy, 4 = script
        $changes += @{ Hive = $Hive; Path = "$Path\Connections"; Name = 'DefaultConnectionSettings'; ClearBit = $(if ($kind -eq 'proxy') { 2 } else { 4 }) }
        $own = $value -match '(^|=|//)(127\.|localhost|\[::1\])'
        New-SettingFinding 'Medium' 'Internet settings' "$(if ($kind -eq 'proxy') { 'Web traffic goes through a proxy' } else { 'A script decides where web traffic goes' }): $value ($User)" `
            $(if ($own) { 'A program on this PC handles the traffic. Some antivirus, filter and developer tools do; so does malware.' } else { 'Whoever runs that server sees which sites are visited. Normal in some companies, unusual at home.' }) `
            (New-Fix -Kind 'Registry' -Target "$Hive\$Path\$kind" -Value $value -Text $(if ($kind -eq 'proxy') { 'Switch the proxy off' } else { 'Remove the script address' }) -Data @{ Changes = $changes })
    }
}

function Get-DnsFindings {
    <#
        Pure: Adapters = Name, Guid, Family, Servers (set by hand), Static (fixed
        address). Known = public DNS services everybody uses.
        With a fixed address there is no automatic DNS: going back to it would
        leave the PC without any, so there only the odd server is taken out.
    #>
    param($Adapters = @(), [string[]]$Known = @())
    foreach ($a in $Adapters) {
        $odd = @($a.Servers | Where-Object { $_ -and -not (Test-PrivateAddress $_) -and -not (Test-PatternMatch -Text $_ -Patterns $Known) })
        if (-not $odd) { continue }
        $static = [bool](Get-Prop $a 'Static'); $keep = @(if ($static) { $a.Servers | Where-Object { $odd -notcontains $_ } })
        New-SettingFinding 'Medium' 'Internet settings' "$($a.Name) asks an unusual DNS server: $($odd -join ', ')" "It was set by hand and decides which address every website name leads to. Fine if it belongs to the internet provider; ask or look it up.$(if ($static -and -not $keep) { ' This connection has a fixed address and no other DNS server, so change it by hand, usually to the address of the router.' })" `
            $(if (-not $static -or $keep) { New-Fix -Kind 'Dns' -Target "$($a.Guid)\$($a.Family)" -Value ($a.Servers -join ',') -Text $(if ($static) { "Ask only $($keep -join ', ')" } else { 'Go back to automatic DNS' }) -Data @{ Guid = $a.Guid; Family = $a.Family; Servers = @($a.Servers); To = $keep; Name = $a.Name } })
    }
}

function Get-DnsAdapters {
    $names = @{}
    foreach ($n in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) { $names[$n.Id] = $n.Name }
    foreach ($f in @('IPv4', 'Tcpip'), @('IPv6', 'Tcpip6')) {
        $root = "SYSTEM\CurrentControlSet\Services\$($f[1])\Parameters\Interfaces"
        foreach ($g in (Get-RegSubKeyNames HKLM $root)) {
            $v = Get-RegValues HKLM "$root\$g"
            if (-not $v -or -not $v['NameServer']) { continue }
            $id = $g.ToUpperInvariant()
            if (-not $names.ContainsKey($id)) { continue }              # an adapter that isn't there any more
            [pscustomobject]@{ Guid = $id; Name = $names[$id]; Family = $f[0]; Static = ($f[0] -eq 'IPv4' -and $v.ContainsKey('EnableDHCP') -and $v['EnableDHCP'] -eq 0); Servers = @(([string]$v['NameServer']) -split '[\s,;]+' | Where-Object { $_ }) }
        }
    }
}

# ---------------------------------------------------------------------------
# Policies: browsers told what to do, protections and tools switched off
# ---------------------------------------------------------------------------

$script:BrowserPolicies = [ordered]@{ 'Google\Chrome' = 'Chrome'; 'Microsoft\Edge' = 'Edge'; 'BraveSoftware\Brave' = 'Brave'; 'Vivaldi' = 'Vivaldi' }
$script:BrowserValues = [ordered]@{ HomepageLocation = 'start page'; NewTabPageLocation = 'new tab page'; DefaultSearchProviderSearchURL = 'search engine'; ProxyServer = 'proxy'; ProxyPacUrl = 'proxy script'; ProxySettings = 'proxy'; CloudManagementEnrollmentToken = 'manager on the internet' }
# What belongs to one of them and goes with it. Whatever stays keeps the browser saying "managed by your organization".
$script:BrowserMore = @{ HomepageLocation = '^HomepageIsNewTabPage$'; DefaultSearchProviderSearchURL = '^DefaultSearchProvider'; ProxyServer = '^Proxy'; ProxyPacUrl = '^Proxy' }

$script:BadExtensions = $null
function Get-BadExtensions {
    # config\bad-extensions.txt: id -> takes passwords?
    if ($null -eq $script:BadExtensions) {
        $h = @{}; foreach ($l in [IO.File]::ReadAllLines([IO.Path]::Combine($PSScriptRoot, '..', 'config', 'bad-extensions.txt'))) { if ($l -match '^([a-p]{32})(\tp)?$') { $h[$Matches[1]] = $l.Length -gt 32 } }
        $script:BadExtensions = $h
    }
    return $script:BadExtensions
}

function Get-BrowserPolicyFindings {
    <#
        Pure except for -Read, which returns the values of a key. An extension
        forced by policy can't be removed by the user and sees every page.
    #>
    param([scriptblock]$Read, [string]$Hive, [string]$Prefix = '', [string]$User = 'all users', [bool]$Managed, [scriptblock]$Keys = { })
    $sev = if ($Managed) { 'Info' } else { 'Medium' }; $bad = Get-BadExtensions
    # Firefox has its own names for the same things
    foreach ($x in @('Extensions\Install', '', 'installs an extension by itself'), @('Homepage', 'URL', 'has a fixed start page')) {
        $key = "${Prefix}SOFTWARE\Policies\Mozilla\Firefox\$($x[0])"; $v = & $Read $Hive $key
        if (-not $v -or $Managed) { continue }
        foreach ($n in $v.Keys) {
            if (-not $v[$n] -or ($x[1] -and $n -ne $x[1])) { continue }
            New-SettingFinding $sev 'Browser' "Firefox $($x[2]): $($v[$n]) ($User)" 'Set as a policy, so the user cannot change it. Unusual on a home PC.' `
                (New-Fix -Kind 'Registry' -Target "$Hive\$key\$n" -Value ([string]$v[$n]) -Text 'Remove the policy' -Data @{ Changes = @(@{ Hive = $Hive; Path = $key; Name = $n; To = $null }) })
        }
    }
    foreach ($b in $script:BrowserPolicies.Keys) {
        $key = "${Prefix}SOFTWARE\Policies\$b"; $name = $script:BrowserPolicies[$b]
        $v = & $Read $Hive "$key\ExtensionInstallForcelist"
        if ($v) {
            foreach ($n in $v.Keys) {
                $id = ([string]$v[$n] -split ';')[0]
                New-SettingFinding $sev 'Browser' "$name is forced to keep an extension: $id ($User)" "Look it up: https://chromewebstore.google.com/detail/$id. The user can't remove it. $(if ($Managed) { 'Set by this company.' } else { 'Only companies do this; on a home PC it is a sign of adware or spyware.' })" `
                    $(if (-not $Managed) { New-Fix -Kind 'Registry' -Target "$Hive\$key\ExtensionInstallForcelist\$n" -Value ([string]$v[$n]) -Text 'Stop forcing it; the browser then removes it' -Data @{ Changes = @(@{ Hive = $Hive; Path = "$key\ExtensionInstallForcelist"; Name = $n; To = $null }) } -On:$bad.ContainsKey($id) })
            }
        }
        # The newer way to do the same
        foreach ($id in @(& $Keys $Hive "$key\ExtensionSettings")) {
            $v = & $Read $Hive "$key\ExtensionSettings\$id"
            if ($Managed -or $id -notmatch '^[a-p]{32}$' -or -not $v -or $v['installation_mode'] -notin 'force_installed', 'normal_installed') { continue }
            New-SettingFinding $sev 'Browser' "$name is forced to keep an extension: $id ($User)" "Look it up: https://chromewebstore.google.com/detail/$id. The user can't remove it. Only companies do this; on a home PC it is a sign of adware or spyware." `
                (New-Fix -Kind 'Registry' -Target "$Hive\$key\ExtensionSettings\$id" -Value ([string]$v['installation_mode']) -Text 'Stop forcing it; the browser then removes it' -Data @{ Changes = @(foreach ($n in $v.Keys) { @{ Hive = $Hive; Path = "$key\ExtensionSettings\$id"; Name = $n; To = $null } }) } -On:$bad.ContainsKey($id))
        }
        # Pages it opens at every start
        $v = & $Read $Hive "$key\RestoreOnStartupURLs"
        if ($v -and -not $Managed) {
            New-SettingFinding $sev 'Browser' "$name always opens these pages: $(@($v.Values) -join ', ') ($User)" 'Set as a policy, so the user cannot change it back. Unusual on a home PC.' `
                (New-Fix -Kind 'Registry' -Target "$Hive\$key\RestoreOnStartupURLs" -Value (@($v.Values) -join ' ') -Text 'Let the user choose again' -Data @{ Changes = @(foreach ($n in $v.Keys) { @{ Hive = $Hive; Path = "$key\RestoreOnStartupURLs"; Name = $n; To = $null } }) + @(@{ Hive = $Hive; Path = $key; Name = 'RestoreOnStartup'; To = $null }) })
        }
        $v = & $Read $Hive $key
        if ($v -and -not $Managed) {
            foreach ($n in $script:BrowserValues.Keys) {
                if (-not $v[$n]) { continue }
                New-SettingFinding $sev 'Browser' "$name has a fixed $($script:BrowserValues[$n]): $($v[$n]) ($User)" 'Set as a policy, so the user cannot change it back. Unusual on a home PC.' `
                    (New-Fix -Kind 'Registry' -Target "$Hive\$key\$n" -Value ([string]$v[$n]) -Text 'Let the user choose again' -Data @{ Changes = @(foreach ($x in $v.Keys) { if ($x -eq $n -or ($script:BrowserMore[$n] -and $x -match $script:BrowserMore[$n])) { @{ Hive = $Hive; Path = $key; Name = $x; To = $null } } }) })
            }
        }
    }
}

function Get-LockoutFindings {
    # Pure except for -Read. Windows tools taken away from the user, so that they can't see or stop what is going on.
    param([scriptblock]$Read, [string]$Hive, [string]$Prefix = '', [string]$User = 'all users', [bool]$Managed)
    foreach ($x in @(@('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableTaskMgr', 'Task Manager'),
                     @('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableRegistryTools', 'The registry editor'),
                     @('SOFTWARE\Policies\Microsoft\Windows\System', 'DisableCMD', 'The command prompt'),
                     @('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoControlPanel', 'Settings and Control Panel'),
                     @('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoRun', 'The Run box'),
                     @('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'DisallowRun', 'Starting certain programs'),
                     @('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'RestrictRun', 'Starting most programs'))) {
        $v = & $Read $Hive "$Prefix$($x[0])"
        if (-not $v -or -not $v[$x[1]]) { continue }
        New-SettingFinding $(if ($Managed) { 'Info' } else { 'High' }) 'Protection' "$($x[2]) is blocked ($User)" $(if ($Managed) { 'Set by this company.' } else { "$($x[1]) = $($v[$x[1]]). Scammers and malware do this so nobody can stop them." }) `
            $(if (-not $Managed) { New-Fix -Kind 'Registry' -Target "$Hive\$Prefix$($x[0])\$($x[1])" -Value ([string]$v[$x[1]]) -Text 'Unblock it' -Data @{ Changes = @(@{ Hive = $Hive; Path = "$Prefix$($x[0])"; Name = $x[1]; To = $null }) } -On })
    }
}

function Get-ProtectionFindings {
    # Pure except for -Read. Protections of the whole PC. OtherFirewall = name of another firewall that is in charge.
    param([scriptblock]$Read, [bool]$Managed, [string]$OtherFirewall = '')
    $k = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $v = & $Read 'HKLM' $k
    if ($v -and $v.ContainsKey('EnableLUA') -and $v['EnableLUA'] -eq 0) {
        New-SettingFinding 'Medium' 'Protection' 'Windows no longer asks before programs change the system (User Account Control is off)' 'Every program gets full rights. Works again after a restart.' `
            (New-Fix -Kind 'Registry' -Target "HKLM\$k\EnableLUA" -Value '0' -Text 'Switch it back on (needs a restart)' -Data @{ Changes = @(@{ Hive = 'HKLM'; Path = $k; Name = 'EnableLUA'; To = 1; Type = 'DWord' }) })
    } elseif ($v -and $v.ContainsKey('ConsentPromptBehaviorAdmin') -and $v['ConsentPromptBehaviorAdmin'] -eq 0) {
        New-SettingFinding 'Medium' 'Protection' 'Programs get administrator rights without asking' 'ConsentPromptBehaviorAdmin = 0. Windows normally shows a question first.' `
            (New-Fix -Kind 'Registry' -Target "HKLM\$k\ConsentPromptBehaviorAdmin" -Value '0' -Text 'Let Windows ask again' -Data @{ Changes = @(@{ Hive = 'HKLM'; Path = $k; Name = 'ConsentPromptBehaviorAdmin'; To = 5; Type = 'DWord' }) })
    }
    foreach ($p in @('StandardProfile', 'Private', 'private'), @('PublicProfile', 'Public', 'public')) {
        $own = & $Read 'HKLM' "SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$($p[0])"
        $pol = & $Read 'HKLM' "SOFTWARE\Policies\Microsoft\WindowsFirewall\$($p[0])"
        $byPolicy = $pol -and $pol.ContainsKey('EnableFirewall')
        $state = if ($byPolicy) { $pol['EnableFirewall'] } elseif ($own -and $own.ContainsKey('EnableFirewall')) { $own['EnableFirewall'] } else { 1 }
        if ($state -ne 0) { continue }
        $changes = @(if ($byPolicy) { @{ Hive = 'HKLM'; Path = "SOFTWARE\Policies\Microsoft\WindowsFirewall\$($p[0])"; Name = 'EnableFirewall'; To = $null } })
        $quiet = $Managed -or $OtherFirewall
        New-SettingFinding $(if ($quiet) { 'Info' } else { 'Medium' }) 'Protection' "Windows Firewall is off on $($p[2]) networks" $(if ($OtherFirewall) { "$OtherFirewall is in charge instead." } elseif ($Managed) { 'Set by this company.' } else { 'Nothing stops connections from outside.' }) `
            $(if (-not $quiet) { New-Fix -Kind 'Firewall' -Target $p[1] -Text 'Switch the firewall back on' -Data @{ Profile = $p[1]; Changes = $changes } })
    }
    foreach ($s in @(@('SOFTWARE\Policies\Microsoft\Windows\System', 'EnableSmartScreen', 0), @('SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer', 'SmartScreenEnabled', 'Off'))) {
        $v = & $Read 'HKLM' $s[0]
        if (-not $v -or -not $v.ContainsKey($s[1]) -or "$($v[$s[1]])" -ne "$($s[2])") { continue }
        $change = @{ Hive = 'HKLM'; Path = $s[0]; Name = $s[1]; To = $null }; if ($s[1] -eq 'SmartScreenEnabled') { $change.To = 'Warn'; $change.Type = 'String' }
        New-SettingFinding $(if ($Managed) { 'Info' } else { 'Medium' }) 'Protection' 'Windows no longer warns about unknown downloaded programs (SmartScreen is off)' "$($s[1]) = $($s[2])" `
            $(if (-not $Managed) { New-Fix -Kind 'Registry' -Target "HKLM\$($s[0])\$($s[1])" -Value "$($s[2])" -Text 'Switch the warning back on' -Data @{ Changes = @($change) } })
    }
    # Windows' own list of drivers it refuses to load. Not there = on, or a Windows too old to have it.
    $k = 'SYSTEM\CurrentControlSet\Control\CI\Config'; $v = & $Read 'HKLM' $k
    if ($v -and $v.ContainsKey('VulnerableDriverBlocklistEnable') -and $v['VulnerableDriverBlocklistEnable'] -eq 0) {
        New-SettingFinding $(if ($Managed) { 'Info' } else { 'Medium' }) 'Protection' 'Windows no longer refuses dangerous drivers (its blocklist is off)' 'With such a driver a program can switch off any virus protection. Some fan and overclocking programs ask people to switch the list off.' `
            $(if (-not $Managed) { New-Fix -Kind 'Registry' -Target "HKLM\$k\VulnerableDriverBlocklistEnable" -Value '0' -Text 'Switch the list back on (needs a restart)' -Data @{ Changes = @(@{ Hive = 'HKLM'; Path = $k; Name = 'VulnerableDriverBlocklistEnable'; To = 1; Type = 'DWord' }) } })
    }
}

function Get-BlockRuleFindings {
    <#
        Pure except for -Read and -Keys. Rules (software restriction, AppLocker) that keep Windows'
        own tools or an antivirus from starting. Worms add them so that nobody can clean up. Rules
        that block other programs are normal: protection programs use them too.
    #>
    param([scriptblock]$Read = { param($h, $p) Get-RegValues $h $p }, [scriptblock]$Keys = { param($h, $p) Get-RegSubKeyNames $h $p }, [bool]$Managed)
    $tools = '(^|[\\/*])(powershell|pwsh|cmd|taskmgr|regedit|reg|msconfig|mmc|msiexec|schtasks|sc|net|netsh|MpCmdRun|MsMpEng|SecurityHealth\w*|mbam\w*|mbsetup\w*|MBSetup|adwcleaner\w*|autoruns\w*|procexp\w*|ScreenConnect[\w.]*)(\.(exe|\*))?$|Windows Defender|Malwarebytes|\\(ESET|Avast|AVG|Bitdefender|Kaspersky|Norton|McAfee|Sophos)'
    $hit = [ordered]@{}; $changes = @(); $lock = $false; $pol = 'SOFTWARE\Policies\Microsoft\Windows'
    foreach ($id in (& $Keys 'HKLM' "$pol\Safer\CodeIdentifiers\0\Paths")) {
        $p = "$pol\Safer\CodeIdentifiers\0\Paths\$id"; $v = & $Read 'HKLM' $p
        if ($v -and [string]$v['ItemData'] -match $tools) { $hit[[string]$v['ItemData']] = $true; $changes += @{ Hive = 'HKLM'; Path = $p; Name = 'ItemData'; To = $null } }
    }
    foreach ($kind in 'Exe', 'Msi', 'Script') {
        foreach ($id in (& $Keys 'HKLM' "$pol\SrpV2\$kind")) {
            $v = & $Read 'HKLM' "$pol\SrpV2\$kind\$id"
            if ($v -and [string]$v['Value'] -match 'Action="Deny"') { foreach ($m in [regex]::Matches([string]$v['Value'], '<FilePathCondition\s+Path="([^"]+)"')) { if ($m.Groups[1].Value -match $tools) { $hit[$m.Groups[1].Value] = $true; $lock = $true } } }
        }
    }
    if (-not $hit.Count) { return }
    $names = @($hit.Keys | Select-Object -First 8) -join ', '; if ($hit.Count -gt 8) { $names += " and $($hit.Count - 8) more" }
    New-SettingFinding $(if ($Managed) { 'Info' } else { 'Medium' }) 'Protection' "Rules keep these from starting: $names" $(if ($Managed) { 'Set by this company.' } else { "Worms do this so that nobody can clean up; some protection programs do it too.$(if ($lock) { ' Part of it are AppLocker rules: remove those in Local Security Policy (secpol.msc) or from the management that set them.' })" }) `
        $(if (-not $Managed -and $changes) { New-Fix -Kind 'Registry' -Target "HKLM\$pol\Safer" -Value ($changes.Path -join '|') -Text 'Take these rules away (works after a restart)' -Data @{ Changes = $changes } })
}

function Get-SettingFindings {
    # All of the above for this PC and every user. Needs RMMToolkit.Hidden.psm1.
    param($Watchlist)
    $managed = Test-ManagedPC -Watchlist $Watchlist
    $read = { param($h, $p) Get-RegValues $h $p }; $keys = { param($h, $p) Get-RegSubKeyNames $h $p }
    $hosts = Get-HostsPath
    if ($hosts -notlike "$env:SystemRoot\*") {
        New-SettingFinding 'High' 'Internet settings' "Windows uses a hosts file in an unusual place: $hosts" 'It decides where website names lead. Malware moves it to hide its own version.' `
            (New-Fix -Kind 'Registry' -Target 'HKLM\Tcpip\DataBasePath' -Value $hosts -Text 'Use Windows'' own hosts file again (after a restart)' -Data @{ Changes = @(@{ Hive = 'HKLM'; Path = 'SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; Name = 'DataBasePath'; To = '%SystemRoot%\System32\drivers\etc'; Type = 'ExpandString' }) } -On)
    }
    if ([IO.File]::Exists($hosts)) { Get-HostsFindings -Lines ([IO.File]::ReadAllLines($hosts, [Text.Encoding]::GetEncoding(28591))) -Protected @($Watchlist.protectedSites) -Path $hosts }
    Get-DnsFindings -Adapters @(Get-DnsAdapters) -Known @($Watchlist.knownDnsServers)
    $fw = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName FirewallProduct -ErrorAction SilentlyContinue | ForEach-Object { $_.displayName })[0]
    Get-ProtectionFindings -Read $read -Managed $managed -OtherFirewall $fw
    $inet = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'
    Get-BrowserPolicyFindings -Read $read -Keys $keys -Hive HKLM -Managed $managed
    Get-LockoutFindings -Read $read -Hive HKLM -Managed $managed
    Get-BlockRuleFindings -Managed $managed
    foreach ($sid in (Get-UserHiveSids)) {
        $user = Get-SidUser $sid
        Get-ProxyFindings -Values (Get-RegValues HKU "$sid\$inet") -Hive HKU -Path "$sid\$inet" -User $user
        Get-BrowserPolicyFindings -Read $read -Keys $keys -Hive HKU -Prefix "$sid\" -User $user -Managed $managed
        Get-LockoutFindings -Read $read -Hive HKU -Prefix "$sid\" -User $user -Managed $managed
    }
}

# ---------------------------------------------------------------------------
# What can be put right: one builder per thing the scan reports
# ---------------------------------------------------------------------------

function Test-FixFile {
    <#
        May this file or folder be moved away by a fix? '' = yes, otherwise why not. Only
        places where users and their downloads live, and never through a link:
        a folder that points to System32 must not make Windows' files a target.
        Directly in C:\Users are the folders of the users, but a file there was put there by somebody.
        Programs = a single file of an installed program may go too: a virus scanner named it.
    #>
    param([string]$Path, [scriptblock]$IsFile = { param($p) [IO.File]::Exists($p) }, [switch]$Programs)
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path -match '(^|\\)\.\.?(\\|$)|[*?"<>|]') { return 'not a full path' }
    if ($Path -match '^[A-Za-z]:\\(Windows|Program Files|Program Files \(x86\)|Recovery|Boot|EFI|\$[^\\]+)(\\|$)' -and -not ($Programs -and $Matches[1] -like 'Program Files*' -and (& $IsFile $Path))) { return 'in a folder of Windows or of installed programs' }
    if ($Path -match '^[A-Za-z]:\\(Users(\\[^\\]+(\\(AppData(\\(Local|LocalLow|Roaming)(\\(Temp|Microsoft|Programs))?)?|Desktop|Documents|Downloads|Pictures|Music|Videos))?)?|ProgramData(\\Microsoft)?|PerfLogs)?\\?$' -and -not (& $IsFile $Path)) { return 'a main folder' }
    $p = $Path
    while ($p -and $p.Length -gt 3) {
        $i = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        if ($i -and (Get-Prop $i 'LinkType') -in 'Junction', 'SymbolicLink') { return "a link: $p" }
        $p = [IO.Path]::GetDirectoryName($p)
    }
    return ''
}

function New-RunValueFix {
    param($Entry, [switch]$On)
    $k = Split-RegPath $Entry.Location
    New-Fix -Kind 'Registry' -Target "$($k.Hive)\$($k.Path)\$($Entry.Name)" -Value $Entry.Command -Text 'Remove it from startup' -Data @{ Changes = @(@{ Hive = $k.Hive; Path = $k.Path; Name = $Entry.Name; To = $null }) } -On:$On
}

function New-FileFix {
    param([string]$Path, [string]$Text = 'Move it to the evidence folder', [switch]$On)
    if (Test-FixFile $Path) { return $null }
    New-Fix -Kind 'File' -Target $Path -Text $Text -Data @{ Path = $Path } -On:$On
}

function New-VirusFix {
    # A file that a virus scanner named. Its content is part of the id: another file at the same place is not what was found.
    param([string]$Path, [string]$Sha)
    if (-not $Sha -or (Test-FixFile $Path -Programs)) { return $null }
    New-Fix -Kind 'File' -Target $Path -Value "virus $Sha" -Text 'Stop it and move it to the evidence folder' -Data @{ Path = $Path; Virus = $true }
}

function Save-VirusFinds {
    # What the last virus scan found, for later scans and for the removal. Only administrators can change it: a fix moves what it names. Finds = Name, Path, Sha
    # possible-tools.json holds what Select-UnknownRemote found: once the PC is offline nothing is connected any more.
    param([Parameter(Mandatory)][string]$OutputRoot, [string]$Scanner, $Finds = @(), [string]$File = 'virus-finds.json')
    Save-AdminFile -Path (Join-Path $OutputRoot $File) -Text (ConvertTo-Json -Depth 4 -InputObject ([pscustomobject][ordered]@{ Computer = $env:COMPUTERNAME; Time = (Get-Date).ToString('o'); Scanner = $Scanner; Finds = @($Finds) }))
}

function Get-VirusFinds {
    # Those of them that are still here unchanged, each with its Fix ($null where only the scanner itself should touch it)
    param([Parameter(Mandatory)][string]$OutputRoot, [string]$File = 'virus-finds.json')
    $x = Read-AdminFile (Join-Path $OutputRoot $File)
    foreach ($f in @(Get-Prop $x 'Finds')) {
        if (-not $f -or -not [IO.File]::Exists([string]$f.Path) -or (Get-FileHashSafe $f.Path) -ne $f.Sha) { continue }
        [pscustomobject]@{ Name = [string]$f.Name; Path = [string]$f.Path; Sha = [string]$f.Sha; Note = [string](Get-Prop $f 'Note'); Scanner = [string]$x.Scanner; Title = "$($f.Name) in $($f.Path)"; Fix = (New-VirusFix $f.Path $f.Sha) }
    }
}

function Select-UnknownRemote {
    <#
        Pure. Programs that start by themselves and are connected to the internet right now, and are none of the
        tools already known: what a remote tool that nobody has a name for looks like. Whether they are signed
        is asked afterwards. Starts = Path and What for everything that starts by itself. Known = process ids.
    #>
    param($Processes = @(), $Connections = @(), $Starts = @(), [int[]]$Known = @())
    $by = @{}; foreach ($p in $Processes) { if ($p) { $by[[int]$p.ProcessId] = $p } }
    $what = @{}; foreach ($s in $Starts) { if ($s -and $s.Path -and -not $what[[string]$s.Path]) { $what[[string]$s.Path] = [string]$s.What } }
    $seen = @{}
    foreach ($c in $Connections) {
        if (-not $c -or $c.State -ne 'Established' -or (Test-PrivateAddress $c.RemoteAddress) -or $Known -contains [int]$c.OwningProcess) { continue }
        $p = $by[[int]$c.OwningProcess]; if (-not $p -or -not $p.ExecutablePath -or $seen[$p.ExecutablePath]) { continue }
        # Itself, or started by a program next to it that does
        $why = $what[$p.ExecutablePath]; $q = $p
        for ($i = 0; -not $why -and $i -lt 3; $i++) {
            $q = $by[[int]$q.ParentProcessId]; if (-not $q -or -not $q.ExecutablePath) { break }
            if ($p.ExecutablePath.StartsWith(($q.ExecutablePath -replace '[^\\]+$'), [StringComparison]::OrdinalIgnoreCase)) { $why = $what[$q.ExecutablePath] }
        }
        if (-not $why) { continue }
        $seen[$p.ExecutablePath] = $true
        [pscustomobject]@{ Path = [string]$p.ExecutablePath; What = $why; To = [string]$c.RemoteAddress; Port = [int]$c.RemotePort }
    }
}

function Get-HelperKind {
    # What a helper program that scammers bring along is for, judged by its file name. Nothing for everything else.
    param([string]$Name, $Watchlist)
    if (Test-PatternMatch -Text $Name -Patterns @($Watchlist.passwordToolFiles)) { return [pscustomobject]@{ Category = 'Snooping'; What = 'Program that reads passwords and browser data'; Why = 'Treat every password saved on this PC as stolen, unless you ran it yourself.' } }
    if (Test-PatternMatch -Text $Name -Patterns @($Watchlist.defenderToolFiles)) { return [pscustomobject]@{ Category = 'Defender'; What = 'Program that switches the virus protection off'; Why = 'Check that virus protection is on, and run a full scan.' } }
    if (Test-PatternMatch -Text $Name -Patterns @($Watchlist.pinToolFiles)) { return [pscustomobject]@{ Category = 'Snooping'; What = 'Fake Windows question that asks for the PIN or password'; Why = 'Treat the Windows PIN and password as known: change both, and everywhere else they are used.' } }
    if (Test-PatternMatch -Text $Name -Patterns @($Watchlist.coverToolFiles)) { return [pscustomobject]@{ Category = 'Hiding'; What = 'Program that covers up what a visitor does'; Why = 'It hides the mouse, the remote tool''s banner or the whole screen, so that nobody at the PC sees what is being done.' } }
    if (Test-PatternMatch -Text $Name -Patterns @($Watchlist.hidingToolFiles)) { return [pscustomobject]@{ Category = 'Hiding'; What = 'Tool that hides programs from the uninstall list'; Why = 'Programs may be installed that the list doesn''t show.' } }
}

function Get-ZipNames {
    # The names of the files in a zip. Reads its table of contents only; nothing is unpacked, and a file that lies only in the cloud is not fetched.
    param([string]$Path, [int]$Most = 5000)
    try {
        if ([int][IO.File]::GetAttributes($Path) -band 0x441000) { return }     # offline, or fetched when opened
        Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem -ErrorAction Stop
        $zip = [IO.Compression.ZipFile]::OpenRead($Path)
        try { $zip.Entries | Select-Object -First $Most | ForEach-Object { $_.FullName } } finally { $zip.Dispose() }
    } catch { }     # not a zip, protected or in use
}

function Get-ZipVerdict {
    # Pure. Does a zip hold programs that visitors bring along, or a program that pretends to be a document? Kind and Items, or nothing.
    param([string[]]$Names, $Watchlist)
    $hits = @(foreach ($n in $Names) {
        $leaf = ($n -split '[\\/]')[-1]; if (-not $leaf) { continue }
        $k = Get-HelperKind $leaf $Watchlist
        if (-not $k -and $leaf -match '\.(pdf|docx?|xlsx?|jpe?g|png)\.(exe|scr|com|msi|vbs|hta|lnk|bat|cmd)$') { $k = [pscustomobject]@{ Category = 'Download'; What = 'Program that pretends to be a document'; Why = 'Opening it starts a program.' } }
        if ($k) { [pscustomobject]@{ Kind = $k; Name = $leaf } }
    })
    if ($hits) { [pscustomobject]@{ Kind = $hits[0].Kind; Items = @($hits | ForEach-Object { $_.Name } | Sort-Object -Unique) } }
}

function Get-HelperPatterns($Watchlist) { @($Watchlist.hidingToolFiles) + @($Watchlist.passwordToolFiles) + @($Watchlist.pinToolFiles) + @($Watchlist.coverToolFiles) + @($Watchlist.defenderToolFiles) }

function Test-UnwantedFile {
    # Would the scan report this file or folder again? Judged by its name, place and signature.
    param([string]$Path, $Config)
    $w = $Config.Watchlist; $name = ($Path -split '\\')[-1]
    if (Get-HelperKind $name $w) { return $true }
    if ($name -like '*.sys') { return [bool](Find-BadDriver $Path) }
    if (@(Get-Prop $w 'knownAttacks' | ForEach-Object { Get-Prop $_ 'folders' } | Where-Object { $_ -and [Environment]::ExpandEnvironmentVariables($_) -ieq $Path }).Count) { return $true }
    if ([IO.Directory]::Exists($Path)) { return $false }
    if ($name -like '*.zip' -and (Get-ZipVerdict @(Get-ZipNames $Path) $w)) { return $true }
    $dir = [IO.Path]::GetDirectoryName($Path).TrimEnd('\')
    if (@($w.suspiciousDropLocations | Where-Object { $_.TrimEnd('\') -ieq $dir }).Count -and (Test-PatternMatch -Text $name -Patterns @($w.suspiciousDropFileNames))) { return $true }
    return (Get-DownloadVerdict -Path $Path -Config $Config).Severity -in 'High', 'Medium'
}

function Get-DownloadVerdict {
    # A downloaded program judged by what it really is. Also used by the scan. Needs RMMToolkit.Tools.psm1.
    param([string]$Path, $Config)
    $id = Get-FileIdentity $Path
    $hit = Get-ProgramVendor -Path $Path -Index $Config.Index -Identity { param($p) Get-FileIdentity $p }
    $r = Get-DownloadRating -Name (($Path -split '\\')[-1]) -Signed ([bool]($id -and $id.Signer)) -ToolName $(if ($hit) { $hit.Vendor.name }) -Renamed ([bool]($hit -and $hit.Renamed)) -LureNames @($Config.Watchlist.lureFileNames)
    [pscustomobject]@{ Severity = $r.Severity; Why = $r.Why; Signer = $(if ($id) { [string]$id.Signer } else { '' }); Tool = $(if ($hit) { $hit.Vendor.key } else { '' }); ToolName = $(if ($hit) { $hit.Vendor.name } else { '' }) }
}

function New-TaskFix { param($Task, [switch]$On) New-Fix -Kind 'Task' -Target "$($Task.TaskPath)$($Task.TaskName)" -Value $Task.Actions -Text 'Delete the scheduled task' -Data @{ Task = $Task } -On:$On }

function Test-ServiceOff($Service) { (Get-Prop $Service 'StartMode') -eq 'Disabled' -and (Get-Prop $Service 'State') -ne 'Running' }

function New-ServiceFix {
    # Stopped and disabled, not deleted: that can be undone completely. Windows' own are left out, unless they only start a command.
    param($Service, [switch]$On)
    if (Test-ServiceOff $Service) { return $null }
    $path = Get-CommandTargetPath $Service.PathName
    if (($path -like "$env:SystemRoot\*" -or $path -notmatch '\\') -and -not (Get-Prop $Service 'Hidden') -and $path -notmatch '(^|\\)(cmd|powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript|msiexec|conhost)(\.exe)?$') { return $null }
    New-Fix -Kind 'Service' -Target $Service.Name -Value $Service.PathName -Text 'Stop the service and keep it from starting' -Data @{ Name = $Service.Name } -On:$On
}

function New-LogonFix {
    param($Entry, [switch]$On)
    $k = Split-RegPath $Entry.Location
    $change = @{ Hive = $k.Hive; Path = $k.Path; Name = $(if ($Entry.Kind -eq 'IFEO') { 'Debugger' } else { $Entry.Name }); To = $null }
    if ($Entry.Kind -ne 'IFEO' -and $k.Hive -eq 'HKLM') { $change.To = if ($Entry.Name -eq 'Shell') { 'explorer.exe' } else { "$env:SystemRoot\system32\userinit.exe," }; $change.Type = 'String' }
    New-Fix -Kind 'Registry' -Target "$($Entry.Location)\$($change.Name)" -Value $Entry.Value -Text $(if ($Entry.Kind -eq 'IFEO') { "Let $($Entry.Name) start normally again" } else { 'Put Windows'' own value back' }) -Data @{ Changes = @($change) } -On:$On -Final:($Entry.Kind -eq 'IFEO')      # putting a back door back would only get the toolkit stopped by the antivirus
}

function New-WmiFix { param($Consumer, [switch]$On) New-Fix -Kind 'Wmi' -Target "$($Consumer.Class)\$($Consumer.Name)" -Value ([string]$Consumer.Command) -Text 'Remove the hidden startup' -Data @{ Class = $Consumer.Class; Name = $Consumer.Name } -On:$On }

function New-ExclusionFix { param([string]$Kind, [string]$Name) New-Fix -Kind 'Exclusion' -Target "$Kind\$Name" -Text 'Let Defender check it again' -Data @{ Kind = $Kind; Name = $Name } }

function New-DefenderFix {
    # Switched off by a policy value or by the setting itself
    $p = 'SOFTWARE\Policies\Microsoft\Windows Defender'
    New-Fix -Kind 'Defender' -Target 'Real-time protection' -Text 'Switch virus protection back on' -On -Final -Data @{ Changes = @(
        @{ Hive = 'HKLM'; Path = $p; Name = 'DisableAntiSpyware'; To = $null }, @{ Hive = 'HKLM'; Path = $p; Name = 'DisableAntiVirus'; To = $null },
        @{ Hive = 'HKLM'; Path = "$p\Real-Time Protection"; Name = 'DisableRealtimeMonitoring'; To = $null }) }
}

function New-AccountFix {
    # Offered for enabled local accounts, never for the one in use or Windows' own. The customer has to say it isn't theirs.
    param($User, [string[]]$InUse = @())
    if (-not $User -or -not $User.Enabled -or "$($User.SID)" -match '-(500|501|503|504)$' -or $InUse -contains "$($User.SID)") { return $null }
    New-Fix -Kind 'Account' -Target "$($User.SID)" -Value $User.Name -Text 'Disable the account (its files stay)' -Data @{ Sid = "$($User.SID)"; Name = $User.Name }
}

function Get-SidsInUse {
    # Accounts that are signed in, and the one running this
    @(Get-UserHiveSids | Where-Object { $_ -notlike '*.rmmtk' }) + @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
}

function Get-FixCandidates {
    <#
        Everything on this PC that a fix exists for, read again from Windows.
        RMM-Fix.ps1 only acts on what it finds here itself; what a file on disk
        claims about an item is never enough.
    #>
    param($Collected)
    $d = $Collected.Data
    $give = { param($fix, $title) if ($fix) { $fix | Add-Member -NotePropertyName Title -NotePropertyValue $title -Force; $fix } }
    foreach ($x in $d['RunKeys']) { & $give (New-RunValueFix $x) "Startup entry '$($x.Name)': $($x.Command)" }
    foreach ($x in $d['Startup']) { & $give (New-FileFix (Join-Path $x.Location $x.Name) 'Remove it from startup') "Startup folder '$($x.Name)'$(if ($x.Target) { ": $($x.Target)" })" }
    foreach ($x in $d['Tasks']) { & $give (New-TaskFix $x) "Scheduled task '$($x.TaskPath)$($x.TaskName)': $($x.Actions)" }
    foreach ($x in $d['Services']) { & $give (New-ServiceFix $x) "Service '$($x.Name)': $($x.PathName)" }
    foreach ($x in $d['Logon']) { & $give (New-LogonFix $x) "$(if ($x.Kind -eq 'IFEO') { "Starting $($x.Name) runs something else" } else { "Windows sign-in setting $($x.Name)" }): $($x.Value)" }
    foreach ($w in $d['Wmi']) { foreach ($x in $w.Consumers) { & $give (New-WmiFix $x) "Hidden WMI startup: $($x.Name)" } }
    foreach ($x in $d['BuiltIn']) { & $give (Get-Prop $x 'Fix') $x.Title }
    foreach ($x in $d['Settings']) { & $give $x.Fix $x.Title }
    foreach ($x in $d['Drivers']) { & $give $x.Fix $x.Title }
    foreach ($x in $d['Hidden']) { & $give (New-HiddenStartFix $x) (Get-HiddenStartTitle $x) }
    foreach ($x in $d['Browser']) { & $give (Get-BrowserFix $x) (Get-BrowserTitle $x) }
    $def = @($d['Defender'])[0]
    if ($def) {
        foreach ($k in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension') { foreach ($n in $def.$k) { & $give (New-ExclusionFix $k $n) "Defender is told to ignore: $n" } }
        if ($def.Available -and -not $def.RealTimeProtectionEnabled) { & $give (New-DefenderFix) 'Virus protection (Defender real-time) is off' }
    }
    $inUse = Get-SidsInUse
    foreach ($a in $d['Accounts']) { foreach ($u in $a.LocalUsers) { & $give (New-AccountFix $u $inUse) "Account '$($u.Name)'" } }
}

function Get-FixWork {
    # The readers Get-FixCandidates needs, for Invoke-ParallelCollect (argument: Watchlist)
    [ordered]@{
        RunKeys  = { Get-RunKeyEntries }
        Startup  = { Get-StartupFolderEntries }
        Tasks    = { Get-ScheduledTaskInventory }
        Services = { Get-ServiceInventory }
        Logon    = { Get-LogonHijackEntries }
        Wmi      = { Get-WmiPersistence }
        Defender = { Get-DefenderStatus }
        Accounts = { Get-LocalAdminInventory }
        BuiltIn  = { Get-BuiltInRemoteAccess -DomainJoined ([bool](Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain) }
        Settings = { param($Watchlist) Get-SettingFindings -Watchlist $Watchlist }
        Hidden   = { param($Watchlist) Get-HiddenStarts -Watchlist $Watchlist -All }
        Browser  = { Get-BrowserItems }
        Drivers  = { Get-DriverFindings }
    }
}

Export-ModuleMember -Function *
