#Requires -Version 5.1
<#
    RMMToolkit.Traces.psm1
    ----------------------
    What Windows still remembers about a program besides its files, service and
    startup entries: firewall rules, link handlers, shortcuts, drivers, sign-in
    add-ons, event-log sources, antivirus exclusions, settings keys.
    Uninstallers leave many of these behind. READ-ONLY: finds them and says to
    which tool they belong. Removing is done by RMMToolkit.Removal.psm1.

    Left alone on purpose: Prefetch, UserAssist, event logs and other history.
    That is evidence of what happened, not a leftover.

    Needs RMMToolkit.Common.psm1 and RMMToolkit.Tools.psm1 to be imported first.
#>

Set-StrictMode -Version 2.0

# The order they are removed in: what gives access first
$script:TraceKinds = [ordered]@{
    'Sign-in add-on'      = 'sign-in add-on'
    'Safe Mode start'     = 'Safe Mode start'
    'Firewall rule'       = 'firewall rule'
    'Antivirus exclusion' = 'antivirus exclusion'
    'Printer'             = 'printer'
    'Driver package'      = 'driver package'
    'Driver'              = 'driver'
    'System file'         = 'file in the Windows folder'
    'Shortcut'            = 'shortcut'
    'Link handler'        = 'link handler'
    'File type'           = 'file type'
    'App path'            = 'app path'
    'Browser entry'       = 'entry in the list of browsers'
    'Default app'         = 'entry in the list of default apps'
    'Component'           = 'component registration'
    'Event source'        = 'event-log source'
    'Settings'            = 'settings key'
}
function Get-TraceKinds { $script:TraceKinds }

function New-Trace {
    # Key = full registry path, Value = value name (or the .inf name of a driver package), Detail = what it is linked to
    param([string]$Kind, [string]$Name, [string]$Path = '', [string]$Key = '', [string]$Value = '', [string]$Detail = '')
    [pscustomobject][ordered]@{ Kind = $Kind; Name = $Name; Path = $Path; Key = $Key; Value = $Value; Detail = $Detail }
}

function ConvertTo-ProgramPath {
    # The file a registry value points to: command lines, file:/// addresses, %variables%, bare names in System32
    param([string]$Text)
    if (-not $Text) { return '' }
    $t = [Environment]::ExpandEnvironmentVariables($Text.Trim())
    if ($t -match '^file:/+([A-Za-z]:.+)$') { return ($Matches[1] -replace '/', '\') }
    $p = Get-CommandTargetPath $t
    if ($p -match '^(System32|SysWOW64)\\') { return "$env:SystemRoot\$p" }
    if ($p -and $p -notmatch '\\' -and $p -match '\.(dll|exe|sys)$') { return "$env:SystemRoot\System32\$p" }
    return $p
}

# ---------------------------------------------------------------------------
# Reading: one collector per place, run side by side with the tool snapshot
# ---------------------------------------------------------------------------

function Get-TraceWork {
    [ordered]@{
        TraceFirewall  = { Get-FirewallTraces }
        TraceClasses   = { Get-ClassTraces }
        TraceShortcuts = { Get-ShortcutTraces }
        TraceDrivers   = { Get-DriverTraces }
        TraceSystem    = { Get-SystemTraces }
        TraceDefender  = { Get-ExclusionTraces }
    }
}

function Get-FirewallTraces {
    $k = 'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
    $v = Get-RegValues HKLM $k
    if (-not $v) { return }
    foreach ($n in $v.Keys) {
        $s = [string]$v[$n]
        if ($s -notmatch '\|App=([^|]+)') { continue }
        $app = [Environment]::ExpandEnvironmentVariables($Matches[1])      # a plain path, not a command line
        New-Trace 'Firewall rule' $(if ($s -match '\|Name=([^|]+)') { $Matches[1] } else { $n }) $app "HKEY_LOCAL_MACHINE\$k" $n $s
    }
}

function Get-ClassRoots {
    [pscustomobject]@{ Hive = 'HKLM'; Path = 'SOFTWARE\Classes'; Full = 'HKEY_LOCAL_MACHINE\SOFTWARE\Classes' }
    foreach ($sid in (Get-UserHiveSids)) { [pscustomobject]@{ Hive = 'HKU'; Path = "${sid}_Classes"; Full = "HKEY_USERS\${sid}_Classes" } }
}

function Get-ClassTraces {
    # Link handlers (anydesk:), file types and components, except those that belong to Windows itself
    $windows = "$env:SystemRoot\"
    $default = { param($key, $sub, $name = '') $k = $key.OpenSubKey($sub); if ($k) { try { [string]$k.GetValue($name) } finally { $k.Dispose() } } }
    foreach ($r in (Get-ClassRoots)) {
        $root = (Get-RegistryHive $r.Hive).OpenSubKey($r.Path)
        if (-not $root) { continue }
        $own = @{}
        try {
            foreach ($c in 'CLSID', 'WOW6432Node\CLSID') {
                $list = $root.OpenSubKey($c)
                if (-not $list) { continue }
                foreach ($id in $list.GetSubKeyNames()) {
                    $file = & $default $list "$id\InprocServer32"
                    if ($file -match '(^|\\)mscoree\.dll$') {
                        # A .NET class: its file is in CodeBase. Without one Windows only knows the assembly's name.
                        $file = & $default $list "$id\InprocServer32" 'CodeBase'
                        if (-not $file) {
                            $asm = ((& $default $list "$id\InprocServer32" 'Assembly') -split ',')[0].Trim()
                            if ($asm -and $asm -notmatch '^(System|Microsoft|mscorlib|Windows|Presentation|UIAutomation|EnvDTE)') { $own[$id] = $true; New-Trace 'Component' $id '' "$($r.Full)\$c\$id" '' "assembly:$asm" }
                            continue
                        }
                    }
                    if (-not $file) { $file = & $default $list "$id\LocalServer32" }
                    if (-not $file -or $file -notmatch '[\\/]') { continue }
                    $p = ConvertTo-ProgramPath $file
                    if (-not $p -or $p.StartsWith($windows, [StringComparison]::OrdinalIgnoreCase)) { continue }
                    $own[$id] = $true
                    New-Trace 'Component' $id $p "$($r.Full)\$c\$id"
                }
                $list.Dispose()
            }
            foreach ($c in 'TypeLib', 'WOW6432Node\TypeLib') {
                $list = $root.OpenSubKey($c)
                if (-not $list) { continue }
                foreach ($id in $list.GetSubKeyNames()) {
                    $lib = $list.OpenSubKey($id); if (-not $lib) { continue }
                    $file = foreach ($ver in $lib.GetSubKeyNames()) { foreach ($w in 'win32', 'win64') { & $default $lib "$ver\0\$w" } }
                    $lib.Dispose()
                    $file = @($file | Where-Object { $_ })[0]
                    if (-not $file) { continue }
                    $p = [Environment]::ExpandEnvironmentVariables($file) -replace '(\.\w+)\\\d+$', '$1'      # "x.dll\2" = the second library inside x.dll
                    if ($p -match '^[A-Za-z]:\\' -and -not $p.StartsWith($windows, [StringComparison]::OrdinalIgnoreCase)) { New-Trace 'Component' $id $p "$($r.Full)\$c\$id" '' 'typelib' }
                }
                $list.Dispose()
            }
            foreach ($n in $root.GetSubKeyNames()) {
                if ($n -match '^(\*|CLSID|Interface|TypeLib|AppID|WOW6432Node|Installer|Local Settings|ActivatableClasses|PackagedCom|Extensions|MIME|Record|AppX.*)$') { continue }
                $cmd = & $default $root "$n\shell\open\command"
                $p = if ($cmd) { ConvertTo-ProgramPath $cmd } else { '' }
                if ($p -and $p.StartsWith($windows, [StringComparison]::OrdinalIgnoreCase)) { $p = '' }
                if ($n[0] -eq '.') {
                    $prog = & $default $root $n
                    if ($p -or $prog) { New-Trace 'File type' $n $p "$($r.Full)\$n" '' $prog }
                } elseif ($p) { New-Trace 'Link handler' $n $p "$($r.Full)\$n" }
                elseif (-not $cmd) {
                    $id = & $default $root "$n\CLSID"
                    if ($id -and $own.ContainsKey($id)) { New-Trace 'Link handler' $n '' "$($r.Full)\$n" '' $id }
                }
            }
            $apps = $root.OpenSubKey('Applications')
            if ($apps) {
                foreach ($n in $apps.GetSubKeyNames()) { $cmd = & $default $apps "$n\shell\open\command"; if ($cmd) { New-Trace 'Link handler' $n (ConvertTo-ProgramPath $cmd) "$($r.Full)\Applications\$n" } }
                $apps.Dispose()
            }
        } finally { $root.Dispose() }
    }
}

function Get-ShortcutTraces {
    # Start menu, desktop and pinned shortcuts of every user. The Startup folder has its own list.
    $roots = @("$env:ProgramData\Microsoft\Windows\Start Menu", "$env:PUBLIC\Desktop")
    foreach ($u in (Get-UserProfileFolders)) {
        $roots += 'AppData\Roaming\Microsoft\Windows\Start Menu', 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch', 'Desktop' | ForEach-Object { Join-Path $u $_ }
        $roots += @([IO.Directory]::GetDirectories($u, 'OneDrive*') | ForEach-Object { "$_\Desktop" })
    }
    $shell = New-Object -ComObject WScript.Shell
    foreach ($r in $roots) {
        if (-not [IO.Directory]::Exists($r)) { continue }
        $deep = $r -notmatch '\\Desktop$'
        foreach ($f in (Get-ChildItem -LiteralPath $r -Recurse:$deep -File -Force -ErrorAction SilentlyContinue)) {
            if ($f.Extension -ne '.lnk' -or $f.FullName -match '\\Start Menu\\Programs\\Startup\\') { continue }
            $l = try { $shell.CreateShortcut($f.FullName) } catch { $null }
            # The working folder too: a tool's "Read me" may open in WordPad
            if ($l -and $l.TargetPath) { New-Trace 'Shortcut' $f.BaseName ([string]$l.TargetPath) $f.FullName '' ([string]$l.WorkingDirectory) }
        }
    }
}

function Get-DriverTraces {
    # Driver packages by the maker named in their .inf file (the tool pnputil prints in the user's language), then the drivers they installed
    foreach ($f in [IO.Directory]::GetFiles("$env:SystemRoot\INF", 'oem*.inf')) {
        try { $t = [IO.File]::ReadAllText($f) } catch { continue }
        if ($t -notmatch '(?mi)^\s*Provider\s*=\s*"?([^"\r\n;]+)') { continue }
        $maker = $Matches[1].Trim()
        if ($maker -match '^%(.+)%$' -and $t -match ('(?mi)^\s*"?' + [regex]::Escape($Matches[1]) + '"?\s*=\s*"?([^"\r\n]+)')) { $maker = $Matches[1].Trim() }
        New-Trace 'Driver package' $maker $f '' ([IO.Path]::GetFileName($f)) $(if ($t -match '(?mi)^\s*CatalogFile[^=\r\n]*=\s*"?([^"\r\n;]+)') { $Matches[1].Trim() })
    }
    $root = 'SYSTEM\CurrentControlSet\Services'
    foreach ($n in (Get-RegSubKeyNames HKLM $root)) {
        $v = Get-RegValues HKLM "$root\$n"
        if (-not $v -or $v['Type'] -notin 1, 2 -or -not $v['ImagePath']) { continue }
        $label = [string]$v['DisplayName']
        if ($label -match '^@(?!oem\d)') { continue }      # Windows' own drivers take their name from a Windows file
        New-Trace 'Driver' $n (ConvertTo-ProgramPath ([string]$v['ImagePath'])) "HKEY_LOCAL_MACHINE\$root\$n" '' $(if ($label -match '^@(oem\d+\.inf)') { $Matches[1] })
    }
}

function Get-SystemTraces {
    # Everything that is a handful of registry keys
    $lm = 'HKEY_LOCAL_MACHINE'; $cv = 'Microsoft\Windows\CurrentVersion'
    foreach ($s in 'SOFTWARE', 'SOFTWARE\WOW6432Node') {
        foreach ($n in (Get-RegSubKeyNames HKLM "$s\$cv\App Paths")) { $v = Get-RegValues HKLM "$s\$cv\App Paths\$n"; if ($v -and $v['']) { New-Trace 'App path' $n (ConvertTo-ProgramPath ([string]$v[''])) "$lm\$s\$cv\App Paths\$n" } }
    }
    foreach ($sid in (Get-UserHiveSids)) {
        foreach ($n in (Get-RegSubKeyNames HKU "$sid\SOFTWARE\$cv\App Paths")) { $v = Get-RegValues HKU "$sid\SOFTWARE\$cv\App Paths\$n"; if ($v -and $v['']) { New-Trace 'App path' $n (ConvertTo-ProgramPath ([string]$v[''])) "HKEY_USERS\$sid\SOFTWARE\$cv\App Paths\$n" } }
    }
    # What a browser registers to be offered as the default one. The second list points to the first.
    foreach ($r in @(,@('HKLM', 'SOFTWARE', "$lm\SOFTWARE")) + @(,@('HKLM', 'SOFTWARE\WOW6432Node', "$lm\SOFTWARE\WOW6432Node")) + @(foreach ($sid in (Get-UserHiveSids)) { ,@('HKU', "$sid\SOFTWARE", "HKEY_USERS\$sid\SOFTWARE") })) {
        foreach ($n in (Get-RegSubKeyNames $r[0] "$($r[1])\Clients\StartMenuInternet")) {
            $v = Get-RegValues $r[0] "$($r[1])\Clients\StartMenuInternet\$n\shell\open\command"
            if ($v -and $v['']) { New-Trace 'Browser entry' $n (ConvertTo-ProgramPath ([string]$v[''])) "$($r[2])\Clients\StartMenuInternet\$n" }
        }
        $v = Get-RegValues $r[0] "$($r[1])\RegisteredApplications"
        foreach ($n in @(if ($v) { $v.Keys })) { if ([string]$v[$n] -match '\\StartMenuInternet\\([^\\]+)\\') { New-Trace 'Default app' $n '' "$($r[2])\RegisteredApplications" $n $Matches[1] } }
    }
    foreach ($p in 'Credential Providers', 'Credential Provider Filters', 'PLAP Providers') {
        foreach ($id in (Get-RegSubKeyNames HKLM "SOFTWARE\$cv\Authentication\$p")) {
            $label = Get-RegValues HKLM "SOFTWARE\$cv\Authentication\$p\$id"
            $com = Get-RegValues HKLM "SOFTWARE\Classes\CLSID\$id\InprocServer32"
            New-Trace 'Sign-in add-on' $(if ($label -and $label['']) { [string]$label[''] } else { $id }) $(if ($com) { ConvertTo-ProgramPath ([string]$com['']) }) "$lm\SOFTWARE\$cv\Authentication\$p\$id" '' $id
        }
    }
    foreach ($log in (Get-RegSubKeyNames HKLM 'SYSTEM\CurrentControlSet\Services\EventLog')) {
        foreach ($n in (Get-RegSubKeyNames HKLM "SYSTEM\CurrentControlSet\Services\EventLog\$log")) {
            $v = Get-RegValues HKLM "SYSTEM\CurrentControlSet\Services\EventLog\$log\$n"
            $file = if ($v) { ([string]$v['EventMessageFile'] -split ';')[0] } else { '' }
            New-Trace 'Event source' $n (ConvertTo-ProgramPath $file) "$lm\SYSTEM\CurrentControlSet\Services\EventLog\$log\$n"
        }
    }
    foreach ($m in 'Network', 'Minimal') { foreach ($n in (Get-RegSubKeyNames HKLM "SYSTEM\CurrentControlSet\Control\SafeBoot\$m")) { if ($n[0] -ne '{') { New-Trace 'Safe Mode start' $n '' "$lm\SYSTEM\CurrentControlSet\Control\SafeBoot\$m\$n" } } }
    foreach ($n in (Get-RegSubKeyNames HKLM 'SYSTEM\CurrentControlSet\Control\Print\Printers')) {
        $v = Get-RegValues HKLM "SYSTEM\CurrentControlSet\Control\Print\Printers\$n"
        New-Trace 'Printer' $n '' "$lm\SYSTEM\CurrentControlSet\Control\Print\Printers\$n" '' $(if ($v) { [string]$v['Printer Driver'] })
    }
}

function Get-ExclusionTraces {
    # Folders and programs Microsoft Defender was told to ignore. Readable by administrators only.
    $p = $null
    if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) { try { $p = Get-MpPreference -ErrorAction Stop } catch { $p = $null } }
    $all = Get-DefenderExclusions $p
    foreach ($k in 'ExclusionPath', 'ExclusionProcess') {
        foreach ($x in $all.$k) {
            New-Trace 'Antivirus exclusion' $x ([Environment]::ExpandEnvironmentVariables($x).TrimEnd('\', '*')) '' $k
        }
    }
}

# ---------------------------------------------------------------------------
# Whose is it?
# ---------------------------------------------------------------------------

function Test-TraceKeyRemovable {
    <#
        Pure safety rule: which registry keys cleanup may delete. Only a single
        entry inside one of the known lists, never a list itself, and settings
        keys only when the tool's own rules name them.
    #>
    param([string]$Key, [string[]]$Settings = @())
    $lm = '^HKEY_LOCAL_MACHINE\\'; $sid = '(\.DEFAULT|(S-1-5-\d[\d-]*|S-1-12-1-[\d-]+)(\.rmmtk)?)'; $guid = '\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}'
    $cv = 'SOFTWARE\\(WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion'
    if ($Key -match '[\r\n]' -or $Key.EndsWith('\')) { return $false }
    if ($Key -match "$lm$cv\\Authentication\\(Credential Providers|Credential Provider Filters|PLAP Providers)\\$guid$") { return $true }
    if ($Key -match "^(HKEY_LOCAL_MACHINE|HKEY_USERS\\$sid)\\$cv\\App Paths\\[^\\]+$") { return $true }
    if ($Key -match "^(HKEY_LOCAL_MACHINE|HKEY_USERS\\$sid)\\SOFTWARE\\(WOW6432Node\\)?Clients\\StartMenuInternet\\[^\\]+$") { return $true }
    if ($Key -match "${lm}SYSTEM\\CurrentControlSet\\Services\\EventLog\\[^\\]+\\[^\\]+$") { return $true }
    if ($Key -match "${lm}SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\(Network|Minimal)\\[^\\{]+$") { return $true }
    if ($Key -match '^(HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes|HKEY_USERS\\S-1-[\d-]+(\.rmmtk)?_Classes)\\(.+)$') {
        $rest = $Matches[3]
        if ($rest -match "^(WOW6432Node\\)?(CLSID|TypeLib|Interface)\\$guid$") { return $true }
        if ($rest -match '^Applications\\[^\\]+\.exe$') { return $true }
        if ($rest -match '\\') { return $false }
        # Names Windows and every browser rely on stay, whoever they point to
        return $rest -notmatch '^(\*|\.|CLSID|Interface|TypeLib|AppID|Installer|WOW6432Node|Local Settings|Applications|Directory|Folder|Drive|Unknown|AllFilesystemObjects|SystemFileAssociations|https?|ftp|mailto|tel|file|ms-.*|(html?|url|exe|com|bat|cmd|lnk|msc|msi|reg|txt|vbs|js|ps1|scr|pif|dll|sys|inf|zip|pdf|rdp)(file)?|\.(html?|url|exe|com|bat|cmd|lnk|msc|msi|reg|txt|log|csv|json|xml|ini|vbs|js|ps1|scr|pif|dll|sys|inf|zip|pdf|rdp|png|jpe?g|gif|mp[34]|docx?|xlsx?))$'
    }
    foreach ($r in $Settings) {
        if ((Test-CleanupRegistryRule $r) -and $Key -match ('^(HKEY_LOCAL_MACHINE|HKEY_USERS\\' + $sid + ')\\SOFTWARE\\(WOW6432Node\\)?' + [regex]::Escape($r) + '$')) { return $true }
    }
    return $false
}

function Test-ToolOwnsTrace {
    <#
        Does this trace belong to the tool? Decided by where it points: into the
        tool's folder, at its program, or at its installer. By name only for
        things that have no path (drivers' maker, printers, Safe Mode, event source).
    #>
    param(
        [Parameter(Mandatory)]$Trace, [Parameter(Mandatory)]$Vendor, [Parameter(Mandatory)]$Index,
        [string[]]$Folders = @(), [string[]]$Files = @(), [string[]]$Codes = @(), [string[]]$Services = @(),
        [scriptblock]$Identity = { param($p) Get-FileIdentity $p },
        $Only = (New-SignatureIndex ([pscustomobject]@{ vendors = @($Vendor) }))       # this tool's own patterns; pass it when asking often
    )
    $named = { param($text, $fields) foreach ($f in $fields) { if (Find-RmmVendor -Signatures $Only -Text $text -Field $f) { return $true } }; return $false }
    switch ($Trace.Kind) {
        'Driver package'  { return (& $named $Trace.Name @('signers', 'names', 'products')) }
        'Printer'         { return (& $named $Trace.Detail @('names', 'products')) -or (& $named $Trace.Name @('names', 'products')) }
        'Shortcut'        { foreach ($f in $Folders) { if ($f -and $Trace.Detail -and "$($Trace.Detail.TrimEnd('\'))\".StartsWith("$($f.TrimEnd('\'))\", [StringComparison]::OrdinalIgnoreCase)) { return $true } } }
        'Safe Mode start' { return $Services -contains $Trace.Name -or (& $named $Trace.Name @('services')) }
        'Component'       { if ($Trace.Detail -like 'assembly:*') { $a = $Trace.Detail.Substring(9); foreach ($f in $Folders) { foreach ($x in 'dll', 'exe') { if (Test-Path -LiteralPath "$f\$a.$x" -PathType Leaf) { return $true } } }; return $false } }
        'Event source'    {
            if ($Services -contains $Trace.Name) { return $true }
            # By its name alone only when its file is gone or is a part of Windows: the maker's other programs (a viewer) use similar names
            $gone = -not $Trace.Path -or $Trace.Path -like "$env:SystemRoot\*" -or -not (Test-Path -LiteralPath $Trace.Path -PathType Leaf)
            if ($gone -and (& $named $Trace.Name @('services', 'names'))) { return $true }
        }
    }
    $p = $Trace.Path
    if (-not $p -or $p -notmatch '\\') { return $false }
    foreach ($f in $Folders) { if ($f -and ($p -ieq $f -or $p.StartsWith("$($f.TrimEnd('\'))\", [StringComparison]::OrdinalIgnoreCase))) { return $true } }
    if ($Files -contains $p) { return $true }
    foreach ($c in $Codes) { if ($c -and $p.IndexOf($c, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
    $hit = Get-ProgramVendor -Path $p -Index $Index -Identity $Identity -NameOnly:($Trace.Kind -ne 'Sign-in add-on')
    if (-not $hit -or $hit.Vendor.key -ne $Vendor.key) { return $false }
    # A folder name alone is not enough while the program is still there and says nothing about this tool
    return $hit.How -ne 'folder' -or -not $hit.Identity
}

function Test-ScreenConnectTrace {
    # Pure: does this trace belong to one of these ScreenConnect clients? With -Shared also to ScreenConnect in general.
    param([Parameter(Mandatory)]$Trace, [string[]]$Ids = @(), [string[]]$Folders = @(), [bool]$Shared = $false)
    if ($Trace.Kind -in 'Driver package', 'Driver', 'Printer') { return $false }
    foreach ($f in $Folders) { if ($f -and $Trace.Path -and $Trace.Path.StartsWith("$($f.TrimEnd('\'))\", [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    foreach ($i in $Ids) { if ($i -and ($Trace.Name -ieq "sc-$i" -or "$($Trace.Name) $($Trace.Path)" -match [regex]::Escape("($i)"))) { return $true } }
    if (-not $Shared) { return $false }
    return $Trace.Name -match '^ScreenConnect' -or $Trace.Name -match '^sc-[0-9a-f]{16}$' -or $Trace.Path -match '\\ScreenConnect( Client \(|\.)[^\\]*(\\|$)|\\scre\.\.[a-z]+_[0-9a-f]{16}_'
}

function Select-Traces {
    <#
        Pure: the traces -Owns says yes to, plus what is linked to those: file
        types of its link handlers, handlers of its components, drivers of its
        driver packages. In the order they should be removed.
    #>
    param([AllowEmptyCollection()][object[]]$Traces = @(), [Parameter(Mandatory)][scriptblock]$Owns)
    $mine = [System.Collections.Generic.List[object]]::new(); $rest = [System.Collections.Generic.List[object]]::new()
    $ids = @{}; $progs = @{}; $infs = @{}; $apps = @{}
    foreach ($t in $Traces) {
        if (-not (& $Owns $t)) { $rest.Add($t); continue }
        $mine.Add($t)
        switch ($t.Kind) { 'Component' { $ids[$t.Name] = $true } 'Sign-in add-on' { if ($t.Detail) { $ids[$t.Detail] = $true } } 'Link handler' { $progs[$t.Name] = $true } 'Browser entry' { $apps[$t.Name] = $true } 'Driver package' { $infs[$t.Value] = $true } }
    }
    foreach ($t in $rest) { if ($t.Kind -eq 'Link handler' -and $t.Detail -and $ids.ContainsKey($t.Detail)) { $mine.Add($t); $progs[$t.Name] = $true } }
    foreach ($t in $rest) {
        if (-not $t.Detail) { continue }
        if (($t.Kind -eq 'Default app' -and $apps.ContainsKey($t.Detail)) -or ($t.Kind -eq 'File type' -and -not $t.Path -and $progs.ContainsKey($t.Detail)) -or ($t.Kind -eq 'Driver' -and $infs.ContainsKey($t.Detail)) -or ($t.Kind -eq 'Component' -and $ids.ContainsKey($t.Name))) { $mine.Add($t) }
    }
    $order = @($script:TraceKinds.Keys)
    $mine | Sort-Object { $order.IndexOf($_.Kind) }, Name, Key, Value
}

function Get-ToolTraces {
    # Everything Windows remembers about one tool. -Tool may be $null: then it is what stayed behind after the tool itself went.
    param([Parameter(Mandatory)]$Vendor, [Parameter(Mandatory)]$Index, [AllowEmptyCollection()][object[]]$Traces = @(), $Tool = $null)
    $folders = @(); $files = @(); $codes = @(); $services = @()
    if ($Tool) {
        $folders = @($Tool.Folders); $services = @($Tool.Services | ForEach-Object { $_.Name })
        $files = @(@($Tool.Files) + @($Tool.Services | ForEach-Object { Get-CommandTargetPath $_.PathName }) + @($Tool.Processes | ForEach-Object { $_.ExecutablePath }) | Where-Object { $_ -and $_ -match '\\' } | Select-Object -Unique)
        $codes = @(@($Tool.Uninstall | ForEach-Object { $_.KeyName }) + @($Tool.Msi | ForEach-Object { $_.ProductCode }) | Where-Object { $_ -match '^\{[0-9A-Fa-f-]{36}\}$' } | Select-Object -Unique)
    }
    $only = New-SignatureIndex ([pscustomobject]@{ vendors = @($Vendor) })
    $own = @(Select-Traces -Traces $Traces -Owns { param($t) Test-ToolOwnsTrace -Trace $t -Vendor $Vendor -Index $Index -Folders $folders -Files $files -Codes $codes -Services $services -Only $only })
    $extra = @($own | Where-Object { $_.Kind -in 'Sign-in add-on', 'Driver' } | ForEach-Object { $_.Path })
    $own
    Get-InterfaceTraces @($own | Where-Object { $_.Detail -eq 'typelib' })
    Get-SystemFileTraces -Vendor $Vendor -Index $Index -Candidates $extra
    Get-SettingsTraces -Rules @(Get-Prop $Vendor 'regKeys')
}

function Get-InterfaceTraces($TypeLibs) {
    # The interfaces described by these type libraries. There are tens of thousands on a PC, so only read when a tool registered some.
    $ids = @{}; foreach ($t in $TypeLibs) { $ids[$t.Name] = $true }
    if (-not $ids.Count) { return }
    foreach ($r in @($TypeLibs | ForEach-Object { $_.Key -replace '\\(WOW6432Node\\)?TypeLib\\[^\\]+$', '' } | Select-Object -Unique)) {
        $hive = if ($r -like 'HKEY_USERS\*') { 'HKU' } else { 'HKLM' }; $path = $r -replace '^[^\\]+\\', ''
        foreach ($c in 'Interface', 'WOW6432Node\Interface') {
            $list = (Get-RegistryHive $hive).OpenSubKey("$path\$c")
            if (-not $list) { continue }
            foreach ($i in $list.GetSubKeyNames()) {
                $k = $list.OpenSubKey("$i\TypeLib"); if (-not $k) { continue }
                $id = [string]$k.GetValue(''); $k.Dispose()
                if ($id -and $ids.ContainsKey($id)) { New-Trace 'Component' $i '' "$r\$c\$i" '' 'interface' }
            }
            $list.Dispose()
        }
    }
}

function Get-SystemFileTraces {
    # Files the tool put into the Windows folder: named in its signature, or used by its sign-in add-on or driver
    param([Parameter(Mandatory)]$Vendor, [Parameter(Mandatory)]$Index, [string[]]$Candidates = @())
    $places = "$env:SystemRoot\System32", "$env:SystemRoot\SysWOW64", "$env:SystemRoot\System32\drivers"
    # A file Windows still loads at sign-in (LSA package) must stay until it is unregistered
    $lsa = Get-LsaAuthenticationPackages
    # (names as Windows stores them: "msv1_0", "tool.dll", or an empty pair of quotes)
    $loaded = @(@($lsa.AuthenticationPackages) + @($lsa.SecurityPackages) + @($lsa.NotificationPackages) | Where-Object { $_ } | ForEach-Object { $_ -replace '^.*\\|\.dll$|"', '' } | Where-Object { $_ })
    $known = @(foreach ($n in @(Get-Prop $Vendor 'systemFiles' | Where-Object { $_ })) { foreach ($d in $places) { "$d\$n" } })
    foreach ($f in (@($Candidates) + $known | Where-Object { $_ } | Select-Object -Unique)) {
        if (-not [IO.File]::Exists($f) -or $places -notcontains [IO.Path]::GetDirectoryName($f) -or $loaded -contains [IO.Path]::GetFileNameWithoutExtension($f)) { continue }
        $id = Get-FileIdentity $f
        # Drivers carry Microsoft's signature, so there the driver's own registration has already said whose it is
        $hit = Get-ProgramVendor -Path $f -Index $Index -Identity { param($p) Get-FileIdentity $p }
        if (($hit -and $hit.Vendor.key -eq $Vendor.key) -or ($Candidates -contains $f -and $id -and $id.Company -notmatch '^Microsoft')) { New-Trace 'System file' ([IO.Path]::GetFileName($f)) $f }
    }
}

function Get-SettingsTraces {
    param([string[]]$Rules)
    $roots = @([pscustomobject]@{ Hive = 'HKLM'; Path = 'SOFTWARE'; Full = 'HKEY_LOCAL_MACHINE\SOFTWARE' })
    foreach ($s in @('.DEFAULT', 'S-1-5-19', 'S-1-5-20') + @(Get-UserHiveSids)) { $roots += [pscustomobject]@{ Hive = 'HKU'; Path = "$s\SOFTWARE"; Full = "HKEY_USERS\$s\SOFTWARE" } }
    foreach ($r in ($Rules | Where-Object { $_ })) {
        foreach ($x in $roots) { foreach ($w in '', 'WOW6432Node\') {
            if ($null -ne (Get-RegValues $x.Hive "$($x.Path)\$w$r")) { New-Trace 'Settings' $r '' "$($x.Full)\$w$r" }
        } }
    }
}

function Test-TracePresent {
    # Is it still there right now?
    param([Parameter(Mandatory)]$Trace)
    $split = { param($k) if ($k -match '^HKEY_LOCAL_MACHINE\\(.+)$') { 'HKLM', $Matches[1] } elseif ($k -match '^HKEY_USERS\\(.+)$') { 'HKU', $Matches[1] } }
    switch ($Trace.Kind) {
        'Shortcut'            { return [IO.File]::Exists($Trace.Key) }
        'System file'         { return [IO.File]::Exists($Trace.Path) }
        'Driver package'      { return [IO.File]::Exists($Trace.Path) }
        'Antivirus exclusion' { return @(Get-ExclusionTraces | Where-Object { $_.Name -eq $Trace.Name -and $_.Value -eq $Trace.Value }).Count -gt 0 }
        { $_ -in 'Firewall rule', 'Default app' } { $h = & $split $Trace.Key; $v = Get-RegValues $h[0] $h[1]; return $null -ne $v -and $v.ContainsKey($Trace.Value) }
        default               { $h = & $split $Trace.Key; return $null -ne (Get-RegValues $h[0] $h[1]) }
    }
}

function Format-Trace {
    # One line for previews, verification and reports
    param([Parameter(Mandatory)]$Trace)
    $what = "$($Trace.Kind): $($Trace.Name)"
    switch ($Trace.Kind) {
        'Settings'       { "$($Trace.Kind): $($Trace.Key)" }
        'Shortcut'       { "$($Trace.Kind): $($Trace.Key)" }
        'System file'    { "$($Trace.Kind): $($Trace.Path)" }
        'Driver package' { "$what ($($Trace.Value))" }
        default          { $what }
    }
}

Export-ModuleMember -Function *
