#Requires -Version 5.1
<#
    RMMToolkit.Common.psm1
    ----------------------
    Shared, READ-ONLY helpers for the RMM incident toolkit: logging, config,
    signature matching, and everything that reads the system.

    Nothing in this module changes system state. Every function here only
    reads (registry, CIM/WMI, files, event logs) and returns objects.
    What counts as a remote tool lives in RMMToolkit.Tools.psm1; state changes
    live exclusively in RMMToolkit.Removal.psm1 and the cleanup scripts.
#>

Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'RMMToolkit.MySettings.psm1') -Force -DisableNameChecking -Global

# ---------------------------------------------------------------------------
# Logging / output folder / live progress
# ---------------------------------------------------------------------------

$script:LogWriter = $null
$script:ProgressWriter = $null

function Open-SharedWriter {
    # Append writer that lets the window (or Notepad) read the file while a script is still writing it
    param([Parameter(Mandatory)][string]$Path)
    $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
    $w = New-Object IO.StreamWriter($fs, (New-Object Text.UTF8Encoding($true)))
    $w.AutoFlush = $true
    return $w
}

function Initialize-TriageOutput {
    [CmdletBinding()]
    param(
        [string]$Root = 'C:\Users\Public\RMM-Triage',
        [string]$Label = 'triage',
        [string]$ProgressFile = ''      # the window passes a file here and shows what is written to it
    )
    $stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
    $folder = Join-Path $Root ('{0}_{1}_{2}' -f $env:COMPUTERNAME, $Label, $stamp)
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
    $script:LogWriter = Open-SharedWriter (Join-Path $folder 'technician-log.txt')
    if ($ProgressFile) { try { $script:ProgressWriter = Open-SharedWriter $ProgressFile } catch { $script:ProgressWriter = $null } }
    Write-TriageLog "Output folder: $folder"
    return $folder
}

function Write-TriageLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Message,
        [ValidateSet('INFO','WARN','HIGH','ACTION','OK','ERROR')][string]$Level = 'INFO'
    )
    $line = '{0} [{1,-6}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    $color = switch ($Level) {
        'HIGH'   { 'Red' }
        'ERROR'  { 'Red' }
        'WARN'   { 'Yellow' }
        'ACTION' { 'Cyan' }
        'OK'     { 'Green' }
        default  { 'Gray' }
    }
    Write-Host $line -ForegroundColor $color
    if ($script:LogWriter) { $script:LogWriter.WriteLine($line) }
    if ($script:ProgressWriter) { $script:ProgressWriter.WriteLine("L|$Level|$($Message -replace '\s*[\r\n]+\s*', ' ')") }
}

$script:Steps = [System.Collections.Generic.List[object]]::new()

function Write-ToolkitProgress {
    # One step of the run: a heading in the log, and percent + text for the window
    param([Parameter(Mandatory)][ValidateRange(0,100)][int]$Percent, [Parameter(Mandatory)][string]$Text, [switch]$NoLog)
    if ($script:ProgressWriter) { $script:ProgressWriter.WriteLine("P|$Percent|$Text") }
    if ($NoLog) { return }
    Write-TriageLog "--- $Text ---"
    $script:Steps.Add([pscustomobject]@{ Name = $Text; At = [datetime]::UtcNow })
}

function Get-StepSeconds {
    # How long each step of this run took, up to now
    $r = [ordered]@{}
    for ($i = 0; $i -lt $script:Steps.Count; $i++) {
        $end = if ($i + 1 -lt $script:Steps.Count) { $script:Steps[$i + 1].At } else { [datetime]::UtcNow }
        $r[$script:Steps[$i].Name] = [Math]::Round([double]$r[$script:Steps[$i].Name] + ($end - $script:Steps[$i].At).TotalSeconds, 1)
    }
    $r
}

function New-Finding {
    param(
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][ValidateSet('High','Medium','Low','Info')][string]$Severity,
        [Parameter(Mandatory)][string]$Title,
        [string]$Vendor = '',
        [string]$Detail = '',
        $Data = $null,
        $Fix = $null,
        [switch]$Past          # about something that happened, nothing on the PC to change
    )
    [pscustomobject][ordered]@{
        Category = $Category
        Severity = $Severity
        Vendor   = $Vendor
        Title    = $Title
        Detail   = $Detail
        Data     = $Data
        Fix      = $Fix
        Past     = [bool]$Past
    }
}

function Get-FixId {
    # The same item gets the same id in the scan and in RMM-Fix.ps1; a changed one gets another
    param([string]$Kind, [string]$Target, [string]$Value)
    $text = "$Kind|$Target|$Value".ToLowerInvariant() -replace '(s-1-[\d-]+)\.rmmtk', '$1'
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return 'fix:' + ((-join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)) | ForEach-Object { $_.ToString('x2') })).Substring(0, 12)) } finally { $sha.Dispose() }
}

# The one place for the version. Building a release checks it against CHANGELOG.md.
function Get-ToolkitVersion { '2.13.0' }

function New-Fix {
    <#
        How a finding can be put right. Kind and Data say what RMM-Fix.ps1 does,
        Text says it to the technician. On = ticked from the start, for things
        nobody wants to keep. Final = there is no undo, because nobody should want one.
    #>
    param([Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Target, [string]$Value = '', [Parameter(Mandatory)][string]$Text, [hashtable]$Data = @{}, [switch]$On, [switch]$Final)
    [pscustomobject]@{ Id = (Get-FixId $Kind $Target $Value); Kind = $Kind; Target = ($Target -replace '(S-1-[\d-]+)\.rmmtk', '$1'); Text = $Text; On = [bool]$On; Final = [bool]$Final; Data = $Data }
}

function Split-RegPath {
    # Any way of writing a registry path -> Hive (HKLM or HKU) and Path
    param([Parameter(Mandatory)][string]$Path)
    if ($Path -notmatch '^(?:Registry::)?(HKEY_LOCAL_MACHINE|HKLM|HKEY_USERS|HKU):?\\(.+)$') { throw "not a registry path: $Path" }
    $hive = $Matches[1]; $rest = $Matches[2].TrimEnd('\')       # the next -match overwrites $Matches
    [pscustomobject]@{ Hive = $(if ($hive -match 'USERS|HKU') { 'HKU' } else { 'HKLM' }); Path = $rest }
}

function Test-LookedFor {
    <#
        Pure. Could Scan have seen what the scan Seen found? Not when it left out that part, and not when
        the file is older than it looked back. Then "not in the list" doesn't mean "gone", nor "new".
        Results of versions before 2.8 don't say how far they looked back.
    #>
    param($Finding, $Seen, $Scan)
    $looked = { param($s, $part) $p = if ($s) { $s.PSObject.Properties['Parts'] }; -not $p -or @($p.Value) -contains $part }
    $of = @{ Files = 'Hiding', 'Files', 'Download', 'New files', 'Snooping'; Browser = 'Browser', 'Last resort' }
    foreach ($part in $of.Keys) { if ($of[$part] -contains $Finding.Category -and (& $looked $Seen $part) -and -not (& $looked $Scan $part)) { return $false } }
    $days = [int](Get-Prop $Scan 'Days')
    if (-not $days -or -not ($Finding.Category -in 'Files', 'Download', 'New files' -or $Finding.Title -like '*, in a zip file: *')) { return $true }
    if ("$(Get-Prop $Finding 'Detail')" -match '(?i)\b(modified|created|saved) (\d{4}-\d\d-\d\d \d\d:\d\d)') { return [datetime]$Matches[2] -ge ([datetime]$Scan.Time).AddDays(-$days) }
    return $days -ge [int](Get-Prop $Seen 'Days')
}

function Get-FindingFix($Finding) {
    # The fix of a finding from a result file, or $null when it has none
    $x = Get-Prop $Finding 'Fix'
    if ($x -and (Get-Prop $x 'Id') -match '^fix:[0-9a-f]{12}$') { return $x }
    return $null
}

function Get-ResultGroup {
    # Which of the three cleanup scripts a target belongs to: sc, fix or tools
    param([string]$Target)
    if ($Target -like 'sc:*') { 'sc' } elseif ($Target -like 'fix:*') { 'fix' } else { 'tools' }
}

function Test-WayIn([string]$Key) {
    # Does this item let somebody in? Then the PC goes offline for the removal and restarts. Settings and adware (keys ad-...) don't.
    return $Key -and $Key -notlike 'fix:*' -and $Key -notlike 'ad-*'
}

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-Prop {
    # Property value or $null. Strict mode throws on a missing property, and JSON objects often lack optional ones.
    param($Object, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

$script:RequiredLists = 'hidingToolFiles', 'passwordToolFiles', 'pinToolFiles', 'coverToolFiles', 'defenderToolFiles', 'suspiciousDropFileNames', 'suspiciousDropLocations', 'lureFileNames', 'suspiciousCommandPatterns', 'scriptHosts',
    'typedCommandPatterns', 'typedRunPatterns', 'typedLurePatterns', 'protectedSites', 'knownDnsServers', 'programAccounts', 'screenBlockerPatterns', 'recentProgramFileNames', 'recentProgramExcludePattern', 'browserDataFileNames', 'sensitiveFileNames', 'expectedLsaAuthenticationPackages', 'knownAttacks'
$script:SignatureFields = 'names', 'services', 'processes', 'paths', 'signers', 'products'

function Import-ToolkitConfig {
    [CmdletBinding()]
    param([string]$ConfigDir = (Join-Path $PSScriptRoot '..\config'))
    # A missing or broken config must stop the run: empty lists silently disable detections
    $ErrorActionPreference = 'Stop'
    $sig = Get-Content -Raw -Encoding UTF8 -Path (Join-Path $ConfigDir 'rmm-signatures.json') | ConvertFrom-Json
    $ioc = Get-Content -Raw -Encoding UTF8 -Path (Join-Path $ConfigDir 'ioc-watchlist.json')  | ConvertFrom-Json
    if (-not @(Get-Prop $sig 'vendors')) { throw 'rmm-signatures.json: the vendors list is missing.' }
    foreach ($p in $script:RequiredLists) { if (-not @(Get-Prop $ioc $p | Where-Object { $_ })) { throw "ioc-watchlist.json: the list '$p' is missing or empty." } }
    # Strip "_comment" placeholder strings from lists
    foreach ($p in 'knownBadHosts','trustedTenantHosts','trustedTools') {
        $list = @(Get-Prop $ioc $p | Where-Object { $_ -and $_ -notlike '_comment*' })
        $ioc | Add-Member -NotePropertyName $p -NotePropertyValue $list -Force
    }
    Merge-MySettings -Watchlist $ioc -Settings (Get-MySettings -ConfigDir $ConfigDir)
    foreach ($p in $ioc.PSObject.Properties) {
        if ($p.Name -notmatch 'Pattern|FileNames|ToolFiles|knownBadHosts|protectedSites|knownDns') { continue }
        foreach ($rx in @($p.Value)) { Assert-Pattern $rx "ioc-watchlist.json, $($p.Name)" }
    }
    foreach ($a in @(Get-Prop $ioc 'knownAttacks' | Where-Object { $_ })) {
        if (-not (Get-Prop $a 'name') -or -not (Get-Prop $a 'advice')) { throw 'ioc-watchlist.json, knownAttacks: every entry needs a name and advice.' }
        foreach ($p in 'hosts', 'tasks', 'runValues', 'processes', 'commands', 'events') { foreach ($rx in @(Get-Prop $a $p | Where-Object { $_ })) { Assert-Pattern $rx "ioc-watchlist.json, knownAttacks, $p" } }
    }
    $known = @($sig.vendors | ForEach-Object { $_.key })
    foreach ($t in $ioc.trustedTools) {
        if ($known -notcontains $t) { throw "trustedTools in ioc-watchlist.json or my-settings.json: '$t' is not a tool key from rmm-signatures.json." }
    }
    $catalogFile = Join-Path $ConfigDir 'lolrmm-catalog.json'
    $catalog = if (Test-Path -LiteralPath $catalogFile) { New-CatalogIndex (Get-Content -Raw -Encoding UTF8 -Path $catalogFile | ConvertFrom-Json) } else { $null }
    [pscustomobject]@{ Signatures = $sig; Index = (New-SignatureIndex $sig); Watchlist = $ioc; Catalog = $catalog }
}

function Assert-Pattern {
    param([string]$Pattern, [string]$Where)
    try { [void](New-Object regex $Pattern) } catch { throw "${Where}: '$Pattern' is not a valid pattern." }
}

function Test-CleanupFolderRule {
    # A folder rule names what cleanup may delete, so it must be specific: no wildcard-only names, no way out of the parent
    param([string]$Rule)
    $leaf = ($Rule -split '\\')[-1]
    return ($Rule -match '^(%(WINDIR|LOCALAPPDATA|USERPROFILE)%\\)?[^\\/:%*?"<>|]+(\\[^\\/:%*?"<>|]+)*(-?\*)?$') -and
           ($Rule -notmatch '(^|\\)\.{1,2}(\\|$)') -and ($leaf.TrimEnd('*').Length -ge 4) -and
           ($Rule -notmatch '^(%(WINDIR|LOCALAPPDATA)%\\)?(System32|SysWOW64|WinSxS|Microsoft.*|Windows.*|Google|Common Files|Packages|Programs|Temp)$') -and
           ($Rule -notmatch '^%USERPROFILE%\\(\.|(AppData|OneDrive|Desktop|Documents|Downloads|Pictures|Music|Videos|Favorites|Contacts|Links|Searches|Saved Games)(\\|$))' -or $Rule -match '^%USERPROFILE%\\AppData\\Roaming\\(?!(Microsoft|Mozilla)(\\|$))')
}

function Test-CleanupRegistryRule {
    # A settings rule names a key that cleanup may delete below SOFTWARE, so it must be the vendor's own
    param([string]$Rule)
    return ($Rule -match '^[^\\*?/]{3,}(\\[^\\*?/]{2,})*$') -and
           ($Rule -notmatch '^(Microsoft.*|Windows.*|Classes|Policies|WOW6432Node|RegisteredApplications|Clients|Google|Citrix|Intel|ODBC|OpenSSH|Oracle|JavaSoft|Mozilla|Adobe|Apple.*|Open Source|VB and VBA Program Settings|Wow.*)$') -and
           ($Rule -notmatch '^(Microsoft|Classes|Policies|WOW6432Node|Clients)\\')
}

function New-SignatureIndex {
    <#
        Turns the vendor list into one regex per field, with a named group per
        vendor. One match then answers "which of the 70 tools is this?" instead
        of trying every pattern of every vendor in turn.
    #>
    param([Parameter(Mandatory)]$Signatures)
    $opt = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
    $vendors = @($Signatures.vendors)
    $byField = @{}
    foreach ($f in $script:SignatureFields) {
        $alts = [System.Collections.Generic.List[string]]::new()
        for ($i = 0; $i -lt $vendors.Count; $i++) {
            $pats = @(Get-Prop $vendors[$i] $f | Where-Object { $_ })
            foreach ($p in $pats) { Assert-Pattern $p "rmm-signatures.json, $($vendors[$i].name), $f" }
            if ($pats) { $alts.Add("(?<v$i>" + (($pats | ForEach-Object { "(?:$_)" }) -join '|') + ')') }
        }
        $byField[$f] = if ($alts.Count) { New-Object regex(($alts -join '|'), $opt) } else { $null }
    }
    foreach ($v in $vendors) {
        foreach ($rule in @(Get-Prop $v 'folders' | Where-Object { $_ })) {
            if (-not (Test-CleanupFolderRule $rule)) { throw "rmm-signatures.json, $($v.name), folders: '$rule' is too broad or not allowed." }
        }
        foreach ($rule in @(Get-Prop $v 'regKeys' | Where-Object { $_ })) {
            if (-not (Test-CleanupRegistryRule $rule)) { throw "rmm-signatures.json, $($v.name), regKeys: '$rule' is too broad or not allowed." }
        }
        foreach ($n in @(Get-Prop $v 'systemFiles' | Where-Object { $_ })) {
            if ($n -notmatch '^[\w\-. ]*\.(dll|exe|sys|del)$') { throw "rmm-signatures.json, $($v.name), systemFiles: '$n' must be a plain file name." }
        }
    }
    [pscustomobject]@{ PSTypeName = 'RmmToolkit.Index'; Vendors = $vendors; Fields = $byField }
}

function New-CatalogIndex {
    # LOLRMM long tail: exact names in a hashtable, the few wildcard names and the display names in one regex each
    param([Parameter(Mandatory)]$Catalog)
    $opt = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
    $programs = @{}; $services = @{}
    $wild = [System.Collections.Generic.List[string]]::new(); $names = [System.Collections.Generic.List[string]]::new()
    $tools = @($Catalog.tools)
    for ($i = 0; $i -lt $tools.Count; $i++) {
        foreach ($p in @(Get-Prop $tools[$i] 'programs')) {
            if (-not $p) { continue }
            if ($p.Contains('*')) { $wild.Add("(?<v$i>^" + ([regex]::Escape($p) -replace '\\\*', '.*') + '$)') } else { $programs[$p] = $i }
        }
        foreach ($s in @(Get-Prop $tools[$i] 'services')) { if ($s) { $services[$s] = $i } }
        foreach ($s in @(Get-Prop $tools[$i] 'names'))    { if ($s) { $names.Add("(?<v$i>^" + [regex]::Escape($s) + '(?=[\s(]|$))') } }
    }
    $make = { param($l) if ($l.Count) { New-Object regex(($l -join '|'), $opt) } else { $null } }
    [pscustomobject]@{ Tools = $tools; Programs = $programs; Services = $services; Wildcards = (& $make $wild); Names = (& $make $names) }
}

# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

function Test-PatternMatch {
    param([string]$Text, [string[]]$Patterns)
    if ([string]::IsNullOrWhiteSpace($Text) -or -not $Patterns) { return $false }
    foreach ($p in $Patterns) {
        if ($p -and $Text -match $p) { return $true }
    }
    return $false
}

function Test-HostListed {
    <#
        Default (known-bad lists): exact or regex match - broad on purpose.
        -Trusted: exact or wildcard (*.mymsp.com) only, so a lookalike host such as
        relay.mymsp.com.evil.net or relay1mymsp.com can never pass as trusted.
    #>
    param([string]$HostName, [string[]]$List, [switch]$Trusted)
    if (-not $HostName) { return $false }
    foreach ($e in $List) {
        if (-not $e) { continue }
        if ($Trusted) { if ($HostName -like $e) { return $true } }
        elseif ($HostName -ieq $e -or $HostName -match $e) { return $true }
    }
    return $false
}

function Test-InScope {
    # True if $Text belongs to one of the targeted client IDs (or all, if $Ids is empty)
    param([string]$Text, [string[]]$Ids)
    if (-not $Ids) { return $true }
    foreach ($id in $Ids) { if ($Text -match [regex]::Escape("($id)")) { return $true } }
    return $false
}

function Get-MatchedIndex {
    # Which named group (v0, v1, ...) of a combined regex matched, or -1
    param([regex]$Regex, [string]$Text)
    if (-not $Regex -or -not $Text) { return -1 }
    $m = $Regex.Match($Text)
    if (-not $m.Success) { return -1 }
    foreach ($n in $Regex.GetGroupNames()) {
        if ($n[0] -eq 'v' -and $m.Groups[$n].Success) { return [int]$n.Substring(1) }
    }
    return -1
}

function Find-RmmVendor {
    <#
        Returns the vendor whose signature matches one of the supplied strings
        for the given field, or $null. Signatures: a parsed rmm-signatures.json
        or (faster) the Index from Import-ToolkitConfig.
    #>
    param(
        [Parameter(Mandatory)]$Signatures,
        [AllowNull()][AllowEmptyString()][string[]]$Text,
        [ValidateSet('names','services','processes','paths','signers','products','any')][string]$Field = 'any'
    )
    $index = if ($Signatures.PSObject.Properties['Fields']) { $Signatures } else { New-SignatureIndex $Signatures }
    $fields = if ($Field -eq 'any') { $script:SignatureFields } else { @($Field) }
    foreach ($f in $fields) {
        foreach ($t in $Text) {
            $i = Get-MatchedIndex $index.Fields[$f] $t
            if ($i -ge 0) { return $index.Vendors[$i] }
        }
    }
    return $null
}

function Find-CatalogTool {
    param($Catalog, [string]$Program, [string]$Service, [string]$DisplayName)
    if (-not $Catalog) { return $null }
    if ($Service -and $Catalog.Services.ContainsKey($Service)) { return $Catalog.Tools[$Catalog.Services[$Service]] }
    if ($Program -and $Catalog.Programs.ContainsKey($Program)) { return $Catalog.Tools[$Catalog.Programs[$Program]] }
    $i = if ($Program) { Get-MatchedIndex $Catalog.Wildcards $Program } else { -1 }
    if ($i -lt 0 -and $DisplayName) { $i = Get-MatchedIndex $Catalog.Names $DisplayName }
    if ($i -ge 0) { return $Catalog.Tools[$i] }
    return $null
}

# ---------------------------------------------------------------------------
# ScreenConnect IOC parsing (pure functions - unit tested)
# ---------------------------------------------------------------------------

function ConvertFrom-ScreenConnectCommandLine {
    <#
        Parses a ScreenConnect client service command line / ImagePath, e.g.

        "C:\Program Files (x86)\ScreenConnect Client (1a2b3c4d5e6f7a8b)\ScreenConnect.ClientService.exe"
          "?e=Access&y=Guest&h=relay.example.com&p=8041&s=0f1e...&k=BgIAAAC...&c=&c=&t="

        Returns the decoded parameters plus the client/instance ID taken from
        the "ScreenConnect Client (xxxx)" folder or service name.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$CommandLine)

    $result = [ordered]@{
        ClientId        = $null   # thumbprint in "ScreenConnect Client (....)"
        Executable      = $null
        InstallFolder   = $null
        SessionType     = $null   # e=  (Access = unattended, Support = one-off, Meeting)
        ClientType      = $null   # y=
        CallbackHost    = $null   # h=
        CallbackPort    = $null   # p=
        SessionId       = $null   # s=
        PublicKeyPrefix = $null   # k=  (first chars only, it is long)
        CustomProperties= @()     # c=
        RawQuery        = $null
    }
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return [pscustomobject]$result }

    if ($CommandLine -match 'ScreenConnect Client \(([0-9a-fA-F]+)\)' -or $CommandLine -match '\(([0-9a-fA-F]{16})\)\\') { $result.ClientId = $Matches[1].ToLower() }

    if ($CommandLine -match '^\s*"?([^"]+?\.exe)"?') {
        $result.Executable = $Matches[1]
        $ix = $result.Executable.LastIndexOf('\')
        if ($ix -gt 0) { $result.InstallFolder = $result.Executable.Substring(0, $ix) }
    }

    $q = $null
    if ($CommandLine -match '\?([^"\s]*=[^"\s]*)') { $q = $Matches[1] }
    if ($q) {
        $result.RawQuery = $q
        $custom = [System.Collections.Generic.List[string]]::new()
        foreach ($pair in ($q -split '&')) {
            if (-not $pair) { continue }
            $kv  = $pair -split '=', 2
            $key = $kv[0]
            $val = if ($kv.Count -gt 1) { [Uri]::UnescapeDataString(($kv[1] -replace '\+',' ')) } else { '' }
            switch -CaseSensitive ($key) {
                'e' { $result.SessionType  = $val }
                'y' { $result.ClientType   = $val }
                'h' { $result.CallbackHost = $val }
                'p' { $result.CallbackPort = $val }
                's' { $result.SessionId    = $val }
                'k' { if ($val) { $result.PublicKeyPrefix = $val.Substring(0, [Math]::Min(32, $val.Length)) } }
                'c' { if ($val) { $custom.Add($val) } }
            }
        }
        $result.CustomProperties = @($custom)
    }
    [pscustomobject]$result
}

function ConvertFrom-PackedGuid {
    <#
        Converts a Windows Installer "packed" GUID (as used under
        HKLM\SOFTWARE\Classes\Installer\Products) back to a normal
        product code {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}.
    #>
    param([Parameter(Mandatory)][string]$Packed)
    if ($Packed -notmatch '^[0-9A-Fa-f]{32}$') { return $null }
    $rev = { param($s) -join ($s.ToCharArray()[($s.Length-1)..0]) }
    $swap = { param($s) $o=''; for ($i=0; $i -lt $s.Length; $i+=2) { $o += $s[$i+1]; $o += $s[$i] }; $o }
    $p = $Packed.ToUpper()
    $g = '{0}-{1}-{2}-{3}-{4}' -f (& $rev $p.Substring(0,8)), (& $rev $p.Substring(8,4)), (& $rev $p.Substring(12,4)),
                                  (& $swap $p.Substring(16,4)), (& $swap $p.Substring(20,12))
    return '{' + $g + '}'
}

function ConvertFrom-InstallDate {
    param([string]$Value)
    if ($Value -match '^\d{8}$') {
        try { return [datetime]::ParseExact($Value, 'yyyyMMdd', $null) } catch { }
    }
    return $null
}

# ---------------------------------------------------------------------------
# Reading things side by side
# ---------------------------------------------------------------------------

function Invoke-ParallelCollect {
    <#
        Runs independent read-only collectors at the same time. A collector that
        fails or hangs is reported in Errors and never blocks the others, so a
        broken WMI or Defender service shows up as "could not be checked"
        instead of silently looking clean.
        Returns Data (name -> array), Errors (name -> message), Seconds.
    #>
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Work,   # name -> scriptblock
        [string[]]$Modules = @(),
        [hashtable]$Arguments = @{},                                   # passed to every collector that declares them
        [int]$Threads = [Math]::Max(2, [Math]::Min(10, [Environment]::ProcessorCount)),
        [int]$TimeoutSeconds = 120,
        [scriptblock]$OnProgress = $null                               # called with (finished, total, names still running)
    )
    $iss = [Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    if ($Modules) { [void]$iss.ImportPSModule($Modules) }
    $pool = [runspacefactory]::CreateRunspacePool(1, $Threads, $iss, $Host)
    $pool.Open()
    $data = @{}; $errors = @{}; $seconds = @{}; $hung = $false
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $jobs = foreach ($name in $Work.Keys) {
        $ps = [powershell]::Create(); $ps.RunspacePool = $pool
        # Each collector times itself, so a slow one can be spotted in the log
        [void]$ps.AddScript("param(`$__a) `$__t = [Diagnostics.Stopwatch]::StartNew(); & {`n$($Work[$name])`n} @__a; `$global:LASTEXITCODE = 0; [pscustomobject]@{ __seconds = `$__t.Elapsed.TotalSeconds }").AddArgument($Arguments)
        [pscustomobject]@{ Name = $name; Shell = $ps; Handle = $ps.BeginInvoke() }
    }
    $jobs = @($jobs); $told = -1
    while ($true) {
        $open = @($jobs | Where-Object { -not $_.Handle.IsCompleted })
        if ($OnProgress -and $told -ne $open.Count) { $told = $open.Count; & $OnProgress ($jobs.Count - $open.Count) $jobs.Count @($open | ForEach-Object { $_.Name }) }
        if (-not $open -or $clock.Elapsed.TotalSeconds -ge $TimeoutSeconds) { break }
        [void]$open[0].Handle.AsyncWaitHandle.WaitOne(150)
    }
    foreach ($j in $jobs) {
        $data[$j.Name] = @()
        if (-not $j.Handle.IsCompleted) {
            $errors[$j.Name] = "no answer after $TimeoutSeconds seconds"; $hung = $true
            [void]$j.Shell.BeginStop($null, $null); continue
        }
        try {
            $all = @($j.Shell.EndInvoke($j.Handle))
            if ($all.Count) { $seconds[$j.Name] = [Math]::Round($all[-1].__seconds, 1); $data[$j.Name] = @($all | Select-Object -SkipLast 1) }
        } catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; $errors[$j.Name] = $e.Message }
        $j.Shell.Dispose()
    }
    if (-not $hung) { $pool.Dispose() }   # disposing a pool with a hung pipeline would wait for it
    [pscustomobject]@{ Data = $data; Errors = $errors; Seconds = $seconds }
}

# ---------------------------------------------------------------------------
# Registry (direct .NET access: 10-50x faster than Get-ItemProperty per key)
# ---------------------------------------------------------------------------

$script:Hives = @{}

function Get-RegistryHive {
    param([ValidateSet('HKLM','HKU')][string]$Hive)
    if (-not $script:Hives.ContainsKey($Hive)) {
        $h = if ($Hive -eq 'HKLM') { [Microsoft.Win32.RegistryHive]::LocalMachine } else { [Microsoft.Win32.RegistryHive]::Users }
        $script:Hives[$Hive] = [Microsoft.Win32.RegistryKey]::OpenBaseKey($h, [Microsoft.Win32.RegistryView]::Registry64)
    }
    return $script:Hives[$Hive]
}

function Get-RegSubKeyNames {
    param([string]$Hive, [string]$Path)
    try { $k = (Get-RegistryHive $Hive).OpenSubKey($Path) } catch { return }
    if ($k) { try { $k.GetSubKeyNames() } finally { $k.Dispose() } }
}

function Get-RegValues {
    # All values of one key as a case-insensitive hashtable, or $null when the key isn't there / isn't readable
    param([string]$Hive, [string]$Path)
    try { $k = (Get-RegistryHive $Hive).OpenSubKey($Path) } catch { return $null }
    if (-not $k) { return $null }
    try { $h = @{}; foreach ($n in $k.GetValueNames()) { $h[$n] = $k.GetValue($n) }; return $h } finally { $k.Dispose() }
}

function Get-UserHiveSids {
    # Signed-in users: local/domain accounts (S-1-5-21) and Microsoft Entra ID accounts (S-1-12-1)
    (Get-RegistryHive HKU).GetSubKeyNames() | Where-Object { $_ -match '^S-1-(5-21|12-1)-[\d-]+(\.rmmtk)?$' }
}

function Mount-UserHives {
    <#
        Loads the registry of users who aren't signed in as HKEY_USERS\<SID>.rmmtk,
        so everything that reads all users sees them too. A look-only run loads a
        copy; -Original (removal) loads the real file. Always pair with
        Dismount-UserHives: Windows can't sign a user in while their file is open.
        Returns Loaded and Failed (user folder names).
    #>
    param([switch]$Original)
    Dismount-UserHives
    $ok = @(); $bad = @(); $reg = "$env:SystemRoot\System32\reg.exe"; $n = 0
    foreach ($u in (Get-UnloadedProfiles -Detailed)) {
        $main = Join-Path $u.Folder 'NTUSER.DAT'
        if (-not [IO.File]::Exists($main)) { continue }      # a leftover entry without a profile
        $done = $false
        foreach ($h in @($main, "$($u.Sid).rmmtk"), @((Join-Path $u.Folder 'AppData\Local\Microsoft\Windows\UsrClass.dat'), "$($u.Sid).rmmtk_Classes")) {
            $file = $h[0]
            if (-not [IO.File]::Exists($file)) { continue }
            if (-not $Original) {
                try {
                    if (-not $script:HiveCopies) { $script:HiveCopies = "$env:SystemRoot\Temp\rmmtk-users-$PID"; New-Item -ItemType Directory -Path $script:HiveCopies -Force | Out-Null; & "$env:SystemRoot\System32\icacls.exe" $script:HiveCopies /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /q *> $null }
                    $copy = Join-Path $script:HiveCopies "$((++$n)).dat"
                    foreach ($x in '', '.LOG1', '.LOG2') { if ([IO.File]::Exists("$file$x")) { [IO.File]::Copy("$file$x", "$copy$x", $true); [IO.File]::SetAttributes("$copy$x", 'Normal') } }
                    $file = $copy
                } catch { continue }
            }
            & $reg load "HKU\$($h[1])" "$file" *> $null
            if ($LASTEXITCODE -eq 0 -and $h[1] -notlike '*_Classes') { $done = $true }
        }
        if ($done) { $ok += $u.Name } else { $bad += $u.Name }
    }
    [pscustomobject]@{ Loaded = $ok; Failed = $bad }
}

function Close-HeldHive {
    <#
        Some service still looks into a registry we loaded, and might until the next
        restart. Windows closes a user's registry by force when it signs them out;
        this does the same. Not while another run of the toolkit has it open.
    #>
    param([Parameter(Mandatory)][string]$Name)
    if (-not ('RmmToolkit.Hive' -as [type])) {
        Add-Type -Namespace RmmToolkit -Name Hive -MemberDefinition @'
[StructLayout(LayoutKind.Sequential)] struct Text { public ushort Length, Max; public IntPtr Chars; }
[StructLayout(LayoutKind.Sequential)] struct Target { public int Size; public IntPtr Root, Name; public uint Attributes; public IntPtr A, B; }
[DllImport("ntdll.dll")] static extern uint NtQueryOpenSubKeysEx(ref Target key, int length, IntPtr buffer, out int needed);
[DllImport("ntdll.dll")] static extern uint NtUnloadKey2(ref Target key, uint flags);
[DllImport("ntdll.dll")] static extern uint RtlAdjustPrivilege(int right, [MarshalAs(UnmanagedType.U1)] bool on, [MarshalAs(UnmanagedType.U1)] bool thread, [MarshalAs(UnmanagedType.U1)] out bool before);
delegate uint Work(ref Target key);
static uint With(string name, Work work) {
    bool before; RtlAdjustPrivilege(18, true, false, out before);
    string path = "\\REGISTRY\\USER\\" + name; Text t = new Text(); t.Length = t.Max = (ushort)(path.Length * 2); t.Chars = Marshal.StringToHGlobalUni(path);
    IntPtr p = Marshal.AllocHGlobal(Marshal.SizeOf(t)); Marshal.StructureToPtr(t, p, false);
    Target k = new Target(); k.Size = Marshal.SizeOf(k); k.Name = p; k.Attributes = 0x40;
    try { return work(ref k); } finally { Marshal.FreeHGlobal(p); Marshal.FreeHGlobal(t.Chars); }
}
// Process numbers of everything that has a key in it open. Null when Windows does not say.
public static int[] Holders(string name) {
    int[] found = null; int size = 65536;
    for (int i = 0; i < 4 && found == null; i++) {
        int needed = 0; IntPtr buffer = Marshal.AllocHGlobal(size);
        uint r = With(name, delegate(ref Target k) { return NtQueryOpenSubKeysEx(ref k, size, buffer, out needed); });
        if (r == 0) { found = new int[Marshal.ReadInt32(buffer)]; for (int n = 0; n < found.Length; n++) found[n] = (int)Marshal.ReadIntPtr(buffer, IntPtr.Size + n * 3 * IntPtr.Size); }
        Marshal.FreeHGlobal(buffer);
        if (r != 0 && needed <= size) break;
        size = needed + 4096;
    }
    return found;
}
public static uint Close(string name) { return With(name, delegate(ref Target k) { return NtUnloadKey2(ref k, 1); }); }
'@
    }
    $ids = [RmmToolkit.Hive]::Holders($Name)
    if ($null -eq $ids) { return }
    $who = @($ids | Where-Object { $_ -ne $PID } | Select-Object -Unique | ForEach-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue })
    if ($who | Where-Object { $_.Name -match '^(powershell|pwsh)' }) { return }
    $names = @($who | ForEach-Object { $w = $_; $of = if ($w.Name -eq 'svchost') { @(Get-CimInstance Win32_Service -Filter "ProcessId = $($w.Id)" -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) -join ', ' }; "$($w.Name)$(if ($of) { " ($of)" })" }) -join '; '
    if ([RmmToolkit.Hive]::Close($Name) -eq 0) { Write-TriageLog "The registry of a user who is not signed in was still held by $(if ($names) { $names } else { 'Windows' }). Closed it the way Windows does at sign-out." }
}
function Dismount-UserHives {
    # Also takes away what an interrupted run left loaded. True when nothing of ours is loaded any more.
    $ours = { @((Get-RegistryHive HKU).GetSubKeyNames() | Where-Object { $_ -like '*.rmmtk' -or $_ -like '*.rmmtk_Classes' }) }
    for ($try = 1; $try -le 5 -and (& $ours); $try++) {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()      # an open key would keep the file busy
        foreach ($k in (& $ours)) { & "$env:SystemRoot\System32\reg.exe" unload "HKU\$k" *> $null }
        if (& $ours) { Start-Sleep -Milliseconds (300 * $try) }
        if ($try -ge 3) { foreach ($k in (& $ours)) { try { Close-HeldHive $k } catch { Write-TriageLog "A user's registry could not be closed: $($_.Exception.Message)" } } }
    }
    if ($script:HiveCopies) { Remove-Item -LiteralPath $script:HiveCopies -Recurse -Force -ErrorAction SilentlyContinue; $script:HiveCopies = '' }
    foreach ($d in [IO.Directory]::GetDirectories("$env:SystemRoot\Temp", 'rmmtk-users-*')) { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    return -not (& $ours)
}
$script:HiveCopies = ''

$script:ProfileFolders = $null

function Get-UserProfileFolders {
    # Every user profile folder, wherever it lives (not only C:\Users)
    if ($null -ne $script:ProfileFolders) { return $script:ProfileFolders }
    $dirs = [System.Collections.Generic.List[string]]::new()
    $list = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($sid in (Get-RegSubKeyNames HKLM $list)) {
        if ($sid -notmatch '^S-1-(5-21|12-1)-') { continue }
        $v = Get-RegValues HKLM "$list\$sid"
        if ($v -and $v['ProfileImagePath']) { $dirs.Add([Environment]::ExpandEnvironmentVariables([string]$v['ProfileImagePath'])) }
    }
    foreach ($d in (Get-ChildItem 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue)) {
        if ($d.Name -notin 'All Users', 'Default User', 'Default', 'Public') { $dirs.Add($d.FullName) }
    }
    $script:ProfileFolders = @($dirs | Sort-Object -Unique | Where-Object { [IO.Directory]::Exists($_) })
    return $script:ProfileFolders
}

function Get-UnloadedProfiles {
    # Users who aren't signed in: their Run keys and per-user installs live in a registry file Windows hasn't loaded
    param([switch]$Detailed)
    $loaded = @(Get-UserHiveSids)
    $list = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($sid in (Get-RegSubKeyNames HKLM $list)) {
        if ($sid -notmatch '^S-1-(5-21|12-1)-[\d-]+$' -or $loaded -contains $sid) { continue }
        $v = Get-RegValues HKLM "$list\$sid"
        if (-not $v -or -not $v['ProfileImagePath']) { continue }
        $dir = [Environment]::ExpandEnvironmentVariables([string]$v['ProfileImagePath'])
        if ($Detailed) { [pscustomobject]@{ Sid = $sid; Folder = $dir; Name = ($dir -split '\\')[-1] } } else { ($dir -split '\\')[-1] }
    }
}

# ---------------------------------------------------------------------------
# Installed programs
# ---------------------------------------------------------------------------

function Get-UninstallEntries {
    <#
        Reads uninstall entries from HKLM (64/32-bit) and every loaded user hive
        under HKU. Includes entries hidden with SystemComponent=1 (a common
        trick, and what hiding tools like HideUL abuse) and flags them.
    #>
    [CmdletBinding()]
    param()
    $sub = 'Microsoft\Windows\CurrentVersion\Uninstall'
    $roots = [System.Collections.Generic.List[object]]::new()
    $roots.Add(@('HKLM', "SOFTWARE\$sub"))
    $roots.Add(@('HKLM', "SOFTWARE\WOW6432Node\$sub"))
    # No HKCU root: the current user's hive is already loaded under HKU, reading both listed it twice
    foreach ($sid in (Get-UserHiveSids)) {
        $roots.Add(@('HKU', "$sid\SOFTWARE\$sub"))
        $roots.Add(@('HKU', "$sid\SOFTWARE\WOW6432Node\$sub"))
    }
    $full = @{ HKLM = 'HKEY_LOCAL_MACHINE'; HKU = 'HKEY_USERS' }
    foreach ($r in $roots) {
        foreach ($name in (Get-RegSubKeyNames $r[0] $r[1])) {
            $v = Get-RegValues $r[0] "$($r[1])\$name"
            if ($null -eq $v) { continue }
            [pscustomobject][ordered]@{
                DisplayName      = $v['DisplayName']
                DisplayVersion   = $v['DisplayVersion']
                Publisher        = $v['Publisher']
                InstallDate      = ConvertFrom-InstallDate ([string]$v['InstallDate'])
                InstallDateRaw   = $v['InstallDate']
                InstallLocation  = $v['InstallLocation']
                UninstallString  = $v['UninstallString']
                QuietUninstall   = $v['QuietUninstallString']
                SystemComponent  = [bool]$v['SystemComponent']
                KeyName          = $name
                RegistryPath     = "$($full[$r[0]])\$($r[1])\$name"
                Hive             = $r[0]
            }
        }
    }
}

function Get-MsiProductRegistrations {
    <#
        Windows Installer's own product registry (independent of the
        Uninstall key). Useful when the Uninstall entry was hidden/removed.
    #>
    $root = 'SOFTWARE\Classes\Installer\Products'
    foreach ($k in (Get-RegSubKeyNames HKLM $root)) {
        $v = Get-RegValues HKLM "$root\$k"
        if (-not $v -or -not $v['ProductName']) { continue }
        [pscustomobject]@{ ProductName = $v['ProductName']; PackedGuid = $k; ProductCode = ConvertFrom-PackedGuid $k }
    }
}

# ---------------------------------------------------------------------------
# Services / processes / network
# ---------------------------------------------------------------------------

function Get-ServiceInventory {
    <#
        Every service, including those that hide. A service's own permissions
        can hide it from everyone who asks Windows for the list (sc sdset, used
        by malware), but its registry key stays. So the list is compared with
        the registry; Hidden = $true for what Windows kept to itself.
        Without a working WMI the list comes from the registry alone.
    #>
    $root = 'SYSTEM\CurrentControlSet\Services'
    $seen = @{}; $admin = Test-IsAdmin
    $list = try { @(Get-CimInstance Win32_Service -ErrorAction Stop) } catch { @() }
    foreach ($s in $list) {
        $seen[$s.Name] = $true
        [pscustomobject]@{ Name = $s.Name; DisplayName = $s.DisplayName; State = $s.State; StartMode = $s.StartMode; StartName = $s.StartName; PathName = $s.PathName; ProcessId = $s.ProcessId; Description = $s.Description; Hidden = $false }
    }
    $known = @{}
    if (-not $list) { Add-Type -AssemblyName System.ServiceProcess -ErrorAction Stop; foreach ($s in [ServiceProcess.ServiceController]::GetServices()) { $known[$s.ServiceName] = $s } }
    if (-not $list -and -not $known.Count) { throw 'Windows does not list its services' }
    foreach ($n in (Get-RegSubKeyNames HKLM $root)) {
        if ($seen.ContainsKey($n)) { continue }
        $v = Get-RegValues HKLM "$root\$n"
        if (-not $v -or -not $v['ImagePath'] -or ([int]$v['Type'] -band 0x30) -eq 0 -or ([int]$v['Type'] -band 0x40)) { continue }      # drivers, templates of per-user services
        $state = if ($known.ContainsKey($n)) { [string]$known[$n].Status } else {
            # Not on the list: refused (hidden) or simply unknown to Windows until the next restart?
            & "$env:SystemRoot\System32\sc.exe" query $n *> $null
            if ($LASTEXITCODE -ne 5) { 'Not loaded' } elseif ($admin) { 'Hidden' } else { 'Unknown' }       # a normal user is refused by some of Windows' own
        }
        $label = [string]$v['DisplayName']
        [pscustomobject]@{ Name = $n; DisplayName = $(if ($label) { $label } else { $n }); State = $state; StartMode = $(switch ([int]$v['Start']) { 2 { 'Auto' } 3 { 'Manual' } 4 { 'Disabled' } default { "$_" } })
            StartName = [string]$v['ObjectName']; PathName = [string]$v['ImagePath']; ProcessId = 0; Description = [string]$v['Description']; Hidden = $state -eq 'Hidden' }
    }
}

function Get-ProcessInventory {
    # Without WMI only names and paths, no command lines: still enough to recognise a tool
    try {
        Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate
    } catch {
        foreach ($p in [Diagnostics.Process]::GetProcesses()) {
            $path = try { $p.MainModule.FileName } catch { '' }
            $time = try { $p.StartTime } catch { $null }
            [pscustomobject]@{ ProcessId = $p.Id; ParentProcessId = 0; Name = $(if ($path) { ($path -split '\\')[-1] } else { "$($p.ProcessName).exe" }); ExecutablePath = $path; CommandLine = ''; CreationDate = $time }
        }
    }
}

function Get-ConnectionInventory {
    # TCP connections to other machines (loopback and unconnected sockets left out)
    if (-not (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue)) { return }
    Get-NetTCPConnection -ErrorAction SilentlyContinue |
        Where-Object { $_.RemoteAddress -notin '0.0.0.0','::','127.0.0.1','::1' } |
        Select-Object OwningProcess, State, LocalAddress, LocalPort, RemoteAddress, RemotePort
}

function Get-ScreenConnectInstances {
    <#
        Every ScreenConnect client instance, with parsed IOC data. Multiple
        instances on one machine are common (attacker + legitimate MSP).
        Found by what the client is, not only by its name:
          - services named ScreenConnect
          - rebranded clients: "<any name> (<16 hex>)\<any name>.ClientService.exe"
          - support sessions running from a temp/ClickOnce folder with no service (needs -Processes)
    #>
    [CmdletBinding()]
    param($Services = (Get-ServiceInventory), $Processes = @())
    $rebranded = '\([0-9a-f]{16}\)\\[^\\"]*\.ClientService\.exe'
    $query     = '\?(?=[^"\s]*\be=(Access|Support|Meeting)\b)(?=[^"\s]*\bh=)(?![^"\s]*\by=Host\b)'   # y=Host is the technician's own viewer
    $make = {
        param($src, $name, $display, $state, $mode, $runAs, $procId, $cmd)
        $ioc = ConvertFrom-ScreenConnectCommandLine -CommandLine ([string]$cmd)
        if (-not $ioc.ClientId -and "$name" -match '\(([0-9a-fA-F]+)\)') { $ioc.ClientId = $Matches[1].ToLower() }
        [pscustomobject][ordered]@{
            Source        = $src            # Service | Process (no service: a one-off or hidden support session)
            Rebranded     = "$name $cmd" -notmatch 'ScreenConnect'
            ServiceName   = $name
            DisplayName   = $display
            State         = $state
            StartMode     = $mode
            RunAs         = $runAs
            ProcessId     = $procId
            ImagePath     = $cmd
            ClientId      = $ioc.ClientId
            SessionType   = $ioc.SessionType
            ClientType    = $ioc.ClientType
            CallbackHost  = $ioc.CallbackHost
            CallbackPort  = $ioc.CallbackPort
            SessionId     = $ioc.SessionId
            InstallFolder = $ioc.InstallFolder
            Executable    = $ioc.Executable
            CustomProps   = $ioc.CustomProperties
            PublicKeyHead = $ioc.PublicKeyPrefix
        }
    }
    $seen = @{}
    foreach ($svc in $Services) {
        $cmd = [string]$svc.PathName
        if ($svc.Name -match 'ScreenConnect' -or $cmd -match 'ScreenConnect\.ClientService\.exe' -or $cmd -match $rebranded -or ($cmd -match '\.ClientService\.exe' -and $cmd -match $query)) {
            $i = & $make 'Service' $svc.Name $svc.DisplayName $svc.State $svc.StartMode $svc.StartName $svc.ProcessId $cmd
            $seen["$($i.CallbackHost)|$($i.SessionId)"] = $true
            if ($i.InstallFolder) { $seen[$i.InstallFolder] = $true }
            $i
        }
    }
    foreach ($p in $Processes) {
        $cmd = [string]$p.CommandLine
        if ($cmd -notmatch $query -or $cmd -notmatch '(ClientService|WindowsClient|ScreenConnect[^\\"]*)\.exe') { continue }
        $i = & $make 'Process' $null $p.Name "Running (PID $($p.ProcessId))" 'none' $null $p.ProcessId $cmd
        $k = "$($i.CallbackHost)|$($i.SessionId)"
        if ($seen.ContainsKey($k) -or ($i.InstallFolder -and $seen.ContainsKey($i.InstallFolder))) { continue }   # part of a service we already have
        $seen[$k] = $true
        $i
    }
}

# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------

function Get-RunKeyEntries {
    $sub = 'Microsoft\Windows\CurrentVersion'
    $keys = [System.Collections.Generic.List[object]]::new()
    foreach ($p in "SOFTWARE\$sub\Run", "SOFTWARE\$sub\RunOnce", "SOFTWARE\WOW6432Node\$sub\Run", "SOFTWARE\WOW6432Node\$sub\RunOnce", "SOFTWARE\$sub\Policies\Explorer\Run") {
        $keys.Add(@('HKLM', $p, "HKLM:\$p"))
    }
    foreach ($sid in (Get-UserHiveSids)) {
        foreach ($p in "$sub\Run", "$sub\RunOnce", "$sub\Policies\Explorer\Run") { $keys.Add(@('HKU', "$sid\SOFTWARE\$p", "Registry::HKEY_USERS\$sid\SOFTWARE\$p")) }
    }
    foreach ($k in $keys) {
        $v = Get-RegValues $k[0] $k[1]
        if (-not $v) { continue }
        foreach ($n in $v.Keys) { [pscustomobject]@{ Location = $k[2]; Name = $n; Command = [string]$v[$n] } }
    }
}

function Get-StartupFolderEntries {
    $folders = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")
    foreach ($u in (Get-UserProfileFolders)) { $folders += Join-Path $u 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' }
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { }
    foreach ($f in $folders) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        foreach ($item in (Get-ChildItem -LiteralPath $f -File -Force -ErrorAction SilentlyContinue)) {
            if ($item.Name -eq 'desktop.ini') { continue }
            $target = $null
            if ($shell -and $item.Extension -eq '.lnk') {
                try { $l = $shell.CreateShortcut($item.FullName); $target = ('"{0}" {1}' -f $l.TargetPath, $l.Arguments).Trim() } catch { }
            }
            [pscustomobject]@{ Location = $f; Name = $item.Name; Target = $target; LastWrite = $item.LastWriteTime }
        }
    }
}

function ConvertFrom-TaskActions {
    # The command lines in a task's "Actions" registry value. This, not the XML file, is what Windows runs.
    param([byte[]]$Bytes)
    if (-not $Bytes -or $Bytes.Length -lt 8) { return }
    $r = [IO.BinaryReader]::new([IO.MemoryStream]::new($Bytes))
    $text = { [Text.Encoding]::Unicode.GetString($r.ReadBytes($r.ReadInt32())) }
    try {
        $version = $r.ReadUInt16()
        [void](& $text)                                 # whose rights it runs with
        while ($r.BaseStream.Position -lt $Bytes.Length -and $r.ReadUInt16() -eq 0x6666) {      # 0x6666 = starts a program; nothing else matters here
            [void](& $text); $exe = & $text; $arguments = & $text; [void](& $text)
            if ($version -ge 3) { [void]$r.ReadUInt16() }
            "$exe $arguments".Trim()
        }
    } catch { Write-Verbose "Task actions not readable: $($_.Exception.Message)" } finally { $r.Dispose() }
}

function Get-CachedTasks {
    <#
        Tasks from the registry, where Windows keeps its own list. A task without
        its "SD" value still runs, but Task Scheduler and schtasks no longer show
        it (used by the Tarrask malware). Known = what Windows does list.
    #>
    param([hashtable]$Known = @{}, [bool]$ListWorks)
    $cache = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache'
    $todo = [System.Collections.Generic.Stack[string]]::new(); $todo.Push('')
    while ($todo.Count) {
        $folder = $todo.Pop()
        foreach ($n in (Get-RegSubKeyNames HKLM "$cache\Tree$folder")) {
            $full = "$folder\$n"; $todo.Push($full)
            if ($Known.ContainsKey($full)) { continue }
            $v = Get-RegValues HKLM "$cache\Tree$full"
            if (-not $v -or -not $v['Id']) { continue }                      # a folder
            $hidden = -not $v['SD']
            if ($ListWorks -and -not $hidden) { continue }                  # belongs to someone else or needs more rights: normal
            $x = Get-RegValues HKLM "$cache\Tasks\$($v['Id'])"
            $actions = @(if ($x) { ConvertFrom-TaskActions $x['Actions'] })
            $created = $null; if ($x -and $x['Date']) { try { $created = [datetime]$x['Date'] } catch { } }
            [pscustomobject][ordered]@{
                TaskPath = "$folder\"; TaskName = $n; State = $(if ($hidden) { 'Hidden' } else { 'Unknown' }); Author = $(if ($x) { [string]$x['Author'] })
                RunAs = ''; Created = $created; Actions = $actions -join ' || '; IsMicrosoft = ($full -like '\Microsoft\*' -and -not $hidden)
                NetworkTrigger = $false; WaitsForNetwork = $false; Hidden = $hidden
            }
        }
    }
}

function Get-ScheduledTaskInventory {
    $list = @(if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) { Get-ScheduledTask -ErrorAction SilentlyContinue })
    $known = @{}
    foreach ($t in $list) { $known["$($t.TaskPath)$($t.TaskName)"] = $true }
    Get-CachedTasks -Known $known -ListWorks ([bool]$list.Count)
    foreach ($t in $list) {
        $actions = @($t.Actions | ForEach-Object {
            $exe = $_.PSObject.Properties['Execute']; $arg = $_.PSObject.Properties['Arguments']
            (('{0} {1}' -f ($(if ($exe) { $exe.Value }), $(if ($arg) { $arg.Value }))).Trim())
        }) -join ' || '
        $created = $null
        try { if ($t.Date) { $created = [datetime]$t.Date } } catch { }
        [pscustomobject][ordered]@{
            TaskPath = $t.TaskPath
            TaskName = $t.TaskName
            State    = [string]$t.State
            Author   = $t.Author
            RunAs    = $(if ($t.Principal.UserId) { $t.Principal.UserId } else { [string]$t.Principal.GroupId })
            Created  = $created
            Actions  = $actions
            IsMicrosoft = ($t.TaskPath -like '\Microsoft\*')
            NetworkTrigger = @($t.Triggers | Where-Object { $_ -and $_.CimClass.CimClassName -eq 'MSFT_TaskEventTrigger' -and (Test-NetworkEventTrigger $_.Subscription) }).Count -gt 0
            WaitsForNetwork = [bool]$t.Settings.RunOnlyIfNetworkAvailable
            Hidden = $false
        }
    }
}

function Test-NetworkEventTrigger {
    # True when a task's event subscription fires on network connect (Wi-Fi joined, internet detected, DHCP lease)
    param([string]$Subscription)
    return $Subscription -match 'Microsoft-Windows-(NetworkProfile|NCSI|WLAN-AutoConfig|Dhcp)'
}

function Get-OnlineAdapters {
    # Online = an adapter that is up and has a gateway (Wi-Fi, cable, phone, VPN). If that can't be read, say so rather than guess.
    try {
        foreach ($n in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($n.OperationalStatus -ne 'Up' -or $n.NetworkInterfaceType -eq 'Loopback') { continue }
            if (@($n.GetIPProperties().GatewayAddresses | Where-Object { $_.Address -and "$($_.Address)" -notin '0.0.0.0', '::' }).Count) { $n.Name }
        }
    } catch { 'unknown (the network could not be checked)' }
}

function Get-NetworkTriggeredServices {
    # Services Windows starts when the PC gets an IP address (SERVICE_TRIGGER_TYPE_IP_ADDRESS_AVAILABILITY = 2)
    $root = 'SYSTEM\CurrentControlSet\Services'
    foreach ($name in (Get-RegSubKeyNames HKLM $root)) {
        foreach ($t in (Get-RegSubKeyNames HKLM "$root\$name\TriggerInfo")) {
            $v = Get-RegValues HKLM "$root\$name\TriggerInfo\$t"
            if ($v -and $v['Type'] -eq 2) { $name; break }
        }
    }
}

function Test-WinlogonValue {
    # Shell / Userinit replaced = a full-screen blocker or backdoor runs at every logon instead of the desktop
    param([string]$Name, [string]$Value)
    $v = $Value.Trim()
    if ($Name -eq 'Shell') { return $v -match '^([A-Za-z]:\\Windows\\)?explorer(\.exe)?$' }
    return $v -match '^([A-Za-z]:\\Windows\\system32\\)?userinit(\.exe)?,?$'
}

function Get-LogonHijackEntries {
    # Winlogon Shell/Userinit that aren't the Windows defaults, and any IFEO "Debugger" redirect
    $sub = 'Microsoft\Windows NT\CurrentVersion'
    $keys = [System.Collections.Generic.List[object]]::new()
    $keys.Add(@('HKLM', "SOFTWARE\$sub\Winlogon"))
    foreach ($sid in (Get-UserHiveSids)) { $keys.Add(@('HKU', "$sid\SOFTWARE\$sub\Winlogon")) }
    foreach ($k in $keys) {
        $v = Get-RegValues $k[0] $k[1]
        if (-not $v) { continue }
        foreach ($n in 'Shell', 'Userinit') {
            if ($v[$n] -and -not (Test-WinlogonValue $n ([string]$v[$n]))) {
                [pscustomobject]@{ Kind = 'Winlogon'; Name = $n; Value = [string]$v[$n]; Location = "$($k[0])\$($k[1])" }
            }
        }
    }
    $ifeo = "SOFTWARE\$sub\Image File Execution Options"
    foreach ($s in (Get-RegSubKeyNames HKLM $ifeo)) {
        $v = Get-RegValues HKLM "$ifeo\$s"
        if ($v -and $v['Debugger']) { [pscustomobject]@{ Kind = 'IFEO'; Name = $s; Value = [string]$v['Debugger']; Location = "HKLM\$ifeo\$s" } }
    }
}

$script:ShortcutCache = @{}
function Get-ShortcutCommand([string]$Path) {
    # What a .lnk file starts, as a command line; '' when it can't be read
    if ($script:ShortcutCache.ContainsKey($Path)) { return $script:ShortcutCache[$Path] }
    $r = ''
    if ([IO.File]::Exists($Path)) {
        try { $l = (New-Object -ComObject WScript.Shell).CreateShortcut($Path); if ($l.TargetPath) { $r = ('"{0}" {1}' -f $l.TargetPath, $l.Arguments).Trim() } } catch { $r = '' }
    }
    $script:ShortcutCache[$Path] = $r
    return $r
}

function ConvertFrom-AppAlias {
    # Pure. The program behind a Store app's start file, from what "fsutil reparsepoint query" prints: hex, the same in every language
    param([string[]]$Lines)
    $bytes = @(foreach ($l in $Lines) { if ($l -match '^\s*[0-9a-fA-F]{4,8}:\s+((?:[0-9a-fA-F]{2}\s+){1,16})') { foreach ($h in (-split $Matches[1])) { [Convert]::ToByte($h, 16) } } })
    if ($bytes.Count -lt 8) { return '' }
    [string]@([Text.Encoding]::Unicode.GetString([byte[]]$bytes) -split "`0" | Where-Object { $_ -match '^[A-Za-z]:\\Program Files\\WindowsApps\\[^\\]+\\.+\.exe$' -and $_ -notmatch '\\\.\.\\' })[0]
}

function Resolve-AppAlias([string]$Path) {
    # Store apps start through an empty file in the user's WindowsApps folder that only points at the program. A real program put there stays what it is.
    if ($Path -notmatch '\\Microsoft\\WindowsApps\\([^\\]+\\)?[^\\]+\.exe$') { return $Path }
    try {
        $f = New-Object IO.FileInfo $Path
        if (-not $f.Exists -or $f.Length -or -not ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $Path }
        $real = ConvertFrom-AppAlias (& "$env:SystemRoot\System32\fsutil.exe" reparsepoint query $Path 2>$null)
        if ($real) { return $real }
    } catch { }
    return $Path
}

function Get-CommandTargetPath {
    # The file a command line really runs. For script hosts (powershell, wscript, rundll32...) that is the script/DLL it is handed, for a shortcut or a Store app the program behind it.
    param([string]$Command)
    if (-not $Command) { return '' }
    $c = [Environment]::ExpandEnvironmentVariables($Command.Trim()) -replace '^\\\?\?\\', '' -replace '^\\SystemRoot\\', "$env:SystemRoot\"
    $p = if ($c -match '^"([^"]+)"') { $Matches[1] }
         elseif ($c -match '^(.+?\.(exe|com|scr|bat|cmd|ps1|vbs|vbe|js|jse|hta|msi|dll|sys|lnk))(?=[\s,]|$)') { $Matches[1] }
         else {
             # No quotes and no .exe: "C:\Program Files\Tool\Tool "%1"". Windows tries the short reading first, then longer ones.
             $short = ($c -split '\s')[0]
             if ($short -match '^[A-Za-z]:\\' -and -not [IO.File]::Exists($short) -and -not [IO.File]::Exists("$short.exe") -and $c -match '^([A-Za-z]:\\.+?)(?=\s+["%/-]|\s*$)') { $Matches[1] } else { $short }
         }
    if ($p -like '*.lnk') { $real = Get-ShortcutCommand $p; if ($real -and $real -notmatch '^"[^"]+\.lnk"') { return Get-CommandTargetPath $real } }
    if (($p -replace '.*\\', '') -match '^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)(\.exe)?$') {
        $rest = $c.Substring($c.IndexOf($p) + $p.Length)
        if ($rest -match '([A-Za-z]:\\[^"|<>*?]+?\.(ps1|vbs|vbe|js|jse|bat|cmd|hta|dll|exe|lnk))(?=["\s,]|$)') {
            if ($Matches[1] -like '*.lnk') { return Get-CommandTargetPath ('"' + $Matches[1] + '"') }
            return $Matches[1]
        }
    }
    return Resolve-AppAlias $p
}

function Get-BrowserDataPlace([string]$Folder) {
    # Whose password file is in this folder? Spotify, Discord, Teams, Thunderbird and many others have one of their own, in AppData ('Own').
    # Portable browsers and developer tools keep a whole profile anywhere ('Profile'). A stolen copy is a loose file, or lies in Temp or Downloads ('Loose').
    $whole = [IO.File]::Exists("$Folder\prefs.js")      # Firefox, Thunderbird and relatives
    # What a browser makes while it runs and nobody steals; a profile that is minutes old has only some of it
    foreach ($n in 'Local Storage', 'GPUCache', 'Code Cache', 'Session Storage', 'Cache', 'DawnGraphiteCache', 'DawnWebGPUCache', 'shared_proto_db', 'blob_storage', 'Shared Dictionary') { if ([IO.Directory]::Exists("$Folder\$n")) { $whole = $true } }
    if (-not $whole -or $Folder -match '\\AppData\\[^\\]+\\Temp(\\|$)|\\Downloads(\\|$)|^[A-Za-z]:\\(Users\\Public|Windows|Temp)(\\|$)') { return 'Loose' }
    if ($Folder -match '\\AppData\\(Local|LocalLow|Roaming)\\[^\\]+') { return 'Own' }
    'Profile'
}

function Get-OwningProgram {
    # The visible installed program whose folder a file is in, for files in Program Files (only administrators write there)
    param([string]$Path, $Uninstall)
    if ($Path -notmatch '^[A-Za-z]:\\Program Files( \(x86\))?\\') { return '' }
    foreach ($u in $Uninstall) {
        if (-not $u.DisplayName -or $u.SystemComponent) { continue }
        $dir = ([string]$u.InstallLocation).Trim('" \')
        if ($dir -match '^[A-Za-z]:\\Program Files( \(x86\))?\\[^\\]' -and $Path.StartsWith("$dir\", [StringComparison]::OrdinalIgnoreCase)) { return [string]$u.DisplayName }
    }
    return ''
}

function Get-AutostartRating {
    # Pure decision: how worrying is this auto-starting file? Severity '' = nothing to report.
    param([string]$Path, [datetime]$Created, [string]$SignatureStatus, [datetime]$Since)
    $inWindows = $Path -match '^[A-Za-z]:\\Windows\\' -and $Path -notmatch '^[A-Za-z]:\\Windows\\Temp\\'
    $standard  = $inWindows -or $Path -match '^[A-Za-z]:\\Program Files( \(x86\))?\\'
    # A Store app is signed as a whole, not file by file, and only Windows can write there
    $unsigned  = $SignatureStatus -ne 'Valid' -and -not ($SignatureStatus -ne 'HashMismatch' -and $Path -match '^[A-Za-z]:\\Program Files\\WindowsApps\\')
    $sev = ''; $why = ''
    if ($Created -ge $Since) {
        if ($unsigned) { $sev = 'Medium'; $why = 'added recently and not signed' }
        elseif (-not $inWindows) { $sev = 'Low'; $why = 'added recently' }
    } elseif ($unsigned -and -not $standard) { $sev = 'Medium'; $why = 'not signed, in a user-writable folder' }
    [pscustomobject]@{ Severity = $sev; Why = $why; Standard = $standard }
}

function Get-RecentOpenedItems {
    # Files and folders each user opened, from Windows' own Recent shortcuts. Names only; the files are not read.
    param([datetime]$Since, [int]$MaxResults = 1000)
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { }
    $n = 0
    foreach ($u in (Get-ChildItem 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue)) {
        $dir = Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Recent'
        if (-not (Test-Path -LiteralPath $dir -ErrorAction SilentlyContinue)) { continue }
        foreach ($l in (Get-ChildItem -LiteralPath $dir -Filter *.lnk -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since } | Sort-Object LastWriteTime -Descending)) {
            $target = ''
            if ($shell) { try { $target = $shell.CreateShortcut($l.FullName).TargetPath } catch { } }
            [pscustomobject]@{ User = $u.Name; Item = $l.BaseName; Target = $target; Opened = $l.LastWriteTime }
            if (++$n -ge $MaxResults) { return }
        }
    }
}

function Get-WmiPersistence {
    $ns = 'root\subscription'
    $out = [ordered]@{ Filters = @(); Consumers = @(); Bindings = @() }
    try {
        $out.Filters = @(Get-CimInstance -Namespace $ns -ClassName __EventFilter -ErrorAction Stop |
            Select-Object Name, Query, QueryLanguage, EventNamespace)
        $out.Consumers = @(Get-CimInstance -Namespace $ns -ClassName __EventConsumer -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                Class   = $_.CimClass.CimClassName
                Name    = $_.Name
                Command = if ($_.CimInstanceProperties['CommandLineTemplate']) { $_.CommandLineTemplate }
                          elseif ($_.CimInstanceProperties['ScriptText']) { $_.ScriptText }
                          elseif ($_.CimInstanceProperties['ScriptFileName']) { $_.ScriptFileName } else { $null }
            }
        })
        $out.Bindings = @(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction Stop |
            ForEach-Object { [pscustomobject]@{ Filter = [string]$_.Filter; Consumer = [string]$_.Consumer } })
    } catch {
        $out['Error'] = $_.Exception.Message
    }
    [pscustomobject]$out
}

# ---------------------------------------------------------------------------
# Accounts / security config / LSA
# ---------------------------------------------------------------------------

function Get-LocalAdminInventory {
    $members = @()
    try {
        $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop |
            Select-Object Name, ObjectClass, PrincipalSource, @{n='SID';e={[string]$_.SID}})
    } catch {
        # Fallback for broken Get-LocalGroupMember (orphaned SIDs) - parse net.exe output
        $grp = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
        $raw = & net.exe localgroup "$grp" 2>$null
        $inList = $false
        foreach ($l in $raw) {
            if ($l -match '^-{5,}') { $inList = $true; continue }
            if ($inList -and $l -and $l -notmatch 'command completed') { $members += [pscustomobject]@{ Name = $l.Trim(); ObjectClass = '?'; PrincipalSource = '?'; SID = $null } }
        }
    }
    $users = @()
    try {
        $users = @(Get-LocalUser -ErrorAction Stop | Select-Object Name, Enabled, LastLogon, PasswordLastSet, @{n='SID';e={[string]$_.SID}})
    } catch { }
    [pscustomobject]@{ Administrators = $members; LocalUsers = $users }
}

function Get-DefenderExclusions {
    <#
        What Defender is told to ignore: ExclusionPath, ExclusionProcess, ExclusionExtension.
        Defender gives no answer for some seconds while it updates or restarts itself,
        so its settings in the registry count as well (only administrators can read
        them). Not when another antivirus is in charge: old exclusions do nothing then.
    #>
    param($Preference, [scriptblock]$Read = { param($k) Get-RegValues HKLM $k })
    $service = & $Read 'SYSTEM\CurrentControlSet\Services\WinDefend'; $on = $service -and $service['Start'] -eq 2
    $keys = [ordered]@{ ExclusionPath = 'Paths'; ExclusionProcess = 'Processes'; ExclusionExtension = 'Extensions' }; $o = [ordered]@{ InCharge = [bool]$on }
    foreach ($k in $keys.Keys) {
        $list = @(Get-Prop $Preference $k)
        if ($on) { $v = & $Read "SOFTWARE\Microsoft\Windows Defender\Exclusions\$($keys[$k])"; if ($v) { $list += @($v.Keys) } }
        $o[$k] = @($list | Where-Object { $_ -and $_ -notlike 'N/A*' } | Sort-Object -Unique)
    }
    [pscustomobject]$o
}

function ConvertFrom-ProtectionState([int]$State) {
    # Pure. What a virus protection tells Windows Security: 0x061100 = on and up to date. Second byte: on, third: old signatures.
    $on = ($State -shr 8) -band 0xF0; [pscustomobject]@{ On = $on -eq 0x10; Paused = $on -eq 0x20; Current = -not (($State -band 0xFF) -band 0x10) }
}

function Get-OtherProtection {
    # Virus protection from someone else than Microsoft, as Windows Security knows it (not on Windows Server): Name, On, Paused, Current
    foreach ($x in @(try { Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop } catch { })) {
        if (-not $x -or -not $x.displayName -or $x.displayName -match '^(Microsoft|Windows) Defender' -or "$(Get-Prop $x 'instanceGuid')" -eq '{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}') { continue }
        $s = ConvertFrom-ProtectionState ([int]$x.productState)
        [pscustomobject]@{ Name = [string]$x.displayName; On = $s.On; Paused = $s.Paused; Current = $s.Current }
    }
}

function Get-OtherProtectionFindings {
    # Pure. What to say about the virus protection when Defender isn't in charge. Status = Get-DefenderStatus. Nothing = nothing known.
    param($Status)
    $others = @(Get-Prop $Status 'Others' | Where-Object { $_ })
    if (-not $others -or ((Get-Prop $Status 'Available') -and (Get-Prop $Status 'AMRunningMode') -eq 'Normal')) { return }
    $on = @($others | Where-Object { $_.On })
    if (-not $on) {
        $x = $others[0]
        New-Finding -Severity 'High' -Category 'Defender' -Title "Virus protection is OFF: $($x.Name)$(if ($x.Paused) { ' is paused' } else { ' is installed, but not running' })" -Detail "Switch it on. If it can't be, or its subscription has ended, uninstall it: Windows then uses Microsoft Defender again."
        return
    }
    New-Finding -Severity 'Info' -Category 'Defender' -Title "$($on[0].Name) is in charge of virus protection" -Detail 'It is on, so Microsoft Defender steps back.'
    if (-not @($on | Where-Object { $_.Current }).Count) { New-Finding -Severity 'Medium' -Category 'Defender' -Title "$($on[0].Name) has not been updated lately" -Detail 'New malware is not recognised. Open it and let it update.' }
}

function Get-DefenderStatus {
    # Busy = Defender is in charge but did not answer; what it is told to ignore is known even then. Others = other virus protection.
    $o = [ordered]@{ Available = $false; Busy = $false; Others = @(Get-OtherProtection); Error = ''; ExclusionPath = @(); ExclusionProcess = @(); ExclusionExtension = @() }
    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) { return [pscustomobject]$o }
    $s = $null; $p = $null; $ex = Get-DefenderExclusions
    for ($try = 1; ; $try++) {
        try { $p = Get-MpPreference -ErrorAction Stop; $s = Get-MpComputerStatus -ErrorAction Stop; break }
        catch { if ($try -ge 3 -or -not $ex.InCharge) { $o.Error = $_.Exception.Message; $o.Busy = $ex.InCharge; break }; Start-Sleep -Seconds 2 }
    }
    if ($p) { $ex = Get-DefenderExclusions $p }
    foreach ($k in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension') { $o[$k] = @($ex.$k) }
    if ($s) {
        $o.Available                 = $true
        # 'Normal' = Defender is the active AV; 'Passive'/'EDR Block Mode' = another AV is primary.
        # Get-Prop, because older versions of Defender lack some of these (this one, and IsTamperProtected).
        $o.AMRunningMode             = [string](Get-Prop $s 'AMRunningMode')
        if (-not $o.AMRunningMode -and (Get-Prop $s 'AMServiceEnabled')) { $o.AMRunningMode = 'Normal' }
        $o.AMServiceEnabled          = Get-Prop $s 'AMServiceEnabled'
        $o.AntivirusEnabled          = Get-Prop $s 'AntivirusEnabled'
        $o.RealTimeProtectionEnabled = Get-Prop $s 'RealTimeProtectionEnabled'
        $o.BehaviorMonitorEnabled    = Get-Prop $s 'BehaviorMonitorEnabled'
        $o.IsTamperProtected         = Get-Prop $s 'IsTamperProtected'
        $o.SignatureAge              = Get-Prop $s 'AntivirusSignatureAge'
        $o.SignatureLastUpdated      = Get-Prop $s 'AntivirusSignatureLastUpdated'
        $o.DisableRealtimeMonitoring = Get-Prop $p 'DisableRealtimeMonitoring'
        $o.PUAProtection             = Get-Prop $p 'PUAProtection'
    }
    [pscustomobject]$o
}

function Get-RecentDefenderDetections {
    param([int]$Days = 30)
    if (-not (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue)) { return }
    $since = (Get-Date).AddDays(-$Days)
    Get-MpThreatDetection -ErrorAction SilentlyContinue |
        Where-Object { $_.InitialDetectionTime -ge $since } |
        Select-Object InitialDetectionTime, ThreatID, ActionSuccess, @{n='Resources';e={ @($_.Resources) -join '; ' }}
}

function Get-LsaAuthenticationPackages {
    $v = Get-RegValues HKLM 'SYSTEM\CurrentControlSet\Control\Lsa'
    $get = { param($n) if ($v -and $v.ContainsKey($n)) { @($v[$n]) } else { @() } }
    [pscustomobject][ordered]@{
        AuthenticationPackages = @(& $get 'Authentication Packages')
        SecurityPackages       = @(& $get 'Security Packages')
        NotificationPackages   = @(& $get 'Notification Packages')
        RunAsPPL               = if ($v) { $v['RunAsPPL'] } else { $null }
    }
}

# ---------------------------------------------------------------------------
# Files. Answers are remembered per path: the same program is often a service,
# a running process, a startup item and an event-log entry at once.
# ---------------------------------------------------------------------------

$script:SignatureCache = @{}
$script:IdentityCache  = @{}

function Get-FileHashSafe {
    param([string]$Path)
    try { (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $null }
}

function Get-SignatureSummary {
    # Full signature check (slow: reads the whole file). Use Get-FileIdentity when only the company name matters.
    param([string]$Path)
    if (-not $Path) { return [pscustomobject]@{ Status = 'Error'; Signer = $null } }
    if (-not $script:SignatureCache.ContainsKey($Path)) {
        $script:SignatureCache[$Path] = try {
            $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            [pscustomobject]@{ Status = [string]$s.Status; Signer = if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { $null } }
        } catch { [pscustomobject]@{ Status = 'Error'; Signer = $null } }
    }
    return $script:SignatureCache[$Path]
}

function Get-CommonName {
    # "CN="Example, Inc.", O=..." -> Example, Inc.
    param([string]$Subject)
    if ($Subject -match 'CN="((?:[^"]|"")+)"') { return $Matches[1] -replace '""', '"' }
    if ($Subject -match 'CN=([^,]+)') { return $Matches[1].Trim() }
    return $Subject
}

function Get-FileIdentity {
    <#
        Who made this file, from the file itself: version info and the company
        in its embedded signature. Quick (header only, nothing online) and
        independent of the file's name, so it recognises renamed copies.
        The signature is read, not validated; that is enough to say what a file is.
    #>
    param([string]$Path)
    if (-not $Path) { return $null }
    if ($script:IdentityCache.ContainsKey($Path)) { return $script:IdentityCache[$Path] }
    $r = $null
    try {
        $f = New-Object IO.FileInfo($Path)
        if ($f.Exists) {
            $made = @('', '', '', '', '')
            try { $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($f.FullName); $made = @($v.ProductName, $v.FileDescription, $v.OriginalFilename, $v.CompanyName, '') } catch { }
            try { $made[4] = [Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($f.FullName).Subject } catch { }   # throws when unsigned
            $r = New-FileIdentity $f $made
        }
    } catch { }
    $script:IdentityCache[$Path] = $r
    return $r
}

function New-FileIdentity {
    # Made = product, description, original name, company, signer
    param([IO.FileInfo]$File, $Made)
    $m = @($Made | ForEach-Object { "$_".Trim() })
    [pscustomobject][ordered]@{ Path = $File.FullName; Created = $File.CreationTime; Size = $File.Length; Product = $m[0]; Description = $m[1]; OriginalName = $m[2]; Company = $m[3]; Signer = [string](Get-CommonName $m[4]) }
}

function Read-LogEvent {
    # Entries of one Windows log, newest first. Get-WinEvent writes out the message of every entry, which takes far longer than reading it.
    param([Parameter(Mandatory)][string]$Log, [Parameter(Mandatory)][int]$Id, [int]$Level, [Parameter(Mandatory)][datetime]$Since, [int]$Max = 3000)
    $where = "*[System[EventID=$Id$(if ($Level) { " and Level=$Level" }) and TimeCreated[@SystemTime>='$($Since.ToUniversalTime().ToString('s')).000Z']]]"
    $query = New-Object Diagnostics.Eventing.Reader.EventLogQuery $Log, ([Diagnostics.Eventing.Reader.PathType]::LogName), $where; $query.ReverseDirection = $true
    try { $reader = New-Object Diagnostics.Eventing.Reader.EventLogReader $query } catch { if ($_.Exception.GetBaseException() -is [Diagnostics.Eventing.Reader.EventLogNotFoundException]) { return }; throw }
    try { while ($Max-- -gt 0 -and ($e = $reader.ReadEvent())) { $e } } finally { $reader.Dispose() }
}

function Import-FileTools {
    # Compiles lib\FileSweep.cs once. Two collectors may ask at the same moment.
    $lock = [AppDomain]::CurrentDomain; [Threading.Monitor]::Enter($lock)
    try { if (-not ('RmmToolkit.FileSweep' -as [type])) { Add-Type -IgnoreWarnings -TypeDefinition ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'FileSweep.cs'))) } } finally { [Threading.Monitor]::Exit($lock) }
}

function Read-IdentitiesAhead {
    # Has the answers of Get-FileIdentity ready for many files, several at once. What is missing here is read later, one by one.
    param([string[]]$Path)
    $files = @(foreach ($p in ($Path | Where-Object { $_ -and -not $script:IdentityCache.ContainsKey($_) } | Sort-Object -Unique)) { try { $f = New-Object IO.FileInfo $p; if ($f.Exists) { [pscustomobject]@{ Path = $p; File = $f } } } catch { } })
    if ($files.Count -lt 4) { return }
    try {
        Import-FileTools; $made = [RmmToolkit.FileReader]::Makers([string[]]@($files | ForEach-Object { $_.File.FullName }))
        for ($i = 0; $i -lt $files.Count; $i++) { $script:IdentityCache[$files[$i].Path] = New-FileIdentity $files[$i].File $made[$i] }
    } catch { Write-Verbose "Read one by one instead: $($_.Exception.Message)" }
}

function Read-SignaturesAhead {
    # The same for Get-SignatureSummary, whose check only PowerShell itself has
    param([string[]]$Path)
    $todo = @($Path | Where-Object { $_ -and -not $script:SignatureCache.ContainsKey($_) } | Sort-Object -Unique)
    if ($todo.Count -lt 4) { return }
    $queue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]' (,[string[]]$todo)
    $iss = [Management.Automation.Runspaces.InitialSessionState]::CreateDefault2()
    $iss.Commands.Add((New-Object Management.Automation.Runspaces.SessionStateFunctionEntry('Get-SignatureSummary', (Get-Content 'function:Get-SignatureSummary'))))
    $threads = [Math]::Min(8, $todo.Count)
    $pool = [runspacefactory]::CreateRunspacePool(1, $threads, $iss, $Host)
    try {
        $pool.Open()
        $jobs = @(foreach ($n in 1..$threads) {
            $ps = [powershell]::Create(); $ps.RunspacePool = $pool
            [void]$ps.AddScript('param($Queue) $script:SignatureCache = @{}; $p = $null; while ($Queue.TryDequeue([ref]$p)) { [pscustomobject]@{ Path = $p; Value = (Get-SignatureSummary $p) } }').AddArgument($queue)
            [pscustomobject]@{ Shell = $ps; Handle = $ps.BeginInvoke() }
        })
        foreach ($j in $jobs) { try { foreach ($x in $j.Shell.EndInvoke($j.Handle)) { $script:SignatureCache[$x.Path] = $x.Value } } catch { } finally { $j.Shell.Dispose() } }
    } catch { Write-Verbose "Checked one by one instead: $($_.Exception.Message)" } finally { $pool.Dispose() }
}

function Test-StandardPath {
    # Needs administrator rights to write to: Windows (except its Temp) and Program Files
    param([string]$Path)
    return ($Path -match '^[A-Za-z]:\\Windows\\' -and $Path -notmatch '^[A-Za-z]:\\Windows\\(System)?Temp\\') -or $Path -match '^[A-Za-z]:\\Program Files( \(x86\))?\\'
}

function Test-ProtectedOldFile($File, [datetime]$Since) { $File.CreationTime -lt $Since -and (Test-StandardPath $File.FullName) }

function Read-FactsAhead {
    # The signatures that Get-FileFacts will ask for, several at once
    param([string[]]$Path, [datetime]$Since)
    $files = foreach ($p in ($Path | Where-Object { $_ } | Sort-Object -Unique)) { try { $f = New-Object IO.FileInfo $p; if ($f.Exists -and -not (Test-ProtectedOldFile $f $Since)) { $f.FullName } } catch { } }
    Read-SignaturesAhead $files
}

function Get-FileFacts {
    # Age and signature of a program. An old file in a protected folder isn't signature-checked: it is never reported anyway.
    param([string]$Path, [datetime]$Since = [datetime]::MinValue)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf -ErrorAction SilentlyContinue)) { return $null }
    $i = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $i) { return $null }
    if (Test-ProtectedOldFile $i $Since) {
        return [pscustomobject]@{ Created = $i.CreationTime; Status = 'not checked'; Signer = $null }
    }
    $s = Get-SignatureSummary $i.FullName
    [pscustomobject]@{ Created = $i.CreationTime; Status = $s.Status; Signer = $s.Signer }
}

function Invoke-FileSweep {
    <#
        One bounded, read-only walk over the places users and droppers write to,
        sorting files into what the triage needs. Reads names and dates only.
        Replaces three separate crawls of the same folders.
    #>
    param(
        [Parameter(Mandatory)][string[]]$Roots,
        [string[]]$HidingNames = @(),        # hiding tools: files and folders, any age
        [string[]]$ProgramNames = @(),       # programs and scripts created since -Since
        [string[]]$BrowserDataNames = @(),   # password/cookie stores
        [string]$ExcludePattern = '(?!)',    # full path; applies to new programs only
        [Parameter(Mandatory)][datetime]$Since,
        [int]$Depth = 6, [int]$MaxFolders = 200000, [int]$MaxSeconds = 90
    )
    Import-FileTools
    $rx = { param($l) New-Object regex($(if ($l) { ($l | ForEach-Object { "(?:$_)" }) -join '|' } else { '(?!)' }), [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant, Compiled') }
    $w = New-Object RmmToolkit.FileSweep
    $w.Hide = & $rx $HidingNames; $w.Program = & $rx $ProgramNames; $w.Browser = & $rx $BrowserDataNames; $w.Exclude = & $rx $ExcludePattern
    $w.Prune = & $rx '^(node_modules|\.git|\.cache|WindowsApps|INetCache|WebCache|(Code |GPU|Shader|Dawn)?Cache(s|_Data)?|CacheStorage|Service Worker|IndexedDB|blob_storage|site-packages|WinSxS)$'
    $w.Drop = & $rx '\\(Downloads|Desktop|Documents|Temp|Public|OneDrive[^\\]*|Videos|Music|Pictures)(\\|$)'
    $w.Exe = & $rx '\.(exe|msi|com|scr)$'; $w.OwnBrowser = & $rx '\\(User Data|Firefox\\Profiles|Opera Software)(\\|$)'
    $w.Since = $Since; $w.Depth = $Depth; $w.MaxFolders = $MaxFolders; $w.MaxSeconds = $MaxSeconds
    $w.Threads = [Math]::Min(4, [Environment]::ProcessorCount)      # 8 at once took a third longer on a slow disk, and hardly less on a fast one
    $w.Run($Roots)
    # shortcut: a path over 260 characters is found but can't be opened here, as before; needs a PowerShell with long paths
    $item = { param($l) foreach ($f in $l) { try { $i = if ([IO.Directory]::Exists($f)) { New-Object IO.DirectoryInfo $f } else { New-Object IO.FileInfo $f }; if ($i.Exists) { $i } } catch { } } }
    $place = @{}; foreach ($f in $w.BrowserData) { $d = $f.Substring(0, $f.LastIndexOf('\')); if (-not $place[$d]) { $place[$d] = Get-BrowserDataPlace $d } }
    [pscustomobject]@{
        Hiding = @(& $item $w.Hiding); NewPrograms = @(& $item $w.NewPrograms); DropPrograms = @(& $item $w.DropPrograms); Archives = @(& $item $w.Archives); Drivers = @(& $item $w.Drivers)
        BrowserData = @(& $item @($w.BrowserData | Where-Object { $place[$_.Substring(0, $_.LastIndexOf('\'))] -eq 'Loose' })); BrowserProfiles = @($place.Keys | Where-Object { $place[$_] -eq 'Profile' } | Sort-Object)
        Folders = $w.Folders; Files = $w.Files; Truncated = $w.Truncated
    }
}

function Get-InstanceKey {
    # What names one ScreenConnect client: its client ID, or the session ID for a support session without one
    param([Parameter(Mandatory)]$Instance)
    if ($Instance.ClientId) { return [string]$Instance.ClientId }
    if (Get-Prop $Instance 'SessionId') { return [string]$Instance.SessionId }
    return [string](Get-Prop $Instance 'ServiceName')
}

function Get-ScreenConnectFolders {
    param([string[]]$ClientIds = @())   # also finds rebranded folders "<any name> (<client id>)"
    $roots = @(${env:ProgramFiles}, ${env:ProgramFiles(x86)}, $env:ProgramData, "$env:SystemRoot\Temp", "$env:SystemRoot\SystemTemp") | Where-Object { $_ }
    # The 32-bit client service runs as SYSTEM, so its profile data lands under SysWOW64\config\systemprofile
    $profiles = @("$env:SystemRoot\System32\config\systemprofile", "$env:SystemRoot\SysWOW64\config\systemprofile") + @(Get-UserProfileFolders)
    foreach ($p in $profiles) {
        $roots += Join-Path $p 'AppData\Local'
        $roots += Join-Path $p 'AppData\Roaming'
        $roots += Join-Path $p 'AppData\Local\Temp'      # extracted client copies (Temp\ScreenConnect\<version>)
    }
    $ids = @($ClientIds | Where-Object { $_ } | ForEach-Object { [regex]::Escape("($_)") })
    $name = '^ScreenConnect' + $(if ($ids) { '|' + ($ids -join '|') } else { '' })
    foreach ($r in ($roots | Select-Object -Unique)) {
        if (-not [IO.Directory]::Exists($r)) { continue }
        try { foreach ($d in [IO.Directory]::GetDirectories($r)) { if (($d -split '\\')[-1] -match $name) { $d } } } catch { }
    }
    # ClickOnce copies sit two levels down with shortened names: Apps\2.0\<random>\<random>\scre..tion_25b0fbb6ef7eb094_...
    foreach ($p in $profiles) {
        $apps = Join-Path $p 'AppData\Local\Apps\2.0'
        if (-not [IO.Directory]::Exists($apps)) { continue }
        foreach ($a in (Get-ChildItem -LiteralPath $apps -Directory -Force -ErrorAction SilentlyContinue)) {
            foreach ($b in (Get-ChildItem -LiteralPath $a.FullName -Directory -Force -ErrorAction SilentlyContinue)) {
                Get-ChildItem -LiteralPath $b.FullName -Directory -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.Name -match '^(scre\.\.[a-z]+_[0-9a-f]{16}_|ScreenConnect)' } | Select-Object -ExpandProperty FullName
            }
        }
    }
}

function Test-ScreenConnectServerService {
    # The services of a self-hosted ScreenConnect SERVER (the support company's side), which must never be cleaned up as a leftover client
    param([string]$Name)
    return $Name -match '^ScreenConnect (Web Server|Relay|Session Manager|Security Manager)$'
}

function Get-ScreenConnectServerFolders {
    # Where a self-hosted server lives, from its services (their programs sit in <server folder>\Bin)
    param($Services)
    foreach ($s in @($Services | Where-Object { $_ -and (Test-ScreenConnectServerService $_.Name) })) {
        $p = Get-CommandTargetPath $s.PathName
        if ($p -match '^(.+?)(\\Bin)?\\[^\\]+$') { $Matches[1] }
    }
}

function Test-ScreenConnectFolderName {
    # Is the folder itself named like a ScreenConnect client? (its parent doesn't count: a client can run from the Desktop)
    param([string]$Path, [string[]]$ClientIds = @())
    $leaf = ($Path.TrimEnd('\') -split '\\')[-1]
    return $leaf -match '^ScreenConnect' -or ($leaf -match '^scre\.\.[a-z]+_[0-9a-f]{16}_' -and $Path -match '\\Apps\\2\.0\\') -or
           ($leaf -match '\(([0-9a-fA-F]{16})\)$' -and $ClientIds -contains $Matches[1])
}

function Test-ScreenConnectFolderRemovable {
    # Pure safety rule for cleanup: only a ScreenConnect folder, and only inside a known parent
    param([string]$Path, [string[]]$AllowedRoots, [string[]]$ClientIds = @())
    if ($Path -match '(^|\\)\.\.(\\|$)') { return $false }
    $rooted = @($AllowedRoots | Where-Object { $_ -and $Path.StartsWith($_.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
    return $rooted -and (Test-ScreenConnectFolderName $Path $ClientIds)
}

# ---------------------------------------------------------------------------
# ScreenConnect verification (pure: takes a state object, used by cleanup + tests)
# ---------------------------------------------------------------------------

function Format-Few($Items, [int]$Most = 2) {
    # "a; b and 3 more"
    $all = @($Items | Where-Object { $_ })
    return "$(($all | Select-Object -First $Most) -join '; ')$(if ($all.Count -gt $Most) { " and $($all.Count - $Most) more" })"
}

function Get-ScreenConnectId([string]$Text) { if ($Text -match '\(([0-9a-fA-F]{8,})\)') { $Matches[1].ToLowerInvariant() } }

function Select-ScreenConnectLsaEntries {
    <#
        Pure. The sign-in entries that go with the clients being removed, as they
        are written in the registry: usually the full path of the client's add-on.
        Never one of a client that stays. Without a client ID in it, an entry goes
        only when no client stays; one of another client only when its file is gone.
        Windows Installer leaves an entry behind when two clients of the same
        version are on the PC, so this can't be left to the uninstaller.
    #>
    param([string[]]$Entries = @(), [string[]]$ClientIds = @(), $Survivors = @(), [scriptblock]$FileExists = { param($path) [IO.File]::Exists($path) -or [IO.File]::Exists("$path.dll") })
    $Survivors = @($Survivors | Where-Object { $_ }); $stay = @($Survivors | ForEach-Object { $_.ClientId })
    foreach ($e in $Entries) {
        $id = Get-ScreenConnectId $e
        if ($e -notmatch 'ScreenConnect' -and (-not $id -or $ClientIds -notcontains $id)) { continue }      # a renamed client is known by its ID
        if (-not $Survivors -or ($id -and $stay -notcontains $id -and ($ClientIds -contains $id -or -not (& $FileExists $e)))) { $e }
    }
}

function Write-VerificationReport {
    param($state, [string]$heading, $survivors = @(), [string[]]$Targets = @())
    # Targets = the only clients that had to go. What belongs to any other one doesn't fail the check either: a removal of these can't take it away.
    # Items owned by intentionally-kept instances ($survivors) are logged as KEPT and don't fail the check.
    # Shared items (ProgramData\ScreenConnect, System32 DLLs, LSA token) are kept whenever any survivor exists.
    $survivors = @($survivors | Where-Object { $_ })
    $ids  = @($survivors | ForEach-Object { $_.ClientId } | Where-Object { $_ })
    $dirs = @($survivors | ForEach-Object { $_.InstallFolder } | Where-Object { $_ })
    $items = [System.Collections.Generic.List[object]]::new()
    $add = { param($label, $text, $shared) $items.Add([pscustomobject]@{ Label = $label; Text = [string]$text; Shared = [bool]$shared }) }
    foreach ($x in $state.Instances)     { & $add $(if ($x.ServiceName) { "Service: $($x.ServiceName)" } else { "Running support session: $($x.ClientId)$(Get-Prop $x 'SessionId')" }) "$($x.ServiceName) ($($x.ClientId)) $(Get-Prop $x 'InstallFolder')" $false }
    foreach ($x in $state.OtherServices) { & $add "Service: $($x.Name)" $x.Name $false }
    foreach ($x in $state.Processes)     { & $add "Process: $($x.Name) PID $($x.ProcessId)" $x.ExecutablePath $false }
    foreach ($x in $state.Uninstall)     { & $add "Installed entry: $($x.DisplayName)$(if ($x.SystemComponent) { ' (hidden)' })" $x.DisplayName $false }
    foreach ($x in $state.Msi)           { & $add "MSI registration: $($x.ProductName) $($x.ProductCode)" $x.ProductName $false }
    foreach ($x in $state.Tasks)         { & $add "Scheduled task: $($x.TaskPath)$($x.TaskName)" "$($x.TaskName) $($x.Actions)" $false }
    foreach ($x in $state.RunKeys)       { & $add "Run key: $($x.Location)\$($x.Name)" "$($x.Name) $($x.Command)" $false }
    foreach ($x in $state.Startup)       { & $add "Startup item: $($x.Location)\$($x.Name)" "$($x.Name) $($x.Target)" $false }
    foreach ($x in $state.Folders)       { & $add "Folder: $x" $x ($x -notmatch '\([0-9a-fA-F]{8,}\)$') }
    foreach ($x in $state.SystemDlls)    { & $add "System DLL: $x" $x $true }
    foreach ($x in $state.LsaScreenConnect) { & $add "Windows sign-in entry: $x" $x (-not (Get-ScreenConnectId $x)) }

    $remaining = [System.Collections.Generic.List[string]]::new()
    Write-TriageLog "--- $heading ---"
    foreach ($i in $items) {
        $id = Get-ScreenConnectId $i.Text
        $kept = $survivors -and ($i.Shared -or ($ids -and (Test-InScope $i.Text $ids)) -or ($Targets -and $id -and $Targets -notcontains $id) -or @($dirs | Where-Object { $i.Text.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count)
        if ($kept) { Write-TriageLog "KEPT (instance not targeted): $($i.Label)" } else { $remaining.Add($i.Label) }
    }
    if ($remaining.Count -eq 0) { Write-TriageLog 'PASS: no targeted ScreenConnect services, processes, install entries, tasks, startup items, folders or sign-in entries remain.' -Level OK }
    else { foreach ($r in $remaining) { Write-TriageLog "REMAINING: $r" -Level WARN } }
    return $remaining.ToArray()
}

# ---------------------------------------------------------------------------
# result.json: the contract between the scripts and Toolkit-GUI.ps1
# ---------------------------------------------------------------------------

function Write-ToolkitResult {
    param(
        [Parameter(Mandatory)][string]$Folder,
        [Parameter(Mandatory)][ValidateSet('Triage','Cleanup','Verify','Undo','Scanner')][string]$Tool,
        [int]$ExitCode,
        [Parameter(Mandatory)][ValidateSet('Red','Amber','Green')][string]$Verdict,
        [bool]$DryRun = $false,
        [string[]]$Targets = @(),      # what this run covers: 'sc:<client id>', 'sc:*', a tool key or 'fix:<id>'
        $Instances = @(),
        [string[]]$TrustedHosts = @(),
        $Tools = @(),
        $Sessions = @(),
        $Connections = @(),
        $Findings = @(),
        $Timeline = @(),
        [string[]]$Story = @(),
        $Blockable = @(),              # tools that could be kept from running again: Key, Name, Here, Rules
        $Since = $null,                # compared with the scan before: Time, Fresh, Gone
        [int]$Days = 0,                # how far back a scan looked
        [string[]]$Parts = @(),        # optional parts a scan looked at: Files, Browser
        [string]$NextStep = '',
        [ValidateSet('','Triage','DryRun','Cleanup','Verify')][string]$NextAction = '',
        $Seconds = $null,              # how long each step of a scan took: name -> seconds
        [string]$About = '',           # make, model, Windows version and user, for the report
        [string]$SummaryPath = ''
    )
    $r = [pscustomobject][ordered]@{
        Tool        = $Tool
        Computer    = $env:COMPUTERNAME
        Time        = (Get-Date).ToString('o')
        Version     = Get-ToolkitVersion
        ExitCode    = $ExitCode
        Verdict     = $Verdict
        DryRun      = $DryRun
        Targets     = @($Targets | Where-Object { $_ })
        Instances   = @($Instances | Where-Object { $_ } | ForEach-Object { [pscustomobject][ordered]@{
                          Id = (Get-InstanceKey $_); ClientId = $_.ClientId; CallbackHost = $_.CallbackHost; CallbackPort = $_.CallbackPort
                          SessionType = $_.SessionType; State = [string](Get-Prop $_ 'State'); Trusted = [bool](Test-HostListed $_.CallbackHost $TrustedHosts -Trusted) } })
        Tools       = @($Tools | Where-Object { $_ })
        Sessions    = @($Sessions | Where-Object { $_ } | ForEach-Object { [pscustomobject][ordered]@{ Tool = $_.Tool; Start = $(if ($_.Start) { $_.Start.ToString('yyyy-MM-dd HH:mm') } else { '' }); Who = $_.Who; How = $_.How; Kind = [string](Get-Prop $_ 'Kind'); To = [string](Get-Prop $_ 'To'); Own = [bool](Get-Prop $_ 'Own') } })
        Connections = @($Connections | Where-Object { $_ } | ForEach-Object { [pscustomobject][ordered]@{
                          ProcessId = $_.OwningProcess; Tool = Get-Prop $_ 'Tool'; Remote = "$($_.RemoteAddress):$($_.RemotePort)"; State = [string]$_.State } })
        Findings    = @($Findings | Where-Object { $_ } | ForEach-Object { [pscustomobject][ordered]@{ Severity = $_.Severity; Category = $_.Category; Title = $_.Title; Detail = [string](Get-Prop $_ 'Detail')
                          Fix = $(if (Get-Prop $_ 'Fix') { [pscustomobject][ordered]@{ Id = $_.Fix.Id; Kind = $_.Fix.Kind; Target = $_.Fix.Target; Text = $_.Fix.Text; On = $_.Fix.On; Final = [bool](Get-Prop $_.Fix 'Final') } } else { $null }); Fresh = [bool](Get-Prop $_ 'Fresh'); Told = [bool](Get-Prop $_ 'Told'); Past = [bool](Get-Prop $_ 'Past') } })      # a missing else would be saved as {} by Windows PowerShell
        Timeline    = @($Timeline | Where-Object { $_ } | ForEach-Object { [pscustomobject][ordered]@{ Time = $_.Time.ToString($(if ($_.Time.TimeOfDay.Ticks) { 'yyyy-MM-dd HH:mm' } else { 'yyyy-MM-dd' })); Source = $_.Source; User = [string]$_.User; Message = $_.Message; Key = [bool](Get-Prop $_ 'Key') } })
        Story       = @($Story | Where-Object { $_ })
        Blockable   = @($Blockable | Where-Object { $_ })
        Since       = $(if ($Since) { [pscustomobject][ordered]@{ Time = $Since.Time.ToString('o'); Fresh = $Since.Fresh; Gone = $Since.Gone } } else { $null })
        Days        = $Days
        Parts       = @($Parts | Where-Object { $_ })
        NextStep    = $NextStep
        NextAction  = $NextAction
        About       = $About
        Seconds     = $Seconds
        SummaryPath = $SummaryPath
    }
    # Written under another name first, so the window never reads half a file
    $final = Join-Path $Folder 'result.json'
    $r | ConvertTo-Json -Depth 5 | Set-Content -Path "$final.tmp" -Encoding UTF8
    Move-Item -LiteralPath "$final.tmp" -Destination $final -Force
}

function Get-FindingMarks {
    # What the technician said about findings on this PC: "category|title" -> done or wrong. Stays in the results folder.
    param([Parameter(Mandatory)][string]$OutputRoot)
    $marks = @{}; $f = Join-Path $OutputRoot 'marks.json'
    if ([IO.File]::Exists($f)) { try { foreach ($x in ([IO.File]::ReadAllText($f) | ConvertFrom-Json | ForEach-Object { $_ })) { if ($x.Mark -in 'done', 'wrong') { $marks[[string]$x.Finding] = [string]$x.Mark } } } catch { Write-Verbose "Not readable: $f" } }
    return $marks
}

function Set-FindingMark {
    # -Mark '' takes it back
    param([Parameter(Mandatory)][string]$OutputRoot, [Parameter(Mandatory)][string]$Finding, [ValidateSet('done', 'wrong', '')][string]$Mark = '')
    $marks = Get-FindingMarks -OutputRoot $OutputRoot
    if ($Mark) { $marks[$Finding] = $Mark } else { $marks.Remove($Finding) }
    $list = @($marks.Keys | Sort-Object | ForEach-Object { [pscustomobject][ordered]@{ Finding = $_; Mark = $marks[$_] } })
    [IO.File]::WriteAllText((Join-Path $OutputRoot 'marks.json'), (ConvertTo-Json -InputObject $list), (New-Object Text.UTF8Encoding $true))
}

function Update-ImprovementFile {
    # Notes for a better toolkit, nothing about the customer (see RMMToolkit.Improve.psm1). Never stops a run.
    param([Parameter(Mandatory)][string]$OutputRoot)
    try {
        # -Global: loaded from in here they would not see each other
        foreach ($m in 'JobFile', 'Improve') { Import-Module (Join-Path $PSScriptRoot "RMMToolkit.$m.psm1") -Global -DisableNameChecking }
        $f = Save-ImprovementFile -OutputRoot $OutputRoot; if ($f) { Write-TriageLog "Improvement file (nothing about the customer, not sent anywhere): $f" }
    } catch { Write-TriageLog "The improvement file could not be written: $($_.Exception.Message)" -Level WARN }
}

# ---------------------------------------------------------------------------
# Notes that only an administrator may write: what is in them is acted on later, and the results folder is open to everybody
# ---------------------------------------------------------------------------

function Test-AdminOnly([string]$Path) {
    # Was this written by an administrator, and can nobody else change it?
    $admins = 'S-1-5-32-544', 'S-1-5-18'
    try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop } catch { return $false }
    if ($admins -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { return $false }
    $write = [Security.AccessControl.FileSystemRights]'WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership, WriteAttributes, WriteExtendedAttributes'
    foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($r.AccessControlType -eq 'Allow' -and $admins -notcontains $r.IdentityReference.Value -and ($r.FileSystemRights -band $write)) { return $false }
    }
    return $true
}

function Save-AdminFile {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Text)
    $d = Split-Path -Parent $Path; if (-not (Test-Path -LiteralPath $d)) { [void](New-Item -ItemType Directory -Path $d -Force) }
    $tmp = "$Path.$([guid]::NewGuid().ToString('N')).tmp"
    # Nobody else can open it between its creation and the permissions
    $fs = [IO.File]::Open($tmp, 'CreateNew', 'Write', 'None')
    try {
        if ($env:OS -eq 'Windows_NT' -and (Test-IsAdmin)) {
            $acl = New-Object Security.AccessControl.FileSecurity; $acl.SetAccessRuleProtection($true, $false)
            foreach ($x in @('S-1-5-32-544', 'FullControl'), @('S-1-5-18', 'FullControl'), @('S-1-5-32-545', 'Read')) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $x[0]), $x[1], 'Allow'))) }
            $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
            Set-Acl -LiteralPath $tmp -AclObject $acl -ErrorAction Stop
        }
        $b = (New-Object Text.UTF8Encoding $true).GetBytes($Text); $fs.Write($b, 0, $b.Length)
    } catch { $fs.Close(); Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue; throw } finally { $fs.Close() }
    Move-Item -LiteralPath $tmp -Destination $Path -Force -ErrorAction Stop
}

function Read-AdminFile([string]$Path) {
    # Its content as an object. Nothing when it isn't there, is damaged, belongs to another PC or somebody else could have touched it
    if (-not [IO.File]::Exists($Path)) { return }
    if ($env:OS -eq 'Windows_NT' -and (Test-IsAdmin) -and -not (Test-AdminOnly $Path)) { Write-Verbose "Not used, others can change it: $Path"; return }
    try { $x = [IO.File]::ReadAllText($Path) | ConvertFrom-Json } catch { return }
    if ((Get-Prop $x 'Computer') -eq $env:COMPUTERNAME) { return $x }
}

function Test-ItemKey([string]$Key) {
    # Names of items become part of a command line
    return $Key -match '^[\w.:*-]+$'
}

function Get-ToolkitResults {
    # All earlier results for this PC, from the output folder
    param([Parameter(Mandatory)][string]$OutputRoot)
    foreach ($d in (Get-ChildItem -LiteralPath $OutputRoot -Directory -ErrorAction SilentlyContinue)) {
        $f = Join-Path $d.FullName 'result.json'
        if (-not [IO.File]::Exists($f)) { continue }
        try { $r = [IO.File]::ReadAllText($f) | ConvertFrom-Json } catch { continue }
        if ((Get-Prop $r 'Computer') -eq $env:COMPUTERNAME) { $r }
    }
}

function Get-ToolkitGuide {
    <#
        Where are we, and what is the one sensible next click? Pure, so every
        situation the window can be in is unit tested.
        Selected = ticked rows ('sc:<id>', 'sc:*', tool key, 'fix:<id>'). Online = adapters still connected.
        Approved = what the technician agreed to: the one-click job is running, and these are its steps (Get-JobMove
        decides which of them it takes by itself). Without it nothing is removed: the way there is 'Job', which asks.
        Settings and adware can be dealt with online; only removing a remote tool needs the network off.
        Adware and what was wrong in a browser need no restart either, unless something was in use.
        Cleaned = already done since the scan. Fixed = what was put right in the last week, can be undone and was not found again.
        Also = a second, smaller button; 'Confirm' = let the technician say the PC is offline when Windows can't tell.
        Again = what the check still found, for doing it once more. Tries of another version don't count: after an update
        the same step can work. Results from before 2.7.1 don't name their version.
        Step: 1 scan, 2 review, 3 disconnect, 4 remove, 5 verify. Action: Scan, Job, Network, Cleanup, Restart, Verify, Summary or ''.
    #>
    param($Results = @(), [string[]]$Selected = @(), [string[]]$Online = @(), [datetime]$BootTime = [datetime]::MinValue, [string]$Version = (Get-ToolkitVersion), [string[]]$Approved = @())
    $say = { param($step, $tone, $title, $text, $action, $label, $also = '')
        [pscustomobject]@{ Step = $step; Tone = $tone; Title = $title; Text = $text; Action = $action; Label = $label; Also = $also; Cleaned = @($cleaned); Again = @($again); Fixed = @($fixed) } }
    $cleaned = @(); $again = @(); $fixed = @()
    $latest = { param($list) @($list | Sort-Object { [datetime]$_.Time } -Descending)[0] }
    $scan = & $latest @($Results | Where-Object { $_.Tool -eq 'Triage' })
    if (-not $scan) { return & $say 1 'Neutral' 'Scan this PC' 'Looks for remote-access software and who used it. Changes nothing on this PC.' 'Scan' 'Start scan' }
    $since = [datetime]$scan.Time
    $all = @($Results | Where-Object { $_.Tool -eq 'Cleanup' -and -not $_.DryRun })
    # Undone since? Then it counts as never fixed.
    $undone = @{}; foreach ($u in $Results) { if ($u.Tool -eq 'Undo') { foreach ($k in $u.Targets) { if (-not $undone[$k] -or $undone[$k] -lt [datetime]$u.Time) { $undone[$k] = [datetime]$u.Time } } } }
    $live = @{}; foreach ($r in $all) { $live[$r] = @(Get-Prop $r 'Targets' | Where-Object { (Test-ItemKey $_) -and (-not $undone[$_] -or $undone[$_] -lt [datetime]$r.Time) }) }
    $removals = @($all | Where-Object { $live[$_].Count -and [datetime]$_.Time -gt $since })
    $cleaned = @($removals | ForEach-Object { $live[$_] } | Select-Object -Unique)
    # A scan after the fix must not take away the way back
    $not = @{}; foreach ($r in $Results) { if ($r.Tool -eq 'Triage') { foreach ($f in @(Get-Prop $r 'Findings')) { $x = Get-FindingFix $f; if ($x -and ((Get-Prop $x 'Final') -or ($r -eq $scan -and $cleaned -notcontains $x.Id))) { $not[[string]$x.Id] = $true } } } }
    $fixed = @($all | Where-Object { [datetime]$_.Time -gt $since.AddDays(-7) } | ForEach-Object { $live[$_] } | Where-Object { $_ -like 'fix:*' -and -not $not[$_] } | Select-Object -Unique)
    if ($Approved) { $Selected = $Approved }
    $pending = @($Selected | Where-Object { $_ -and $cleaned -notcontains $_ })
    $count = "$($pending.Count) item$(if ($pending.Count -ne 1) { 's' })"
    $fixes = @($pending | Where-Object { $_ -like 'fix:*' }).Count; $tools = $pending.Count - $fixes; $wayIn = [bool]@($pending | Where-Object { Test-WayIn $_ })
    if ($pending -and -not $Approved) {
        $covered = @($Results | Where-Object { $_.Tool -eq 'Cleanup' -and $_.DryRun -and [datetime]$_.Time -gt $since } | ForEach-Object { Get-Prop $_ 'Targets' })
        $title = if (-not $tools) { 'Settings to put right' } elseif (-not $wayIn) { 'Unwanted software found' } elseif ($scan.Verdict -eq 'Red') { 'Unwanted remote access found' } else { 'Check what should go' }
        return & $say 2 $scan.Verdict $title "$($scan.NextStep)" 'Job' "$(if ($tools) { 'Clean this PC' } else { 'Put right' }) ($count)" $(if (@($pending | Where-Object { $covered -notcontains $_ }).Count) { 'DryRun' } else { '' })
    }
    if ($pending) {
        if ($Online -and $wayIn) { return & $say 3 'Amber' 'Disconnect this PC from the internet' "The toolkit could not switch everything off. Pull the network cable and turn off Wi-Fi, so nobody can step in while the tools are removed. Still online through: $($Online -join ', '). This continues by itself once the PC is offline." 'Network' 'Open network settings' $(if ($Online -like 'unknown*') { 'Confirm' } else { '' }) }
        return & $say 4 'Red' "Removing $count" 'Evidence is saved first.' 'Cleanup' "Clean this PC ($count)"
    }
    if ($removals) {
        $toolsGone = [bool]@($cleaned | Where-Object { Test-WayIn $_ }); $gone = [bool]@($cleaned | Where-Object { $_ -notlike 'fix:*' })
        $still = @(); $tries = 0; $updated = $false
        $state = foreach ($group in 'sc', 'tools', 'fix') {
            $mine = { param($r) (Get-ResultGroup @(Get-Prop $r 'Targets')[0]) -eq $group }
            $removed = & $latest @($removals | Where-Object { & $mine $_ })
            if (-not $removed) { continue }
            $check = & $latest @($Results | Where-Object { $_.Tool -eq 'Verify' -and [datetime]$_.Time -gt [datetime]$removed.Time -and (& $mine $_) })
            if (-not $check) { 'open' } else { $check.Verdict }
            if ($check -and $check.Verdict -eq 'Red') {
                $again += @($cleaned | Where-Object { (Get-ResultGroup $_) -eq $group })
                $still += @(Get-Prop $check 'Findings' | Where-Object { $_ -and $_.Category -eq 'Remaining' } | ForEach-Object { [string]$_.Title })
                $tries = [math]::Max($tries, @($removals | Where-Object { (& $mine $_) -and [string](Get-Prop $_ 'Version') -eq $Version }).Count)
                if ([string](Get-Prop $removed 'Version') -ne $Version) { $updated = $true }
            }
        }
        if ($state -contains 'open') {
            $last = & $latest $removals
            if ($BootTime -gt [datetime]$last.Time) { return & $say 5 'Amber' 'Check that everything is gone' $(if ($toolsGone) { 'The PC was restarted. Verify now, while still offline.' } else { 'The PC was restarted. Verify now.' }) 'Verify' 'Verify' }
            $left = @($removals | Where-Object { $_.Verdict -ne 'Green' }).Count
            $calm = @{}; foreach ($f in @($Results | Where-Object { $_.Tool -eq 'Triage' } | ForEach-Object { Get-Prop $_ 'Findings' })) { $x = Get-FindingFix $f; if ($x -and (Get-Prop $f 'Category') -in 'Browser', 'Last resort', 'Keep out') { $calm[[string]$x.Id] = $true } }
            if (-not $left -and -not @($cleaned | Where-Object { $_ -notlike 'ad-*' -and -not $calm[$_] })) { return & $say 5 'Amber' 'Check that everything is gone' 'Nothing was in use, so no restart is needed.' 'Verify' 'Verify' }
            return & $say 5 'Amber' $(if ($toolsGone) { 'Restart while still offline' } else { 'Restart to finish' }) "$(if ($left) { 'Some items are in use and go while Windows restarts. ' })$(if ($toolsGone) { 'Keep the network off, restart' } else { 'Restart' }), $(if ($Approved) { 'and sign in: the toolkit opens again, checks everything and finishes the job.' } else { 'open this window again and verify.' })" 'Restart' 'Restart this PC' 'Verify'
        }
        if ($state -contains 'Red') {
            $names = if ($still) { "Still there: $(Format-Few $still)." } else { 'The check found items that came back or could not be removed (see Findings).' }
            # The same thing a third time won't help. A new scan shows what is there now, and what puts it back.
            if ($tries -ge 2) { return & $say 4 'Red' 'It is still there after the second try' "$names Scan again: the new list shows what is there now and what may put it back." 'Scan' 'Scan again' }
            $off = [bool]@($again | Where-Object { Test-WayIn $_ })
            if ($updated) { $names += ' The last try was made with another version of the toolkit; this one may be able to do it.' }
            return & $say 4 'Red' 'Something is still there' "$names $(if ($Approved) { 'Trying once more.' } else { 'Remove it once more.' })" $(if (-not $Approved) { 'Job' } elseif ($Online -and $off) { 'Network' } else { 'Cleanup' }) $(if ($Approved -and $Online -and $off) { 'Open network settings' } else { 'Remove it once more' })
        }
        return & $say 5 'Green' $(if ($gone) { 'Everything you picked is gone' } else { 'Everything you picked is fixed' }) $(if ($toolsGone) { 'Scan once more. If that is clean, the PC can go back online.' } else { 'Scan once more to be sure.' }) 'Scan' 'Scan again'
    }
    $title = switch ($scan.Verdict) { 'Red' { 'Action needed' } 'Amber' { 'Check with the customer' } default { 'No unwanted remote access found' } }
    & $say 2 $scan.Verdict $title "$($scan.NextStep)" 'Summary' 'Open the report'
}

Export-ModuleMember -Function *
