#Requires -Version 5.1
<#
    RMMToolkit.History.psm1
    -----------------------
    Which programs ran on this PC, even when they are deleted since. Windows
    notes that in several places, each for its own purpose:
      bam          last run of every program per user, about the last week
      UserAssist   what somebody started by double-click, per user, for good
      Prefetch     the newest 1000 or so, file names only, first and last run
      PCA, MuiCache  which file a user ever ran and its product name, no time
    Reads only. Also compares a scan with the one before it.
    Needs RMMToolkit.Common.psm1 and RMMToolkit.Settings.psm1 to be imported first.
#>

Set-StrictMode -Version 2.0

$script:Runnable = '\.(exe|com|scr|bat|cmd|ps1|vbs|vbe|js|hta|msi)$'

function ConvertFrom-UserAssist {
    # One value of the UserAssist list -> path and last run, or nothing. The name is stored with every letter moved by 13.
    param([string]$Name, $Data)
    $text = -join ($Name.ToCharArray() | ForEach-Object { $n = [int]$_; if ($n -ge 65 -and $n -le 90) { [char](65 + ($n - 52) % 26) } elseif ($n -ge 97 -and $n -le 122) { [char](97 + ($n - 84) % 26) } else { $_ } })
    if ($text -notmatch $script:Runnable) { return }
    $known = @{ '6D809377-6AF0-444B-8957-A3773F02200E' = 'C:\Program Files'; '7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E' = 'C:\Program Files (x86)'; '1AC14E77-02E7-4E5D-B744-2EB1AE5198B7' = 'C:\Windows\System32'
        'D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27' = 'C:\Windows\SysWOW64'; 'F38BF404-1D43-42F2-9305-67DE0B28FC23' = 'C:\Windows' }
    if ($text -match '^\{([0-9A-F-]{36})\}(\\.+)$') { $base = $known[$Matches[1]]; $text = if ($base) { $base + $Matches[2] } else { $Matches[2].TrimStart('\') } }
    $time = $null
    if ($Data -is [byte[]] -and $Data.Length -ge 68) { $t = [BitConverter]::ToInt64($Data, 60); if ($t -gt 0) { try { $time = [datetime]::FromFileTime($t) } catch { } } }
    [pscustomobject]@{ Path = $text; Time = $time }
}

function Get-DriveMap {
    # \Device\HarddiskVolume3 -> C:
    if (-not ('RmmToolkit.Drives' -as [type])) {
        Add-Type -Namespace RmmToolkit -Name Drives -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern uint QueryDosDevice(string n, System.Text.StringBuilder t, int max); public static string Get(string n) { var t = new System.Text.StringBuilder(1024); return QueryDosDevice(n, t, 1024) == 0 ? "" : t.ToString(); }'
    }
    $map = @{}
    foreach ($d in [IO.Directory]::GetLogicalDrives()) { $n = $d.TrimEnd('\'); $dev = [RmmToolkit.Drives]::Get($n); if ($dev) { $map[$dev] = $n } }
    return $map
}

function New-RunRecord { param([string]$Path, $Time, [string]$User, [string]$Source, [string]$Product = '', [string]$Company = '', $First = $null) [pscustomobject]@{ Path = $Path; Name = ($Path -split '\\')[-1]; Time = $Time; First = $First; User = $User; Source = $Source; Product = $Product; Company = $Company } }

function Get-ProgramRuns {
    # Everything Windows noted, one record per place it was noted in
    $drives = Get-DriveMap
    foreach ($base in 'SYSTEM\CurrentControlSet\Services\bam\State\UserSettings', 'SYSTEM\CurrentControlSet\Services\bam\UserSettings') {
        foreach ($sid in (Get-RegSubKeyNames HKLM $base)) {
            $v = Get-RegValues HKLM "$base\$sid"; if (-not $v) { continue }
            $user = if ($sid -match '^S-1-(5-21|12-1)-') { Get-SidUser $sid } else { '' }
            foreach ($n in $v.Keys) {
                if ($n -notmatch $script:Runnable -or $v[$n] -isnot [byte[]] -or $v[$n].Length -lt 8) { continue }
                $path = if ($n -match '^(\\Device\\[^\\]+)(\\.+)$' -and $drives[$Matches[1]]) { $drives[$Matches[1]] + $Matches[2] } else { $n }
                $t = [BitConverter]::ToInt64($v[$n], 0)
                New-RunRecord $path $(if ($t -gt 0) { [datetime]::FromFileTime($t) }) $user 'bam'
            }
        }
    }
    foreach ($sid in (Get-UserHiveSids)) {
        $user = Get-SidUser $sid
        $ua = "$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
        foreach ($g in (Get-RegSubKeyNames HKU $ua)) {
            $v = Get-RegValues HKU "$ua\$g\Count"; if (-not $v) { continue }
            foreach ($n in $v.Keys) { $x = ConvertFrom-UserAssist $n $v[$n]; if ($x) { New-RunRecord $x.Path $x.Time $user 'UserAssist' } }
        }
        $v = Get-RegValues HKU "$sid\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store"
        if ($v) { foreach ($n in $v.Keys) { if ($n -match $script:Runnable) { New-RunRecord $n $null $user 'PCA' } } }
        $v = Get-RegValues HKU "${sid}_Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
        if ($v) { foreach ($n in $v.Keys) { if ($n -match '^(.+)\.FriendlyAppName$') { $p = $Matches[1]; if ($p -match $script:Runnable) { New-RunRecord $p $null $user 'MuiCache' ([string]$v[$n]) ([string]$v["$p.ApplicationCompany"]) } } } }
    }
    foreach ($f in (Get-ChildItem -LiteralPath "$env:SystemRoot\Prefetch" -Filter *.pf -File -ErrorAction SilentlyContinue)) {
        if ($f.Name -match '^(.+)-[0-9A-F]{8}\.pf$' -and $Matches[1] -match $script:Runnable) { New-RunRecord $Matches[1] $f.LastWriteTime '' 'Prefetch' -First $f.CreationTime }
    }
}

function Merge-ProgramRuns {
    <#
        Pure: one line per program file, with the newest time anyone noted. Prefetch
        only knows file names, so its times go to the one file of that name, or
        stand alone when no other place knows the program.
    #>
    param($Records = @())
    $by = [ordered]@{}; $loose = @{}
    foreach ($r in $Records) {
        if (-not $r) { continue }
        if ($r.Source -eq 'Prefetch') { $k = $r.Name.ToLowerInvariant(); if (-not $loose[$k] -or $r.Time -gt $loose[$k].Time) { $loose[$k] = $r }; continue }
        $k = $r.Path.ToLowerInvariant()
        if (-not $by.Contains($k)) { $by[$k] = [pscustomobject]@{ Name = $r.Name; Path = $r.Path; Time = $r.Time; Users = @(); Product = ''; Company = ''; Sources = @() } }
        $x = $by[$k]
        if ($r.Time -and (-not $x.Time -or $r.Time -gt $x.Time)) { $x.Time = $r.Time }
        if ($r.User -and $x.Users -notcontains $r.User) { $x.Users += $r.User }
        if ($r.Product) { $x.Product = $r.Product }; if ($r.Company) { $x.Company = $r.Company }
        if ($x.Sources -notcontains $r.Source) { $x.Sources += $r.Source }
    }
    $names = @{}; foreach ($x in $by.Values) { $n = $x.Name.ToLowerInvariant(); if ($names.ContainsKey($n)) { $names[$n] += @($x) } else { $names[$n] = @($x) } }
    foreach ($k in $loose.Keys) {
        # Prefetch cuts names after 29 letters
        $same = if ($names.ContainsKey($k)) { $names[$k] } elseif ($k.Length -ge 29) { @($names.Keys | Where-Object { $_.StartsWith($k) } | ForEach-Object { $names[$_] }) } else { @() }
        if (-not @($same).Count) { $r = $loose[$k]; $by["?$k"] = [pscustomobject]@{ Name = $r.Name; Path = ''; Time = $r.Time; Users = @(); Product = ''; Company = ''; Sources = @('Prefetch') } }
        elseif (@($same).Count -eq 1 -and (-not $same[0].Time -or $loose[$k].Time -gt $same[0].Time)) { $same[0].Time = $loose[$k].Time; $same[0].Sources += 'Prefetch' }
    }
    $by.Values
}

function Get-RunVerdicts {
    <#
        Pure: what the programs that ran tell. Present = keys of the remote tools
        that are on the PC anyway. Files that are still there are judged by the
        rest of the scan, so this is about what is gone.
        Source and Key go to the timeline; Severity is empty when it only belongs there.
    #>
    param($Runs = @(), [Parameter(Mandatory)]$Index, [Parameter(Mandatory)]$Watchlist, [string[]]$Present = @(), [string[]]$Trusted = @(), [datetime]$Since, [scriptblock]$Exists = { param($p) [IO.File]::Exists($p) })
    foreach ($r in $Runs) {
        if (-not $r -or ($r.Time -and $r.Time -lt $Since)) { continue }
        $user = $r.Users -join ', '
        $when = "$(if ($r.Time) { ' on ' + $r.Time.ToString('yyyy-MM-dd HH:mm') })$(if ($user) { " on $user's account" })"
        $there = $r.Path -and (& $Exists $r.Path)
        $rest = "$(if ($r.Path) { "$($r.Path); " })$(if ($there) { 'still there' } elseif ($r.Path) { 'deleted since' } else { 'only its name is known' })"
        $say = { param($sev, $cat, $title, $detail, $source, $tool = '', [switch]$Key) [pscustomobject]@{ Severity = $sev; Category = $cat; Title = $title; Detail = $detail; Source = $source; Tool = $tool; Key = [bool]$Key; Time = $r.Time; User = $user; Name = $r.Name; Path = $r.Path } }
        $help = Get-HelperKind $r.Name $Watchlist
        if ($help) { & $say 'High' $help.Category "$($help.What) was run$($when): $($r.Name)" "$rest. $($help.Why)" 'Helper program run' -Key; continue }
        if (-not $r.Path -and $r.Name -notmatch '\.exe$') { continue }
        $byName = Find-RmmVendor -Signatures $Index -Text $r.Name -Field processes
        if (-not $byName -and $r.Path) { $byName = Find-RmmVendor -Signatures $Index -Text $r.Path -Field paths }
        $byFile = if ($r.Product -match '\bViewer\b') { $null } else { Find-RmmVendor -Signatures $Index -Text $r.Company -Field signers }
        if (-not $byFile -and $r.Product -and $r.Product -notmatch '\bViewer\b') { $byFile = Find-RmmVendor -Signatures $Index -Text $r.Product -Field products }
        # A name alone is weak: another maker's product with the same file name is not this tool
        if ($byName -and -not $byFile -and $r.Company -and (Get-Prop $byName 'products')) { $byName = $null }
        $v = if ($byFile) { $byFile } else { $byName }
        if ($v) {
            $renamed = $byFile -and -not $byName -and -not (Find-RmmVendor -Signatures ([pscustomobject]@{ vendors = @($byFile) }) -Text ($r.Name -replace '[_\-.]', ' ') -Field names)
            if ($Trusted -contains $v.key -or (Get-Prop $v 'kind') -eq 'adware') { continue }
            if ($there -or $Present -contains $v.key) { if ($r.Time) { & $say '' '' '' $r.Name 'Remote tool run' $v.name -Key:$renamed }; continue }
            if ($renamed) { & $say 'High' 'Ran earlier' "$($v.name) was run under another name$($when): $($r.Name)" "$rest. Ask the customer who was on the PC then." 'Remote tool run' $v.name -Key }
            elseif ($r.Time) { & $say 'Low' 'Ran earlier' "$($v.name) was run$when and is no longer on this PC" "$($r.Name); $rest. Ask the customer who helped them then." 'Remote tool run' $v.name -Key }
            continue
        }
        if (-not $there -and $r.Path -match '\\(Downloads|Desktop|Documents|Temp|Public|OneDrive[^\\]*)\\' -and (Test-PatternMatch -Text ($r.Name -replace '\.\w+$', '') -Patterns @($Watchlist.lureFileNames))) {
            & $say 'Medium' 'Download' "Program with a typical bait name was run$when and deleted: $($r.Name)" "$rest. Nobody can tell any more what it was." 'Download run' -Key
        }
    }
}

# ---------------------------------------------------------------------------
# Compared with the scan before
# ---------------------------------------------------------------------------

function Get-FindingKey($Finding) {
    # The same finding in two scans: numbers and times in it may differ
    $x = Get-FindingFix $Finding
    if ($x) { return [string]$x.Id }
    return "$($Finding.Category)|$($Finding.Title)" -replace '\d+', '#'
}

function Compare-WithEarlierScan {
    <#
        Marks each finding: Fresh = not in the earlier scan, Told = already in the earlier
        scan and about the past (Past), where nothing is left to do: no reason for a new alarm.
        Returns when that scan was and how many of its findings are gone, or nothing
        when there is no earlier scan. Parts = what this scan looked at (Files, Browser):
        what only one of the two looked at is neither new nor gone. The same goes for files older
        than one of them looked back (Days).
    #>
    param($Findings = @(), $Earlier = $null, [string[]]$Parts = @('Files', 'Browser'), [int]$Days = 0)
    foreach ($f in $Findings) { $f | Add-Member -NotePropertyMembers @{ Fresh = $false; Told = $false } -Force }
    if (-not $Earlier) { return }
    $before = if ($Earlier.PSObject.Properties['Parts']) { @($Earlier.Parts) } else { @('Files', 'Browser') }
    $of = @{ Files = 'Hiding', 'Files', 'Download', 'New files', 'Snooping'; Browser = 'Browser', 'Last resort' }
    $apart = @('Not checked', 'Keep out') + @(foreach ($p in $of.Keys) { if (($before -contains $p) -ne ($Parts -contains $p)) { $of[$p] } })
    $scan = [pscustomobject]@{ Time = Get-Date; Days = $Days; Parts = $Parts }
    $was = @{}; foreach ($f in @($Earlier.Findings)) { if ($f) { $was[(Get-FindingKey $f)] = $(if ($apart -contains $f.Category -or -not (Test-LookedFor $f $Earlier $scan)) { 'Info' } else { $f.Severity }) } }
    $now = @{}
    foreach ($f in $Findings) {
        $k = Get-FindingKey $f; $now[$k] = $true
        if (-not $was.ContainsKey($k)) { $f.Fresh = $f.Severity -ne 'Info' -and $apart -notcontains $f.Category -and (Test-LookedFor $f $scan $Earlier) }
        elseif (Get-Prop $f 'Past') { $f.Told = $true }
    }
    [pscustomobject]@{ Time = [datetime]$Earlier.Time; Fresh = @($Findings | Where-Object { $_.Fresh }).Count; Gone = @($was.Keys | Where-Object { $was[$_] -ne 'Info' -and -not $now[$_] }).Count }
}

Export-ModuleMember -Function *
