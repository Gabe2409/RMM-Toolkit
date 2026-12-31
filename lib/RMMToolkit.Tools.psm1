#Requires -Version 5.1
<#
    RMMToolkit.Tools.psm1
    ---------------------
    Which remote-access tools are on this PC, how sure we are, where they
    connect to and who used them. READ-ONLY, shared by the scan and the
    cleanup scripts so both always mean the same thing by "a tool".

    Needs RMMToolkit.Common.psm1 to be imported first; Get-BuiltInRemoteAccess
    also needs RMMToolkit.Settings.psm1.
#>

Set-StrictMode -Version 2.0

# ---------------------------------------------------------------------------
# Snapshot: one read of everything a tool can hide in
# ---------------------------------------------------------------------------

function Get-ToolSnapshotWork {
    # Collectors for Invoke-ParallelCollect. The scan adds its own to this list.
    [ordered]@{
        Services    = { Get-ServiceInventory }
        Processes   = { Get-ProcessInventory }
        Uninstall   = { Get-UninstallEntries }
        Msi         = { Get-MsiProductRegistrations }
        Tasks       = { Get-ScheduledTaskInventory }
        RunKeys     = { Get-RunKeyEntries }
        Startup     = { Get-StartupFolderEntries }
        Connections = { Get-ConnectionInventory }
    }
}

function New-ToolSnapshot {
    param([Parameter(Mandatory)]$Collected, $Files = @())
    $h = [ordered]@{}
    foreach ($k in (Get-ToolSnapshotWork).Keys) { $h[$k] = @($Collected.Data[$k]) }
    $h['Files']  = @($Files)                # loose programs in Downloads, Desktop, Temp... (full paths)
    $h['Traces'] = @($Collected.Data.Keys | Where-Object { $_ -like 'Trace*' } | ForEach-Object { $Collected.Data[$_] } | Where-Object { $_ })
    $h['Errors'] = $Collected.Errors
    $h['Seconds'] = $Collected.Seconds
    [pscustomobject]$h
}

function Get-ToolSnapshot {
    # For the cleanup scripts: read everything now, with the traces (needs RMMToolkit.Traces.psm1). Loose files are looked for only in the usual places.
    # -Quick leaves out the file types and components, the slowest part: for a second look during a removal.
    param([Parameter(Mandatory)][string]$LibPath, [switch]$Quick)
    $mods = @('Common', 'Tools', 'Traces' | ForEach-Object { Join-Path $LibPath "RMMToolkit.$_.psm1" })
    $work = Get-ToolSnapshotWork
    $work['Loose'] = { Get-LooseProgramPaths }
    $more = Get-TraceWork; foreach ($k in $more.Keys) { if (-not $Quick -or $k -ne 'TraceClasses') { $work[$k] = $more[$k] } }
    $c = Invoke-ParallelCollect -Work $work -Modules $mods
    New-ToolSnapshot -Collected $c -Files @($c.Data['Loose'])
}

function Get-LooseProgramPaths {
    # Programs users run straight from a download, where portable remote tools live
    $roots = @(foreach ($u in (Get-UserProfileFolders)) { 'Downloads', 'Desktop', 'Documents', 'AppData\Local\Temp' | ForEach-Object { Join-Path $u $_ } }) + @('C:\Users\Public')
    $s = Invoke-FileSweep -Roots $roots -ProgramNames @('\.(exe|msi|com|scr)$') -Since ([datetime]::MaxValue) -Depth 3 -MaxFolders 8000 -MaxSeconds 30
    $s.DropPrograms | ForEach-Object { $_.FullName }
}

# ---------------------------------------------------------------------------
# What is this program?
# ---------------------------------------------------------------------------

function Get-ProgramVendor {
    <#
        Says which remote tool a program file is. The file's own signature and
        product name win over its file name: they survive renaming, and they stop
        an unrelated program that happens to share a name from being reported.
    #>
    param([string]$Path, [Parameter(Mandatory)]$Index, [Parameter(Mandatory)][scriptblock]$Identity, [switch]$NameOnly)
    if (-not $Path) { return $null }
    $leaf = ($Path -split '\\')[-1]
    $byName = Find-RmmVendor -Signatures $Index -Text $leaf -Field processes
    $byPath = Find-RmmVendor -Signatures $Index -Text $Path -Field paths
    $id = $null
    if (-not $NameOnly -or $byName -or $byPath) { $id = & $Identity $Path }
    $byFile = $null
    if ($id) {
        # A viewer lets this PC look at others, not the other way round
        if ("$($id.Product) $($id.Description)" -match '\bViewer\b' -and "$($id.Product) $($id.Description)" -notmatch 'Server|Host|Service') { return $null }
        $byFile = Find-RmmVendor -Signatures $Index -Text $id.Signer -Field signers
        if (-not $byFile) { $byFile = Find-RmmVendor -Signatures $Index -Text @($id.Product, $id.Description) -Field products }
        if (-not $byFile) { $byFile = Find-RmmVendor -Signatures $Index -Text $id.OriginalName -Field processes }
    }
    if ($byFile) {
        # Installers and custom clients keep the product name in the file name or folder; a renamed copy keeps neither
        $sameName = @($byName, $byPath | Where-Object { $_ -and $_.key -eq $byFile.key }).Count -gt 0
        if (-not $sameName) { $sameName = [bool](Find-RmmVendor -Signatures ([pscustomobject]@{ vendors = @($byFile) }) -Text ($leaf -replace '[_\-.]', ' ') -Field names) }
        return [pscustomobject]@{ Vendor = $byFile; How = 'file'; Renamed = -not $sameName; Identity = $id }
    }
    if ($byPath) { return [pscustomobject]@{ Vendor = $byPath; How = 'folder'; Renamed = $false; Identity = $id } }
    if ($byName) {
        # Only the file name matches, but the file says it is someone else's product: not this tool
        if ($id -and $id.Signer -and $id.Product -and (Get-Prop $byName 'products')) { return $null }
        return [pscustomobject]@{ Vendor = $byName; How = 'name'; Renamed = $false; Identity = $id }
    }
    return $null
}

function New-ToolRecord {
    param([string]$Key, [string]$Name, [string]$Kind, [string]$Source, [string]$Note)
    [pscustomobject][ordered]@{
        Key = $Key; Name = $Name; Kind = $Kind; Source = $Source; Note = $Note
        Removable = ($Source -eq 'known' -and $Key -ne 'screenconnect')
        Trusted = $false; Running = $false; Installed = $false; Renamed = $false; Hidden = $false; UserWritable = $false; Certain = $false; ViewerOnly = $false; HiddenService = $false; HiddenTask = $false
        InstalledOn = $null; Signer = ''; Controller = ''; SafeMode = $false
        Services = [System.Collections.Generic.List[object]]::new(); Processes = [System.Collections.Generic.List[object]]::new()
        Uninstall = [System.Collections.Generic.List[object]]::new(); Msi = [System.Collections.Generic.List[object]]::new()
        Tasks = [System.Collections.Generic.List[object]]::new(); RunKeys = [System.Collections.Generic.List[object]]::new()
        Startup = [System.Collections.Generic.List[object]]::new(); Folders = [System.Collections.Generic.List[string]]::new()
        Files = [System.Collections.Generic.List[string]]::new(); Connections = [System.Collections.Generic.List[object]]::new()
    }
}

function Test-UserWritablePath { param([string]$Path) return [bool]$Path -and $Path -match '^[A-Za-z]:\\' -and -not (Test-StandardPath $Path) -and $Path -notmatch '^[A-Za-z]:\\ProgramData\\(ScreenConnect|chocolatey|ZeroTier)\\' }

function Resolve-RemoteTools {
    <#
        Turns a snapshot into one record per remote tool, with everything that
        belongs to it. Pure apart from -Identity (reads a file's signer), so it
        is unit tested with made-up snapshots.
    #>
    param(
        [Parameter(Mandatory)]$Snapshot,
        [Parameter(Mandatory)]$Index,
        $Catalog = $null,
        $Folders = @(),                       # from Find-ToolFolders
        [string[]]$TrustedTools = @(),
        [scriptblock]$Identity = { param($p) Get-FileIdentity $p }
    )
    $tools = [ordered]@{}
    $rec = {
        param($v, $c)
        $key = if ($v) { $v.key } else { 'other:' + ($c.name -replace '[^\w]+', '-').Trim('-').ToLowerInvariant() }
        if (-not $tools.Contains($key)) {
            $tools[$key] = if ($v) { New-ToolRecord $key $v.name $v.kind 'known' ([string](Get-Prop $v 'note')) } else { New-ToolRecord $key $c.name 'remote' 'catalog' 'Less common tool from the LOLRMM list. Remove it with its own uninstaller.' }
        }
        $tools[$key]
    }
    $see = {
        # Facts that come with a program file
        param($t, $hit, $path)
        if ($hit.Renamed) { $t.Renamed = $true }
        if ($hit.How -ne 'name') { $t.Certain = $true }
        if ($path -and (Test-UserWritablePath $path)) {
            $t.UserWritable = $true
            if ($hit.How -eq 'file' -and -not $t.Files.Contains($path)) { $t.Files.Add($path) }    # cleanup moves these; other places are the uninstaller's job
        }
        if ($hit.Identity) {
            if ($hit.Identity.Signer -and -not $t.Signer) { $t.Signer = $hit.Identity.Signer }
            if ($hit.Identity.Created -and (-not $t.InstalledOn -or $hit.Identity.Created -lt $t.InstalledOn)) { $t.InstalledOn = $hit.Identity.Created }
        }
    }
    # Windows' own programs are looked at by name only: hundreds of files, none of them a renamed remote tool
    $system = '^[A-Za-z]:\\Windows\\(System32|SysWOW64|WinSxS|SystemApps|servicing|Microsoft\.NET|ImmersiveControlPanel|UUS)\\'

    if (-not $PSBoundParameters.ContainsKey('Identity')) {
        $all = @($Snapshot.Services | ForEach-Object { Get-CommandTargetPath $_.PathName }) + @($Snapshot.Processes | ForEach-Object { $_.ExecutablePath }) + @($Snapshot.RunKeys | ForEach-Object { Get-CommandTargetPath $_.Command }) +
            @($Snapshot.Tasks | ForEach-Object { $_.Actions -split ' \|\| ' } | ForEach-Object { Get-CommandTargetPath $_ })
        Read-FilesAhead (@($all | Where-Object { $_ -match '\\' -and $_ -notmatch $system }) + @($Snapshot.Files)) -With Get-FileIdentity
    }

    foreach ($s in $Snapshot.Services) {
        $path = Get-CommandTargetPath $s.PathName
        $hit = Get-ProgramVendor -Path $path -Index $Index -Identity $Identity -NameOnly:($path -match $system)
        $v = if ($hit) { $hit.Vendor } else { Find-RmmVendor -Signatures $Index -Text @($s.Name, $s.DisplayName) -Field services }
        $c = if (-not $v) { Find-CatalogTool $Catalog -Program ($path -split '\\')[-1] -Service $s.Name } else { $null }
        if (-not $v -and -not $c) { continue }
        $t = & $rec $v $c
        $t.Services.Add($s); $t.Installed = $true; $t.Certain = $true
        if ($s.State -eq 'Running') { $t.Running = $true }
        if (Get-Prop $s 'Hidden') { $t.HiddenService = $true }
        if ($hit) { & $see $t $hit $path }
    }
    $pids = @{}
    foreach ($p in $Snapshot.Processes) {
        $path = if ($p.ExecutablePath) { $p.ExecutablePath } else { $p.Name }
        $hit = Get-ProgramVendor -Path $path -Index $Index -Identity $Identity -NameOnly:($path -match $system -or $path -notmatch '\\')
        $c = if (-not $hit) { Find-CatalogTool $Catalog -Program $p.Name } else { $null }
        if (-not $hit -and -not $c) { continue }
        $t = & $rec $(if ($hit) { $hit.Vendor }) $c
        $t.Processes.Add($p); $t.Running = $true; $pids[[int]$p.ProcessId] = $t
        if ($hit) { & $see $t $hit $path }
    }
    foreach ($n in $Snapshot.Connections) {
        $owner = [int]$n.OwningProcess
        if ($pids.ContainsKey($owner)) { $pids[$owner].Connections.Add($n) }
    }
    foreach ($u in $Snapshot.Uninstall) {
        if (-not $u.DisplayName -or $u.DisplayName -match '\bViewer\b') { continue }
        $v = Find-RmmVendor -Signatures $Index -Text $u.DisplayName -Field names
        if (-not $v) { $v = Find-RmmVendor -Signatures $Index -Text $u.Publisher -Field signers }
        $c = if (-not $v) { Find-CatalogTool $Catalog -DisplayName $u.DisplayName } else { $null }
        if (-not $v -and -not $c) { continue }
        $t = & $rec $v $c
        $t.Uninstall.Add($u); $t.Installed = $true; $t.Certain = $true
        if ($u.InstallDate -and (-not $t.InstalledOn -or $u.InstallDate -lt $t.InstalledOn.Date)) { $t.InstalledOn = $u.InstallDate }
    }
    foreach ($m in $Snapshot.Msi) {
        if ($m.ProductName -match '\bViewer\b') { continue }
        $v = Find-RmmVendor -Signatures $Index -Text $m.ProductName -Field names
        if ($v) { $t = & $rec $v $null; $t.Msi.Add($m); $t.Installed = $true; $t.Certain = $true }
    }
    foreach ($e in @(@($Snapshot.RunKeys | ForEach-Object { ,@('RunKeys', $_, $_.Command) }) + @($Snapshot.Startup | ForEach-Object { ,@('Startup', $_, $(if ($_.Target) { $_.Target } else { '"' + $_.Location + '\' + $_.Name + '"' })) }) +
            @($Snapshot.Tasks | ForEach-Object { foreach ($a in ($_.Actions -split ' \|\| ')) { ,@('Tasks', $_, $a) } }))) {
        $path = Get-CommandTargetPath $e[2]
        $hit = Get-ProgramVendor -Path $path -Index $Index -Identity $Identity -NameOnly:($path -match $system -or $path -notmatch '\\')
        if (-not $hit) { continue }
        $t = & $rec $hit.Vendor $null
        if (-not $t.($e[0]).Contains($e[1])) { $t.($e[0]).Add($e[1]) }
        if ($e[0] -eq 'Tasks' -and (Get-Prop $e[1] 'Hidden')) { $t.HiddenTask = $true }
        & $see $t $hit $path
        if ($hit.Identity) { $t.Installed = $true }     # the program it starts really exists
    }
    foreach ($f in $Snapshot.Files) {
        $hit = Get-ProgramVendor -Path $f -Index $Index -Identity $Identity
        if (-not $hit -or $hit.How -eq 'folder') { continue }
        $t = & $rec $hit.Vendor $null
        if (-not $t.Files.Contains($f)) { $t.Files.Add($f) }
        if ($hit.Renamed) { $t.Renamed = $true }
        if ($hit.How -eq 'file') { $t.Certain = $true }
        if ($hit.Identity -and -not $t.Signer) { $t.Signer = $hit.Identity.Signer }
        if ($hit.Identity -and -not $t.InstalledOn) { $t.InstalledOn = $hit.Identity.Created }
    }
    foreach ($d in $Folders) {
        $v = $Index.Vendors | Where-Object { $_.key -eq $d.Key } | Select-Object -First 1
        if ($v) { (& $rec $v $null).Folders.Add($d.Path) }
    }
    foreach ($t in $tools.Values) {
        $t.Trusted = $TrustedTools -contains $t.Key
        # Hidden = installed, but no entry at all in the installed-programs list. One visible entry is enough: many
        # products register helper packages that are hidden by design.
        $visible = @($t.Uninstall | Where-Object { -not $_.SystemComponent }).Count
        $t.Hidden = -not $visible -and ($t.Uninstall.Count -gt 0 -or $t.Msi.Count -gt 0)
        # Plain arrays for everyone else: Windows PowerShell 5.1 can fail on @(...) around a generic list
        foreach ($p in 'Services', 'Processes', 'Uninstall', 'Msi', 'Tasks', 'RunKeys', 'Startup', 'Folders', 'Files', 'Connections') { $t.$p = $t.$p.ToArray() }
    }
    $tools.Values
}

function Join-ToolRecord {
    # Pure: -First plus whatever -Second has on top. Uninstallers leave new things behind, and forget old ones.
    param([Parameter(Mandatory)]$First, $Second)
    if (-not $Second) { return $First }
    $id = @{
        Services = { $_.Name }; Processes = { $_.ProcessId }; Uninstall = { $_.RegistryPath }; Msi = { $_.PackedGuid }; Tasks = { "$($_.TaskPath)$($_.TaskName)" }
        RunKeys = { "$($_.Location)\$($_.Name)" }; Startup = { "$($_.Location)\$($_.Name)" }; Folders = { $_ }; Files = { $_ }
    }
    foreach ($p in $id.Keys) {
        $have = @($First.$p | ForEach-Object $id[$p])
        $First.$p = @($First.$p) + @($Second.$p | Where-Object { $_ -and $have -notcontains ($_ | ForEach-Object $id[$p]) })
    }
    return $First
}

function Get-ToolRemains {
    # Pure: one line per thing that is still there, for previews, verification and reports
    param([Parameter(Mandatory)]$Tool)
    foreach ($x in $Tool.Services)  { "Service: $($x.Name) [$($x.State)]" }
    foreach ($x in $Tool.Processes) { "Running program: $($x.Name) (PID $($x.ProcessId))" }
    foreach ($x in $Tool.Uninstall) { "Installed program: $($x.DisplayName)$(if ($x.SystemComponent) { ' (hidden)' })" }
    foreach ($x in $Tool.Msi)       { if (@($Tool.Uninstall | Where-Object { $_.KeyName -ieq $x.ProductCode }).Count -eq 0) { "Installer registration: $($x.ProductName) $($x.ProductCode)" } }
    foreach ($x in $Tool.Tasks)     { "Scheduled task: $($x.TaskPath)$($x.TaskName)" }
    foreach ($x in $Tool.RunKeys)   { "Startup entry: $($x.Location)\$($x.Name)" }
    foreach ($x in $Tool.Startup)   { "Startup item: $($x.Location)\$($x.Name)" }
    foreach ($x in $Tool.Folders)   { "Folder: $x" }
    foreach ($x in $Tool.Files)     { "Program file: $x" }
}

# ---------------------------------------------------------------------------
# Folders. Only names from rmm-signatures.json, only in known parents.
# ---------------------------------------------------------------------------

function Get-ToolFolderParents {
    $p = @(${env:ProgramFiles}, ${env:ProgramFiles(x86)}, "$env:ProgramData", "$env:SystemRoot\Temp", "$env:SystemRoot\SystemTemp")
    $profiles = @("$env:SystemRoot\System32\config\systemprofile", "$env:SystemRoot\SysWOW64\config\systemprofile", "$env:SystemRoot\ServiceProfiles\LocalService", "$env:SystemRoot\ServiceProfiles\NetworkService") + @(Get-UserProfileFolders)
    foreach ($u in $profiles) { $p += 'AppData\Local', 'AppData\Roaming', 'AppData\Local\Programs', 'AppData\Local\Temp' | ForEach-Object { Join-Path $u $_ } }
    $p | Where-Object { $_ } | Select-Object -Unique
}

function Get-UserParents([string[]]$Parents, [string]$Which) {
    # Pure: the Local folder of every user, or the user's own folder above it
    foreach ($p in $Parents) { if ($p -match '^(.+)\\AppData\\Local$') { if ($Which -eq 'USERPROFILE') { $Matches[1] } else { $p } } }
}

function Test-ToolFolderMatch {
    # Pure safety rule: does this folder match one of the vendor's own folder names, directly inside a known parent?
    param([string]$Path, [string[]]$Rules, [string[]]$Parents, [string]$WinDir = $env:SystemRoot)
    $Path = $Path.TrimEnd('\')
    if ($Path -match '(^|\\)\.{1,2}(\\|$)' -or $Path -match '[*?]') { return $false }
    foreach ($r in $Rules) {
        if (-not $r -or -not (Test-CleanupFolderRule $r)) { continue }
        if ($r -match '^%WINDIR%\\(.+)$') { if ($Path -ieq "$WinDir\$($Matches[1])") { return $true }; continue }
        $in = $Parents
        if ($r -match '^%(LOCALAPPDATA|USERPROFILE)%\\(.+)$') { $in = @(Get-UserParents $Parents $Matches[1]); $r = $Matches[2] }
        foreach ($p in $in) {
            $pre = $p.TrimEnd('\') + '\'
            if (-not $Path.StartsWith($pre, [StringComparison]::OrdinalIgnoreCase)) { continue }
            $rest = $Path.Substring($pre.Length)
            if (($rest -split '\\').Count -eq ($r -split '\\').Count -and $rest -like $r) { return $true }
        }
    }
    return $false
}

function Find-ToolFolders {
    # Vendor folders that exist, whether or not the tool is still installed
    param([Parameter(Mandatory)]$Index, [string[]]$Parents = @(Get-ToolFolderParents))
    $children = @{}
    $list = {
        param($dir)
        if (-not $children.ContainsKey($dir)) { $children[$dir] = @(try { [IO.Directory]::GetDirectories($dir) | ForEach-Object { ($_ -split '\\')[-1] } } catch { }) }
        $children[$dir]
    }
    foreach ($v in $Index.Vendors) {
        foreach ($r in @(Get-Prop $v 'folders' | Where-Object { $_ })) {
            if ($r -match '^%WINDIR%\\(.+)$') { $d = "$env:SystemRoot\$($Matches[1])"; if ([IO.Directory]::Exists($d)) { [pscustomobject]@{ Key = $v.key; Path = $d } }; continue }
            $in = $Parents
            if ($r -match '^%(LOCALAPPDATA|USERPROFILE)%\\(.+)$') { $in = @(Get-UserParents $Parents $Matches[1]); $r = $Matches[2] }
            $ix = $r.LastIndexOf('\'); $sub = if ($ix -gt 0) { $r.Substring(0, $ix) } else { '' }; $leaf = $r.Substring($ix + 1)
            foreach ($p in $in) {
                $dir = if ($sub) { "$p\$sub" } else { $p }
                foreach ($n in (& $list $dir)) { if ($n -like $leaf) { [pscustomobject]@{ Key = $v.key; Path = "$dir\$n" } } }
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Rating
# ---------------------------------------------------------------------------

function Test-ViewerOnly {
    # VNC tools share one name with their viewer. Installed without the program that lets others in, and without a service: only the viewer.
    param([Parameter(Mandatory)]$Tool, $Vendor)
    $need = @(Get-Prop $Vendor 'serverFiles' | Where-Object { $_ })
    if (-not $need -or $Tool.Services.Count -or -not $Tool.Installed) { return $false }
    $dirs = @(@($Tool.Folders) + @($Tool.Uninstall | ForEach-Object { ([string]$_.InstallLocation).Trim('" ') }) | Where-Object { $_ -and [IO.Directory]::Exists($_) -and $_ -match '\\Program Files' })
    if (-not $dirs) { return $false }      # can't look, so don't play it down
    foreach ($d in $dirs) { foreach ($n in $need) { if (Get-ChildItem -LiteralPath $d -Filter $n -Recurse -File -Force -ErrorAction SilentlyContinue | Select-Object -First 1) { return $false } } }
    return $true
}

function Get-ToolRating {
    <#
        Pure decision: how worrying is this tool? A remote tool on its own is a
        question for the customer (Medium). It becomes High when something shows
        it was meant to go unnoticed, or that it came with others.
    #>
    param([Parameter(Mandatory)]$Tool, [datetime]$Since, [string[]]$KnownBadHosts = @(), [bool]$Company = $false)
    $recent = $Tool.InstalledOn -and $Tool.InstalledOn -ge $Since.Date
    $active = $Tool.Running -or $Tool.Installed
    $why = [System.Collections.Generic.List[string]]::new()
    $sev = 'Low'
    if ($active) { $sev = 'Medium'; $why.Add($(if ($Tool.Running) { 'running now' } else { 'installed' })) }
    elseif ($Tool.Files.Count) { $why.Add('downloaded, not installed'); if ($recent) { $sev = 'Medium' } }
    else { $why.Add('leftovers only: the tool itself is gone') }
    if ($Tool.Kind -eq 'adware') {
        # No way in, so never High. A folder of the user, a hidden task: that is how all of them work.
        if ($recent) { $why.Add("arrived $($Tool.InstalledOn.ToString('yyyy-MM-dd'))") }
        return [pscustomobject]@{ Severity = $(if ($Tool.Trusted) { 'Info' } else { $sev }); Why = $why -join ', '; Recent = [bool]$recent }
    }
    if ($recent) { $why.Add("arrived $($Tool.InstalledOn.ToString('yyyy-MM-dd'))") }
    if ($Tool.Source -eq 'catalog') { if (-not ($recent -and $active)) { $sev = 'Low' } }
    elseif ($Tool.ViewerOnly -and -not $Tool.Renamed) { $sev = 'Low'; $why.Add('only its viewer: lets this PC look at others, not the other way round') }
    elseif ($Tool.Trusted -and -not $Tool.Renamed) { $sev = 'Info'; $why.Add('on your trusted list') }
    else {
        if ($Tool.UserWritable -and $active) { $why.Add('runs from a folder any program can write to'); if ($recent) { $sev = 'High' } }
        if ($Company -and $recent -and $active) { $why.Add('arrived together with another remote tool'); $sev = 'High' }
        if ($Tool.HiddenTask) { $why.Add('hides its scheduled task from the Windows task list'); $sev = 'High' }
        if ($Tool.HiddenService) { $why.Add('hides its service from the Windows service list'); $sev = 'High' }
        if ($Tool.Hidden -and $active) { $why.Add('hidden from the installed-programs list'); $sev = 'High' }
    }
    if ($Tool.Renamed) { $why.Add('renamed: the file claims to be something else'); $sev = 'High' }
    if ($Tool.Controller -and (@($Tool.Controller -split '[,\s]+' | Where-Object { $_ -and (Test-HostListed ($_ -replace '^\w+://', '' -replace '[:/].*$', '') $KnownBadHosts) }).Count)) { $why.Add('controlled from a known-bad address'); $sev = 'High' }
    if ($Tool.SafeMode) { $why.Add('also starts in Safe Mode') }
    [pscustomobject]@{ Severity = $sev; Why = $why -join ', '; Recent = [bool]$recent }
}

function Test-ToolPick {
    <#
        Pure decision: does this tool start ticked for removal? Yes when it was meant to go
        unnoticed, and when it is one that scammers use a lot ("abused" in the signatures).
        On a company's PC its own IT may have installed an agent, so that stays a question.
    #>
    param([Parameter(Mandatory)]$Tool, $Vendor, [bool]$Managed = $false)
    if (-not $Tool.Removable -or $Tool.Trusted) { return $false }
    if ($Tool.Severity -eq 'High' -or $Tool.Key -like 'sc:*') { return $true }
    return [bool](Get-Prop $Vendor 'abused') -and -not ($Managed -and $Vendor.kind -eq 'agent')
}

# ---------------------------------------------------------------------------
# Who controls it: the address or account a tool reports to
# ---------------------------------------------------------------------------

function ConvertFrom-ToolConfig {
    # Pure: picks the controlling address/account out of a tool's own settings text
    param([Parameter(Mandatory)][string]$Key, [AllowEmptyString()][string]$Text)
    $pattern = switch ($Key) {
        'rustdesk'   { '(?m)^\s*(?:custom-rendezvous-server|relay-server|api-server)\s*=\s*[''"]([^''"\r\n]+)[''"]' }
        'meshagent'  { '(?m)^\s*MeshServer\s*=\s*(\S+)' }
        'netsupport' { '(?mi)^\s*(?:Secondary)?Gateway(?:Address)?\s*=\s*([^\s;]+\.[^\s;]+)' }
        'simplehelp' { '(?i)<ConnectTo[^>]*>\s*([^<\s][^<]*?)\s*<|(?i)<ConnectTo[^>]*?(?:value|address|url)\s*=\s*"([^"]+)"' }
        default      { return '' }
    }
    $found = foreach ($m in [regex]::Matches($Text, $pattern)) { @($m.Groups[1].Value, $(if ($m.Groups.Count -gt 2) { $m.Groups[2].Value })) | Where-Object { $_ } }
    return (@($found | Select-Object -Unique) -join ', ')
}

function Get-ToolController {
    param([Parameter(Mandatory)]$Tool)
    $read = {
        param($files)
        foreach ($f in ($files | Where-Object { $_ } | Select-Object -Unique)) {
            try { if ([IO.File]::Exists($f)) { $v = ConvertFrom-ToolConfig $Tool.Key ([IO.File]::ReadAllText($f)); if ($v) { $v } } } catch { }
        }
    }
    $near = @($Tool.Services | ForEach-Object { Get-CommandTargetPath $_.PathName }) + @($Tool.Processes | ForEach-Object { $_.ExecutablePath }) | Where-Object { $_ -and $_ -match '\\' } | ForEach-Object { $_.Substring(0, $_.LastIndexOf('\')) } | Select-Object -Unique
    $reg = { param($path, $names) foreach ($r in "SOFTWARE\$path", "SOFTWARE\WOW6432Node\$path") { $v = Get-RegValues HKLM $r; if ($v) { foreach ($n in $names) { if ($v[$n]) { [string]$v[$n] } } } } }
    $out = switch ($Tool.Key) {
        'rustdesk'    { & $read (@(Get-UserProfileFolders) + "$env:SystemRoot\ServiceProfiles\LocalService" | ForEach-Object { "$_\AppData\Roaming\RustDesk\config\RustDesk2.toml" }) }
        'meshagent'   { & $read ($near | ForEach-Object { "$_\MeshAgent.msh" }); foreach ($k in (Get-RegSubKeyNames HKLM 'SOFTWARE\Open Source')) { & $reg "Open Source\$k" @('MeshServerUrl') } }
        'netsupport'  { & $read ($near | ForEach-Object { "$_\client32.ini" }) }
        'simplehelp'  { & $read (@($Tool.Folders) + @("$env:ProgramData\JWrapper-Remote Access") | ForEach-Object { "$_\JWAppsSharedConfig\serviceconfig.xml" }) }
        'tacticalrmm' { & $reg 'TacticalRMM' @('BaseURL', 'ApiURL') }
        'atera'       { & $reg 'ATERA Networks\AlphaAgent' @('IntegratorLogin') }
        'action1'     { & $reg 'Action1\Agent' @('CustomerId') | ForEach-Object { "customer $_" } }
        default       { }
    }
    return (@($out | Where-Object { $_ } | Select-Object -Unique) -join ', ')
}

# ---------------------------------------------------------------------------
# Who connected: session history from the tools' own logs
# ---------------------------------------------------------------------------

function New-Session {
    # Kind: Visit = somebody connected, Command = ran a command, File = sent a file (Item). Client and To: which ScreenConnect client, and where it reports.
    param([string]$Tool, $Start, [string]$Who, [string]$How, [string]$Source, $End = $null, [string]$Kind = 'Visit', [string]$Item = '', [string]$Client = '', [string]$To = '')
    [pscustomobject][ordered]@{ Tool = $Tool; Start = $Start; End = $End; Who = $Who; How = $How; Source = $Source; Kind = $Kind; Item = $Item; Client = $Client; To = $To; Count = 1; Own = $false }
}

function ConvertFrom-DateText {
    param([string]$Text, [string[]]$Formats)
    $d = [datetime]::MinValue
    if ([datetime]::TryParseExact($Text.Trim(), $Formats, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AllowWhiteSpaces, [ref]$d)) { return $d }
    return $null
}

function ConvertFrom-AnyDeskTrace {
    # Incoming    2026-12-06, 02:47    User    123456789    123456789      (User = someone clicked Accept, Passwd/Token = unattended)
    param([AllowEmptyString()][string]$Text, [string]$Source)
    foreach ($m in [regex]::Matches($Text, '(?m)^Incoming\s+(\d{4}-\d\d-\d\d),\s*(\d\d:\d\d)\s+(\S+)\s+(.+?)\s*$')) {
        $how = switch ($m.Groups[3].Value) { 'User' { 'accepted by someone at the PC' } 'Passwd' { 'unattended, with a password' } 'Token' { 'unattended, saved login' } 'REJECTED' { 'rejected' } default { $_ } }
        New-Session 'AnyDesk' (ConvertFrom-DateText "$($m.Groups[1].Value) $($m.Groups[2].Value)" 'yyyy-MM-dd HH:mm') ('AnyDesk ID ' + ((@($m.Groups[4].Value -split '\s{2,}|\t') | Where-Object { $_ } | Select-Object -Unique) -join ' / ')) $how $Source
    }
}

function ConvertFrom-TeamViewerLog {
    # id <tab> remote name <tab> dd-MM-yyyy HH:mm:ss <tab> end <tab> local user <tab> type <tab> guid; times are UTC
    param([AllowEmptyString()][string]$Text, [string]$Source)
    foreach ($line in ($Text -split '\r?\n')) {
        $f = $line -split '\t'
        if ($f.Count -lt 6) { continue }
        $s = ConvertFrom-DateText $f[2] 'dd-MM-yyyy HH:mm:ss'; $e = ConvertFrom-DateText $f[3] 'dd-MM-yyyy HH:mm:ss'
        if (-not $s) { continue }
        New-Session 'TeamViewer' ([datetime]::SpecifyKind($s, 'Utc').ToLocalTime()) "$($f[1].Trim()) (ID $($f[0].Trim()))" "$($f[5].Trim()) as $($f[4].Trim())" $Source $(if ($e) { [datetime]::SpecifyKind($e, 'Utc').ToLocalTime() })
    }
}

function ConvertFrom-RustDeskLog {
    param([AllowEmptyString()][string]$Text, [string]$Source)
    foreach ($m in [regex]::Matches($Text, '(?m)^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)[^\]]*\].*?Connection opened from ([^\s,]+)')) {
        New-Session 'RustDesk' (ConvertFrom-DateText $m.Groups[1].Value 'yyyy-MM-dd HH:mm:ss') ($m.Groups[2].Value.TrimEnd('.')) 'connected' $Source
    }
}

function ConvertFrom-ScreenConnectLog {
    <#
        Pure. What a ScreenConnect client wrote to the Application log (Time, Message;
        oldest first) as sessions: who connected and until when, which commands ran
        and which files were sent. The same log is full of network errors, some of
        which say "connected" as well; those are no visitors.
        A command or file belongs to whoever was connected through that client then.
        The same file sent again and again on one day is one entry with a count.
    #>
    param($Events = @(), [string]$Source = 'event log')
    $open = @{}; $sent = @{}; $where = @{}; $all = [System.Collections.Generic.List[object]]::new()
    foreach ($e in $Events) {
        $text = [string]$e.Message
        $id = if ($text -match 'Instance Fingerprint:\s*([0-9a-fA-F]{16})\b' -or $text -match '\(([0-9a-fA-F]{16})\)\\') { $Matches[1].ToLowerInvariant() } else { '' }
        if ($text -match 'Relay Server:\s*\w+://([^/\s:]+(?::\d+)?)') { $where[$id] = $Matches[1] }
        # The version, path and address at the end say nothing about what happened
        $what = ($text -creplace '(?s)\s*\bVersion:\s*\d.*$').Trim(); $line = ($what -split '\r?\n')[0].Trim()
        if (-not $open.ContainsKey($id)) { $open[$id] = [System.Collections.Generic.List[object]]::new() }
        $now = if ($open[$id].Count) { $open[$id][$open[$id].Count - 1] }; $new = $null
        if ($line -cmatch '^(.*?)\s*\bDisconnected$') {
            $name = $(if ($Matches[1]) { $Matches[1] } else { 'unnamed operator' }); $s = @($open[$id] | Where-Object { $_.Who -eq $name })[-1]
            if ($s) { $s.End = $e.Time; $s.How = "connected until $($e.Time.ToString($(if ($e.Time.Date -eq $s.Start.Date) { 'HH:mm' } else { 'yyyy-MM-dd HH:mm' })))"; [void]$open[$id].Remove($s) }
        }
        elseif ($line -cmatch '^(.*?)\s*\bConnected$') { $new = New-Session 'ScreenConnect' $e.Time $(if ($Matches[1]) { $Matches[1] } else { 'unnamed operator' }) 'connected' $Source; $open[$id].Add($new) }
        elseif ($line -match '^Executed command(?: of length:\s*(\d+))?') { $new = New-Session 'ScreenConnect' $e.Time $(if ($now) { $now.Who }) "ran a command$(if ($Matches[1]) { " ($($Matches[1]) characters)" })" $Source -Kind Command }
        elseif ($what -match "(?s)^Transferred files with action '([^']+)':?\s*(.*)$") {
            $act = $Matches[1]; $files = $Matches[2]
            $verb = if ($act -like 'Run*') { "sent and ran$(if ($act -like '*Silent*') { ' unseen' })$(if ($act -like '*Elevated*') { ' as administrator' })" } else { 'sent' }
            foreach ($file in @($files -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
                $key = "$id|$($e.Time.Date)|$verb|$file|$(if ($now) { $now.Who })"
                if ($sent[$key]) { $sent[$key].Count++; $sent[$key].End = $e.Time; $sent[$key].How = "$verb $file ($($sent[$key].Count) times)"; continue }
                $s = $sent[$key] = New-Session 'ScreenConnect' $e.Time $(if ($now) { $now.Who }) "$verb $file" $Source -Kind File -Item $file -Client $id; $all.Add($s)
            }
        }
        if ($new) { $new.Client = $id; $all.Add($new) }
    }
    foreach ($s in $all) { $s.To = [string]$where[$s.Client] }
    $all.ToArray()
}

function Read-LogText {
    # Newest part of a log, also while the tool has it open. AnyDesk writes UTF-16 without a byte-order mark.
    param([string]$Path, [int]$MaxBytes = 2MB)
    $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]'ReadWrite, Delete'))
    try {
        if ($fs.Length -gt $MaxBytes) { [void]$fs.Seek(-($MaxBytes - $MaxBytes % 2) + ($fs.Length % 2), [IO.SeekOrigin]::End) }
        $ms = New-Object IO.MemoryStream; $fs.CopyTo($ms); $b = $ms.ToArray()
    } finally { $fs.Dispose() }
    if ($b.Length -gt 3 -and $b[1] -eq 0 -and $b[3] -eq 0) { return [Text.Encoding]::Unicode.GetString($b) }
    return (New-Object IO.StreamReader((New-Object IO.MemoryStream(,$b)), [Text.Encoding]::UTF8, $true)).ReadToEnd()
}

function Get-ScreenConnectSessions {
    # From the Application log, also of clients that are gone
    param([Parameter(Mandatory)][datetime]$Since)
    $events = { param($filter) try { Get-WinEvent -FilterHashtable $filter -MaxEvents 3000 -ErrorAction Stop } catch { } }
    # The event source is "ScreenConnect" or "ScreenConnect Client (id)" and is unregistered by its uninstaller, so match by prefix
    $names = @(try { Get-WinEvent -ListProvider 'ScreenConnect*' -ErrorAction Stop | Select-Object -ExpandProperty Name } catch { })
    $sc = @(if ($names) { & $events @{ LogName = 'Application'; ProviderName = $names; StartTime = $Since } }) + @(& $events @{ LogName = 'Application'; Id = 100, 101, 200, 201; StartTime = $Since } | Where-Object { $_.ProviderName -like 'ScreenConnect*' })
    $log = @($sc | Sort-Object RecordId -Unique | ForEach-Object { [pscustomobject]@{ Time = $_.TimeCreated; Message = $(if ($_.Message) { $_.Message } else { (@($_.Properties | ForEach-Object { [string]$_.Value }) -join "`n") }) } })
    ConvertFrom-ScreenConnectLog $log
}

function Get-ScreenConnectStart {
    <#
        When the first ScreenConnect client that isn't yours got here, or nothing.
        Asked before the scan, which then looks back that far, so it must be quick:
        only services with a client ID in the name, and the log only when there is
        such a client. A folder's date alone can be too late, an update makes it new.
    #>
    param([Parameter(Mandatory)][datetime]$Since, [string[]]$TrustedHosts = @())
    $root = 'SYSTEM\CurrentControlSet\Services'
    $services = @(foreach ($n in (Get-RegSubKeyNames HKLM $root)) {
        if ($n -match '\([0-9a-f]{16}\)$') { [pscustomobject]@{ Name = $n; DisplayName = $n; State = ''; StartMode = ''; StartName = ''; ProcessId = 0; PathName = [string](Get-RegValues HKLM "$root\$n")['ImagePath'] } }
    })
    $clients = @(if ($services) { Get-ScreenConnectInstances -Services $services | Where-Object { -not (Test-HostListed $_.CallbackHost $TrustedHosts -Trusted) } })
    if (-not $clients) { return }
    $times = @(foreach ($c in $clients) { if ($c.InstallFolder -and [IO.Directory]::Exists($c.InstallFolder)) { [IO.Directory]::GetCreationTime($c.InstallFolder) } }) +
             @(Get-ScreenConnectSessions -Since $Since | Where-Object { @($clients | ForEach-Object { $_.ClientId }) -contains $_.Client } | ForEach-Object { $_.Start })
    @($times | Sort-Object)[0]
}

function Get-RemoteSessions {
    # Every remote session the PC still has a record of since -Since
    param([Parameter(Mandatory)][datetime]$Since)
    $all = [System.Collections.Generic.List[object]]::new()
    $from = {
        param($path, $parser)
        foreach ($f in (Get-Item -Path $path -Force -ErrorAction SilentlyContinue)) { try { foreach ($s in (& $parser (Read-LogText $f.FullName) $f.FullName)) { $all.Add($s) } } catch { } }
    }
    $users = @(Get-UserProfileFolders) + @("$env:SystemRoot\System32\config\systemprofile", "$env:SystemRoot\SysWOW64\config\systemprofile", "$env:SystemRoot\ServiceProfiles\LocalService")
    foreach ($d in @("$env:ProgramData\AnyDesk", "$env:ProgramData\AnyDesk\ad_*") + @($users | ForEach-Object { "$_\AppData\Roaming\AnyDesk" })) { & $from "$d\connection_trace.txt" { param($t, $s) ConvertFrom-AnyDeskTrace $t $s } }
    foreach ($d in ${env:ProgramFiles}, ${env:ProgramFiles(x86)}) { if ($d) { & $from "$d\TeamViewer\Connections_incoming.txt" { param($t, $s) ConvertFrom-TeamViewerLog $t $s } } }
    foreach ($d in $users) { & $from "$d\AppData\Roaming\RustDesk\log\server\*.log" { param($t, $s) ConvertFrom-RustDeskLog $t $s } }

    foreach ($s in (Get-ScreenConnectSessions -Since $Since)) { $all.Add($s) }
    $events = { param($filter) try { Get-WinEvent -FilterHashtable $filter -MaxEvents 3000 -ErrorAction Stop } catch { } }
    foreach ($e in (& $events @{ LogName = 'Splashtop-Splashtop Streamer-Remote Session/Operational'; Id = 1000; StartTime = $Since })) {
        $all.Add((New-Session 'Splashtop' $e.TimeCreated ((@($e.Properties | ForEach-Object { [string]$_.Value } | Where-Object { $_ }) | Select-Object -First 3) -join ', ') 'connected' 'event log'))
    }
    foreach ($e in (& $events @{ LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id = 21, 25; StartTime = $Since })) {
        $x = @($e.Properties | ForEach-Object { [string]$_.Value })
        if ($x.Count -ge 3 -and $x[2] -and $x[2] -ne 'LOCAL') { $all.Add((New-Session 'Remote Desktop (Windows)' $e.TimeCreated "$($x[0]) from $($x[2])" $(if ($e.Id -eq 25) { 'reconnected' } else { 'signed in' }) 'event log')) }
    }
    $all | Where-Object { $_.Start -and $_.Start -ge $Since } | Sort-Object Start -Descending
}

# ---------------------------------------------------------------------------
# What the visitors ran. ScreenConnect's own log only says how long a command was.
# The script it came in may still lie in its temp folder, and Windows itself keeps
# a copy of every PowerShell script that has something odd in it.
# ---------------------------------------------------------------------------
$script:VisitorFolder = '\\(SystemTemp|Temp)\\ScreenConnect\\\d+(\.\d+){1,3}\\'
$script:OwnScript = '\\(RMMToolkit\.\w+\.psm1|RMM-(Triage|Cleanup|Fix)\.ps1|ScreenConnect-Cleanup\.ps1|Toolkit-GUI\.ps1|Update-Toolkit\.ps1|Second-Opinion\.ps1|Get-InstalledPrograms\.ps1)$'

function Join-ScriptPart {
    # Pure. Windows logs a long script in numbered parts (Time, User, Part, Of, Id, Path, Text): one entry per script, Missing = parts that are no longer there
    param($Parts = @())
    foreach ($g in (@($Parts | Where-Object { $_ }) | Group-Object Id)) {
        $p = @($g.Group | Sort-Object { [int]$_.Part } -Unique)
        [pscustomobject]@{ Time = $p[0].Time; User = [string]$p[0].User; Path = [string]$p[0].Path; Text = -join @($p | ForEach-Object { $_.Text }); Missing = [Math]::Max(0, [int]$p[0].Of - $p.Count); From = 'Windows'' PowerShell log' }
    }
}

function Get-LoggedScripts {
    # Windows marks scripts with something odd in them as a warning and always keeps those. The rest only where a company switched that on.
    param([Parameter(Mandatory)][datetime]$Since)
    $log = 'Microsoft-Windows-PowerShell/Operational'; $names = @{}
    $read = { param($level) try { Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 4104; Level = $level; StartTime = $Since } -MaxEvents 3000 -ErrorAction Stop } catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatching(Events|Logs)Found') { throw } } }
    $policy = Get-RegValues HKLM 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
    $events = @(& $read 3) + @(if ($policy -and $policy['EnableScriptBlockLogging'] -eq 1) { & $read 5 | Where-Object { "$($_.Properties[4].Value)" -match $script:VisitorFolder } })
    Join-ScriptPart @(foreach ($e in $events) {
        if (@($e.Properties).Count -lt 4) { continue }
        $path = if (@($e.Properties).Count -gt 4) { [string]$e.Properties[4].Value } else { '' }
        if ($path -match $script:OwnScript) { continue }
        $sid = [string]$e.UserId; if (-not $names.ContainsKey($sid)) { $names[$sid] = $(try { $e.UserId.Translate([Security.Principal.NTAccount]).Value -replace '^.*\\' } catch { $sid }) }
        [pscustomobject]@{ Time = $e.TimeCreated; User = $names[$sid]; Part = [int]$e.Properties[0].Value; Of = [int]$e.Properties[1].Value; Text = [string]$e.Properties[2].Value; Id = [string]$e.Properties[3].Value; Path = $path }
    })
}

function Get-StartedCommand([string]$Detail) {
    # Pure. The command line out of what Windows notes at every start of PowerShell, or nothing
    if ($Detail -match '(?s)HostApplication=(.*?)\r?\n\s*EngineVersion=') { return $Matches[1].Trim() }
    return ''
}

function Get-StartedCommands {
    # Command lines PowerShell was started with. This log is always on, but doesn't say by whom.
    param([Parameter(Mandatory)][datetime]$Since)
    $events = try { Get-WinEvent -FilterHashtable @{ LogName = 'Windows PowerShell'; Id = 400; StartTime = $Since } -MaxEvents 5000 -ErrorAction Stop } catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatching(Events|Logs)Found') { throw } }
    foreach ($e in $events) {
        $p = @($e.Properties); $line = if ($p.Count -gt 2) { Get-StartedCommand ([string]$p[2].Value) } else { '' }
        if ($line) { [pscustomobject]@{ Time = $e.TimeCreated; User = ''; Path = ''; Text = $line; Missing = 0; From = 'command line in Windows'' PowerShell log' } }
    }
}

function Get-LeftScripts {
    # Scripts that still lie in ScreenConnect's temp folders
    param([string[]]$Folders = @(Get-ScreenConnectFolders | Where-Object { $_ -match '\\(SystemTemp|Temp)\\ScreenConnect$' }))
    foreach ($d in $Folders) {
        foreach ($f in @(Get-ChildItem -LiteralPath $d -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '^\.(ps1|psm1|cmd|bat|vbs|vbe|js|jse|wsf|hta)$' } | Select-Object -First 200)) {
            [pscustomobject]@{ Time = $f.CreationTime; User = ''; Path = $f.FullName; Text = $(try { Read-LogText $f.FullName 1MB } catch { '' }); Missing = 0; From = 'file' }
        }
    }
}

function Expand-HiddenCommand([string]$Text) {
    # Pure. What stands behind "powershell -enc ..." in readable form, or nothing. PowerShell takes the switch
    # in any length and with other dashes; a few foreign letters are fine, anything else isn't text.
    foreach ($m in [regex]::Matches($Text, '(?i)\s[-/\u2013-\u2015]e(?:c|n[a-z]*)?\s+["'']?([A-Za-z0-9+/]{16,}={0,2})')) {
        try { $t = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($m.Groups[1].Value)); if (($t -replace '[\x09\x0A\x0D\x20-\x7E]').Length * 10 -lt $t.Length) { $t } } catch { }
    }
}

function Get-ScriptHeadline([string]$Text, [int]$Most = 120, [string[]]$Patterns = @(), [string[]]$RunPatterns = @()) {
    # Pure. The line that says most: the first that runs what it fetched, else that fetches or hides something, else that does anything
    $first = ''; $odd = ''
    foreach ($l in ($Text -split '\r?\n')) {
        $l = ($l -replace '[\x00-\x20]+', ' ').Trim()
        if (-not $l -or $l -match '^(#|::|@?rem\b|@?echo off\b|@?chcp\b|@?setlocal\b|<#|\$ErrorActionPreference|\$ProgressPreference|param\s*\()') { continue }
        if (-not $first) { $first = $l; if (-not $Patterns -and -not $RunPatterns) { break } }
        if (Test-PatternMatch -Text $l -Patterns $RunPatterns) { $odd = $l; break }
        if (-not $odd -and (Test-PatternMatch -Text $l -Patterns $Patterns)) { $odd = $l }
    }
    if ($odd) { $first = $odd }
    return $(if ($first.Length -gt $Most) { $first.Substring(0, $Most) + '...' } else { $first })
}

function Get-ScriptHosts([string]$Text) {
    # Pure. The addresses a script talks to
    @([regex]::Matches($Text, '(?i)\bhttps?://([a-z0-9][a-z0-9.-]*[a-z0-9])') | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() } | Select-Object -Unique)
}

function Get-ScriptRating {
    <#
        Pure. High, Medium, Low or nothing. What a visitor ran is always worth telling,
        and an alarm when it fetched or hid something. Of all other scripts only those
        count that ran what they fetched, and only as a hint: installers do that too.
    #>
    param([string]$Text, [bool]$Visitor, [string[]]$Patterns, [string[]]$RunPatterns, [string[]]$LurePatterns, [string[]]$BadHosts)
    if (@(Get-ScriptHosts $Text | Where-Object { Test-HostListed $_ $BadHosts }).Count) { return 'High' }
    if ($Visitor) { if (Test-PatternMatch -Text $Text -Patterns $Patterns) { return 'High' }; return 'Medium' }
    if (Test-PatternMatch -Text $Text -Patterns $RunPatterns) { if (Test-PatternMatch -Text $Text -Patterns $LurePatterns) { return 'High' }; return 'Low' }
    return ''
}

function Select-ScriptRuns {
    # Pure. The scripts worth telling, each once: the file and Windows' copy of it are the same script
    param($Scripts = @(), [string[]]$Patterns, [string[]]$RunPatterns, [string[]]$LurePatterns, [string[]]$BadHosts)
    $seen = @{}
    foreach ($s in (@($Scripts | Where-Object { $_ -and "$($_.Text)".Trim() }) | Sort-Object Time)) {
        $visitor = $s.Path -match $script:VisitorFolder
        $plain = @(Expand-HiddenCommand $s.Text) -join "`r`n"; $all = "$($s.Text)`r`n$plain"
        $key = if ($visitor) { $s.Path.ToLowerInvariant() } else { ($(if ($plain) { $plain } else { $s.Text }) -replace '\s+', ' ').Trim() }
        if ($seen[$key]) { $seen[$key].Count += [int](-not $visitor); if (-not $seen[$key].User) { $seen[$key].User = $s.User }; continue }
        # An encoded command line is judged by what it says; companies' own tools use them too
        $sev = Get-ScriptRating -Text $(if ($plain -and -not $visitor) { $plain } else { $all }) -Visitor $visitor -Patterns $Patterns -RunPatterns $RunPatterns -LurePatterns $LurePatterns -BadHosts $BadHosts
        if (-not $sev) { continue }
        $x = [pscustomobject][ordered]@{ Time = $s.Time; Severity = $sev; Visitor = $visitor; Who = ''; Own = $false; User = $s.User; Path = $s.Path; From = $s.From; Missing = $s.Missing; Count = 1
            Headline = Get-ScriptHeadline $(if ($plain) { $plain } else { $s.Text }) -Patterns $Patterns -RunPatterns $RunPatterns; Hosts = @(Get-ScriptHosts $all); Text = $s.Text; Plain = $plain }
        $seen[$key] = $x; $x
    }
}

function Get-ScriptRuns {
    param([Parameter(Mandatory)][datetime]$Since, [Parameter(Mandatory)]$Watchlist)
    Select-ScriptRuns -Scripts (@(Get-LeftScripts | Where-Object { $_.Time -ge $Since }) + @(Get-LoggedScripts -Since $Since) + @(Get-StartedCommands -Since $Since)) -Patterns @($Watchlist.suspiciousCommandPatterns) -RunPatterns @($Watchlist.typedRunPatterns) -LurePatterns @($Watchlist.typedLurePatterns) -BadHosts @($Watchlist.knownBadHosts)
}

function Join-VisitorScript {
    <#
        Pure apart from what it notes in both lists: who ran each script. A file by its
        name, a command by the time in ScreenConnect's log, 2 minutes apart at most. The
        log's entry gets the first line. Without a match it is your own support only
        where no other client was ever here (-OwnOnly).
    #>
    param($Scripts = @(), $Sessions = @(), [bool]$OwnOnly)
    $used = @{}; $log = @($Sessions | Where-Object { $_ -and $_.Tool -eq 'ScreenConnect' -and $_.Kind -in 'Command', 'File' })
    foreach ($x in @($Scripts | Where-Object { $_ -and $_.Visitor })) {
        $name = ($x.Path -split '\\')[-1]
        $near = @($log | Where-Object { $_.Kind -eq 'File' -and $_.Item -eq $name })[0]
        if (-not $near) {
            $near = @($log | Where-Object { $_.Kind -eq 'Command' -and -not $used[$_] -and [Math]::Abs(($_.Start - $x.Time).TotalSeconds) -le 120 } | Sort-Object { [Math]::Abs(($_.Start - $x.Time).TotalSeconds) })[0]
            if ($near) { $used[$near] = $true; if ($x.Headline) { $near.How += ": $($x.Headline)" } }
        }
        if ($near) { $x.Who = [string]$near.Who; $x.Own = [bool]$near.Own; $x | Add-Member -NotePropertyName Told -NotePropertyValue $true -Force } else { $x.Own = $OwnOnly; $x | Add-Member -NotePropertyName Told -NotePropertyValue $false -Force }
    }
}

function ConvertTo-ScriptText {
    # Pure. All scripts in one file to read
    param($Scripts = @())
    $line = '=' * 78
    @(foreach ($x in @($Scripts | Where-Object { $_ })) {
        $line; "$($x.Time.ToString('yyyy-MM-dd HH:mm:ss'))  $(if ($x.Visitor) { "ScreenConnect visitor$(if ($x.Who) { ": $($x.Who)" })$(if ($x.Own) { ' (yours)' })" } else { "account: $(if ($x.User) { $x.User } else { 'not recorded' })" })"
        "$(if ($x.Path) { $x.Path } else { 'typed or passed on, no file' })  (from: $($x.From)$(if ($x.Missing) { ", $($x.Missing) part$(if ($x.Missing -ne 1) { 's' }) missing" })$(if ($x.Count -gt 1) { ", $($x.Count) times" }))"
        $line; $x.Text.TrimEnd(); if ($x.Plain) { ''; '--- the hidden part, readable:'; $x.Plain.TrimEnd() }; ''
    }) -join "`r`n"
}

# ---------------------------------------------------------------------------
# Ways in that need no extra software
# ---------------------------------------------------------------------------

function Test-ProgramAccount {
    # An account that a program made to run its own parts (Codex, Odoo). Anyone can take such a name, so not when it is an
    # administrator or may use Remote Desktop, and not when that can't be read.
    param([string]$Name, [string]$Sid, [string[]]$Patterns = @(), [scriptblock]$Members = { param($group) @(Get-LocalGroupMember -SID $group -ErrorAction Stop | ForEach-Object { [string]$_.SID }) })
    if (-not $Sid -or -not $Patterns -or -not (Test-PatternMatch -Text $Name -Patterns $Patterns)) { return $false }
    foreach ($g in 'S-1-5-32-544', 'S-1-5-32-555') { try { if (@(& $Members $g) -contains $Sid) { return $false } } catch { return $false } }
    $true
}

function Get-BuiltInRemoteAccess {
    <#
        Windows' own remote access, and changes that open it up. Report only:
        many offices use Remote Desktop on purpose. Fix says how RMM-Fix.ps1 can
        switch it off when the customer doesn't want it.
    #>
    param([bool]$DomainJoined = $false, [string[]]$ProgramAccounts = @())
    $add = { param($sev, $title, $detail, $fix = $null) [pscustomobject]@{ Severity = $sev; Title = $title; Detail = $detail; Fix = $fix } }
    $values = { param($target, $value, $text, $changes, [switch]$on) if (-not $DomainJoined) { New-Fix -Kind 'Registry' -Target $target -Value $value -Text $text -Data @{ Changes = @($changes) } -On:$on } }
    $soft = { param($s) if ($DomainJoined -and $s -eq 'High') { 'Medium' } elseif ($DomainJoined) { 'Info' } else { $s } }

    $ts = Get-RegValues HKLM 'SYSTEM\CurrentControlSet\Control\Terminal Server'
    $pol = Get-RegValues HKLM 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; if (-not $pol) { $pol = @{} }
    $deny = if ($pol.ContainsKey('fDenyTSConnections')) { $pol['fDenyTSConnections'] } elseif ($ts) { $ts['fDenyTSConnections'] } else { 1 }
    if ($deny -eq 0) {
        $tcp = Get-RegValues HKLM 'SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
        $port = if ($tcp -and $tcp['PortNumber']) { $tcp['PortNumber'] } else { 3389 }
        & $add (& $soft $(if ($port -ne 3389) { 'Medium' } else { 'Low' })) "Remote Desktop is switched on (port $port)" 'Anyone with a password for this PC can sign in from the network. Turn it off if it is not used.' `
            (& $values 'Remote Desktop' "$port" 'Switch Remote Desktop off' (@(@{ Hive = 'HKLM'; Path = 'SYSTEM\CurrentControlSet\Control\Terminal Server'; Name = 'fDenyTSConnections'; To = 1; Type = 'DWord' }) +
                @(if ($pol.ContainsKey('fDenyTSConnections')) { @{ Hive = 'HKLM'; Path = 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'fDenyTSConnections'; To = $null } })))
    }
    if ($pol['Shadow'] -in 2, 4) { & $add (& $soft 'High') 'Remote Desktop sessions can be watched without asking the user' "Policy value Shadow = $($pol['Shadow']) under HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services. Delete the value unless your own IT set it." `
        (& $values 'Remote Desktop shadowing' "$($pol['Shadow'])" 'Ask the user again' @{ Hive = 'HKLM'; Path = 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'Shadow'; To = $null } -on) }
    $dll = Get-RegValues HKLM 'SYSTEM\CurrentControlSet\Services\TermService\Parameters'
    if ($dll -and $dll['ServiceDll'] -and [Environment]::ExpandEnvironmentVariables([string]$dll['ServiceDll']) -notmatch '\\System32\\termsrv\.dll$') {
        & $add 'High' 'Remote Desktop service runs a replaced file (RDP Wrapper or similar)' "ServiceDll = $($dll['ServiceDll']). Windows' own value is %SystemRoot%\System32\termsrv.dll." `
            (& $values 'Remote Desktop file' ([string]$dll['ServiceDll']) "Use Windows' own file again (after a restart)" @{ Hive = 'HKLM'; Path = 'SYSTEM\CurrentControlSet\Services\TermService\Parameters'; Name = 'ServiceDll'; To = '%SystemRoot%\System32\termsrv.dll'; Type = 'ExpandString' })
    }
    foreach ($s in @(@('sshd', 'OpenSSH server is running', 'Gives command-line access from the network. Stop and disable the sshd service if it is not used.', 'Medium'),
                     @('WinRM', 'Windows Remote Management is accepting connections', 'Normal in a company network, unusual at home. Run: Disable-PSRemoting -Force', 'Low'))) {
        try { $svc = Get-Service -Name $s[0] -ErrorAction Stop } catch { continue }
        if ($svc.Status -ne 'Running') { continue }
        if ($s[0] -eq 'WinRM' -and -not (Get-RegSubKeyNames HKLM 'SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener')) { continue }
        & $add (& $soft $s[3]) $s[1] $s[2] $(if (-not $DomainJoined) { New-Fix -Kind 'Service' -Target $s[0] -Value 'windows' -Text 'Stop the service and keep it from starting' -Data @{ Name = $s[0] } })
    }
    foreach ($k in 'v4tov4', 'v4tov6', 'v6tov4', 'v6tov6') {
        $v = Get-RegValues HKLM "SYSTEM\CurrentControlSet\Services\PortProxy\$k\tcp"
        if ($v) { foreach ($n in $v.Keys) { & $add 'Medium' "Port forwarding: $n -> $($v[$n])" 'Windows passes connections on this port to another address. Used by some developer tools; also used to keep a way in. Remove it if nobody here set it up.' `
            (New-Fix -Kind 'PortProxy' -Target "$k\$n" -Value ([string]$v[$n]) -Text 'Remove the forwarding' -Data @{ Family = $k; Listen = $n; Connect = [string]$v[$n] }) } }
    }
    $hidden = Get-RegValues HKLM 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
    if ($hidden) {
        $real = @(try { Get-LocalUser -ErrorAction Stop | Where-Object Enabled } catch { }); $inUse = @(if ($real) { Get-SidsInUse })
        foreach ($n in $hidden.Keys) {
            $who = @($real | Where-Object { $_.Name -eq $n })[0]
            if ($hidden[$n] -ne 0 -or -not $who) { continue }
            if (Test-ProgramAccount $n ([string]$who.SID) $ProgramAccounts) { & $add 'Info' "Account of a program, hidden from the sign-in screen: $n" 'Codex and Odoo make such accounts for their own parts. It is no administrator and may not use Remote Desktop.' }
            else { & $add 'High' "Account hidden from the sign-in screen: $n" 'An enabled account that Windows is told not to show. Check who made it, then disable it.' (New-AccountFix $who $inUse) }
        }
    }
    foreach ($n in 'sethc', 'utilman', 'osk', 'magnify', 'narrator', 'displayswitch') {
        $i = Get-FileIdentity "$env:SystemRoot\System32\$n.exe"
        if ($i -and $i.OriginalName -match '^(cmd|powershell|pwsh|explorer|taskmgr)\b') { & $add 'High' "Sign-in screen back door: $n.exe is really $($i.OriginalName)" 'Lets anyone open a command window before signing in. Restore with: sfc /scannow' }
    }
    $qa = @(Get-Process -Name 'quickassist', 'msra' -ErrorAction SilentlyContinue)
    if ($qa) { & $add 'Medium' 'Quick Assist / Remote Assistance is open right now' 'Someone may be watching this screen. Close it if the customer did not start it with you.' }
}

function Get-SafeModeServices {
    # Services allowed to start in Safe Mode with Networking, by name (Windows' own are mostly GUIDs)
    foreach ($m in 'Network', 'Minimal') { Get-RegSubKeyNames HKLM "SYSTEM\CurrentControlSet\Control\SafeBoot\$m" | Where-Object { $_ -notmatch '^\{' } }
}

function Get-DownloadSource {
    # Where a downloaded file came from, as recorded by the browser ("mark of the web")
    param([string]$Path)
    try { $z = Get-Content -LiteralPath $Path -Stream Zone.Identifier -ErrorAction Stop } catch { return '' }
    $u = @($z | Where-Object { $_ -match '^(HostUrl|ReferrerUrl)=(.+)$' } | ForEach-Object { ($_ -split '=', 2)[1] } | Where-Object { $_ -match '^https?:' })
    if ($u) { return ($u | Select-Object -Unique) -join ' via ' }
    return ''
}

function Get-DownloadRating {
    <#
        Pure decision about a recently downloaded program. Everyday words such as
        "setup" or "update" mean nothing alone: half of all real installers use them.
    #>
    param([string]$Name, [bool]$Signed, [string]$ToolName = '', [bool]$Renamed = $false, [string[]]$LureNames = @())
    if ($Name -match '\.(pdf|docx?|xlsx?|jpe?g|png|txt|html?)\.(\w+\.)?(exe|scr|com|msi|js|vbs|hta|lnk|bat|cmd)$') { return [pscustomobject]@{ Severity = 'High'; Why = 'pretends to be a document' } }
    if ($ToolName -and $Renamed) { return [pscustomobject]@{ Severity = 'High'; Why = "really $ToolName under another name" } }
    $lure = Test-PatternMatch -Text ($Name -replace '\.\w+$', '') -Patterns $LureNames
    if ($lure -and ($ToolName -or -not $Signed)) { return [pscustomobject]@{ Severity = 'High'; Why = "$(if ($ToolName) { "$ToolName installer" } else { 'unsigned program' }) with a typical bait name" } }
    if ($ToolName) { return [pscustomobject]@{ Severity = 'Medium'; Why = "$ToolName installer" } }
    if (-not $Signed) { return [pscustomobject]@{ Severity = 'Low'; Why = 'unsigned program' } }
    return [pscustomobject]@{ Severity = ''; Why = '' }
}

function Test-ClientInstaller([string]$Name) { $Name -match '^(ScreenConnect|ConnectWiseControl|ClientSetup).*\.(msi|exe)$' }

function Get-InstallerNote {
    # Pure. Visitors sent ScreenConnect's own installer over and ran it: Severity, Title and Detail, or nothing.
    # A ScreenConnect server also does that by itself, to update its client, and then the log has no name.
    param($Sessions = @())
    $all = @($Sessions | Where-Object { $_ -and $_.Kind -eq 'File' -and -not $_.Own -and $_.How -match '^sent and ran' -and (Test-ClientInstaller $_.Item) } | Sort-Object Start)
    if (-not $all) { return }
    $hand = @($all | Where-Object { $_.Who }); $n = ($all | Measure-Object Count -Sum).Sum
    $names = Format-Few @($all | ForEach-Object { $_.Item } | Select-Object -Unique) 3
    $by = Format-Few @($hand | ForEach-Object { $_.Who } | Select-Object -Unique) 3
    $when = "$n time$(if ($n -ne 1) { 's' }) between $($all[0].Start.ToString('yyyy-MM-dd HH:mm')) and $($all[-1].Start.ToString('yyyy-MM-dd HH:mm'))"
    [pscustomobject]@{
        Severity = $(if ($hand) { 'Medium' } else { 'Info' })
        Title    = $(if ($hand) { "Visitors installed more ScreenConnect clients: $names, by $by" } else { "ScreenConnect's server ran its own installer here: $names" })
        Detail   = "$when$(if ($hand.Count -lt $all.Count) { $(if ($hand) { ', partly without a name' } else { ', without a name' }) + ': the server may do that by itself, to update its client or put it back' }). $(if ($hand) { 'Each one can add another way in. ' })After the removal, scan again and check that no ScreenConnect client is left."
    }
}

Export-ModuleMember -Function *
