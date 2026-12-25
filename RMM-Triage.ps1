#Requires -Version 5.1
<#
.SYNOPSIS
    READ-ONLY scan of a Windows PC for remote-access software and the traces
    of whoever used it (fake-invitation ScreenConnect, AnyDesk, Atera, ...).

.DESCRIPTION
    This script never changes the machine. It does not stop, delete, disable,
    or modify anything. It looks at:
      - ScreenConnect clients (also rebranded ones and support sessions without
        a service) and where they connect to
      - Almost 70 other remote tools in depth and 175 less common ones by name;
        renamed copies are recognised by the file's own signature
      - Who connected: session history of ScreenConnect, AnyDesk, TeamViewer,
        RustDesk, Splashtop and Remote Desktop
      - Windows' built-in remote access and changes that open it up
      - Everything that starts by itself, new services, new programs, downloads
      - Accounts, Defender, LSA packages, hiding tools, copied browser passwords
      - Optional: browser extensions and notification permissions

    Anything that could not be read is listed as "Not checked", so a broken
    PC never looks clean by accident.

    Output goes to C:\Users\Public\RMM-Triage\<COMPUTER>_triage_<timestamp>\

.PARAMETER RecentDays
    Window for "recently installed / recently created" checks. Default 14.

.PARAMETER IncludeBrowser
    Also inspect Chrome/Edge/Brave profiles (extensions, notifications).

.PARAMETER SkipFileSweep
    Skip the search through user folders. Faster, but misses downloads and hiding tools.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\RMM-Triage.ps1 -IncludeBrowser

.NOTES
    Exit code: 0 = nothing notable, 1 = medium findings, 2 = high findings, 13 = config error.
#>
[CmdletBinding()]
param(
    [string]$OutputRoot = 'C:\Users\Public\RMM-Triage',
    [ValidateRange(1,365)][int]$RecentDays = 14,
    [switch]$IncludeBrowser,
    [switch]$SkipFileSweep,
    [string]$ProgressFile = ''
)

$ErrorActionPreference = 'Continue'
$lib = Join-Path $PSScriptRoot 'lib'
$modules = @('Common', 'Tools' | ForEach-Object { Join-Path $lib "RMMToolkit.$_.psm1" })
$modules | ForEach-Object { Import-Module $_ -Force -DisableNameChecking }

$ToolkitVersion = '2.0.0'
$clock  = [Diagnostics.Stopwatch]::StartNew()
$out    = Initialize-TriageOutput -Root $OutputRoot -Label 'triage' -ProgressFile $ProgressFile
$rawDir = Join-Path $out 'raw'; New-Item -ItemType Directory -Path $rawDir -Force | Out-Null
try { $cfg = Import-ToolkitConfig -ConfigDir (Join-Path $PSScriptRoot 'config') }
catch { Write-TriageLog "Config error: $($_.Exception.Message) Fix the config files. Nothing was scanned." -Level ERROR; exit 13 }
$wl     = $cfg.Watchlist
$trustedHosts = @($wl.trustedTenantHosts)
$since  = (Get-Date).AddDays(-$RecentDays)
$findings = [System.Collections.Generic.List[object]]::new()

function Save-Raw([string]$Name, $Object) { ConvertTo-Json -InputObject $Object -Depth 6 | Set-Content -Path (Join-Path $rawDir "$Name.json") -Encoding UTF8 }
function Save-Csv([string]$Name, $Rows) { @($Rows) | Where-Object { $_ } | Export-Csv -Path (Join-Path $out "$Name.csv") -NoTypeInformation -Encoding UTF8 }
function Add-Finding {
    param([string]$Severity, [string]$Category, [string]$Title, [string]$Detail = '', [string]$Vendor = '')
    $findings.Add((New-Finding -Severity $Severity -Category $Category -Title $Title -Detail $Detail -Vendor $Vendor))
    Write-TriageLog "[$Severity] ${Category}: $Title" -Level $(switch ($Severity) { 'High' { 'HIGH' } 'Medium' { 'WARN' } default { 'INFO' } })
}
function Test-SuspiciousCommand([string]$cmd) { Test-PatternMatch -Text $cmd -Patterns @($wl.suspiciousCommandPatterns) }

$isAdmin = Test-IsAdmin
Write-TriageLog "RMM-Triage $ToolkitVersion | Host $env:COMPUTERNAME | User $env:USERDOMAIN\$env:USERNAME | Admin=$isAdmin | Window=$RecentDays days"

# ---------------------------------------------------------------------------
# 1. Read everything, side by side
# ---------------------------------------------------------------------------
$work = Get-ToolSnapshotWork
$work['Computer']    = { Get-CimInstance Win32_ComputerSystem -ErrorAction Stop | Select-Object UserName, PartOfDomain, Domain, Manufacturer, Model }
$work['SafeMode']    = { Get-SafeModeServices }
$work['NetServices'] = { Get-NetworkTriggeredServices }
$work['Logon']       = { Get-LogonHijackEntries }
$work['Wmi']         = { Get-WmiPersistence }
$work['Accounts']    = { Get-LocalAdminInventory }
$work['Defender']    = { Get-DefenderStatus }
$work['Detections']  = { param($DetectDays) Get-RecentDefenderDetections -Days $DetectDays }
$work['Sessions']    = { param($HistorySince) Get-RemoteSessions -Since $HistorySince }
$work['Opened']      = { param($Since) Get-RecentOpenedItems -Since $Since }
$work['BuiltIn']     = { Get-BuiltInRemoteAccess -DomainJoined ([bool](Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain) }
$work['Events']      = {
    param($Since)
    $get = { param($f) try { Get-WinEvent -FilterHashtable $f -MaxEvents 2000 -ErrorAction Stop } catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { throw } } }
    & $get @{ LogName = 'Application'; ProviderName = 'MsiInstaller'; Id = 11707, 1033; StartTime = $Since } | ForEach-Object {
        [pscustomobject]@{ Time = $_.TimeCreated; Source = 'Program installed'; Id = $_.Id; User = $(try { $_.UserId.Translate([Security.Principal.NTAccount]).Value } catch { [string]$_.UserId }); Message = ("$($_.Message)" -replace '\s+', ' '); Values = @() } }
    & $get @{ LogName = 'System'; Id = 7045; StartTime = $Since } | ForEach-Object {
        [pscustomobject]@{ Time = $_.TimeCreated; Source = 'Service added'; Id = 7045; User = ''; Message = ("$($_.Properties[0].Value) -> $($_.Properties[1].Value)"); Values = @($_.Properties | ForEach-Object { [string]$_.Value }) } }
    try { & $get @{ LogName = 'Security'; Id = 4720; StartTime = $Since } | ForEach-Object {
        [pscustomobject]@{ Time = $_.TimeCreated; Source = 'Account created'; Id = 4720; User = [string]$_.Properties[4].Value; Message = [string]$_.Properties[0].Value; Values = @($_.Properties | ForEach-Object { [string]$_.Value }) } } } catch { }   # needs administrator
}
if (-not $SkipFileSweep) {
    $work['Files'] = {
        param($Since, $Hiding, $Programs, $BrowserData, $Exclude)
        $roots = @(Get-UserProfileFolders) + @('C:\Users\Public', "$env:ProgramData", "$env:SystemRoot\Temp")
        Invoke-FileSweep -Roots $roots -HidingNames $Hiding -ProgramNames $Programs -BrowserDataNames $BrowserData -ExcludePattern $Exclude -Since $Since
    }
}
$labels = @{ Services = 'services'; Processes = 'running programs'; Uninstall = 'installed programs'; Msi = 'installer records'; Tasks = 'scheduled tasks'; RunKeys = 'startup entries'; Startup = 'startup folder'; Connections = 'network connections'
    Computer = 'computer details'; SafeMode = 'Safe Mode services'; NetServices = 'network-started services'; Logon = 'sign-in settings'; Wmi = 'WMI startup'; Accounts = 'accounts'; Defender = 'Microsoft Defender'; Detections = 'Defender history'
    Sessions = 'remote session history'; Opened = 'recently opened files'; BuiltIn = 'Windows remote access'; Events = 'event logs'; Files = 'user folders' }
Write-ToolkitProgress 3 'Reading the PC'
$hives = if ($isAdmin) { Mount-UserHives }      # copies, so users who aren't signed in are read too
$read = Invoke-ParallelCollect -Work $work -Modules $modules -TimeoutSeconds 180 -Arguments @{
    Since = $since; DetectDays = [Math]::Max($RecentDays, 30); HistorySince = (Get-Date).AddDays(-[Math]::Max($RecentDays, 90))
    Hiding = @($wl.hidingToolFiles); Programs = @($wl.recentProgramFileNames); BrowserData = @($wl.browserDataFileNames); Exclude = $wl.recentProgramExcludePattern
} -OnProgress {
    param($done, $total, $open)
    Write-ToolkitProgress ([int](3 + 62 * $done / $total)) $(if ($open) { 'Reading ' + ((@($open | ForEach-Object { $labels[$_] }) | Select-Object -First 3) -join ', ') } else { 'Everything read' }) -NoLog
}
[void]$(if ($isAdmin) { Dismount-UserHives })
$d = $read.Data
Write-TriageLog ("Read in {0:n1} s. Slowest: {1}" -f $clock.Elapsed.TotalSeconds, ((($read.Seconds.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 4) | ForEach-Object { "$($labels[$_.Key]) $($_.Value) s" }) -join ', '))

# What could not be looked at. Without services, programs or running programs a "clean" result would mean nothing.
foreach ($k in $read.Errors.Keys) { Add-Finding $(if ($k -in 'Services', 'Processes', 'Uninstall') { 'Medium' } else { 'Low' }) 'Not checked' "Could not read $($labels[$k])" "$($read.Errors[$k]) Scan again; if it keeps failing, reboot first." }
if (-not $isAdmin) { Add-Finding 'Medium' 'Not checked' 'Not run as administrator: other users, some services and the security log are missing' 'Start with Launch.bat for a full scan.' }
$files = @($d['Files'])[0]
if ($SkipFileSweep) { Add-Finding 'Info' 'Not checked' 'User folders were skipped (fast scan): downloads and hiding tools are not in this result' }
elseif ($files) {
    Write-TriageLog "Looked through $($files.Files) files in $($files.Folders) folders."
    if ($files.Truncated) { Add-Finding 'Low' 'Not checked' "User folders are very large: only the first $($files.Folders) folders were searched" }
}
$away = @(if ($hives) { $hives.Failed } else { try { Get-UnloadedProfiles } catch { } })
if ($hives -and $hives.Loaded) { Write-TriageLog "Also read the registry of users who aren't signed in: $($hives.Loaded -join ', ')" }
if ($away) { Add-Finding 'Low' 'Not checked' "Startup entries of users who aren't signed in: $($away -join ', ')" 'Their files and logs were checked. Sign in as that user and scan again if the incident happened on their account.' }

$services = @($d['Services']); $processes = @($d['Processes']); $uninstall = @($d['Uninstall']); $tasks = @($d['Tasks'])
$computer = @($d['Computer'])[0]

foreach ($s in ($services | Where-Object { Get-Prop $_ 'Hidden' })) {
    Add-Finding $(if ((Get-CommandTargetPath $s.PathName) -like "$env:SystemRoot\System32\*") { 'Medium' } else { 'High' }) 'Hiding' "Service hides from the Windows service list: $($s.Name)" "$($s.PathName). Its permissions were changed so that nobody sees it; normal software doesn't do that."
}
foreach ($t in ($tasks | Where-Object { Get-Prop $_ 'Hidden' })) {
    Add-Finding 'High' 'Hiding' "Scheduled task hides from the Windows task list: $($t.TaskPath)$($t.TaskName)" "Runs: $(if ($t.Actions) { $t.Actions } else { 'could not be read' }). It still runs, but Task Scheduler doesn't show it; normal software doesn't do that."
}

# ---------------------------------------------------------------------------
# 2. ScreenConnect
# ---------------------------------------------------------------------------
Write-ToolkitProgress 68 'Checking ScreenConnect'
$scInstances = @(Get-ScreenConnectInstances -Services $services -Processes $processes)
$scIds = @($scInstances | ForEach-Object { $_.ClientId } | Where-Object { $_ })
$scServer = @(Get-ScreenConnectServerFolders $services | Select-Object -Unique)
$scFolders = @(Get-ScreenConnectFolders -ClientIds $scIds | Where-Object { $scServer -notcontains $_ })
if ($scServer) { Add-Finding 'Medium' 'ScreenConnect' "This PC runs its own ScreenConnect SERVER: $($scServer -join ', ')" 'Normal on a support company''s own server, wrong on a customer''s PC. The toolkit never removes it; if nobody here set it up, uninstall it from the installed-programs list.' 'ScreenConnect' }
$scArrived = $null     # when the first client that isn't yours got here
foreach ($i in $scInstances) {
    $trusted = Test-HostListed $i.CallbackHost $trustedHosts -Trusted
    $sev, $why = if (Test-HostListed $i.CallbackHost @($wl.knownBadHosts)) { 'High', 'connects to a known-bad address' }
                 elseif ($trusted) { 'Info', 'connects to an address on your trusted list' }
                 elseif ($i.Rebranded) { 'High', 'renamed so it does not say ScreenConnect' }
                 elseif ($i.SessionType -eq 'Access') { 'High', 'unattended access to an address you have not marked as trusted' }
                 elseif (-not $i.CallbackHost) { 'Medium', 'its settings could not be read' }
                 else { 'Medium', 'support session with an address you have not marked as trusted' }
    $arrived = if ($i.InstallFolder -and [IO.Directory]::Exists($i.InstallFolder)) { [IO.Directory]::GetCreationTime($i.InstallFolder) }
    if ($arrived -and -not $trusted -and (-not $scArrived -or $arrived -lt $scArrived)) { $scArrived = $arrived }
    Add-Finding $sev 'ScreenConnect' "ScreenConnect connects to $($i.CallbackHost):$($i.CallbackPort) ($why)" `
        "Client $(Get-InstanceKey $i); $(if ($i.ServiceName) { "service '$($i.ServiceName)' [$($i.State)]" } else { "no service, $($i.State)" }); type $($i.SessionType)$(if ($arrived) { "; installed $($arrived.ToString('yyyy-MM-dd HH:mm'))" })" 'ScreenConnect'
}
foreach ($f in $scFolders) {
    # Match by client ID: one instance also keeps data folders outside its install folder
    $owned = @($scInstances | Where-Object { ($_.ClientId -and (Test-InScope $f @($_.ClientId))) -or ($_.InstallFolder -and $f -ieq $_.InstallFolder) }).Count
    if (-not $owned) { Add-Finding $(if ($scInstances) { 'Low' } else { 'Medium' }) 'ScreenConnect' "ScreenConnect folder without a client that uses it: $f" "Created $([IO.Directory]::GetCreationTime($f)). Left over, or from a support session that ended." 'ScreenConnect' }
}
$lsa = Get-LsaAuthenticationPackages
$lsaSc = @(@($lsa.AuthenticationPackages) + @($lsa.SecurityPackages) + @($lsa.NotificationPackages) | Where-Object { $_ -match 'ScreenConnect' })
if ($lsaSc) { Add-Finding 'High' 'Sign-in' "ScreenConnect is registered as a Windows sign-in component: $($lsaSc -join ', ')" 'Do not edit by hand. The ScreenConnect removal handles this with a backup.' 'ScreenConnect' }
$odd = @($lsa.AuthenticationPackages | Where-Object { $_ -and $wl.expectedLsaAuthenticationPackages -notcontains $_ -and $_ -notmatch 'ScreenConnect' })
if ($odd) { Add-Finding 'Medium' 'Sign-in' "Extra Windows sign-in component: $($odd -join ', ')" 'Can be legitimate (smart card, company sign-in). Check before changing.' }
Save-Raw 'screenconnect' ([pscustomobject]@{ Instances = $scInstances; Folders = $scFolders; Lsa = $lsa })

# ---------------------------------------------------------------------------
# 3. All other remote tools
# ---------------------------------------------------------------------------
Write-ToolkitProgress 74 'Identifying remote tools'
$loose = @(if ($files) { $files.DropPrograms | Sort-Object CreationTime -Descending | Select-Object -First 300 })
$snapshot = New-ToolSnapshot -Collected $read -Files @($loose | ForEach-Object { $_.FullName })
$found = @(Resolve-RemoteTools -Snapshot $snapshot -Index $cfg.Index -Catalog $cfg.Catalog -Folders @(Find-ToolFolders -Index $cfg.Index) -TrustedTools $wl.trustedTools)
$safe = @($d['SafeMode'])
$scTool = $found | Where-Object { $_.Key -eq 'screenconnect' } | Select-Object -First 1
$others = @($found | Where-Object { $_.Key -ne 'screenconnect' })
foreach ($t in $others) { $key = $t.Key; $t.ViewerOnly = Test-ViewerOnly $t ($cfg.Index.Vendors | Where-Object { $_.key -eq $key } | Select-Object -First 1); $t.Controller = Get-ToolController $t; $t.SafeMode = @($t.Services | Where-Object { $safe -contains $_.Name }).Count -gt 0 }
$newcomers = @($others | Where-Object { ($_.Running -or $_.Installed) -and -not $_.Trusted -and $_.InstalledOn -and $_.InstalledOn -ge $since.Date }).Count + $(if ($scArrived -and $scArrived -ge $since) { 1 } else { 0 })

$toolRows = [System.Collections.Generic.List[object]]::new()
foreach ($t in $others) {
    $r = Get-ToolRating -Tool $t -Since $since -KnownBadHosts @($wl.knownBadHosts) -Company ($newcomers -ge 2)
    $items = @(Get-ToolRemains $t)
    $more = @($(if ($t.Controller) { "reports to $($t.Controller)" }), $(if ($t.Signer) { "made by $($t.Signer)" }), $(if ($t.Note) { $t.Note }), ($items -join '; ')) | Where-Object { $_ }
    Add-Finding $r.Severity 'Remote tool' "$($t.Name): $($r.Why)" ($more -join '. ') $t.Name
    $toolRows.Add([pscustomobject][ordered]@{ Key = $t.Key; Name = $t.Name; Kind = $t.Kind; Severity = $r.Severity; Why = $r.Why; Removable = $t.Removable; Trusted = $t.Trusted; Running = $t.Running
        Live = @($t.Connections | Where-Object { $_.State -eq 'Established' }).Count; InstalledOn = $(if ($t.InstalledOn) { $t.InstalledOn.ToString('yyyy-MM-dd') } else { '' }); Controller = $t.Controller; Signer = $t.Signer; Note = $t.Note; Items = $items })
}
# ScreenConnect with no client left: one line for whatever remains
if (-not $scInstances -and ($scFolders -or $lsaSc -or ($scTool -and ($scTool.Uninstall.Count -or $scTool.Msi.Count -or $scTool.Services.Count) -and -not $scServer))) {
    $toolRows.Add([pscustomobject][ordered]@{ Key = 'sc:*'; Name = 'ScreenConnect leftovers'; Kind = 'remote'; Severity = 'Medium'; Why = 'no client left, only remains'; Removable = $true; Trusted = $false; Running = $false; Live = 0; InstalledOn = ''; Controller = ''; Signer = ''; Note = ''
        Items = @(@($scFolders | ForEach-Object { "Folder: $_" }) + @(if ($scTool) { Get-ToolRemains $scTool | Where-Object { $_ -notlike 'Program file:*' } }) | Select-Object -Unique) })
}
if ($scTool -and $scTool.Hidden -and $scInstances) { Add-Finding 'High' 'Hiding' 'ScreenConnect is hidden from the installed-programs list' 'Typical of attackers who use a hiding tool such as HideUL.' 'ScreenConnect' }
$connections = @(foreach ($t in $found) { foreach ($c in $t.Connections) { [pscustomobject]@{ OwningProcess = $c.OwningProcess; Tool = $t.Name; State = $c.State; RemoteAddress = $c.RemoteAddress; RemotePort = $c.RemotePort } } })
Save-Raw 'remote-tools' $found
Save-Raw 'connections' $connections

# Remote access that is part of Windows
foreach ($b in $d['BuiltIn']) { Add-Finding $b.Severity 'Windows remote access' $b.Title $b.Detail }

# Who connected
$sessions = @($d['Sessions'] | Where-Object { $_ })
Save-Csv 'sessions' $sessions
foreach ($g in ($sessions | Where-Object { $_.Start -ge $since } | Group-Object Tool)) {
    $who = @($g.Group | ForEach-Object { $_.Who } | Where-Object { $_ } | Select-Object -Unique | Select-Object -First 4) -join '; '
    Add-Finding 'Info' 'Sessions' "$($g.Name): $($g.Count) remote session entries, last $($g.Group[0].Start.ToString('yyyy-MM-dd HH:mm'))" "Who: $who. Ask the customer whether they expected these (sessions.csv)." $g.Name
}

# ---------------------------------------------------------------------------
# 4. Installed programs, new services
# ---------------------------------------------------------------------------
Write-ToolkitProgress 80 'Checking programs and services'
Save-Csv 'installed-programs' ($uninstall | Where-Object { $_.DisplayName } | Sort-Object DisplayName | Select-Object DisplayName, DisplayVersion, Publisher, InstallDateRaw, InstallLocation, SystemComponent, Hive, UninstallString)
foreach ($r in ($uninstall | Where-Object { $_.DisplayName -and $_.InstallDate -and $_.InstallDate -ge $since.Date -and -not $_.SystemComponent } | Sort-Object InstallDate -Descending)) {
    $bait = -not $r.Publisher -and (Test-PatternMatch -Text $r.DisplayName -Patterns @($wl.lureFileNames))
    Add-Finding $(if ($bait) { 'Medium' } elseif (-not $r.Publisher) { 'Low' } else { 'Info' }) 'New program' "Installed $($r.InstallDate.ToString('yyyy-MM-dd')): $($r.DisplayName) $($r.DisplayVersion)" "Publisher: $(if ($r.Publisher) { $r.Publisher } else { 'none given' })"
}
foreach ($e in ($d['Events'] | Where-Object { $_.Id -eq 7045 })) {
    $image = $e.Values[1]; $path = Get-CommandTargetPath $image
    $facts = Get-FileFacts $path $since
    $rating = if ($facts) { Get-AutostartRating -Path $path -Created $facts.Created -SignatureStatus $facts.Status -Since $since }
    $isSc = @($scInstances | Where-Object { $_.ServiceName -eq $e.Values[0] }).Count
    $tool = if ($isSc) { [pscustomobject]@{ name = 'ScreenConnect' } } else { Find-RmmVendor -Signatures $cfg.Index -Text @($e.Values[0]) -Field services }
    $sev, $why = if (Test-SuspiciousCommand $image) { 'High', 'runs a suspicious command' }
                 elseif ($tool) { 'Low', "belongs to $($tool.name)" }
                 elseif (-not $facts -and (Test-UserWritablePath $path)) { 'Medium', 'its program is gone and was in a folder anyone can write to' }
                 elseif ($rating -and $rating.Severity -eq 'Medium') { 'Medium', $rating.Why } else { 'Info', '' }
    Add-Finding $sev 'New service' "Service added $($e.Time.ToString('yyyy-MM-dd HH:mm')): $($e.Values[0])$(if ($why) { " ($why)" })" "$image; runs as $($e.Values[4]); signature: $(if ($facts) { "$($facts.Status) $(Get-CommonName $facts.Signer)" } else { 'file not found' })"
}

# ---------------------------------------------------------------------------
# 5. Everything that starts by itself, one line each
# ---------------------------------------------------------------------------
Write-ToolkitProgress 85 'Checking what starts by itself'
$auto = [System.Collections.Generic.List[object]]::new()
foreach ($r in $d['RunKeys']) { $auto.Add([pscustomobject]@{ Kind = 'Startup entry'; Name = $r.Name; Command = $r.Command; Trigger = 'sign-in'; Where = $r.Location; Added = $null }) }
foreach ($s in $d['Startup']) { $auto.Add([pscustomobject]@{ Kind = 'Startup folder'; Name = $s.Name; Command = $(if ($s.Target) { $s.Target } else { "`"$($s.Location)\$($s.Name)`"" }); Trigger = 'sign-in'; Where = $s.Location; Added = $s.LastWrite }) }
foreach ($t in ($tasks | Where-Object { -not $_.IsMicrosoft -or $_.NetworkTrigger -or $_.Actions -match '\\(Users|ProgramData|Temp)\\' })) {
    $trig = if ($t.NetworkTrigger) { 'network connect' } elseif ($t.WaitsForNetwork) { 'waits for network' } else { 'schedule or sign-in' }
    foreach ($a in ($t.Actions -split ' \|\| ')) { $auto.Add([pscustomobject]@{ Kind = 'Scheduled task'; Name = "$($t.TaskPath)$($t.TaskName)"; Command = $a; Trigger = $trig; Where = "runs as $($t.RunAs)"; Added = $t.Created }) }
}
$netServices = @($d['NetServices'])
foreach ($s in ($services | Where-Object { $netServices -contains $_.Name })) { $auto.Add([pscustomobject]@{ Kind = 'Service'; Name = $s.Name; Command = $s.PathName; Trigger = 'network connect'; Where = ''; Added = $null }) }

$ownStartup = @{}   # already reported with its remote tool
foreach ($t in $found) { foreach ($x in $t.RunKeys) { $ownStartup["Startup entry|$($x.Name)"] = $t.Name }; foreach ($x in $t.Startup) { $ownStartup["Startup folder|$($x.Name)"] = $t.Name }; foreach ($x in $t.Tasks) { $ownStartup["Scheduled task|$($x.TaskPath)$($x.TaskName)"] = $t.Name } }
$autoRows = [System.Collections.Generic.List[object]]::new()
foreach ($e in $auto) {
    $path = Get-CommandTargetPath $e.Command
    $facts = Get-FileFacts $path $since
    $rating = if ($facts) { Get-AutostartRating -Path $path -Created $facts.Created -SignatureStatus $facts.Status -Since $since }
    $sev = if ($rating) { $rating.Severity } else { '' }; $why = if ($rating) { $rating.Why } else { '' }
    $program = if ($sev -eq 'Medium') { Get-OwningProgram -Path $path -Uninstall $uninstall }
    if ($program) { $sev = 'Low'; $why += ", part of the installed program $program" }
    $windowsTask = $e.Name -like '\Microsoft\*'
    if ($e.Trigger -eq 'network connect' -and $e.Kind -ne 'Service' -and -not $windowsTask) {
        if (-not $sev) { $sev = if ($facts -and $rating.Standard -and $facts.Status -in 'Valid', 'not checked') { 'Low' } else { 'Medium' } }
        $why = (@($why, 'starts when the network connects') | Where-Object { $_ }) -join '; '
    }
    $scriptHost = Test-PatternMatch -Text (($path -split '\\')[-1]) -Patterns @($wl.scriptHosts | ForEach-Object { '^' + [regex]::Escape($_) })
    if (-not $sev -and $e.Kind -eq 'Scheduled task' -and -not $windowsTask) {
        if ($scriptHost) { $sev = 'Low'; $why = 'runs a command directly instead of a program file' } elseif ($e.Added -and $e.Added -ge $since) { $sev = 'Low'; $why = 'added recently' }
    }
    # Windows' own tasks are re-created by every update; "new" says nothing about them while Microsoft signed the program
    if ($windowsTask -and $sev -eq 'Low' -and $facts -and "$($facts.Signer)" -match 'Microsoft') { $sev = '' }
    $own = $ownStartup["$($e.Kind)|$($e.Name)"]
    if ($own) { $sev = ''; $why = "belongs to $own" }
    if (Test-SuspiciousCommand $e.Command) { $sev = 'High'; $why = 'runs a suspicious command' }
    if (Test-PatternMatch -Text $e.Command -Patterns @($wl.screenBlockerPatterns)) { $sev = 'High'; $why = 'opens a full-screen or remote-controlled browser' }
    $autoRows.Add([pscustomobject]@{ Kind = $e.Kind; Name = $e.Name; Trigger = $e.Trigger; Severity = $sev; Why = $why; Path = $path; Created = $(if ($facts) { $facts.Created }); Signature = $(if ($facts) { $facts.Status }); Signer = $(if ($facts) { $facts.Signer }); Command = $e.Command; Location = $e.Where })
    if ($sev) { Add-Finding $sev 'Startup' "$($e.Kind) '$($e.Name)': $why" "$($e.Command)  ($($e.Where))" }
}
Save-Csv 'autostart' $autoRows.ToArray()

$wmi = @($d['Wmi'])[0]
foreach ($c in @(if ($wmi) { $wmi.Consumers })) {
    if ($c.Name -eq 'SCM Event Log Consumer') { continue }   # Windows default
    # Only these two classes can run something; the others just write to a log
    Add-Finding $(if ($c.Class -match '^(CommandLine|ActiveScript)EventConsumer$') { 'High' } else { 'Low' }) 'Startup' "Hidden WMI startup: $($c.Name) ($($c.Class))" ([string]$c.Command)
}
foreach ($p in ($processes | Where-Object { $_.CommandLine -and (Test-PatternMatch -Text $_.CommandLine -Patterns @($wl.screenBlockerPatterns)) })) {
    Add-Finding 'Medium' 'Screen blocker' "Running now: $($p.Name) (PID $($p.ProcessId)) as a full-screen or remote-controlled browser" $p.CommandLine
}
foreach ($h in $d['Logon']) {
    $access = $h.Kind -eq 'IFEO' -and $h.Name -match '^(sethc|utilman|osk|magnify|narrator|displayswitch)\.exe$'
    Add-Finding $(if ($h.Kind -eq 'Winlogon' -or $access) { 'High' } else { 'Medium' }) 'Sign-in' $(if ($h.Kind -eq 'IFEO') { "Starting $($h.Name) runs something else: $($h.Value)" } else { "Windows sign-in setting $($h.Name) was changed: $($h.Value)" }) $h.Location
}
Save-Raw 'persistence' ([pscustomobject]@{ RunKeys = $d['RunKeys']; Startup = $d['Startup']; Tasks = @($tasks | Where-Object { -not $_.IsMicrosoft }); Wmi = $wmi })

# ---------------------------------------------------------------------------
# 6. Accounts and Defender
# ---------------------------------------------------------------------------
Write-ToolkitProgress 90 'Checking accounts, Defender and files'
$admins = @($d['Accounts'])[0]
foreach ($u in @(if ($admins) { $admins.LocalUsers })) {
    $member = @($admins.Administrators | Where-Object { $_.SID -eq $u.SID -or $_.Name -like "*\$($u.Name)" }).Count
    if ($member -and $u.Enabled -and $u.SID -notmatch '-500$') { Add-Finding $(if ($u.PasswordLastSet -and $u.PasswordLastSet -ge $since) { 'Low' } else { 'Info' }) 'Accounts' "Administrator account: $($u.Name)$(if ($u.PasswordLastSet -and $u.PasswordLastSet -ge $since) { ' (password set recently)' })" "Last sign-in $($u.LastLogon); password set $($u.PasswordLastSet)" }
}
foreach ($e in ($d['Events'] | Where-Object { $_.Id -eq 4720 })) { Add-Finding 'Medium' 'Accounts' "Account created $($e.Time.ToString('yyyy-MM-dd HH:mm')): $($e.Message)" "Created by $($e.User). Ask the customer; attackers add accounts to get back in." }
$def = @($d['Defender'])[0]
if ($def -and $def.Available) {
    if (-not $def.RealTimeProtectionEnabled) {
        if ($def.AMRunningMode -eq 'Normal') { Add-Finding 'High' 'Defender' 'Virus protection (Defender real-time) is OFF' 'Turn it back on in Windows Security after the cleanup.' }
        else { Add-Finding 'Info' 'Defender' "Defender is not the active antivirus (mode: $($def.AMRunningMode))" 'Another antivirus is likely in charge. Check that it is installed and running.' }
    }
    if ($def.IsTamperProtected -eq $false) { Add-Finding 'Low' 'Defender' 'Tamper Protection is off' }
    foreach ($ex in @($def.ExclusionPath) + @($def.ExclusionProcess) + @($def.ExclusionExtension)) { if ($ex -and $ex -notmatch '^N/A') { Add-Finding 'Medium' 'Defender' "Defender is told to ignore: $ex" 'Check that this was added on purpose.' } }
} else { Add-Finding 'Low' 'Not checked' 'Microsoft Defender could not be asked' 'Usual when another antivirus is installed.' }
foreach ($x in $d['Detections']) { Add-Finding 'Medium' 'Defender' "Defender found something $($x.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm')) (threat $($x.ThreatID))" ([string]$x.Resources) }
Save-Raw 'security' ([pscustomobject]@{ Admins = $admins; Defender = $def; Detections = $d['Detections'] })

# ---------------------------------------------------------------------------
# 7. Files: hiding tools, downloads, new programs, copied browser data
# ---------------------------------------------------------------------------
if ($files) {
    $hide = @($files.Hiding) + @(foreach ($r in 'C:\', 'C:\Users') { Get-ChildItem -LiteralPath $r -Force -ErrorAction SilentlyContinue | Where-Object { Test-PatternMatch -Text $_.Name -Patterns @($wl.hidingToolFiles) } })
    foreach ($h in $hide) { Add-Finding 'High' 'Hiding' "Tool that hides programs from the uninstall list: $($h.FullName)" "Created $($h.CreationTime)$(if ($h -is [IO.FileInfo]) { "; SHA256 $(Get-FileHashSafe $h.FullName)" })" }
    foreach ($loc in @($wl.suspiciousDropLocations)) {
        foreach ($x in (Get-ChildItem -LiteralPath $loc -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since -and -not (Test-PatternMatch -Text $_.Name -Patterns @($wl.hidingToolFiles)) -and (Test-PatternMatch -Text $_.Name -Patterns @($wl.suspiciousDropFileNames)) })) {
            Add-Finding 'Medium' 'Files' "New program or archive directly in ${loc}: $($x.Name)" "Modified $($x.LastWriteTime); SHA256 $(Get-FileHashSafe $x.FullName)"
        }
    }
    # Recent downloads, judged by what the file really is
    $told = @{}; foreach ($h in $hide) { $told[$h.FullName] = $true }
    foreach ($x in ($loose | Where-Object { $_.CreationTime -ge $since })) {
        $id = Get-FileIdentity $x.FullName
        $hit = Get-ProgramVendor -Path $x.FullName -Index $cfg.Index -Identity { param($p) Get-FileIdentity $p }
        $rate = Get-DownloadRating -Name $x.Name -Signed ([bool]($id -and $id.Signer)) -ToolName $(if ($hit) { $hit.Vendor.name }) -Renamed ([bool]($hit -and $hit.Renamed)) -LureNames @($wl.lureFileNames)
        if ($rate.Severity -notin 'High', 'Medium') { continue }
        if ($hit -and $rate.Severity -eq 'Medium' -and $hit.Vendor.key -ne 'screenconnect') { continue }   # already listed under its tool
        $told[$x.FullName] = $true
        $from = Get-DownloadSource $x.FullName
        Add-Finding $rate.Severity 'Download' "$($x.Name): $($rate.Why)" "$($x.FullName); saved $($x.CreationTime)$(if ($from) { "; from $from" })$(if ($id -and $id.Signer) { "; signed by $($id.Signer)" }); SHA256 $(Get-FileHashSafe $x.FullName)"
    }
    # New programs and scripts elsewhere: one line per folder so an installer doesn't flood the list
    $newRows = @(foreach ($x in ($files.NewPrograms | Sort-Object CreationTime -Descending | Select-Object -First 500)) {
        $id = if ($x.Extension -in '.exe', '.msi', '.scr') { Get-FileIdentity $x.FullName }
        [pscustomobject]@{ Folder = $x.DirectoryName; Name = $x.Name; Created = $x.CreationTime; SizeKB = [Math]::Round($x.Length / 1KB); Signer = $(if ($id -and $id.Signer) { $id.Signer } else { '' }); Product = $(if ($id) { $id.Product }) }
    })
    Save-Csv 'recent-programs' $newRows
    $groups = @($newRows | Where-Object { -not $_.Signer -and -not $told[(Join-Path $_.Folder $_.Name)] } | Group-Object Folder)
    # Package managers create hundreds of these; past ten folders a list helps nobody
    if ($groups.Count -gt 10) { Add-Finding 'Info' 'New files' "New programs or scripts in $($groups.Count - 10) more folders" 'Listed in recent-programs.csv.' }
    foreach ($g in ($groups | Select-Object -First 10)) { Add-Finding 'Low' 'New files' "$($g.Count) new program$(if ($g.Count -ne 1) { 's' }) or script$(if ($g.Count -ne 1) { 's' }) without a signature in $($g.Name)" (($g.Group | Select-Object -First 8 | ForEach-Object { "$($_.Name) ($($_.Created.ToString('yyyy-MM-dd HH:mm')))" }) -join '; ') }
    foreach ($b in $files.BrowserData) { Add-Finding 'High' 'Snooping' "Browser password data outside the browser: $($b.FullName)" "Created $($b.CreationTime). Typical of a copy made to steal saved logins." }
}

# Windows doesn't record who opened a file, so anything opened after the remote tool arrived is worth asking about
$opened = @($d['Opened'] | Where-Object { $_ })
Save-Csv 'recent-opened' $opened
$firstIn = @(@($scArrived) + @($others | Where-Object { -not $_.Trusted -and ($_.Running -or $_.Installed) } | ForEach-Object { $_.InstalledOn }) | Where-Object { $_ -and $_ -ge $since } | Sort-Object | Select-Object -First 1)
foreach ($o in ($opened | Where-Object { Test-PatternMatch -Text "$($_.Item) $($_.Target)" -Patterns @($wl.sensitiveFileNames) } | Select-Object -First 25)) {
    $afterwards = $firstIn -and $o.Opened -ge $firstIn[0]
    Add-Finding $(if ($afterwards) { 'Medium' } else { 'Low' }) 'Snooping' "Private-looking file opened $($o.Opened.ToString('yyyy-MM-dd HH:mm')) on $($o.User)'s account: $($o.Item)" "$($o.Target)$(if ($afterwards) { ' (after a remote tool arrived)' })"
}
if ($opened) { Add-Finding 'Info' 'Snooping' "$($opened.Count) files and folders opened in the last $RecentDays days" 'Ask the customer about any they do not recognise (recent-opened.csv).' }

# ---------------------------------------------------------------------------
# 8. Browser (optional)
# ---------------------------------------------------------------------------
if ($IncludeBrowser) {
    Write-ToolkitProgress 94 'Checking browsers'
    $browser = [System.Collections.Generic.List[object]]::new()
    foreach ($user in (Get-UserProfileFolders)) {
        $u = ($user -split '\\')[-1]
        foreach ($b in @(@('Chrome', 'Google\Chrome'), @('Edge', 'Microsoft\Edge'), @('Brave', 'BraveSoftware\Brave-Browser'))) {
            $data = "$user\AppData\Local\$($b[1])\User Data"
            foreach ($prof in (Get-ChildItem -LiteralPath $data -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' })) {
                foreach ($ext in (Get-ChildItem -LiteralPath (Join-Path $prof.FullName 'Extensions') -Directory -ErrorAction SilentlyContinue)) {
                    $mf = Get-ChildItem -LiteralPath $ext.FullName -Filter manifest.json -Recurse -Depth 1 -ErrorAction SilentlyContinue | Select-Object -First 1
                    $name = if ($mf) { try { Get-Prop ([IO.File]::ReadAllText($mf.FullName) | ConvertFrom-Json) 'name' } catch { } }
                    $browser.Add([pscustomobject]@{ User = $u; Kind = "$($b[0]) extension"; Name = $ext.Name; Detail = $name })
                    if ($ext.CreationTime -ge $since) { Add-Finding 'Low' 'Browser' "$($b[0]) extension added recently for ${u}: $name" "$($ext.Name), added $($ext.CreationTime)" }
                }
                try {
                    $o = [IO.File]::ReadAllText((Join-Path $prof.FullName 'Preferences')) | ConvertFrom-Json
                    foreach ($p in 'profile', 'content_settings', 'exceptions', 'notifications') { $o = Get-Prop $o $p }
                    foreach ($site in @(if ($o) { $o.PSObject.Properties | Where-Object { (Get-Prop $_.Value 'setting') -eq 1 } })) {
                        $browser.Add([pscustomobject]@{ User = $u; Kind = "$($b[0]) notification allowed"; Name = $site.Name; Detail = $prof.Name })
                        Add-Finding 'Low' 'Browser' "$($b[0]) lets this site send notifications: $(($site.Name -split ',')[0])" "User $u, $($prof.Name). Fake virus warnings often arrive this way; remove sites the customer does not know."
                    }
                } catch { }
            }
        }
    }
    Save-Csv 'browser' $browser.ToArray()
}

# ---------------------------------------------------------------------------
# 9. Reports
# ---------------------------------------------------------------------------
Write-ToolkitProgress 97 'Writing the reports'
$order = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
$first = @{ ScreenConnect = 0; 'Remote tool' = 1; Hiding = 2; 'Windows remote access' = 3; Download = 4; Startup = 5 }
$toolRows = $toolRows.ToArray()
$sorted = @($findings | Sort-Object { $order[$_.Severity] }, { if ($first.ContainsKey($_.Category)) { $first[$_.Category] } else { 9 } }, Category, Title)
$sorted | Select-Object Severity, Category, Vendor, Title, Detail | Export-Csv -Path (Join-Path $out 'findings.csv') -NoTypeInformation -Encoding UTF8
$timeline = @($d['Events'] | Where-Object { $_ } | Select-Object Time, Source, User, Message) +
            @($sessions | ForEach-Object { [pscustomobject]@{ Time = $_.Start; Source = "$($_.Tool) session"; User = $_.Who; Message = $_.How } }) +
            @($others | Where-Object { $_.InstalledOn } | ForEach-Object { [pscustomobject]@{ Time = $_.InstalledOn; Source = 'Remote tool arrived'; User = ''; Message = $_.Name } })
Save-Csv 'timeline' ($timeline | Sort-Object Time)

$high = @($sorted | Where-Object { $_.Severity -eq 'High' }); $medium = @($sorted | Where-Object { $_.Severity -eq 'Medium' })
$badSc = @($scInstances | Where-Object { -not (Test-HostListed $_.CallbackHost $trustedHosts -Trusted) })
$badTools = @($toolRows | Where-Object { $_.Severity -eq 'High' })
$askTools = @($toolRows | Where-Object { $_.Severity -eq 'Medium' -and $_.Key -ne 'sc:*' })
# Only these mean "someone could get in"; other Highs get the general wording
$someoneIn = [bool]($badSc -or $badTools -or @($high | Where-Object { $_.Category -in 'Hiding', 'Windows remote access' }))
$code = if ($high) { 2 } elseif ($medium) { 1 } else { 0 }

$next = if ($badSc -or $badTools) { "Someone can get into this PC through $((@($badSc | ForEach-Object { 'ScreenConnect' }) + @($badTools | ForEach-Object { $_.Name }) | Select-Object -Unique) -join ', '). Check the ticked items, then preview the removal.", 'DryRun' }
        elseif ($askTools) { "Ask the customer about $(($askTools | ForEach-Object { $_.Name }) -join ', '). Tick what they do not know, then preview the removal.", '' }
        elseif (@($toolRows | Where-Object { $_.Key -eq 'sc:*' })) { 'ScreenConnect is gone but left things behind. Preview the removal.', 'DryRun' }
        elseif ($high) { 'No remote tool to remove, but review the High findings; they need fixing by hand.', '' }
        elseif ($medium) { 'Go through the findings with the customer.', '' }
        else { 'Nothing to do. Keep the report on file.', '' }

$s = [System.Collections.Generic.List[string]]::new()
$block = { param($title, $lines) $s.Add(''); $s.Add($title); if (@($lines).Count) { foreach ($l in $lines) { $s.Add("  $l") } } else { $s.Add('  none') } }
$s.Add('REMOTE ACCESS SCAN - SUMMARY'); $s.Add('============================')
$s.Add("Computer name   : $env:COMPUTERNAME$(if ($computer) { " ($($computer.Manufacturer) $($computer.Model))" })")
$s.Add("Run by          : $env:USERDOMAIN\$env:USERNAME (admin: $isAdmin)")
$s.Add("Signed-in user  : $(if ($computer) { $computer.UserName })")
$s.Add("Date/time       : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'), took $([int]$clock.Elapsed.TotalSeconds) s")
$s.Add("Toolkit version : $ToolkitVersion (signatures $($cfg.Signatures.version))")
$s.Add("Verdict         : $(if ($someoneIn) { 'REMOTE ACCESS FOUND' } elseif ($high) { 'SERIOUS FINDINGS' } elseif ($medium) { 'REVIEW REQUIRED' } else { 'No significant signs' })  [High=$($high.Count) Medium=$($medium.Count)]")
$s.Add("Next step       : $($next[0])")
& $block 'SCREENCONNECT CLIENTS' @(foreach ($i in $scInstances) {
    "Client ID $(Get-InstanceKey $i)$(if (Test-HostListed $i.CallbackHost $trustedHosts -Trusted) { ' (trusted)' })"
    "  Callback host : $($i.CallbackHost):$($i.CallbackPort)"; "  Session       : $($i.SessionId), type $($i.SessionType)"; "  Folder        : $($i.InstallFolder)"; "  Service       : $(if ($i.ServiceName) { "$($i.ServiceName) [$($i.State)/$($i.StartMode)]" } else { "none, $($i.State)" })"
    if ($i.CustomProps) { "  Labels        : $(@($i.CustomProps) -join ' | ')" } })
& $block 'OTHER REMOTE TOOLS' @(foreach ($t in $toolRows) { "[$($t.Severity)] $($t.Name): $($t.Why)$(if ($t.Controller) { "; reports to $($t.Controller)" })"; foreach ($x in $t.Items) { "    $x" } })
& $block 'LIVE CONNECTIONS OF REMOTE TOOLS' @($connections | ForEach-Object { "$($_.Tool), PID $($_.OwningProcess) -> $($_.RemoteAddress):$($_.RemotePort) [$($_.State)]" })
& $block 'WHO CONNECTED (newest 25, all in sessions.csv)' @($sessions | Select-Object -First 25 | ForEach-Object { "$($_.Start.ToString('yyyy-MM-dd HH:mm'))  $($_.Tool): $($_.Who) $($_.How)" })
& $block 'HIGH AND MEDIUM FINDINGS' @(foreach ($f in ($high + $medium)) { "[$($f.Severity)] $($f.Category): $($f.Title)"; if ($f.Detail) { "         $($f.Detail)" } })
& $block "SERVICES ADDED IN THE LAST $RecentDays DAYS" @($sorted | Where-Object { $_.Category -eq 'New service' } | ForEach-Object { "[$($_.Severity)] $($_.Title)"; "         $($_.Detail)" })
& $block 'NOT CHECKED' @($sorted | Where-Object { $_.Category -eq 'Not checked' } | ForEach-Object { "$($_.Title). $($_.Detail)" })
& $block 'RECOMMENDED FOLLOW-UP' @(
    if ($badSc -or $badTools) { '- Preview the removal, disconnect the network (cable out, Wi-Fi off), then remove.'; '- Reboot while still offline, verify, then scan once more before going back online.' }
    if ($askTools) { '- Ask the customer about each remaining remote tool and remove only what they did not install.' }
    if ($someoneIn) {
        '- From a CLEAN device: change the email password first (the phishing came from a compromised contact), then banking, then everything else. Turn on MFA.'
        '- Check email forwarding rules, recovery phone/email and signed-in sessions.'
        '- Treat anything typed or shown during the remote sessions as seen. Call the bank if financial sites were open.'
        if ($scInstances) { '- Report the callback host to ConnectWise abuse; cloud relays can be taken down.' }
    }
    if (@($high | Where-Object { $_.Category -eq 'Snooping' })) { '- Browser password data was copied: treat every saved password as stolen and change it from a clean device.' }
    if (@($high | Where-Object { $_.Category -in 'Startup', 'Screen blocker', 'Sign-in' })) { '- Something is set to take over the screen or the sign-in: find it in autostart.csv and remove it by hand; the cleanup scripts only remove remote tools.' }
    if ($high) { '- Run a full Defender (or equivalent) scan and an offline scan after the cleanup.' }
    if ($code -eq 0) { '- No action required based on this scan. Keep this report on file.' })
$s.Add(''); $s.Add('Files: findings.csv, sessions.csv, timeline.csv, autostart.csv, recent-programs.csv, recent-opened.csv, installed-programs.csv, technician-log.txt, raw\*.json')
$s | Set-Content -Path (Join-Path $out 'incident-summary.txt') -Encoding UTF8

# Customer-facing plain-language report
$c = @("Computer check - $env:COMPUTERNAME - $(Get-Date -Format 'MMMM d, yyyy')", '')
if ($someoneIn) {
    $c += @('What we found', 'Your computer had remote-access software or settings that let someone else connect to it and control it without asking you first. This usually happens after clicking a link in an email that looked like it came from someone you know (for example an invitation), then following instructions to "verify" or "download" something.')
    if ($badSc) { $c += 'One of the programs is called ScreenConnect. It was set up to connect to a server that does not belong to you or to us.' }
    if ($badTools) { $c += "We also found: $(($badTools | ForEach-Object { $_.Name }) -join ', ')." }
    if ($askTools) { $c += "We will check with you whether you use these programs yourself before removing anything: $(($askTools | ForEach-Object { $_.Name }) -join ', ')." }
    $c += @('', 'What you should do',
        '  1. Change your email password from a different, safe device, and turn on two-step verification.',
        '  2. Change passwords for banking and any site you used on this computer recently.',
        '  3. Call your bank if you were logged in to online banking while the computer could have been accessed.',
        '  4. Let your contacts know your email may have sent them a fake invitation, so they do not click it.',
        '  5. Never install software or paste commands because a web page or "CAPTCHA" tells you to.')
} elseif ($high -or $medium) {
    $c += @('What we found', 'We did not find remote-access software that we know to be unwanted, but we did find some things worth going over with you.')
    if ($askTools) { $c += "Do you use these programs? $(($askTools | ForEach-Object { $_.Name }) -join ', '). If not, tell us and we will remove them." }
} else { $c += 'We did not find signs of unwanted remote-access software on this computer.' }
$c | Set-Content -Path (Join-Path $out 'customer-summary.txt') -Encoding UTF8

Write-TriageLog "Done in $([int]$clock.Elapsed.TotalSeconds) s. High=$($high.Count) Medium=$($medium.Count). Summary: $(Join-Path $out 'incident-summary.txt')" -Level OK
Write-Host ''
$s | ForEach-Object { Write-Host $_ }
Write-ToolkitResult -Folder $out -Tool Triage -ExitCode $code -Verdict @('Green', 'Amber', 'Red')[$code] -Instances $scInstances -TrustedHosts $trustedHosts -Tools $toolRows `
    -Sessions ($sessions | Select-Object -First 200) -Connections $connections -Findings $sorted -NextStep $next[0] -NextAction $next[1] -SummaryPath (Join-Path $out 'incident-summary.txt')
Write-ToolkitProgress 100 'Finished'
exit $code
