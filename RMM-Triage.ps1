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
      - Changed settings: hosts file, proxy, DNS, browser policies, protections off
      - How they got in: downloads and commands pasted into the Run box
      - Optional: browser extensions and notification permissions

    Anything that could not be read is listed as "Not checked", so a broken
    PC never looks clean by accident.

    Output goes to C:\Users\Public\RMM-Triage\<COMPUTER>_triage_<timestamp>\

.PARAMETER RecentDays
    Window for "recently installed / recently created" checks. Default 14.
    When an unwanted ScreenConnect client got here earlier, the scan looks
    back to that day by itself, 90 days at most.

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
$modules = @('Common', 'Settings', 'Hidden', 'Tools', 'Browser', 'Block', 'Drivers', 'History', 'Report' | ForEach-Object { Join-Path $lib "RMMToolkit.$_.psm1" })
$modules | ForEach-Object { Import-Module $_ -Force -DisableNameChecking }

$ToolkitVersion = Get-ToolkitVersion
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
    param([string]$Severity, [string]$Category, [string]$Title, [string]$Detail = '', [string]$Vendor = '', $Fix = $null, [switch]$Past)
    $findings.Add((New-Finding -Severity $Severity -Category $Category -Title $Title -Detail $Detail -Vendor $Vendor -Fix $Fix -Past:$Past))
    Write-TriageLog "[$Severity] ${Category}: $Title" -Level $(switch ($Severity) { 'High' { 'HIGH' } 'Medium' { 'WARN' } default { 'INFO' } })
}
function Test-SuspiciousCommand([string]$cmd) { Test-PatternMatch -Text $cmd -Patterns @($wl.suspiciousCommandPatterns) }

$isAdmin = Test-IsAdmin
Write-TriageLog "RMM-Triage $ToolkitVersion | Host $env:COMPUTERNAME | User $env:USERDOMAIN\$env:USERNAME | Admin=$isAdmin | Window=$RecentDays days"

$historySince = (Get-Date).AddDays(-[Math]::Max($RecentDays, 90))
# What was done to this PC matters from the first day somebody else could get in. ScreenConnect only: the others are not known this early.
$firstDay = try { Get-ScreenConnectStart -Since $historySince -TrustedHosts $trustedHosts } catch { Write-TriageLog "Could not tell when ScreenConnect came here: $($_.Exception.Message)" -Level WARN }
if ($firstDay -and $firstDay -lt $since) {
    $since = @($firstDay.Date, $historySince | Sort-Object)[-1]; $RecentDays = [int][Math]::Ceiling(((Get-Date) - $since).TotalDays)
    Write-TriageLog "An unwanted ScreenConnect client is here since $($firstDay.ToString('yyyy-MM-dd')), so this looks back to $($since.ToString('yyyy-MM-dd'))"
}

# ---------------------------------------------------------------------------
# 1. Read everything, side by side
# ---------------------------------------------------------------------------
$work = Get-ToolSnapshotWork
$work['Computer']    = { Get-CimInstance Win32_ComputerSystem -ErrorAction Stop | Select-Object UserName, PartOfDomain, Domain, Manufacturer, Model, @{ n = 'System'; e = { (Get-CimInstance Win32_OperatingSystem).Caption -replace '^Microsoft ' } } }
$work['SafeMode']    = { Get-SafeModeServices }
$work['NetServices'] = { Get-NetworkTriggeredServices }
$work['Logon']       = { Get-LogonHijackEntries }
$work['Wmi']         = { Get-WmiPersistence }
$work['Accounts']    = { Get-LocalAdminInventory }
$work['Defender']    = { Get-DefenderStatus }
$work['Detections']  = { param($DetectDays) Get-RecentDefenderDetections -Days $DetectDays }
$work['Sessions']    = { param($HistorySince) Get-RemoteSessions -Since $HistorySince }
$work['Opened']      = { param($Since) Get-RecentOpenedItems -Since $Since }
$work['BuiltIn']     = { param($Watchlist) Get-BuiltInRemoteAccess -ProgramAccounts @($Watchlist.programAccounts) -DomainJoined ([bool](Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain) }
$work['Settings']    = { param($Watchlist) Get-SettingFindings -Watchlist $Watchlist }
$work['Hidden']      = { param($Watchlist, $DetectDays) Get-HiddenStarts -Watchlist $Watchlist -Since (Get-Date).AddDays(-$DetectDays) }
$work['Management']  = { param($Watchlist) Get-ManagementFindings -Watchlist $Watchlist }
$work['Rules']       = { param($Watchlist, $Since) [pscustomobject]@{ State = Get-BlockState; Support = Test-BlockSupport; Boot = Get-BootMoment; Refused = @(Get-RefusedStarts -Since $Since); Others = @(Get-PolicyFindings -Managed (Test-ManagedPC -Watchlist $Watchlist)) } }
$work['Drivers']     = { Get-DriverFindings }
$work['Typed']       = { param($Watchlist) Get-SuspiciousTypedCommands -Patterns @($Watchlist.typedCommandPatterns) -RunPatterns @($Watchlist.typedRunPatterns) -LurePatterns @($Watchlist.typedLurePatterns) }
$work['Ran']         = { Get-ProgramRuns }
$work['Scripts']     = { param($Watchlist, $HistorySince) Get-ScriptRuns -Since $HistorySince -Watchlist $Watchlist }
$work['Events']      = {
    param($Since)
    $get = { param($f) try { Get-WinEvent -FilterHashtable $f -MaxEvents 2000 -ErrorAction Stop } catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { throw } } }
    & $get @{ LogName = 'Application'; ProviderName = 'MsiInstaller'; Id = 11707, 1033; StartTime = $Since } | ForEach-Object {
        [pscustomobject]@{ Time = $_.TimeCreated; Source = 'Program installed'; Id = $_.Id; User = $(try { $_.UserId.Translate([Security.Principal.NTAccount]).Value } catch { [string]$_.UserId }); Message = ("$($_.Message)" -replace '\s+', ' '); Values = @() } }
    & $get @{ LogName = 'System'; Id = 7045; StartTime = $Since } | ForEach-Object {
        [pscustomobject]@{ Time = $_.TimeCreated; Source = 'Service added'; Id = 7045; User = ''; Message = ("$($_.Properties[0].Value) -> $($_.Properties[1].Value)"); Values = @($_.Properties | ForEach-Object { [string]$_.Value }) } }
    try { & $get @{ LogName = 'Security'; Id = 4720; StartTime = $Since } | ForEach-Object {
        [pscustomobject]@{ Time = $_.TimeCreated; Source = 'Account created'; Id = 4720; User = [string]$_.Properties[4].Value; Message = [string]$_.Properties[0].Value; Values = @($_.Properties | ForEach-Object { [string]$_.Value }) } } } catch { }   # needs administrator
    # Somebody emptied a log: 104 says which one, 1102 is the security log
    & $get @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Eventlog'; Id = 104; StartTime = $Since } | ForEach-Object {
        $v = @($_.Properties | ForEach-Object { [string]$_.Value }); [pscustomobject]@{ Time = $_.TimeCreated; Source = 'Log emptied'; Id = 104; User = [string]$v[0]; Message = $(if ($v.Count -gt 2) { $v[2] } else { 'a log' }); Values = $v } }
    try { & $get @{ LogName = 'Security'; ProviderName = 'Microsoft-Windows-Eventlog'; Id = 1102; StartTime = $Since } | ForEach-Object {
        $v = @($_.Properties | ForEach-Object { [string]$_.Value }); [pscustomobject]@{ Time = $_.TimeCreated; Source = 'Log emptied'; Id = 1102; User = $(if ($v.Count -gt 1) { $v[1] } else { '' }); Message = 'Security'; Values = $v } } } catch { }
}
if ($IncludeBrowser) { $work['Browser'] = { Get-BrowserItems }; $work['Alerts'] = { param($DetectDays) Get-FakeAlerts -Since (Get-Date).AddDays(-$DetectDays) } }
if (-not $SkipFileSweep) {
    $work['Files'] = {
        param($Since, $Hiding, $Programs, $BrowserData, $Exclude)
        $roots = @(Get-UserProfileFolders) + @('C:\Users\Public', "$env:ProgramData", "$env:SystemRoot\Temp")
        Invoke-FileSweep -Roots $roots -HidingNames $Hiding -ProgramNames $Programs -BrowserDataNames $BrowserData -ExcludePattern $Exclude -Since $Since
    }
}
$labels = @{ Services = 'services'; Processes = 'running programs'; Uninstall = 'installed programs'; Msi = 'installer records'; Tasks = 'scheduled tasks'; RunKeys = 'startup entries'; Startup = 'startup folder'; Connections = 'network connections'
    Computer = 'computer details'; SafeMode = 'Safe Mode services'; NetServices = 'network-started services'; Logon = 'sign-in settings'; Wmi = 'WMI startup'; Accounts = 'accounts'; Defender = 'Microsoft Defender'; Detections = 'Defender history'
    Sessions = 'remote session history'; Opened = 'recently opened files'; BuiltIn = 'Windows remote access'; Events = 'event logs'; Files = 'user folders'; Settings = 'Windows and browser settings'; Hidden = 'hidden startup places'; Management = 'device management'; Rules = 'blocked programs'; Drivers = 'drivers'; Typed = 'typed commands'; Ran = 'programs that ran'; Scripts = 'scripts that ran'; Browser = 'browsers'; Alerts = 'browser history' }
Write-ToolkitProgress 3 'Reading the PC'
$hives = if ($isAdmin) { Mount-UserHives }      # copies, so users who aren't signed in are read too
$read = Invoke-ParallelCollect -Work $work -Modules $modules -TimeoutSeconds 180 -Arguments @{
    Since = $since; DetectDays = [Math]::Max($RecentDays, 30); HistorySince = $historySince
    Hiding = @(Get-HelperPatterns $wl); Programs = @($wl.recentProgramFileNames); BrowserData = @($wl.browserDataFileNames); Exclude = $wl.recentProgramExcludePattern; Watchlist = $wl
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
    Add-Finding $(if ((Get-CommandTargetPath $s.PathName) -like "$env:SystemRoot\System32\*") { 'Medium' } else { 'High' }) 'Hiding' "Service hides from the Windows service list: $($s.Name)" "$($s.PathName). Its permissions were changed so that nobody sees it; normal software doesn't do that." -Fix (New-ServiceFix $s -On:((Get-CommandTargetPath $s.PathName) -notlike "$env:SystemRoot\*"))
}
foreach ($t in ($tasks | Where-Object { Get-Prop $_ 'Hidden' })) {
    Add-Finding 'High' 'Hiding' "Scheduled task hides from the Windows task list: $($t.TaskPath)$($t.TaskName)" "Runs: $(if ($t.Actions) { $t.Actions } else { 'could not be read' }). It still runs, but Task Scheduler doesn't show it; normal software doesn't do that." -Fix (New-TaskFix $t -On)
}

# ---------------------------------------------------------------------------
# 2. Known attacks, device management, ScreenConnect
# ---------------------------------------------------------------------------
Write-ToolkitProgress 68 'Checking ScreenConnect'
$scInstances = @(Get-ScreenConnectInstances -Services $services -Processes $processes)
$sessions = @($d['Sessions'] | Where-Object { $_ })
foreach ($x in $sessions) {
    if ($x.Tool -ne 'ScreenConnect') { continue }
    $i = @($scInstances | Where-Object { $_.ClientId -and $_.ClientId -eq $x.Client })[0]
    if ($i -and -not $x.To) { $x.To = [string]$i.CallbackHost }
    $x.Own = Test-HostListed ($x.To -replace ':\d+$') $trustedHosts -Trusted
}
$here = @{}          # client -> when it got here. Its folder is new after each update, so the first thing its log tells may be older.
foreach ($i in $scInstances) {
    $first = @(@(if ($i.InstallFolder -and [IO.Directory]::Exists($i.InstallFolder)) { [IO.Directory]::GetCreationTime($i.InstallFolder) }) + @($sessions | Where-Object { $_.Client -and $_.Client -eq $i.ClientId } | ForEach-Object { $_.Start }) | Sort-Object)[0]
    if ($first) { $here[(Get-InstanceKey $i)] = $first }
}
$warn = @()          # goes in front of the next step
$attackOwn = @{}     # its tasks and startup entries, so that they aren't listed a second time
foreach ($g in (Get-KnownAttackTraces -Watchlist $wl -Tasks $tasks -RunKeys $d['RunKeys'] -Processes $processes -Connections $d['Connections'] -Instances $scInstances -Events $d['Events'] | Group-Object Attack)) {
    $now = @($g.Group | Where-Object { $_.Kind -ne 'Event' })
    Add-Finding 'High' 'Known attack' "Traces of the $($g.Name) $(if ($now) { 'are on this PC' } else { 'in the event logs' })" "$($g.Group[0].Advice) Found: $(@($g.Group | ForEach-Object { $_.Text } | Select-Object -First 12) -join '; ')." -Past:(-not $now)
    if ($now) { $warn += "This PC has the $($g.Name). $($g.Group[0].First)".Trim() }
    foreach ($x in $now) {
        $fix = switch ($x.Kind) { 'Task' { New-TaskFix $x.Origin -On } 'Run' { New-RunValueFix $x.Origin -On } 'Folder' { New-FileFix $x.Origin -On } }
        if (-not $fix) { continue }
        Add-Finding 'High' 'Known attack' "Part of the $($g.Name): $($x.Text)" $(if ($x.Kind -eq 'Folder') { "Created $([IO.Directory]::GetCreationTime($x.Origin).ToString('yyyy-MM-dd HH:mm'))" } elseif ($x.Kind -eq 'Task') { "Runs $($x.Origin.Actions) as $($x.Origin.RunAs)" } else { $x.Origin.Command }) -Fix $fix
        if ($x.Kind -eq 'Task') { $attackOwn["Scheduled task|$($x.Origin.TaskPath)$($x.Origin.TaskName)"] = $true } elseif ($x.Kind -eq 'Run') { $attackOwn["Startup entry|$($x.Origin.Name)"] = $true }
    }
}
foreach ($m in $d['Management']) { Add-Finding $m.Severity 'Device management' $m.Title $m.Detail; if ($m.Severity -eq 'High') { $warn += 'An unknown server manages this PC: disconnect it first, see Findings.' } }
$scIds = @($scInstances | ForEach-Object { $_.ClientId } | Where-Object { $_ })
$scServer = @(Get-ScreenConnectServerFolders $services | Select-Object -Unique)
$scFolders = @(Get-ScreenConnectFolders -ClientIds $scIds | Where-Object { $scServer -notcontains $_ })
if ($scServer) { Add-Finding 'Medium' 'ScreenConnect' "This PC runs its own ScreenConnect SERVER: $($scServer -join ', ')" 'Normal on a support company''s own server, wrong on a customer''s PC. The toolkit never removes it; if nobody here set it up, uninstall it from the installed-programs list.' 'ScreenConnect' }
$scArrived = $null     # when the first client that isn't yours got here
foreach ($i in $scInstances) {
    $trusted = Test-HostListed $i.CallbackHost $trustedHosts -Trusted
    $attack = Get-KnownClient $wl $i.ClientId
    $sev, $why = if ($attack) { 'High', "belongs to the $attack" }
                 elseif (Test-HostListed $i.CallbackHost @($wl.knownBadHosts)) { 'High', 'connects to a known-bad address' }
                 elseif ($trusted) { 'Info', 'connects to an address on your trusted list' }
                 elseif ($i.Rebranded) { 'High', 'renamed so it does not say ScreenConnect' }
                 elseif ($i.SessionType -eq 'Access') { 'High', 'unattended access to an address you have not marked as trusted' }
                 elseif (-not $i.CallbackHost) { 'Medium', 'its settings could not be read' }
                 else { 'Medium', 'support session with an address you have not marked as trusted' }
    $listed = @($uninstall | Where-Object { $i.ClientId -and "$($_.DisplayName)" -like "*($($i.ClientId))*" })
    if (-not $trusted -and $listed -and -not @($listed | Where-Object { -not $_.SystemComponent }).Count) { $why += ', hidden from the list of installed programs' }
    $arrived = $here[(Get-InstanceKey $i)]
    if ($arrived -and -not $trusted -and (-not $scArrived -or $arrived -lt $scArrived)) { $scArrived = $arrived }
    Add-Finding $sev 'ScreenConnect' "ScreenConnect connects to $($i.CallbackHost):$($i.CallbackPort) ($why)" `
        "Client $(Get-InstanceKey $i); $(if ($i.ServiceName) { "service '$($i.ServiceName)' [$($i.State)]" } else { "no service, $($i.State)" }); type $($i.SessionType)$(if ($arrived) { "; installed $($arrived.ToString('yyyy-MM-dd HH:mm'))" })" 'ScreenConnect'
    if ($trusted -and $i.ServiceName -and $i.StartMode -in 'Manual', 'Disabled') { Add-Finding 'Low' 'ScreenConnect' "Your own ScreenConnect client no longer starts by itself: $($i.ServiceName) [$($i.StartMode)]" 'Attackers do this to lock the support company out. Once the PC is clean, set it back to Automatic in services.msc.' }
    if ($trusted -and $i.Executable -and [IO.File]::Exists($i.Executable)) {
        $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($i.Executable); $fixedIn = [string](Get-Prop (Get-Prop $wl 'safeVersions') 'screenconnect')
        if ("$($v.CompanyName) $($v.ProductName)" -match 'ScreenConnect|ConnectWise' -and (Test-OldVersion $v.FileVersion $fixedIn)) { Add-Finding 'Medium' 'ScreenConnect' "Your own ScreenConnect client is version $($v.FileVersion): it has a known hole that attackers use" "Safe from version $fixedIn (CVE-2026-84869). Update it here, at your other customers and on the computers you work from: the SCKit worm goes through this hole." }
    }
}
foreach ($f in $scFolders) {
    # Match by client ID: one instance also keeps data folders outside its install folder
    $owned = @($scInstances | Where-Object { ($_.ClientId -and (Test-InScope $f @($_.ClientId))) -or ($_.InstallFolder -and $f -ieq $_.InstallFolder) }).Count
    if (-not $owned) { Add-Finding $(if ($scInstances) { 'Low' } else { 'Medium' }) 'ScreenConnect' "ScreenConnect folder without a client that uses it: $f" "Created $([IO.Directory]::GetCreationTime($f).ToString('yyyy-MM-dd HH:mm')). Left over, or from a support session that ended." 'ScreenConnect' }
}
$lsa = Get-LsaAuthenticationPackages
$lsaSc = @(@($lsa.AuthenticationPackages) + @($lsa.SecurityPackages) + @($lsa.NotificationPackages) | Where-Object { $_ -match 'ScreenConnect' -or ($scIds -and (Test-InScope $_ $scIds)) })
# Each client registers one for itself; that goes with the client. Windows Installer may leave it behind when two clients of the same version were on the PC.
$lsaDead = @($lsaSc | Where-Object { $x = Get-ScreenConnectId $_; if ($x) { $scIds -notcontains $x } else { -not $scInstances } })
if ($lsaDead) { Add-Finding 'Medium' 'Sign-in' "ScreenConnect is gone, but Windows still has its sign-in add-on on the list$(if ($lsaDead.Count -gt 1) { " ($($lsaDead.Count) times)" })" "$($lsaDead -join '; '). Harmless without its file; the removal takes it off the list." 'ScreenConnect' }
$odd = @($lsa.AuthenticationPackages | Where-Object { $_ -and $wl.expectedLsaAuthenticationPackages -notcontains $_ -and $lsaSc -notcontains $_ })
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
$newcomers = @($others | Where-Object { $_.Kind -ne 'adware' -and ($_.Running -or $_.Installed) -and -not $_.Trusted -and $_.InstalledOn -and $_.InstalledOn -ge $since.Date }).Count + $(if ($scArrived -and $scArrived -ge $since) { 1 } else { 0 })

$toolRows = [System.Collections.Generic.List[object]]::new()
foreach ($t in $others) {
    $r = Get-ToolRating -Tool $t -Since $since -KnownBadHosts @($wl.knownBadHosts) -Company ($newcomers -ge 2)
    $items = @(Get-ToolRemains $t)
    $more = @($(if ($t.Controller) { "reports to $($t.Controller)" }), $(if ($t.Signer) { "made by $($t.Signer)" }), $(if ($t.Note) { $t.Note }), ($items -join '; ')) | Where-Object { $_ }
    Add-Finding $r.Severity $(if ($t.Kind -eq 'adware') { 'Adware' } else { 'Remote tool' }) "$($t.Name): $($r.Why)" ($more -join '. ') $t.Name
    $toolRows.Add([pscustomobject][ordered]@{ Key = $t.Key; Name = $t.Name; Kind = $t.Kind; Severity = $r.Severity; Why = $r.Why; Removable = $t.Removable; Trusted = $t.Trusted; Running = $t.Running
        Live = @($t.Connections | Where-Object { $_.State -eq 'Established' }).Count; InstalledOn = $(if ($t.InstalledOn) { $t.InstalledOn.ToString('yyyy-MM-dd') } else { '' }); Controller = $t.Controller; Signer = $t.Signer; Note = $t.Note; Items = $items; Passwords = ($t.Kind -eq 'adware' -and (Test-SavedPasswords $t.Folders)) })
}
# ScreenConnect with no client left: one line for whatever remains
if (-not $scInstances -and ($scFolders -or $lsaSc -or ($scTool -and ($scTool.Uninstall.Count -or $scTool.Msi.Count -or $scTool.Services.Count) -and -not $scServer))) {
    $toolRows.Add([pscustomobject][ordered]@{ Key = 'sc:*'; Name = 'ScreenConnect leftovers'; Kind = 'remote'; Severity = 'Medium'; Why = 'no client left, only remains'; Removable = $true; Trusted = $false; Running = $false; Live = 0; InstalledOn = ''; Controller = ''; Signer = ''; Note = ''
        Items = @(@($scFolders | ForEach-Object { "Folder: $_" }) + @($lsaSc | ForEach-Object { "Windows sign-in entry: $_" }) + @(if ($scTool) { Get-ToolRemains $scTool | Where-Object { $_ -notlike 'Program file:*' } }) | Select-Object -Unique) })
}
# Another client is still here: what one that is gone left behind can be picked by itself
foreach ($x in @(if ($scInstances) { @($scFolders) + $lsaDead | ForEach-Object { Get-ScreenConnectId $_ } | Where-Object { $_ -and $scIds -notcontains $_ } | Select-Object -Unique })) {
    $toolRows.Add([pscustomobject][ordered]@{ Key = "sc:$x"; Name = 'ScreenConnect leftovers'; Kind = 'remote'; Severity = 'Medium'; Why = "client $x is gone, only remains"; Removable = $true; Trusted = $false; Running = $false; Live = 0; InstalledOn = ''; Controller = ''; Signer = ''; Note = ''
        Items = @(@($scFolders | Where-Object { Test-InScope $_ $x } | ForEach-Object { "Folder: $_" }) + @($lsaDead | Where-Object { Test-InScope $_ $x } | ForEach-Object { "Windows sign-in entry: $_" })) })
}
if ($scTool -and $scTool.Hidden -and $scInstances) { Add-Finding 'High' 'Hiding' 'ScreenConnect is hidden from the installed-programs list' 'Typical of attackers who use a hiding tool such as HideUL.' 'ScreenConnect' }
$connections = @(foreach ($t in $found) { foreach ($c in $t.Connections) { [pscustomobject]@{ OwningProcess = $c.OwningProcess; Tool = $t.Name; State = $c.State; RemoteAddress = $c.RemoteAddress; RemotePort = $c.RemotePort } } })
Save-Raw 'remote-tools' $found
Save-Raw 'connections' $connections

# Rules about which programs may start: the toolkit's own (blocked tools) and those of others
$rules = @($d['Rules'])[0]; $blockable = @(); $earlier = @(Get-ToolkitResults -OutputRoot $OutputRoot)
if ($rules) {
    $blockable = @(Get-Blockable -Tools @($found | Where-Object { $_.Key -ne 'screenconnect' -or -not $scServer }) -Config $cfg -Earlier $earlier | Where-Object { -not $rules.Support })
    foreach ($x in $blockable) { if (Test-BlockHolds $rules.State $x.Key $rules.Boot) { $x.Auto = $false } }      # blocked already
    foreach ($x in (Get-BlockFindings -State $rules.State -Blockable $blockable -Config $cfg -Support $rules.Support -Boot $rules.Boot -Refused $rules.Refused)) { Add-Finding $x.Severity $x.Category $x.Title $x.Detail -Fix $x.Fix -Past:($x.Category -eq 'Blocked start') }
    foreach ($x in $rules.Others) { Add-Finding $x.Severity 'Program rules' $x.Title $x.Detail -Fix $x.Fix }
}

# What Microsoft's scanner said about this PC lately (Second-Opinion.ps1)
$opinion = Get-ScannerSummary -Results $earlier; $virus = @(Get-VirusFinds -OutputRoot $OutputRoot)
foreach ($v in $virus) { Add-Finding 'Medium' 'Virus scan' $v.Title "Found by $($v.Scanner). $(if ($v.Fix) { 'Nothing is ticked by itself: it now and then flags harmless programs too. Look at the name and the place, or ask the customer. Can be undone.' } else { "The toolkit does not touch this place. Start msert.exe next to the toolkit by hand to have it removed." })" -Fix $v.Fix }
if ($opinion) { $open = $opinion.Verdict -eq 'Red' -and -not $opinion.Watched; Add-Finding $(if ($open) { 'Medium' } else { 'Info' }) 'Virus scan' "Second opinion of $($opinion.Time.ToString('yyyy-MM-dd HH:mm')): $($opinion.Text)" $(if ($open) { 'Ask for a second opinion again once that is dealt with.' } else { '' }) }

# Remote access that is part of Windows
foreach ($b in $d['BuiltIn']) { Add-Finding $b.Severity 'Windows remote access' $b.Title $b.Detail -Fix $b.Fix }

# Who connected
Save-Csv 'sessions' $sessions
foreach ($g in ($sessions | Where-Object { $_.Start -ge $since -and $_.Kind -eq 'Visit' } | Group-Object Tool)) {
    $who = @($g.Group | ForEach-Object { $_.Who } | Where-Object { $_ } | Select-Object -Unique | Select-Object -First 4) -join '; '
    Add-Finding 'Info' 'Sessions' "$($g.Name): $($g.Count) remote session$(if ($g.Count -ne 1) { 's' }), last $($g.Group[0].Start.ToString('yyyy-MM-dd HH:mm'))" "Who: $who. Ask the customer whether they expected these (sessions.csv)." $g.Name
}
# What visitors sent over and ran. The remote tool's own log knows it, also when the file is long gone.
$sent = @(foreach ($g in ($sessions | Where-Object { $_.Kind -eq 'File' -and -not $_.Own } | Sort-Object Start | Group-Object Item)) {
    $n = ($g.Group | Measure-Object Count -Sum).Sum; $first = $g.Group[0]
    [pscustomobject]@{ Name = $g.Name; Time = $first.Start; Times = $n; Who = [string]@($g.Group | ForEach-Object { $_.Who } | Where-Object { $_ })[0]; To = $first.To; Ran = [bool]@($g.Group | Where-Object { $_.How -match '^sent and ran' }).Count
        Kind = Get-HelperKind $g.Name $wl; Client = Test-ClientInstaller $g.Name }
})
foreach ($x in ($sent | Where-Object { $_.Kind })) {
    Add-Finding 'High' $x.Kind.Category "$($x.Kind.What): $($x.Name), $(if ($x.Ran) { 'sent and run' } else { 'sent' }) $($x.Time.ToString('yyyy-MM-dd HH:mm'))$(if ($x.Who) { " by $($x.Who)" })" "Through ScreenConnect$(if ($x.To) { " ($($x.To))" })$(if ($x.Times -gt 1) { ", $($x.Times) times" }). $($x.Kind.Why)" -Past
}
$more = Get-InstallerNote $sessions
if ($more) { Add-Finding $more.Severity 'Sessions' $more.Title $more.Detail 'ScreenConnect' -Past }
$other = @($sent | Where-Object { -not $_.Kind -and -not $_.Client })
if ($other) { Add-Finding 'Medium' 'Sessions' "Visitors sent $(if ($other.Count -eq 1) { 'a file' } else { "$($other.Count) files" }): $(Format-Few ($other | ForEach-Object { $_.Name }) 4)" "$((($other | Select-Object -First 20) | ForEach-Object { "$($_.Name) $($_.Time.ToString('yyyy-MM-dd HH:mm'))$(if ($_.Ran) { ', run' })" }) -join '; '). Ask the customer what they were told then." 'ScreenConnect' -Past }

# What they ran, not only that they did
$scripts = @($d['Scripts'] | Where-Object { $_ })
Join-VisitorScript -Scripts $scripts -Sessions $sessions -OwnOnly ([bool]$scInstances -and -not @($scInstances | Where-Object { -not (Test-HostListed $_.CallbackHost $trustedHosts -Trusted) }).Count -and -not @($sessions | Where-Object { $_.Tool -eq 'ScreenConnect' -and -not $_.Own }).Count)
if ($scripts) { ConvertTo-ScriptText $scripts | Set-Content (Join-Path $out 'commands.txt') -Encoding UTF8; Save-Csv 'sessions' $sessions }
$theirs = @($scripts | Where-Object { $_.Visitor -and -not $_.Own })
if ($theirs) {
    $hosts = @($theirs | ForEach-Object { $_.Hosts } | Select-Object -Unique)
    Add-Finding $(if (@($theirs | Where-Object { $_.Severity -eq 'High' })) { 'High' } else { 'Medium' }) 'Sessions' "Visitors ran $(if ($theirs.Count -eq 1) { 'a script' } else { "$($theirs.Count) scripts" }) through ScreenConnect: $(Format-Few ($theirs | ForEach-Object { $_.Headline }) 2)" "$((($theirs | Select-Object -First 10) | ForEach-Object { "$($_.Time.ToString('yyyy-MM-dd HH:mm'))$(if ($_.Who) { " by $($_.Who)" })" }) -join '; ').$(if ($hosts) { " It talks to: $(Format-Few $hosts 6)." }) The whole text is in commands.txt: check what it changed." 'ScreenConnect' -Past
}
# One entry a day: a managed PC can have many of these
foreach ($g in ($scripts | Where-Object { -not $_.Visitor } | Group-Object { "$($_.Severity)|$($_.Time.Date)" })) {
    $first = $g.Group[0]; $times = ($g.Group | Measure-Object Count -Sum).Sum; $hosts = @($g.Group | ForEach-Object { $_.Hosts } | Select-Object -Unique)
    $who = @($g.Group | ForEach-Object { $_.User } | Where-Object { $_ } | Select-Object -Unique); $paths = @($g.Group | ForEach-Object { $_.Path } | Where-Object { $_ } | Select-Object -Unique)
    Add-Finding $first.Severity 'Script' "PowerShell ran something it fetched from the internet, $($first.Time.ToString('yyyy-MM-dd HH:mm'))$(if ($times -gt 1) { " and $($times - 1) more time$(if ($times -gt 2) { 's' })" }): $(Format-Few ($g.Group | ForEach-Object { $_.Headline }) 2)" "$(if ($who) { "Account: $(Format-Few $who 3). " })$(if ($paths) { "Script: $(Format-Few $paths 3). " })$(if ($hosts) { "It talks to: $(Format-Few $hosts 6). " })Installers do this too. The whole text is in commands.txt." -Past
}
foreach ($g in ($d['Events'] | Where-Object { $_ -and $_.Source -eq 'Log emptied' } | Sort-Object Time | Group-Object { "$($_.User)|$($_.Time.Date)" })) {
    $logs = @($g.Group | ForEach-Object { $_.Message } | Select-Object -Unique | Sort-Object { $_ -notin 'Security', 'System', 'Application' }, { $_ })
    Add-Finding 'Medium' 'Hiding' "Windows' own logs were emptied $($g.Group[0].Time.ToString('yyyy-MM-dd HH:mm')): $(Format-Few $logs 3)" "By $(if ($g.Group[0].User) { $g.Group[0].User } else { 'an unknown account' }). What they said about the time before is gone, so this result may miss things. Cleaning programs can do this too; ask the customer." -Past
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
Read-FactsAhead @($d['Events'] | Where-Object { $_.Id -eq 7045 } | ForEach-Object { Get-CommandTargetPath $_.Values[1] }) $since
$managed = Test-ManagedPC -Watchlist $wl      # on a company's PC nothing is ticked that its own IT may have set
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
    $now = $services | Where-Object { $_.Name -eq $e.Values[0] -and $_.PathName -eq $image } | Select-Object -First 1
    # What it did stays worth knowing, but it can't start again
    if ($sev -eq 'High' -and -not $now) { $sev = 'Medium'; $why = 'ran a suspicious command, not there any more' }
    elseif ($sev -in 'High', 'Medium' -and $now -and (Test-ServiceOff $now)) { $sev = 'Low'; $why += ', switched off now' }
    Add-Finding $sev 'New service' "Service added $($e.Time.ToString('yyyy-MM-dd HH:mm')): $($e.Values[0])$(if ($why) { " ($why)" })" "$image; runs as $($e.Values[4]); signature: $(if ($facts) { "$($facts.Status) $(Get-CommonName $facts.Signer)" } else { 'file not found' })" `
        -Fix $(if ($sev -in 'High', 'Medium' -and $now) { New-ServiceFix $now -On:($sev -eq 'High') })
}

# ---------------------------------------------------------------------------
# 5. Everything that starts by itself, one line each
# ---------------------------------------------------------------------------
Write-ToolkitProgress 85 'Checking what starts by itself'
$auto = [System.Collections.Generic.List[object]]::new()
foreach ($r in $d['RunKeys']) { $auto.Add([pscustomobject]@{ Kind = 'Startup entry'; Name = $r.Name; Command = $r.Command; Trigger = 'sign-in'; Where = $r.Location; Added = $null; Origin = $r }) }
foreach ($s in $d['Startup']) { $auto.Add([pscustomobject]@{ Kind = 'Startup folder'; Name = $s.Name; Command = $(if ($s.Target) { $s.Target } else { "`"$($s.Location)\$($s.Name)`"" }); Trigger = 'sign-in'; Where = $s.Location; Added = $s.LastWrite; Origin = $s }) }
foreach ($t in ($tasks | Where-Object { -not $_.IsMicrosoft -or $_.NetworkTrigger -or $_.Actions -match '\\(Users|ProgramData|Temp)\\' })) {
    $trig = if ($t.NetworkTrigger) { 'network connect' } elseif ($t.WaitsForNetwork) { 'waits for network' } else { 'schedule or sign-in' }
    foreach ($a in ($t.Actions -split ' \|\| ')) { $auto.Add([pscustomobject]@{ Kind = 'Scheduled task'; Name = "$($t.TaskPath)$($t.TaskName)"; Command = $a; Trigger = $trig; Where = "runs as $($t.RunAs)"; Added = $t.Created; Origin = $t }) }
}
$netServices = @($d['NetServices'])
foreach ($s in ($services | Where-Object { $netServices -contains $_.Name })) { $auto.Add([pscustomobject]@{ Kind = 'Service'; Name = $s.Name; Command = $s.PathName; Trigger = 'network connect'; Where = ''; Added = $null; Origin = $s }) }

Read-FactsAhead @($auto | ForEach-Object { Get-CommandTargetPath $_.Command }) $since
$ownStartup = @{}   # already reported with its remote tool
foreach ($t in $found) { foreach ($x in $t.RunKeys) { $ownStartup["Startup entry|$($x.Name)"] = $t.Name }; foreach ($x in $t.Startup) { $ownStartup["Startup folder|$($x.Name)"] = $t.Name }; foreach ($x in $t.Tasks) { $ownStartup["Scheduled task|$($x.TaskPath)$($x.TaskName)"] = $t.Name } }
$autoRows = [System.Collections.Generic.List[object]]::new()
foreach ($e in $auto) {
    if ($attackOwn["$($e.Kind)|$($e.Name)"]) { continue }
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
    if (-not $sev) { continue }
    $on = $sev -eq 'High'
    $fix = if ($own) { $null } elseif ($e.Kind -eq 'Startup entry') { New-RunValueFix $e.Origin -On:$on } elseif ($e.Kind -eq 'Startup folder') { New-FileFix (Join-Path $e.Origin.Location $e.Origin.Name) 'Remove it from startup' -On:$on }
           elseif ($e.Kind -eq 'Service') { New-ServiceFix $e.Origin -On:$on } elseif (-not $windowsTask -or $on) { New-TaskFix $e.Origin -On:$on }
    Add-Finding $sev 'Startup' "$($e.Kind) '$($e.Name)': $why" "$($e.Command)  ($($e.Where))" -Fix $fix
}
foreach ($h in $d['Hidden']) {
    $autoRows.Add([pscustomobject]@{ Kind = 'Hidden start'; Name = $h.Name; Trigger = $h.What; Severity = $h.Severity; Why = $h.Why; Path = ''; Created = $null; Signature = ''; Signer = ''; Command = $h.Command; Location = "$(if ($h.Hive) { "$($h.Hive)\" })$($h.Path)" })
    $user = if ($h.Hive -eq 'HKU') { " of $(Get-SidUser ($h.Path -split '\\')[0])" } else { '' }
    Add-Finding $h.Severity 'Startup' (Get-HiddenStartTitle $h) "It $(if ($h.Why -match '^(runs|fetches)') { $h.Why } else { "stands out: $($h.Why)" }). Where: $(if ($h.Hive) { "$($h.Hive)\" })$($h.Path)$(if ($h.Name) { ", $($h.Name)" })$user" -Fix (New-HiddenStartFix $h -On:($h.Severity -eq 'High'))
}
Save-Csv 'autostart' $autoRows.ToArray()

# A remote tool that nobody has a name for yet: not signed, starts by itself, connected right now
$starts = @($auto | ForEach-Object { [pscustomobject]@{ Path = (Get-CommandTargetPath $_.Command); What = "$($_.Kind.ToLowerInvariant()) '$($_.Name)'" } }) + @($services | Where-Object { $_.StartMode -like 'Auto*' } | ForEach-Object { [pscustomobject]@{ Path = (Get-CommandTargetPath $_.PathName); What = "service '$($_.Name)'" } })
$knownIds = @($found | ForEach-Object { $_.Processes } | ForEach-Object { $_.ProcessId }) + @($scInstances | ForEach-Object { Get-Prop $_ 'ProcessId' } | Where-Object { $_ })
$new = @(foreach ($x in (Select-UnknownRemote -Processes $processes -Connections $d['Connections'] -Starts $starts -Known $knownIds)) {
    if ((Get-SignatureSummary $x.Path).Status -eq 'Valid') { continue }
    [pscustomobject][ordered]@{ Name = 'Possible remote tool'; Path = $x.Path; Sha = (Get-FileHashSafe $x.Path); Note = "It starts by itself ($($x.What)) and was connected to $($x.To), port $($x.Port)."; Bad = (Test-HostListed $x.To @($wl.knownBadHosts)) }
})
$seen = @(Get-VirusFinds -OutputRoot $OutputRoot -File 'possible-tools.json' | Where-Object { $p = $_.Path; -not @($new | Where-Object { $_.Path -eq $p }).Count })      # connected at an earlier scan
if ($isAdmin -and ($new -or $seen)) { try { Save-VirusFinds -OutputRoot $OutputRoot -File 'possible-tools.json' -Finds (@($new) + @($seen | Select-Object Name, Path, Sha, Note)) } catch { Write-TriageLog "The list of possible remote tools could not be saved: $($_.Exception.Message)" -Level WARN } }
foreach ($x in $new + $seen) {
    $bad = [bool](Get-Prop $x 'Bad'); $fix = New-VirusFix $x.Path $x.Sha; if ($fix) { $fix.On = $bad }
    Add-Finding $(if ($bad) { 'High' } else { 'Medium' }) 'Possible remote tool' "Possible remote tool in $($x.Path)" "$($x.Note) It is not signed, and none of the tools the toolkit knows.$(if ($bad) { ' That address is on the known-bad list.' } else { ' Home-made and small programs look the same: ask the customer. Can be undone.' })" -Fix $fix
}

$wmi = @($d['Wmi'])[0]
foreach ($c in @(if ($wmi) { $wmi.Consumers })) {
    if ($c.Name -eq 'SCM Event Log Consumer') { continue }   # Windows default
    # Only these two classes can run something; the others just write to a log
    $isCode = $c.Class -match '^(CommandLine|ActiveScript)EventConsumer$'
    Add-Finding $(if ($isCode) { 'High' } else { 'Low' }) 'Startup' "Hidden WMI startup: $($c.Name) ($($c.Class))" ([string]$c.Command) -Fix $(if ($isCode) { New-WmiFix $c -On:(Test-SuspiciousCommand ([string]$c.Command)) })
}
foreach ($p in ($processes | Where-Object { $_.CommandLine -and (Test-PatternMatch -Text $_.CommandLine -Patterns @($wl.screenBlockerPatterns)) })) {
    Add-Finding 'Medium' 'Screen blocker' "Running now: $($p.Name) (PID $($p.ProcessId)) as a full-screen or remote-controlled browser" $p.CommandLine
}
foreach ($h in $d['Logon']) {
    $access = $h.Kind -eq 'IFEO' -and $h.Name -match '^(sethc|utilman|osk|magnify|narrator|displayswitch)\.exe$'
    Add-Finding $(if ($h.Kind -eq 'Winlogon' -or $access) { 'High' } else { 'Medium' }) 'Sign-in' $(if ($h.Kind -eq 'IFEO') { "Starting $($h.Name) runs something else: $($h.Value)" } else { "Windows sign-in setting $($h.Name) was changed: $($h.Value)" }) $h.Location -Fix (New-LogonFix $h -On:($access -or ($h.Kind -eq 'Winlogon' -and -not $managed)))
}
Save-Raw 'persistence' ([pscustomobject]@{ RunKeys = $d['RunKeys']; Startup = $d['Startup']; Tasks = @($tasks | Where-Object { -not $_.IsMicrosoft }); Wmi = $wmi })

# ---------------------------------------------------------------------------
# 6. Accounts and Defender
# ---------------------------------------------------------------------------
Write-ToolkitProgress 90 'Checking accounts, Defender and files'
$admins = @($d['Accounts'])[0]; $inUse = Get-SidsInUse
foreach ($u in @(if ($admins) { $admins.LocalUsers })) {
    $member = @($admins.Administrators | Where-Object { $_.SID -eq $u.SID -or $_.Name -like "*\$($u.Name)" }).Count
    if ($member -and $u.Enabled -and $u.SID -notmatch '-500$') { Add-Finding $(if ($u.PasswordLastSet -and $u.PasswordLastSet -ge $since) { 'Low' } else { 'Info' }) 'Accounts' "Administrator account: $($u.Name)$(if ($u.PasswordLastSet -and $u.PasswordLastSet -ge $since) { ' (password set recently)' })" "Last sign-in $($u.LastLogon); password set $($u.PasswordLastSet)" -Fix (New-AccountFix $u $inUse) }
}
# Numbers below 1000 are Windows' own accounts (WDAGUtilityAccount and the like), made while Windows is installed or updated
foreach ($e in ($d['Events'] | Where-Object { $_.Id -eq 4720 -and [string]$_.Values[2] -notmatch '-\d{3}$' })) {
    if (Test-ProgramAccount $e.Message ([string]$e.Values[2]) @($wl.programAccounts)) { Add-Finding 'Info' 'Accounts' "Account created by a program $($e.Time.ToString('yyyy-MM-dd HH:mm')): $($e.Message)" 'Codex and Odoo make such accounts for their own parts.'; continue }
    Add-Finding 'Medium' 'Accounts' "Account created $($e.Time.ToString('yyyy-MM-dd HH:mm')): $($e.Message)" "Created by $($e.User). Ask the customer; attackers add accounts to get back in." -Fix $(if ($admins) { $admins.LocalUsers | Where-Object { $_.Name -eq $e.Message } | Select-Object -First 1 | ForEach-Object { New-AccountFix $_ $inUse } }) }
$def = @($d['Defender'])[0]; $shield = @(Get-OtherProtectionFindings $def)
if ($def -and $def.Available) {
    if (-not $def.RealTimeProtectionEnabled) {
        if ($def.AMRunningMode -eq 'Normal') { Add-Finding 'High' 'Defender' 'Virus protection (Defender real-time) is OFF' 'Without it nothing stops the next one.' -Fix (New-DefenderFix) }
        elseif (-not $shield) { Add-Finding 'Info' 'Defender' "Defender is not the active antivirus (mode: $($def.AMRunningMode))" 'Another antivirus is likely in charge. Check that it is installed and running.' }
    }
    if ($def.IsTamperProtected -eq $false) { Add-Finding 'Low' 'Defender' 'Tamper Protection is off' }
} elseif ($def -and $def.Busy) { Add-Finding 'Low' 'Not checked' 'Microsoft Defender did not answer' "It may be updating itself. Scan again in a few minutes, or look in Windows Security whether virus protection is on. $($def.Error)"
} elseif (-not $shield) { Add-Finding 'Low' 'Not checked' 'Microsoft Defender could not be asked' 'Usual when another virus protection is installed. Look in Windows Security which one, and whether it is on.' }
foreach ($x in $shield) { Add-Finding $x.Severity $x.Category $x.Title $x.Detail }
if ($def) { foreach ($k in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension') { foreach ($ex in $def.$k) { Add-Finding 'Medium' 'Defender' "Defender is told to ignore: $ex" 'Check that this was added on purpose.' -Fix (New-ExclusionFix $k $ex) } } }
foreach ($x in $d['Detections']) { Add-Finding 'Medium' 'Defender' "Defender found something $($x.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm')) (threat $($x.ThreatID))" ([string]$x.Resources) -Past }
foreach ($x in @($d['Settings']) + @($d['Drivers']) + @(if ($files) { Get-LooseDriverFindings @($files.Drivers | ForEach-Object { $_.FullName }) $d['Drivers'] })) { if ($x) { Add-Finding $x.Severity $x.Category $x.Title $x.Detail -Fix $x.Fix } }
foreach ($x in $d['Typed']) {
    Add-Finding $x.Severity 'Typed command' "Entered in the $($x.Where)$(if ($x.Time) { ' ' + $x.Time.ToString('yyyy-MM-dd HH:mm') }) on $($x.User)'s account: $(if ($x.Command.Length -gt 120) { $x.Command.Substring(0, 120) + '...' } else { $x.Command })" `
        "$(if ($x.Where -eq 'PowerShell') { 'Fetches something from the internet and runs it. Technicians and developers do that too.' } else { 'Nobody types this by hand: a fake "I am not a robot" page or a caller has the victim paste it. Whatever it fetched ran with the rights of that user.' }) Full command: $($x.Command)" -Past
}
Save-Raw 'security' ([pscustomobject]@{ Admins = $admins; Defender = $def; Detections = $d['Detections'] })

# ---------------------------------------------------------------------------
# 7. Files: hiding tools, downloads, new programs, copied browser data
# ---------------------------------------------------------------------------
if ($files) {
    $hide = @($files.Hiding) + @(foreach ($r in 'C:\', 'C:\Users') { Get-ChildItem -LiteralPath $r -Force -ErrorAction SilentlyContinue | Where-Object { Get-HelperKind $_.Name $wl } })
    foreach ($h in $hide) { $kind = Get-HelperKind $h.Name $wl; Add-Finding 'High' $kind.Category "$($kind.What): $($h.FullName)" "Created $($h.CreationTime.ToString('yyyy-MM-dd HH:mm'))$(if ($h -is [IO.FileInfo]) { "; SHA256 $(Get-FileHashSafe $h.FullName)" }). $($kind.Why)" -Fix (New-FileFix $h.FullName -On) }
    # Zips the visitors left: judged by the names in them
    $told = @{}; foreach ($h in $hide) { $told[$h.FullName] = $true }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $zips = @($files.Archives) + @(foreach ($loc in @($wl.suspiciousDropLocations)) { Get-ChildItem -LiteralPath $loc -Filter *.zip -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since } }) | Where-Object { $_ }
    foreach ($x in ($zips | Sort-Object CreationTime -Descending | Select-Object -First 200)) {
        if ($told[$x.FullName] -or $clock.Elapsed.TotalSeconds -gt 20) { continue }
        $z = Get-ZipVerdict @(Get-ZipNames $x.FullName) $wl
        if (-not $z) { continue }
        $told[$x.FullName] = $true
        Add-Finding 'High' $z.Kind.Category "$($z.Kind.What), in a zip file: $($x.FullName)" "Contains $(Format-Few $z.Items 5). Modified $($x.LastWriteTime.ToString('yyyy-MM-dd HH:mm')); SHA256 $(Get-FileHashSafe $x.FullName). $($z.Kind.Why)" -Fix (New-FileFix $x.FullName -On)
    }
    foreach ($loc in @($wl.suspiciousDropLocations)) {
        foreach ($x in (Get-ChildItem -LiteralPath $loc -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since -and -not $told[$_.FullName] -and -not (Get-HelperKind $_.Name $wl) -and (Test-PatternMatch -Text $_.Name -Patterns @($wl.suspiciousDropFileNames)) })) {
            Add-Finding 'Medium' 'Files' "New program or archive directly in ${loc}: $($x.Name)" "Modified $($x.LastWriteTime.ToString('yyyy-MM-dd HH:mm')); SHA256 $(Get-FileHashSafe $x.FullName)" -Fix (New-FileFix $x.FullName)
        }
    }
    # Recent downloads, judged by what the file really is
    $downloads = [System.Collections.Generic.List[object]]::new()
    foreach ($x in ($loose | Where-Object { $_.CreationTime -ge $since })) {
        $rate = Get-DownloadVerdict -Path $x.FullName -Config $cfg
        $from = Get-DownloadSource $x.FullName; $bad = $rate.Severity -in 'High', 'Medium'
        $downloads.Add([pscustomobject]@{ Name = $x.Name; Path = $x.FullName; Time = $x.CreationTime; Tool = $rate.Tool; From = $from; Bad = $bad; Sha256 = $(if ($bad) { Get-FileHashSafe $x.FullName }) })
        if (-not $bad) { continue }
        if ($rate.Tool -and $rate.Severity -eq 'Medium' -and $rate.Tool -ne 'screenconnect') { continue }   # already listed under its tool
        $told[$x.FullName] = $true
        Add-Finding $rate.Severity 'Download' "$($x.Name): $($rate.Why)" "$($x.FullName); saved $($x.CreationTime.ToString('yyyy-MM-dd HH:mm'))$(if ($from) { "; from $from" })$(if ($rate.Signer) { "; signed by $($rate.Signer)" }); SHA256 $($downloads[-1].Sha256)" -Fix (New-FileFix $x.FullName -On:($rate.Severity -eq 'High'))
    }
    # New programs and scripts elsewhere: one line per folder so an installer doesn't flood the list
    $newest = @($files.NewPrograms | Sort-Object CreationTime -Descending | Select-Object -First 500)
    Read-FilesAhead @($newest | Where-Object { $_.Extension -in '.exe', '.msi', '.scr' } | ForEach-Object { $_.FullName }) -With Get-FileIdentity
    $newRows = @(foreach ($x in $newest) {
        $id = if ($x.Extension -in '.exe', '.msi', '.scr') { Get-FileIdentity $x.FullName }
        [pscustomobject]@{ Folder = $x.DirectoryName; Name = $x.Name; Created = $x.CreationTime; SizeKB = [Math]::Round($x.Length / 1KB); Signer = $(if ($id -and $id.Signer) { $id.Signer } else { '' }); Product = $(if ($id) { $id.Product }) }
    })
    Save-Csv 'recent-programs' $newRows
    $groups = @($newRows | Where-Object { -not $_.Signer -and -not $told[(Join-Path $_.Folder $_.Name)] } | Group-Object Folder)
    # Package managers create hundreds of these; past ten folders a list helps nobody
    if ($groups.Count -gt 10) { Add-Finding 'Info' 'New files' "New programs or scripts in $($groups.Count - 10) more folders" 'Listed in recent-programs.csv.' }
    foreach ($g in ($groups | Select-Object -First 10)) { Add-Finding 'Low' 'New files' "$($g.Count) new program$(if ($g.Count -ne 1) { 's' }) or script$(if ($g.Count -ne 1) { 's' }) without a signature in $($g.Name)" (($g.Group | Select-Object -First 8 | ForEach-Object { "$($_.Name) ($($_.Created.ToString('yyyy-MM-dd HH:mm')))" }) -join '; ') }
    foreach ($b in $files.BrowserData) { Add-Finding 'High' 'Snooping' "Browser password data outside the browser: $($b.FullName)" "Created $($b.CreationTime.ToString('yyyy-MM-dd HH:mm')). Typical of a copy made to steal saved logins." }
    foreach ($b in $files.BrowserProfiles) { Add-Finding 'Low' 'Snooping' "Whole browser profile in an unusual place: $b" 'Portable browsers and developer tools keep theirs like this. If nobody here knows it, it may be a copy made to steal saved logins.' }
}

# Programs that ran, even if they are deleted since. What this toolkit removed itself is no news.
$removed = @($earlier | Where-Object { $_.Tool -eq 'Cleanup' -and -not $_.DryRun } | ForEach-Object { $_.Targets } | ForEach-Object { if ($_ -like 'sc:*') { 'screenconnect' } else { $_ } })
$runs = @(Merge-ProgramRuns @($d['Ran']))
Save-Csv 'programs-run' ($runs | Sort-Object Time -Descending | Select-Object Time, Name, Path, @{ n = 'Users'; e = { $_.Users -join ', ' } }, Product, Company, @{ n = 'Sources'; e = { $_.Sources -join ', ' } })
$ran = @(Get-RunVerdicts -Runs $runs -Index $cfg.Index -Watchlist $wl -Present (@($found | ForEach-Object { $_.Key }) + $removed) -Trusted $wl.trustedTools -Since $since)
$helpers = @{}; if ($files) { foreach ($h in $hide) { $helpers[$h.Name] = $true } }; foreach ($x in $sent) { $helpers[$x.Name] = $true }
foreach ($x in $ran) { if ($x.Severity -and -not ($x.Source -eq 'Helper program run' -and $helpers[$x.Name])) { Add-Finding $x.Severity $x.Category $x.Title $x.Detail $x.Tool -Past } }

# Windows doesn't record who opened a file, so anything opened after the remote tool arrived is worth asking about
$opened = @($d['Opened'] | Where-Object { $_ })
Save-Csv 'recent-opened' $opened
$firstIn = @(@($scArrived) + @($others | Where-Object { -not $_.Trusted -and ($_.Running -or $_.Installed) } | ForEach-Object { $_.InstalledOn }) | Where-Object { $_ -and $_ -ge $since } | Sort-Object | Select-Object -First 1)
foreach ($o in ($opened | Where-Object { Test-PatternMatch -Text "$($_.Item) $($_.Target)" -Patterns @($wl.sensitiveFileNames) } | Select-Object -First 25)) {
    $afterwards = $firstIn -and $o.Opened -ge $firstIn[0]
    Add-Finding $(if ($afterwards) { 'Medium' } else { 'Low' }) 'Snooping' "Private-looking file opened $($o.Opened.ToString('yyyy-MM-dd HH:mm')) on $($o.User)'s account: $($o.Item)" "$($o.Target)$(if ($afterwards) { ' (after a remote tool arrived)' })" -Past
}
if ($opened) { Add-Finding 'Info' 'Snooping' "$($opened.Count) files and folders opened in the last $RecentDays days" 'Ask the customer about any they do not recognise (recent-opened.csv).' }

# ---------------------------------------------------------------------------
# 8. Browser (optional)
# ---------------------------------------------------------------------------
if ($IncludeBrowser) {
    $browser = @($d['Browser'] | Where-Object { $_ })
    Save-Csv 'browser' ($browser | Select-Object User, Browser, Profile, Kind, Name, Id, Added, From, Active, Path)
    foreach ($x in $browser) {
        if ($x.Kind -eq 'unreadable') { Add-Finding 'Low' 'Not checked' "Could not read the settings of $($x.Browser) ($($x.User)$(if ($x.Profile -and $x.Profile -ne 'Default') { ", $($x.Profile)" }))" "$($x.Name): $($x.Why)"; continue }
        $fix = Get-BrowserFix $x; $why = $x.Why
        if ($x.Kind -eq 'extension') {
            if ($x.Severity -ne 'High' -and $x.Severity -ne 'Medium' -and -not $x.What -and -not ($x.Added -and $x.Added -ge $since -and -not $x.Quiet)) { continue }
            $why = "$($x.Id)$(if ($x.Added) { "; added $($x.Added.ToString('yyyy-MM-dd HH:mm'))" })$(if ($x.From) { "; from $($x.From)" })$(if ($x.From -ne 'the store' -and $x.Path) { ": $($x.Path)" })$(if (-not $x.Active) { '; switched off' }). $(if ($why) { "$why " })$(if ($x.Severity -ne 'Info' -and -not $x.On) { "Remove it$(if (-not $fix) { " on the browser's extensions page" }) if the customer doesn't know it. " })$(if ($x.On) { 'If the browser is signed in, remove it on the other devices, too: it would come back from there.' })"
        }
        if ($x.Kind -eq 'fresh') { if ($fix) { Add-Finding 'Info' 'Last resort' (Get-BrowserTitle $x) 'Only when the wrong page still comes up after everything else is gone. The old profile is kept, and Undo brings it back.' -Fix $fix }; continue }
        Add-Finding $(if ($x.Severity) { $x.Severity } else { 'Low' }) 'Browser' (Get-BrowserTitle $x) $why -Fix $fix
    }
    foreach ($x in $d['Alerts']) { if ($x -and -not $x.Time) { Add-Finding 'Low' 'Not checked' "Could not read the history of $($x.Browser) ($($x.User))" "$($x.Site): $($x.Title)" } }
}

# ---------------------------------------------------------------------------
# 9. Reports
# ---------------------------------------------------------------------------
Write-ToolkitProgress 97 'Writing the reports'
if (-not $files) { $downloads = @() }
$order = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
$first = @{ 'Known attack' = -1; 'Device management' = 1; ScreenConnect = 0; 'Remote tool' = 1; 'Possible remote tool' = 1; Hiding = 2; 'Windows remote access' = 3; Download = 4; Adware = 5; Startup = 6; 'Last resort' = 99 }
$toolRows = $toolRows.ToArray()
foreach ($t in $toolRows) { $t | Add-Member Pick (Test-ToolPick -Tool $t -Vendor @($cfg.Signatures.vendors | Where-Object { $_.key -eq $t.Key })[0] -Managed $managed) }
$sorted = @($findings | Sort-Object { $order[$_.Severity] }, { if ($first.ContainsKey($_.Category)) { $first[$_.Category] } else { 9 } }, Category, Title)
# One tick box per fix, on the first line that names it. What belongs to a remote tool goes with that tool.
$owned = @{}
foreach ($t in ($found | Where-Object { $_.Removable -or $_.Key -eq 'screenconnect' })) {
    $ids = @(foreach ($x in $t.Services) { Get-FixId 'Service' $x.Name $x.PathName }) + @(foreach ($x in $t.Tasks) { Get-FixId 'Task' "$($x.TaskPath)$($x.TaskName)" $x.Actions }) + @(if ($t.Key -ne 'screenconnect') { foreach ($x in $t.Files) { Get-FixId 'File' $x } })
    foreach ($x in $ids) { $owned[$x] = $true }
}
foreach ($f in $sorted) { if ($f.Fix -and $owned[$f.Fix.Id]) { $f.Fix = $null } }
$seen = @{}; foreach ($f in $sorted) { if ($f.Fix) { if ($seen[$f.Fix.Id]) { if ($f.Fix.On) { $seen[$f.Fix.Id].On = $true }; $f.Fix = $null } else { $seen[$f.Fix.Id] = $f.Fix } } }
$sorted | Select-Object Severity, Category, Vendor, Title, Detail, @{ n = 'FixId'; e = { if ($_.Fix) { $_.Fix.Id } } }, @{ n = 'Fix'; e = { if ($_.Fix) { $_.Fix.Text } } } | Export-Csv -Path (Join-Path $out 'findings.csv') -NoTypeInformation -Encoding UTF8

# What happened, in order. The event log knows the minute a tool's service was added; its entry in the program list only the day.
$arrivals = @(foreach ($i in $scInstances) {
    if ($here[(Get-InstanceKey $i)]) { [pscustomobject]@{ Name = 'ScreenConnect'; Time = $here[(Get-InstanceKey $i)]; Bad = -not (Test-HostListed $i.CallbackHost $trustedHosts -Trusted); Adware = $false; To = [string]$i.CallbackHost } }
}) + @(foreach ($t in $others) {
    if (-not $t.InstalledOn -or -not ($t.Running -or $t.Installed)) { continue }
    $names = @($t.Services | ForEach-Object { $_.Name }); $day = $t.InstalledOn.Date
    $added = @($d['Events'] | Where-Object { $_.Id -eq 7045 -and $names -contains $_.Values[0] -and [Math]::Abs(($_.Time.Date - $day).TotalDays) -le 1 } | Sort-Object Time)[0]
    $key = $t.Key; [pscustomobject]@{ Name = $t.Name; Time = $(if ($added) { $added.Time } else { $t.InstalledOn }); Bad = [bool]@($toolRows | Where-Object { $_.Key -eq $key -and $_.Severity -eq 'High' }).Count; Adware = $t.Kind -eq 'adware'; To = [string]$t.Controller }
})
$ownServices = @($found | ForEach-Object { $_.Services } | ForEach-Object { $_.Name })
$timeline = @(
    foreach ($g in ($d['Events'] | Where-Object { $_ -and $_.Source -eq 'Log emptied' } | Group-Object { "$($_.User)|$($_.Time.ToString('yyyyMMddHHmm'))" })) { New-TimelineEntry -Time $g.Group[0].Time -Source 'Log emptied' -User $g.Group[0].User -Message (Format-Few ($g.Group | ForEach-Object { $_.Message }) 3) -Key }
    foreach ($e in $d['Events']) { if ($e -and $e.Source -ne 'Log emptied') { New-TimelineEntry -Time $e.Time -Source $e.Source -User $e.User -Message $e.Message -Key:($e.Id -eq 4720 -or ($e.Id -eq 7045 -and $ownServices -contains $e.Values[0])) } }
    foreach ($x in $sessions) {
        $kind = if ($x.Kind -eq 'File') { Get-HelperKind $x.Item $wl }
        New-TimelineEntry -Time $x.Start -Source $(if ($kind -and $x.How -match '^sent and ran') { 'Helper program run' } elseif ($x.Kind -eq 'File') { "$($x.Tool) file" } elseif ($x.Kind -eq 'Command') { "$($x.Tool) command" } else { "$($x.Tool) session" }) -User $x.Who -Message $x.How -Item $x.Item -Key:(-not $x.Own)
    }
    foreach ($x in $scripts) { if ($x.Visitor -and -not $x.Told) { New-TimelineEntry -Time $x.Time -Source 'ScreenConnect command' -User $x.Who -Message "ran a script: $($x.Headline)" -Item (($x.Path -split '\\')[-1]) -Key:(-not $x.Own) } elseif (-not $x.Visitor) { New-TimelineEntry -Time $x.Time -Source 'Script' -User $x.User -Message $x.Headline -Item 'PowerShell' -Key:($x.Severity -eq 'High') } }
    foreach ($x in $arrivals) { if ($x.Time -ge $since) { New-TimelineEntry -Time $x.Time -Source $(if ($x.Adware) { 'Adware arrived' } else { 'Remote tool arrived' }) -Message $x.Name -Key:$x.Bad } }
    foreach ($x in $downloads) { $user = if ($x.Path -match '^[A-Za-z]:\\Users\\([^\\]+)\\') { $Matches[1] } else { '' }; New-TimelineEntry -Time $x.Time -Source 'Download' -User $user -Message "$($x.Name)$(if ($x.From) { " from $($x.From)" })" -Item $x.Name -From (Get-SiteName $x.From) -Key:$x.Bad }
    if ($IncludeBrowser) { foreach ($x in $d['Alerts']) { if ($x -and $x.Time) { New-TimelineEntry -Time $x.Time -Source 'Fake virus alert' -User $x.User -Message "$($x.Title) ($($x.Site), in $($x.Browser))" -Item $x.Browser -From $x.Site -Key } } }
    foreach ($x in $d['Management']) { if ($x -and $x.Added) { New-TimelineEntry -Time $x.Added -Source 'Device management set up' -Message $x.Server -Key:($x.Severity -in 'High', 'Medium') } }
    foreach ($x in $d['Typed']) { if ($x -and $x.Time) { New-TimelineEntry -Time $x.Time -Source 'Typed command' -User $x.User -Message "$($x.Where): $($x.Command)" -Item $x.Where -Key:($x.Severity -eq 'High') } }
    foreach ($x in $d['Detections']) { New-TimelineEntry -Time $x.InitialDetectionTime -Source 'Defender found something' -Message ([string]$x.Resources) -Key }
    foreach ($x in $ran) { if ($x.Time -and -not @($sent | Where-Object { $_.Kind -and $_.Name -eq $x.Name }).Count) { New-TimelineEntry -Time $x.Time -Source $x.Source -User $x.User -Message $(if ($x.Tool -and $x.Tool -ne $x.Name) { "$($x.Tool) ($($x.Name))" } else { $x.Name }) -Item $x.Name -Key:$x.Key } }
    foreach ($x in $opened) { if (Test-PatternMatch -Text "$($x.Item) $($x.Target)" -Patterns @($wl.sensitiveFileNames)) { New-TimelineEntry -Time $x.Opened -Source 'Private file opened' -User $x.User -Message $x.Item } }
)
$timeline = @($timeline | Where-Object { $_.Time -ge $since -or $_.Source -eq 'Fake virus alert' } | Sort-Object Time)
Save-Csv 'timeline' ($timeline | Select-Object Time, Source, User, Message)
$story = @(Get-IncidentStory -Arrivals @($arrivals | Where-Object { $_.Bad -and $_.Time -ge $since }) -Timeline $timeline)

# Compared with the scan before. What happened stays on record, but is no new alarm once an earlier scan told it.
$parts = @($(if (-not $SkipFileSweep) { 'Files' }), $(if ($IncludeBrowser) { 'Browser' }) | Where-Object { $_ })
$compared = Compare-WithEarlierScan -Findings $sorted -Parts $parts -Days $RecentDays -Earlier (@($earlier | Where-Object { $_.Tool -eq 'Triage' } | Sort-Object { [datetime]$_.Time })[-1])
$told = @($sorted | Where-Object { $_.Told -and $_.Severity -in 'High', 'Medium' })
$high = @($sorted | Where-Object { $_.Severity -eq 'High' -and -not $_.Told }); $medium = @($sorted | Where-Object { $_.Severity -eq 'Medium' -and -not $_.Told })
$badSc = @($scInstances | Where-Object { -not (Test-HostListed $_.CallbackHost $trustedHosts -Trusted) })
$badTools = @($toolRows | Where-Object { $_.Severity -eq 'High' })
$askTools = @($toolRows | Where-Object { $_.Severity -eq 'Medium' -and $_.Key -notlike 'sc:*' -and -not ($_.Kind -eq 'adware' -and $_.Pick) }); $junk = @($toolRows | Where-Object { $_.Kind -eq 'adware' -and $_.Pick })
# Only these mean "someone could get in"; other Highs get the general wording
$someoneIn = [bool]($badSc -or $badTools -or @($high | Where-Object { $_.Category -in 'Hiding', 'Windows remote access', 'Known attack', 'Device management' }))
$code = if ($high) { 2 } elseif ($medium) { 1 } else { 0 }

$next = if ($badSc -or $badTools) { "Someone can get into this PC through $((@($badSc | ForEach-Object { 'ScreenConnect' }) + @($badTools | ForEach-Object { $_.Name }) | Select-Object -Unique) -join ', '). Check the ticked items: they will be removed.", 'DryRun' }
        elseif ($junk) { "Unwanted software: $(($junk | ForEach-Object { $_.Name }) -join ', '). Check the ticked items: they will be removed.$(if ($askTools) { " Ask the customer about $(($askTools | ForEach-Object { $_.Name }) -join ', ')." })", 'DryRun' }
        elseif ($askTools) { "Ask the customer about $(($askTools | ForEach-Object { $_.Name }) -join ', '). Tick what they do not know, then preview the removal.", '' }
        elseif (@($toolRows | Where-Object { $_.Key -like 'sc:*' })) { 'ScreenConnect is gone but left things behind.', 'DryRun' }
        elseif (@($sorted | Where-Object { $_.Fix -and $_.Fix.On })) { 'No remote tool to remove, but some settings need fixing. Check the ticked findings.', 'DryRun' }
        elseif ($high) { 'No remote tool to remove, but review the High findings. Tick what should be fixed.', '' }
        elseif ($medium) { 'Go through the findings with the customer. Tick what should be fixed.', '' }
        elseif ($told) { 'Nothing left to do on this PC. What happened earlier stays listed under Findings: make sure the customer has changed their passwords.', '' }
        else { 'Nothing to do. Keep the report on file.', '' }

if ($warn) { $next = @(((@($warn | Select-Object -Unique) + $next[0]) -join ' '), $next[1]) }

$abuse = New-AbuseReport -Clients @($badSc | ForEach-Object { $_ | Select-Object *, @{ n = 'Arrived'; e = { $here[(Get-InstanceKey $_)] } } }) -Others $badTools -Downloads @($downloads | Where-Object { $_.Bad }) -Sessions $sessions
if ($abuse) { $abuse | Set-Content -Path (Join-Path $out 'abuse-report.txt') -Encoding UTF8 }

$report = Join-Path $out 'report.html'
$pc = @(if ($computer) { "$($computer.Manufacturer) $($computer.Model)".Trim(); $computer.System; if ($computer.UserName) { "signed in: $($computer.UserName -replace '^.*\\')" } }) -join ', '
$took = Get-StepSeconds; foreach ($x in ($read.Seconds.GetEnumerator() | Where-Object { $_.Value -ge 0.5 } | Sort-Object Value -Descending)) { $took[[string]$labels[$x.Key]] = $x.Value }
Write-TriageLog "Seconds: $(($took.Keys | ForEach-Object { "$_ $($took[$_])" }) -join ', ')"
Write-ToolkitResult -Folder $out -Tool Triage -Seconds $took -ExitCode $code -Verdict @('Green', 'Amber', 'Red')[$code] -Instances $scInstances -TrustedHosts $trustedHosts -Tools $toolRows `
    -Sessions ($sessions | Select-Object -First 200) -Connections $connections -Findings $sorted -Timeline @($timeline | Select-Object -Last 300) -Story $story -Blockable $blockable -Since $compared -Days ([int][Math]::Floor(((Get-Date) - $since).TotalDays)) -Parts $parts -NextStep $next[0] -NextAction $next[1] -About $pc -SummaryPath $report
# The whole job on one page. The window writes it again when it is opened, with everything that was done since.
[void](Write-JobReport -Folder $out -Results @(Get-ToolkitResults -OutputRoot $OutputRoot) -ConfigDir (Join-Path $PSScriptRoot 'config'))
Update-ImprovementFile -OutputRoot $OutputRoot
Write-TriageLog "Done in $([int]$clock.Elapsed.TotalSeconds) s. High=$($high.Count) Medium=$($medium.Count). Report: $report" -Level OK
Write-Host "`n$(if ($someoneIn) { 'REMOTE ACCESS FOUND' } elseif ($high) { 'SERIOUS FINDINGS' } elseif ($medium) { 'REVIEW REQUIRED' } else { 'NO SIGNIFICANT SIGNS' })$(if ($compared) { "  ($($compared.Fresh) new, $($compared.Gone) gone since the last scan)" })"
Write-Host "$($next[0])`n"
foreach ($l in $story) { Write-Host "  $l" }
foreach ($f in ($high + $medium + $told)) { Write-Host "  [$($f.Severity)] $($f.Category): $($f.Title)" }
Write-Host "`nReport: $report"
Write-ToolkitProgress 100 'Finished'
exit $code
