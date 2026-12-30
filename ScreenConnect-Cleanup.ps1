#Requires -Version 5.1
<#
.SYNOPSIS
    Narrowly scoped removal of ScreenConnect / ConnectWise Control client
    instances, with evidence preservation and verification.

.DESCRIPTION
    Touches ScreenConnect ONLY, including rebranded clients and support sessions
    that run without a service. It does not interact with antivirus, other
    RMM products (RMM-Cleanup.ps1 does those), user accounts, firewall or network settings.

    Order of operations:
      0. Discover instances and decide targets (refuses ambiguous cases)
      1. Preserve evidence: IOCs, registry exports, file hashes, configs,
         ScreenConnect event-log entries, optional zip of install folders
      2. Contain: disable + stop the client service(s), then end remaining
         ScreenConnect processes (service first so it can't respawn them)
      3. Run the registered Windows Installer uninstall (msiexec /x)
      4. Delete orphaned ScreenConnect services left behind
      5. Remove ScreenConnect scheduled tasks, Run-key values, Startup shortcuts
      6. Unregister the client's Windows sign-in add-on (LSA package) if the
         uninstaller left it: only that entry, saved first, checked afterwards
      7. Remove remaining ScreenConnect folders
      8. Rescan and verify

    Every destructive step honours -WhatIf and asks for confirmation unless
    -Force is supplied.

.PARAMETER ClientId
    One or more client IDs (the hex in "ScreenConnect Client (xxxx)") to remove.
    For a support session without a client ID, its session ID.
    Required when the machine has more than one instance, unless -AllInstances.

.PARAMETER AllInstances
    Target every ScreenConnect instance found, except ones whose callback
    host is listed in config\ioc-watchlist.json trustedTenantHosts
    (add -IncludeTrusted to remove those too).

.PARAMETER VerifyOnly
    Make no changes; rescan and report whether any ScreenConnect remains.
    With -ClientId, only whether those clients are gone.
    Run this after the offline reboot.

.PARAMETER SkipEvidenceArchive
    Don't zip the install folders (hashes and configs are still kept).

.PARAMETER NoRestorePoint
    Don't have Windows save a restore point before the first change.

.EXAMPLE
    .\ScreenConnect-Cleanup.ps1 -WhatIf               # dry run
    .\ScreenConnect-Cleanup.ps1                       # single instance, prompts per step
    .\ScreenConnect-Cleanup.ps1 -ClientId 1a2b3c4d5e6f7a8b -Force
    .\ScreenConnect-Cleanup.ps1 -VerifyOnly           # after offline reboot
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string[]]$ClientId,
    [switch]$AllInstances,
    [switch]$IncludeTrusted,
    [switch]$VerifyOnly,
    [switch]$SkipEvidenceArchive,
    [switch]$NoRestorePoint,
    [switch]$Force,
    [string]$OutputRoot = 'C:\Users\Public\RMM-Triage',
    [string]$ProgressFile = ''
)

$ErrorActionPreference = 'Continue'
foreach ($m in 'Common', 'Tools', 'Traces', 'Removal') { Import-Module (Join-Path $PSScriptRoot "lib\RMMToolkit.$m.psm1") -Force -DisableNameChecking }

# -WhatIf = dry run. We take it over ourselves so evidence/report files are
# still written during a dry run; only the destructive steps are skipped.
$DryRun = [bool]$WhatIfPreference
$WhatIfPreference = $false

$label = if ($VerifyOnly) { 'sc-verify' } else { 'sc-cleanup' }
$out   = Initialize-TriageOutput -Root $OutputRoot -Label $label -ProgressFile $ProgressFile
$evid  = Join-Path $out 'evidence'
Initialize-Removal -DryRun ($DryRun -or $VerifyOnly) -Force ([bool]$Force) -EvidenceFolder $evid
try { $cfg = Import-ToolkitConfig -ConfigDir (Join-Path $PSScriptRoot 'config') }
catch { Write-TriageLog "Config error: $($_.Exception.Message) Fix the config files. Nothing was changed." -Level ERROR; exit 13 }

# Split on commas too: powershell.exe -File passes "-ClientId a,b" as one string
$ClientId = @($ClientId | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.ToLower().Trim('(',')',' ') } | Where-Object { $_ })
# A rebranded client's folders are only recognisable by its ID, also after the client itself is gone
$script:KnownIds = $ClientId
if ($VerifyOnly -and -not $ClientId) {
    $script:KnownIds = @(Get-ToolkitResults -OutputRoot $OutputRoot | Where-Object { $_.Tool -eq 'Cleanup' -and -not $_.DryRun } | ForEach-Object { Get-Prop $_ 'Targets' } | Where-Object { $_ -match '^sc:[0-9a-f\-]+$' } | ForEach-Object { $_.Substring(3) } | Select-Object -Unique)
}

function Get-ScreenConnectState {
    # Everything ScreenConnect-related on the box, as one object (read-only).
    # Throws when Windows can't list services or programs: an empty list must never read as "clean".
    $ErrorActionPreference = 'Stop'
    $svc   = @(Get-ServiceInventory)
    $all   = @(Get-ProcessInventory)
    $inst  = @(Get-ScreenConnectInstances -Services $svc -Processes $all)
    # Rebranded clients don't say ScreenConnect anywhere, so their client ID and folder count as well
    $ids   = @(@($inst | ForEach-Object { $_.ClientId }) + $script:KnownIds | Where-Object { $_ } | Select-Object -Unique)
    $homes = @($inst | ForEach-Object { $_.InstallFolder } | Where-Object { $_ -and (Test-ScreenConnectFolderName $_ $ids) })
    $mine  = { param($text) $text -match 'ScreenConnect' -or ($ids -and (Test-InScope $text $ids)) }
    $procs = @($all | Where-Object { $p = $_; $p.Name -match '^ScreenConnect\.' -or (& $mine $p.ExecutablePath) -or @($homes | Where-Object { $p.ExecutablePath -like "$([Management.Automation.WildcardPattern]::Escape($_))\*" }).Count })
    $unin  = @(Get-UninstallEntries | Where-Object { $_.Publisher -match 'ScreenConnect Software' -or (& $mine $_.DisplayName) })
    $msi   = @(Get-MsiProductRegistrations | Where-Object { & $mine $_.ProductName })
    $tasks = @(Get-ScheduledTaskInventory | Where-Object { & $mine "$($_.TaskName) $($_.Actions)" })
    $run   = @(Get-RunKeyEntries | Where-Object { & $mine "$($_.Name) $($_.Command)" })
    $start = @(Get-StartupFolderEntries | Where-Object { & $mine "$($_.Name) $($_.Target)" })
    $dirs  = @(Get-ScreenConnectFolders -ClientIds $ids) + @($homes | Where-Object { [IO.Directory]::Exists($_) }) | Select-Object -Unique
    $sysDlls = @(foreach ($d in "$env:SystemRoot\System32", "$env:SystemRoot\SysWOW64") { Get-ChildItem -LiteralPath $d -Filter 'ScreenConnect*' -Force -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName })
    $lsa   = Get-LsaAuthenticationPackages
    $lsaSc = @(@($lsa.AuthenticationPackages) + @($lsa.SecurityPackages) + @($lsa.NotificationPackages) | Where-Object { & $mine $_ })
    $orph  = @($svc | Where-Object { $_.Name -match '^ScreenConnect' -and -not ($inst | Where-Object ServiceName -eq $_.Name) })
    # A PC that runs its own ScreenConnect server is somebody's support system, not a victim's client: hands off all of it
    $server = @($orph | Where-Object { Test-ScreenConnectServerService $_.Name })
    if ($server) {
        $homes = @(Get-ScreenConnectServerFolders $server | Select-Object -Unique)
        $inside = { param($path) [bool]@($homes | Where-Object { "$path\".StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) }).Count }
        $orph  = @($orph | Where-Object { $server -notcontains $_ }); $procs = @($procs | Where-Object { -not (& $inside $_.ExecutablePath) })
        $dirs  = @($dirs | Where-Object { -not (& $inside $_) }); $unin = @($unin | Where-Object { $_.DisplayName -notmatch '^ScreenConnect$|Server' }); $msi = @($msi | Where-Object { $_.ProductName -notmatch '^ScreenConnect$|Server' })
    }
    [pscustomobject][ordered]@{
        Server = @($server | ForEach-Object { $_.Name }); Instances = $inst; OtherServices = $orph; Processes = $procs; Uninstall = $unin; Msi = $msi
        Tasks = $tasks; RunKeys = $run; Startup = $start; Folders = @($dirs); SystemDlls = $sysDlls; Lsa = $lsa; LsaScreenConnect = $lsaSc
    }
}

function Get-ScreenConnectTraces {
    # What Windows still remembers about the clients in -Ids. -Shared: also things that carry the name but no client ID (only when no client stays).
    param([string[]]$Ids = @(), [string[]]$Folders = @(), [bool]$Shared = $false, [bool]$HasServer = $false)
    $c = Invoke-ParallelCollect -Work (Get-TraceWork) -Modules @('Common', 'Tools', 'Traces' | ForEach-Object { Join-Path $PSScriptRoot "lib\RMMToolkit.$_.psm1" })
    foreach ($k in $c.Errors.Keys) { Write-TriageLog "Could not read $($k): $($c.Errors[$k])" -Level WARN }
    $all = @($c.Data.Values | ForEach-Object { $_ } | Where-Object { $_ })
    $found = @(Select-Traces -Traces $all -Owns { param($t) Test-ScreenConnectTrace -Trace $t -Ids $Ids -Folders $Folders -Shared ($Shared -and -not $HasServer) })
    $found
    # The sign-in add-on's own file, when it was copied into the Windows folder
    foreach ($f in ($found | Where-Object { $_.Kind -eq 'Sign-in add-on' -and $_.Path -match '\\Windows\\Sys(tem32|WOW64)\\ScreenConnect[^\\]*$' } | ForEach-Object { $_.Path } | Select-Object -Unique)) { if ([IO.File]::Exists($f)) { New-Trace 'System file' ([IO.Path]::GetFileName($f)) $f } }
}

$isAdmin = Test-IsAdmin
Write-TriageLog "ScreenConnect-Cleanup | Host $env:COMPUTERNAME | User $env:USERDOMAIN\$env:USERNAME | Admin=$isAdmin | VerifyOnly=$VerifyOnly | DryRun=$DryRun"
if (-not $isAdmin -and -not $VerifyOnly) {
    Write-TriageLog 'Must be run as Administrator. Nothing was changed.' -Level ERROR
    exit 10
}

# Users who aren't signed in: a removal opens their registry, everything else works on a copy. The finally at the end closes it again.
try {
if ($isAdmin) {
    $hives = Mount-UserHives -Original:(-not ($DryRun -or $VerifyOnly))
    if ($hives.Loaded) { Write-TriageLog "Also handling users who aren't signed in: $($hives.Loaded -join ', ')" }
    if ($hives.Failed) { Write-TriageLog "Settings of these users could not be read: $($hives.Failed -join ', '). Sign in as them and scan again." -Level WARN }
}

# ---------------------------------------------------------------------------
# 0. Discover + decide targets
# ---------------------------------------------------------------------------
Write-ToolkitProgress 5 'Looking for ScreenConnect'
try { $before = Get-ScreenConnectState }
catch { Write-TriageLog "Windows could not list what is on this PC: $($_.Exception.Message) Nothing was changed. Reboot and try again." -Level ERROR; exit 15 }
$before | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $evid 'state-before.json') -Encoding UTF8

if ($before.Server) { Write-TriageLog "This PC runs a ScreenConnect SERVER ($($before.Server -join ', ')). The server is left alone; only clients are handled." -Level WARN }
foreach ($i in $before.Instances) {
    Write-TriageLog ("Instance: id={0} host={1} port={2} session={3} e={4} svc='{5}' [{6}]" -f $i.ClientId, $i.CallbackHost, $i.CallbackPort, $i.SessionId, $i.SessionType, $i.ServiceName, $i.State) -Level HIGH
}

$trustedHosts = @($cfg.Watchlist.trustedTenantHosts)

if ($VerifyOnly) {
    # Trusted (own MSP) instances are expected to stay; -IncludeTrusted verifies they are gone too
    # With -ClientId only those are expected to be gone: the technician left the others on purpose
    $kept = if ($ClientId) { @($before.Instances | Where-Object { $ClientId -notcontains (Get-InstanceKey $_) }) } elseif ($IncludeTrusted) { @() } else { @($before.Instances | Where-Object { Test-HostListed $_.CallbackHost $trustedHosts -Trusted }) }
    $rem = @(Write-VerificationReport $before 'Verification' $kept -Targets $ClientId)
    $gone = @($script:KnownIds | Where-Object { $_ -notin @($kept | ForEach-Object { $_.ClientId }) })
    $rem += @(foreach ($t in (Get-ScreenConnectTraces -Ids $gone -Shared (-not $kept) -HasServer ([bool]$before.Server))) { $l = Format-Trace $t; Write-TriageLog "REMAINING: $l" -Level WARN; $l })
    $text = @("SCREENCONNECT VERIFICATION - $env:COMPUTERNAME - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')",
              "Result: $(if ($rem.Count) { 'FAIL - items remain' } else { 'PASS - nothing remains' })", '') + @($rem | ForEach-Object { "  $_" })
    $text | Set-Content (Join-Path $out 'verification.txt') -Encoding UTF8
    $next = if ($rem.Count) { 'Items remain: run the removal again while offline, reboot, then verify.', 'Cleanup' } else { 'Clean: ScreenConnect is gone. Scan once more, then reconnect the network.', 'Triage' }
    Write-ToolkitResult -Folder $out -Tool Verify -ExitCode ([int][bool]$rem.Count) -Verdict $(if ($rem.Count) { 'Red' } else { 'Green' }) `
        -Instances $before.Instances -TrustedHosts $trustedHosts -Findings @($rem | ForEach-Object { [pscustomobject]@{ Severity = 'High'; Category = 'Remaining'; Title = $_ } }) `
        -Targets $(if ($ClientId) { @($ClientId | ForEach-Object { "sc:$_" }) } else { 'sc:*' }) -NextStep $next[0] -NextAction $next[1] -SummaryPath (Join-Path $out 'verification.txt')
    Update-ImprovementFile -OutputRoot $OutputRoot
    if ($rem.Count) { exit 1 } else { exit 0 }
}

$targets = @()
if ($ClientId) {
    $targets  = @($before.Instances | Where-Object { $ClientId -contains (Get-InstanceKey $_) })
    $known    = @($before.Instances | ForEach-Object { Get-InstanceKey $_ })
    $missing  = @($ClientId | Where-Object { $known -notcontains $_ })
    foreach ($m in $missing) { Write-TriageLog "Client ID $m has no running service; will still clean its leftovers (folders, entries)." -Level WARN }
} elseif ($AllInstances) {
    $targets = @($before.Instances | Where-Object { $IncludeTrusted -or -not (Test-HostListed $_.CallbackHost $trustedHosts -Trusted) })
    $ClientId = @($targets | ForEach-Object { Get-InstanceKey $_ } | Where-Object { $_ })
} else {
    if ($before.Instances.Count -gt 1) {
        Write-TriageLog 'More than one ScreenConnect instance found. Re-run with -ClientId <id> (preferred) or -AllInstances. Nothing was changed.' -Level ERROR
        exit 11
    }
    $targets  = @($before.Instances)
    $ClientId = @($targets | ForEach-Object { Get-InstanceKey $_ } | Where-Object { $_ })
}

# Never touch a trusted (your own MSP) instance unless explicitly asked
if (-not $IncludeTrusted) {
    $trustedTargets = @($targets | Where-Object { Test-HostListed $_.CallbackHost $trustedHosts -Trusted })
    foreach ($t in $trustedTargets) { Write-TriageLog "Skipping $($t.ClientId): callback host $($t.CallbackHost) is on the trusted list (use -IncludeTrusted to override)." -Level WARN }
    $targets  = @($targets | Where-Object { $trustedTargets -notcontains $_ })
    if (-not $PSBoundParameters.ContainsKey('ClientId') -or $trustedTargets) { $ClientId = @($targets | ForEach-Object { Get-InstanceKey $_ } | Where-Object { $_ }) }
}
$survivors = @($before.Instances | Where-Object { $targets -notcontains $_ })
if ($survivors -and -not $ClientId) {
    Write-TriageLog 'No instance is in scope and other ScreenConnect instances exist; refusing to clean unscoped remnants. Nothing was changed.' -Level ERROR
    exit 12
}

$script:KnownIds = $ClientId

# What this run covers, for the window: each client it may touch, or everything when no other client stays
$covers = @($ClientId | ForEach-Object { "sc:$_" }) + @(if (-not $survivors) { 'sc:*' })
# When no client stays, what earlier ones left behind goes as well. The check afterwards asks for that, too.
if ($ClientId -and -not $survivors) {
    $dead = @(@($before.Folders) + @($before.Uninstall | ForEach-Object { $_.DisplayName }) + @($before.Msi | ForEach-Object { $_.ProductName }) + @($before.OtherServices | ForEach-Object { $_.Name }) + @($before.LsaScreenConnect) |
        ForEach-Object { Get-ScreenConnectId $_ } | Where-Object { $_ -and $ClientId -notcontains $_ } | Select-Object -Unique)
    if ($dead) { Write-TriageLog "Also cleaning what earlier clients left behind: $($dead -join ', ')"; $ClientId = @($ClientId) + $dead; $script:KnownIds = $ClientId }
}
$scope = if ($ClientId) { $ClientId -join ', ' } else { 'ALL ScreenConnect remnants (no service found)' }
Write-TriageLog "Target scope: $scope" -Level ACTION
$scTraces = @(Get-ScreenConnectTraces -Ids $ClientId -Folders @($targets | ForEach-Object { $_.InstallFolder } | Where-Object { $_ -and (Test-ScreenConnectFolderName $_ $ClientId) }) -Shared (-not $survivors) -HasServer ([bool]$before.Server))
if (-not $targets -and -not $scTraces -and -not $before.Folders -and -not $before.Uninstall -and -not $before.Msi -and -not $before.OtherServices -and
    -not $before.Tasks -and -not $before.RunKeys -and -not $before.Startup -and -not $before.SystemDlls -and -not $before.LsaScreenConnect) {
    Write-TriageLog 'Nothing to remove.' -Level OK
    Write-ToolkitResult -Folder $out -Tool Cleanup -ExitCode 0 -Verdict Green -DryRun $DryRun -Targets $covers -Instances $before.Instances -TrustedHosts $trustedHosts `
        -NextStep 'No ScreenConnect left to remove. Reboot, then verify.' -NextAction Verify
    exit 0
}

# Items in scope (helpers filter leftovers by client ID when IDs are known)
$targetFolders = @($targets | ForEach-Object { $_.InstallFolder } | Where-Object { $_ -and (Test-ScreenConnectFolderName $_ $ClientId) })
$inScopeFolders = @($before.Folders | Where-Object { (Test-InScope $_ $ClientId) -or $targetFolders -contains $_ })
# Shared, non-instance folders (e.g. ProgramData\ScreenConnect) only when no other instance survives
if (-not $survivors) { $inScopeFolders += @($before.Folders | Where-Object { $_ -notmatch '\([0-9a-fA-F]{8,}\)$' }) }
$inScopeFolders = @($inScopeFolders | Select-Object -Unique)

# ---------------------------------------------------------------------------
# 1. Evidence
# ---------------------------------------------------------------------------
Write-ToolkitProgress 20 'Saving evidence'
$targets | Select-Object ClientId, CallbackHost, CallbackPort, SessionId, SessionType, ClientType, ServiceName, InstallFolder, ImagePath, @{n='CustomProps';e={ @($_.CustomProps) -join ' | ' }} |
    Export-Csv (Join-Path $evid 'ioc.csv') -NoTypeInformation -Encoding UTF8
$lsaBackup = Save-RegistryEvidence @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa')
$regExports = @($targets | Where-Object { $_.ServiceName } | ForEach-Object { "HKLM\SYSTEM\CurrentControlSet\Services\$($_.ServiceName)" }) +
              @($before.OtherServices | ForEach-Object { "HKLM\SYSTEM\CurrentControlSet\Services\$($_.Name)" }) +
              @($before.Uninstall | Where-Object { Test-InScope $_.DisplayName $ClientId } | ForEach-Object { $_.RegistryPath })
[void](Save-RegistryEvidence $regExports)
Save-TraceEvidence $scTraces
try {
    $prov = @(Get-WinEvent -ListProvider 'ScreenConnect*' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
    if ($prov) {
        Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = $prov } -MaxEvents 5000 -ErrorAction Stop |
            Select-Object TimeCreated, ProviderName, Id, @{n='Message';e={ $_.Message -replace '\s+',' ' }} |
            Export-Csv (Join-Path $evid 'screenconnect-events.csv') -NoTypeInformation -Encoding UTF8
        Add-Action 'Evidence' 'ScreenConnect event-log entries' 'OK'
    }
} catch { Add-Action 'Evidence' 'ScreenConnect event-log entries' "skipped ($($_.Exception.Message))" }
Save-FolderEvidence -Folders $inScopeFolders -SkipArchive:$SkipEvidenceArchive
# What visitors ran lies in folders that go
$left = @(Select-ScriptRuns -Scripts @(Get-LeftScripts))
if ($left) { ConvertTo-ScriptText $left | Set-Content (Join-Path $evid 'commands.txt') -Encoding UTF8; Add-Action 'Evidence' "$($left.Count) script(s) that visitors ran" 'OK' }

# ---------------------------------------------------------------------------
# 2. Contain: disable + stop service, then end processes
# ---------------------------------------------------------------------------
if (-not $NoRestorePoint) { Write-ToolkitProgress 32 'Saving a restore point'; Save-RestorePoint }
Write-ToolkitProgress 40 'Stopping ScreenConnect'
Stop-ToolServices @($targets | ForEach-Object { $_.ServiceName })
if (-not $DryRun) { Start-Sleep -Seconds 2 }
# Its tasks go before its programs end, so that none starts them again
foreach ($t in $before.Tasks)   { if (-not $survivors -or (Test-InScope "$($t.TaskName) $($t.Actions)" $ClientId)) { Remove-ToolTask $t } }
$pids = @($targets | Where-Object { -not $_.ServiceName } | ForEach-Object { [int]$_.ProcessId })
$procNow = if ($DryRun) { $before.Processes } else { (Get-ScreenConnectState).Processes }
foreach ($p in $procNow) {
    $own = $pids -contains [int]$p.ProcessId -or
           ((-not $p.ExecutablePath) -and -not $survivors) -or
           (@($targetFolders | Where-Object { ([string]$p.ExecutablePath).StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) -or
           (-not $survivors -and (Test-InScope $p.ExecutablePath $ClientId)) -or
           (-not $survivors -and $p.Name -match '^ScreenConnect\.')
    if ($own) { Stop-ToolProcess -Id $p.ProcessId -Name $p.Name -Path $p.ExecutablePath }
}

# ---------------------------------------------------------------------------
# 3. Registered uninstaller (Windows Installer only - never arbitrary strings)
# ---------------------------------------------------------------------------
Write-ToolkitProgress 55 'Uninstalling'
$productCodes = [ordered]@{}
foreach ($u in $before.Uninstall) {
    if (-not (Test-InScope $u.DisplayName $ClientId)) { continue }
    $code = $null
    if ($u.UninstallString -match 'msiexec(\.exe)?.*?(\{[0-9A-Fa-f\-]{36}\})') { $code = $Matches[2] }
    elseif ($u.KeyName -match '^\{[0-9A-Fa-f\-]{36}\}$') { $code = $u.KeyName }
    if ($code) { $productCodes[$code.ToUpper()] = $u.DisplayName }
    else { Add-Action 'Uninstall' $u.DisplayName "not run: no Windows Installer product code (uninstall command: $($u.UninstallString)). Its service and files are removed directly instead." }
}
# Fallback: Installer registry (catches entries hidden/removed from the Uninstall key)
foreach ($m in $before.Msi) { if ((Test-InScope $m.ProductName $ClientId) -and $m.ProductCode) { $productCodes[$m.ProductCode.ToUpper()] = $m.ProductName } }
foreach ($code in @($productCodes.Keys)) { Uninstall-MsiProduct -ProductCode $code -Name $productCodes[$code] }

# ---------------------------------------------------------------------------
# 4. Orphaned services
# ---------------------------------------------------------------------------
Write-ToolkitProgress 70 'Removing leftovers'
# Targeted services by exact name (catches renamed ones) plus any ScreenConnect* service in scope
$svcNames = @($targets | ForEach-Object { $_.ServiceName }) + @($before.OtherServices | Where-Object { Test-InScope $_.Name $ClientId } | ForEach-Object { $_.Name }) | Where-Object { $_ } | Select-Object -Unique
foreach ($n in $svcNames) { Remove-ToolService $n }

# ---------------------------------------------------------------------------
# 5. Run keys / Startup shortcuts
# ---------------------------------------------------------------------------
foreach ($r in $before.RunKeys) { if (-not $survivors -or (Test-InScope $r.Command $ClientId)) { Remove-ToolRunValue $r } }
foreach ($s in $before.Startup) { if (-not $survivors -or (Test-InScope $s.Target $ClientId)) { Move-ToEvidence -Path (Join-Path $s.Location $s.Name) -Step 'Startup' } }

# Firewall rules, link handler (sc-<id>:), sign-in add-on, Safe Mode start, event-log source...
Remove-ToolTraces -Traces $scTraces

# ---------------------------------------------------------------------------
# 6. Windows sign-in add-on (LSA packages)
# ---------------------------------------------------------------------------
$lsaKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$lsaNow = Get-LsaAuthenticationPackages; $lsaLeft = $false
foreach ($valueName in 'Authentication Packages', 'Security Packages', 'Notification Packages') {
    $current = @(@(Get-Prop $lsaNow ($valueName -replace ' ')) | Where-Object { $_ })
    Write-TriageLog "$($valueName): $($current -join ', ')"
    $go = @(Select-ScreenConnectLsaEntries -Entries $current -ClientIds $ClientId -Survivors $survivors)
    $newList = @($current | Where-Object { $go -notcontains $_ })
    $stays = @($newList | Where-Object { $before.LsaScreenConnect -contains $_ })
    foreach ($x in $stays) { Write-TriageLog "KEPT (client not targeted): $x" }
    if ($stays) { $lsaLeft = $true }
    if (-not $go) { continue }
    $gone = $false
    # Without msv1_0 nobody could sign in with a password any more
    if ($valueName -eq 'Authentication Packages' -and $newList -notcontains 'msv1_0') { Add-Action 'LSA' $valueName 'FAILED safety check: msv1_0 would not remain. NOT changed.' }
    elseif (-not $lsaBackup -or -not (Test-Path -LiteralPath $lsaBackup)) { Add-Action 'LSA' $valueName 'FAILED safety check: the registry key could not be saved first. NOT changed.' }
    elseif (Approve-Step ($go -join ', ') 'Unregister the Windows sign-in add-on') {
        try {
            Set-ItemProperty -Path $lsaKey -Name $valueName -Value ([string[]]$newList) -Type MultiString -ErrorAction Stop
            # Protection software may put it back at once
            $gone = "$(@(Get-Prop (Get-LsaAuthenticationPackages) ($valueName -replace ' ')) -join '|')" -eq ($newList -join '|')
            Add-Action 'LSA' $valueName $(if ($gone) { "Removed $($go -join ', ') (saved in $(Split-Path -Leaf $lsaBackup)). Now: $($newList -join ', ')" } else { 'FAILED: Windows still shows the old list. A protection program may be guarding it.' })
        } catch { Add-Action 'LSA' $valueName "FAILED: $($_.Exception.Message)" }
    } elseif ($DryRun) { $gone = $true }
    if (-not $gone) { $lsaLeft = $true }
}

# ---------------------------------------------------------------------------
# 7. Folders (+ System32 copies of the auth package once unregistered)
# ---------------------------------------------------------------------------
$roots = @(${env:ProgramFiles}, ${env:ProgramFiles(x86)}, $env:ProgramData, "$env:SystemRoot\System32\config\systemprofile", "$env:SystemRoot\SysWOW64\config\systemprofile", "$env:SystemRoot\Temp", "$env:SystemRoot\SystemTemp") + @(Get-UserProfileFolders) | Where-Object { $_ }
foreach ($f in $inScopeFolders) { Remove-ToolFolder -Path $f -Allowed (Test-ScreenConnectFolderRemovable -Path $f -AllowedRoots $roots -ClientIds $ClientId) }
foreach ($code in @(if (-not $DryRun) { $productCodes.Keys })) { Remove-MsiRegistration -ProductCode $code -Name $productCodes[$code] }
# A one-off client started straight from Downloads or the Desktop: the program file itself
foreach ($t in $targets) { if (-not $t.ServiceName -and $t.Executable -and $targetFolders -notcontains $t.InstallFolder -and (Test-UserWritablePath $t.Executable)) { Move-ToEvidence -Path $t.Executable } }
foreach ($dll in $before.SystemDlls) {
    if ($lsaLeft) { Add-Action 'SystemDll' $dll 'kept - Windows still loads it at sign-in'; continue }
    if ($survivors) { Add-Action 'SystemDll' $dll 'kept - another ScreenConnect instance remains'; continue }
    Move-ToEvidence -Path $dll -Step 'SystemDll'
}

# ---------------------------------------------------------------------------
# 8. Verify
# ---------------------------------------------------------------------------
Write-ToolkitProgress 90 'Checking the result'
$actions = @(Get-RemovalActions)
$unread = ''
$after = if ($DryRun) { $before } else { try { Get-ScreenConnectState } catch { $unread = $_.Exception.Message; $before } }
$after | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $evid 'state-after.json') -Encoding UTF8
$blocking = @(if (-not $DryRun) { Write-VerificationReport $after 'Post-cleanup verification' $survivors -Targets $ClientId })
if (-not $DryRun) { $blocking += @($scTraces | Where-Object { Test-TracePresent $_ } | ForEach-Object { $l = Format-Trace $_; Write-TriageLog "REMAINING: $l" -Level WARN; $l }) }
$waiting = @($blocking | Where-Object { Test-WaitsForRestart $_ })      # in use now, deleted while Windows starts
$blocking = @($blocking | Where-Object { $waiting -notcontains $_ })
if ($unread) { $blocking = @("Could not check the result: $unread") }

$actions | Export-Csv (Join-Path $out 'actions.csv') -NoTypeInformation -Encoding UTF8
$sum = New-Object System.Text.StringBuilder
[void]$sum.AppendLine('SCREENCONNECT CLEANUP - SUMMARY')
[void]$sum.AppendLine('===============================')
[void]$sum.AppendLine("Computer name : $env:COMPUTERNAME")
[void]$sum.AppendLine("Technician    : $env:USERDOMAIN\$env:USERNAME")
[void]$sum.AppendLine("Date/time     : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')")
[void]$sum.AppendLine("Dry run       : $DryRun")
foreach ($t in $targets) {
    [void]$sum.AppendLine('')
    [void]$sum.AppendLine("Client ID         : $($t.ClientId)")
    [void]$sum.AppendLine("Callback hostname : $($t.CallbackHost)")
    [void]$sum.AppendLine("Callback port     : $($t.CallbackPort)")
    [void]$sum.AppendLine("Instance/session  : $($t.SessionId)")
    [void]$sum.AppendLine("Session type      : $($t.SessionType)")
    [void]$sum.AppendLine("Install location  : $($t.InstallFolder)")
    [void]$sum.AppendLine("Service           : $($t.ServiceName)")
}
if ($survivors) { [void]$sum.AppendLine("`r`nLeft in place (not targeted): " + (($survivors | ForEach-Object { "$($_.ClientId) -> $($_.CallbackHost)" }) -join '; ')) }
[void]$sum.AppendLine('')
[void]$sum.AppendLine($(if ($DryRun) { 'Preview, nothing was changed. Would do:' } else { 'Removal actions taken:' }))
foreach ($a in $actions) { [void]$sum.AppendLine("  [$($a.Step)] $($a.Target) - $($a.Result)") }
[void]$sum.AppendLine('')
if (-not $DryRun) { [void]$sum.AppendLine("Verification: $(if ($blocking.Count) { 'ITEMS REMAIN' } else { 'PASS' })") }
foreach ($r in $blocking) { [void]$sum.AppendLine("  $r") }
foreach ($r in $waiting) { [void]$sum.AppendLine("  $r (in use now, goes at the restart)") }
[void]$sum.AppendLine('')
[void]$sum.AppendLine('Next steps:')
[void]$sum.AppendLine('  1. Keep the machine OFF the network and reboot.')
[void]$sum.AppendLine('  2. Run: .\ScreenConnect-Cleanup.ps1 -VerifyOnly   (and .\RMM-Triage.ps1 for a full rescan)')
[void]$sum.AppendLine('  - Remove any HideUL files reported by RMM-Triage after evidence is kept.')
[void]$sum.AppendLine('  - Customer: rotate email password first (from a clean device), then banking; enable MFA.')
$sum.ToString() | Set-Content (Join-Path $out 'cleanup-summary.txt') -Encoding UTF8

Write-Host ''
Write-Host $sum.ToString()
$next = if ($DryRun) { "Preview ready: $(@($actions | Where-Object { $_.Step -eq 'Preview' }).Count) steps for ScreenConnect. Disconnect the network, then remove.", 'Cleanup' }
        elseif ($blocking.Count) { "Not removed: $(Format-Few $blocking). Restart while still offline, then verify.", 'Verify' }
        elseif ($waiting.Count) { "Removed. $($waiting.Count) item$(if ($waiting.Count -ne 1) { 's' }) in use will be deleted while Windows restarts. Reboot while still offline, then verify.", 'Verify' }
        else { 'Removed. Reboot while still offline, then verify.', 'Verify' }
$verdict = if ($DryRun) { 'Amber' } elseif ($blocking.Count) { 'Red' } elseif ($waiting.Count) { 'Amber' } else { 'Green' }
$rows = if ($DryRun) { @($actions | Where-Object { $_.Step -eq 'Preview' } | ForEach-Object { [pscustomobject]@{ Severity = 'Info'; Category = 'Will do'; Title = "$($_.Result): $($_.Target)" } }) + @($actions | Where-Object { $_.Result -match '^(not run|left alone)|NOT changed' } | ForEach-Object { [pscustomobject]@{ Severity = 'Low'; Category = 'Note'; Title = "$($_.Target): $($_.Result)" } }) }
        else { @($blocking | ForEach-Object { [pscustomobject]@{ Severity = 'High'; Category = 'Remaining'; Title = $_ } }) + @($waiting | ForEach-Object { [pscustomobject]@{ Severity = 'Low'; Category = 'At restart'; Title = $_ } }) + @($actions | Where-Object { $_.Step -ne 'Evidence' } | ForEach-Object { [pscustomobject]@{ Severity = $(if ($_.Result -match 'FAILED') { 'Medium' } else { 'Info' }); Category = 'Done'; Title = "$($_.Target): $($_.Result)" } }) }
Write-ToolkitResult -Folder $out -Tool Cleanup -ExitCode ([int][bool]$blocking.Count) -Verdict $verdict -DryRun $DryRun -Targets $covers `
    -Instances $targets -TrustedHosts $trustedHosts -Findings $rows -NextStep $next[0] -NextAction $next[1] -SummaryPath (Join-Path $out 'cleanup-summary.txt')
Write-ToolkitProgress 100 'Finished'
if ($blocking.Count) { exit 1 } else { exit 0 }
} catch {
    # Without this, PowerShell would leave with exit code 0 as if all was well
    Write-TriageLog "Stopped by an unexpected error: $($_.Exception.Message) ($(@($_.InvocationInfo.ScriptName -split '[\\/]')[-1]) line $($_.InvocationInfo.ScriptLineNumber)). What was done until then is listed above. Run it again." -Level ERROR
    exit 16
} finally { if ($isAdmin -and -not (Dismount-UserHives)) { Write-TriageLog 'The registry of a user who is not signed in is still open. Restart this PC before that user signs in.' -Level WARN } }
