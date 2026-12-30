#Requires -Version 5.1
<#
.SYNOPSIS
    Removes the remote-access tools YOU name (AnyDesk, TeamViewer, Atera, ...).
    Nothing is ever picked automatically. ScreenConnect has its own script.

.DESCRIPTION
    Order of operations, per tool:
      0. Find everything that belongs to the tool (same detection as the scan)
      1. Preserve evidence: registry exports, file hashes, settings and logs, session history
      2. Disable + stop its services, then end its programs
      3. Run its registered uninstaller: Windows Installer, or its own .exe when that
         is in Program Files and validly signed by the tool's maker
      4. Delete leftover services, tasks, startup entries
      5. Delete leftover folders: only names listed for that tool in
         config\rmm-signatures.json. Loose programs are moved to the evidence folder.
      6. Rescan and verify

    Every step honours -WhatIf and asks first unless -Force is given.

.PARAMETER Tool
    One or more tool keys, e.g. anydesk,teamviewer. Use -List to see what is on this PC.

.PARAMETER List
    Show the remote tools found and their keys. Changes nothing.

.PARAMETER VerifyOnly
    Change nothing; check that the tools are gone. Without -Tool, checks the
    tools of the last cleanup on this PC.

.PARAMETER IncludeTrusted
    Also allow tools listed under trustedTools in config\ioc-watchlist.json.

.PARAMETER NoRestorePoint
    Don't have Windows save a restore point before the first change.

.EXAMPLE
    .\RMM-Cleanup.ps1 -List
    .\RMM-Cleanup.ps1 -Tool anydesk,atera -WhatIf      # preview
    .\RMM-Cleanup.ps1 -Tool anydesk,atera              # asks per step
    .\RMM-Cleanup.ps1 -VerifyOnly                      # after the reboot

.NOTES
    Exit code: 0 = done/clean, 1 = something remains, 10 = not administrator,
    13 = config error, 14 = nothing valid was named.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string[]]$Tool,
    [switch]$List,
    [switch]$VerifyOnly,
    [switch]$IncludeTrusted,
    [switch]$SkipEvidenceArchive,
    [switch]$NoRestorePoint,
    [switch]$Force,
    [string]$OutputRoot = 'C:\Users\Public\RMM-Triage',
    [string]$ProgressFile = ''
)

$ErrorActionPreference = 'Continue'
$lib = Join-Path $PSScriptRoot 'lib'
foreach ($m in 'Common', 'Settings', 'Tools', 'Traces', 'Browser', 'Removal') { Import-Module (Join-Path $lib "RMMToolkit.$m.psm1") -Force -DisableNameChecking }

# -WhatIf = dry run. Taken over here so evidence and reports are still written; only the changes are skipped.
$DryRun = [bool]$WhatIfPreference
$WhatIfPreference = $false

$out = Initialize-TriageOutput -Root $OutputRoot -Label $(if ($VerifyOnly) { 'tools-verify' } elseif ($List) { 'tools-list' } else { 'tools-cleanup' }) -ProgressFile $ProgressFile
$evid = Join-Path $out 'evidence'
Initialize-Removal -DryRun ($DryRun -or $VerifyOnly -or $List) -Force ([bool]$Force) -EvidenceFolder $evid
try { $cfg = Import-ToolkitConfig -ConfigDir (Join-Path $PSScriptRoot 'config') }
catch { Write-TriageLog "Config error: $($_.Exception.Message) Fix the config files. Nothing was changed." -Level ERROR; exit 13 }

$isAdmin = Test-IsAdmin
Write-TriageLog "RMM-Cleanup | Host $env:COMPUTERNAME | Admin=$isAdmin | VerifyOnly=$VerifyOnly | DryRun=$DryRun"
if (-not $isAdmin -and -not $VerifyOnly -and -not $List) { Write-TriageLog 'Must be run as Administrator. Nothing was changed.' -Level ERROR; exit 10 }

# Users who aren't signed in: a removal opens their registry, everything else works on a copy. The finally at the end closes it again.
try {
if ($isAdmin) {
    $hives = Mount-UserHives -Original:(-not ($DryRun -or $VerifyOnly -or $List))
    if ($hives.Loaded) { Write-TriageLog "Also handling users who aren't signed in: $($hives.Loaded -join ', ')" }
    if ($hives.Failed) { Write-TriageLog "Settings of these users could not be read: $($hives.Failed -join ', '). Sign in as them and scan again." -Level WARN }
}
$readErrors = [System.Collections.Generic.List[string]]::new()
$script:Traces = @()          # what Windows remembers about programs, read together with the tools
function Get-Tools([switch]$Quick) {
    $readErrors.Clear(); $clock = [Diagnostics.Stopwatch]::StartNew()
    $snap = Get-ToolSnapshot -LibPath $lib -Quick:$Quick
    $read = $clock.Elapsed.TotalSeconds
    $script:Traces = $snap.Traces
    foreach ($k in $snap.Errors.Keys) { Write-TriageLog "Could not read $($k): $($snap.Errors[$k])" -Level WARN; $readErrors.Add($k) }
    $found = @(Resolve-RemoteTools -Snapshot $snap -Index $cfg.Index -Catalog $cfg.Catalog -Folders @(Find-ToolFolders -Index $cfg.Index) -TrustedTools $cfg.Watchlist.trustedTools)
    foreach ($t in $found) { $t.Controller = Get-ToolController $t }
    Write-TriageLog ('Read in {0:n1} s ({1}), identified in {2:n1} s' -f $read, (@($snap.Seconds.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 4 | ForEach-Object { "$($_.Key) $($_.Value)" }) -join ', '), ($clock.Elapsed.TotalSeconds - $read))
    $found
}

# ---------------------------------------------------------------------------
# 0. Discover + decide targets
# ---------------------------------------------------------------------------
Write-ToolkitProgress 5 'Looking for remote-access tools'
$found = @(Get-Tools)

if ($List) {
    $found | Sort-Object Name | Format-Table Key, Name, Running, Installed, @{ n = 'Installed on'; e = { if ($_.InstalledOn) { $_.InstalledOn.ToString('yyyy-MM-dd') } } }, @{ n = 'Removable here'; e = { if ($_.Removable) { 'yes' } elseif ($_.Key -eq 'screenconnect') { 'ScreenConnect-Cleanup.ps1' } else { 'no' } } } -AutoSize | Out-Host
    exit 0
}

# Split on commas too: powershell.exe -File passes "-Tool a,b" as one string
$wanted = @($Tool | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
if ($VerifyOnly -and -not $wanted) {
    $last = Get-ToolkitResults -OutputRoot $OutputRoot | Where-Object { $_.Tool -eq 'Cleanup' -and -not $_.DryRun -and @(Get-Prop $_ 'Targets' | Where-Object { $_ -and (Get-ResultGroup $_) -eq 'tools' }).Count } | Sort-Object { [datetime]$_.Time } -Descending | Select-Object -First 1
    $wanted = @(Get-Prop $last 'Targets' | Where-Object { $_ -and (Get-ResultGroup $_) -eq 'tools' })
}
$vendors = @{}; foreach ($v in $cfg.Index.Vendors) { $vendors[$v.key] = $v }
$targets = [System.Collections.Generic.List[string]]::new()
foreach ($w in $wanted) {
    if ($w -eq 'screenconnect') { Write-TriageLog 'ScreenConnect is removed with ScreenConnect-Cleanup.ps1. Skipped here.' -Level WARN }
    elseif (-not $vendors.ContainsKey($w)) { Write-TriageLog "'$w' is not a tool this script can remove. Run with -List to see the keys; less common tools are removed with their own uninstaller." -Level ERROR }
    elseif ($cfg.Watchlist.trustedTools -contains $w -and -not $IncludeTrusted) { Write-TriageLog "Skipping $($vendors[$w].name): it is on your trusted list (use -IncludeTrusted to override)." -Level WARN }
    else { $targets.Add($w) }
}
if (-not $targets.Count) {
    if ($VerifyOnly) {
        Write-TriageLog 'No earlier tool cleanup on this PC, nothing to check.' -Level OK
        Write-ToolkitResult -Folder $out -Tool Verify -ExitCode 0 -Verdict Green -NextStep 'Nothing to check: no other tools were removed.' -NextAction ''
        exit 0
    }
    Write-TriageLog 'No tool to remove was named. Nothing was changed.' -Level ERROR
    exit 14
}
$names = ($targets | ForEach-Object { $vendors[$_].name }) -join ', '
$wayIn = [bool]@($targets | Where-Object { Test-WayIn $_ }); $off = if ($wayIn) { ' while still offline' } else { '' }      # adware is removed online

function Get-Left($Found, $Known = @()) {
    # One line per thing that is still there. $Known: the tools as they were before, so their own folders are still recognised.
    foreach ($k in $targets) {
        $now = $Found | Where-Object { $_.Key -eq $k } | Select-Object -First 1
        $was = $Known | Where-Object { $_.Key -eq $k } | Select-Object -First 1
        $lines = @(if ($now) { Get-ToolRemains $now }) + @(Get-ToolTraces -Vendor $vendors[$k] -Index $cfg.Index -Traces $script:Traces -Tool $(if ($was) { $was } else { $now }) | ForEach-Object { Format-Trace $_ })
        foreach ($l in ($lines | Select-Object -Unique)) { "$($vendors[$k].name) - $l" }
    }
}

if ($VerifyOnly) {
    $rem = @(Get-Left $found)
    foreach ($r in $rem) { Write-TriageLog "REMAINING: $r" -Level WARN }
    $gap = @($readErrors | Where-Object { $_ -in 'Services', 'Processes', 'Uninstall' })
    $text = @("REMOTE TOOL VERIFICATION - $env:COMPUTERNAME - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')", "Checked: $names",
              "Result: $(if ($rem) { 'FAIL - items remain' } elseif ($gap) { "INCOMPLETE - could not read: $($gap -join ', ')" } else { 'PASS - nothing remains' })", '') + @($rem | ForEach-Object { "  $_" })
    $text | Set-Content (Join-Path $out 'verification.txt') -Encoding UTF8
    if (-not $rem -and -not $gap) { Write-TriageLog "PASS: nothing left of $names." -Level OK }
    $bad = [bool]($rem -or $gap)
    Write-ToolkitResult -Folder $out -Tool Verify -ExitCode ([int]$bad) -Verdict $(if ($rem) { 'Red' } elseif ($gap) { 'Amber' } else { 'Green' }) -Targets $targets `
        -Findings (@($rem | ForEach-Object { [pscustomobject]@{ Severity = 'High'; Category = 'Remaining'; Title = $_ } }) + @($gap | ForEach-Object { [pscustomobject]@{ Severity = 'Medium'; Category = 'Not checked'; Title = "Could not read: $_" } })) `
        -NextStep $(if ($rem) { "Items remain: run the removal again$(if ($wayIn) { ' while offline' }), reboot, then verify." } elseif ($gap) { 'Part of the check failed. Reboot and verify again.' } else { "Clean: $names gone. Scan once more$(if ($wayIn) { ', then reconnect the network' })." }) `
        -NextAction $(if ($rem) { 'Cleanup' } elseif ($gap) { 'Verify' } else { 'Triage' }) -SummaryPath (Join-Path $out 'verification.txt')
    Update-ImprovementFile -OutputRoot $OutputRoot
    exit ([int]$bad)
}

$needed = 'Services', 'Processes', 'Uninstall'
if (@($readErrors | Where-Object { $needed -contains $_ }).Count -and -not $DryRun) {
    Write-TriageLog 'Windows could not list its services or programs, so a removal would miss some of them. Nothing was changed. Reboot and try again.' -Level ERROR
    exit 15
}
$todo = @($found | Where-Object { $targets -contains $_.Key })
foreach ($k in $targets) { if (@($todo | Where-Object { $_.Key -eq $k }).Count -eq 0) { Write-TriageLog "$($vendors[$k].name): nothing found on this PC." -Level OK } }
Write-TriageLog "Target: $names" -Level ACTION

# ---------------------------------------------------------------------------
# 1. Evidence
# ---------------------------------------------------------------------------
Write-ToolkitProgress 20 'Saving evidence'
$todo | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $evid 'state-before.json') -Encoding UTF8
$keys = @(foreach ($t in $todo) { $t.Services | ForEach-Object { "HKLM\SYSTEM\CurrentControlSet\Services\$($_.Name)" }; $t.Uninstall | ForEach-Object { $_.RegistryPath }; $t.RunKeys | ForEach-Object { $_.Location -replace '^HKLM:', 'HKLM' -replace '^Registry::', '' } })
[void](Save-RegistryEvidence $keys)
try { Get-RemoteSessions -Since (Get-Date).AddDays(-365) | Export-Csv (Join-Path $evid 'sessions.csv') -NoTypeInformation -Encoding UTF8 } catch { Write-TriageLog "Session history not saved: $($_.Exception.Message)" -Level WARN }
# Not of a rogue browser: that would be the customer's passwords and cookies
Save-FolderEvidence -Folders @($todo | Where-Object { $_.Kind -ne 'adware' } | ForEach-Object { $_.Folders }) -SkipArchive:$SkipEvidenceArchive
# Read before anything is removed: afterwards it is harder to tell whose they were
$mine = @{}
foreach ($k in $targets) { $mine[$k] = @(Get-ToolTraces -Vendor $vendors[$k] -Index $cfg.Index -Traces $script:Traces -Tool ($todo | Where-Object { $_.Key -eq $k } | Select-Object -First 1)) }
Save-TraceEvidence @($targets | ForEach-Object { $mine[$_] } | Where-Object { $_ })

# ---------------------------------------------------------------------------
# 2. Stop   3. Uninstall
# ---------------------------------------------------------------------------
if ($todo -and -not $NoRestorePoint) { Write-ToolkitProgress 32 'Saving a restore point'; Save-RestorePoint }
Write-ToolkitProgress 40 'Stopping the tools'
Stop-ToolServices @($todo | ForEach-Object { $_.Services } | ForEach-Object { $_.Name })
foreach ($t in $todo) { foreach ($x in $t.Tasks) { Remove-ToolTask $x } }      # before its programs end, so that no task starts them again
foreach ($t in $todo) { foreach ($p in $t.Processes) { Stop-ToolProcess -Id $p.ProcessId -Name $p.Name -Path $p.ExecutablePath } }

# The customer's bookmarks out of a rogue browser. Without them it stays.
$keep = @{}; $saved = @{}
foreach ($t in $todo) {
    if ($t.Kind -ne 'adware' -or -not @(Get-ProfileFiles $t.Folders 'Bookmarks').Count -or -not (Approve-Step $t.Name "Save its bookmarks to the customer's desktop")) { continue }
    try { foreach ($f in @(Export-Bookmarks -Folders $t.Folders -Name $t.Name)) { Add-Action 'Bookmarks' $f 'Saved'; $saved[$t.Name] = $true } }
    catch { $keep[$t.Key] = $true; Add-Action 'Bookmarks' $t.Name "FAILED: $($_.Exception.Message). Its folders stay, so that nothing is lost: save them by hand." }
}

Write-ToolkitProgress 55 'Uninstalling'
$tried = @{}      # Windows Installer products: one product can be listed twice
foreach ($t in $todo) {
    if ($keep[$t.Key]) { continue }
    $done = @{}
    foreach ($u in $t.Uninstall) {
        $plan = Get-UninstallPlan -Entry $u
        $id = if ($plan.Method -eq 'Msi') { $plan.ProductCode } elseif ($u.UninstallString) { [string]$u.UninstallString } else { $u.KeyName }
        if ($done.ContainsKey($id)) { continue }; $done[$id] = $true
        if ($plan.Method -eq 'Msi') { $tried[$plan.ProductCode] = $u.DisplayName }
        Uninstall-ToolEntry -Entry $u -Vendor $vendors[$t.Key] -Index $cfg.Index -Folders $t.Folders
    }
    # Installer registrations whose entry was hidden or deleted
    foreach ($m in $t.Msi) { if ($m.ProductCode -and -not $tried.ContainsKey($m.ProductCode.ToUpper())) { $tried[$m.ProductCode.ToUpper()] = $m.ProductName; Uninstall-MsiProduct -ProductCode $m.ProductCode -Name $m.ProductName } }
}

# ---------------------------------------------------------------------------
# 4. + 5. What the uninstallers left behind
# ---------------------------------------------------------------------------
Write-ToolkitProgress 75 'Removing leftovers'
$parents = @(Get-ToolFolderParents)
if (-not $DryRun) {   # some uninstallers and watchdogs start programs again or leave new files
    $late = @(Get-Tools -Quick | Where-Object { $targets -contains $_.Key })
    foreach ($t in $late) { foreach ($p in $t.Processes) { Stop-ToolProcess -Id $p.ProcessId -Name $p.Name -Path $p.ExecutablePath } }
    $todo = @(foreach ($t in $todo) { Join-ToolRecord $t ($late | Where-Object { $_.Key -eq $t.Key } | Select-Object -First 1) }) + @($late | Where-Object { $k = $_.Key; @($todo | Where-Object { $_.Key -eq $k }).Count -eq 0 })
}
foreach ($k in $targets) {
    $t = $todo | Where-Object { $_.Key -eq $k } | Select-Object -First 1
    $rules = @(Get-Prop $vendors[$k] 'folders' | Where-Object { $_ })
    if ($t) {
        foreach ($s in $t.Services) { Remove-ToolService $s.Name }
        if (-not $DryRun) { foreach ($x in $t.Tasks) { Remove-ToolTask $x } }   # any that came back
        foreach ($x in $t.RunKeys)  { Remove-ToolRunValue $x }
        foreach ($x in $t.Startup)  { Move-ToEvidence -Path (Join-Path $x.Location $x.Name) -Step 'Startup' }
    }
    if (-not $DryRun) { $mine[$k] = @(@($mine[$k]) + @(Get-ToolTraces -Vendor $vendors[$k] -Index $cfg.Index -Traces $script:Traces -Tool $t) | Where-Object { $_ } | Sort-Object Kind, Key, Value, Path -Unique) }
    Remove-ToolTraces -Traces $mine[$k] -Settings @(Get-Prop $vendors[$k] 'regKeys' | Where-Object { $_ })
    if (-not $t) { continue }
    foreach ($f in @(if (-not $keep[$k]) { $t.Folders }))  { Remove-ToolFolder -Path $f -Allowed (Test-ToolFolderMatch -Path $f -Rules $rules -Parents $parents) -Stop $parents }
    foreach ($f in $t.Files)    { if (@($t.Folders | Where-Object { $f.StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) { Move-ToEvidence -Path $f } }
    foreach ($u in $t.Uninstall) {
        # Keep the entry while its program is still there: it is the way to uninstall it later. What goes at the restart counts as gone.
        $loc = ([string]$u.InstallLocation).Trim('" '); $exe = Get-CommandTargetPath $u.UninstallString
        $stays = { param($p) (Test-Path -LiteralPath $p) -and -not (Test-WaitsForRestart $p) }
        if ($DryRun -or $exe -match 'msiexec' -or ($loc -and (& $stays $loc)) -or ($exe -match '\\' -and (& $stays $exe))) { continue }
        Remove-UninstallEntry $u
    }
}
# Products Windows Installer could not uninstall: their files are gone now, so take them off its list too
if (-not $DryRun) { foreach ($code in @($tried.Keys)) { Remove-MsiRegistration -ProductCode $code -Name $tried[$code] } }

# ---------------------------------------------------------------------------
# 6. Verify + report
# ---------------------------------------------------------------------------
Write-ToolkitProgress 90 'Checking the result'
$left = @(if (-not $DryRun) { Get-Left @(Get-Tools) $todo })
$wait = @($left | Where-Object { Test-WaitsForRestart $_ })       # in use now, deleted while Windows starts
$rem  = @($left | Where-Object { $wait -notcontains $_ }) + @($readErrors | Where-Object { $needed -contains $_ } | ForEach-Object { "Could not check: $_" })
$actions = @(Get-RemovalActions)
$actions | Export-Csv (Join-Path $out 'actions.csv') -NoTypeInformation -Encoding UTF8
foreach ($r in $rem) { Write-TriageLog "REMAINING: $r" -Level WARN }
foreach ($r in $wait) { Write-TriageLog "GOES AT THE RESTART: $r" }

$sum = @("REMOTE TOOL CLEANUP - SUMMARY$(if ($DryRun) { ' (PREVIEW, NOTHING WAS CHANGED)' })", '=============================',
    "Computer name : $env:COMPUTERNAME", "Technician    : $env:USERDOMAIN\$env:USERNAME", "Date/time     : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')", "Tools         : $names", '')
foreach ($t in $todo) { $sum += @("$($t.Name)", "  Installed on : $(if ($t.InstalledOn) { $t.InstalledOn.ToString('yyyy-MM-dd HH:mm') } else { 'unknown' })", "  Reports to   : $(if ($t.Controller) { $t.Controller } else { 'not recorded' })", "  Made by      : $($t.Signer)") }
$sum += @('', $(if ($DryRun) { 'Would do:' } else { 'Done:' })) + @($actions | Where-Object { $_.Step -ne 'Evidence' } | ForEach-Object { if ($DryRun) { "  $($_.Result): $($_.Target)" } else { "  [$($_.Step)] $($_.Target) - $($_.Result)" } })
if (-not $DryRun) { $sum += @('', "Verification: $(if ($rem) { 'ITEMS REMAIN' } else { 'PASS' })") + @($rem | ForEach-Object { "  $_" }) + @($wait | ForEach-Object { "  $_ (in use now, goes at the restart)" }) + @('', "Next: $(if ($wayIn -or $wait) { "reboot$off, then " })verify.") }
$sum | Set-Content (Join-Path $out 'cleanup-summary.txt') -Encoding UTF8
Write-Host ''; $sum | ForEach-Object { Write-Host $_ }

$rows = if ($DryRun) { @($actions | Where-Object { $_.Step -eq 'Preview' } | ForEach-Object { [pscustomobject]@{ Severity = 'Info'; Category = 'Will do'; Title = "$($_.Result): $($_.Target)" } }) + @($actions | Where-Object { $_.Result -match '^(not run|left alone)' } | ForEach-Object { [pscustomobject]@{ Severity = 'Low'; Category = 'Note'; Title = "$($_.Target): $($_.Result)" } }) }
        else { @($rem | ForEach-Object { [pscustomobject]@{ Severity = 'High'; Category = 'Remaining'; Title = $_ } }) + @($wait | ForEach-Object { [pscustomobject]@{ Severity = 'Low'; Category = 'At restart'; Title = $_ } }) + @($actions | Where-Object { $_.Step -ne 'Evidence' } | ForEach-Object { [pscustomobject]@{ Severity = $(if ($_.Result -match 'FAILED') { 'Medium' } else { 'Info' }); Category = 'Done'; Title = "$($_.Target): $($_.Result)" } }) + @($saved.Keys | ForEach-Object { [pscustomobject]@{ Severity = 'Info'; Category = 'Bookmarks'; Title = $_ } }) }
$next = if ($DryRun) { "Preview ready: $(@($actions | Where-Object { $_.Step -eq 'Preview' }).Count) steps for $names.$(if ($wayIn) { ' Disconnect the network, then remove.' })", 'Cleanup' }
        elseif ($rem) { "Not removed: $(Format-Few $rem). Restart$off, then verify.", 'Verify' }
        elseif ($wait) { "Removed. $($wait.Count) item$(if ($wait.Count -ne 1) { 's' }) in use will be deleted while Windows restarts. Reboot$off, then verify.", 'Verify' }
        else { "Removed. $(if ($wayIn) { 'Reboot while still offline, then verify.' } else { 'Verify it.' })", 'Verify' }
$code = [int]($rem.Count -gt 0 -and -not $DryRun)
Write-ToolkitResult -Folder $out -Tool Cleanup -ExitCode $code -Verdict $(if ($DryRun) { 'Amber' } elseif ($rem) { 'Red' } elseif ($wait) { 'Amber' } else { 'Green' }) -DryRun $DryRun -Targets $targets `
    -Findings $rows -NextStep $next[0] -NextAction $next[1] -SummaryPath (Join-Path $out 'cleanup-summary.txt')
Write-ToolkitProgress 100 'Finished'
exit $code
} catch {
    # Without this, PowerShell would leave with exit code 0 as if all was well
    Write-TriageLog "Stopped by an unexpected error: $($_.Exception.Message) ($(@($_.InvocationInfo.ScriptName -split '[\\/]')[-1]) line $($_.InvocationInfo.ScriptLineNumber)). What was done until then is listed above. Run it again." -Level ERROR
    exit 16
} finally { if ($isAdmin -and -not (Dismount-UserHives)) { Write-TriageLog 'The registry of a user who is not signed in is still open. Restart this PC before that user signs in.' -Level WARN } }
