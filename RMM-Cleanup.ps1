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
    [switch]$Force,
    [string]$OutputRoot = 'C:\Users\Public\RMM-Triage',
    [string]$ProgressFile = ''
)

$ErrorActionPreference = 'Continue'
$lib = Join-Path $PSScriptRoot 'lib'
foreach ($m in 'Common', 'Tools', 'Removal') { Import-Module (Join-Path $lib "RMMToolkit.$m.psm1") -Force -DisableNameChecking }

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

$readErrors = New-Object System.Collections.Generic.List[string]
function Get-Tools {
    $snap = Get-ToolSnapshot -LibPath $lib
    foreach ($k in $snap.Errors.Keys) { Write-TriageLog "Could not read $($k): $($snap.Errors[$k])" -Level WARN; $readErrors.Add($k) }
    $found = @(Resolve-RemoteTools -Snapshot $snap -Index $cfg.Index -Catalog $cfg.Catalog -Folders @(Find-ToolFolders -Index $cfg.Index) -TrustedTools $cfg.Watchlist.trustedTools)
    foreach ($t in $found) { $t.Controller = Get-ToolController $t }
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
    $last = Get-ToolkitResults -OutputRoot $OutputRoot | Where-Object { $_.Tool -eq 'Cleanup' -and -not $_.DryRun -and @(Get-Prop $_ 'Targets' | Where-Object { $_ -notlike 'sc:*' }).Count } | Sort-Object { [datetime]$_.Time } -Descending | Select-Object -First 1
    $wanted = @(Get-Prop $last 'Targets' | Where-Object { $_ -and $_ -notlike 'sc:*' })
}
$vendors = @{}; foreach ($v in $cfg.Index.Vendors) { $vendors[$v.key] = $v }
$targets = New-Object System.Collections.Generic.List[string]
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

function Test-Remaining($Tools) {
    foreach ($t in ($Tools | Where-Object { $targets -contains $_.Key })) { foreach ($l in (Get-ToolRemains $t)) { "$($t.Name) - $l" } }
}

if ($VerifyOnly) {
    $rem = @(Test-Remaining $found)
    foreach ($r in $rem) { Write-TriageLog "REMAINING: $r" -Level WARN }
    $gap = @($readErrors | Where-Object { $_ -in 'Services', 'Processes', 'Uninstall' })
    $text = @("REMOTE TOOL VERIFICATION - $env:COMPUTERNAME - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')", "Checked: $names",
              "Result: $(if ($rem) { 'FAIL - items remain' } elseif ($gap) { "INCOMPLETE - could not read: $($gap -join ', ')" } else { 'PASS - nothing remains' })", '') + @($rem | ForEach-Object { "  $_" })
    $text | Set-Content (Join-Path $out 'verification.txt') -Encoding UTF8
    if (-not $rem -and -not $gap) { Write-TriageLog "PASS: nothing left of $names." -Level OK }
    $bad = [bool]($rem -or $gap)
    Write-ToolkitResult -Folder $out -Tool Verify -ExitCode ([int]$bad) -Verdict $(if ($rem) { 'Red' } elseif ($gap) { 'Amber' } else { 'Green' }) -Targets $targets `
        -Findings (@($rem | ForEach-Object { [pscustomobject]@{ Severity = 'High'; Category = 'Remaining'; Title = $_ } }) + @($gap | ForEach-Object { [pscustomobject]@{ Severity = 'Medium'; Category = 'Not checked'; Title = "Could not read: $_" } })) `
        -NextStep $(if ($rem) { 'Items remain: run the removal again while offline, reboot, then verify.' } elseif ($gap) { 'Part of the check failed. Reboot and verify again.' } else { "Clean: $names gone. Scan once more, then reconnect the network." }) `
        -NextAction $(if ($rem) { 'Cleanup' } elseif ($gap) { 'Verify' } else { 'Triage' }) -SummaryPath (Join-Path $out 'verification.txt')
    exit ([int]$bad)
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
Save-FolderEvidence -Folders @($todo | ForEach-Object { $_.Folders }) -SkipArchive:$SkipEvidenceArchive

# ---------------------------------------------------------------------------
# 2. Stop   3. Uninstall
# ---------------------------------------------------------------------------
Write-ToolkitProgress 40 'Stopping the tools'
foreach ($t in $todo) { foreach ($s in $t.Services) { Stop-ToolService $s.Name } }
foreach ($t in $todo) { foreach ($p in $t.Processes) { Stop-ToolProcess -Id $p.ProcessId -Name $p.Name -Path $p.ExecutablePath } }

Write-ToolkitProgress 55 'Uninstalling'
foreach ($t in $todo) {
    $done = @{}
    foreach ($u in $t.Uninstall) {
        $id = if ($u.UninstallString) { [string]$u.UninstallString } else { $u.KeyName }
        if ($done.ContainsKey($id)) { continue }; $done[$id] = $true; $done[$u.KeyName.ToUpper()] = $true
        Uninstall-ToolEntry -Entry $u -Vendor $vendors[$t.Key] -Index $cfg.Index
    }
    # Installer registrations whose entry was hidden or deleted
    foreach ($m in $t.Msi) { if ($m.ProductCode -and -not $done.ContainsKey($m.ProductCode.ToUpper())) { Uninstall-MsiProduct -ProductCode $m.ProductCode -Name $m.ProductName } }
}

# ---------------------------------------------------------------------------
# 4. + 5. What the uninstallers left behind
# ---------------------------------------------------------------------------
Write-ToolkitProgress 75 'Removing leftovers'
$parents = @(Get-ToolFolderParents)
if (-not $DryRun) {   # some uninstallers and watchdogs start programs again
    foreach ($t in (Get-Tools | Where-Object { $targets -contains $_.Key })) { foreach ($p in $t.Processes) { Stop-ToolProcess -Id $p.ProcessId -Name $p.Name -Path $p.ExecutablePath } }
}
foreach ($t in $todo) {
    $rules = @(Get-Prop $vendors[$t.Key] 'folders' | Where-Object { $_ })
    foreach ($s in $t.Services) { Remove-ToolService $s.Name }
    foreach ($x in $t.Tasks)    { Remove-ToolTask $x }
    foreach ($x in $t.RunKeys)  { Remove-ToolRunValue $x }
    foreach ($x in $t.Startup)  { Move-ToEvidence -Path (Join-Path $x.Location $x.Name) -Step 'Startup' }
    foreach ($f in $t.Folders)  { Remove-ToolFolder -Path $f -Allowed (Test-ToolFolderMatch -Path $f -Rules $rules -Parents $parents) }
    foreach ($f in $t.Files)    { if (@($t.Folders | Where-Object { $f.StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) { Move-ToEvidence -Path $f } }
    foreach ($u in $t.Uninstall) {
        # Keep the entry while its program is still there: it is the way to uninstall it later
        $loc = ([string]$u.InstallLocation).Trim('" '); $exe = Get-CommandTargetPath $u.UninstallString
        if ($DryRun -or $exe -match 'msiexec' -or ($loc -and (Test-Path -LiteralPath $loc)) -or ($exe -match '\\' -and (Test-Path -LiteralPath $exe))) { continue }
        Remove-UninstallEntry $u
    }
}

# ---------------------------------------------------------------------------
# 6. Verify + report
# ---------------------------------------------------------------------------
Write-ToolkitProgress 90 'Checking the result'
$rem = @(if (-not $DryRun) { Test-Remaining @(Get-Tools) })
$actions = @(Get-RemovalActions)
$actions | Export-Csv (Join-Path $out 'actions.csv') -NoTypeInformation -Encoding UTF8
if (-not $DryRun) { foreach ($r in $rem) { Write-TriageLog "REMAINING: $r" -Level WARN } }

$sum = @("REMOTE TOOL CLEANUP - SUMMARY$(if ($DryRun) { ' (PREVIEW, NOTHING WAS CHANGED)' })", '=============================',
    "Computer name : $env:COMPUTERNAME", "Technician    : $env:USERDOMAIN\$env:USERNAME", "Date/time     : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')", "Tools         : $names", '')
foreach ($t in $todo) { $sum += @("$($t.Name)", "  Installed on : $(if ($t.InstalledOn) { $t.InstalledOn.ToString('yyyy-MM-dd HH:mm') } else { 'unknown' })", "  Reports to   : $(if ($t.Controller) { $t.Controller } else { 'not recorded' })", "  Made by      : $($t.Signer)") }
$sum += @('', $(if ($DryRun) { 'Would do:' } else { 'Done:' })) + @($actions | Where-Object { $_.Step -ne 'Evidence' } | ForEach-Object { if ($DryRun) { "  $($_.Result): $($_.Target)" } else { "  [$($_.Step)] $($_.Target) - $($_.Result)" } })
if (-not $DryRun) { $sum += @('', "Verification: $(if ($rem) { 'ITEMS REMAIN' } else { 'PASS' })") + @($rem | ForEach-Object { "  $_" }) + @('', 'Next: reboot while still offline, then verify.') }
$sum | Set-Content (Join-Path $out 'cleanup-summary.txt') -Encoding UTF8
Write-Host ''; $sum | ForEach-Object { Write-Host $_ }

$rows = if ($DryRun) { @($actions | Where-Object { $_.Step -eq 'Preview' } | ForEach-Object { [pscustomobject]@{ Severity = 'Info'; Category = 'Will do'; Title = "$($_.Result): $($_.Target)" } }) + @($actions | Where-Object { $_.Result -match '^(not run|left alone)' } | ForEach-Object { [pscustomobject]@{ Severity = 'Low'; Category = 'Note'; Title = "$($_.Target): $($_.Result)" } }) }
        else { @($rem | ForEach-Object { [pscustomobject]@{ Severity = 'High'; Category = 'Remaining'; Title = $_ } }) + @($actions | Where-Object { $_.Step -ne 'Evidence' } | ForEach-Object { [pscustomobject]@{ Severity = $(if ($_.Result -match 'FAILED') { 'Medium' } else { 'Info' }); Category = 'Done'; Title = "$($_.Target): $($_.Result)" } }) }
$next = if ($DryRun) { "Preview ready: $(@($actions | Where-Object { $_.Step -eq 'Preview' }).Count) steps for $names. Disconnect the network, then remove.", 'Cleanup' }
        elseif ($rem) { 'Some items remain, often because they are locked until a reboot. Reboot offline, then verify.', 'Verify' }
        else { 'Removed. Reboot while still offline, then verify.', 'Verify' }
$code = [int]($rem.Count -gt 0 -and -not $DryRun)
Write-ToolkitResult -Folder $out -Tool Cleanup -ExitCode $code -Verdict $(if ($DryRun) { 'Amber' } elseif ($rem) { 'Red' } else { 'Green' }) -DryRun $DryRun -Targets $targets `
    -Findings $rows -NextStep $next[0] -NextAction $next[1] -SummaryPath (Join-Path $out 'cleanup-summary.txt')
Write-ToolkitProgress 100 'Finished'
exit $code
