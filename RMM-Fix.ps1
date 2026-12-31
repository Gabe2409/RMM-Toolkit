#Requires -Version 5.1
<#
.SYNOPSIS
    Puts right what the scan found besides remote tools: startup entries,
    back doors, changed settings, bait downloads. Fixes can be undone, except
    virus protection switched back on and a sign-in back door closed.

.DESCRIPTION
    Only the findings YOU name are touched, by the id the scan gave them.
    The scan's own files are never trusted: everything is read from Windows
    again, and an id that no longer matches exactly is left alone.

      0. Read the PC, find the named items
      1. Save how each one is now (evidence\undo, administrators only)
      2. Put it right
      3. Read the PC again and check

    -Undo puts things back, newest first. Files come back too.

.PARAMETER Id
    One or more ids, e.g. fix:1a2b3c4d5e6f. They are in findings.csv and in the window.

.PARAMETER List
    Show what could be put right on this PC and the ids. Changes nothing.

.PARAMETER VerifyOnly
    Change nothing; check that the items are still fixed. Without -Id, checks
    the last fixes on this PC.

.PARAMETER Undo
    Put back what an earlier run changed. Without -Id: everything from the last
    run that has something left to undo.

.PARAMETER NoRestorePoint
    Don't have Windows save a restore point before the first change.

.EXAMPLE
    .\RMM-Fix.ps1 -Id fix:1a2b3c4d5e6f -WhatIf         # preview
    .\RMM-Fix.ps1 -Id fix:1a2b3c4d5e6f                 # asks per step
    .\RMM-Fix.ps1 -VerifyOnly                          # after the reboot
    .\RMM-Fix.ps1 -Undo                                # as it was before

.NOTES
    Exit code: 0 = done/clean, 1 = something remains, 10 = not administrator,
    13 = config error, 14 = nothing valid was named, 15 = Windows could not be read,
    16 = stopped by an unexpected error.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string[]]$Id,
    [switch]$List,
    [switch]$VerifyOnly,
    [switch]$Undo,
    [switch]$NoRestorePoint,
    [switch]$Force,
    [string]$OutputRoot = 'C:\Users\Public\RMM-Triage',
    [string]$ProgressFile = ''
)

$ErrorActionPreference = 'Continue'
$lib = Join-Path $PSScriptRoot 'lib'
foreach ($m in 'Common', 'Settings', 'Hidden', 'Tools', 'Traces', 'Browser', 'Block', 'Drivers', 'Removal') { Import-Module (Join-Path $lib "RMMToolkit.$m.psm1") -Force -DisableNameChecking }

# -WhatIf = dry run. Taken over here so the report is still written; only the changes are skipped.
$DryRun = [bool]$WhatIfPreference
$WhatIfPreference = $false
$look = $DryRun -or $VerifyOnly -or $List

$out = Initialize-TriageOutput -Root $OutputRoot -Label $(if ($VerifyOnly) { 'fixes-verify' } elseif ($List) { 'fixes-list' } elseif ($Undo) { 'fixes-undo' } else { 'fixes' }) -ProgressFile $ProgressFile
Initialize-Removal -DryRun $look -Force ([bool]$Force) -EvidenceFolder (Join-Path $out 'evidence')
try { $cfg = Import-ToolkitConfig -ConfigDir (Join-Path $PSScriptRoot 'config') }
catch { Write-TriageLog "Config error: $($_.Exception.Message) Fix the config files. Nothing was changed." -Level ERROR; exit 13 }

$isAdmin = Test-IsAdmin
Write-TriageLog "RMM-Fix | Host $env:COMPUTERNAME | Admin=$isAdmin | VerifyOnly=$VerifyOnly | Undo=$Undo | DryRun=$DryRun"
if (-not $isAdmin -and -not $look) { Write-TriageLog 'Must be run as Administrator. Nothing was changed.' -Level ERROR; exit 10 }

# Users who aren't signed in: a change opens their registry, everything else works on a copy. The finally at the end closes it again.
try {
if ($isAdmin) {
    $hives = Mount-UserHives -Original:(-not $look)
    if ($hives.Loaded) { Write-TriageLog "Also handling users who aren't signed in: $($hives.Loaded -join ', ')" }
    if ($hives.Failed) { Write-TriageLog "Settings of these users could not be read: $($hives.Failed -join ', '). Sign in as them and scan again." -Level WARN }
}

$earlier = @(Get-ToolkitResults -OutputRoot $OutputRoot | Sort-Object { [datetime]$_.Time } -Descending)
$wanted = @($Id | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -match '^fix:[0-9a-f]{12}$' } | Select-Object -Unique)
$needed = 'Services', 'Tasks', 'RunKeys', 'Settings', 'Hidden', 'Browser', 'Drivers', 'Virus protection'      # without these an item could look gone

function Get-ReportedFiles {
    foreach ($v in @(Get-VirusFinds -OutputRoot $OutputRoot) + @(Get-VirusFinds -OutputRoot $OutputRoot -File 'possible-tools.json')) { if ($v.Fix) { $v.Fix | Add-Member -NotePropertyName Title -NotePropertyValue $v.Title -Force; $v.Fix } }
    <#
        Files a scan reported, not only the last one: that may have been a fast
        scan, which skips files. The path comes from its report, so the
        file has to prove itself again: right id, a place where a fix may move
        files, and still judged the same way by name and content.
    #>
    $seen = @{}
    foreach ($f in @($earlier | Where-Object { $_.Tool -eq 'Triage' } | ForEach-Object { Get-Prop $_ 'Findings' })) {
        $x = Get-FindingFix $f
        if (-not $x -or (Get-Prop $x 'Kind') -ne 'File' -or $seen[$x.Id]) { continue }
        $seen[$x.Id] = $true
        $path = [string](Get-Prop $x 'Target')
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $fix = New-FileFix $path
        if (-not $fix -or $fix.Id -ne $x.Id -or -not (Test-UnwantedFile -Path $path -Config $cfg)) { continue }
        $fix | Add-Member -NotePropertyName Title -NotePropertyValue "File: $path" -Force
        $fix
    }
}

$readErrors = [System.Collections.Generic.List[string]]::new()
function Get-Candidates {
    # Everything on this PC a fix exists for, id -> fix, read from Windows now
    $readErrors.Clear()
    $mods = @('Common', 'Settings', 'Hidden', 'Tools', 'Browser', 'Drivers' | ForEach-Object { Join-Path $lib "RMMToolkit.$_.psm1" })
    $read = Invoke-ParallelCollect -Work (Get-FixWork) -Modules $mods -Arguments @{ Watchlist = $cfg.Watchlist } -TimeoutSeconds 120
    foreach ($k in $read.Errors.Keys) { Write-TriageLog "Could not read $($k): $($read.Errors[$k])" -Level WARN; $readErrors.Add($k) }
    # Same for a browser profile that can't be read or a Defender that doesn't answer, when that is what this is about
    $about = { param($kind) @($earlier | ForEach-Object { Get-Prop $_ 'Findings' } | ForEach-Object { Get-FindingFix $_ } | Where-Object { $_ -and (Get-Prop $_ 'Kind') -eq $kind -and $wanted -contains $_.Id }).Count -gt 0 }
    $def = @($read.Data['Defender'])[0]
    if ($def -and $def.Busy) { Write-TriageLog "Defender did not answer: $($def.Error)" -Level WARN; if (& $about 'Defender') { $readErrors.Add('Virus protection') } }
    $dark = @($read.Data['Browser'] | Where-Object { $_ -and $_.Kind -eq 'unreadable' })
    if ($dark -and ((& $about 'Notify') -or (& $about 'Browser'))) {
        foreach ($x in $dark) { Write-TriageLog "Could not read $($x.Name): $($x.Why)" -Level WARN }; $readErrors.Add('Browser')
    }
    $all = [ordered]@{}
    $rules = @(try { @(Get-BlockCandidates -Results $earlier -Config $cfg) + @(Get-PolicyFindings -Managed (Test-ManagedPC -Watchlist $cfg.Watchlist) | Where-Object { $_.Fix } | ForEach-Object { $_.Fix | Add-Member -NotePropertyName Title -NotePropertyValue $_.Title -Force; $_.Fix }) }
        catch { Write-TriageLog "Could not read the rules about blocked programs: $($_.Exception.Message)" -Level WARN; $readErrors.Add('Settings') })
    foreach ($f in @(Get-FixCandidates -Collected $read) + @(Get-ReportedFiles) + $rules) { if ($f -and -not $all.Contains($f.Id)) { $all[$f.Id] = $f } }
    return $all
}

function Get-Title([string]$Key) {
    # For items that are not on the PC any more: what the scan or the removal called them
    if ($found.Contains($Key)) { return $found[$Key].Title }
    foreach ($r in $earlier) { foreach ($f in @(Get-Prop $r 'Findings')) { $x = Get-FindingFix $f; if ($x -and $x.Id -eq $Key) { return [string]$f.Title } } }
    return $Key
}

function Get-UndoRecords {
    # Newest first. Only folders nobody but an administrator could write to count (Read-UndoList).
    foreach ($d in (Get-ChildItem -LiteralPath $OutputRoot -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '_fixes_' } | Sort-Object CreationTime -Descending)) {
        $list = @(Read-UndoList (Join-Path $d.FullName 'evidence\undo') | Where-Object { $_.CanUndo -and -not (Get-Prop $_ 'Undone') })
        [array]::Reverse($list); $list
    }
}

# ---------------------------------------------------------------------------
# Undo
# ---------------------------------------------------------------------------
if ($Undo) {
    Write-ToolkitProgress 10 'Looking for earlier fixes'
    $records = @(Get-UndoRecords)
    if ($wanted) { $seen = @{}; $records = @($records | Where-Object { $wanted -contains $_.Id -and -not $seen[$_.Id]; $seen[$_.Id] = $true }) }
    elseif ($records) { $lastRun = $records[0].Folder; $records = @($records | Where-Object { $_.Folder -eq $lastRun }) }
    if (-not $records) { Write-TriageLog 'There is nothing to undo.' -Level ERROR; exit 14 }
    $back = @(foreach ($r in $records) { if (Undo-Fix $r) { Set-Undone $r; $r.Id } })
    $actions = @(Get-RemovalActions); $actions | Export-Csv (Join-Path $out 'actions.csv') -NoTypeInformation -Encoding UTF8
    $bad = @($actions | Where-Object { $_.Result -match 'FAILED' })
    $sum = @("UNDO - SUMMARY$(if ($DryRun) { ' (PREVIEW, NOTHING WAS CHANGED)' })", '==============', "Computer name : $env:COMPUTERNAME", "Date/time     : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')", '') + @($actions | ForEach-Object { "  $($_.Target) - $($_.Result)" })
    $sum | Set-Content (Join-Path $out 'cleanup-summary.txt') -Encoding UTF8; $sum | ForEach-Object { Write-Host $_ }
    if (-not $DryRun) {
        Write-ToolkitResult -Folder $out -Tool Undo -ExitCode ([int][bool]$bad) -Verdict $(if ($bad) { 'Amber' } else { 'Green' }) -Targets $back `
            -Findings @($actions | ForEach-Object { [pscustomobject]@{ Severity = $(if ($_.Result -match 'FAILED') { 'Medium' } else { 'Info' }); Category = 'Undone'; Title = "$($_.Target): $($_.Result)" } }) `
            -NextStep "$($back.Count) of $($records.Count) put back as $(if ($records.Count -eq 1) { 'it was' } else { 'they were' })." -SummaryPath (Join-Path $out 'cleanup-summary.txt')
    }
    Write-ToolkitProgress 100 'Finished'
    exit ([int][bool]$bad)
}

# ---------------------------------------------------------------------------
# 0. Read + find
# ---------------------------------------------------------------------------
Write-ToolkitProgress 5 'Reading the PC'
if ($VerifyOnly -and -not $wanted) {
    $last = @($earlier | Where-Object { $_.Tool -eq 'Cleanup' -and -not $_.DryRun -and @($_.Targets | Where-Object { $_ -like 'fix:*' }).Count })[0]
    $wanted = @(Get-Prop $last 'Targets' | Where-Object { $_ })
    if (-not $wanted) {
        Write-TriageLog 'No earlier fixes on this PC, nothing to check.' -Level OK
        Write-ToolkitResult -Folder $out -Tool Verify -ExitCode 0 -Verdict Green -NextStep 'Nothing to check: nothing was fixed before.'
        exit 0
    }
}
$found = Get-Candidates
if ($List) { $found.Values | Sort-Object Kind, Title | Format-Table Id, Title, Text -AutoSize -Wrap | Out-Host; exit 0 }
if (-not $wanted) { Write-TriageLog 'No item was named. Run with -List to see what can be put right. Nothing was changed.' -Level ERROR; exit 14 }

if ($VerifyOnly) {
    $back = @($wanted | Where-Object { $found.Contains($_) } | ForEach-Object { $found[$_] }); $rem = @($back | ForEach-Object { $_.Title })
    $gap = @($readErrors | Where-Object { $needed -contains $_ })
    foreach ($r in $rem) { Write-TriageLog "REMAINING: $r" -Level WARN }
    @("CHECK OF THE FIXES - $env:COMPUTERNAME - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')", "Result: $(if ($rem) { 'FAIL - items are back' } elseif ($gap) { "INCOMPLETE - could not read: $($gap -join ', ')" } else { "PASS - $($wanted.Count) checked, all still fixed" })", '') +
        @($wanted | ForEach-Object { "  [$(if ($found.Contains($_)) { 'BACK' } else { 'ok' })] $(Get-Title $_)" }) | Set-Content (Join-Path $out 'verification.txt') -Encoding UTF8
    if (-not $rem -and -not $gap) { Write-TriageLog "PASS: $($wanted.Count) checked, all still fixed." -Level OK }
    $bad = [bool]($rem -or $gap)
    Write-ToolkitResult -Folder $out -Tool Verify -ExitCode ([int]$bad) -Verdict $(if ($rem) { 'Red' } elseif ($gap) { 'Amber' } else { 'Green' }) -Targets $wanted `
        -Findings (@($back | ForEach-Object { [pscustomobject]@{ Severity = 'High'; Category = 'Remaining'; Title = $_.Title; Fix = $_ } }) + @($gap | ForEach-Object { [pscustomobject]@{ Severity = 'Medium'; Category = 'Not checked'; Title = "Could not read: $_" } })) `
        -NextStep $(if ($rem) { 'Something came back: a program on this PC puts it there again. Scan again to find it.' } elseif ($gap) { 'Part of the check failed. Reboot and verify again.' } else { 'All fixes are still in place.' }) `
        -NextAction $(if ($rem) { 'Triage' } elseif ($gap) { 'Verify' } else { '' }) -SummaryPath (Join-Path $out 'verification.txt')
    Update-ImprovementFile -OutputRoot $OutputRoot
    exit ([int]$bad)
}

if (@($readErrors | Where-Object { $needed -contains $_ }).Count -and -not $DryRun) {
    Write-TriageLog 'Windows could not be read completely, so an item could be missed. Nothing was changed. Reboot and try again.' -Level ERROR; exit 15
}

# ---------------------------------------------------------------------------
# 1. + 2. Save, then put right
# ---------------------------------------------------------------------------
# What starts by itself goes first, files after it (then they aren't in use). Protection comes last, so that the antivirus doesn't get in the way.
$rank = @{ Service = 0; Task = 1; Wmi = 2; Registry = 3; File = 4; Unblock = 6; Block = 7; Firewall = 8; Exclusion = 9; Defender = 10 }
$todo = @($wanted | Where-Object { $found.Contains($_) } | ForEach-Object { $found[$_] } | Sort-Object { if ($rank.ContainsKey($_.Kind)) { $rank[$_.Kind] } else { 5 } })
$gone = @($wanted | Where-Object { -not $found.Contains($_) })
foreach ($g in $gone) { Write-TriageLog "Not there any more, or changed since the scan: $(Get-Title $g)" -Level WARN }
if ($todo -and -not $NoRestorePoint) { Write-ToolkitProgress 25 'Saving a restore point'; Save-RestorePoint }
$n = 0
foreach ($f in $todo) { Write-ToolkitProgress (30 + [int](50 * $n++ / $todo.Count)) "$(if ($DryRun) { 'Preparing' } else { 'Fixing' }) $n of $($todo.Count)"; Invoke-Fix -Fix $f -Title $f.Title }

# ---------------------------------------------------------------------------
# 3. Check + report
# ---------------------------------------------------------------------------
Write-ToolkitProgress 85 'Checking the result'
$waits = @(Get-AtRestart)
$before = $found
$left = @(if (-not $DryRun) { $found = Get-Candidates; $todo | Where-Object { $found.Contains($_.Id) } })
$wait = @($left | Where-Object { ($_.Kind -eq 'File' -and $waits -contains $_.Data.Path) -or ($_.Kind -eq 'Defender' -and $waits -contains 'Defender') }); $rem = @($left | Where-Object { $wait -notcontains $_ })
$found = $before
$actions = @(Get-RemovalActions); $actions | Export-Csv (Join-Path $out 'actions.csv') -NoTypeInformation -Encoding UTF8
foreach ($r in $rem) { Write-TriageLog "REMAINING: $($r.Title)" -Level WARN }

$sum = @("FIXES - SUMMARY$(if ($DryRun) { ' (PREVIEW, NOTHING WAS CHANGED)' })", '===============', "Computer name : $env:COMPUTERNAME", "Technician    : $env:USERDOMAIN\$env:USERNAME", "Date/time     : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')", '', $(if ($DryRun) { 'Would do:' } else { 'Done:' })) +
    @($actions | ForEach-Object { if ($DryRun) { "  $($_.Result): $($_.Target)" } else { "  [$($_.Step)] $($_.Target) - $($_.Result)" } }) + @($gone | ForEach-Object { "  Not there any more, or changed since the scan: $(Get-Title $_)" })
if (-not $DryRun) { $sum += @('', "Check: $(if ($rem) { 'ITEMS REMAIN' } else { 'PASS' })") + @($rem | ForEach-Object { "  $($_.Title)" }) + @('', 'To put things back: RMM-Fix.ps1 -Undo, or "Undo fixes" in the window.') }
$sum | Set-Content (Join-Path $out 'cleanup-summary.txt') -Encoding UTF8
Write-Host ''; $sum | ForEach-Object { Write-Host $_ }

$note = @($gone | ForEach-Object { [pscustomobject]@{ Severity = 'Low'; Category = 'Note'; Title = "Not there any more, or changed since the scan: $(Get-Title $_)" } })
$rows = if ($DryRun) { @($actions | ForEach-Object { [pscustomobject]@{ Severity = 'Info'; Category = 'Will do'; Title = "$($_.Result): $($_.Target)" } }) + $note }
        else { @($rem | ForEach-Object { [pscustomobject]@{ Severity = 'High'; Category = 'Remaining'; Title = $_.Title; Fix = $_ } }) + @($wait | ForEach-Object { [pscustomobject]@{ Severity = 'Low'; Category = 'At restart'; Title = $_.Title } }) +
               @($actions | Where-Object { $_.Step -eq 'Fix' } | ForEach-Object { $ok = $_.Result -like 'Done*'; [pscustomobject]@{ Severity = $(if ($ok) { 'Info' } else { 'Medium' }); Category = $(if ($ok) { 'Put right' } else { 'Not done' }); Title = "$($_.Target)$(if (-not $ok) { ": $($_.Result)" })"; Detail = $_.Result } }) + $note }
$next = if ($DryRun) { "Preview ready: $($todo.Count) fix$(if ($todo.Count -ne 1) { 'es' }).", 'Cleanup' }
        elseif ($rem) { 'Some items could not be put right (see Findings).', 'Verify' }
        else { "Put right: $($todo.Count). $(if (@($todo | Where-Object { $_.Kind -notin 'Notify', 'Browser' }).Count) { 'Restart, then verify.' } else { 'Verify it.' })", 'Verify' }
$code = [int]($rem.Count -gt 0)
Write-ToolkitResult -Folder $out -Tool Cleanup -ExitCode $code -Verdict $(if ($DryRun) { 'Amber' } elseif ($rem) { 'Red' } elseif ($wait) { 'Amber' } else { 'Green' }) -DryRun $DryRun -Targets $wanted `
    -Findings $rows -NextStep $next[0] -NextAction $next[1] -SummaryPath (Join-Path $out 'cleanup-summary.txt')
Write-ToolkitProgress 100 'Finished'
exit $code
} catch {
    # Without this, PowerShell would leave with exit code 0 as if all was well
    Write-TriageLog "Stopped by an unexpected error: $($_.Exception.Message) ($(@($_.InvocationInfo.ScriptName -split '[\\/]')[-1]) line $($_.InvocationInfo.ScriptLineNumber)). What was done until then is listed above. Run it again." -Level ERROR
    exit 16
} finally { if ($isAdmin -and -not (Dismount-UserHives)) { Write-TriageLog 'The registry of a user who is not signed in is still open. Restart this PC before that user signs in.' -Level WARN } }
