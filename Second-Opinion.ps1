#Requires -Version 5.1
<#
.SYNOPSIS
    Has a virus scanner that Microsoft makes look over this PC, and puts its answer next
    to the toolkit's own results.

.DESCRIPTION
    Microsoft Defender when it runs on this PC. Its signatures are updated first if the PC is online. Folders that
    Defender was told to ignore are looked at as well: attackers add such exceptions.
    When another virus protection is in charge: Microsoft Safety Scanner (msert.exe). The toolkit downloads
    it from Microsoft (about 230 MB) and keeps it next to itself; a copy older than 10 days no longer works
    and is fetched again. Only a copy signed by Microsoft is started.

    Defender treats what it finds the way it always does, normally by moving it to its quarantine.
    In ignored folders, and with the Safety Scanner, things are only listed: the next scan of the toolkit
    offers each of these files with a tick, and what is ticked goes to the evidence folder.

.PARAMETER Scan
    Quick (places where malware usually sits, some minutes) or Full (every file, can take hours).

.PARAMETER Scanner
    Auto (default), Defender or SafetyScanner.

.PARAMETER MaxMinutes
    Stop the scan after this many minutes. Default: 90 for a quick scan, 600 for a full one.

.EXAMPLE
    .\Second-Opinion.ps1
    .\Second-Opinion.ps1 -Scan Full

.NOTES
    Exit code: 0 = nothing found, 2 = something found, 1 = the scan did not finish,
    10 = not administrator, 17 = no scanner can be used here.
#>
[CmdletBinding()]
param(
    [ValidateSet('Quick', 'Full')][string]$Scan = 'Quick',
    [ValidateSet('Auto', 'Defender', 'SafetyScanner')][string]$Scanner = 'Auto',
    [ValidateRange(0, 6000)][int]$MaxMinutes = 0,
    [string]$OutputRoot = 'C:\Users\Public\RMM-Triage',
    [string]$ProgressFile = ''
)

$ErrorActionPreference = 'Continue'
foreach ($m in 'Common', 'Settings', 'Scanner') { Import-Module (Join-Path $PSScriptRoot "lib\RMMToolkit.$m.psm1") -Force -DisableNameChecking }
$out = Initialize-TriageOutput -Root $OutputRoot -Label 'second-opinion' -ProgressFile $ProgressFile
Write-TriageLog "Second-Opinion | Host $env:COMPUTERNAME | Scan=$Scan | Scanner=$Scanner"
if (-not (Test-IsAdmin)) { Write-TriageLog 'Must be run as Administrator. Nothing was scanned.' -Level ERROR; exit 10 }

$findings = [System.Collections.Generic.List[object]]::new(); $notes = [System.Collections.Generic.List[string]]::new()
function Add-Found($Severity, $Title, $Detail) { $findings.Add((New-Finding -Severity $Severity -Category 'Virus scan' -Title $Title -Detail $Detail)); Write-TriageLog "[$Severity] $Title $Detail" -Level $(if ($Severity -eq 'High') { 'HIGH' } elseif ($Severity -eq 'Medium') { 'WARN' } else { 'INFO' }) }
# The files among it that can be moved away: the next scan of the toolkit offers them with a tick
$finds = [System.Collections.Generic.List[object]]::new(); $script:byHand = $false
function Add-Files($Name, $Items) {
    # Returns whether all of it can be ticked
    $files = @(Get-FoundFiles $Items); $can = 0
    foreach ($p in $files) { $sha = Get-FileHashSafe $p; if (New-VirusFix $p $sha) { $can++ }; if (@($finds | Where-Object { $_.Path -eq $p }).Count -eq 0 -and $sha) { $finds.Add([pscustomobject]@{ Name = $Name; Path = $p; Sha = $sha }) } }
    $all = $files.Count -gt 0 -and $can -eq $files.Count; if (-not $all) { $script:byHand = $true }
    return $all
}

Write-ToolkitProgress 2 'Looking for a scanner'
$status = Get-DefenderStatus; $stick = Find-SafetyScanner $PSScriptRoot
$use = Get-ScannerChoice -Status $status -Stick $stick -Wanted $Scanner -Online ([bool]@(Get-OnlineAdapters).Count)
if (-not $use.Name) { Write-TriageLog $use.Why -Level ERROR; exit 17 }
if ($use.Fetch) {
    Write-TriageLog "Another virus protection is in charge here, or Defender does not run. Downloading Microsoft Safety Scanner (about 230 MB)"
    try { $stick = Save-SafetyScanner -Folder $PSScriptRoot } catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; Write-TriageLog "Microsoft's scanner could not be downloaded: $($e.Message)" -Level ERROR; exit 17 }
    Write-TriageLog "Downloaded: $($stick.Path)"
}
$name = if ($use.Name -eq 'Defender') { 'Microsoft Defender' } else { 'Microsoft Safety Scanner' }
$start = Get-Date; $done = $false; $limit = if ($MaxMinutes) { $MaxMinutes } elseif ($Scan -eq 'Full') { 600 } else { 90 }; $kind = $Scan.ToLowerInvariant()

if ($use.Name -eq 'Defender') {
    $exe = Find-DefenderTool
    if (-not $exe) { Write-TriageLog 'MpCmdRun.exe, the program that starts a Defender scan, is missing.' -Level ERROR; exit 17 }
    if (@(Get-OnlineAdapters).Count) {
        $u = Invoke-Scanner -Path $exe -Arguments '-SignatureUpdate' -Minutes 10 -What 'Updating the signatures' -From 4 -To 12
        if ($u.Code -ne 0) { $notes.Add('The signatures could not be updated.') }
    } else { $notes.Add('The PC is offline, so the signatures could not be updated.') }
    $now = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($now) { $notes.Add("Signatures from $($now.AntivirusSignatureLastUpdated), version $($now.AntivirusSignatureVersion)."); if ($now.AntivirusSignatureAge -gt 14) { Add-Found 'Medium' "The signatures are $($now.AntivirusSignatureAge) days old" 'New malware is not recognised. Put the PC online and scan again.' } }
    Write-TriageLog "$name, $kind scan"
    $s = Invoke-Scanner -Path $exe -Arguments "-Scan -ScanType $(if ($Scan -eq 'Full') { 2 } else { 1 })" -Minutes $limit -What "$name is scanning" -From 12 -To 80
    $s.Text | Set-Content (Join-Path $out 'defender-output.txt') -Encoding UTF8
    $done = $s.Code -in 0, 2       # 2 = found something, or failed; told apart below
    $found = @(Get-Detections -Since $start)
    foreach ($f in $found) {
        Add-Found $(if ($f.Done) { 'Medium' } else { 'High' }) "$name found $($f.Name)$(if ($f.Done) { ' and dealt with it' } else { ', and it is still there' })" "$(($f.Items | Select-Object -First 5) -join '; ')$(if ($f.Ran) { ' It has been running.' })$(if (-not $f.Done) { ' Open Windows Security > Protection history and let it remove this.' })"
    }
    if ($s.Code -eq 2 -and -not $found) { $done = $false; $notes.Add("Defender reported a problem: $((@($s.Text -split '\r?\n' | Where-Object { $_ -match 'fail|error|0x8' }) | Select-Object -First 2) -join ' ')") }
    if ($null -eq $s.Code) { $notes.Add("The scan was stopped after $limit minutes."); & $exe -Scan -Cancel *> $null }
    # What Defender was told to ignore. A whole drive would be a full scan of its own.
    $skip = @($status.ExclusionPath | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Where-Object { Test-Path $_ -ErrorAction SilentlyContinue })
    foreach ($p in ($skip | Where-Object { $_ -match '^[A-Za-z]:\\[^"*?]*[^"*?\\]\\?$' } | Select-Object -First 20)) {
        $x = Invoke-Scanner -Path $exe -Arguments "-Scan -ScanType 3 -File `"$($p.TrimEnd('\'))`" -DisableRemediation" -Minutes 30 -What "Scanning a folder Defender ignores: $p" -From 80 -To 95
        $x.Text | Add-Content (Join-Path $out 'defender-output.txt') -Encoding UTF8
        $list = @(ConvertFrom-DefenderText $x.Text); foreach ($f in $list) { $can = Add-Files $f.Name $f.Items; Add-Found 'High' "$name found $($f.Name) in a place it was told to ignore" "$(($f.Items | Select-Object -First 5) -join '; '). Nothing was removed$(if ($can) { ' yet: scan with the toolkit and tick it. Take the exception away, too' } else { ': take the exception away first (see the scan), then scan again' })." }
        if ($x.Code -eq 2 -and -not $list) { Add-Found 'High' "$name found something in $p, which it was told to ignore" 'See defender-output.txt.' } elseif ($x.Code -notin 0, 2) { $notes.Add("Could not be scanned: $p") }
    }
    $blind = @(@($skip | Where-Object { $_ -notmatch '^[A-Za-z]:\\[^"*?]*[^"*?\\]\\?$' }) + @($status.ExclusionProcess | ForEach-Object { "files opened by $_" }) + @($status.ExclusionExtension | ForEach-Object { "all .$("$_".TrimStart('.')) files" }))
    if ($blind) { Add-Found 'Medium' "$name was told to ignore: $(($blind | Select-Object -First 6) -join ', ')" 'This scan says nothing about them. Take these exceptions away (see the scan of the toolkit) and scan again.' }
} else {
    $notes.Add("msert.exe from $($stick.Made.ToString('yyyy-MM-dd')).")
    $log = "$env:SystemRoot\debug\msert.log"
    Write-TriageLog "$name, $kind scan"
    # /N = only list, /Q = no window, /F = every file
    $s = Invoke-Scanner -Path $stick.Path -Arguments "/Q /N$(if ($Scan -eq 'Full') { ' /F' })" -Minutes $limit -What "$name is scanning" -From 5 -To 95
    $text = if ([IO.File]::Exists($log) -and [IO.File]::GetLastWriteTime($log) -ge $start) { [IO.File]::ReadAllText($log) } else { '' }
    $r = ConvertFrom-SafetyScannerLog $text; $r.Lines | Set-Content (Join-Path $out 'msert-output.txt') -Encoding UTF8
    $done = $r.Finished -and $r.Code -in 0, 6, 7, 8, 9, 10, 11, 12, 13
    foreach ($f in $r.Found) {
        if (Test-DefenderSwitch $f $status) { $notes.Add("It also named the setting that keeps Microsoft Defender off. That is normal here: $(@($status.Others | Where-Object { $_.On })[0].Name) is in charge."); continue }
        $can = Add-Files $f.Name $f.Items; Add-Found 'High' "$name found $($f.Name)" "$(if ($f.Items) { "$(($f.Items | Select-Object -First 5) -join '; '). " })$(if ($f.Running) { 'It is running. ' })Nothing was removed$(if ($can) { ' yet: scan with the toolkit and tick it' } else { ". Start $($stick.Path) by hand to have it removed" })."
    }
    if ($done -and $r.Code -ne 0 -and -not $r.Found) { Add-Found 'High' "$name found something (code $($r.Code))" "See msert-output.txt. Start $($stick.Path) by hand to have it removed." }
    if ($null -eq $s.Code) { $notes.Add("The scan was stopped after $limit minutes.") } elseif (-not $done) { $notes.Add("It ended with code $($s.Code). See msert-output.txt.") }
}

if ($done -or $finds.Count) { Save-VirusFinds -OutputRoot $OutputRoot -Scanner $name -Finds $finds }
$bad = @($findings | Where-Object { $_.Severity -eq 'High' }); $hits = @($findings | Where-Object { $_.Title -match ' found ' })
$minutes = [Math]::Max(1, [int]((Get-Date) - $start).TotalMinutes)
$next = if ($bad) { "$name found $($bad.Count) thing$(if ($bad.Count -ne 1) { 's' }) that need$(if ($bad.Count -eq 1) { 's' }) your attention." } elseif ($hits) { "$name found $($hits.Count) thing$(if ($hits.Count -ne 1) { 's' }) and dealt with $(if ($hits.Count -eq 1) { 'it' } else { 'them' }). Scan once more to be sure." }
    elseif (-not $done) { "$name did not finish its scan. $(@($notes)[-1])" } elseif ($findings.Count) { "$name found nothing, but it could not look everywhere." } else { "$name found nothing ($kind scan, $minutes minute$(if ($minutes -ne 1) { 's' }))." }
$code = if ($hits) { 2 } elseif ($done) { 0 } else { 1 }
foreach ($n in $notes) { $findings.Add((New-Finding -Severity 'Info' -Category 'Virus scan' -Title $n)) }
$sum = @("SECOND OPINION - $name", '==============', "Computer name : $env:COMPUTERNAME", "Date/time     : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')", "Scan          : $kind, $minutes min", '', "Result: $next", '') + @($findings | ForEach-Object { "  [$($_.Severity)] $($_.Title) $($_.Detail)" })
$sum | Set-Content (Join-Path $out 'second-opinion.txt') -Encoding UTF8
Write-TriageLog $next -Level $(if ($bad) { 'HIGH' } elseif ($code) { 'WARN' } else { 'OK' })
Write-ToolkitResult -Folder $out -Tool Scanner -ExitCode $code -Verdict $(if ($bad) { 'Red' } elseif ($code -or @($findings | Where-Object { $_.Severity -eq 'Medium' }).Count) { 'Amber' } else { 'Green' }) -Targets (@($name) + @(if (-not $script:byHand) { $finds | ForEach-Object { (New-VirusFix $_.Path $_.Sha).Id } })) -Findings $findings -NextStep $next -SummaryPath (Join-Path $out 'second-opinion.txt')
Write-ToolkitProgress 100 'Finished'
exit $code
