<#
.SYNOPSIS
    A second opinion from a virus scanner that Microsoft makes: Defender, which is on
    every PC, or the Safety Scanner (msert.exe) when the technician brought it along.
    The toolkit knows remote tools and how they hide; a virus scanner knows malware.
    Needs RMMToolkit.Common.psm1. The readers of the scanners' own texts are pure.
#>
Set-StrictMode -Version 2.0

function Find-DefenderTool {
    # The newest MpCmdRun.exe: updates of Defender live next to the one Windows came with
    $new = @(Get-ChildItem -LiteralPath "$env:ProgramData\Microsoft\Windows Defender\Platform" -Directory -ErrorAction SilentlyContinue | Sort-Object { try { [version]($_.Name -replace '-', '.') } catch { [version]'0.0' } } -Descending |
        ForEach-Object { Join-Path $_.FullName 'MpCmdRun.exe' })
    foreach ($f in $new + "$env:ProgramFiles\Windows Defender\MpCmdRun.exe") { if ([IO.File]::Exists($f)) { return $f } }
}

function Find-SafetyScanner {
    # msert.exe next to the toolkit or on the top of the stick. Only a copy that Microsoft signed gets started.
    param([string]$Folder)
    foreach ($d in @($Folder, [IO.Path]::GetDirectoryName($Folder.TrimEnd('\', '/')))) {
        if (-not $d) { continue }
        $f = [IO.Path]::Combine($d, 'msert.exe'); if (-not [IO.File]::Exists($f)) { continue }
        $s = Get-SignatureSummary $f
        if ($s.Status -eq 'Valid' -and "$($s.Signer)" -match '(^|, )O=Microsoft Corporation(,|$)') { return [pscustomobject]@{ Path = $f; Good = $true; Made = [IO.File]::GetLastWriteTime($f) } }
        return [pscustomobject]@{ Path = $f; Good = $false; Made = [IO.File]::GetLastWriteTime($f) }
    }
}

function Get-ScannerChoice {
    # Pure. Which scanner can do it here? Status = Get-DefenderStatus. Result: Defender, SafetyScanner or '' with Why.
    param($Status, $Stick, [string]$Wanted = 'Auto')
    $pick = { param($n, $w = '') [pscustomobject]@{ Name = $n; Why = $w } }
    $ready = (Get-Prop $Status 'Available') -and (Get-Prop $Status 'AMServiceEnabled') -and "$(Get-Prop $Status 'AMRunningMode')" -match '^(Normal|Passive|EDR|SxS)'
    $bring = 'Download "Microsoft Safety Scanner" from microsoft.com on another PC and put msert.exe next to Launch.bat. It works for 10 days.'
    if ($Wanted -eq 'SafetyScanner' -or ($Wanted -eq 'Auto' -and -not $ready)) {
        if ($Stick -and $Stick.Good) { return & $pick 'SafetyScanner' }
        if ($Stick) { return & $pick '' "The msert.exe next to the toolkit is not signed by Microsoft, so it was not started: $($Stick.Path)" }
        if ($Wanted -eq 'SafetyScanner') { return & $pick '' "There is no msert.exe next to the toolkit. $bring" }
    }
    if ($ready) { return & $pick 'Defender' }
    $other = [string]@(Get-Prop $Status 'Others' | Where-Object { $_ -and $_.On } | ForEach-Object { $_.Name })[0]
    if ($other) { return & $pick '' "$other is in charge of virus protection on this PC, so Microsoft Defender can't scan. Run a full scan with $other, or: $bring" }
    & $pick '' "Microsoft Defender is not running on this PC, probably because another virus protection is in charge. Scan with that one, or: $bring"
}

function ConvertFrom-DefenderText {
    # What MpCmdRun prints when it only lists what it finds: Name, Items
    param([string]$Text)
    $now = $null
    foreach ($l in ($Text -split '\r?\n')) {
        if ($l -match '^\s*Threat\s*:\s*(.+?)\s*$') { if ($now) { $now }; $now = [pscustomobject]@{ Name = $Matches[1]; Items = @() } }
        elseif ($now -and $l -match '^\s+(file|containerfile|regkey|regkeyvalue|process|service|taskscheduler|startup|runkey|folder|webfile|amsi|behavior|internalbehavior)\s*:\s*(.+?)\s*$') { $now.Items += $Matches[2] }
    }
    if ($now) { $now }
}

function ConvertFrom-SafetyScannerLog {
    # The last run in msert.log: Finished, Code, Found (Name, Items = files and so on, Running), Lines
    param([string]$Text)
    $all = @($Text -split '\r?\n'); $from = 0
    for ($i = 0; $i -lt $all.Count; $i++) { if ($all[$i] -match '^Started On ') { $from = $i } }
    $mine = @($all | Select-Object -Skip $from | Where-Object { $_.Trim() -and $_ -notmatch '^-+$' })
    $code = @($mine | ForEach-Object { if ($_ -match '^Return code:\s*(-?\d+)') { [int]$Matches[1] } })[-1]
    $found = [ordered]@{}; $now = $null
    foreach ($l in $mine) {
        if ($l -match '^(?:Found|->Threat|Threat Detected:)\s*:?\s*([A-Za-z]+:[^\s,]+)') {
            if (-not $found.Contains($Matches[1])) { $found[$Matches[1]] = [pscustomobject]@{ Name = $Matches[1]; Items = @(); Running = $false } }
            $now = $found[$Matches[1]]
        } elseif ($now -and $l -match '^\s+([a-z]+)://(.+?)\s*$') {
            if ($Matches[1] -eq 'process') { $now.Running = $true } elseif ($now.Items -notcontains $Matches[2]) { $now.Items += $Matches[2] }
        } elseif ($l -notmatch '^\s') { $now = $null }
    }
    [pscustomobject]@{ Finished = $null -ne $code; Code = $code; Lines = $mine; Found = @($found.Values) }
}

function Get-Detections {
    # What Defender itself has on record since a moment, one line per thing found. Name, Items, Done (dealt with), Ran
    param([datetime]$Since)
    $threats = @{}; foreach ($t in (Get-MpThreat -ErrorAction SilentlyContinue)) { $threats["$($t.ThreatID)"] = $t }
    foreach ($d in (Get-MpThreatDetection -ErrorAction SilentlyContinue)) {
        $when = @($d.LastThreatStatusChangeTime, $d.InitialDetectionTime | Where-Object { $_ } | Sort-Object)[-1]
        if (-not $when -or $when -lt $Since) { continue }
        $t = $threats["$($d.ThreatID)"]
        [pscustomobject]@{ Name = $(if ($t) { [string]$t.ThreatName } else { "threat $($d.ThreatID)" }); Items = @($d.Resources | ForEach-Object { "$_" -replace '^[a-z]+:_', '' })
            Done = [bool]($d.ActionSuccess -and $d.ThreatStatusID -in 2, 3, 4, 6); Ran = [bool]($t -and $t.DidThreatExecute) }
    }
}

function Invoke-Scanner {
    <#
        Runs a scanner and waits, with a sign of life every few seconds. Killed when
        it takes too long. Returns Code (or $null), Text and Seconds.
    #>
    param([string]$Path, [string]$Arguments, [int]$Minutes, [string]$What, [int]$From, [int]$To)
    $si = New-Object Diagnostics.ProcessStartInfo; $si.FileName = $Path; $si.Arguments = $Arguments
    $si.UseShellExecute = $false; $si.CreateNoWindow = $true; $si.RedirectStandardOutput = $true
    Write-ToolkitProgress $From $What
    $clock = [Diagnostics.Stopwatch]::StartNew(); $p = [Diagnostics.Process]::Start($si); $text = $p.StandardOutput.ReadToEndAsync()
    while (-not $p.WaitForExit(5000)) {
        if ($clock.Elapsed.TotalMinutes -gt $Minutes) { & "$env:SystemRoot\System32\taskkill.exe" /PID $p.Id /T /F *> $null; return [pscustomobject]@{ Code = $null; Text = ''; Seconds = [int]$clock.Elapsed.TotalSeconds } }
        # No scanner says how far it is, so the bar only creeps: half of what is left every 5 minutes
        Write-ToolkitProgress ([int]($To - ($To - $From) * [Math]::Pow(0.5, $clock.Elapsed.TotalMinutes / 5))) $What -NoLog
    }
    [pscustomobject]@{ Code = $p.ExitCode; Text = $(if ($text.Wait(5000)) { $text.Result } else { '' }); Seconds = [int]$clock.Elapsed.TotalSeconds }
}
