<#
.SYNOPSIS
    A second opinion from a virus scanner that Microsoft makes: Defender, or the Safety
    Scanner (msert.exe) where another virus protection is in charge. The toolkit fetches it.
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
        return [pscustomobject]@{ Path = $f; Good = (Test-MicrosoftFile $f); Made = [IO.File]::GetLastWriteTime($f) }
    }
}

function Test-MicrosoftFile([string]$Path) {
    $s = Get-SignatureSummary $Path
    return $s.Status -eq 'Valid' -and "$($s.Signer)" -match '(^|, )O=Microsoft Corporation(,|$)'
}

$script:ScannerDays = 10      # Microsoft lets a copy work for this long
# shortcut: the 64-bit one. A 32-bit Windows needs LinkId=212733; add it when such a PC turns up.
$script:ScannerUrl = 'https://go.microsoft.com/fwlink/?LinkId=212732'

function Save-SafetyScanner {
    # Fetches a new msert.exe from Microsoft (about 230 MB) and puts it next to the toolkit, if Microsoft signed it. Returns what Find-SafetyScanner says about it.
    param([Parameter(Mandatory)][string]$Folder, [string]$Url = $script:ScannerUrl, [int]$From = 2, [int]$To = 10)
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]3072      # TLS 1.2: older Windows would start with less
    $new = Join-Path $Folder 'msert.exe.new'; $to1 = Join-Path $Folder 'msert.exe'; $answer = $null; $file = $null
    try {
        $q = [Net.WebRequest]::Create($Url); $q.Timeout = 30000; $q.ReadWriteTimeout = 60000; $q.UserAgent = 'RMM-Toolkit'
        $answer = $q.GetResponse(); $size = [long]$answer.ContentLength; $in = $answer.GetResponseStream()
        $file = [IO.File]::Create($new); $part = New-Object byte[] 1MB; $have = 0L; $clock = [Diagnostics.Stopwatch]::StartNew()
        while (($n = $in.Read($part, 0, $part.Length)) -gt 0) {
            $file.Write($part, 0, $n); $have += $n
            if ($have -gt 1GB) { throw 'the file is much larger than it should be' }
            if ($clock.ElapsedMilliseconds -gt 1000) { $clock.Restart(); Write-ToolkitProgress ([int]($From + ($To - $From) * $(if ($size -gt 0) { $have / $size } else { 0.5 }))) "Downloading Microsoft's scanner: $([int]($have / 1MB))$(if ($size -gt 0) { " of $([int]($size / 1MB))" }) MB" -NoLog }
        }
        $file.Close(); $file = $null
        if ($size -gt 0 -and $have -ne $size) { throw "the download broke off after $([int]($have / 1MB)) MB" }
        # Who sent it does not matter, only who signed it
        if (-not (Test-MicrosoftFile $new)) { throw 'what came is not signed by Microsoft' }
        Move-Item -LiteralPath $new -Destination $to1 -Force -ErrorAction Stop
    } finally { if ($file) { $file.Close() }; if ($answer) { $answer.Close() }; if ([IO.File]::Exists($new)) { [IO.File]::Delete($new) } }
    Find-SafetyScanner $Folder
}

function Get-ScannerChoice {
    <#
        Pure. Which scanner can do it here? Status = Get-DefenderStatus. Result: Defender, SafetyScanner or '' with Why.
        Fetch = the Safety Scanner has to be downloaded first. Where another virus protection is in charge Defender
        can't be relied on, even if it says that it is there.
    #>
    param($Status, $Stick, [string]$Wanted = 'Auto', [bool]$Online = $false, [datetime]$Now = (Get-Date))
    $pick = { param($n, $w = '', $fetch = $false) [pscustomobject]@{ Name = $n; Why = $w; Fetch = $fetch } }
    $other = [string]@(Get-Prop $Status 'Others' | Where-Object { $_ -and $_.On } | ForEach-Object { $_.Name })[0]
    $ready = (Get-Prop $Status 'Available') -and (Get-Prop $Status 'AMServiceEnabled') -and "$(Get-Prop $Status 'AMRunningMode')" -match '^(Normal|Passive|EDR|SxS)'
    $bring = "Put this PC online: the toolkit then downloads Microsoft's scanner by itself. It stays next to the toolkit and works for $script:ScannerDays days, also on PCs that are offline."
    if ($Wanted -eq 'SafetyScanner' -or ($Wanted -eq 'Auto' -and ($other -or -not $ready))) {
        if ($Stick -and $Stick.Good -and $Stick.Made -gt $Now.AddDays(-$script:ScannerDays)) { return & $pick 'SafetyScanner' }
        if ($Online) { return & $pick 'SafetyScanner' '' $true }
        if ($Stick -and -not $Stick.Good) { return & $pick '' "The msert.exe next to the toolkit is not signed by Microsoft, so it was not started: $($Stick.Path). $bring" }
        if ($Stick) { return & $pick '' "The msert.exe next to the toolkit is from $($Stick.Made.ToString('yyyy-MM-dd')) and no longer works. $bring" }
        if ($Wanted -eq 'SafetyScanner') { return & $pick '' "There is no msert.exe next to the toolkit. $bring" }
    }
    if ($ready) { return & $pick 'Defender' }
    if ($other) { return & $pick '' "$other is in charge of virus protection on this PC, so Microsoft Defender can't scan. $bring" }
    & $pick '' "Microsoft Defender is not running on this PC. $bring"
}

function Get-FoundFiles {
    # Pure apart from Exists. Of what a scanner names, the files that can be moved away. An archive counts as a whole, but not a mailbox or the like: more hangs on it than the one bad mail.
    param([string[]]$Items, [scriptblock]$Exists = { param($p) [IO.File]::Exists($p) })
    @(foreach ($i in $Items) {
        $p, $inner = "$i" -split '->', 2
        if ($p -notmatch '^[A-Za-z]:\\' -or ($inner -and $p -notmatch '\.(zip|rar|7z|cab|iso|img|gz|tar|jar|exe|msi|dll|scr|js|vbs|lnk|docm?|docx|xlsm?|xlsx|pdf|html?)$')) { continue }
        if (& $Exists $p) { $p }
    }) | Select-Object -Unique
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

function Test-DefenderSwitch {
    # Pure. Is this find only the setting that keeps Defender off, while another virus protection is on? Then that is how it should be. Status = Get-DefenderStatus
    param($Found, $Status)
    $Found.Name -like '*DefenderTampering*' -and $Found.Items.Count -and -not @($Found.Items | Where-Object { $_ -notmatch '^hklm\\software\\microsoft\\windows defender\\+Disable(AntiSpyware|AntiVirus)$' }).Count -and
        [bool]@(Get-Prop $Status 'Others' | Where-Object { $_ -and $_.On }).Count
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
