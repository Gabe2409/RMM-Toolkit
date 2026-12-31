#Requires -Version 5.1
<#
    RMMToolkit.Improve.psm1
    -----------------------
    The improvement file: what worked and what didn't in one job, without
    anything about the customer, so the toolkit can get better.

    Nothing in it is copied from the PC. The toolkit looks up which of its own
    sentences (they are public, in these scripts) a message was made from, and
    writes that sentence down with a * where a name or path was filled in.
    What it can't trace back to a sentence of its own becomes a *. Besides that
    there are only numbers, yes/no, keys of known remote tools, error codes and
    checksums of programs that were rated High.

    The file stays in the toolkit's own folder. Nothing is sent anywhere.
    Needs RMMToolkit.Common.psm1 and RMMToolkit.JobFile.psm1 to be imported first.
#>

Set-StrictMode -Version 2.0

function ConvertTo-OwnText {
    # Pure: the literal parts of a string in a script, as the text with * and as a pattern for what it can become
    param([string]$Raw, [int]$Start, $Holes)
    $parts = [System.Collections.Generic.List[string]]::new(); $at = 0
    foreach ($h in $Holes) { $s = $h[0] - $Start; if ($s -lt $at) { continue }; $parts.Add($Raw.Substring($at, $s - $at)); $at = $h[1] - $Start }
    $parts.Add($Raw.Substring($at))
    $parts = @($parts | ForEach-Object { $_ -replace '`r|`n', ' ' -replace '`(.)', '$1' -replace '""', '"' })
    [pscustomobject]@{ Text = ($parts -join '*'); Letters = (($parts -join '') -replace '[^A-Za-z]').Length; Pattern = '^' + (@($parts | ForEach-Object { [regex]::Escape($_) }) -join '.*') + '$'; Head = $parts[0] }
}

function Get-OwnTexts {
    # Every sentence in the toolkit's own scripts: Exact, and Filled for those with something filled in, by their first letters
    param([Parameter(Mandatory)][string]$Root)
    $exact = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal); $filled = @{}
    foreach ($f in @(Get-ChildItem -LiteralPath $Root -Filter '*.ps1') + @(Get-ChildItem -LiteralPath (Join-Path $Root 'lib') -Filter '*.psm1')) {
        $tokens = $null; $bad = $null
        [void][Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$bad)
        $todo = New-Object 'System.Collections.Generic.Queue[object]'
        foreach ($t in $tokens) { if ($t -is [Management.Automation.Language.StringToken]) { $todo.Enqueue($t) } }
        while ($todo.Count) {
            $t = $todo.Dequeue()
            if ("$($t.Kind)" -match '^(HereString|Generic)') { continue }
            if ($t -isnot [Management.Automation.Language.StringExpandableToken] -or -not $t.NestedTokens) { [void]$exact.Add($t.Value); continue }
            $holes = [System.Collections.Generic.List[object]]::new(); $depth = 0; $from = 0
            foreach ($n in $t.NestedTokens) {
                if ($n -is [Management.Automation.Language.StringToken]) { $todo.Enqueue($n) }
                if ($n.Kind -in 'DollarParen', 'LParen', 'AtParen') { if (-not $depth) { $from = $n.Extent.StartOffset }; $depth++ }
                elseif ($n.Kind -eq 'RParen') { $depth--; if (-not $depth) { $holes.Add(@($from, $n.Extent.EndOffset)) } }
                elseif (-not $depth) { $holes.Add(@($n.Extent.StartOffset, $n.Extent.EndOffset)) }
            }
            $own = ConvertTo-OwnText -Raw $t.Extent.Text.Substring(1, $t.Extent.Text.Length - 2) -Start ($t.Extent.StartOffset + 1) -Holes $holes
            if ($own.Letters -lt 6) { continue }      # "*: *" says nothing
            $key = if ($own.Head.Length -ge 3) { $own.Head.Substring(0, 3) } else { '' }
            if (-not $filled[$key]) { $filled[$key] = [System.Collections.Generic.List[object]]::new() }
            $filled[$key].Add($own)
        }
    }
    [pscustomobject]@{ Exact = $exact; Filled = $filled }
}

function Get-OwnText {
    <#
        Which of the toolkit's own sentences is this? Always returns text from the scripts, never from the PC.
        A list ("a, b; c") or "name: reason" is looked up piece by piece. A single word counts only in front of
        a colon ("Folder: ..."): on its own it could be somebody's name. -Words: also single words, for texts that
        the toolkit puts together from its own words alone.
    #>
    param([string]$Text, [Parameter(Mandatory)]$Own, [switch]$Piece, [switch]$Words)
    $Text = ($Text -replace '\s+', ' ').Trim()
    if (-not $Text) { return '' }
    if ($Own.Exact.Contains($Text) -and ($Words -or $Text -match '[A-Za-z]{2}.* .*[A-Za-z]{2}')) { return $Text }
    $best = $null
    foreach ($key in $(if ($Text.Length -ge 3) { $Text.Substring(0, 3) }), '') {
        if ($null -eq $key -or -not $Own.Filled[$key]) { continue }
        foreach ($x in $Own.Filled[$key]) { if ((-not $best -or $x.Letters -gt $best.Letters) -and $Text -cmatch $x.Pattern) { $best = $x } }
    }
    if ($best) { return $best.Text }
    if ($Piece) { return '*' }
    $m = [regex]::Match($Text, '^([^:\\]{2,60}): (.+)$')
    $lead = ''; $rest = $Text
    if ($m.Success) { $w = $m.Groups[1].Value; $lead = $(if ($Own.Exact.Contains($w)) { $w } else { Get-OwnText -Text $w -Own $Own -Piece }) + ': '; $rest = $m.Groups[2].Value }
    $pieces = @($rest -split '; |, ' | Select-Object -First 12 | ForEach-Object { Get-OwnText -Text $_ -Own $Own -Piece -Words:$Words })
    $out = $lead + (@($pieces | Select-Object -Unique) -join ', ')
    if ($out -match '[A-Za-z]') { $out } else { '*' }
}

function Get-ErrorCodes {
    # Pure: only the codes of an error message: 0x80070005, exit code 1603
    param([string]$Text)
    @([regex]::Matches($Text, '\b0x[0-9A-Fa-f]{8}\b') | ForEach-Object { $_.Value.ToLowerInvariant() }) + @([regex]::Matches($Text, '(?i)\b(?:exit code|error|code) (\d{1,5})\b') | ForEach-Object { $_.Groups[1].Value }) | Select-Object -Unique
}

function Group-Rows {
    # The same row several times becomes one with a count
    param($Rows, [string]$Count = 'Times')
    foreach ($g in ($Rows | Where-Object { $_ } | Group-Object { $_ | ConvertTo-Json -Compress -Depth 4 })) { $g.Group[0] | Add-Member -NotePropertyName $Count -NotePropertyValue $g.Count -PassThru }
}

function Read-JobRuns {
    # The runs of this job as they were saved: result, steps, warnings of the log, duration
    param([Parameter(Mandatory)][string]$OutputRoot)
    foreach ($d in (Get-JobFolders -OutputRoot $OutputRoot)) {
        $r = [IO.File]::ReadAllText((Join-Path $d.Folder 'result.json')) | ConvertFrom-Json
        $steps = @(); $f = Join-Path $d.Folder 'actions.csv'; if ([IO.File]::Exists($f)) { $steps = @(Import-Csv -LiteralPath $f -Encoding UTF8) }
        $log = @(); $f = Join-Path $d.Folder 'technician-log.txt'
        if ([IO.File]::Exists($f)) {
            # The run in progress still writes to it
            $in = New-Object IO.StreamReader((New-Object IO.FileStream($f, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')), [Text.Encoding]::UTF8)
            try { $log = @($in.ReadToEnd() -split '\r?\n' | Where-Object { $_ -match '^\S+ \S+ \[(WARN|ERROR) *\] (?!\[|REMAINING)' } | ForEach-Object { $_ -replace '^\S+ \S+ \[\w+ *\] ' }) } finally { $in.Dispose() }
        }
        $sec = -1; if ($d.Name -match '_(\d{8}-\d{6})$') { $sec = [int]($d.Time - [datetime]::ParseExact($Matches[1], 'yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture)).TotalSeconds }
        if ($sec -gt 86400) { $sec = -1 }      # the clock was changed meanwhile
        [pscustomobject]@{ Result = $r; Steps = $steps; Warnings = $log; Seconds = $sec }
    }
}

function New-ImprovementData {
    <#
        Pure. What one job says about the toolkit. Every text goes through Get-OwnText; everything else is a number,
        yes/no, a key from the public tool list, an error code or a checksum.
        Known = keys of the tools on the public lists. Marks = what the technician said about findings ("category|title").
    #>
    param($Runs = @(), [Parameter(Mandatory)]$Own, [string[]]$Known = @(), $Marks = @{}, $Windows = $null, [string]$Lists = '')
    $Runs = @($Runs | Where-Object { $_ })
    $text = { param($t) Get-OwnText -Text ([string]$t) -Own $Own }
    $word = { param($t) if ($Own.Exact.Contains([string]$t)) { [string]$t } else { '*' } }
    $version = { param($r) $v = [string](Get-Prop $r 'Version'); if ($v -match '^\d{1,3}(\.\d{1,3}){2}$') { $v } else { 'before 2.7.1' } }
    $key = { param($k) if ($k -like 'sc:*') { 'screenconnect' } elseif ($Known -contains $k) { $k } else { '*' } }
    $scans = @($Runs | Where-Object { $_.Result.Tool -eq 'Triage' }); $did = @($Runs | Where-Object { $_.Result.Tool -eq 'Cleanup' -and -not $_.Result.DryRun }); $checks = @($Runs | Where-Object { $_.Result.Tool -eq 'Verify' })
    $chosen = @($did | ForEach-Object { $_.Result.Targets } | Where-Object { $_ })

    $steps = foreach ($x in $Runs) {
        $r = $x.Result
        $kind = switch ($r.Tool) { 'Triage' { 'Scan' } 'Cleanup' { if ($r.DryRun) { 'Preview' } else { 'Remove' } } 'Verify' { 'Verify' } 'Undo' { 'Undo' } 'Scanner' { 'Second opinion' } default { '*' } }
        $what = @(@($r.Targets) | Where-Object { $_ } | ForEach-Object { Get-ResultGroup $_ } | Select-Object -Unique)
        $said = @(Group-Rows @($x.Warnings | ForEach-Object { [pscustomobject][ordered]@{ Text = (& $text $_); Codes = @(Get-ErrorCodes $_) } }))
        $parts = [ordered]@{}; $p = Get-Prop $r 'Seconds'; if ($p) { foreach ($n in $p.PSObject.Properties) { $parts[(& $word $n.Name)] = [double]$n.Value } }
        [pscustomobject][ordered]@{ Step = $kind; Toolkit = (& $version $r); What = $what; Result = (& $word $r.Verdict); ExitCode = [int]$r.ExitCode; Days = [int](Get-Prop $r 'Days'); Seconds = $x.Seconds; Parts = $parts; Warnings = $said }
    }
    # Each tool as the first scan saw it
    $seen = @{}
    $tools = foreach ($x in $scans) { foreach ($t in @($x.Result.Tools)) {
        $k = & $key $t.Key; if ($seen[[string]$t.Key]) { continue }; $seen[[string]$t.Key] = $true
        [pscustomobject][ordered]@{ Tool = $k; Rating = (& $word $t.Severity); Why = (Get-OwnText -Text ([string]$t.Why) -Own $Own -Words); Expected = [bool]$t.Trusted; CanBeRemoved = [bool]$t.Removable; Running = [bool]$t.Running; Removed = $chosen -contains $t.Key }
    } }
    $clients = foreach ($x in $scans) { foreach ($i in @($x.Result.Instances)) {
        if ($seen["sc:$($i.Id)"]) { continue }; $seen["sc:$($i.Id)"] = $true
        [pscustomobject][ordered]@{ Server = $(if ("$($i.CallbackHost)" -like '*.screenconnect.com') { 'rented from ScreenConnect' } else { 'own address' }); Type = $(if ("$($i.SessionType)" -in 'Access', 'Support', 'Meeting') { [string]$i.SessionType } else { '*' }); Expected = [bool]$i.Trusted; Removed = $chosen -contains "sc:$($i.Id)" }
    } }
    # Findings of all scans, the same one only once. Toolkit = the last version that found it, InLastScan = still found by the newest scan
    $all = @{}; $by = @{}; $now = @{}
    foreach ($x in $scans) { $now = @{}; foreach ($f in @($x.Result.Findings)) { if ($f) { $k = "$($f.Severity)|$($f.Category)|$($f.Title)"; $all[$k] = $f; $by[$k] = & $version $x.Result; $now[$k] = $true } } }
    $findings = foreach ($k in ($all.Keys | Sort-Object)) {
        $f = $all[$k]; $fix = Get-Prop $f 'Fix'
        [pscustomobject][ordered]@{ Rating = (& $word $f.Severity); Category = (& $word $f.Category); Text = (& $text $f.Title); InLastScan = $now.ContainsKey($k); Toolkit = $by[$k]; FromLog = [bool](Get-Prop $f 'Past'); CanBeFixed = [bool]$fix; Fixed = [bool]($fix -and $chosen -contains [string]$fix.Id); Marked = $(switch ($Marks["$($f.Category)|$($f.Title)"]) { 'wrong' { 'false alarm' } 'done' { 'dealt with' } default { '' } }) }
    }
    # Steps that didn't end with a plain "done"
    $odd = foreach ($x in $did) { foreach ($s in $x.Steps) {
        if ($s.Result -match '^(OK|Done|Saved|Removed|Stopped|Disabled|Uninstalled|Moved|already)') { continue }
        [pscustomobject][ordered]@{ Step = (& $word $s.Step); On = (& $text $s.Target); Result = (& $text $s.Result); Codes = @(@(Get-ErrorCodes $s.Result) + @(Get-Prop $s 'Code' | Where-Object { $_ -match '^[A-Za-z]{3,60} 0x[0-9a-f]{8}$' }) | Select-Object -Unique) }
    } }
    $still = foreach ($x in $checks) { foreach ($f in @($x.Result.Findings)) { if ($f) { [pscustomobject][ordered]@{ Toolkit = (& $version $x.Result); Text = (& $text $f.Title) } } } }
    $sums = foreach ($f in $all.Values) { if ($f.Severity -eq 'High' -and $f.Title -match '\.(exe|dll|msi|scr|com|bat|cmd|ps1|vbs|js|hta)$' -and "$(Get-Prop $f 'Detail')" -match 'SHA256 ([0-9A-Fa-f]{64})\b') { $Matches[1].ToUpperInvariant() } }

    [pscustomobject][ordered]@{
        About       = 'Improvement file of the RMM Toolkit. Shows what worked and what did not, for making the toolkit better. It holds nothing about the customer: a * stands for a name, path or address that was left out. It is not sent anywhere by itself.'
        Format      = 2
        Toolkit     = Get-ToolkitVersion
        Lists       = $(if ($Lists -match '^[\d.]{1,20}$') { $Lists } else { '*' })
        Windows     = $Windows
        Steps       = @($steps)
        Tools       = @($tools | Where-Object { $_ } | Sort-Object Tool)
        ScreenConnectClients = @(Group-Rows @($clients))
        Findings    = @(Group-Rows @($findings))
        NotDone     = @(Group-Rows @($odd))
        StillThereAfterRemoval = @(Group-Rows @($still))
        ProgramChecksums = @($sums | Where-Object { $_ } | Sort-Object -Unique)
    }
}

function ConvertTo-ImprovementText {
    # JSON with one entry per line, so that people can read it as well
    param([Parameter(Mandatory)]$Data)
    # Windows PowerShell writes ' & < > as codes
    $json = { param($x) [regex]::Replace((ConvertTo-Json -InputObject $x -Compress -Depth 6), '(?<!\\)\\u00(27|26|3c|3e)', { param($m) [string][char][Convert]::ToInt32($m.Groups[1].Value, 16) }) }
    $lines = foreach ($p in $Data.PSObject.Properties) {
        if ($p.Value -is [array]) { if ($p.Value.Count) { "  `"$($p.Name)`": [`r`n" + (@($p.Value | ForEach-Object { "    $(& $json $_)" }) -join ",`r`n") + "`r`n  ]" } else { "  `"$($p.Name)`": []" } }
        else { "  `"$($p.Name)`": $(& $json $p.Value)" }
    }
    "{`r`n" + ($lines -join ",`r`n") + "`r`n}`r`n"
}

function Get-WindowsFacts {
    # The kind of Windows, nothing that tells this PC from others
    $k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $safe = { param($x) if ("$x" -match '^[\w.-]{1,40}$') { [string]$x } else { '*' } }
    [pscustomobject][ordered]@{ Build = (& $safe ([Environment]::OSVersion.Version.Build)); Edition = (& $safe (Get-Prop $k 'EditionID')); Language = (& $safe ([Globalization.CultureInfo]::InstalledUICulture.Name)); Processor = (& $safe $env:PROCESSOR_ARCHITECTURE); PowerShell = (& $safe ("$($PSVersionTable.PSVersion)" -replace '^(\d+\.\d+).*$', '$1')) }
}

function Save-ImprovementFile {
    <#
        Writes the improvement file of the job on this PC and returns its path, or nothing when there is no job yet.
        It goes into the folder "improvement" of the toolkit, so that a toolkit on a USB stick collects one per job.
        The name is a random number: it stays the same for one job and says nothing about the PC.
    #>
    param([Parameter(Mandatory)][string]$OutputRoot, [string]$ToolkitRoot = (Split-Path -Parent $PSScriptRoot))
    $runs = @(Read-JobRuns -OutputRoot $OutputRoot); if (-not $runs) { return }
    $cfg = Join-Path $ToolkitRoot 'config'
    $read = { param($f) [IO.File]::ReadAllText((Join-Path $cfg $f)) | ConvertFrom-Json }
    $known = @((& $read 'rmm-signatures.json').vendors | ForEach-Object { $_.key }) + @((& $read 'lolrmm-catalog.json').tools | ForEach-Object { 'other:' + ($_.name -replace '[^\w]+', '-').Trim('-').ToLowerInvariant() })
    $data = New-ImprovementData -Runs $runs -Own (Get-OwnTexts $ToolkitRoot) -Known $known -Marks (Get-FindingMarks -OutputRoot $OutputRoot) -Windows (Get-WindowsFacts) -Lists ([string](& $read 'ioc-watchlist.json').version)
    $idFile = Join-Path $OutputRoot 'improvement-id.txt'; $first = @(Get-JobFolders -OutputRoot $OutputRoot)[0].Name; $id = ''
    if ([IO.File]::Exists($idFile)) { $was = @([IO.File]::ReadAllText($idFile).Trim() -split ' ', 2); if ($was.Count -eq 2 -and $was[0] -match '^[0-9a-f]{12}$' -and [IO.Directory]::Exists((Join-Path $OutputRoot $was[1])) -and $was[1] -eq $first) { $id = $was[0] } }
    if (-not $id) { $id = [guid]::NewGuid().ToString('N').Substring(0, 12); [IO.File]::WriteAllText($idFile, "$id $first") }
    # A toolkit on a read-only stick or share: then next to the results
    foreach ($dir in (Join-Path $ToolkitRoot 'improvement'), (Join-Path $OutputRoot 'improvement')) {
        try {
            [void][IO.Directory]::CreateDirectory($dir); $f = Join-Path $dir "improvement-$id.txt"
            [IO.File]::WriteAllText($f, (ConvertTo-ImprovementText $data), (New-Object Text.UTF8Encoding $true)); return $f
        } catch { $why = $_.Exception.Message }
    }
    throw $why
}

Export-ModuleMember -Function *
