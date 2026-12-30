#Requires -Version 5.1
<#
    RMMToolkit.Report.psm1
    ----------------------
    Turns results into something people read: what happened in which order,
    the report of the whole job and the abuse report. Nothing here reads the
    PC or changes it, so all of it is unit tested.
    Needs RMMToolkit.Common.psm1 to be imported first.
#>

Set-StrictMode -Version 2.0

# ---------------------------------------------------------------------------
# What happened
# ---------------------------------------------------------------------------

function New-TimelineEntry {
    # Key = part of the story, shown in bold. Item and From are for the story text.
    param([Parameter(Mandatory)][datetime]$Time, [string]$Source, [string]$User = '', [string]$Message, [switch]$Key, [string]$Item = '', [string]$From = '')
    [pscustomobject]@{ Time = $Time; Source = $Source; User = $User; Message = $Message; Key = [bool]$Key; Item = $Item; From = $From }
}

function Get-SiteName([string]$Url) {
    # "https://a.example/x?y via https://b.example/" -> a.example
    if ($Url -match '^\w+://(?:[^/@\s]*@)?([^/:?#\s]+)') { return $Matches[1] }
    return ''
}

function Format-Gap([timespan]$Gap) {
    $n, $unit = if ($Gap.TotalMinutes -lt 1.5) { 1, 'minute' } elseif ($Gap.TotalMinutes -lt 90) { [int]$Gap.TotalMinutes, 'minute' } elseif ($Gap.TotalHours -lt 36) { [int]$Gap.TotalHours, 'hour' } else { [int]$Gap.TotalDays, 'day' }
    return "$n $unit$(if ($n -ne 1) { 's' })"
}

function Get-IncidentStory {
    <#
        The incident in a few sentences. Arrivals = unwanted remote tools (Name,
        Time, To = where it reports; a time of exactly midnight means only the day is known).
        A download or pasted command shortly before the first one is named as the
        likely way in; without one, nothing is guessed.
    #>
    param($Arrivals = @(), $Timeline = @())
    $say = [System.Collections.Generic.List[string]]::new(); $dated = [System.Collections.Generic.List[object]]::new()
    $note = { param($t, $text) $dated.Add([pscustomobject]@{ Time = $t; Text = $text }) }
    $on = { param($t) $t.ToString($(if ($t.TimeOfDay.Ticks) { 'yyyy-MM-dd HH:mm' } else { 'yyyy-MM-dd' })) }
    $causes = @($Timeline | Where-Object { $_.Source -in 'Download', 'Download run', 'Typed command' })
    $tell = {
        param($c)
        $who = if ($c.User) { " on $($c.User)'s account" } else { '' }
        if ($c.Source -eq 'Download run') { "$(& $on $c.Time): $($c.Item) was run$who and deleted later." } elseif ($c.Source -eq 'Download') { "$(& $on $c.Time): $($c.Item) was downloaded$(if ($c.From) { " from $($c.From)" })$who." } else { "$(& $on $c.Time): a suspicious command was entered in the $($c.Item)$who." }
    }
    # Two clients of the same tool are one line, unless they report to different places
    $place = { param($a) [string](Get-Prop $a 'To') }
    $seen = @{}; $list = @($Arrivals | Where-Object { $_ -and $_.Time } | Sort-Object Time | Where-Object { $k = "$($_.Name)|$(& $place $_)"; -not $seen[$k]; $seen[$k] = $true })
    if (-not $list) {
        foreach ($c in ($causes | Where-Object { $_.Key } | Sort-Object Time | Select-Object -First 3)) { $say.Add((& $tell $c)) }
        return $say.ToArray()
    }
    $first = $list[0]; $exact = $first.Time.TimeOfDay.Ticks -ne 0
    $from = if ($exact) { $first.Time.AddHours(-24) } else { $first.Time.AddDays(-1) }; $to = if ($exact) { $first.Time.AddMinutes(2) } else { $first.Time.AddDays(1) }
    $near = @($causes | Where-Object { $_.Time -ge $from -and $_.Time -le $to })
    # Suspicious ones first; among equals the one closest to the arrival
    $cause = @($near | Sort-Object { -not $_.Key }, { [Math]::Abs(($first.Time - $_.Time).TotalSeconds) })[0]
    if ($cause) { & $note $cause.Time (& $tell $cause) }
    # More clients of the same tool: attackers put in several, so that one stays when another is found. One line for all of them.
    $lines = @($list | Group-Object Name | ForEach-Object { $_.Group[0] } | Sort-Object Time)
    foreach ($a in ($lines | Select-Object -First 4)) {
        & $note $a.Time "$(& $on $a.Time): $($a.Name) was installed$(if (& $place $a) { ", connecting to $(& $place $a)" })$(if ($cause -and $exact -and $a -eq $first -and $a.Time -gt $cause.Time) { ", $(Format-Gap ($a.Time - $cause.Time)) later" })."
        $rest = @($list | Where-Object { $_.Name -eq $a.Name -and $_ -ne $a })
        if ($rest) { & $note $rest[0].Time "$(& $on $rest[0].Time): $(if ($rest.Count -eq 1) { "another $($a.Name) client was installed, connecting to $(& $place $rest[0])" } else { "$($rest.Count) more $($a.Name) clients were installed from here on, connecting to $((($rest | Select-Object -First 4) | ForEach-Object { & $place $_ }) -join ', ')$(if ($rest.Count -gt 4) { " and $($rest.Count - 4) more" })" })." }
    }
    $after = @($Timeline | Where-Object { $_.Time -ge $first.Time })
    $visits = @($after | Where-Object { $_.Source -like '* session' -and $_.Key } | Sort-Object Time)
    if ($visits) { & $note $visits[0].Time "$(& $on $visits[0].Time): first recorded remote session$(if ($visits[0].User) { " ($($visits[0].User))" })$(if ($visits.Count -gt 1) { "; $($visits.Count) sessions in total, the last on $(& $on $visits[-1].Time)" })." }
    $help = @($after | Where-Object { $_.Source -eq 'Helper program run' } | Sort-Object Time); $names = @($help | ForEach-Object { $_.Item } | Where-Object { $_ } | Select-Object -Unique)
    if ($names) { & $note $help[0].Time "$(& $on $help[0].Time): $(if ($names.Count -eq 1) { "$($names[0]) was run$(if ($help[0].User) { " by $($help[0].User)" })." } else { "from here on, $($names.Count) helper programs were run: $(($names | Select-Object -First 4) -join ', ')$(if ($names.Count -gt 4) { " and $($names.Count - 4) more" })." })" }
    $gone = @($after | Where-Object { $_.Source -eq 'Log emptied' } | Sort-Object Time)
    if ($gone) { & $note $gone[0].Time "$(& $on $gone[0].Time): Windows' own logs were emptied, so not everything from before that is known." }
    foreach ($x in ($dated | Sort-Object Time)) { $say.Add($x.Text) }
    if ($lines.Count -gt 4) { $say.Add("$($lines.Count - 4) more remote tools followed.") }
    $more = @(foreach ($x in @('ScreenConnect command', 'command', 'run'), @('Account created', 'user account', 'was created'), @('Private file opened', 'private-looking file', 'opened'), @('Protection', 'protection setting', 'changed')) {
        $n = @($after | Where-Object { $_.Source -eq $x[0] }).Count
        if ($n) { "$n $($x[1])$(if ($n -ne 1) { 's were' } else { ' was' }) $($x[2] -replace '^was ')" }
    })
    if ($more) { $say.Add("After that, $($more -join ' and ').") }
    return $say.ToArray()
}

# ---------------------------------------------------------------------------
# The whole job, from all results of this PC
# ---------------------------------------------------------------------------

function Get-ScannerSummary {
    # Pure. The latest second opinion among the results of this PC: Name, Time, Verdict, Text. For reports.
    param($Results = @(), [int]$Days = 7, [datetime]$Now = (Get-Date))
    $r = @($Results | Where-Object { $_ -and $_.Tool -eq 'Scanner' -and ([datetime]$_.Time) -gt $Now.AddDays(-$Days) } | Sort-Object { [datetime]$_.Time } -Descending)[0]
    if ($r) { [pscustomobject]@{ Name = [string]@($r.Targets)[0]; Time = [datetime]$r.Time; Verdict = [string]$r.Verdict; Text = [string]$r.NextStep; Finished = $r.ExitCode -in 0, 2 } }
}

function Get-JobSummary {
    <#
        One job = everything on this PC in the week before the latest result.
        So the report still knows what was found after the last, clean scan.
        Tools and Findings = one row each for everything a scan listed, with its State now.
        Steps = what was done, in order.
        Story and Sessions come from the scan that looked back furthest: a later one may see more, or, once the tool is gone, less.
        Marks = what the technician said about findings, from Get-FindingMarks.
    #>
    param($Results = @(), [int]$Days = 7, $Marks = @{})
    $all = @($Results | Where-Object { $_ } | Sort-Object { [datetime]$_.Time })
    $job = [pscustomobject]@{ Scan = $null; Last = $null; Tools = @(); Findings = @(); Unread = @(); Steps = @(); Removed = @(); Fixed = @(); Blocked = @(); Scanner = $null; Open = @(); Checked = $false; CleanAfter = $false; SomeoneIn = $false; Since = ''; Left = @(); Story = @(); Sessions = @() }
    if (-not $all) { return $job }
    $from = ([datetime]$all[-1].Time).AddDays(-$Days)
    $all = @($all | Where-Object { [datetime]$_.Time -ge $from })
    $scans = @($all | Where-Object { $_.Tool -eq 'Triage' })
    if (-not $scans) { return $job }
    $job.Scan = $scans[0]; $job.Last = $scans[-1]; $lastTime = [datetime]$job.Last.Time
    $rank = @{ High = 0; Medium = 1; Low = 2; Info = 3 }

    # What was removed or fixed, when, and what the check afterwards said
    $done = @{}
    foreach ($r in $all) {
        if ($r.Tool -eq 'Cleanup' -and -not $r.DryRun) { foreach ($t in @($r.Targets)) { $done[[string]$t] = [datetime]$r.Time } }
        if ($r.Tool -eq 'Undo') { foreach ($t in @($r.Targets)) { $done.Remove([string]$t) } }
    }
    $check = @{}
    foreach ($g in @($done.Keys | ForEach-Object { Get-ResultGroup $_ } | Select-Object -Unique)) {
        $end = @($done.Keys | Where-Object { (Get-ResultGroup $_) -eq $g } | ForEach-Object { $done[$_] } | Sort-Object)[-1]
        $v = @($all | Where-Object { $_.Tool -eq 'Verify' -and [datetime]$_.Time -gt $end -and (Get-ResultGroup @($_.Targets)[0]) -eq $g })
        $check[$g] = if ($v) { [string]$v[-1].Verdict } else { '' }
        if ($check[$g] -eq 'Red') { $job.Left += @(Get-Prop $v[-1] 'Findings' | Where-Object { $_ -and $_.Category -eq 'Remaining' } | ForEach-Object { [string]$_.Title }) }
    }
    # $now = its rating in the last scan, if it is still there. Something done before that scan and still in it came back, or never went; harmless leftovers of a tool don't count.
    $state = {
        param($key, $now, $trusted)
        $when = if ($done.ContainsKey($key)) { $done[$key] } elseif ($key -like 'sc:*' -and $done.ContainsKey('sc:*')) { $done['sc:*'] }
        $word = if ($key -like 'fix:*') { 'Put right' } else { 'Removed' }
        if ($when -and $lastTime -gt $when -and $(if ($key -like 'fix:*') { $now } else { $now -in 'High', 'Medium' })) { return 'Came back' }
        if ($when) { return $(switch ($check[(Get-ResultGroup $key)]) { 'Green' { $word } 'Red' { 'Not fully gone' } default { if ($lastTime -gt $when) { $word } else { "$word, not checked yet" } } }) }
        if ($trusted) { return 'Yours' }
        if (-not $now) { return 'Gone' }
        if ($now -in 'High', 'Medium') { return 'Still there' }
        return 'Noted'
    }

    # Remote tools: how each looked at its worst, and whether the last scan still has it
    $tools = [ordered]@{}; $here = @{}
    $see = {
        param($s, $key, $name, $to, $since, $why, $severity, $trusted)
        if (-not $tools.Contains($key) -or $rank[$severity] -lt $rank[$tools[$key].Severity]) { $tools[$key] = [pscustomobject]@{ Key = $key; Name = $name; To = $to; Since = $since; Why = $why; Severity = $severity; Trusted = $trusted; State = '' } }
        $tools[$key].Trusted = $trusted
        if ($s -eq $job.Last) { $here[$key] = $severity }
    }
    foreach ($s in $scans) {
        foreach ($i in @($s.Instances | Where-Object { $_ })) {
            $f = @($s.Findings | Where-Object { $_ -and $_.Category -eq 'ScreenConnect' -and "$(Get-Prop $_ 'Detail')".StartsWith("Client $($i.Id);") })[0]
            & $see $s "sc:$($i.Id)" 'ScreenConnect' "$($i.CallbackHost)$(if (Get-Prop $i 'CallbackPort') { ":$($i.CallbackPort)" })" $(if ($f -and $f.Detail -match 'installed (\d{4}-\d\d-\d\d)') { $Matches[1] } else { '' }) `
                $(if ($f -and $f.Title -match '\((.+)\)$') { $Matches[1] } else { '' }) $(if ($i.Trusted) { 'Info' } else { 'High' }) ([bool]$i.Trusted)
        }
        foreach ($t in @($s.Tools | Where-Object { $_ })) {
            $to = [string](Get-Prop $t 'Controller')
            if (-not $to) { $to = @(Get-Prop $s 'Connections' | Where-Object { $_ -and $_.State -eq 'Established' -and (Get-Prop $_ 'Tool') -eq $t.Name } | ForEach-Object { $_.Remote } | Select-Object -Unique -First 2) -join ', ' }
            & $see $s ([string]$t.Key) ([string]$t.Name) $to ([string](Get-Prop $t 'InstalledOn')) ([string](Get-Prop $t 'Why') -replace '(^|, )arrived \d{4}-\d\d-\d\d(?=,|$)' -replace '^, ') ([string]$t.Severity) ([bool]$t.Trusted)
        }
    }
    foreach ($k in ($done.Keys | Where-Object { $_ -notlike 'fix:*' -and -not $tools.Contains($_) -and ($_ -ne 'sc:*' -or -not @($tools.Keys -like 'sc:*').Count) })) {
        $tools[$k] = [pscustomobject]@{ Key = $k; Name = $(if ($k -like 'sc:*') { 'ScreenConnect' } else { $k }); To = ''; Since = ''; Why = ''; Severity = 'Medium'; Trusted = $false; State = '' }
    }
    foreach ($t in $tools.Values) { $t.State = & $state $t.Key $here[$t.Key] $t.Trusted }
    $job.Tools = @($tools.Values | Sort-Object { $_.Trusted }, { $rank[$_.Severity] }, { $_.Key -notlike 'sc:*' }, Name)
    $gone = 'Removed', 'Removed, not checked yet', 'Not fully gone'
    $job.Removed = @($job.Tools | Where-Object { $_.State -in $gone } | ForEach-Object { $_.Name } | Select-Object -Unique)
    $job.Open = @($job.Tools | Where-Object { $_.State -in 'Still there', 'Came back' } | ForEach-Object { $_.Name } | Select-Object -Unique)

    # Everything else that was High or Medium. The tools above have their own lines among the findings, too.
    $found = [ordered]@{}; $still = @{}; $text = @{}
    foreach ($s in $scans) {
        foreach ($f in @($s.Findings | Where-Object { $_ })) {
            $x = Get-FindingFix $f; $k = if ($x) { [string]$x.Id } else { "$($f.Category)|$($f.Title)" }
            if ($x -and $f.Category -ne 'Keep out') { $text[$k] = [string]$f.Title }
            if ($s -eq $job.Last) { $still[$k] = [string]$f.Severity }
            if ($f.Severity -notin 'High', 'Medium' -or $f.Category -in 'Remote tool', 'Not checked', 'Virus scan' -or ($f.Category -eq 'ScreenConnect' -and $f.Title -like 'ScreenConnect connects to *')) { continue }
            if (-not $found.Contains($k) -or $rank[[string]$f.Severity] -lt $rank[$found[$k].Severity]) { $found[$k] = [pscustomobject]@{ Key = $k; Severity = [string]$f.Severity; Category = [string]$f.Category; Title = [string]$f.Title; Past = [bool](Get-Prop $f 'Past') -or [bool](Get-Prop $f 'Told'); State = ''; Here = $false; Unseen = $false; Raw = $f; Scan = $s } }
            $found[$k].Raw = $f; $found[$k].Scan = $s
        }
    }
    # What is part of a ScreenConnect client goes with it
    foreach ($f in $found.Values) {
        $f.Here = $still.ContainsKey($f.Key)      # Unseen: the last scan didn't look there, so nobody knows
        $f.Unseen = -not $f.Here -and -not $f.Past -and -not $done.ContainsKey($f.Key) -and -not (Test-LookedFor $f.Raw $f.Scan $job.Last)
        $said = $Marks["$($f.Category)|$($f.Title)"]; $f.State = if ($said) { $(if ($said -eq 'wrong') { 'False alarm' } else { 'Dealt with' }) } elseif ($f.Past) { 'Happened' } elseif ($f.Unseen) { 'Open' } elseif ($f.Title -match '^ScreenConnect (is|folder) ') { (& $state 'sc:*' $still[$f.Key] $false) -replace '^Still there$', 'Open' } else { (& $state $f.Key $still[$f.Key] $false) -replace '^Still there$', 'Open' }
    }
    # What still needs somebody comes first
    $job.Findings = @($found.Values | Sort-Object { if ($_.State -in 'Open', 'Came back', 'Not fully gone') { 0 } elseif ($_.State -eq 'Gone') { 2 } else { 1 } }, { $rank[$_.Severity] }, { $_.Category -ne 'Snooping' })
    $job.Fixed = @($done.Keys | Where-Object { $_ -like 'fix:*' -and $text.ContainsKey($_) -and (& $state $_ $still[$_] $false) -ne 'Came back' } | Sort-Object | ForEach-Object { $text[$_] })
    $job.Unread = @($job.Last.Findings | Where-Object { $_ -and $_.Category -eq 'Not checked' } | ForEach-Object { [string]$_.Title })

    $blocks = @{}; foreach ($b in @($scans | ForEach-Object { Get-Prop $_ 'Blockable' } | Where-Object { $_ })) { $blocks[(Get-FixId 'Block' ([string]$b.Key))] = [string]$b.Name; $blocks["off:$(Get-FixId 'Block' ([string]$b.Key))"] = Get-FixId 'Unblock' ([string]$b.Key) }
    $job.Blocked = @($blocks.Keys | Where-Object { $done.ContainsKey($_) } | Where-Object { $off = $blocks["off:$_"]; -not ($done.ContainsKey($off) -and $done[$off] -gt $done[$_]) } | ForEach-Object { $blocks[$_] } | Sort-Object -Unique)
    $job.Scanner = Get-ScannerSummary -Results $all -Now ([datetime]$all[-1].Time)
    if ($done.Count) {
        $end = @($done.Values | Sort-Object)[-1]
        $job.CleanAfter = $lastTime -gt $end -and $job.Last.Verdict -ne 'Red'
        $job.Checked = -not @($check.Keys | Where-Object { $check[$_] -ne 'Green' }).Count -or ($lastTime -gt $end -and -not @($job.Tools | Where-Object { $_.State -in 'Came back', 'Not fully gone' }).Count)
    }

    $every = @($scans | ForEach-Object { $_.Findings } | Where-Object { $_ })
    $job.SomeoneIn = [bool](@($job.Tools | Where-Object { -not $_.Trusted -and $_.Severity -eq 'High' }).Count -or @($every | Where-Object { $_.Severity -eq 'High' -and $_.Category -in 'Hiding', 'Windows remote access', 'Known attack', 'Device management' }).Count)
    $far = { param($text) $m = @([regex]::Matches($text, '\b\d{4}-\d\d-\d\d( \d\d:\d\d)?') | ForEach-Object { $_.Value } | Sort-Object); if ($m) { $m[0] } else { '9999' } }
    $told = @($scans | Where-Object { @(Get-Prop $_ 'Story' | Where-Object { $_ }).Count } | Sort-Object { (& $far (@($_.Story) -join ' ')) }, @{ e = { @($_.Story).Count }; Descending = $true }, @{ e = { [datetime]$_.Time }; Descending = $true })[0]
    $job.Story = @(Get-Prop $told 'Story' | Where-Object { $_ })
    # Who connected, one row per person. Versions before 2.7 also listed the client's network errors here.
    $came = @{}; foreach ($s in $scans) { $came[[string]$s.Time] = @(Get-Prop $s 'Sessions' | Where-Object { $_ } | Where-Object { $k = [string](Get-Prop $_ 'Kind'); if ($k) { $k -eq 'Visit' } else { "$($_.Who)" -notmatch '^System\.' -and "$($_.How)" -notmatch '^(sent|ran) ' } }) }
    $visits = @(foreach ($tool in @($came.Values | ForEach-Object { $_ } | ForEach-Object { [string]$_.Tool } | Select-Object -Unique)) {
        $per = @($scans | ForEach-Object { $rows = @($came[[string]$_.Time] | Where-Object { $_.Tool -eq $tool }); if ($rows) { $d = @($rows | ForEach-Object { [string]$_.Start } | Sort-Object); [pscustomobject]@{ Time = [datetime]$_.Time; Rows = $rows; First = $d[0]; Last = $d[-1] } } } | Sort-Object First, @{ e = 'Time'; Descending = $true })
        $per[0].Rows
        # Visits since then, known to a later scan only
        $new = @($per | Where-Object { $_.Last -gt $per[0].Last } | Sort-Object Last)[-1]; if ($new) { $new.Rows | Where-Object { [string]$_.Start -gt $per[0].Last } }
    })
    $job.Sessions = @(foreach ($g in ($visits | Group-Object { "$($_.Tool)|$(Get-Prop $_ 'To')|$($_.Who)" })) {
        $t = @($g.Group | ForEach-Object { [string]$_.Start } | Sort-Object); $x = $g.Group[0]
        [pscustomobject]@{ Tool = [string]$x.Tool; Who = [string]$x.Who; To = [string](Get-Prop $x 'To'); Own = [bool](Get-Prop $x 'Own'); Start = $t[0]; Last = $t[-1]; Count = $g.Count }
    })
    # The first day somebody else could get in
    $bad = @($job.Tools | Where-Object { -not $_.Trusted -and $_.Severity -eq 'High' })
    $job.Since = [string]@(@($bad | ForEach-Object { [string]$_.Since }) + @($job.Sessions | Where-Object { -not $_.Own -and @($bad | ForEach-Object { $_.Name }) -contains $_.Tool } | ForEach-Object { $_.Start }) | Where-Object { $_ -match '^\d{4}-\d\d-\d\d' } | ForEach-Object { $_.Substring(0, 10) } | Sort-Object)[0]

    # Runs of the same kind right after each other are one step: tools and settings are removed by different scripts
    $steps = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $all) {
        if (Get-Prop $r 'DryRun') { continue }
        $p = if ($steps.Count) { $steps[$steps.Count - 1] }
        $same = $p -and $p.Tool -eq $r.Tool -and $r.Tool -in 'Cleanup', 'Verify' -and ([datetime]$r.Time - $p.Time).TotalMinutes -lt 10
        $targets = @(if ($same) { $p.Targets }; Get-Prop $r 'Targets' | Where-Object { $_ }); $verdict = if ($same -and $r.Verdict -eq 'Green') { $p.Verdict } else { $r.Verdict }
        $fixes = @($targets | Where-Object { $_ -like 'fix:*' -and -not $blocks.ContainsKey($_) }).Count
        $names = @($targets | Where-Object { $_ -notlike 'fix:*' } | ForEach-Object { if ($_ -eq 'sc:*') { 'ScreenConnect' } elseif ($tools.Contains($_)) { $tools[$_].Name } else { $_ } } | Select-Object -Unique)
        $say = switch ($r.Tool) {
            'Triage' {
                $a = @($r.Instances | Where-Object { $_ -and -not $_.Trusted }).Count + @($r.Tools | Where-Object { $_ -and -not $_.Trusted -and $_.Severity -in 'High', 'Medium' }).Count
                "Scan: $(if ($a) { "$a remote tool$(if ($a -ne 1) { 's' }) to remove or ask about" } else { 'no unwanted remote tool' })"
            }
            'Cleanup' { if ($names) { "Removed $($names -join ', ')" }; if ($fixes) { "Put $fixes setting$(if ($fixes -ne 1) { 's' }) or file$(if ($fixes -ne 1) { 's' }) right" }; $b = @($targets | Where-Object { $blocks.ContainsKey($_) } | ForEach-Object { $blocks[$_] }); if ($b) { "Blocked $($b -join ', ')" } }
            'Verify' { if ($targets) { switch ($verdict) { 'Green' { 'Check: all of it is gone' } 'Red' { 'Check: something was still there' } default { 'Check: a part could not be read' } } } }
            'Undo' { "Undid $($targets.Count) fix$(if ($targets.Count -ne 1) { 'es' })" }
            'Scanner' { "Second opinion: $($r.NextStep)" }
        }
        if (-not $say) { continue }
        if ($same) { $p.Text = @($say) -join '. '; $p.Targets = $targets; $p.Verdict = $verdict }
        else { $steps.Add([pscustomobject]@{ Tool = $r.Tool; Time = [datetime]$r.Time; Text = @($say) -join '. '; Targets = $targets; Verdict = $verdict }) }
    }
    $job.Steps = $steps.ToArray()
    return $job
}

function Get-JobTodo {
    # Pure. What is still to do for a job from Get-JobSummary: Us (the technician) and Them (the customer), most urgent first.
    param([Parameter(Mandatory)]$Job, [string[]]$ReportTo = @())
    $us = [System.Collections.Generic.List[string]]::new(); $them = [System.Collections.Generic.List[string]]::new()
    $some = { param($items) (@($items | Select-Object -First 4) + @(if (@($items).Count -gt 4) { "$(@($items).Count - 4) more" })) -join ', ' }
    $of = { param($states, $severity) @($Job.Tools | Where-Object { $_.State -in $states -and $_.Severity -in $severity } | ForEach-Object { $_.Name } | Select-Object -Unique) }
    if (-not $Job.Scan) { return [pscustomobject]@{ Us = @('Scan this PC.'); Them = @() } }
    $bad = & $of @('Still there', 'Came back', 'Not fully gone') 'High'; $ask = @(& $of @('Still there', 'Came back', 'Not fully gone') 'Medium' | Where-Object { $bad -notcontains $_ })
    if ($bad) { $us.Add("Take the PC offline and remove $(& $some $bad).") }
    if ($ask) { $us.Add("Ask whether $(& $some $ask) $(if ($ask.Count -eq 1) { 'is' } else { 'are' }) wanted. Remove what nobody knows.") }
    if (($Job.Removed -or $Job.Fixed) -and -not $Job.Checked) { $us.Add('Restart while still offline, then verify.') }
    elseif (($Job.Removed -or $Job.Fixed) -and -not $Job.CleanAfter) { $us.Add('Scan once more before the PC goes back online.') }
    $all = @($Job.Last.Findings | Where-Object { $_ -and $_.Severity -eq 'High' })
    foreach ($x in ($all | Where-Object { $_.Category -eq 'Known attack' -and $_.Title -like 'Traces of*' } | Select-Object -First 1)) { $us.Add(([string](Get-Prop $x 'Detail') -replace ' Found: .*$', '')) }
    if (@($all | Where-Object { $_.Category -eq 'Device management' }).Count) { $us.Add('An unknown server manages this PC: disconnect it under Settings > Accounts > Access work or school.') }
    $open = @($Job.Findings | Where-Object { $_.State -in 'Open', 'Came back', 'Not fully gone' }).Count
    if ($open) { $us.Add("Go through the $(if ($open -eq 1) { 'open finding' } else { "$open open findings" }).") }
    if ($Job.SomeoneIn -and -not ($Job.Scanner -and $Job.Scanner.Finished)) {
        $guard = [string]@($Job.Last.Findings | Where-Object { $_ -and $_.Title -match '^(.+) is in charge of virus protection$' } | ForEach-Object { $_.Title -replace ' is in charge of virus protection$' })[0]
        $us.Add($(if ($guard) { "Run a full scan with $guard." } else { 'Get a second opinion from Microsoft''s virus scanner.' }))
    }
    if (@($Job.Tools | Where-Object { -not $_.Trusted -and $_.Severity -eq 'High' -and ($_.Key -like 'sc:?*' -or $_.Key -in 'anydesk', 'teamviewer') }).Count) { $us.Add('Send the abuse report to the maker of the tool.') }

    $has = { param($category) [bool]@($Job.Findings | Where-Object { $_.Severity -eq 'High' -and $_.Category -in $category }).Count }
    $pin = [bool]@($Job.Findings | Where-Object { $_.Title -like 'Fake Windows question*' }).Count
    $stolen = [bool]@($Job.Findings | Where-Object { $_.Severity -eq 'High' -and $_.Category -eq 'Snooping' -and $_.Title -notlike 'Fake Windows question*' }).Count; $bait = & $has @('Typed command')
    if ($Job.SomeoneIn) {
        $them.Add('Email account first: new password from another device, two-step verification on.')
        $them.Add('Look there for forwarding rules and recovery addresses that are not theirs.')
    }
    if ($pin) { $them.Add('Change the Windows PIN and password, here and wherever else they are used: a fake Windows question asked for them.') }
    if ($stolen) { $them.Add('Saved passwords were read or copied: change every one of them, banking first.') }
    elseif ($bait) { $them.Add('Treat passwords saved in the browser as stolen: somebody was tricked into running a command.') }
    elseif ($Job.SomeoneIn) { $them.Add('Change the passwords for banking and for every site used on this PC lately.') }
    if ($Job.SomeoneIn) {
        $them.Add("$(if ($Job.Since) { "Check bank and card statements since $($Job.Since). " })Call the bank if they were signed in, paid something or showed card details.")
        $them.Add('Warn their contacts: a message in their name may be fake.')
        if ($ReportTo) { $them.Add("Report it: $($ReportTo -join '; ')") }
    }
    [pscustomobject]@{ Us = $us.ToArray(); Them = $them.ToArray() }
}

function New-JobReport {
    <#
        The whole job on one printed page, everything inside one file. All text
        that comes from the PC is encoded, cut and stripped of control characters:
        file names and web addresses are chosen by the attacker. Long lists are cut
        until it fits one page; the files next to the report have everything.
    #>
    param($Results = @(), $Company = $null, [datetime]$Now = (Get-Date), [string]$Computer = $env:COMPUTERNAME, $Marks = @{})
    $j = Get-JobSummary -Results $Results -Marks $Marks; $todo = Get-JobTodo -Job $j -ReportTo @(Get-Prop $Company 'reportTo' | Where-Object { $_ })
    $en = [Globalization.CultureInfo]::GetCultureInfo('en-US')
    $day = { param([datetime]$t, $time = $true) $t.ToString("MMM d$(if ($t.Year -ne $Now.Year) { ', yyyy' })$(if ($time) { ', h:mm tt' })", $en) }
    # 2026-08-12 19:35 -> Aug 12, 7:35 PM
    $date = { param($t) [regex]::Replace([string]$t, '(?<![\w-])\d{4}-\d\d-\d\d( \d\d:\d\d)?(?![\w-])', { param($m) try { & $day ([datetime]::Parse($m.Value, [Globalization.CultureInfo]::InvariantCulture)) $m.Groups[1].Success } catch { $m.Value } }) }
    $cut = { param($t, $max) $x = (([string]$t -replace '[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]', ' ') -replace '\s+', ' ').Trim(); if ($x.Length -gt $max) { $x.Substring(0, $max - 1).TrimEnd() + [char]0x2026 } else { $x } }
    $e = { param($t, $max = 170) [Net.WebUtility]::HtmlEncode((& $cut $t $max)) }
    $some = { param($items) $a = @($items | Select-Object -First 4); if (@($items).Count -gt 4) { $a += "$(@($items).Count - 4) more" }; if ($a.Count -le 1) { "$a" } else { "$(($a | Select-Object -SkipLast 1) -join ', ') and $($a[-1])" } }
    $was = { param($n) if (@($n).Count -eq 1) { 'was' } else { 'were' } }

    # The answer first
    $openHigh = @($j.Findings | Where-Object { $_.Severity -eq 'High' -and $_.State -in 'Open', 'Came back', 'Not fully gone' }).Count
    $in = @($j.Tools | Where-Object { -not $_.Trusted -and $_.Severity -eq 'High' } | ForEach-Object { $_.Name } | Select-Object -Unique)
    $left = @($j.Tools | Where-Object { $_.State -eq 'Came back' -or ($_.State -eq 'Still there' -and $_.Severity -eq 'High') } | ForEach-Object { $_.Name } | Select-Object -Unique)
    $color, $head, $lead = if (-not $j.Scan) { 'grey', 'Not checked yet', 'No scan has been done on this PC.' }
        elseif ($j.Removed -and $left) { 'red', 'Partly cleaned up', "$(& $some $j.Removed) $(& $was $j.Removed) removed. Still there: $(& $some $left)." }
        elseif ($j.Removed -and @($j.Tools | Where-Object { $_.State -eq 'Not fully gone' })) { 'amber', 'Removed, but something is left', "$(& $some $j.Removed) $(& $was $j.Removed) removed. The check afterwards still found $(if ($j.Left) { Format-Few $j.Left 1 } else { 'something' })." }
        elseif ($j.Removed -and -not $j.Checked) { 'amber', 'Removed, final check still to come', "$(& $some $j.Removed) $(& $was $j.Removed) removed. Restart and verify to be sure." }
        elseif ($j.Removed -and $openHigh) { 'amber', 'Remote access removed, other findings open', "$(& $some $j.Removed) $(& $was $j.Removed) removed. $openHigh serious finding$(if ($openHigh -ne 1) { 's' }) still open." }
        elseif ($j.Removed) { 'green', 'Cleaned up and checked', "$(& $some $j.Removed) $(& $was $j.Removed) removed. The check afterwards found nothing left.$(if ($j.Open) { " Ask about $(& $some $j.Open), which $(& $was $j.Open) left alone." })" }
        elseif ($j.SomeoneIn -and ($j.Open -or $openHigh)) { 'red', 'Unwanted remote access found', $(if ($in) { "Someone else can see and control this PC through $(& $some $in)." } else { 'Settings on this PC let someone else in, or hide that they were there.' }) }
        elseif ($openHigh) { 'red', 'Serious findings', "No unwanted remote tool, but $openHigh serious finding$(if ($openHigh -ne 1) { 's' }) to deal with." }
        elseif ($j.Open) { 'amber', 'Check with the customer', "Does the customer use $(& $some $j.Open)?" }
        elseif ($j.Fixed) { 'green', 'Settings put right', 'No unwanted remote access was found. Some settings had been changed and are back to normal.' }
        elseif ($j.Last.Verdict -eq 'Green') { 'green', 'No unwanted remote access found', 'Nothing to do on this PC.' }
        else { 'amber', 'Some things to go over', 'No unwanted remote access was found, but a few things are worth a look.' }

    foreach ($t in $j.Tools) { if ($t.State -ne 'Still there') { $t.Why = $t.Why -replace '^running now(, |$)' } }
    # What goes into the lists. Tools that are nothing to worry about share one line.
    $big = @($j.Tools | Where-Object { -not $_.Trusted -and ($_.Severity -in 'High', 'Medium' -or $_.State -notin 'Gone', 'Noted') })
    $small = @($j.Tools | Where-Object { $big -notcontains $_ } | ForEach-Object { "$($_.Name)$(if ($_.Trusted) { ' (yours)' } elseif ($_.State -eq 'Gone') { ' (gone now)' } elseif ($_.Why -match '^[^,:]+') { " ($($Matches[0]))" })" } | Select-Object -Unique)
    # Those of the unwanted tools first when there isn't room for all
    $sessions = @($j.Sessions | Sort-Object { $_.Own }, { $in -notcontains $_.Tool }, @{ e = { $_.Last }; Descending = $true })
    $who = { param($s) "$($s.Tool)$(if ($s.Who) { ": $($s.Who)" })$(if ($s.Count -gt 1) { ", $($s.Count) times" })$(if ($s.Own) { ' (yours)' })" }
    $span = { param($s) $a = [string]$s.Start; $b = [string]$s.Last; if ($a.Length -ge 10 -and $b.Length -ge 10 -and $a.Substring(0, 10) -ne $b.Substring(0, 10)) { "$(& $date $a.Substring(0, 10)) $([char]0x2013) $(& $date $b.Substring(0, 10))" } else { & $date $a } }
    $steps = @($j.Steps); $about = $j.SomeoneIn -or $j.Story -or $j.Sessions
    $unread = (@($j.Unread | Select-Object -First 3) + @(if ($j.Unread.Count -gt 3) { "$($j.Unread.Count - 3) more" })) -join '. '

    $us = [string](Get-Prop $Company 'name'); $contact = @('phone', 'email', 'website' | ForEach-Object { Get-Prop $Company $_ } | Where-Object { $_ })
    # Height in print, in pixels, a little too high rather than too low. Capitals are wider than other letters, Asian ones twice as wide.
    $lines = { param($t, $wide, $most) $x = [string]$t; $w = $x.Length + 1.2 * ($x -replace '[\u0000-\u10ff]').Length + 0.3 * ($x -creplace '[^A-Z]').Length + 1.3 * ($x -creplace '[^MW]').Length; [math]::Min($most, [math]::Max(1, [math]::Ceiling($w / $wide))) }
    $sum = { param($items, $each) $s = 0; foreach ($i in $items) { $s += & $each $i }; $s }
    $height = {
        param($n)
        $s = 75 + [math]::Max(41 + 14 * (& $lines "$Computer, $(Get-Prop $j.Last 'About')" 78 3), 14 * ((& $lines $us 36 3) + (& $lines ($contact -join '  |  ') 38 5))) + 14 * (& $lines $lead 112 4)
        if ($big) { $s += 45 + (& $sum ($big | Select-Object -First $n.Tools) { param($t) 6 + 14 * [math]::Max((& $lines $t.To 26 2), (& $lines $t.Name 56 2) + (& $lines $t.Why 82 2)) }) + 18 * [int]($big.Count -gt $n.Tools) }
        if ($small) { $s += 4 + 14 * (& $lines ($small -join ', ') 90 2) + $(if (-not $big) { 28 } else { 0 }) }
        if ($about) { $s += 28 + [math]::Max((& $sum ($j.Story | Select-Object -First $n.Story) { param($t) 2 + 14 * (& $lines $t 64 3) }), 18 * [int]($sessions.Count -gt $n.Sessions) + (& $sum ($sessions | Select-Object -First $n.Sessions) { param($t) 2 + 14 * (& $lines (& $who $t) 43 2) })) }
        if ($j.Findings) { $s += 28 + (& $sum ($j.Findings | Select-Object -First $n.Findings) { param($t) 6 + 14 * (& $lines $t.Title 114 2) }) + 18 * [int]($j.Findings.Count -gt $n.Findings) }
        if ($unread) { $s += 4 + 14 * (& $lines $unread 112 4) }
        $s += 28 + [math]::Max((& $sum ($steps | Select-Object -First $n.Steps) { param($t) 2 + 14 * (& $lines $t.Text 44 3) }), (& $sum $todo.Us { param($t) 2 + 14 * (& $lines $t 61 3) }))
        if ($todo.Them) { $s += 40 + (& $sum $todo.Them { param($t) 2 + 14 * (& $lines $t 61 3) }) / 2 }
        $s
    }
    $room = 940; $n = @{ Tools = 8; Story = 7; Sessions = 8; Findings = 12; Steps = 8 }; $least = @{ Tools = 4; Story = 4; Sessions = 4; Findings = 4; Steps = 5 }
    $has = @{ Tools = $big.Count; Story = $j.Story.Count; Sessions = $sessions.Count; Findings = $j.Findings.Count; Steps = $steps.Count }
    foreach ($k in $has.Keys) { $n[$k] = [math]::Min($n[$k], $has[$k]) }
    while (($tall = & $height $n) -gt $room / 0.94) {
        # A little smaller print is better than a missing line. Beyond that, shorten the list that saves the most; two next to each other may both have to go first
        $try = @(foreach ($k in $least.Keys) { if ($n[$k] -gt $least[$k]) { $m = $n.Clone(); $m[$k]--; [pscustomobject]@{ Key = $k; Height = & $height $m; Count = $n[$k] } } })
        if (-not $try) { break }
        $n[@($try | Sort-Object Height, @{ e = 'Count'; Descending = $true }, Key)[0].Key]--
    }
    $zoom = [math]::Min(1.0, $room / $tall).ToString('0.00', [Globalization.CultureInfo]::InvariantCulture)

    $h = [System.Collections.Generic.List[string]]::new()
    $more = { param($count, $shown, $what, $file) if ($count -gt $shown) { $h.Add("<p class='soft'>and $($count - $shown) more $(if ($count - $shown -eq 1) { $what -replace 's$' } else { $what }) in $file</p>") } }
    $tone = @{ 'Removed' = 'green'; 'Put right' = 'green'; 'Dealt with' = 'green'; 'Removed, not checked yet' = 'amber'; 'Put right, not checked yet' = 'amber'; 'Not fully gone' = 'red'; 'Came back' = 'red' }
    $pill = { param($row) $c = if ($tone.ContainsKey($row.State)) { $tone[$row.State] } elseif ($row.State -in 'Still there', 'Open') { if ($row.Severity -eq 'High') { 'red' } else { 'amber' } } else { 'grey' }; "<td class='state $c'>$(& $e $row.State)</td>" }
    $h.Add("<header><div><h1>Remote access report</h1><p class='soft'><b>$(& $e $Computer 60)</b>$(if (Get-Prop $j.Last 'About') { ", $(& $e $j.Last.About 110)" })<br>$($Now.ToString('MMMM d, yyyy, h:mm tt', $en))$(if ($j.Last) { ". Last scan: $(& $day $j.Last.Time)$(if (Get-Prop $j.Last 'Days') { ", $([int]$j.Last.Days) days back" })" })</p></div>")
    $h.Add("<div class='us'>$(if ($us) { "<b>$(& $e $us 60)</b><br>" })$(& $e ($contact -join '  |  ') 110)</div></header>")
    $h.Add("<div class='box $color'><strong>$(& $e $head)</strong><p>$(& $e $lead 210)</p></div>")
    if ($j.Tools) {
        $h.Add('<h2>Remote tools</h2>')
        if ($big) {
            $h.Add('<table><tr><th></th><th>Connects to</th><th>Arrived</th><th></th></tr>')
            foreach ($t in ($big | Select-Object -First $n.Tools)) { $h.Add("<tr><td><b>$(& $e $t.Name 50)</b><small>$(& $e $t.Why 150)</small></td><td class='to'><span>$(& $e $t.To 60)</span></td><td class='on'>$(if ($t.Since) { & $e (& $date $t.Since) })</td>$(& $pill $t)</tr>") }
            $h.Add('</table>'); & $more $big.Count $n.Tools 'tools' 'findings.csv'
        }
        if ($small) { $h.Add("<p class='soft'>$(if ($big) { 'Also seen: ' })$(& $e ($small -join ', ') 120)</p>") }
    }
    if ($about) {
        $h.Add('<div class="two"><section><h2>What happened</h2>')
        if ($j.Story) { $h.Add('<ul>'); foreach ($x in ($j.Story | Select-Object -First $n.Story)) { $h.Add("<li><span>$(& $e (& $date $x))</span></li>") }; $h.Add('</ul>') } else { $h.Add('<p>No clear trace of how somebody got in.</p>') }
        $h.Add('</section><section><h2>Who connected</h2>')
        if ($sessions) {
            $h.Add('<table class="list">'); foreach ($s in ($sessions | Select-Object -First $n.Sessions | Sort-Object { $_.Start })) { $h.Add("<tr><td class='on'>$(& $e (& $span $s))</td><td><span>$(& $e (& $who $s) 80)</span></td></tr>") }; $h.Add('</table>')
            & $more $sessions.Count $n.Sessions 'visitors' 'sessions.csv'
        } else { $h.Add('<p>No recorded sessions. Many tools keep no log, so this is no proof that nobody connected.</p>') }
        $h.Add('</section></div>')
    }
    if ($j.Findings) {
        $h.Add('<h2>Other findings</h2><table>')
        foreach ($f in ($j.Findings | Select-Object -First $n.Findings)) { $h.Add("<tr><td class='dot $(if ($f.Severity -eq 'High') { 'red' } else { 'amber' })'><i></i></td><td><span>$(& $e (& $date $f.Title))</span></td>$(& $pill $f)</tr>") }
        $h.Add('</table>'); & $more $j.Findings.Count $n.Findings 'findings' 'findings.csv'
    }
    if ($unread) { $h.Add("<p class='soft'><b>Not checked:</b> $(& $e $unread 180)</p>") }
    $h.Add('<div class="two"><section><h2>What was done</h2>')
    # The first scan, and what came last
    if ($steps.Count -gt $n.Steps) { $steps = @($steps[0]) + @($steps | Select-Object -Last ($n.Steps - 1)) }
    if ($steps) { $h.Add('<table class="list">'); foreach ($s in $steps) { $h.Add("<tr><td class='on'>$(& $day $s.Time)</td><td><span>$(& $e $s.Text 110)</span></td></tr>") }; $h.Add('</table>') } else { $h.Add('<p>Nothing yet.</p>') }
    $box = { param($items) $h.Add('<ul class="todo">'); foreach ($x in $items) { $h.Add("<li><span>$(& $e (& $date $x) 200)</span></li>") }; $h.Add('</ul>') }
    $h.Add('</section><section><h2>Still to do</h2>')
    if ($todo.Us) { & $box $todo.Us } else { $h.Add('<p>Nothing. Keep this report on file.</p>') }
    $h.Add('</section></div>')
    if ($todo.Them) { $h.Add('<h2>To go over with the customer</h2><div class="wide">'); & $box $todo.Them; $h.Add('</div>') }
    $h.Add("<footer>RMM Toolkit $(Get-ToolkitVersion)$(if (Get-Prop $j.Last 'SummaryPath') { ". Everything in detail: $(& $e ($j.Last.SummaryPath -replace '[\\/][^\\/]*$') 110)" })</footer>")

    $css = @'
*{box-sizing:border-box}body{margin:0;background:#e9edf3;color:#1c2433;font:13px/1.4 "Segoe UI",Arial,sans-serif}
.page{max-width:880px;margin:16px auto;background:#fff;padding:32px 36px;border:1px solid #dce1ea}
.bar{max-width:880px;margin:16px auto 0;text-align:right}button{font:inherit;padding:7px 16px;border:0;border-radius:6px;background:#1f4fcc;color:#fff;cursor:pointer}
header{display:flex;justify-content:space-between;gap:24px}header div{max-width:66%}h1{font-size:23px;line-height:1.2;margin:0 0 4px}h2{font-size:14px;margin:16px 0 4px}
p{margin:4px 0}.soft,.us,footer,small,th{color:#5a6478}.us{text-align:right}b{color:#1c2433}
.box{border-left:5px solid #5a6478;background:#f3f5f9;padding:9px 14px;margin:12px 0 0}.box strong{font-size:16px}.box p{margin:0}.box.green{border-color:#1e8a44}.box.amber{border-color:#d98a00}.box.red{border-color:#c0262d}
table{width:100%;border-collapse:collapse}td,th{text-align:left;vertical-align:top;padding:4px 14px 4px 0;border-top:1px solid #dce1ea}th{font-weight:400;border:0;padding:0 14px 2px 0}td:last-child{padding-right:0}.list td{padding:1px 10px 1px 0;border:0}
td,li,p,.us{overflow-wrap:anywhere}.on,.state,.dot{white-space:nowrap;width:1%}.to{width:27%}.state{text-align:right;font-weight:600}.green{color:#17713a}.amber{color:#9a5b00}.red{color:#b3202a}.grey{color:#5a6478;font-weight:400}.box{color:#1c2433;font-weight:400}
.dot{padding-right:8px}.dot i{display:inline-block;width:8px;height:8px;background:currentColor;border-radius:50%}
small,td span,li span{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden}small{font-size:12px}li span,.list span{-webkit-line-clamp:3}
.two{display:flex;gap:28px}.two section{flex:1;min-width:0}ul{margin:0;padding:0;list-style:none}li{margin:2px 0;padding-left:14px;position:relative;break-inside:avoid}li:before{content:"";position:absolute;left:2px;top:.6em;width:4px;height:4px;border-radius:50%;background:#5a6478}
.todo li{padding-left:20px}.todo li:before{left:0;top:.2em;width:.85em;height:.85em;background:none;border:1.5px solid #5a6478;border-radius:2px}.wide ul{columns:2;column-gap:28px}
footer{margin-top:16px;border-top:1px solid #dce1ea;padding-top:6px;font-size:11px;overflow-wrap:anywhere}
@page{margin:0}@media print{body{padding:11mm;background:none;font-size:10.5px;line-height:1.32;-webkit-print-color-adjust:exact;print-color-adjust:exact}.bar{display:none}.page{max-width:none;margin:0;padding:0;border:0;zoom:ZOOM}
h1{font-size:19px}h2{font-size:12px;margin:10px 0 2px}small{font-size:10px}.box{margin-top:8px;padding:6px 12px}.box strong{font-size:14px}td{padding-top:2.5px;padding-bottom:2.5px}li{margin:1px 0}footer{margin-top:10px;padding-top:4px;font-size:9.5px}}
'@ -replace '\r?\n' -creplace 'ZOOM', $zoom
    # The only script the page may run is this one; its fingerprint is in the page's own rules
    $js = 'document.querySelector("button").onclick=function(){print()}'
    $sha = [Security.Cryptography.SHA256]::Create(); $hash = try { [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($js))) } finally { $sha.Dispose() }
    return (@('<!DOCTYPE html>', '<html lang="en"><head><meta charset="utf-8">', "<meta http-equiv=`"Content-Security-Policy`" content=`"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-$hash'`">",
        "<title>Remote access report, $(& $e $Computer 60), $($Now.ToString('yyyy-MM-dd'))</title><style>$css</style></head><body>", '<div class="bar"><button type="button">Print or save as PDF</button></div><div class="page">') +
        $h.ToArray() + @('</div>', "<script>$js</script>", '</body></html>')) -join "`r`n"
}

function Write-JobReport {
    # The report of the whole job as it is now, next to the results of the last scan. Returns the path.
    param([Parameter(Mandatory)][string]$Folder, $Results = @(), [string]$ConfigDir = (Join-Path $PSScriptRoot '..\config'))
    $f = Join-Path $Folder 'report.html'
    [IO.File]::WriteAllText($f, (New-JobReport -Results $Results -Company (Import-CompanyInfo -ConfigDir $ConfigDir) -Marks (Get-FindingMarks -OutputRoot (Split-Path -Parent $Folder))), (New-Object Text.UTF8Encoding $true))
    return $f
}

function Import-CompanyInfo {
    # config\company.json, and over it what was entered in the window. A mistake must never stop the work: the report just goes without.
    param([string]$ConfigDir = (Join-Path $PSScriptRoot '..\config'))
    $c = $null; $mine = $null
    try { $c = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $ConfigDir 'company.json') -ErrorAction Stop | ConvertFrom-Json } catch { }
    try { $mine = (Get-MySettings -ConfigDir $ConfigDir).company } catch { }
    if (-not $c) { return $mine }
    if ($mine) { foreach ($n in 'name', 'phone', 'email', 'website') { if ($mine.$n) { $c | Add-Member -NotePropertyName $n -NotePropertyValue $mine.$n -Force } } }
    return $c
}

# ---------------------------------------------------------------------------
# Abuse report
# ---------------------------------------------------------------------------

function New-AbuseReport {
    <#
        Text to paste into the form of the tool's maker, who can close the
        attacker's account. Clients = ScreenConnect clients that aren't trusted;
        Others = other unwanted tools (Key, Name, Controller, InstalledOn).
        Holds nothing about the customer: no names, no address, no computer name.
    #>
    param($Clients = @(), $Others = @(), $Downloads = @(), $Sessions = @(), [datetime]$Now = (Get-Date))
    $forms = @{ anydesk = 'https://anydesk.com/en/contact-anydesk/send-report'; teamviewer = 'https://www.teamviewer.com/en/report-a-scam/' }
    $t = [System.Collections.Generic.List[string]]::new()
    $files = { param($pattern) foreach ($d in ($Downloads | Where-Object { $_.Tool -match $pattern })) { "  Installer     : $($d.Name)"; "  SHA256        : $($d.Sha256)"; if ($d.From) { "  Downloaded at : $($d.From)" } } }
    foreach ($c in $Clients) {
        $t.Add(''); $t.Add("SCREENCONNECT  ->  https://screenconnect.com/report-abuse"); $t.Add('This ScreenConnect client was installed without permission through a phishing message or web page. Please close the account behind it.')
        $t.Add("  Server        : $($c.CallbackHost):$($c.CallbackPort)"); $t.Add("  Client ID     : $($c.ClientId)")
        if (Get-Prop $c 'SessionId') { $t.Add("  Session ID    : $($c.SessionId)") }
        $t.Add("  Type          : $($c.SessionType)")
        if (Get-Prop $c 'Arrived') { $t.Add("  Installed     : $($c.Arrived.ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC") }
        foreach ($l in (& $files '^screenconnect$')) { $t.Add($l) }
        if ($c.CallbackHost -and $c.CallbackHost -notmatch '\.screenconnect\.com$') { $t.Add("  This server is not one of ScreenConnect's own. Report the name to its registrar as well: https://lookup.icann.org") }
    }
    foreach ($o in ($Others | Where-Object { $forms.ContainsKey([string]$_.Key) })) {
        $t.Add(''); $t.Add("$($o.Name.ToUpperInvariant())  ->  $($forms[[string]$o.Key])"); $t.Add("$($o.Name) was used to get into a computer without permission.")
        if ($o.Controller) { $t.Add("  Account       : $($o.Controller)") }
        foreach ($s in ($Sessions | Where-Object { $_.Tool -eq $o.Name -and $_.Who } | Select-Object -First 5)) { $t.Add("  Session       : $($s.Start.ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC, $($s.Who)") }
        foreach ($l in (& $files "^$([regex]::Escape([string]$o.Key))$")) { $t.Add($l) }
    }
    if (-not $t.Count) { return '' }
    return (@("ABUSE REPORT, $($Now.ToString('yyyy-MM-dd'))", 'Paste each part into the form next to it. Nothing here names the customer; check the session names before sending.') + $t) -join "`r`n"
}

Export-ModuleMember -Function *
