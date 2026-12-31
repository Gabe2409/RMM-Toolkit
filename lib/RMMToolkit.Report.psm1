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
    $alerts = @($Timeline | Where-Object { $_.Source -eq 'Fake virus alert' } | Sort-Object Time)
    $warn = { param($c) "$(& $on $c.Time): a page that looks like a fake virus alert was open in $($c.Item)$(if ($c.User) { " on $($c.User)'s account" }) ($($c.From)). Ask whether somebody called the number on it." }
    if (-not $list) {
        if ($alerts) { $say.Add((& $warn $alerts[-1])) }
        foreach ($c in ($causes | Where-Object { $_.Key } | Sort-Object Time | Select-Object -First 3)) { $say.Add((& $tell $c)) }
        return $say.ToArray()
    }
    $first = $list[0]; $exact = $first.Time.TimeOfDay.Ticks -ne 0
    $from = if ($exact) { $first.Time.AddHours(-24) } else { $first.Time.AddDays(-1) }; $to = if ($exact) { $first.Time.AddMinutes(2) } else { $first.Time.AddDays(1) }
    $near = @($causes | Where-Object { $_.Time -ge $from -and $_.Time -le $to })
    # Suspicious ones first; among equals the one closest to the arrival
    $cause = @($near | Sort-Object { -not $_.Key }, { [Math]::Abs(($first.Time - $_.Time).TotalSeconds) })[0]
    if ($cause) { & $note $cause.Time (& $tell $cause) }
    $alert = @($alerts | Where-Object { $_.Time -ge $from -and $_.Time -le $to })[-1]; if ($alert) { & $note $alert.Time (& $warn $alert) }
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
    # Pure. The latest second opinion among the results of this PC: Name, Time, Verdict, Text. For reports. Watched = the scan has a line of its own for each file it named
    param($Results = @(), [int]$Days = 7, [datetime]$Now = (Get-Date))
    $r = @($Results | Where-Object { $_ -and $_.Tool -eq 'Scanner' -and ([datetime]$_.Time) -gt $Now.AddDays(-$Days) } | Sort-Object { [datetime]$_.Time } -Descending)[0]
    if ($r) { [pscustomobject]@{ Name = [string]@($r.Targets)[0]; Time = [datetime]$r.Time; Verdict = [string]$r.Verdict; Text = [string]$r.NextStep; Finished = $r.ExitCode -in 0, 2; Watched = @($r.Targets).Count -gt 1; Finds = @($r.Targets | Select-Object -Skip 1) } }
}

function Get-JobSummary {
    <#
        One job = everything on this PC in the week before the latest result.
        So the report still knows what was found after the last, clean scan.
        Tools and Findings = one row each for everything a scan listed, with its State now.
        Sessions come from the scan that looked back furthest: a later one may see more, or, once the tool is gone, less.
        Marks = what the technician said about findings, from Get-FindingMarks.
    #>
    param($Results = @(), [int]$Days = 7, $Marks = @{})
    $all = @($Results | Where-Object { $_ } | Sort-Object { [datetime]$_.Time })
    $job = [pscustomobject]@{ Scan = $null; Last = $null; Tools = @(); Findings = @(); Unread = @(); Removed = @(); Fixed = @(); Unfixed = @(); Blocked = @(); Scanner = $null; Open = @(); Checked = $false; CleanAfter = $false; SomeoneIn = $false; Since = ''; Left = @(); Sessions = @(); Bookmarks = @() }
    if (-not $all) { return $job }
    $from = ([datetime]$all[-1].Time).AddDays(-$Days)
    $all = @($all | Where-Object { [datetime]$_.Time -ge $from })
    $scans = @($all | Where-Object { $_.Tool -eq 'Triage' })
    if (-not $scans) { return $job }
    $job.Scan = $scans[0]; $job.Last = $scans[-1]; $lastTime = [datetime]$job.Last.Time
    $rank = @{ High = 0; Medium = 1; Low = 2; Info = 3 }

    # What was removed or fixed, when, and what the check afterwards said
    $done = @{}; $wrong = @{}      # wrong: settings that the newest result about them still found
    foreach ($r in $all) {
        if (($r.Tool -in 'Verify', 'Undo' -or ($r.Tool -eq 'Cleanup' -and -not $r.DryRun)) -and (Get-ResultGroup @($r.Targets)[0]) -eq 'fix') {
            foreach ($t in @($r.Targets)) { $wrong.Remove([string]$t) }
            if ($r.Tool -ne 'Undo' -and $r.Verdict -eq 'Red') {
                $ids = @(Get-Prop $r 'Findings' | Where-Object { $_ -and $_.Category -eq 'Remaining' } | ForEach-Object { Get-FindingFix $_ } | Where-Object { $_ } | ForEach-Object { [string]$_.Id })
                foreach ($t in $(if ($ids) { $ids } else { @($r.Targets) })) { $wrong[[string]$t] = [datetime]$r.Time }      # it doesn't say which: then none is called fixed
            }
        }
        if ($r.Tool -eq 'Cleanup' -and -not $r.DryRun) { foreach ($t in @($r.Targets)) { $done[[string]$t] = [datetime]$r.Time } }
        if ($r.Tool -eq 'Undo') { foreach ($t in @($r.Targets)) { $done.Remove([string]$t) } }
    }
    $job.Bookmarks = @($all | Where-Object { $_.Tool -eq 'Cleanup' -and -not $_.DryRun } | ForEach-Object { Get-Prop $_ 'Findings' } | Where-Object { $_ -and $_.Category -eq 'Bookmarks' } | ForEach-Object { [string]$_.Title } | Select-Object -Unique)
    $check = @{}
    foreach ($g in @($done.Keys | ForEach-Object { Get-ResultGroup $_ } | Select-Object -Unique)) {
        $end = @($done.Keys | Where-Object { (Get-ResultGroup $_) -eq $g } | ForEach-Object { $done[$_] } | Sort-Object)[-1]
        $v = @($all | Where-Object { $_.Tool -eq 'Verify' -and [datetime]$_.Time -gt $end -and (Get-ResultGroup @($_.Targets)[0]) -eq $g })
        $check[$g] = if ($v) { [string]$v[-1].Verdict } else { '' }
        if ($check[$g] -eq 'Red' -and $g -ne 'fix') { $job.Left += @(Get-Prop $v[-1] 'Findings' | Where-Object { $_ -and $_.Category -eq 'Remaining' } | ForEach-Object { [string]$_.Title }) }
    }
    # $now = its rating in the last scan, if it is still there. Something done before that scan and still in it came back, or never went; harmless leftovers of a tool don't count.
    $state = {
        param($key, $now, $trusted)
        $when = if ($done.ContainsKey($key)) { $done[$key] } elseif ($key -like 'sc:*' -and $done.ContainsKey('sc:*')) { $done['sc:*'] }
        $word = if ($key -like 'fix:*') { 'Put right' } else { 'Removed' }
        if ($when -and $lastTime -gt $when -and $(if ($key -like 'fix:*') { $now } else { $now -in 'High', 'Medium' })) { return 'Came back' }
        if ($key -like 'fix:*' -and $when) { return $(if ($wrong.ContainsKey($key) -and $lastTime -le $wrong[$key]) { 'Not fully gone' } elseif ($check['fix'] -or $lastTime -gt $when) { $word } else { "$word, not checked yet" }) }      # a newer scan knows better
        if ($when) { return $(switch ($check[(Get-ResultGroup $key)]) { 'Green' { $word } 'Red' { 'Not fully gone' } default { if ($lastTime -gt $when) { $word } else { "$word, not checked yet" } } }) }
        if ($trusted) { return 'Yours' }
        if (-not $now) { return 'Gone' }
        if ($now -in 'High', 'Medium') { return 'Still there' }
        return 'Noted'
    }

    # Remote tools: how each looked at its worst, and whether the last scan still has it
    $tools = [ordered]@{}; $here = @{}
    $see = {
        param($s, $key, $name, $to, $since, $why, $severity, $trusted, $junk = $false)
        if (-not $tools.Contains($key) -or $rank[$severity] -lt $rank[$tools[$key].Severity]) { $tools[$key] = [pscustomobject]@{ Key = $key; Name = $name; To = $to; Since = $since; Why = $why; Severity = $severity; Trusted = $trusted; Junk = $junk; State = '' } }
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
            & $see $s ([string]$t.Key) ([string]$t.Name) $to ([string](Get-Prop $t 'InstalledOn')) ([string](Get-Prop $t 'Why') -replace '(^|, )arrived \d{4}-\d\d-\d\d(?=,|$)' -replace '^, ') ([string]$t.Severity) ([bool]$t.Trusted) ($t.Key -like 'ad-*' -and [bool](Get-Prop $t 'Pick'))
        }
    }
    foreach ($k in ($done.Keys | Where-Object { $_ -notlike 'fix:*' -and -not $tools.Contains($_) -and ($_ -ne 'sc:*' -or -not @($tools.Keys -like 'sc:*').Count) })) {
        $tools[$k] = [pscustomobject]@{ Key = $k; Name = $(if ($k -like 'sc:*') { 'ScreenConnect' } else { $k }); To = ''; Since = ''; Why = ''; Severity = 'Medium'; Trusted = $false; Junk = $false; State = '' }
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
            if ($f.Severity -notin 'High', 'Medium' -or $f.Category -in 'Remote tool', 'Adware', 'Not checked', 'Virus scan' -or ($f.Category -eq 'Possible remote tool' -and $f.Severity -ne 'High') -or ($f.Category -eq 'ScreenConnect' -and $f.Title -like 'ScreenConnect connects to *')) { continue }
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
    $bad = 'Came back', 'Not fully gone'; $known = @($done.Keys | Where-Object { $_ -like 'fix:*' -and $text.ContainsKey($_) } | Sort-Object)
    $job.Fixed = @($known | Where-Object { (& $state $_ $still[$_] $false) -notin $bad } | ForEach-Object { $text[$_] })
    $job.Unfixed = @($known | Where-Object { (& $state $_ $still[$_] $false) -in $bad } | ForEach-Object { $text[$_] })
    $job.Unread = @($job.Last.Findings | Where-Object { $_ -and $_.Category -eq 'Not checked' } | ForEach-Object { [string]$_.Title })

    $blocks = @{}; foreach ($b in @($scans | ForEach-Object { Get-Prop $_ 'Blockable' } | Where-Object { $_ })) { $blocks[(Get-FixId 'Block' ([string]$b.Key))] = [string]$b.Name; $blocks["off:$(Get-FixId 'Block' ([string]$b.Key))"] = Get-FixId 'Unblock' ([string]$b.Key) }
    $job.Blocked = @($blocks.Keys | Where-Object { $done.ContainsKey($_) } | Where-Object { $off = $blocks["off:$_"]; -not ($done.ContainsKey($off) -and $done[$off] -gt $done[$_]) })
    # Only what is known to hold goes on the sheet: the scan after it says "is blocked", or, before that scan, no check said otherwise
    $holds = @($job.Blocked | Where-Object { if ($lastTime -gt $done[$_]) { $still.ContainsKey($blocks["off:$_"]) } else { -not $wrong.ContainsKey($_) } })
    $job.Unfixed += @($job.Blocked | Where-Object { $holds -notcontains $_ -and ($still.ContainsKey($_) -or $wrong.ContainsKey($_)) } | ForEach-Object { "$($blocks[$_] -replace ' / .*$') is not blocked" })
    $job.Blocked = @($holds | ForEach-Object { $blocks[$_] } | Sort-Object -Unique)
    $job.Scanner = Get-ScannerSummary -Results $all -Now ([datetime]$all[-1].Time)
    if ($job.Scanner -and $job.Scanner.Watched) {
        # Every file it named was moved away or is a false alarm: say that instead of "needs your attention"
        $sure = @($job.Scanner.Finds | Where-Object { $done.ContainsKey($_) -and (& $state $_ $still[$_] $false) -notin $bad })
        if (-not @($job.Scanner.Finds | Where-Object { $sure -notcontains $_ -and $Marks["Virus scan|$($text[$_])"] -ne 'wrong' }).Count) {
            $job.Scanner.Verdict = 'Green'; $job.Scanner.Text = if ($sure) { "$($job.Scanner.Name) found $($sure.Count) file$(if ($sure.Count -ne 1) { 's' }), removed." } else { "$($job.Scanner.Name) found nothing harmful." }
        }
    }
    if ($done.Count) {
        $end = @($done.Values | Sort-Object)[-1]
        $job.CleanAfter = $lastTime -gt $end -and $job.Last.Verdict -ne 'Red'
        $job.Checked = -not @($check.Keys | Where-Object { $check[$_] -ne 'Green' }).Count -or ($lastTime -gt $end -and -not @($job.Tools | Where-Object { $_.State -in 'Came back', 'Not fully gone' }).Count)
    }

    $every = @($scans | ForEach-Object { $_.Findings } | Where-Object { $_ })
    $job.SomeoneIn = [bool](@($job.Tools | Where-Object { -not $_.Trusted -and $_.Severity -eq 'High' }).Count -or @($every | Where-Object { $_.Severity -eq 'High' -and $_.Category -in 'Hiding', 'Windows remote access', 'Known attack', 'Device management' }).Count)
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
    return $job
}

function Format-FixedList([string[]]$Titles) {
    # Pure: what was put right, for the sheet. What came from a browser gets a line per program or extension by name; sites only a number.
    $sites = 0; $quiet = @{}
    foreach ($t in $Titles) {
        if ($t -match '^(.+?) lets this site send notifications: ') { $sites++ }
        elseif ($t -match '^(.+?) lets every site ask to send notifications') { $quiet[$Matches[1]] = $true }
        elseif ($t -match '^(\w[\w ]*?) extension (?:from outside the store|known to be malicious|added recently|shows its own page in every new tab|sends every search to \S+|sets the start page to \S+): (.+)$') { "$($Matches[1]) extension removed: $($Matches[2])" }
        elseif ($t -match '^(\w[\w ]*?) searches with (.+)$') { "Hijacked search in $($Matches[1]) removed: $($Matches[2])" }
        elseif ($t -match '^(\w[\w ]*?) (?:opens at start:|has the start page) (.+)$') { "Start page in $($Matches[1]) removed: $($Matches[2])" }
        elseif ($t -match '^(\w[\w ]*?) still hijacked after the cleaning\? .+ (\(.+\))$') { "$($Matches[1]) started afresh, with bookmarks and saved passwords $($Matches[2])" }
        elseif ($t -match '^Virus protection \(Defender real-time\) is off$') { 'Virus protection switched back on' }
        elseif ($t -match '^Possible remote tool in .*\\([^\\]+)$') { "Unknown remote tool removed: $($Matches[1])" }
        elseif ($t -match '^([A-Za-z]+:\S+) in [A-Za-z]:\\(?:.*\\)?([^\\]+)$') { "Malware removed: $($Matches[2]) ($($Matches[1]))" }
        else { $t }
    }
    if ($sites) { "$sites pop-up site$(if ($sites -ne 1) { 's' }) removed" }
    if ($quiet.Count) { "Website notifications turned off in $(@($quiet.Keys | Sort-Object) -join ' and ')" }
}

function Get-JobTodo {
    # Pure. What is still to do for a job from Get-JobSummary: Us (the technician) and Them (the customer), most urgent first.
    param([Parameter(Mandatory)]$Job, [string[]]$ReportTo = @())
    $us = [System.Collections.Generic.List[string]]::new(); $them = [System.Collections.Generic.List[string]]::new()
    $some = { param($items) (@($items | Select-Object -First 4) + @(if (@($items).Count -gt 4) { "$(@($items).Count - 4) more" })) -join ', ' }
    $of = { param($states, $severity) @($Job.Tools | Where-Object { $_.State -in $states -and $_.Severity -in $severity } | ForEach-Object { $_.Name } | Select-Object -Unique) }
    if (-not $Job.Scan) { return [pscustomobject]@{ Us = @('Scan this PC.'); Them = @() } }
    $junk = @($Job.Tools | Where-Object { $_.Junk -and $_.State -in 'Still there', 'Came back', 'Not fully gone' } | ForEach-Object { $_.Name } | Select-Object -Unique)
    $wayIn = [bool]@($Job.Tools | Where-Object { $_.State -in 'Removed', 'Removed, not checked yet', 'Not fully gone' -and (Test-WayIn $_.Key) }).Count
    $bad = & $of @('Still there', 'Came back', 'Not fully gone') 'High'; $ask = @(& $of @('Still there', 'Came back', 'Not fully gone') 'Medium' | Where-Object { $bad -notcontains $_ -and $junk -notcontains $_ })
    if ($bad) { $us.Add("Take the PC offline and remove $(& $some $bad).") }
    if ($junk) { $us.Add("Remove $(& $some $junk).") }
    if ($ask -and -not $Job.Removed) { $us.Add("Ask whether $(& $some $ask) $(if ($ask.Count -eq 1) { 'is' } else { 'are' }) wanted. Remove what nobody knows.") }
    if (($Job.Removed -or $Job.Fixed) -and -not $Job.Checked) { $us.Add($(if ($wayIn) { 'Restart while still offline, then verify.' } elseif ($Job.Removed) { 'Verify the removal.' } else { 'Restart, then verify.' })) }
    elseif (($Job.Removed -or $Job.Fixed) -and -not $Job.CleanAfter) { $us.Add("Scan once more$(if ($wayIn) { ' before the PC goes back online' }).") }
    $all = @($Job.Last.Findings | Where-Object { $_ -and $_.Severity -eq 'High' })
    foreach ($x in ($all | Where-Object { $_.Category -eq 'Known attack' -and $_.Title -like 'Traces of*' } | Select-Object -First 1)) { $us.Add(([string](Get-Prop $x 'Detail') -replace ' Found: .*$', '')) }
    if (@($all | Where-Object { $_.Category -eq 'Device management' }).Count) { $us.Add('An unknown server manages this PC: disconnect it under Settings > Accounts > Access work or school.') }

    $has = { param($category) [bool]@($Job.Findings | Where-Object { $_.Severity -eq 'High' -and $_.Category -in $category }).Count }
    $pin = [bool]@($Job.Findings | Where-Object { $_.Title -like 'Fake Windows question*' }).Count
    $stolen = [bool]@($Job.Findings | Where-Object { $_.Severity -eq 'High' -and $_.Category -eq 'Snooping' -and $_.Title -notlike 'Fake Windows question*' }).Count; $bait = & $has @('Typed command')
    $ext = @(Format-FixedList $Job.Fixed | Where-Object { $_ -match '^\w[\w ]* extension removed: (.+?)( \([^()]*\))?$' } | ForEach-Object { $Matches[1] } | Select-Object -Unique)
    if ($Job.SomeoneIn) { $them.Add('Email account first: set a new password from another device and turn on two-step verification.') }
    if ($pin) { $them.Add('Change the Windows PIN and password, here and wherever else you use them: a fake Windows question asked for them.') }
    if ($stolen) { $them.Add('Saved passwords were read or copied: change every one of them, banking first.') }
    elseif ($bait) { $them.Add('Treat passwords saved in the browser as stolen: somebody was tricked into running a command.') }
    elseif (& $has @('Browser')) { $them.Add('Change the passwords saved in the browser, banking first: an extension could read them.') }
    elseif ($Job.SomeoneIn) { $them.Add('Change the passwords for banking and for every site used on this PC lately.') }
    if ($Job.SomeoneIn) {
        $them.Add("$(if ($Job.Since) { "Check bank and card statements since $($Job.Since). " })Call the bank if you were signed in there, paid something or gave card details.")
        if ($ReportTo) { $them.Add("Report it: $($ReportTo -join '; ')") }
    }
    foreach ($b in $Job.Bookmarks) { $them.Add("Bookmarks of $b are on the desktop: in Chrome or Edge, open the bookmarks page, then Import.") }
    if ($ext) { $them.Add("Signed in to the browser on other devices? Remove there, too: $(& $some $ext).") }
    [pscustomobject]@{ Us = $us.ToArray(); Them = $them.ToArray() }
}

function New-JobReport {
    <#
        One short sheet for the paperwork: what was removed, what is left, what the customer has to do.
        Everything else is in the window and in the job file. All text that comes from the PC is encoded,
        cut and stripped of control characters: names are chosen by the attacker.
    #>
    param($Results = @(), $Company = $null, [datetime]$Now = (Get-Date), [string]$Computer = $env:COMPUTERNAME, $Marks = @{})
    $j = Get-JobSummary -Results $Results -Marks $Marks; $todo = Get-JobTodo -Job $j -ReportTo @(Get-Prop $Company 'reportTo' | Where-Object { $_ })
    $en = [Globalization.CultureInfo]::GetCultureInfo('en-US')
    # 2026-08-12 19:35 -> Aug 12, 7:35 PM
    $date = { param($t) [regex]::Replace([string]$t, '(?<![\w-])\d{4}-\d\d-\d\d( \d\d:\d\d)?(?![\w-])', { param($m) try { $d = [datetime]::Parse($m.Value, [Globalization.CultureInfo]::InvariantCulture); $d.ToString("MMM d$(if ($d.Year -ne $Now.Year) { ', yyyy' })$(if ($m.Groups[1].Success) { ', h:mm tt' })", $en) } catch { $m.Value } }) }
    $cut = { param($t, $max) $x = (([string]$t -replace '[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]', ' ') -replace '\s+', ' ').Trim(); if ($x.Length -gt $max) { $x.Substring(0, $max - 1).TrimEnd() + [char]0x2026 } else { $x } }
    $e = { param($t, $max = 120) [Net.WebUtility]::HtmlEncode((& $cut $t $max)) }
    $some = { param($items) $a = @($items | Select-Object -First 4); if (@($items).Count -gt 4) { $a += "$(@($items).Count - 4) more" }; if ($a.Count -le 1) { "$a" } else { "$(($a | Select-Object -SkipLast 1) -join ', ') and $($a[-1])" } }

    $junk = @($j.Tools | Where-Object { $_.Junk -and $_.State -in 'Still there', 'Came back' } | ForEach-Object { $_.Name } | Select-Object -Unique)
    # Nobody was let in: then the sheet doesn't talk about remote access
    $only = -not $j.SomeoneIn -and -not @($j.Tools | Where-Object { -not $_.Trusted -and (Test-WayIn $_.Key) }).Count -and [bool]@($j.Tools | Where-Object { $_.Key -like 'ad-*' }).Count
    $name = if ($only) { 'Unwanted software removal' } else { 'Remote access removal' }
    # The answer first
    $bad = 'Open', 'Came back', 'Not fully gone'
    $serious = @($j.Findings | Where-Object { $_.Severity -eq 'High' -and $_.State -in $bad }); $openHigh = $serious.Count
    $others = @(@($serious | ForEach-Object { $_.Title }) + @($j.Unfixed) | Select-Object -Unique)
    $in = @($j.Tools | Where-Object { -not $_.Trusted -and $_.Severity -eq 'High' } | ForEach-Object { $_.Name } | Select-Object -Unique)
    $left = @($j.Tools | Where-Object { $_.State -eq 'Came back' -or ($_.State -eq 'Still there' -and $_.Severity -eq 'High') } | ForEach-Object { $_.Name } | Select-Object -Unique)
    $color, $head, $lead = if (-not $j.Scan) { 'grey', 'Not checked yet', 'No scan has been done on this PC.' }
        elseif ($j.Removed -and $left) { 'red', 'Partly cleaned up', "Still there: $(& $some $left)." }
        elseif ($j.Removed -and @($j.Tools | Where-Object { $_.State -eq 'Not fully gone' })) { 'amber', 'Removed, but something is left', "The check afterwards still found $(if ($j.Left) { Format-Few $j.Left 1 } else { 'something' })." }
        elseif ($j.Removed -and -not $j.Checked) { 'amber', 'Removed, final check still to come', "$(if ($only) { 'Verify' } else { 'Restart and verify' }) to be sure." }
        elseif ($j.Removed -and $others) { 'amber', "$(if ($only) { 'Removed' } else { 'Remote access removed' }), other findings open", "$($others.Count) finding$(if ($others.Count -ne 1) { 's' }) still open." }
        elseif ($j.Removed) { 'green', 'Cleaned up and checked', 'The check afterwards found nothing left.' }
        elseif ($j.SomeoneIn -and ($j.Open -or $openHigh)) { 'red', 'Unwanted remote access found', $(if ($in) { "Someone else can see and control this PC through $(& $some $in)." } else { 'Settings on this PC let someone else in, or hide that they were there.' }) }
        elseif ($openHigh) { 'red', 'Serious findings', "No unwanted remote tool, but $openHigh serious finding$(if ($openHigh -ne 1) { 's' }) to deal with." }
        elseif ($junk) { 'amber', 'Unwanted software found', "To be removed: $(& $some $junk)." }
        elseif ($j.Open) { 'amber', 'Check with the customer', "Does the customer use $(& $some $j.Open)?" }
        elseif ($j.Unfixed) { 'amber', 'Not everything could be put right', "Still open: $(& $some $j.Unfixed)." }
        elseif ($j.Fixed) { 'green', 'Settings put right', 'No unwanted remote access was found. Some settings had been changed and are back to normal.' }
        elseif ($j.Last.Verdict -eq 'Green') { 'green', 'No unwanted remote access found', 'Nothing to do on this PC.' }
        else { 'amber', 'Some things to go over', 'No unwanted remote access was found, but a few things are worth a look.' }

    $us = [string](Get-Prop $Company 'name'); $contact = @('phone', 'email', 'website' | ForEach-Object { Get-Prop $Company $_ } | Where-Object { $_ })
    $h = [System.Collections.Generic.List[string]]::new()
    $h.Add("<header><div><h1>$name</h1><p class='soft'><b>$(& $e $Computer 60)</b>$(if (Get-Prop $j.Last 'About') { ", $(& $e $j.Last.About 110)" })<br>$($Now.ToString('MMMM d, yyyy, h:mm tt', $en))</p></div>")
    $h.Add("<div class='us'>$(if ($us) { "<b>$(& $e $us 60)</b><br>" })$(& $e ($contact -join '  |  ') 110)</div></header>")
    $h.Add("<div class='box $color'><strong>$(& $e $head)</strong><p>$(& $e $lead 210)</p></div>")
    # A section with one line per thing. Several clients of the same tool share a line; a long list ends with how many more there are.
    $list = {
        param($title, $class, $items, $most = 10)
        $rows = [ordered]@{}; foreach ($x in $items) { if ($x) { $rows["$x"] = 1 + [int]$rows["$x"] } }; if (-not $rows.Count) { return }
        $h.Add("<h2>$title</h2><ul class='$class'>")
        foreach ($x in ($rows.Keys | Select-Object -First $most)) { $h.Add("<li><span>$(& $e (& $date $x) 170)$(if ($rows[$x] -gt 1) { " ($($rows[$x]))" })</span></li>") }
        if ($rows.Count -gt $most) { $h.Add("<li><span>and $($rows.Count - $most) more</span></li>") }
        $h.Add('</ul>')
    }
    $named = { param($states) $j.Tools | Where-Object { $_.State -in $states } | ForEach-Object { $_.Name } }
    & $list 'Removed' 'yes' (& $named @('Removed', 'Removed, not checked yet'))
    & $list 'Problems fixed' 'yes' (Format-FixedList $j.Fixed) 8
    & $list 'Blocked from being installed again' 'yes' ($j.Blocked -replace ' / .*$')
    $open = @(@(& $named 'Came back' | ForEach-Object { "$_ came back" }) + @(& $named 'Not fully gone' | ForEach-Object { "$_ is not fully gone" }) + @($j.Tools | Where-Object { $_.State -eq 'Still there' -and $_.Severity -eq 'High' } | ForEach-Object { $_.Name }) + @($j.Left) + $others | Where-Object { $_ })
    & $list 'Still open' 'no' $open 6
    & $list 'Left on this PC' 'dash' ($j.Tools | Where-Object { $_.State -eq 'Yours' -or ($_.State -eq 'Still there' -and $_.Severity -ne 'High') } | ForEach-Object { $_.Name }) 6
    if ($j.Scanner -and $j.Scanner.Finished) { & $list 'Virus scan' 'dash' @([string]$j.Scanner.Text) }
    & $list 'Still to do' 'todo' $todo.Us
    & $list 'For the customer' 'todo' $todo.Them
    if ($j.Unread) { $h.Add("<p class='soft'><b>Not checked:</b> $(& $e ((@($j.Unread | Select-Object -First 3) + @(if ($j.Unread.Count -gt 3) { "$($j.Unread.Count - 3) more" })) -join '. ') 180)</p>") }
    $h.Add("<footer>RMM Toolkit $(Get-ToolkitVersion)</footer>")

    $css = @"
*{box-sizing:border-box}body{margin:0;background:#e9edf3;color:#1c2433;font:15px/1.4 "Segoe UI",Arial,sans-serif}
.page{max-width:760px;margin:16px auto;background:#fff;padding:36px 40px;border:1px solid #dce1ea}
.bar{max-width:760px;margin:16px auto 0;text-align:right}button{font:inherit;padding:7px 16px;border:0;border-radius:6px;background:#1f4fcc;color:#fff;cursor:pointer}
header{display:flex;justify-content:space-between;gap:24px}header div{max-width:66%}h1{font-size:25px;line-height:1.2;margin:0 0 4px}h2{font-size:15px;margin:20px 0 4px}
p{margin:4px 0}.soft,.us,footer{color:#5a6478;font-size:13px}.us{text-align:right}b{color:#1c2433}li,p,.us{overflow-wrap:anywhere}
.box{border-left:6px solid #5a6478;background:#f3f5f9;padding:12px 16px;margin:16px 0 0}.box strong{font-size:19px}.box p{margin:0}.box.green{border-color:#1e8a44}.box.amber{border-color:#d98a00}.box.red{border-color:#c0262d}
ul{margin:0;padding:0;list-style:none}li{margin:3px 0;padding-left:24px;position:relative;break-inside:avoid}li:before{position:absolute;left:3px;font-weight:700;color:#5a6478}
li span{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden}
.yes li:before{content:"\2713";color:#17713a}.no li:before{content:"!";left:6px;color:#b3202a}.dash li:before{content:"\2013"}.todo li:before{content:"";left:1px;top:.22em;width:.9em;height:.9em;border:1.5px solid #5a6478;border-radius:2px}
footer{margin-top:20px;border-top:1px solid #dce1ea;padding-top:6px;font-size:11px}
@page{margin:0}@media print{body{padding:14mm;background:none;font-size:12.5px;-webkit-print-color-adjust:exact;print-color-adjust:exact}.bar{display:none}.page{max-width:none;margin:0;padding:0;border:0}h1{font-size:21px}h2{font-size:13px;margin:13px 0 2px}.box{margin-top:12px}.box strong{font-size:16px}li{margin:2px 0}.soft,.us{font-size:11px}footer{font-size:9.5px}}
"@ -replace '\r?\n'
    # The only script the page may run is this one; its fingerprint is in the page's own rules
    $js = 'document.querySelector("button").onclick=function(){print()}'
    $sha = [Security.Cryptography.SHA256]::Create(); $hash = try { [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($js))) } finally { $sha.Dispose() }
    return (@('<!DOCTYPE html>', '<html lang="en"><head><meta charset="utf-8">', "<meta http-equiv=`"Content-Security-Policy`" content=`"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-$hash'`">",
        "<title>$name, $(& $e $Computer 60), $($Now.ToString('yyyy-MM-dd'))</title><style>$css</style></head><body>", '<div class="bar"><button type="button">Print or save as PDF</button></div><div class="page">') +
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
