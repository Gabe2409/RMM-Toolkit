#Requires -Version 5.1
<#
    RMMToolkit.Report.psm1
    ----------------------
    Turns results into something people read: what happened in which order,
    the letter for the customer and the abuse report. Nothing here reads the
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
        Time; a time of exactly midnight means only the day is known).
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
    # Two clients of the same tool are one line
    $seen = @{}; $list = @($Arrivals | Where-Object { $_ -and $_.Time } | Sort-Object Time | Where-Object { -not $seen[$_.Name]; $seen[$_.Name] = $true })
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
    foreach ($a in ($list | Select-Object -First 4)) {
        & $note $a.Time "$(& $on $a.Time): $($a.Name) was installed$(if ($cause -and $exact -and $a -eq $first -and $a.Time -gt $cause.Time) { ", $(Format-Gap ($a.Time - $cause.Time)) later" })."
    }
    $after = @($Timeline | Where-Object { $_.Time -ge $first.Time })
    $visits = @($after | Where-Object { $_.Source -like '* session' } | Sort-Object Time)
    if ($visits) { & $note $visits[0].Time "$(& $on $visits[0].Time): first recorded remote session$(if ($visits[0].User) { " ($($visits[0].User))" })$(if ($visits.Count -gt 1) { "; $($visits.Count) sessions in total, the last on $(& $on $visits[-1].Time)" })." }
    foreach ($x in ($dated | Sort-Object Time)) { $say.Add($x.Text) }
    if ($list.Count -gt 4) { $say.Add("$($list.Count - 4) more remote tools followed.") }
    $more = @(foreach ($x in @('Helper program run', 'helper program', 'run'), @('Account created', 'user account', 'was created'), @('Private file opened', 'private-looking file', 'opened'), @('Protection', 'protection setting', 'changed')) {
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
        So the letter still knows what was found after the last, clean scan.
    #>
    param($Results = @(), [int]$Days = 7)
    $all = @($Results | Where-Object { $_ } | Sort-Object { [datetime]$_.Time })
    $job = [pscustomobject]@{ Scan = $null; Last = $null; Removed = @(); Fixed = @(); Blocked = @(); Scanner = $null; Open = @(); Checked = $false; CleanAfter = $false; SomeoneIn = $false; Story = @(); Sessions = @(); Followup = @(); Ask = @() }
    if (-not $all) { return $job }
    $from = ([datetime]$all[-1].Time).AddDays(-$Days)
    $all = @($all | Where-Object { [datetime]$_.Time -ge $from })
    $scans = @($all | Where-Object { $_.Tool -eq 'Triage' })
    if (-not $scans) { return $job }
    $job.Scan = $scans[0]; $job.Last = $scans[-1]
    # Names and texts of everything any scan listed
    $name = @{}; $text = @{}
    foreach ($s in $scans) {
        foreach ($i in @($s.Instances)) { $name["sc:$($i.Id)"] = "ScreenConnect (connected to $($i.CallbackHost))" }
        foreach ($t in @($s.Tools)) { $name[[string]$t.Key] = [string]$t.Name }
        foreach ($f in @($s.Findings)) { $x = Get-FindingFix $f; if ($x -and $f.Category -ne 'Keep out') { $text[[string]$x.Id] = [string]$f.Title } }
    }
    $done = @{}; $undone = @{}
    foreach ($r in $all) {
        if ($r.Tool -eq 'Cleanup' -and -not $r.DryRun) { foreach ($t in @($r.Targets)) { $done[[string]$t] = [datetime]$r.Time; $undone.Remove([string]$t) } }
        if ($r.Tool -eq 'Undo') { foreach ($t in @($r.Targets)) { $undone[[string]$t] = $true } }
    }
    $keys = @($done.Keys | Where-Object { -not $undone.ContainsKey($_) } | Sort-Object)
    $tools = @($keys | Where-Object { $_ -notlike 'fix:*' -and ($_ -ne 'sc:*' -or -not @($keys | Where-Object { $_ -like 'sc:?*' -and $_ -ne 'sc:*' }).Count) })
    $job.Removed = @($tools | ForEach-Object { if ($name.ContainsKey($_)) { $name[$_] } elseif ($_ -like 'sc:*') { 'ScreenConnect' } else { $_ } } | Select-Object -Unique)
    $job.Fixed = @($keys | Where-Object { $_ -like 'fix:*' -and $text.ContainsKey($_) } | ForEach-Object { $text[$_] })
    $job.Blocked = @($scans | ForEach-Object { Get-Prop $_ 'Blockable' } | Where-Object { $_ } | ForEach-Object {
            $on = Get-FixId 'Block' ([string]$_.Key); $off = Get-FixId 'Unblock' ([string]$_.Key)
            if ($keys -contains $on -and -not ($keys -contains $off -and $done[$off] -gt $done[$on])) { [string]$_.Name } } | Select-Object -Unique)
    $job.Scanner = Get-ScannerSummary -Results $all -Now ([datetime]$all[-1].Time)
    $end = @($done.Keys | Where-Object { $keys -contains $_ } | ForEach-Object { $done[$_] } | Sort-Object)[-1]
    if ($keys) {
        $groups = @($keys | ForEach-Object { Get-ResultGroup $_ } | Select-Object -Unique)
        $ok = @($groups | Where-Object { $g = $_; $v = @($all | Where-Object { $_.Tool -eq 'Verify' -and [datetime]$_.Time -gt $end -and (Get-ResultGroup @($_.Targets)[0]) -eq $g }); $v -and $v[-1].Verdict -eq 'Green' })
        $job.Checked = $ok.Count -eq $groups.Count
        $job.CleanAfter = [datetime]$job.Last.Time -gt $end -and $job.Last.Verdict -ne 'Red'
    }
    # Still there according to the last scan, and not handled since
    $job.Open = @(@($job.Last.Instances | Where-Object { -not $_.Trusted -and $keys -notcontains "sc:$($_.Id)" } | ForEach-Object { "ScreenConnect (connected to $($_.CallbackHost))" }) +
                  @($job.Last.Tools | Where-Object { $_.Severity -in 'High', 'Medium' -and -not $_.Trusted -and $keys -notcontains [string]$_.Key } | ForEach-Object { [string]$_.Name }) | Select-Object -Unique)
    # Nothing the toolkit removes, so the customer has to decide
    $job.Ask = @($job.Last.Findings | Where-Object { $_ -and $_.Category -eq 'Browser' -and $_.Severity -eq 'Medium' -and -not (Get-FindingFix $_) } | ForEach-Object { [string]$_.Title } | Select-Object -First 8)
    $all = $scans; $found = @($all | ForEach-Object { $_.Findings })
    $job.SomeoneIn = [bool](@($scans | ForEach-Object { $_.Instances } | Where-Object { $_ -and -not $_.Trusted }).Count -or @($scans | ForEach-Object { $_.Tools } | Where-Object { $_ -and $_.Severity -eq 'High' }).Count -or
                            @($found | Where-Object { $_ -and $_.Severity -eq 'High' -and $_.Category -in 'Hiding', 'Windows remote access', 'Known attack', 'Device management' }).Count)
    $told = @($scans | Where-Object { @(Get-Prop $_ 'Story' | Where-Object { $_ }).Count })[0]
    $job.Story = @(Get-Prop $told 'Story' | Where-Object { $_ })
    $job.Sessions = @($job.Scan.Sessions | Where-Object { $_ })
    $job.Followup = @($(if (@($found | Where-Object { $_ -and $_.Category -eq 'Snooping' -and $_.Severity -eq 'High' }).Count) { 'passwords' }), $(if (@($found | Where-Object { $_ -and $_.Category -in 'Typed command', 'Download' -and $_.Severity -eq 'High' }).Count) { 'bait' }) | Where-Object { $_ })
    return $job
}

function New-CustomerLetter {
    <#
        One printable page in plain words, everything inside one file. All text
        that comes from the PC is encoded: file names and web addresses are
        chosen by the attacker.
    #>
    param($Results = @(), $Company = $null, [datetime]$Now = (Get-Date), [string]$Computer = $env:COMPUTERNAME)
    $j = Get-JobSummary -Results $Results
    $e = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
    $h = [System.Collections.Generic.List[string]]::new()
    $en = [Globalization.CultureInfo]::GetCultureInfo('en-US')
    # 2026-08-12 19:35 -> Aug 12, 2026, 7:35 PM
    $date = { param($t) [regex]::Replace([string]$t, '(?<![\w-])\d{4}-\d\d-\d\d( \d\d:\d\d)?(?![\w-])', { param($m) try { [datetime]::Parse($m.Value, [Globalization.CultureInfo]::InvariantCulture).ToString($(if ($m.Groups[1].Success) { 'MMM d, yyyy, h:mm tt' } else { 'MMM d, yyyy' }), $en) } catch { $m.Value } }) }
    $list = { param($items, $tag = 'ul') if (@($items).Count) { $h.Add("<$tag>"); foreach ($i in $items) { $h.Add("<li>$(& $e (& $date $i))</li>") }; $h.Add("</$tag>") } }
    $some = { param($items) $a = @($items); if ($a.Count -le 1) { "$($a)" } else { "$(($a | Select-Object -SkipLast 1) -join ', ') and $($a[-1])" } }
    $us = [string](Get-Prop $Company 'name')

    $tone, $head, $lead = if (-not $j.Scan) { 'grey', 'Not checked yet', 'No scan has been done on this computer.' }
        elseif ($j.Removed -and $j.Checked -and -not $j.Open) { 'green', 'Cleaned up and checked', "We removed $(& $some $j.Removed) and checked afterwards that nothing was left." }
        elseif ($j.Removed -and $j.Open) { 'amber', 'Partly cleaned up', "We removed $(& $some $j.Removed). Please tell us whether you use $(& $some $j.Open) yourself." }
        elseif ($j.Removed) { 'amber', 'Removed, final check still to come', "We removed $(& $some $j.Removed). A last check after a restart is still to come." }
        elseif ($j.SomeoneIn) { 'red', 'Somebody could get into this computer', 'We found software or settings that let someone else see and control this computer.' }
        elseif ($j.Open) { 'amber', 'A question for you', "Do you use $(& $some $j.Open)? If not, tell us and we will remove $(if ($j.Open.Count -eq 1) { 'it' } else { 'them' })." }
        elseif ($j.Fixed) { 'green', 'Settings put right', 'We found no unwanted remote access. Some settings had been changed; we put them right.' }
        elseif ($j.Last.Verdict -eq 'Green') { 'green', 'Nothing unwanted found', 'We found no signs of unwanted remote access on this computer.' }
        else { 'amber', 'Some things to go over with you', 'We found no unwanted remote access, but a few things worth talking about.' }

    $h.Add('<h1>Computer check</h1>'); $h.Add("<p class='meta'>Computer $(& $e $Computer), $($Now.ToString('MMMM d, yyyy', $en))</p>")
    $h.Add("<div class='box $tone'><strong>$(& $e $head)</strong><br>$(& $e $lead)</div>")

    if ($j.SomeoneIn) {
        $h.Add('<h2>What happened</h2>')
        if ($j.Story) { & $list $j.Story } else { $h.Add('<p>This usually starts with an email that seems to come from someone you know, for example an invitation, or a web page that asks you to &quot;verify&quot; or &quot;download&quot; something.</p>') }
        if ($j.Sessions) { $h.Add("<p>The computer keeps a record of $($j.Sessions.Count) remote session$(if ($j.Sessions.Count -ne 1) { 's' }). Please tell us $(if ($j.Sessions.Count -eq 1) { 'if you expected it' } else { 'which of them you expected' }):</p>"); & $list @($j.Sessions | Select-Object -First 8 | ForEach-Object { "$($_.Start), $($_.Tool)$(if ($_.Who) { ", $($_.Who)" })" }) }
    }
    $second = @(if ($j.Scanner -and $j.Scanner.Finished) { "Second opinion: $($j.Scanner.Text)" })
    if ($j.Removed -or $j.Fixed -or $j.Blocked -or $second) {
        $h.Add('<h2>What we did</h2>')
        & $list (@($j.Removed | ForEach-Object { "Removed: $_" }) + @(if ($j.Blocked) { "Blocked: this computer now refuses to start $(& $some $j.Blocked). Tell us if you ever need it" }) + @($j.Fixed | Select-Object -First 15 | ForEach-Object { "Put right: $_" }) + @(if ($j.Fixed.Count -gt 15) { "and $($j.Fixed.Count - 15) more settings" }) +
                 @(if ($j.Checked) { 'Checked again after the removal: everything is gone' }) + @(if ($j.CleanAfter) { 'Scanned the whole computer once more' }) + $second)
    }
    if ($j.SomeoneIn) {
        $h.Add('<h2>What you should do now</h2>')
        & $list @('Use another device you trust, such as your phone. Change the password of your email account first and turn on two-step verification.'
                  'In your email account, check for forwarding rules you did not make and for a recovery phone or address that is not yours.'
                  $(if ($j.Followup -contains 'passwords') { 'Passwords saved on this computer were read or copied. Treat every one of them as stolen and change them, starting with banking.' } else { 'Change the passwords for banking and for every site you used on this computer lately.' })
                  'Call your bank on the number on your card if you were signed in, paid something, or showed card or account details.'
                  'Tell your contacts that a message in your name may be fake.'
                  'Watch your bank and card statements for the next months.') 'ol'
        $report = @(Get-Prop $Company 'reportTo' | Where-Object { $_ })
        if ($report) { $h.Add('<h2>Where to report it</h2>'); & $list $report }
    }
    if ($j.Ask) {
        $h.Add('<h2>Please check</h2><p>Do you know these browser extensions? They did not come from the official store and can see the pages you open. If you did not add them yourself, tell us, or remove them on the extensions page of the browser.</p>')
        & $list $j.Ask
    }
    if ($j.SomeoneIn -or $j.Followup -contains 'bait') {
        $h.Add('<h2>How to stay safe</h2>')
        & $list @('No real web page asks you to press the Windows key and R and paste something. That is always a trick, also when it says "I am not a robot".'
                  'Nobody honest calls you, or shows a phone number on the screen, to get into your computer.'
                  'Unsure about an invitation or a file? Call the person who sent it.')
    }
    $contact = @('phone', 'email', 'website' | ForEach-Object { Get-Prop $Company $_ } | Where-Object { $_ })
    $h.Add('<p class="sign"><span>Technician</span><span>Customer</span></p>')
    if ($us -or $contact) { $h.Add("<p class='meta'>$(& $e ((@($us) + $contact | Where-Object { $_ }) -join '  |  '))</p>") }
    $css = 'body{font:15px/1.5 "Segoe UI",Arial,sans-serif;color:#1c2433;max-width:720px;margin:32px auto;padding:0 24px}h1{font-size:26px;margin:0}h2{font-size:17px;margin:22px 0 6px}ul,ol{margin:6px 0;padding-left:22px}li{margin:4px 0;overflow-wrap:anywhere}' +
           '.meta{color:#5a6478;margin:4px 0 16px}.brand{font-weight:600;color:#1f4fcc;margin:0 0 12px}.box{border-left:6px solid #5a6478;background:#f4f6fa;padding:12px 16px;margin:14px 0;overflow-wrap:anywhere}.green{border-color:#1e8a44}.amber{border-color:#d98a00}.red{border-color:#c0262d}' +
           '.sign{display:flex;gap:40px;margin-top:48px}.sign span{flex:1;border-top:1px solid #5a6478;padding-top:4px;color:#5a6478;font-size:13px}@media print{body{margin:0;max-width:none;font-size:12px;line-height:1.4}h1{font-size:20px}h2{font-size:14px;margin:12px 0 4px}li{margin:2px 0}.box{padding:8px 12px;margin:8px 0}.sign{margin-top:32px}.box{-webkit-print-color-adjust:exact;print-color-adjust:exact}h2{break-after:avoid}li{break-inside:avoid}}'
    $page = @'
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Computer check {0}</title><style>{1}</style></head><body>
{2}
</body></html>
'@
    if ($us) { $h.Insert(0, '<p class="brand">' + (& $e $us) + '</p>') }
    return $page.Replace('{0}', (& $e $Computer)).Replace('{1}', $css).Replace('{2}', ($h -join "`r`n"))
}

function Import-CompanyInfo {
    # config\company.json, and over it what was entered in the window. A mistake must never stop the work: the letter just goes without.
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
