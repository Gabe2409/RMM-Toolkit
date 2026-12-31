#Requires -Version 5.1
<#
.SYNOPSIS
    The toolkit window. Start it with Launch.bat (asks for admin, process-scope policy).

.DESCRIPTION
    No detection or removal logic here: the window builds arguments, runs the
    scripts hidden, follows their progress file and shows the result.json they
    write. What to do next comes from Get-ToolkitGuide in the common module.
    The state lives in the output folder, so closing the window or restarting
    the PC keeps your place. Layout: ui\MainWindow.xaml.

.PARAMETER UpdateSource
    Where to look for new versions. For tests.

.PARAMETER UpdatedFrom
    Set by the window itself when it opens again after an update.

.PARAMETER SavePicture
    For tests and the README: draw the window with the results found in
    -OutputRoot, save it as a PNG and close.
#>
param(
    [string]$OutputRoot = 'C:\Users\Public\RMM-Triage',
    [string]$UpdateSource = '',
    [string]$UpdatedFrom = '',
    [string]$SavePicture = '',
    [ValidateSet('Tools', 'Find', 'Story', 'Who', 'Log', 'Settings')][string]$PictureTab = 'Tools'
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Data, System.Xml
function Start-Again([string]$More = '') {
    $a = "-NoProfile -ExecutionPolicy Bypass -STA -File `"$PSCommandPath`" -OutputRoot `"$OutputRoot`" $More"
    if ($UpdateSource) { $a += " -UpdateSource `"$UpdateSource`"" }
    if ($SavePicture) { $a += " -SavePicture `"$SavePicture`" -PictureTab $PictureTab" }
    $p = Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList $a -WindowStyle Hidden -PassThru
    if ($SavePicture) { $p.WaitForExit() }
}
# An update was cut off, for example because the stick was pulled out: the new version is complete, so finish that first
$unfinished = Join-Path $PSScriptRoot 'rmmtk-update'
if (Test-Path -LiteralPath (Join-Path $unfinished 'checksums.txt')) {
    try {
        # The new one, wherever it is by now
        $m = @($unfinished, $PSScriptRoot | ForEach-Object { Join-Path $_ 'lib\RMMToolkit.Update.psm1' } | Where-Object { Test-Path -LiteralPath $_ })[0]
        Import-Module $m -Force -DisableNameChecking
        Complete-ToolkitUpdate -Root $PSScriptRoot
    } catch {
        [void][Windows.MessageBox]::Show("An update of the toolkit was cut off and can't be finished:`n`n$($_.Exception.Message)`n`nCopy the whole toolkit folder again.", 'RMM Toolkit', 'OK', 'Error')
        exit 1
    }
    Start-Again; exit 0
}
foreach ($m in 'Common', 'Report', 'JobFile', 'Improve', 'OneClick', 'Update') { Import-Module (Join-Path $PSScriptRoot "lib\RMMToolkit.$m.psm1") -Force -DisableNameChecking }
$configDir = Join-Path $PSScriptRoot 'config'
. (Join-Path $PSScriptRoot 'ui\SettingsWindow.ps1')

try {
    $xml = New-Object Xml.XmlDocument; $xml.Load((Join-Path $PSScriptRoot 'ui\MainWindow.xaml'))
    $win = [Windows.Markup.XamlReader]::Load((New-Object Xml.XmlNodeReader $xml))
    $cfg = Import-ToolkitConfig -ConfigDir $configDir
} catch {
    [void][Windows.MessageBox]::Show("The toolkit can't start:`n`n$($_.Exception.Message)`n`nCopy the whole toolkit folder again, or fix the file named above.", 'RMM Toolkit', 'OK', 'Error')
    exit 1
}
$ui = @{}
foreach ($n in $xml.SelectNodes("//*[@*[local-name()='Name']]")) { $k = $n.GetAttribute('Name', 'http://schemas.microsoft.com/winfx/2006/xaml'); if ($k) { $c = $win.FindName($k); if ($c) { $ui[$k] = $c } } }

$script:results = @(); $script:scan = $null; $script:shown = $null; $script:guide = $null; $script:online = @(); $script:tick = 0
$script:run = $null                                          # the script that is running now
$script:queue = [Collections.Generic.Queue[object]]::new()   # what runs after it
$script:loading = $false
$script:marked = $false                                       # findings marked since the improvement file was written
$said = { param($mark) switch ($mark) { 'done' { 'You marked this as dealt with' } 'wrong' { 'You marked this as a false alarm' } default { '' } } }
$script:ticks = @{}                                          # findings to put right: fix id -> ticked
$script:blocks = @{}                                         # tools that can be kept from starting again: key -> fix id
$script:job = $null                                          # the one-click job, from the approval to the scan at its end
$script:kept = @()                                           # what the technician unticked for it: stays unticked
$script:picked = @{}                                         # what the scan wants ticked
$script:restarting = $false
$script:after = $false                                       # the job is done, a virus scan ends it; the report opens after that
$exitText = @{ 10 = 'not running as administrator'; 11 = 'more than one ScreenConnect client; tick the ones to remove'; 12 = 'nothing to remove while other clients stay'; 13 = 'a file in the config folder is broken'; 14 = 'nothing that can be changed was ticked'; 15 = 'Windows could not list its services; restart and try again'; 17 = 'no scanner of Microsoft can be used here. If another virus protection is in charge, scan with that one, or put msert.exe (Microsoft Safety Scanner) next to Launch.bat'; 16 = 'an unexpected error, see the Log tab. Try once more; if it stays, restart this PC first' }
$brush = { param($hex) (New-Object Windows.Media.BrushConverter).ConvertFromString($hex) }
$tone = @{ Neutral = '#1F4FCC'; Red = '#C0262D'; Amber = '#D98A00'; Green = '#1E8A44' }

# ---------------------------------------------------------------------------
# Tables behind the lists
# ---------------------------------------------------------------------------
function New-Table([Collections.IDictionary]$Columns) {
    $t = New-Object Data.DataTable
    foreach ($c in $Columns.Keys) { [void]$t.Columns.Add($c, $Columns[$c]) }
    return ,$t
}
$tblTools = New-Table ([ordered]@{ On = [bool]; CanTick = [bool]; Key = [string]; Severity = [string]; Name = [string]; Why = [string]; Connects = [string]; Arrived = [string]; Items = [string]; Trusted = [bool]; CanTrust = [bool]; CanBad = [bool]; Address = [string] })
$tblFind  = New-Table ([ordered]@{ On = [bool]; CanTick = [bool]; Key = [string]; Fix = [string]; Severity = [string]; Category = [string]; Title = [string]; Detail = [string]; Mark = [string]; CanMark = [bool]; Said = [string] })
$tblWho   = New-Table ([ordered]@{ Start = [string]; Tool = [string]; Who = [string]; How = [string] })
$tblTime  = New-Table ([ordered]@{ Time = [string]; Source = [string]; Message = [string]; User = [string]; Key = [bool] })
$ui.LstTime.ItemsSource = $tblTime.DefaultView
$ui.LstTools.ItemsSource = $tblTools.DefaultView; $ui.LstFind.ItemsSource = $tblFind.DefaultView; $ui.LstWho.ItemsSource = $tblWho.DefaultView

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Add-LogLine([string]$Text) { $ui.TxtLog.AppendText("$(Get-Date -Format 'HH:mm:ss')  $Text`r`n"); $ui.TxtLog.ScrollToEnd() }
function Show-Message([string]$Text, [string]$Buttons = 'OK', [string]$Icon = 'Information') { [Windows.MessageBox]::Show($win, $Text, 'RMM Toolkit', $Buttons, $Icon) }
function Limit-ToScreen($Window) {
    # Many laptops have less room than the window would like, above all with enlarged text: then the buttons at the bottom would be off the screen
    $room = [Windows.SystemParameters]::WorkArea
    foreach ($d in 'Width', 'Height') { $Window."Min$d" = [math]::Min($Window."Min$d", $room.$d); $Window.$d = [math]::Min($Window.$d, $room.$d) }
}
function Invoke-Safely([scriptblock]$Action) { try { & $Action } catch { Add-LogLine "ERROR: $($_.Exception.Message)"; $ui.Tabs.SelectedItem = $ui.TabLog } }


function Get-Ticked {
    $tools = @($tblTools.Rows | Where-Object { $_.On } | ForEach-Object { [string]$_.Key })
    $block = @(if ($ui.ChkBlock.IsChecked) { $tools | ForEach-Object { $script:blocks[(Get-BlockKey $_)] } | Where-Object { $_ } })
    @($tools) + @(@($script:ticks.Keys | Where-Object { $script:ticks[$_] }) + $block | Sort-Object -Unique)
}
function Get-BlockKey([string]$Key) { if ($Key -like 'sc:*') { 'screenconnect' } else { $Key } }
function Get-BootTime { try { (Get-Date).AddMilliseconds(-[double][Diagnostics.Stopwatch]::GetTimestamp() / [Diagnostics.Stopwatch]::Frequency * 1000) } catch { [datetime]::MinValue } }

# ---------------------------------------------------------------------------
# Showing results
# ---------------------------------------------------------------------------
function Show-Scan($r) {
    # Remote tools and sessions always come from the last scan
    $script:loading = $true
    if (-not $script:scan -or $script:scan.Time -ne $r.Time) {
        # What was undone since the scan stays unticked: somebody wanted it back
        $undone = @($script:results | Where-Object { $_.Tool -eq 'Undo' -and [datetime]$_.Time -gt [datetime]$r.Time } | ForEach-Object { $_.Targets })
        $script:ticks = @{}; $script:picked = @{}
        foreach ($f in @($r.Findings)) { $x = Get-FindingFix $f; if ($x) { $script:picked[[string]$x.Id] = [bool]$x.On; $script:ticks[[string]$x.Id] = [bool]$x.On -and $undone -notcontains $x.Id -and $script:kept -notcontains $x.Id } }
        $ui.ChkBlock.IsChecked = $true
    }
    $script:scan = $r
    $gone = @($script:guide.Cleaned)
    $isGone = { param($key) $gone -contains $key -or ($key -like 'sc:*' -and $gone -contains 'sc:*') }
    $tblTools.Clear(); $tblWho.Clear()
    $live = @{}; foreach ($c in @($r.Connections)) { if ($c.State -eq 'Established') { $live[[string](Get-Prop $c 'Tool')] = $true } }
    $rows = [Collections.Generic.List[object]]::new()
    $row = {
        param($key, $can, $on, $sev, $name, $why, $connects, $arrived, $items, $trusted, $address)
        if (-not (Test-ItemKey $key)) { $can = $on = $false }
        $script:picked[[string]$key] = [bool]$on
        if ($script:kept -contains $key) { $on = $false }
        if (& $isGone $key) { $on = $false; $sev = 'Gone'; $why = 'removed, not verified yet' }
        if (-not $can) { $why += "; can't be removed here, use Windows Settings > Apps" }
        $rows.Add([pscustomobject]@{ On = $on; Can = $can; Key = $key; Severity = $sev; Name = $name; Why = $why; Connects = $connects; Arrived = $arrived; Items = $items; Trusted = $trusted; Address = [string]$address })
    }
    foreach ($i in @($r.Instances)) {
        $f = @($r.Findings | Where-Object { $_.Category -eq 'ScreenConnect' -and "$($_.Detail)" -like "Client $($i.Id);*" })[0]
        $why = if ($f -and $f.Title -match '\((.+)\)$') { $Matches[1] } else { '' }
        & $row "sc:$($i.Id)" $true (-not $i.Trusted) $(if ($f) { $f.Severity } else { 'High' }) "ScreenConnect client $($i.Id)" "$why$(if ($live.Count -and $live.Keys -match 'ScreenConnect') { '; connected right now' })" "$($i.CallbackHost):$($i.CallbackPort)" $(if ($f -and $f.Detail -match 'installed (\d{4}-\d\d-\d\d)') { $Matches[1] } else { 'unknown' }) $(if ($f) { $f.Detail } else { '' }) ([bool]$i.Trusted) (ConvertTo-HostEntry $i.CallbackHost)
    }
    foreach ($t in @($r.Tools)) {
        $can = [bool]$t.Removable
        # The scan says which ones to tick (Test-ToolPick); versions before 2.10 left it to the window
        $pick = Get-Prop $t 'Pick'; $on = $can -and -not $t.Trusted -and $(if ($null -ne $pick) { [bool]$pick } else { $t.Severity -eq 'High' -or $t.Key -like 'sc:*' })
        $connects = if ($t.Controller) { $t.Controller } elseif ($t.Live) { (@($r.Connections | Where-Object { $_.State -eq 'Established' -and (Get-Prop $_ 'Tool') -eq $t.Name } | ForEach-Object { $_.Remote }) | Select-Object -Unique -First 2) -join ', ' } elseif ($t.Key -like 'ad-*') { '-' } else { 'not recorded' }
        & $row $t.Key $can $on $t.Severity $t.Name "$($t.Why)$(if ($t.Live) { '; connected right now' })" $connects $(if ($t.InstalledOn) { $t.InstalledOn } else { 'unknown' }) ((@($(if ($t.Note) { $t.Note }), $(if ($t.Signer) { "Made by $($t.Signer)" })) + @($t.Items) | Where-Object { $_ }) -join "`r`n") ([bool]$t.Trusted) $(if ($t.Controller) { Get-OwnRelay $t.Controller })
    }
    # Worst first; ScreenConnect before others of the same weight; removed ones last
    $rank = @{ High = 0; Medium = 1; Low = 2; Info = 3; Gone = 4 }
    foreach ($x in ($rows | Sort-Object { $rank[[string]$_.Severity] }, { $_.Key -notlike 'sc:*' }, Name)) {
        # ScreenConnect is trusted by its address, the others as a tool; a relay that all customers of a tool share says nothing about an attacker
        $isSc = $x.Key -like 'sc:*'; $known = if ($isSc) { [bool]$x.Address } else { [bool]($cfg.Signatures.vendors | Where-Object { $_.key -eq $x.Key -and $_.name -notmatch 'attacks|\bfake\b' }) }
        [void]$tblTools.Rows.Add($x.On, $x.Can, $x.Key, $x.Severity, $x.Name, $x.Why, $x.Connects, $x.Arrived, $x.Items, $x.Trusted, ($known -and -not $x.Trusted -and $x.Severity -ne 'Gone'), ([bool]$x.Address -and -not $x.Trusted), $x.Address)
    }
    foreach ($s in @($r.Sessions)) { [void]$tblWho.Rows.Add([string]$s.Start, "$($s.Tool)$(if (Get-Prop $s 'To') { "`r`n$($s.To)" })", $(if ($s.Who) { [string]$s.Who } else { 'not recorded' }), [string]$s.How) }
    $tblTime.Clear(); foreach ($x in @(Get-Prop $r 'Timeline')) { if ($x) { [void]$tblTime.Rows.Add([string]$x.Time, [string]$x.Source, [string]$x.Message, [string]$x.User, [bool]$x.Key) } }
    $story = @(Get-Prop $r 'Story' | Where-Object { $_ })
    $ui.TxtStory.Text = if ($story) { $story -join "`r`n" } else { 'No clear trace of how somebody got in. That is normal on a clean PC; downloads that were deleted and logs that were cleared leave nothing to show.' }
    $ui.BtnAbuse.Visibility = if ($r.SummaryPath -and (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $r.SummaryPath) 'abuse-report.txt'))) { 'Visible' } else { 'Collapsed' }
    Update-TimeFilter
    $n = $tblTools.Rows.Count
    $ui.TabTools.Header = "Programs ($n)"; $ui.TabWho.Header = "Who connected ($($tblWho.Rows.Count))"
    $ui.TxtWho.Text = if ($tblWho.Rows.Count) { 'Who connected and what they sent or ran, as recorded by the remote tools and by Windows in the last 90 days or more, newest first. Ask the customer which ones they expected.' } else { "No recorded sessions. That isn't proof nobody connected: many tools keep no log, or remove it." }
    # Tools Windows can keep from starting again: tool key -> the fix that does it
    $script:blocks = @{}; $names = @(foreach ($b in @(Get-Prop $r 'Blockable')) {
        if (-not $b -or -not $b.Here -or -not (Get-Prop $b 'Auto')) { continue }
        $script:blocks[[string]$b.Key] = Get-FixId 'Block' ([string]$b.Key)
        if (@($tblTools.Rows | Where-Object { $_.CanTick -and $_.Severity -ne 'Gone' -and (Get-BlockKey $_.Key) -eq $b.Key }).Count) { $b.Name -replace ' / .*$' }
    })
    $ui.TxtBlock.Text = "Also block $($names -join ', '): Windows then refuses to start $(if ($names.Count -eq 1) { 'it if it is' } else { 'them if they are' }) installed again (can be undone)"
    $ui.BlockBox.Visibility = if ($names) { 'Visible' } else { 'Collapsed' }
    if ($ui.BlockBox.Visibility -ne 'Visible') { $ui.ChkBlock.IsChecked = $false }
    $script:loading = $false
}

function Update-TimeFilter {
    $tblTime.DefaultView.RowFilter = if ($ui.ChkAll.IsChecked) { '' } else { 'Key = true' }
    $ui.TabStory.Header = "What happened ($($tblTime.DefaultView.Count))"
}

function Show-Findings($list) {
    # Findings follow the last thing that ran: scan, preview, removal or check
    $script:loading = $true
    $script:shown = @($list)
    $tblFind.Clear()
    $done = @($script:guide.Cleaned); $marks = Get-FindingMarks -OutputRoot $OutputRoot
    foreach ($r in $script:shown) { foreach ($f in @($r.Findings)) {
        $x = Get-FindingFix $f; $id = if ($x) { [string]$x.Id } else { '' }
        $can = $id -and $script:ticks.ContainsKey($id) -and $script:scan -and $r.Time -eq $script:scan.Time -and $done -notcontains $id
        $text = if ($can) { "Fix: $($x.Text)$(if (Get-Prop $x 'Final') { ' (no undo)' })" } elseif ($id -and $done -contains $id -and $f.Category -ne 'Remaining') { 'Put right' } elseif (Get-Prop $f 'Past') { 'From a log, nothing to remove here' } else { '' }
        [void]$tblFind.Rows.Add([bool]($can -and $script:ticks[$id]), [bool]$can, $id, $text, [string]$f.Severity, [string]$f.Category, [string]$f.Title, [string](Get-Prop $f 'Detail'), $(if (Get-Prop $f 'Fresh') { 'New since the last scan' } elseif (Get-Prop $f 'Told') { 'Known from the last scan' } else { '' }),
            [bool]($r.Tool -eq 'Triage' -and $f.Severity -ne 'Info'), $(if ($r.Tool -eq 'Triage') { & $said $marks["$($f.Category)|$($f.Title)"] } else { '' }))
    } }
    # What earlier scans of this job found and this one doesn't any more
    if ($script:shown.Count -and $script:shown[0].Tool -eq 'Triage') {
        $gone = @((Get-JobSummary -Results $script:results -Marks $marks).Findings | Where-Object { -not $_.Here -and -not $_.Past })
        foreach ($f in @($gone | Where-Object { $_.Unseen })) {
            [void]$tblFind.Rows.Add($false, $false, '', '', $f.Severity, [string]$f.Category, [string]$f.Title, [string](Get-Prop $f.Raw 'Detail'), 'Found by an earlier scan. This one did not look there, or not that far back', $true, (& $said $marks["$($f.Category)|$($f.Title)"]))
        }
        foreach ($f in @($gone | Where-Object { -not $_.Unseen -and $_.State -in 'Gone', 'Put right', 'Removed', 'Dealt with', 'False alarm' })) {
            [void]$tblFind.Rows.Add($false, $false, '', '', 'Gone', [string]$f.Category, [string]$f.Title, "Was rated $($f.Severity).", $(if ($f.State -in 'Put right', 'Removed') { "$($f.State), not there any more" } else { 'Not there any more in this scan' }), $false, (& $said $marks["$($f.Category)|$($f.Title)"]))
        }
    }
    foreach ($s in 'High', 'Medium', 'Low', 'Info', 'Gone') { $ui["Tgl$s"].Content = "$s $(@($tblFind.Rows | Where-Object { $_.Severity -eq $s }).Count)" }
    $isScan = $script:shown.Count -and $script:shown[0].Tool -eq 'Triage'
    # A preview's steps are "Info": show them, they are the point of the preview
    $ui.TglGone.IsChecked = $true; $ui.TglGone.Visibility = if (@($tblFind.Rows | Where-Object { $_.Severity -eq 'Gone' }).Count) { 'Visible' } else { 'Collapsed' }
    # What starts ticked, such as pop-up sites, must be in sight
    foreach ($s in 'Low', 'Info') { $ui["Tgl$s"].IsChecked = -not $isScan -or [bool]@($tblFind.Rows | Where-Object { $_.Severity -eq $s -and $_.On }).Count }
    $ui.TglHigh.IsChecked = $true; $ui.TglMedium.IsChecked = $true
    if ($script:shown.Count) {
        $r = $script:shown[0]
        $what = if ($isScan) { 'Scan' } elseif ($r.Tool -eq 'Undo') { 'Undo' } elseif ($r.Tool -eq 'Verify') { 'Check' } elseif ($r.Tool -eq 'Scanner') { 'Second opinion' } elseif ($r.DryRun) { 'Preview' } else { 'Removal' }
        $since = Get-Prop $r 'Since'
        $ui.TxtShown.Text = "Showing: $what, $(([datetime]$r.Time).ToString('yyyy-MM-dd HH:mm'))$(if ($since) { ". Since the one before: $($since.Fresh) new, $($since.Gone) gone" })$(if ($isScan -and [string](Get-Prop $r 'Version') -ne (Get-ToolkitVersion)) { '. Made with another version of the toolkit: scan again' })"
    } else { $ui.TxtShown.Text = 'No results yet' }
    $ui.TxtFind.Text = if ($isScan) { 'Ticked findings will be put right, and can be put back unless it says no undo. The others need you: click one to mark it as dealt with or as a false alarm.' } elseif (-not $script:shown.Count) { '' } elseif ($r.Tool -eq 'Cleanup' -and $r.DryRun) { 'These steps will be taken. To change the ticks, go back to the scan.' } else { 'What was done and what is left.' }
    $ui.BtnBack.Visibility = if ($script:shown.Count -and -not $isScan -and $script:scan) { 'Visible' } else { 'Collapsed' }
    $script:loading = $false
    Update-Filter
}

function Update-Filter {
    if ($script:loading) { return }
    $parts = @(foreach ($s in 'High', 'Medium', 'Low', 'Info', 'Gone') { if ($ui["Tgl$s"].IsChecked) { "Severity = '$s'" } })
    $q = if ($parts) { '(' + ($parts -join ' OR ') + ')' } else { '1 = 0' }
    $text = $ui.TxtSearch.Text.Trim()
    if ($text) {
        $safe = [regex]::Replace($text, "[\[\]*%]", { param($m) "[$($m.Value)]" }) -replace "'", "''"
        $q += " AND (Title LIKE '%$safe%' OR Detail LIKE '%$safe%' OR Category LIKE '%$safe%')"
    }
    $tblFind.DefaultView.RowFilter = $q
    $ui.TxtFindEmpty.Text = if ($tblFind.DefaultView.Count) { '' } elseif ($tblFind.Rows.Count) { 'Nothing matches the filter.' } else { 'No findings.' }
}

function Update-Steps([int]$Now, [bool]$Finished) {
    $ui.Steps.Children.Clear()
    $i = 0
    foreach ($name in 'Scan', 'Review', 'Disconnect', 'Remove', 'Verify') {
        $i++
        $done = $i -lt $Now -or $Finished; $here = $i -eq $Now -and -not $Finished
        $p = New-Object Windows.Controls.StackPanel; $p.Orientation = 'Horizontal'
        $dot = New-Object Windows.Controls.Border; $dot.Width = 28; $dot.Height = 28; $dot.CornerRadius = 14
        $dot.Background = & $brush $(if ($done) { '#1E8A44' } elseif ($here) { '#1F4FCC' } else { '#E3E8F2' })
        if ($done) {
            $t = New-Object Windows.Shapes.Path; $t.Data = [Windows.Media.Geometry]::Parse('M0,5 L4,9 L12,0'); $t.Stroke = & $brush '#FFFFFF'; $t.StrokeThickness = 2.2
        } else {
            $t = New-Object Windows.Controls.TextBlock; $t.Text = "$i"; $t.FontWeight = 'SemiBold'; $t.Foreground = & $brush $(if ($here) { '#FFFFFF' } else { '#5A6478' })
        }
        $t.HorizontalAlignment = 'Center'; $t.VerticalAlignment = 'Center'
        $dot.Child = $t; [void]$p.Children.Add($dot)
        $l = New-Object Windows.Controls.TextBlock; $l.Text = $name; $l.Margin = '10,0,0,0'; $l.VerticalAlignment = 'Center'; $l.FontWeight = if ($here) { 'SemiBold' } else { 'Normal' }
        $l.Foreground = & $brush $(if ($here) { '#1C2433' } else { '#5A6478' })
        [void]$p.Children.Add($l); [void]$ui.Steps.Children.Add($p)
    }
}

function Update-Window {
    # One place decides what every button and text says
    $g = Get-ToolkitGuide -Results $script:results -Selected (Get-Ticked) -Online $(if (-not $script:offline) { $script:online }) -BootTime (Get-BootTime) -Approved $(if ($script:job) { $script:job.Keys })
    $script:guide = $g
    $busy = [bool]$script:run
    $finished = $g.Step -eq 2 -and $g.Tone -eq 'Green' -and -not $busy
    Update-Steps $(if ($busy) { $script:run.Step } else { $g.Step }) $finished
    $ui.Stripe.Background = & $brush $tone[$(if ($busy) { 'Neutral' } else { [string]$g.Tone })]
    $ui.TxtTitle.Text = if ($busy) { $script:run.Title } else { $g.Title }
    $ui.TxtNext.Text = if ($busy) { $script:run.Note } else { $g.Text }
    $ui.Busy.Visibility = if ($busy) { 'Visible' } else { 'Collapsed' }
    $ui.Options.Visibility = if ($busy -or $g.Action -ne 'Scan') { 'Collapsed' } else { 'Visible' }
    $ui.BtnMain.Content = if ($busy) { 'Cancel' } else { $g.Label }
    $ui.BtnMain.Visibility = if (($busy -and $script:run.Kind -notin 'Scan', 'Scanner') -or (-not $busy -and -not $g.Action)) { 'Collapsed' } else { 'Visible' }
    $ui.BtnMain.Background = & $brush $(if ($busy) { '#5A6478' } elseif ($g.Action -in 'Job', 'Cleanup') { '#C0262D' } else { '#1F4FCC' })
    $ui.BtnMain.BorderBrush = $ui.BtnMain.Background
    $ui.BtnAlso.Visibility = if (-not $busy -and $g.Also) { 'Visible' } else { 'Collapsed' }
    $ui.BtnAlso.Content = switch ([string]$g.Also) { 'DryRun' { 'Preview first' } 'Verify' { if ($script:job) { 'Go on without a restart' } else { 'Verify without restart' } } 'Confirm' { 'It is offline, continue' } default { '' } }
    foreach ($b in 'BtnScan', 'BtnVerify', 'BtnSettings', 'BtnSecond', 'BtnUpdate', 'BtnNet') { $ui[$b].IsEnabled = -not $busy }
    $ui.BtnNet.Visibility = if (Get-NetworkOff -OutputRoot $OutputRoot) { 'Visible' } else { 'Collapsed' }
    foreach ($b in 'BtnScan', 'BtnSecond') { $ui[$b].Visibility = if ($script:scan) { 'Visible' } else { 'Collapsed' } }; $ui.BtnVerify.Visibility = if (@($g.Cleaned).Count) { 'Visible' } else { 'Collapsed' }
    foreach ($b in 'BtnReport', 'BtnJob', 'BtnImprove') { $ui[$b].IsEnabled = [bool]$script:scan }
    $ui.ChkVirus.Visibility = if (-not $busy -and $g.Action -eq 'Job' -and @(Get-Ticked | Where-Object { $_ -notlike 'fix:*' })) { 'Visible' } else { 'Collapsed' }
    foreach ($l in 'LstTools', 'LstFind', 'BlockBox') { $ui[$l].IsEnabled = -not $busy -and -not $script:job }
    $ui.BtnUndo.Visibility = if (@($g.Fixed).Count) { 'Visible' } else { 'Collapsed' }; $ui.BtnUndo.IsEnabled = -not $busy -and -not $script:job
    # Ticks on the other tab must not go unnoticed
    $n = @($script:ticks.Keys | Where-Object { $script:ticks[$_] -and @($g.Cleaned) -notcontains $_ }).Count
    $ui.TabFind.Header = "Findings ($($tblFind.Rows.Count)$(if ($n) { ", $n ticked" }))"
    $count = $tblTools.Rows.Count
    $ui.TxtTools.Text = if (-not $script:scan) { 'Nothing scanned yet.' } else { "$(if ($count) { 'Ticked items will be removed. Ask the customer about the others. Click a row to see everything that belongs to it.' } else { 'The last scan found no remote-access tools.' })$(if ($n) { " $n finding$(if ($n -ne 1) { 's are' } else { ' is' }) ticked too, see Findings." })" }
    $ui.TxtNet.Text = if ($script:online) { "Online: $($script:online -join ', ')" } else { 'Offline' }
    $ui.PillNet.Background = & $brush $(if ($script:online) { '#2B3B62' } else { '#1E8A44' })
}

function Update-All([switch]$Newest) {
    # Re-read the output folder. -Newest = show what just ran.
    $script:results = @(Get-ToolkitResults -OutputRoot $OutputRoot)
    $script:guide = Get-ToolkitGuide -Results $script:results
    $scan = @($script:results | Where-Object { $_.Tool -eq 'Triage' } | Sort-Object { [datetime]$_.Time } -Descending)[0]
    $ticked = @{}; foreach ($r in $tblTools.Rows) { $ticked[[string]$r.Key] = [bool]$r.On }
    $same = $scan -and $script:scan -and $scan.Time -eq $script:scan.Time
    if ($scan) { Show-Scan $scan }
    if ($same) { foreach ($r in $tblTools.Rows) { if ($r.Severity -ne 'Gone' -and $ticked.ContainsKey([string]$r.Key)) { $r.On = $ticked[[string]$r.Key] } } }
    if (-not $Newest) {
        # Reopened: show the last thing that ran. ScreenConnect and the other tools are two results of one click.
        $last = @($script:results | Sort-Object { [datetime]$_.Time } -Descending)
        if ($last) { $last = @($last | Where-Object { $_.Tool -eq $last[0].Tool -and $_.DryRun -eq $last[0].DryRun -and ([datetime]$last[0].Time - [datetime]$_.Time).TotalMinutes -lt 30 }) }
        $seen = @{}; Show-Findings @(foreach ($r in $last) { $k = Get-ResultGroup @($r.Targets)[0]; if (-not $seen[$k]) { $seen[$k] = $true; $r } })
    }
    Update-Window
}

# ---------------------------------------------------------------------------
# Running the scripts
# ---------------------------------------------------------------------------
function Start-Next {
    if ($script:run -or -not $script:queue.Count) { return }
    $job = $script:queue.Dequeue()
    $progress = Join-Path $env:TEMP "rmm-toolkit-$([guid]::NewGuid().ToString('N')).txt"
    [IO.File]::WriteAllText($progress, '')
    $si = New-Object Diagnostics.ProcessStartInfo
    $si.FileName = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $si.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $PSScriptRoot $job.Script)`" -OutputRoot `"$OutputRoot`" -ProgressFile `"$progress`" $($job.Arguments)"
    $si.UseShellExecute = $false; $si.CreateNoWindow = $true; $si.RedirectStandardOutput = $true; $si.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($si)
    # Read on the side: a full pipe would stop the script. Only the error text is shown, and only if it fails.
    $job.Output = $p.StandardOutput.ReadToEndAsync(); $job.ErrorText = $p.StandardError.ReadToEndAsync()
    $job.Process = $p; $job.Progress = $progress; $job.Started = Get-Date; $job.Percent = 0; $job.Text = 'Starting'
    $job.Reader = New-Object IO.StreamReader((New-Object IO.FileStream($progress, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')), [Text.Encoding]::UTF8)
    $script:run = $job
    Add-LogLine "$($job.Script) $($job.Arguments)"
    $ui.Bar.Value = 0
    Update-Window
}
function Add-Job([string]$Kind, [int]$Step, [string]$Title, [string]$Note, [string]$Script, [string]$Arguments) {
    $script:queue.Enqueue(@{ Kind = $Kind; Step = $Step; Title = $Title; Note = $Note; Script = $Script; Arguments = $Arguments })
}

function Read-Progress {
    $j = $script:run
    while ($null -ne ($line = $j.Reader.ReadLine())) {
        $f = $line.TrimStart([char]0xFEFF) -split '\|', 3
        if ($f.Count -lt 3) { continue }
        if ($f[1] -eq 'ERROR') { $j.Said = $f[2] }
        if ($f[0] -eq 'P') { $j.Percent = [int]$f[1]; $j.Text = $f[2] }
        elseif ($f[1] -in 'HIGH', 'WARN', 'ERROR', 'ACTION', 'OK') { Add-LogLine "[$($f[1])] $($f[2])" } else { Add-LogLine $f[2] }
    }
    $ui.Bar.Value = $j.Percent
    $ui.TxtBusy.Text = "$($j.Text)  ($([int]((Get-Date) - $j.Started).TotalSeconds) s)"
}

$script:batch = @()
function Complete-Run {
    $j = $script:run
    Read-Progress; $j.Reader.Dispose()
    $code = $j.Process.ExitCode; $j.Process.Dispose()
    Remove-Item -LiteralPath $j.Progress -Force -ErrorAction SilentlyContinue
    $script:run = $null
    if ($j.Kind -eq 'Update') { Complete-Update $j $code; return }
    if ($j.Kind -in 'Offline', 'Online') {
        $script:online = @(Get-OnlineAdapters); $script:offline = $false; Update-Window
        if ($code -eq 16 -and $script:job) { $script:job.Cuts = 3 }      # Remote Desktop: trying again would only say the same again
        if ($code) { $script:queue.Clear() } else { Start-Next }      # no virus scan without a network
        if ($code -and ($j.Kind -eq 'Online' -or $j.Contains('Said'))) { [void](Show-Message "$(if ($j.Kind -eq 'Online') { 'The network could not be switched on again.' } else { 'This PC was not taken offline.' })`n`n$(if ($j.Contains('Said')) { $j.Said } else { "Exit code $code." })" 'OK' 'Warning') }
        return
    }
    $tool = @{ Scan = 'Triage'; Preview = 'Cleanup'; Remove = 'Cleanup'; Verify = 'Verify'; Undo = 'Undo'; Scanner = 'Scanner' }[$j.Kind]
    $r = @(Get-ToolkitResults -OutputRoot $OutputRoot | Where-Object { $_.Tool -eq $tool -and [datetime]$_.Time -ge $j.Started.AddSeconds(-1) } | Sort-Object { [datetime]$_.Time } -Descending)[0]
    if ($r) { $script:batch += $r; Add-LogLine "Finished: $($r.NextStep)" }
    elseif (-not $j.Cancelled) {
        $why = if ($exitText.ContainsKey($code)) { $exitText[$code] } else { "exit code $code. $(($j.ErrorText.Result -split '\r?\n' | Where-Object { $_.Trim() } | Select-Object -First 2) -join ' ')" }
        Add-LogLine "ERROR: $($j.Title) stopped without a result: $why"
        # A one-click job finishes the rest. What is left gets its second try, and the scan at the end shows it.
        if (-not $script:job -or $j.Kind -ne 'Remove') {
            $script:queue.Clear(); Stop-OneClick
            [void](Show-Message "$($j.Title) did not finish: $why`n`nThe Log tab has the details." 'OK' 'Warning')
        }
    } else { Stop-OneClick }
    if ($r -and $j.Kind -eq 'Undo') { foreach ($t in @($r.Targets)) { $script:ticks[[string]$t] = $false } }
    if ($script:queue.Count) { Start-Next; return }
    Update-All -Newest
    if ($script:batch) { Show-Findings $script:batch; Update-Window }
    $ui.Tabs.SelectedItem = if (-not $r -and -not $j.Cancelled) { $ui.TabLog } elseif ($j.Kind -eq 'Scan' -and $tblTools.Rows.Count) { $ui.TabTools } elseif ($r) { $ui.TabFind } else { $ui.Tabs.SelectedItem }
    $script:batch = @()
    if (-not $win.IsActive) { [Media.SystemSounds]::Asterisk.Play() }
    # What the virus scan named gets its ticks from a new scan
    if ($r -and $j.Kind -eq 'Scanner' -and @($r.Targets).Count -gt 1) { $after = $script:after; $script:after = $true; Invoke-Step 'Scan'; $script:after = $after }
}

# ---------------------------------------------------------------------------
# What the buttons do
# ---------------------------------------------------------------------------
function Add-RemovalJobs([string[]]$Keys, [bool]$Preview) {
    $sc = @($Keys | Where-Object { $_ -like 'sc:*' } | ForEach-Object { $_.Substring(3) }); $tools = @($Keys | Where-Object { (Get-ResultGroup $_) -eq 'tools' }); $fixes = @($Keys | Where-Object { $_ -like 'fix:*' })
    $kind = if ($Preview) { 'Preview' } else { 'Remove' }; $step = if ($Preview) { 2 } else { 4 }
    $title = if ($Preview) { 'Preparing the preview of' } else { 'Removing' }
    $note = if ($Preview) { 'Lists every step. Nothing is changed.' } elseif (@($Keys | Where-Object { Test-WayIn $_ }).Count) { 'Evidence is saved first. Leave the PC on and offline.' } else { 'Evidence is saved first. Leave the PC on.' }
    $mode = if ($Preview) { '-WhatIf' } else { '-Force' }
    $trust = if (@($tblTools.Rows | Where-Object { $Keys -contains $_.Key -and $_.Trusted }).Count) { ' -IncludeTrusted' } else { '' }
    if ($sc) {
        $ids = @($sc | Where-Object { $_ -ne '*' })
        $a = if ($ids) { "-ClientId `"$($ids -join ',')`" " } else { '' }
        Add-Job $kind $step "$title ScreenConnect" $note 'ScreenConnect-Cleanup.ps1' "$a$mode$trust"
    }
    if ($tools) { Add-Job $kind $step "$title $($tools.Count) other tool$(if ($tools.Count -ne 1) { 's' })" $note 'RMM-Cleanup.ps1' "-Tool $($tools -join ',') $mode$trust" }
    # After the tools: a fix may touch what a tool would put back
    if ($fixes) { Add-Job $kind $step "$(if ($Preview) { 'Preparing the preview of' } else { 'Putting right' }) $($fixes.Count) finding$(if ($fixes.Count -ne 1) { 's' })" $(if ($Preview) { $note } else { 'How it was is saved first.' }) 'RMM-Fix.ps1' "-Id $($fixes -join ',') $mode" }
    Start-Next
}

function Invoke-Step([string]$Action) {
    if ($script:run) { return }
    switch ($Action) {
        'Scan' {
            $days = [int]$ui.CmbDays.SelectedItem.Tag; $fast = $ui.ChkFast.IsChecked
            # At the end of a job: look where the first scan looked, or the two can't be compared
            if ($script:job -or $script:after) { $days = [math]::Min(365, [math]::Max($days, [int](Get-Prop $script:scan 'Days'))); $parts = @(Get-Prop $script:scan 'Parts'); $fast = $parts -notcontains 'Files' }
            $a = "-RecentDays $days"
            $a += ' -IncludeBrowser'
            if ($fast) { $a += ' -SkipFileSweep' }
            Add-Job 'Scan' 1 'Scanning' 'Reads the PC and changes nothing. You can keep working.' 'RMM-Triage.ps1' $a
            Start-Next
        }
        'DryRun' { Add-RemovalJobs (Get-Ticked) $true }
        'Network' { Start-Process 'ms-settings:network' }
        'Confirm' { if ((Show-Message "Windows can't tell whether this PC is online.`n`nIs the cable out and Wi-Fi off?" 'YesNo' 'Question') -eq 'Yes') { $script:offline = $true; Update-Window } }
        'Job' {
            $keys = Get-ToRemove
            $names = @($keys | ForEach-Object { $k = $_; $row = @($tblTools.Rows | Where-Object { $_.Key -eq $k })[0]; if ($k -like 'fix:*') { "  $(Get-FixTitle $k)" } elseif ($row) { "  $($row.Name)$(if ($row.Connects -ne '-') { "  ($($row.Connects))" })$(if ($row.Trusted) { '   ON YOUR TRUSTED LIST' })" } else { "  $k" } })
            $tools = @($keys | Where-Object { $_ -notlike 'fix:*' }).Count; $fixes = $keys.Count - $tools; $wayIn = [bool]@($keys | Where-Object { Test-WayIn $_ }).Count
            $shut = [bool]@($script:scan.Findings | ForEach-Object { Get-FindingFix $_ } | Where-Object { $_ -and $keys -contains $_.Id -and (Get-Prop $_ 'Kind') -in 'Notify', 'Browser' }).Count
            $virus = $ui.ChkVirus.Visibility -eq 'Visible' -and [bool]$ui.ChkVirus.IsChecked
            if ($names.Count -gt 18) { $names = @($names | Select-Object -First 17) + "  and $($names.Count - 17) more" }
            $ask = if ($tools) { 'Clean this PC? This goes:', "The toolkit $(if ($wayIn) { 'takes the PC offline, ' })$(if ($shut) { 'closes the open browsers, ' })removes these, checks it$(if ($virus) { ", lets Microsoft's virus scanner look over it" }) and opens the report. It asks before a restart.`n`nRemoving programs can't be undone.$(if ($fixes) { ' The rest can, unless the list says no undo.' })" } else { 'Put these right?', 'How it was is saved first. Can be undone, unless the list says no undo.' }
            # Working on this PC from afar? Then going offline would leave it without anybody
            $mine = @(Get-OwnConnection $script:scan)
            if ($wayIn -and $mine) { $ask[1] = "STOP if you work on this PC through $($mine -join ' or ') right now: going offline cuts you off, and you can't get back in.`n`n$($ask[1])" }
            if ($shut -and -not $tools) { $ask[1] = "Open browsers are closed for it: save what is typed there. $($ask[1])" }
            $logins = @($script:scan.Tools | Where-Object { $_ -and $keys -contains $_.Key -and (Get-Prop $_ 'Passwords') } | ForEach-Object { $_.Name })
            if ($logins) { $ask[1] = "PASSWORDS may be saved in $($logins -join ' and '). They go with it: have the customer write them down first. The bookmarks are saved to the desktop.`n`n$($ask[1])" }
            if ((Show-Message "$($ask[0])`n`n$($names -join "`n")`n`n$($ask[1])" 'OKCancel' 'Warning') -ne 'OK') { return }
            $script:kept = @(Get-KeptKeys -Picked $script:picked -Unticked (@($tblTools.Rows | Where-Object { $_.CanTick -and -not $_.On -and $_.Severity -ne 'Gone' } | ForEach-Object { [string]$_.Key }) + @($script:ticks.Keys | Where-Object { -not $script:ticks[$_] })))
            $script:job = New-OneClickJob -Keys $keys -Kept $script:kept -VirusScan $virus
            Save-OneClickJob -OutputRoot $OutputRoot -Job $script:job
            Update-Window; Step-OneClick
        }
        'Cleanup' { Add-RemovalJobs (Get-ToRemove) $false }
        'Verify' {
            $keys = @($script:guide.Cleaned)
            # Clients left on purpose must not fail the check, so name the removed ones unless all had to go
            $ids = if ($keys -and $keys -notcontains 'sc:*') { @($keys | Where-Object { $_ -like 'sc:*' } | ForEach-Object { $_.Substring(3) }) -join ',' }
            if (-not $keys -or @($keys | Where-Object { $_ -like 'sc:*' })) { Add-Job 'Verify' 5 'Checking ScreenConnect' 'Changes nothing.' 'ScreenConnect-Cleanup.ps1' "-VerifyOnly$(if ($ids) { ' -ClientId ' + $ids })" }
            $tools = @($keys | Where-Object { (Get-ResultGroup $_) -eq 'tools' }); $fixes = @($keys | Where-Object { $_ -like 'fix:*' })
            if ($tools) { Add-Job 'Verify' 5 'Checking the other tools' 'Changes nothing.' 'RMM-Cleanup.ps1' "-VerifyOnly -Tool $($tools -join ',') -IncludeTrusted" }
            if ($fixes) { Add-Job 'Verify' 5 'Checking the fixes' 'Changes nothing.' 'RMM-Fix.ps1' "-VerifyOnly -Id $($fixes -join ',')" }
            Start-Next
        }
        'Scanner' {
            $a = Show-Message "Let a virus scanner from Microsoft look over this PC as well?`n`nYes: quick scan, some minutes. No: every file, can take hours.`n`nIf another virus protection is in charge on this PC, such as Bitdefender, the toolkit downloads Microsoft Safety Scanner (about 230 MB) and uses that. What it finds comes with a tick, and nothing goes by itself. Microsoft Defender removes what it finds, as always." 'YesNoCancel' 'Question'
            if ($a -notin 'Yes', 'No') { return }
            Add-VirusScan $(if ($a -eq 'Yes') { 'Quick' } else { 'Full' })
        }
        'Undo' {
            $keys = @($script:guide.Fixed); $names = @($keys | Select-Object -First 18 | ForEach-Object { "  $(Get-FixTitle $_)" })
            if (-not $keys -or (Show-Message "Put these back as they were before the fix?`n`n$($names -join "`n")$(if ($keys.Count -gt 18) { "`n  and $($keys.Count - 18) more" })" 'OKCancel' 'Warning') -ne 'OK') { return }
            Add-Job 'Undo' $script:guide.Step "Undoing $($keys.Count) fix$(if ($keys.Count -ne 1) { 'es' })" 'Puts everything back as it was.' 'RMM-Fix.ps1' "-Undo -Id $($keys -join ',') -Force"
            Start-Next
        }
        'Restart' {
            $then = if ($script:job) { 'Then sign in again: the toolkit opens by itself, Windows asks for administrator rights, and the job goes on. Leave the stick in.' } elseif (@($script:guide.Cleaned | Where-Object { Test-WayIn $_ }).Count) { 'Leave the network off, then start Launch.bat again and verify.' } else { 'Then start Launch.bat again and verify.' }
            if ((Show-Message "Restart this PC now?`n`nSave open work first. $then" 'OKCancel' 'Warning') -ne 'OK') { return }
            if ($script:job) { try { Set-OpenAgain -Launcher (Join-Path $PSScriptRoot 'Launch.bat') } catch { Add-LogLine "Windows won't open the toolkit by itself, start Launch.bat: $($_.Exception.Message)" } }
            $script:restarting = $true
            Start-Process "$env:SystemRoot\System32\shutdown.exe" -ArgumentList '/r /t 5' -WindowStyle Hidden
        }
        'Summary' { Open-JobReport }
        'Online' { Add-Job 'Online' $script:guide.Step 'Going back online' 'Switches on again what the toolkit switched off.' 'Switch-Network.ps1' '-On'; Start-Next }
    }
}
function Add-VirusScan([string]$Scan) {
    Add-Job 'Scanner' $script:guide.Step 'Virus scan' $(if ($Scan -eq 'Quick') { 'Microsoft''s scanner looks where malware usually sits. You can keep working.' } else { 'Microsoft''s scanner looks at every file. That can take hours; leave the PC on.' }) 'Second-Opinion.ps1' "-Scan $Scan"
    Start-Next
}
function Get-ToRemove {
    # What is ticked and not done yet, otherwise what the check still found
    $keys = @($(if ($script:job) { $script:job.Keys } else { Get-Ticked }) | Where-Object { @($script:guide.Cleaned) -notcontains $_ }); if (-not $keys) { $keys = @($script:guide.Again) }
    # '*' next to single clients only says that no other client stays; it is not something to remove by itself
    if (@($keys | Where-Object { $_ -like 'sc:?*' -and $_ -ne 'sc:*' }).Count) { $keys = @($keys | Where-Object { $_ -ne 'sc:*' }) }
    return $keys
}

# ---------------------------------------------------------------------------
# The one-click job: approved once, then it presses the buttons itself
# ---------------------------------------------------------------------------
function Step-OneClick {
    # Does the next step, or waits where a person has to decide (Get-JobMove)
    if (-not $script:job -or $script:run) { return }
    try {
        $move = Get-JobMove -Job $script:job -Guide $script:guide -LastScan ([datetime]$script:scan.Time) -Online $(if (-not $script:offline) { $script:online })
        $count = @{ Offline = 'Cuts'; Cleanup = 'Tries'; Verify = 'Checks' }[$move]
        if ($count) { $script:job.$count++; Save-OneClickJob -OutputRoot $OutputRoot -Job $script:job }
        switch ($move) {
            'Offline' { Add-Job 'Offline' 3 'Taking this PC offline' 'So nobody can step in while the tools are removed.' 'Switch-Network.ps1' '-Off'; Start-Next }
            'End' { Complete-OneClick }
            { $_ -in 'Cleanup', 'Verify', 'Scan' } { Invoke-Step $move }
        }
    } catch { Stop-OneClick; throw }
}
function Stop-OneClick {
    if (-not $script:job) { return }
    $script:job.Done = $true; Save-OneClickJob -OutputRoot $OutputRoot -Job $script:job; $script:job = $null
    Update-Window
}
function Complete-OneClick {
    # The scan at the end says how it went. Back online only when nothing is left that should go.
    $virus = $script:job.VirusScan; Stop-OneClick
    $left = @($tblTools.Rows | Where-Object { $_.On } | ForEach-Object { $_.Name })
    if ($left) { Add-LogLine "Still there after the job: $($left -join ', ')." } else { Add-LogLine 'The job is finished.' }
    if (Get-NetworkOff -OutputRoot $OutputRoot) { if ($left) { Add-LogLine 'The PC stays offline. "Go back online" switches the network on again.' } else { Invoke-Step 'Online' } }
    if ($virus -and $left) { Add-LogLine 'The virus scan waits until that is gone.' }
    if ($virus -and -not $left) { $script:after = $true; Add-VirusScan 'Quick' } else { Open-JobReport }
}
function Get-FixTitle([string]$Id) {
    foreach ($r in @($script:scan) + @($script:results | Where-Object { $_.Tool -eq 'Triage' } | Sort-Object { [datetime]$_.Time } -Descending)) {
        foreach ($f in @($r.Findings)) { $x = Get-FindingFix $f; if ($x -and $x.Id -eq $Id) { return "$($x.Text): $($f.Title)" } }
        foreach ($b in @(Get-Prop $r 'Blockable')) { if ($b -and (Get-FixId 'Block' ([string]$b.Key)) -eq $Id) { return "Keep it from running on this PC again: $($b.Name)" } }
    }
    return $Id
}
function Open-JobReport {
    # Written new each time, so it always covers the whole job. Explorer opens it in the user's own browser, not in one with administrator rights.
    if (-not $script:scan) { [void](Show-Message 'Scan first: there is no report yet.'); return }
    $f = Write-JobReport -Folder (Split-Path -Parent $script:scan.SummaryPath) -Results $script:results -ConfigDir $configDir
    Start-Process explorer.exe -ArgumentList "`"$f`""
}
function Open-AbuseReport { Start-Process notepad.exe -ArgumentList "`"$(Join-Path (Split-Path -Parent $script:scan.SummaryPath) 'abuse-report.txt')`"" }
function Save-JobFile {
    $d = New-Object Microsoft.Win32.SaveFileDialog
    $d.Title = 'Save job file'; $d.Filter = 'Zip file|*.zip'; $d.InitialDirectory = $PSScriptRoot; $d.FileName = "$env:COMPUTERNAME $(Get-Date -Format 'yyyy-MM-dd').zip"
    if (-not $d.ShowDialog($win)) { return }
    $r = New-JobFile -OutputRoot $OutputRoot -Path $d.FileName -Report (New-JobReport -Results $script:results -Company (Import-CompanyInfo -ConfigDir $configDir) -Marks (Get-FindingMarks -OutputRoot $OutputRoot))
    Add-LogLine "Job file: $($d.FileName), $($r.Files) files, $($r.LeftOut) left out"
    [void](Show-Message "Saved $($d.FileName).`n`nThe report, logs and saved registry entries of this job, $($r.Files) files.$(if ($r.LeftOut) { " $($r.LeftOut) removed programs and large files stay on this PC; not-included.txt lists them." })`n`nIt holds private details of the customer: keep it where you keep their other records.")
}
function Open-ImprovementFile {
    $win.Cursor = [Windows.Input.Cursors]::Wait
    try { $f = Save-ImprovementFile -OutputRoot $OutputRoot; $script:marked = $false } finally { $win.Cursor = $null }
    if (-not $f) { return }
    Add-LogLine "Improvement file: $f"
    [void](Show-Message "Saved $f.`n`nIt shows what worked and what didn't. A * stands for every name, path or address that was left out. Read it before you send it in: nothing is sent by itself.")
    Start-Process explorer.exe -ArgumentList "/select,`"$f`""
}
function Set-RowMark([string]$Tag, $Row) {
    # The same button again takes the mark back
    $key = "$($Row.Category)|$($Row.Title)"; $mark = if ((Get-FindingMarks -OutputRoot $OutputRoot)[$key] -ne $Tag) { $Tag } else { '' }
    Set-FindingMark -OutputRoot $OutputRoot -Finding $key -Mark $mark
    $Row.Said = & $said $mark; $script:marked = $true
}

# ---------------------------------------------------------------------------
# Settings: your company, what you trust, known-bad addresses
# ---------------------------------------------------------------------------
function Update-Settings([string]$What) {
    $script:cfg = Import-ToolkitConfig -ConfigDir $configDir
    Add-LogLine $What
    if ($script:scan -and -not $script:run -and (Show-Message "$What`n`nThe list still shows the last scan. Scan again now?" 'YesNo' 'Question') -eq 'Yes') { Invoke-Step 'Scan' }
}
function Invoke-RowButton([string]$Tag, $Row) {
    $s = Get-MySettings -ConfigDir $configDir
    if ($Tag -eq 'trust') {
        $isSc = $Row.Key -like 'sc:*'
        $what = if ($isSc) { "Every ScreenConnect client that connects to $($Row.Address)" } else { "$($Row.Name)" }
        if ((Show-Message "Does your company use this?`n`n$what will be reported as expected on every PC you check with this copy of the toolkit. Only do this if it is really yours: attackers use the same tools." 'YesNo' 'Warning') -ne 'Yes') { return }
        if ($isSc) { $s.trustedTenantHosts = @($s.trustedTenantHosts) + $Row.Address; $s.knownBadHosts = @($s.knownBadHosts | Where-Object { $_ -ne $Row.Address }) } else { $s.trustedTools = @($s.trustedTools) + $Row.Key }
        $note = "Trusted from now on: $(if ($isSc) { $Row.Address } else { $Row.Name })."
    } else {
        if ((Show-Message "Remember $($Row.Address) as an attacker's address?`n`nWhatever connects there will be reported as High on every PC you check with this copy of the toolkit." 'YesNo' 'Question') -ne 'Yes') { return }
        $s.knownBadHosts = @(@($s.knownBadHosts) + $Row.Address | Select-Object -Unique)
        $note = "Remembered as an attacker's address: $($Row.Address)."
    }
    $wrong = @(Test-MySettings $s); if ($wrong) { [void](Show-Message "$($wrong[0])." 'OK' 'Warning'); return }
    Save-MySettings -ConfigDir $configDir -Settings $s
    Update-Settings $note
}

# ---------------------------------------------------------------------------
# New versions
# ---------------------------------------------------------------------------
$script:files = $null; $script:look = $null; $script:newer = ''; $script:looked = $false
function Start-UpdateCheck {
    # On the side: no answer from GitHub must not hold up anything
    if (-not $script:files -or $script:look -or $script:looked -or -not $script:online) { return }
    $ps = [PowerShell]::Create()
    [void]$ps.AddScript('param($Module, $Source) Import-Module $Module -DisableNameChecking; Get-LatestVersion -Source $Source').AddArgument((Join-Path $PSScriptRoot 'lib\RMMToolkit.Update.psm1')).AddArgument($UpdateSource)
    $script:look = @{ Shell = $ps; Answer = $ps.BeginInvoke() }
}
function Read-UpdateCheck {
    if (-not $script:look -or -not $script:look.Answer.IsCompleted) { return }
    $l = $script:look; $script:look = $null
    try {
        $v = [string]@($l.Shell.EndInvoke($l.Answer))[0]
        if (-not $v) { throw $l.Shell.Streams.Error[0].Exception }
        $script:looked = $true
        if ([version]$v -gt [version]$script:files.Version) { $script:newer = $v; Add-LogLine "Version $v of the toolkit is out, this is $($script:files.Version)." } else { Add-LogLine 'This is the newest version of the toolkit.' }
    } catch {
        $why = $_.Exception; while ($why.InnerException) { $why = $why.InnerException }
        Add-LogLine "Could not look for a new version: $($why.Message)"
    } finally { $l.Shell.Dispose() }
    Update-UpdateButton
}
function Update-UpdateButton {
    # A newer version, or nobody could ask for a long time
    $months = if ($script:files -and -not $script:looked) { [int][math]::Floor(((Get-Date) - $script:files.Built).TotalDays / 30) } else { 0 }
    $ui.BtnUpdate.Content = if ($script:newer) { "Get version $($script:newer)" } else { "$months months old" }
    $ui.BtnUpdate.Visibility = if ($script:newer -or $months -ge 3) { 'Visible' } else { 'Collapsed' }
}
function Invoke-Update {
    if (-not $script:newer) {
        [void](Show-Message "This copy of the toolkit is from $($script:files.Built.ToString('MMMM yyyy')). New remote tools and tricks turn up all the time, so there is probably a newer one.`n`nOpen the toolkit on your own PC with an internet connection: it finds and installs the new version. Or download it from`n$UpdateSource`nand copy it over this folder. Your settings stay."); return
    }
    $scanned = if ($script:scan) { "`n`nIs this a customer's PC? Then better wait and update your stick on your own PC, where nothing can interfere." }
    if ((Show-Message "Version $($script:newer) of the toolkit is out. This is $($script:files.Version).`n`nInstall it now? It takes a few seconds, then the window opens again. Your settings and all results stay.$scanned" 'YesNo' 'Question') -ne 'Yes') { return }
    Add-Job 'Update' $script:guide.Step "Installing version $($script:newer)" 'Downloads it from GitHub, checks it and puts it over this one.' 'Update-Toolkit.ps1' "-Install -Source `"$UpdateSource`""
    Start-Next
}
function Complete-Update($Job, [int]$Code) {
    if ($Code -eq 0) { Start-Again "-UpdatedFrom $($script:files.Version)"; $win.Close(); return }
    Update-Window
    [void](Show-Message "The update did not work.`n`n$(if ($Job.Contains('Said')) { $Job.Said } else { "Exit code $Code." })" 'OK' 'Warning')
}

function Save-WindowPicture($Window, $Root, [string]$Path) {
    $Window.UpdateLayout(); $Window.Dispatcher.Invoke([Action] { }, [Windows.Threading.DispatcherPriority]::ApplicationIdle)
    $scale = 2
    $bmp = New-Object Windows.Media.Imaging.RenderTargetBitmap(([int]($Root.ActualWidth * $scale)), ([int]($Root.ActualHeight * $scale)), (96 * $scale), (96 * $scale), [Windows.Media.PixelFormats]::Pbgra32)
    $bmp.Render($Root)
    $png = New-Object Windows.Media.Imaging.PngBitmapEncoder; $png.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bmp))
    $fs = [IO.File]::Create($Path); $png.Save($fs); $fs.Dispose()
}

function Stop-Scan {
    if (-not $script:run -or $script:run.Kind -notin 'Scan', 'Scanner') { return }
    $script:run.Cancelled = $true; $script:queue.Clear()
    & "$env:SystemRoot\System32\taskkill.exe" /PID $script:run.Process.Id /T /F *> $null
    if ($script:run.Kind -eq 'Scanner') { Import-Module (Join-Path $PSScriptRoot 'lib\RMMToolkit.Scanner.psm1') -DisableNameChecking; $f = Find-DefenderTool; if ($f) { Start-Process $f -ArgumentList '-Scan -Cancel' -WindowStyle Hidden } }
    Add-LogLine 'Scan cancelled.'
}

$ui.BtnMain.Add_Click({ Invoke-Safely { if ($script:run) { Stop-Scan } else { Invoke-Step $script:guide.Action } } })
$ui.BtnAlso.Add_Click({ Invoke-Safely {
    if ($script:job -and $script:guide.Also -eq 'Verify') { $script:job.NoRestart = $true; Save-OneClickJob -OutputRoot $OutputRoot -Job $script:job; Step-OneClick } else { Invoke-Step $script:guide.Also }
} })
$ui.BtnNet.Add_Click({ Invoke-Safely { Invoke-Step 'Online' } })
$ui.BtnScan.Add_Click({ Invoke-Safely { Invoke-Step 'Scan' } })
$ui.BtnVerify.Add_Click({ Invoke-Safely { Invoke-Step 'Verify' } })
foreach ($e in 'Checked', 'Unchecked') { $ui.ChkVirus."Add_$e"({ Invoke-Safely { if ($script:loading) { return }; $s = Get-MySettings -ConfigDir $configDir; $s.virusScan = [bool]$ui.ChkVirus.IsChecked; Save-MySettings -ConfigDir $configDir -Settings $s } }) }
$ui.BtnSecond.Add_Click({ Invoke-Safely { Invoke-Step 'Scanner' } })
$ui.BtnReport.Add_Click({ Invoke-Safely { Open-JobReport } })
$ui.BtnAbuse.Add_Click({ Invoke-Safely { Open-AbuseReport } })
$ui.BtnUndo.Add_Click({ Invoke-Safely { Invoke-Step 'Undo' } })
$ui.BtnJob.Add_Click({ Invoke-Safely { Save-JobFile } })
$ui.BtnUpdate.Add_Click({ Invoke-Safely { Invoke-Update } })
$ui.BtnSettings.Add_Click({ Invoke-Safely { if (Show-SettingsWindow -Owner $win -ConfigDir $configDir -Vendors $cfg.Signatures.vendors) { Update-Settings 'Settings saved.' } } })
$ui.LstTools.AddHandler([Windows.Controls.Primitives.ButtonBase]::ClickEvent, [Windows.RoutedEventHandler] { param($s, $e)
    $b = $e.OriginalSource; if ($b -is [Windows.Controls.Button] -and $b.Tag -and -not $script:run) { Invoke-Safely { Invoke-RowButton ([string]$b.Tag) $b.DataContext.Row } } })
$ui.LstFind.AddHandler([Windows.Controls.Primitives.ButtonBase]::ClickEvent, [Windows.RoutedEventHandler] { param($s, $e)
    $b = $e.OriginalSource; if ($b -is [Windows.Controls.Button] -and $b.Tag -and -not $script:run) { Invoke-Safely { Set-RowMark ([string]$b.Tag) $b.DataContext.Row } } })
$ui.BtnImprove.Add_Click({ Invoke-Safely { Open-ImprovementFile } })
$ui.BtnBack.Add_Click({ Invoke-Safely { Show-Findings @($script:scan); Update-Window } })
# Not the click: a screen reader ticks a box without one
foreach ($e in 'Checked', 'Unchecked') { $ui.ChkAll."Add_$e"({ Invoke-Safely { Update-TimeFilter } }); $ui.ChkBlock."Add_$e"({ Invoke-Safely { Update-Window } }) }
$ui.BtnFolder.Add_Click({ Invoke-Safely {
    $dir = if ($script:shown -and $script:shown[0].SummaryPath) { Split-Path -Parent $script:shown[0].SummaryPath } else { $OutputRoot }
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Start-Process explorer.exe -ArgumentList "`"$dir`""
} })
$ui.BtnCopy.Add_Click({ Invoke-Safely {
    $lines = @($tblFind.DefaultView | ForEach-Object { "[$($_.Severity)] $($_.Category): $($_.Title)$(if ($_.Detail) { "`r`n    $($_.Detail)" })" })
    if ($lines) { [Windows.Clipboard]::SetText($lines -join "`r`n"); $ui.TxtShown.Text = "Copied $($lines.Count) finding$(if ($lines.Count -ne 1) { 's' })" }
} })
foreach ($s in 'TglHigh', 'TglMedium', 'TglLow', 'TglInfo', 'TglGone') { foreach ($e in 'Checked', 'Unchecked') { $ui[$s]."Add_$e"({ Invoke-Safely { Update-Filter } }) } }
$ui.TxtSearch.Add_TextChanged({ Invoke-Safely { Update-Filter } })
foreach ($l in $ui.LstTools, $ui.LstFind) {
    $l.Add_PreviewKeyDown({ param($s, $e)     # space ticks the row, wherever the focus is in it
        if ($e.Key -ne 'Space' -or $e.OriginalSource -is [Windows.Controls.CheckBox] -or -not $s.SelectedItem) { return }
        $r = $s.SelectedItem.Row; if ($r.CanTick) { $r.On = -not $r.On }; $e.Handled = $true
    })
}
$tblTools.Add_ColumnChanged({ param($s, $e) if (-not $script:loading -and $e.Column.ColumnName -eq 'On') { $script:retick = $true } })   # the row isn't committed yet; handled on the next tick
$tblFind.Add_ColumnChanged({ param($s, $e) if (-not $script:loading -and $e.Column.ColumnName -eq 'On' -and $e.Row.CanTick) { $script:ticks[[string]$e.Row.Key] = [bool]$e.ProposedValue; $script:retick = $true } })
$script:retick = $false; $script:offline = $false     # offline = the technician says so, because Windows couldn't tell

$timer = New-Object Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(250)
$timer.Add_Tick({ Invoke-Safely {
    $script:tick++
    $again = $script:retick; $script:retick = $false
    if ($script:run) { if ($script:run.Process.HasExited) { Complete-Run } else { Read-Progress } }
    Read-UpdateCheck
    if ($script:tick % 12 -eq 0) {      # every 3 s: did the cable come out?
        $now = @(Get-OnlineAdapters)
        if (($now -join '|') -ne ($script:online -join '|')) { $script:online = $now; $script:offline = $false; $again = $true; Start-UpdateCheck }
    }
    if ($again) { foreach ($t in $tblTools, $tblFind) { foreach ($r in $t.Rows) { $r.EndEdit() } }; Update-Window }
    Step-OneClick
    if ($script:after -and -not $script:run -and -not $script:queue.Count) { $script:after = $false; Open-JobReport }
} })
$win.Add_Closing({
    param($s, $e)
    if (-not $script:run) {
        if ($script:marked) { Update-ImprovementFile -OutputRoot $OutputRoot }
        if (-not $script:restarting -and (Get-NetworkOff -OutputRoot $OutputRoot) -and (Show-Message "$(if ($script:job) { 'The job is not finished yet. Open the toolkit again to go on.' } else { 'The toolkit switched the network of this PC off.' })`n`nSwitch the network on again now?" 'YesNo' 'Question') -eq 'Yes') {
            $bad = @(Enable-Internet -OutputRoot $OutputRoot -Wait 0); if ($bad) { [void](Show-Message "Could not switch on $($bad -join ', '). Do it in Windows' network settings." 'OK' 'Warning') }
        }
        return
    }
    if ($script:run.Kind -in 'Scan', 'Preview') { if ((Show-Message 'Stop what is running and close?' 'OKCancel' 'Question') -ne 'OK') { $e.Cancel = $true } else { & "$env:SystemRoot\System32\taskkill.exe" /PID $script:run.Process.Id /T /F *> $null } }
    else { [void](Show-Message 'Please wait until the removal or check is finished.'); $e.Cancel = $true }
})

# ---------------------------------------------------------------------------
# Start
# ---------------------------------------------------------------------------
$isAdmin = Test-IsAdmin
$win.Title = "RMM Toolkit $(Get-ToolkitVersion) - $env:COMPUTERNAME"
$ui.TxtPc.Text = "$env:COMPUTERNAME   $env:USERDOMAIN\$env:USERNAME"
$ui.TxtAdmin.Text = if ($isAdmin) { 'Administrator' } else { 'Not administrator: start with Launch.bat' }
if (-not $isAdmin) { $ui.PillAdmin.Background = & $brush '#C0262D' }
$ui.TxtStory.Text = 'Nothing scanned yet.'; $ui.TxtWho.Text = 'Nothing scanned yet.'
$script:online = @(Get-OnlineAdapters)
if ($isAdmin -and -not $SavePicture) { Clear-OpenAgain }
$script:loading = $true; $ui.ChkVirus.IsChecked = [bool](Get-MySettings -ConfigDir $configDir).virusScan; $script:loading = $false
$last = Get-OneClickJob -OutputRoot $OutputRoot
if ($last) { $script:kept = $last.Kept; if (-not $last.Done) { $script:job = $last } }
Add-LogLine "Signatures $($cfg.Signatures.version): $(@($cfg.Signatures.vendors).Count) tools in depth$(if ($cfg.Catalog) { ", $(@($cfg.Catalog.Tools).Count) more by name" }). Results are kept in $OutputRoot"
Update-All
$script:old = $null
if ($script:job) {
    if (-not $script:scan) { Stop-OneClick }
    # After a restart it just goes on. The day after, that would be a surprise: ask once the window is there
    elseif (((Get-Date) - [datetime]$script:job.Time).TotalHours -gt 12) { $script:old = $script:job; $script:job = $null; Update-Window }
    else { Add-LogLine 'Going on with the one-click job.' }
}
if (-not $UpdateSource) { $UpdateSource = Get-ReleasePage }
$broken = @()
try { $script:files = Get-FileList $PSScriptRoot; $broken = @(Test-ToolkitFiles $PSScriptRoot) } catch { $broken = @([pscustomobject]@{ Path = "checksums.txt ($($_.Exception.Message))"; State = 'damaged'; Yours = $false }) }
foreach ($b in $broken) { if ($b.Yours) { Add-LogLine "$($b.Path) is your own version." } else { Add-LogLine "ERROR: $($b.Path) is $($b.State)" } }
$broken = @($broken | Where-Object { -not $_.Yours })
Update-UpdateButton

if ($SavePicture) {
    if ($PictureTab -eq 'Settings') { [void](Show-SettingsWindow -ConfigDir $configDir -Vendors $cfg.Signatures.vendors -SavePicture $SavePicture); exit 0 }
    $ui.Tabs.SelectedItem = $ui["Tab$PictureTab"]
    if ($PictureTab -eq 'Tools') { $ui.LstTools.SelectedIndex = 0 }
    $win.Show(); Save-WindowPicture $win $ui.Root $SavePicture
    $win.Close(); exit 0
}
$timer.Start()
Limit-ToScreen $win
Start-UpdateCheck
$win.Add_ContentRendered({ Invoke-Safely {
    if ($script:old) {
        $go = Show-Message "The job from $(([datetime]$script:old.Time).ToString('dddd, h:mm tt', [Globalization.CultureInfo]::GetCultureInfo('en-US'))) is not finished. Go on with it now?`n`nNo: nothing more is removed, and you can scan again." 'YesNo' 'Question'
        $script:job = $script:old; $script:old = $null
        if ($go -eq 'Yes') { Add-LogLine 'Going on with the one-click job.'; Update-Window } else { Stop-OneClick }
    }
    if ($broken) { [void](Show-Message "$(if ($broken.Count -eq 1) { 'This file of the toolkit is' } else { 'These files of the toolkit are' }) not as published:`n`n$(@($broken | Select-Object -First 8 | ForEach-Object { "$($_.Path): $($_.State)" }) -join "`n")`n`nThe stick may be damaged, or something changed them. Copy the whole toolkit folder again before you rely on its results." 'OK' 'Warning') }
    elseif ($UpdatedFrom) {
        Add-LogLine "Updated from version $UpdatedFrom to $(Get-ToolkitVersion)."
        [void](Show-Message "Version $(Get-ToolkitVersion) is installed. New since $($UpdatedFrom):`n`n$(@(Get-WhatsNew $PSScriptRoot $UpdatedFrom | Select-Object -First 12 | ForEach-Object { "- $_" }) -join "`n")")
    }
} })
[void]$win.ShowDialog()
$timer.Stop()
