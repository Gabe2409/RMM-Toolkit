#Requires -Version 5.1
<#
    RMMToolkit.Browser.psm1
    -----------------------
    READ-ONLY. Browser extensions, the search engine, the pages a browser opens
    and sites that may send notifications, for every user. No history, no cookies.
    Needs RMMToolkit.Common.psm1 and RMMToolkit.Settings.psm1 to be imported first.

    The browsers keep a list of their extensions with where each one came from.
    That list also shows what the browser's own page may not: an extension that
    was loaded from a folder instead of the store, which is how spyware adds itself.
#>

Set-StrictMode -Version 2.0

# Name, where its profiles are, its program
$script:Browsers = @(
    @('Chrome',   'AppData\Local\Google\Chrome\User Data', 'chrome'), @('Edge', 'AppData\Local\Microsoft\Edge\User Data', 'msedge'), @('Brave', 'AppData\Local\BraveSoftware\Brave-Browser\User Data', 'brave'),
    @('Vivaldi',  'AppData\Local\Vivaldi\User Data', 'vivaldi'), @('Chromium', 'AppData\Local\Chromium\User Data', 'chrome'),
    @('Opera',    'AppData\Roaming\Opera Software\Opera Stable', 'opera'), @('Opera GX', 'AppData\Roaming\Opera Software\Opera GX Stable', 'opera'))

# Search engines people choose themselves. Anything else that took over the search is a hijack.
$script:GoodSearch = '^(.+\.)?((google|yandex|amazon|ebay)\.[a-z.]{2,6}|(bing|duckduckgo|yahoo|aol|startpage|qwant|baidu|kagi|perplexity|you|naver|sogou|so|coccoc|mojeek|swisscows|presearch|chatgpt|openai|wikipedia|youtube|norton|mcafee|avast|avg|brave|vivaldi|opera|microsoft|live|msn)\.com|yahoo\.co\.jp|(ecosia|lilo|ekoru|metager|wikipedia|mozilla)\.org|daum\.net|seznam\.cz|mail\.ru|nortonsafe\.search\.ask\.com)$'
# Sites a customer wants to hear from: mail, chat, meetings, calendar, shops, large news sites
$script:GoodSites = '^(.+\.)?(google|youtube|outlook|office|office365|live|microsoft|skype|facebook|messenger|instagram|whatsapp|x|twitter|discord|slack|linkedin|reddit|pinterest|tiktok|snapchat|twitch|yahoo|aol|icloud|apple|amazon|ebay|etsy|walmart|target|bestbuy|costco|netflix|spotify|dropbox|notion|trello|asana|webex|gotomeeting|cnn|foxnews|nytimes|washingtonpost|wsj|usatoday|espn|weather|accuweather|ups|fedex|paypal|chase|bankofamerica|wellsfargo|capitalone|zoho)\.com$|^(.+\.)?(zoom\.us|telegram\.org|signal\.org|proton\.me|cloud\.microsoft|nbcnews\.com|bbc\.(com|co\.uk)|npr\.org|usps\.com|ring\.com|nest\.com)$'

function Get-UrlHost([string]$Url) {
    # Also from "https://a.test:443,*" and "http://a.test/s?q={searchTerms}". Google's own entry has no address, only a placeholder.
    if ($Url -match '^\{google:') { return 'www.google.com' }
    if ($Url -match '^[a-z][a-z0-9+.-]*://(?:[^/@?#]*@)?(?:\[\*\.\])?([^/:?#,]+)') { return $Matches[1].ToLowerInvariant() }
    return ''
}

function Get-MainDomain([string]$Name) {
    # shortcut: "a.b.co.uk" is told apart by its short second part, not by the real list of such endings. Only used to see that two addresses belong together.
    $p = $Name -split '\.'; $n = if ($p.Count -ge 3 -and $p[-1].Length -eq 2 -and $p[-2].Length -le 3) { 3 } else { 2 }
    if ($p.Count -le $n) { return $Name }
    return $p[-$n..-1] -join '.'
}

function ConvertFrom-JsonText([string]$Text) {
    # As nested dictionaries. ConvertFrom-Json of Windows PowerShell gives up on empty names and on names that differ only in case; browsers have both.
    if ($PSVersionTable.PSVersion.Major -ge 6) { return ConvertFrom-Json $Text -AsHashtable }
    Add-Type -AssemblyName System.Web.Extensions
    $js = New-Object Web.Script.Serialization.JavaScriptSerializer; $js.MaxJsonLength = [int]::MaxValue; $js.RecursionLimit = 1000
    return $js.DeserializeObject($Text)
}

function Get-Node($Object) {
    # Get-Node $o 'a' 'b' = $o.a.b, or nothing if any part is missing
    foreach ($k in $args) { if ($Object -isnot [Collections.IDictionary] -or -not $Object.ContainsKey($k)) { return $null }; $Object = $Object[$k] }
    return ,$Object
}

function Read-SharedText([string]$Path) {
    # The browser may have the file open
    $f = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try { return (New-Object IO.StreamReader($f, [Text.Encoding]::UTF8)).ReadToEnd() } finally { $f.Dispose() }
}

function New-BrowserItem {
    param([string]$Kind, [string]$Id, [string]$Name, $Added = $null, [string]$From = '', [string]$Severity = '', [string]$Why = '', [string]$Path = '', [bool]$Active = $true, [bool]$Quiet, [bool]$On)
    [pscustomobject]@{ User = ''; Browser = ''; Profile = ''; Kind = $Kind; Id = $Id; Name = $Name; Added = $Added; From = $From; Active = $Active; Path = $Path; Severity = $Severity; Why = $Why; Quiet = $Quiet; On = $On; What = ''; File = ''; Root = '' }
}

function ConvertFrom-ChromiumExtensions {
    <#
        Pure: the "extensions" part of a profile's preferences. Opera calls the list
        "opsettings", every other browser "settings". Location is
        Chromium's own number for where an extension came from: 1 store, 2/3/6 another
        program, 4 a folder, 5/10 part of the browser, 7/9 policy, 8 command line.
    #>
    param($Extensions, [hashtable]$BadList = @{})
    foreach ($list in 'settings', 'opsettings') { $all = Get-Node $Extensions $list; if ($all -isnot [Collections.IDictionary]) { continue }; foreach ($id in @($all.Keys)) {
        $x = $all[$id]; $loc = Get-Node $x 'location'
        if ($id -notmatch '^[a-p]{32}$' -or $null -eq $loc) { continue }
        $bad = $BadList.ContainsKey($id); $path = [string](Get-Node $x 'path')
        # The browser's own page doesn't show its own parts, a good place to hide: then its files aren't where the browser is installed
        $hides = $loc -eq 5 -and $path -match '^[A-Za-z]:\\|^\\\\' -and $path -notmatch '^[A-Za-z]:\\Program Files( \(x86\))?\\|\\\d+(\.\d+)+\\resources\\'
        if ($loc -in 0, 5, 10 -and -not $bad -and -not $hides) { continue }
        $t = Get-Node $x 'first_install_time'; if (-not $t) { $t = Get-Node $x 'install_time' }
        $added = try { if ([long]$t -gt 0) { [datetime]::FromFileTimeUtc([long]$t * 10).ToLocalTime() } } catch { }
        $off = [bool](@(Get-Node $x 'disable_reasons' | ForEach-Object { $_ } | Where-Object { $_ }).Count -or (Get-Node $x 'state') -eq 0)
        $from = switch ([int]$loc) { { $_ -in 4, 8 } { 'a folder on this PC' } { $_ -in 2, 3, 6 } { 'another program' } { $_ -in 7, 9 } { 'a policy' } default { 'the store' } }
        $sev = ''; $why = ''
        if ($loc -in 4, 8) { $sev = 'Medium'; $why = 'It did not come from the store, so nobody checked it. Developers do this; anywhere else it is a sign of spyware.' }
        elseif ($loc -in 2, 3, 6) { $sev = 'Low'; $why = 'Another program put it there. Some antivirus and password programs do.' }
        if ($hides) { $sev = 'Medium'; $why = "It pretends to be a part of the browser, so the browser's own page doesn't show it."; $from = 'a folder on this PC' }
        if ($bad) { $sev = if ($BadList[$id]) { 'High' } else { 'Medium' }; $why = "It is on the list of extensions proven to be malicious.$(if ($BadList[$id]) { ' It takes passwords or sign-ins: change the passwords used in this browser.' })" }
        $item = New-BrowserItem -Kind 'extension' -Id $id -Name ([string](Get-Node $x 'manifest' 'name')) -Added $added -From $from -Severity $sev -Why $why -Path $path -Active (-not $off) -Quiet ([bool](Get-Node $x 'was_installed_by_default')) -On ($bad -or $hides)
        $item | Add-Member Manifest (Get-Node $x 'manifest') -PassThru | Add-Member Bad $bad -PassThru | Add-Member Location ([int]$loc) -PassThru
    } }
}

function ConvertFrom-ChromiumNotifications {
    # Pure: sites somebody clicked "Allow" for
    param($Exceptions)
    if ($Exceptions -isnot [Collections.IDictionary]) { return }
    foreach ($site in @($Exceptions.Keys)) {
        if ((Get-Node $Exceptions[$site] 'setting') -ne 1) { continue }
        $good = (Get-UrlHost $site) -match $script:GoodSites
        New-BrowserItem -Kind 'notifications' -Id $site -Name ($site -split ',')[0] -Severity $(if ($good) { 'Info' } else { 'Low' }) -On (-not $good) -Why $(if ($good) { 'A well-known site; the customer probably wants these messages.' } else { 'Fake virus warnings on the desktop arrive this way.' })
    }
}

function Set-ExtensionTakeover($Item, $Manifest) {
    # Pure: does this extension take over the search, the start page or the new tab? A bad one stays what it is.
    if ($Item.On) { return }
    $o = Get-Node $Manifest 'chrome_settings_overrides'
    $search = Get-UrlHost ([string](Get-Node $o 'search_provider' 'search_url'))
    $home1 = @(@(Get-Node $o 'homepage') + @(Get-Node $o 'startup_pages' | ForEach-Object { $_ }) | ForEach-Object { Get-UrlHost ([string]$_) } | Where-Object { $_ -and $_ -notmatch $script:GoodSearch })[0]
    if ($search -and $search -notmatch $script:GoodSearch) { $Item.Severity = 'Medium'; $Item.On = $true; $Item.What = "sends every search to $search"; $Item.Why = 'No well-known search engine.' }
    elseif ($home1) { $Item.Severity = 'Medium'; $Item.On = $true; $Item.What = "sets the start page to $home1"; $Item.Why = '' }
    elseif (Get-Node $Manifest 'chrome_url_overrides' 'newtab') { if (-not $Item.Severity) { $Item.Severity = 'Low' }; $Item.What = 'shows its own page in every new tab'; if (-not $Item.Why) { $Item.Why = 'Some people want that; ask the customer.' } }
}

function ConvertFrom-ChromiumStart {
    <#
        Pure: what a profile searches with and opens by itself. Prefs = its
        settings files. A hijacked search engine is also what the new tab shows,
        without any extension or policy: only the profile itself knows about it.
    #>
    param($Prefs)
    $seen = @{}; $taken = @{}; $out = @()
    foreach ($o in $Prefs) {
        foreach ($k in 'template_url_data', 'mirrored_template_url_data') {
            $t = Get-Node $o 'default_search_provider_data' $k; $h = Get-UrlHost ([string](Get-Node $t 'url'))
            # A name without a dot is something inside a company
            if (-not $h -or $h -match $script:GoodSearch -or $h -notmatch '\.' -or $h -match '^[\d.]+$|\.(local|lan|internal)$' -or $seen[$h]) { continue }
            $seen[$h] = $true; $taken[(Get-MainDomain $h)] = $true
            $sure = -not [int]"0$(Get-Node $t 'prepopulate_id')"      # else the browser itself offers it in some country
            New-BrowserItem -Kind 'search' -Id 'search' -Name "$(Get-Node $t 'short_name') ($h)" -Severity $(if ($sure) { 'Medium' } else { 'Low' }) -On $sure -Why "Every search goes there, and the new tab shows its page. $(if ($sure) { 'No well-known search engine: a sign of a hijacked browser.' } else { 'The browser offers it in some countries.' })"
        }
    }
    foreach ($o in $Prefs) {
        $pages = @(if ((Get-Node $o 'session' 'restore_on_startup') -eq 4) { Get-Node $o 'session' 'startup_urls' | ForEach-Object { $_ } } )
        $first = @(if ((Get-Node $o 'homepage_is_newtabpage') -eq $false) { Get-Node $o 'homepage' })
        foreach ($x in @('startup', $pages), @('home', $first)) {
            $hosts = @($x[1] | ForEach-Object { Get-UrlHost ([string]$_) } | Where-Object { $_ -and $_ -notmatch $script:GoodSearch -and $_ -notmatch $script:GoodSites } | Select-Object -Unique)
            if (-not $hosts -or $seen[$x[0]]) { continue }
            $seen[$x[0]] = $true
            $sure = [bool]@($hosts | Where-Object { $taken[(Get-MainDomain $_)] }).Count
            New-BrowserItem -Kind $x[0] -Id $x[0] -Name ($hosts -join ', ') -Severity $(if ($sure) { 'Medium' } elseif ("$hosts" -match 'search|newtab|start|query') { 'Low' } else { 'Info' }) -On $sure -Why $(if ($sure) { 'The same address took over the search.' } else { 'Ask the customer whether they want it.' })
        }
    }
}

function ConvertFrom-FirefoxExtensions {
    # Pure: extensions.json of a Firefox profile
    param($Data)
    foreach ($a in @(Get-Node $Data 'addons' | ForEach-Object { $_ })) {
        if ((Get-Node $a 'type') -ne 'extension' -or "$(Get-Node $a 'location')" -match '^app-(builtin|system)') { continue }
        $t = Get-Node $a 'installDate'
        $added = if ($t) { (New-Object datetime(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)).AddMilliseconds([double]$t).ToLocalTime() }
        $signed = Get-Node $a 'signedState'; $uri = [string](Get-Node $a 'sourceURI')
        $sev = ''; $why = ''
        if ($null -ne $signed -and $signed -le 0) { $sev = 'Medium'; $why = 'It is not signed by Mozilla, so nobody checked it. Normal Firefox refuses such extensions.' }
        $from = if ($uri -match '^https://addons(\.cdn)?\.mozilla\.org/') { 'the store' } elseif ($uri) { $uri } elseif (Get-Node $a 'foreignInstall') { 'another program' } else { '' }
        New-BrowserItem -Kind 'extension' -Id ([string](Get-Node $a 'id')) -Name ([string](Get-Node $a 'defaultLocale' 'name')) -Added $added -From $from -Severity $sev -Why $why -Path ([string](Get-Node $a 'path')) -Active ([bool](Get-Node $a 'active'))
    }
}

function Get-ExtensionName([string]$Folder) {
    # From the extension's own manifest; "__MSG_x__" stands for a translated text
    try {
        $m = ConvertFrom-JsonText (Read-SharedText (Join-Path $Folder 'manifest.json')); $name = [string](Get-Node $m 'name')
        if ($name -match '^__MSG_(.+)__$') {
            $key = $Matches[1]; $all = ConvertFrom-JsonText (Read-SharedText (Join-Path $Folder "_locales\$(Get-Node $m 'default_locale')\messages.json"))
            foreach ($k in @($all.Keys)) { if ($k -eq $key) { $name = [string](Get-Node $all[$k] 'message') } }
        }
        return $name
    } catch { return '' }
}

function Get-BrowserItems {
    # All of it for every user and every profile. Kind 'unreadable' = a profile that could not be checked.
    $bad = Get-BadExtensions
    foreach ($user in (Get-UserProfileFolders)) {
        $u = ($user -split '\\')[-1]
        $f = ''; $root = ''
        $give = { param($items, $browser, $prof) foreach ($i in $items) { $i.User = $u; $i.Browser = $browser; $i.Profile = $prof; $i.File = $f; $i.Root = $root; $i } }
        foreach ($b in $script:Browsers) {
            $root = Join-Path $user $b[1]
            if (-not [IO.Directory]::Exists($root)) { continue }
            foreach ($dir in @($root) + @([IO.Directory]::GetDirectories($root) | Where-Object { ($_ -split '\\')[-1] -match '^(Default|Profile .+)$' })) {
                $prof = if ($dir -eq $root) { '' } else { ($dir -split '\\')[-1] }; $seen = @{}; $read = @(); $sites = 0; $quiet = $false
                foreach ($name in 'Secure Preferences', 'Preferences') {
                    $f = Join-Path $dir $name
                    if (-not [IO.File]::Exists($f)) { continue }
                    try { $o = ConvertFrom-JsonText (Read-SharedText $f) } catch { & $give (New-BrowserItem -Kind 'unreadable' -Name $f -Why $_.Exception.Message) $b[0] $prof; continue }
                    $read += $o; if ((Get-Node $o 'profile' 'default_content_setting_values' 'notifications') -eq 2) { $quiet = $true }
                    $items = @(foreach ($i in (ConvertFrom-ChromiumExtensions (Get-Node $o 'extensions') $bad)) {
                        if ($seen[$i.Id]) { continue }; $seen[$i.Id] = $true
                        # Written as "<id>\<version>" for the browser's own folder
                        if ($i.Path -and $i.Path -notmatch '^[A-Za-z]:\\|^\\\\') { $i.Path = Join-Path $dir "Extensions\$($i.Path)" }
                        if ((-not $i.Name -or $i.Name -like '__MSG_*') -and $i.Path) { $i.Name = Get-ExtensionName $i.Path }
                        if (-not $i.Name) { $i.Name = $i.Id }
                        if (-not $i.Manifest -and $i.Path) { $i.Manifest = try { ConvertFrom-JsonText (Read-SharedText (Join-Path $i.Path 'manifest.json')) } catch { } }
                        Set-ExtensionTakeover $i $i.Manifest; $i.PSObject.Properties.Remove('Manifest')
                        if ($i.Path -and -not [IO.Directory]::Exists($i.Path)) { $i.On = $false; $i.Active = $false; if ($i.Severity) { $i.Severity = 'Info'; $i.Why = "Its files are gone, so it can't run any more." } }
                        $i
                    })
                    & $give $items $b[0] $prof
                    $n = @(ConvertFrom-ChromiumNotifications (Get-Node $o 'profile' 'content_settings' 'exceptions' 'notifications')); $sites += @($n | Where-Object { $_.On }).Count
                    & $give $n $b[0] $prof
                }
                if (-not $read) { continue }
                & $give @(ConvertFrom-ChromiumStart $read) $b[0] $prof
                $f = Join-Path $dir 'Preferences'
                if ($sites -and -not $quiet) { & $give (New-BrowserItem -Kind 'quiet' -Id 'quiet' -Name 'any site may ask' -Severity 'Low' -On $true -Why 'It has let pop-up sites in, so the next one is only a click away. Afterwards no site can ask any more; well-known ones that are allowed stay allowed.') $b[0] $prof }
                & $give (New-BrowserItem -Kind 'fresh' -Id "fresh$([IO.Directory]::GetCreationTimeUtc($dir).Ticks)" -Name $prof -Severity 'Info') $b[0] $prof
            }
        }
        $ff = Join-Path $user 'AppData\Roaming\Mozilla\Firefox\Profiles'
        if ([IO.Directory]::Exists($ff)) {
            foreach ($dir in [IO.Directory]::GetDirectories($ff)) {
                $f = Join-Path $dir 'extensions.json'; $prof = ($dir -split '\\')[-1]
                if (-not [IO.File]::Exists($f)) { continue }
                try { & $give @(ConvertFrom-FirefoxExtensions (ConvertFrom-JsonText (Read-SharedText $f))) 'Firefox' $prof } catch { & $give (New-BrowserItem -Kind 'unreadable' -Name $f -Why $_.Exception.Message) 'Firefox' $prof }
            }
        }
    }
}

# ---------------------------------------------------------------------------
# What a fix needs. The change itself is made in RMMToolkit.Removal.psm1.
# ---------------------------------------------------------------------------
function Edit-JsonMember {
    <#
        Pure: changes or takes out one entry of a JSON text and leaves every other
        character alone. Path = the names on the way to it; To = its new text,
        '' takes it out. From = only if it is exactly this. -Add puts it in when
        it isn't there. Returns nothing when there is nothing to change.
    #>
    param([string]$Text, [string[]]$Path, [string]$From = '', [string]$To = '', [switch]$Add)
    $str = '"(?:[^"\\]|\\.)*"'
    $value = [regex]"\G\s*(?:$str|[{\[](?>$str|[^""{}\[\]]+|(?<o>[{\[])|(?<-o>[}\]]))*(?(o)(?!))[}\]]|[^\s{}\[\],:""]+)"
    $open = [regex]'\G[\s\uFEFF]*\{'; $name = [regex]"\G\s*($str)\s*:\s*"; $comma = [regex]'\G\s*,'
    $at = 0; $left = @($Path)
    foreach ($part in $Path) {
        $m = $open.Match($Text, $at); if (-not $m.Success) { return }; $at = $first = $m.Index + $m.Length; $end = $false
        while ($true) {
            $m = $name.Match($Text, $at)
            if (-not $m.Success) {
                # The end of this part: put in what is missing, as its first entry
                if (-not $Add -or -not $To -or ($at -ne $first -and -not $end) -or ($at -eq $first -and $Text.Substring($at) -notmatch '^\s*\}')) { return }
                $new = $To; for ($i = $left.Count - 1; $i -ge 0; $i--) { $new = "`"$($left[$i])`":$new"; if ($i) { $new = "{$new}" } }
                return $Text.Substring(0, $first) + $new + $(if ($end) { ',' }) + $Text.Substring($first)
            }
            $start = $m.Index; $at = $m.Index + $m.Length
            $key = $m.Groups[1].Value.Trim('"'); if ($key.Contains('\')) { $key = [regex]::Unescape($key) }
            if ($key -ceq $part) { break }
            $m = $value.Match($Text, $at); if (-not $m.Success) { return }; $at = $m.Index + $m.Length
            $m = $comma.Match($Text, $at); $end = -not $m.Success; if ($m.Success) { $at = $m.Index + $m.Length }
        }
        $left = @($left | Select-Object -Skip 1)
    }
    $m = $value.Match($Text, $at)
    if (-not $m.Success -or ($From -and $m.Value -cne $From) -or $m.Value -ceq $To) { return }
    if ($To) { return $Text.Substring(0, $at) + $To + $Text.Substring($at + $m.Length) }
    $after = $m.Index + $m.Length; $m = $comma.Match($Text, $after)
    if ($m.Success) { return $Text.Substring(0, $start) + $Text.Substring($m.Index + $m.Length) }
    return ($Text.Substring(0, $start) -replace ',\s*$', '') + $Text.Substring($after)
}

function Get-BrowserList { ,$script:Browsers }

function Test-BrowserOpen([string]$Root) {
    # Chromium keeps "lockfile" open for as long as it runs, also in the background. A power cut can leave one behind that nobody holds.
    $f = Join-Path $Root 'lockfile'
    if (-not [IO.File]::Exists($f)) { return $false }
    try { (New-Object IO.FileStream($f, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]'ReadWrite, Delete')).Dispose(); return $false } catch { return $true }
}

function New-NotifyFix($Item) {
    # Blocked, not forgotten: a forgotten site may ask again
    if ($Item.Kind -ne 'notifications' -or -not $Item.Root -or $Item.File -notmatch '\\Preferences$' -or (Test-FixFile $Item.File)) { return $null }
    New-Fix -Kind 'Notify' -Target $Item.File -Value $Item.Id -Text "Block its notifications (closes $($Item.Browser))" -Data @{ File = $Item.File; Site = $Item.Id; Root = $Item.Root; Browser = $Item.Browser } -On:$Item.On
}

function New-BrowserFix($Item) {
    <#
        What was put into the profile is taken out of it, with the browser closed.
        The browser then uses its own default again. It protects these entries against
        being changed, not against being taken out, so there is no way back in for
        a hijack, and none for an undo either.
    #>
    $text = switch ($Item.Kind) {
        'search'    { "Take it out; the browser's own search engine comes back" }
        'startup'   { 'Take it out; the browser opens with a new tab' }
        'home'      { 'Take it out; the start page is the new tab' }
        'quiet'     { 'Turn off: no site can ask to send notifications any more' }
        'fresh'     { 'Last resort: a fresh profile. Bookmarks, saved passwords and history stay; extensions, settings and sign-ins to websites go' }
        'extension' { 'Remove it from the browser' }
    }
    $dir = $Item.File -replace '\\[^\\]+$'
    if (-not $text -or -not $dir -or -not $Item.Root -or (Test-FixFile $dir)) { return $null }
    if ($Item.Kind -eq 'extension' -and ($Item.Id -notmatch '^[a-p]{32}$' -or $Item.From -eq 'a policy' -or $Item.Severity -in '', 'Info')) { return $null }
    if ($Item.Kind -eq 'fresh' -and $dir -eq $Item.Root) { return $null }      # Opera has no folder of its own for the profile
    New-Fix -Kind 'Browser' -Target $dir -Value "$($Item.Kind) $($Item.Id)" -Text "$text (closes $($Item.Browser))" -Data @{ What = $Item.Kind; Extension = $Item.Id; Dir = $dir; Root = $Item.Root; Browser = $Item.Browser } -On:$Item.On -Final:($Item.Kind -notin 'quiet', 'fresh')
}

function Get-BrowserFix($Item) {
    # The right one for each item. An extension loaded from a folder leaves together with its files if they are nobody's project.
    if ($Item.Kind -eq 'notifications') { return New-NotifyFix $Item }
    $fix = if ($Item.Kind -eq 'extension' -and -not $Item.On) { New-ExtensionFix $Item }
    if ($fix) { return $fix }
    New-BrowserFix $Item
}

function Get-BrowserTitle($Item) {
    $who = "$($Item.User)$(if ($Item.Profile -and $Item.Profile -ne 'Default') { ", $($Item.Profile)" })"
    $b = $Item.Browser
    switch ($Item.Kind) {
        'notifications' { "$b lets this site send notifications: $($Item.Name) ($who)" }
        'search'        { "$b searches with $($Item.Name) ($who)" }
        'startup'       { "$b opens at start: $($Item.Name) ($who)" }
        'home'          { "$b has the start page $($Item.Name) ($who)" }
        'quiet'         { "$b lets every site ask to send notifications ($who)" }
        'fresh'         { "$b still hijacked after the cleaning? Start it with a fresh profile ($who)" }
        'extension'     {
            $what = if ($Item.What) { $Item.What } elseif (Get-Prop $Item 'Bad') { 'known to be malicious' } elseif ($Item.Severity -eq 'Medium') { 'from outside the store' } else { 'added recently' }
            "$b extension $what`: $($Item.Name) ($who)"
        }
    }
}

function Test-ExtensionFolder([string]$Folder) {
    # May the folder of a side-loaded extension be moved away? '' = yes. Somebody's project folder or a whole disk is not an extension.
    $why = Test-FixFile $Folder; if ($why) { return $why }
    if (-not [IO.File]::Exists((Join-Path $Folder 'manifest.json'))) { return 'no extension in it' }
    foreach ($x in '.git', 'node_modules', 'package.json') { $p = Join-Path $Folder $x; if ([IO.Directory]::Exists($p) -or [IO.File]::Exists($p)) { return 'somebody develops it here' } }
    $n = 0; $size = 0L
    try { foreach ($f in (New-Object IO.DirectoryInfo $Folder).EnumerateFiles('*', [IO.SearchOption]::AllDirectories)) { $n++; $size += $f.Length; if ($n -gt 3000 -or $size -gt 100MB) { return 'too much in it for an extension' } } } catch { return 'it could not be read completely' }
    return ''
}

function New-ExtensionFix($Item) {
    # Without its files the browser can't load it. The browser's own list is protected against changes, and drops it by itself.
    if ($Item.Kind -ne 'extension' -or $Item.From -ne 'a folder on this PC' -or -not $Item.Path -or (Test-ExtensionFolder $Item.Path)) { return $null }
    New-FileFix $Item.Path "Move its folder to the evidence folder (then restart $($Item.Browser))"
}

# ---------------------------------------------------------------------------
# What a customer has in a rogue browser (Wave, OneLaunch, ...) before it goes
# ---------------------------------------------------------------------------
function Get-ProfileFiles([string[]]$Folders, [string]$Name) {
    # One file of every profile below a browser's own folders: <folder>\[<name>\]User Data\<profile>\<Name>
    foreach ($f in $Folders) {
        if (-not $f -or -not [IO.Directory]::Exists($f)) { continue }
        foreach ($d in @($f) + @(try { [IO.Directory]::GetDirectories($f) } catch { })) {
            $u = Join-Path $d 'User Data'; if (-not [IO.Directory]::Exists($u)) { continue }
            foreach ($p in @(try { [IO.Directory]::GetDirectories($u) } catch { })) { $x = Join-Path $p $Name; if ([IO.File]::Exists($x)) { $x } }
        }
    }
}

function Test-SavedPasswords([string[]]$Folders) {
    # shortcut: looks for a web address in the password file instead of reading the database, so a deleted one may still count. Good enough for "ask the customer".
    foreach ($f in (Get-ProfileFiles $Folders 'Login Data')) {
        try { if ((New-Object IO.FileInfo $f).Length -lt 20MB -and (Read-SharedText $f) -match 'https?://\w') { return $true } } catch { return $true }
    }
    return $false
}

function ConvertTo-BookmarkPage([string]$Json) {
    # Pure: a Chromium "Bookmarks" file as the page every browser can import. Only web addresses. Returns Html and Count.
    $text = { param($s) [Net.WebUtility]::HtmlEncode([string]$s) }; $count = @{ N = 0 }; $out = New-Object Text.StringBuilder
    $walk = { param($node, $depth)
        if ($depth -gt 50) { return }
        foreach ($x in @(Get-Node $node 'children' | ForEach-Object { $_ })) {
            $url = [string](Get-Node $x 'url')
            if ($url -match '^https?://') { $count.N++; [void]$out.Append("<DT><A HREF=`"$(& $text $url)`">$(& $text (Get-Node $x 'name'))</A>`r`n") }
            elseif ((Get-Node $x 'type') -eq 'folder') { [void]$out.Append("<DT><H3>$(& $text (Get-Node $x 'name'))</H3>`r`n<DL><p>`r`n"); & $walk $x ($depth + 1); [void]$out.Append("</DL><p>`r`n") }
        }
    }
    $roots = Get-Node (ConvertFrom-JsonText $Json) 'roots'
    foreach ($r in 'bookmark_bar', 'other', 'synced') { & $walk (Get-Node $roots $r) 0 }
    [pscustomobject]@{ Count = $count.N; Html = "<!DOCTYPE NETSCAPE-Bookmark-file-1>`r`n<META HTTP-EQUIV=`"Content-Type`" CONTENT=`"text/html; charset=UTF-8`">`r`n<TITLE>Bookmarks</TITLE>`r`n<H1>Bookmarks</H1>`r`n<DL><p>`r`n$out</DL><p>`r`n" }
}

function Get-DesktopFolder([string]$ProfileFolder) {
    # The desktop may live in OneDrive; Windows says where
    foreach ($sid in (Get-UserHiveSids)) {
        $v = Get-RegValues HKLM "SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$($sid -replace '\.rmmtk$')"
        if (-not $v -or [Environment]::ExpandEnvironmentVariables([string]$v['ProfileImagePath']) -ne $ProfileFolder) { continue }
        $d = [string](Get-RegValues HKU "$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders")['Desktop']
        if ($d -match '^[A-Za-z]:\\' -and [IO.Directory]::Exists($d)) { return $d }
    }
    return Join-Path $ProfileFolder 'Desktop'
}

function Export-Bookmarks {
    # Saves the bookmarks below these folders to the desktop of the user they belong to. Returns the files written; throws when one can't be saved.
    param([string[]]$Folders, [string]$Name)
    foreach ($f in (Get-ProfileFiles $Folders 'Bookmarks')) {
        $page = ConvertTo-BookmarkPage (Read-SharedText $f); if (-not $page.Count) { continue }
        $user = @(Get-UserProfileFolders | Where-Object { $f.StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) })[0]
        if (-not $user) { throw "nobody's folder: $f" }
        $desk = Get-DesktopFolder $user; $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($page.Html)
        for ($i = 1; ; $i++) {
            $to = Join-Path $desk "Bookmarks from $($Name -replace '[\\/:*?"<>|]', '')$(if ($i -gt 1) { " ($i)" }).html"
            if ([IO.File]::Exists($to)) { if ([IO.File]::ReadAllText($to) -ceq $page.Html) { break }; continue }      # saved by an earlier try
            $s = New-Object IO.FileStream($to, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write); try { $s.Write($bytes, 0, $bytes.Length) } finally { $s.Dispose() }
            break
        }
        $to
    }
}

Export-ModuleMember -Function *
