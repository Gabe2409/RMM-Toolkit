#Requires -Version 5.1
<#
    RMMToolkit.Browser.psm1
    -----------------------
    READ-ONLY. Browser extensions and sites that may send notifications, for
    every user. No history, no cookies, no passwords.
    Needs RMMToolkit.Common.psm1 and RMMToolkit.Settings.psm1 to be imported first.

    The browsers keep a list of their extensions with where each one came from.
    That list also shows what the browser's own page may not: an extension that
    was loaded from a folder instead of the store, which is how spyware adds itself.
#>

Set-StrictMode -Version 2.0

$script:Browsers = @(
    @('Chrome',   'AppData\Local\Google\Chrome\User Data'), @('Edge', 'AppData\Local\Microsoft\Edge\User Data'), @('Brave', 'AppData\Local\BraveSoftware\Brave-Browser\User Data'),
    @('Vivaldi',  'AppData\Local\Vivaldi\User Data'), @('Chromium', 'AppData\Local\Chromium\User Data'),
    @('Opera',    'AppData\Roaming\Opera Software\Opera Stable'), @('Opera GX', 'AppData\Roaming\Opera Software\Opera GX Stable'))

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
    param([string]$Kind, [string]$Id, [string]$Name, $Added = $null, [string]$From = '', [string]$Severity = '', [string]$Why = '', [string]$Path = '', [bool]$Active = $true, [bool]$Quiet)
    [pscustomobject]@{ User = ''; Browser = ''; Profile = ''; Kind = $Kind; Id = $Id; Name = $Name; Added = $Added; From = $From; Active = $Active; Path = $Path; Severity = $Severity; Why = $Why; Quiet = $Quiet; File = ''; Root = '' }
}

function ConvertFrom-ChromiumExtensions {
    <#
        Pure: the "extensions" part of a profile's preferences. Opera calls the list
        "opsettings", every other browser "settings". Location is
        Chromium's own number for where an extension came from: 1 store, 2/3/6 another
        program, 4 a folder, 5/10 part of the browser, 7/9 policy, 8 command line.
    #>
    param($Extensions)
    foreach ($list in 'settings', 'opsettings') { $all = Get-Node $Extensions $list; if ($all -isnot [Collections.IDictionary]) { continue }; foreach ($id in @($all.Keys)) {
        $x = $all[$id]; $loc = Get-Node $x 'location'
        if ($id -notmatch '^[a-p]{32}$' -or $null -eq $loc -or $loc -in 0, 5, 10) { continue }
        $t = Get-Node $x 'first_install_time'; if (-not $t) { $t = Get-Node $x 'install_time' }
        $added = try { if ([long]$t -gt 0) { [datetime]::FromFileTimeUtc([long]$t * 10).ToLocalTime() } } catch { }
        $off = [bool](@(Get-Node $x 'disable_reasons' | ForEach-Object { $_ } | Where-Object { $_ }).Count -or (Get-Node $x 'state') -eq 0)
        $from = switch ([int]$loc) { { $_ -in 4, 8 } { 'a folder on this PC' } { $_ -in 2, 3, 6 } { 'another program' } { $_ -in 7, 9 } { 'a policy' } default { 'the store' } }
        $sev = ''; $why = ''
        if ($loc -in 4, 8) { $sev = 'Medium'; $why = 'It did not come from the store, so nobody checked it. Developers do this; anywhere else it is a sign of spyware.' }
        elseif ($loc -in 2, 3, 6) { $sev = 'Low'; $why = 'Another program put it there. Some antivirus and password programs do.' }
        New-BrowserItem -Kind 'extension' -Id $id -Name ([string](Get-Node $x 'manifest' 'name')) -Added $added -From $from -Severity $sev -Why $why -Path ([string](Get-Node $x 'path')) -Active (-not $off) -Quiet ([bool](Get-Node $x 'was_installed_by_default'))
    } }
}

function ConvertFrom-ChromiumNotifications {
    # Pure: sites somebody clicked "Allow" for
    param($Exceptions)
    if ($Exceptions -isnot [Collections.IDictionary]) { return }
    foreach ($site in @($Exceptions.Keys)) {
        if ((Get-Node $Exceptions[$site] 'setting') -ne 1) { continue }
        New-BrowserItem -Kind 'notifications' -Id $site -Name ($site -split ',')[0] -Severity 'Low' -Why 'Fake virus warnings often arrive this way; remove sites the customer does not know.'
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
    foreach ($user in (Get-UserProfileFolders)) {
        $u = ($user -split '\\')[-1]
        $f = ''; $root = ''
        $give = { param($items, $browser, $prof) foreach ($i in $items) { $i.User = $u; $i.Browser = $browser; $i.Profile = $prof; $i.File = $f; $i.Root = $root; $i } }
        foreach ($b in $script:Browsers) {
            $root = Join-Path $user $b[1]
            if (-not [IO.Directory]::Exists($root)) { continue }
            foreach ($dir in @($root) + @([IO.Directory]::GetDirectories($root) | Where-Object { ($_ -split '\\')[-1] -match '^(Default|Profile .+)$' })) {
                $prof = if ($dir -eq $root) { '' } else { ($dir -split '\\')[-1] }; $seen = @{}
                foreach ($name in 'Secure Preferences', 'Preferences') {
                    $f = Join-Path $dir $name
                    if (-not [IO.File]::Exists($f)) { continue }
                    try { $o = ConvertFrom-JsonText (Read-SharedText $f) } catch { & $give (New-BrowserItem -Kind 'unreadable' -Name $f -Why $_.Exception.Message) $b[0] $prof; continue }
                    $items = @(foreach ($i in (ConvertFrom-ChromiumExtensions (Get-Node $o 'extensions'))) {
                        if ($seen[$i.Id]) { continue }; $seen[$i.Id] = $true
                        # Written as "<id>\<version>" for the browser's own folder
                        if ($i.Path -and $i.Path -notmatch '^[A-Za-z]:\\|^\\\\') { $i.Path = Join-Path $dir "Extensions\$($i.Path)" }
                        if ((-not $i.Name -or $i.Name -like '__MSG_*') -and $i.Path) { $i.Name = Get-ExtensionName $i.Path }
                        if (-not $i.Name) { $i.Name = $i.Id }
                        if ($i.Path -and -not [IO.Directory]::Exists($i.Path)) { $i.Active = $false; if ($i.Severity) { $i.Severity = 'Info'; $i.Why = "Its files are gone, so it can't run any more." } }
                        $i
                    })
                    & $give $items $b[0] $prof
                    & $give @(ConvertFrom-ChromiumNotifications (Get-Node $o 'profile' 'content_settings' 'exceptions' 'notifications')) $b[0] $prof
                }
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
function Edit-JsonNumber {
    <#
        Pure: changes one number inside a JSON text and leaves every other
        character alone. Path = the names on the way to it. Returns nothing when
        it isn't there or isn't the number expected.
    #>
    param([string]$Text, [string[]]$Path, [string]$From, [string]$To)
    $str = '"(?:[^"\\]|\\.)*"'
    $value = [regex]"\G\s*(?:$str|[{\[](?>$str|[^""{}\[\]]+|(?<o>[{\[])|(?<-o>[}\]]))*(?(o)(?!))[}\]]|[^\s{}\[\],:""]+)"
    $open = [regex]'\G[\s\uFEFF]*\{'; $name = [regex]"\G\s*($str)\s*:\s*"; $comma = [regex]'\G\s*,'
    $at = 0
    foreach ($part in $Path) {
        $m = $open.Match($Text, $at); if (-not $m.Success) { return }; $at = $m.Index + $m.Length
        while ($true) {
            $m = $name.Match($Text, $at); if (-not $m.Success) { return }; $at = $m.Index + $m.Length
            $key = $m.Groups[1].Value.Trim('"'); if ($key.Contains('\')) { $key = [regex]::Unescape($key) }
            if ($key -ceq $part) { break }
            foreach ($r in $value, $comma) { $m = $r.Match($Text, $at); if (-not $m.Success) { return }; $at = $m.Index + $m.Length }
        }
    }
    $m = $value.Match($Text, $at)
    if ($m.Success -and $m.Value -ceq $From) { return $Text.Substring(0, $at) + $To + $Text.Substring($at + $m.Length) }
}

function Test-BrowserOpen([string]$Root) {
    # Chromium keeps "lockfile" open for as long as it runs, also in the background. A power cut can leave one behind that nobody holds.
    $f = Join-Path $Root 'lockfile'
    if (-not [IO.File]::Exists($f)) { return $false }
    try { (New-Object IO.FileStream($f, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]'ReadWrite, Delete')).Dispose(); return $false } catch { return $true }
}

function New-NotifyFix($Item) {
    # Blocked, not forgotten: a forgotten site may ask again
    if ($Item.Kind -ne 'notifications' -or -not $Item.Root -or $Item.File -notmatch '\\Preferences$' -or (Test-FixFile $Item.File)) { return $null }
    New-Fix -Kind 'Notify' -Target $Item.File -Value $Item.Id -Text "Block its notifications (close $($Item.Browser) first)" -Data @{ File = $Item.File; Site = $Item.Id; Root = $Item.Root; Browser = $Item.Browser }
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
