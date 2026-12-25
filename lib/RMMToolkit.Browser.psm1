#Requires -Version 5.1
<#
    RMMToolkit.Browser.psm1
    -----------------------
    READ-ONLY. Browser extensions and sites that may send notifications, for
    every user. No history, no cookies, no passwords.
    Needs RMMToolkit.Common.psm1 to be imported first.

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
    [pscustomobject]@{ User = ''; Browser = ''; Profile = ''; Kind = $Kind; Id = $Id; Name = $Name; Added = $Added; From = $From; Active = $Active; Path = $Path; Severity = $Severity; Why = $Why; Quiet = $Quiet }
}

function ConvertFrom-ChromiumExtensions {
    <#
        Pure: the "extensions.settings" part of a profile's preferences. Location is
        Chromium's own number for where an extension came from: 1 store, 2/3/6 another
        program, 4 a folder, 5/10 part of the browser, 7/9 policy, 8 command line.
    #>
    param($Settings)
    if ($Settings -isnot [Collections.IDictionary]) { return }
    foreach ($id in @($Settings.Keys)) {
        $x = $Settings[$id]; $loc = Get-Node $x 'location'
        if ($id -notmatch '^[a-p]{32}$' -or $null -eq $loc -or $loc -in 0, 5, 10) { continue }
        $t = Get-Node $x 'first_install_time'; if (-not $t) { $t = Get-Node $x 'install_time' }
        $added = try { if ([long]$t -gt 0) { [datetime]::FromFileTimeUtc([long]$t * 10).ToLocalTime() } } catch { }
        $off = [bool](@(Get-Node $x 'disable_reasons' | ForEach-Object { $_ } | Where-Object { $_ }).Count -or (Get-Node $x 'state') -eq 0)
        $from = switch ([int]$loc) { { $_ -in 4, 8 } { 'a folder on this PC' } { $_ -in 2, 3, 6 } { 'another program' } { $_ -in 7, 9 } { 'a policy' } default { 'the store' } }
        $sev = ''; $why = ''
        if ($loc -in 4, 8) { $sev = 'Medium'; $why = 'It did not come from the store, so nobody checked it. Developers do this; anywhere else it is a sign of spyware.' }
        elseif ($loc -in 2, 3, 6) { $sev = 'Low'; $why = 'Another program put it there. Some antivirus and password programs do.' }
        New-BrowserItem -Kind 'extension' -Id $id -Name ([string](Get-Node $x 'manifest' 'name')) -Added $added -From $from -Severity $sev -Why $why -Path ([string](Get-Node $x 'path')) -Active (-not $off) -Quiet ([bool](Get-Node $x 'was_installed_by_default'))
    }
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
        $give = { param($items, $browser, $prof) foreach ($i in $items) { $i.User = $u; $i.Browser = $browser; $i.Profile = $prof; $i } }
        foreach ($b in $script:Browsers) {
            $root = Join-Path $user $b[1]
            if (-not [IO.Directory]::Exists($root)) { continue }
            foreach ($dir in @($root) + @([IO.Directory]::GetDirectories($root) | Where-Object { ($_ -split '\\')[-1] -match '^(Default|Profile .+)$' })) {
                $prof = if ($dir -eq $root) { '' } else { ($dir -split '\\')[-1] }; $seen = @{}
                foreach ($name in 'Secure Preferences', 'Preferences') {
                    $f = Join-Path $dir $name
                    if (-not [IO.File]::Exists($f)) { continue }
                    try { $o = ConvertFrom-JsonText (Read-SharedText $f) } catch { & $give (New-BrowserItem -Kind 'unreadable' -Name $f -Why $_.Exception.Message) $b[0] $prof; continue }
                    $items = @(foreach ($i in (ConvertFrom-ChromiumExtensions (Get-Node $o 'extensions' 'settings'))) {
                        if ($seen[$i.Id]) { continue }; $seen[$i.Id] = $true
                        # Written as "<id>\<version>" for the browser's own folder
                        if ($i.Path -and $i.Path -notmatch '^[A-Za-z]:\\|^\\\\') { $i.Path = Join-Path $dir "Extensions\$($i.Path)" }
                        if ((-not $i.Name -or $i.Name -like '__MSG_*') -and $i.Path) { $i.Name = Get-ExtensionName $i.Path }
                        if (-not $i.Name) { $i.Name = "$($i.Id)$(if ($i.Path -and -not [IO.Directory]::Exists($i.Path)) { ' (its files are gone)' })" }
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

Export-ModuleMember -Function *
