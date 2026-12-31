#Requires -Version 5.1
<#
    RMMToolkit.MySettings.psm1
    --------------------------
    What belongs to your company, not to the toolkit: company details for the
    report, your trusted addresses and tools, known-bad addresses, and whether
    a virus scan ends the job. The window
    saves it in config\my-settings.json, which no download contains, so copying a
    new version over the old folder keeps it.
#>

Set-StrictMode -Version 2.0

$script:MyFile = 'my-settings.json'
$script:MyLists = 'trustedTenantHosts', 'trustedTools', 'knownBadHosts'

function New-MySettings { [pscustomobject][ordered]@{ company = [pscustomobject][ordered]@{ name = ''; phone = ''; email = ''; website = '' }; trustedTenantHosts = @(); trustedTools = @(); knownBadHosts = @(); virusScan = $false } }

function Get-MySettings {
    # A missing file is normal; a broken one must not pass silently, or a trusted address would stop being one
    param([Parameter(Mandatory)][string]$ConfigDir)
    $s = New-MySettings; $f = Join-Path $ConfigDir $script:MyFile
    if (-not [IO.File]::Exists($f)) { return $s }
    try { $j = [IO.File]::ReadAllText($f) | ConvertFrom-Json -ErrorAction Stop } catch { throw "$($script:MyFile) can't be read: $($_.Exception.Message)" }
    if (-not $j) { return $s }
    foreach ($l in $script:MyLists) { $p = $j.PSObject.Properties[$l]; if ($p) { $s.$l = @($p.Value | Where-Object { $_ } | ForEach-Object { [string]$_ }) } }
    $p = $j.PSObject.Properties['virusScan']; if ($p) { $s.virusScan = [bool]$p.Value }
    $c = $j.PSObject.Properties['company']
    if ($c -and $c.Value) { foreach ($n in 'name', 'phone', 'email', 'website') { $p = $c.Value.PSObject.Properties[$n]; if ($p) { $s.company.$n = [string]$p.Value } } }
    return $s
}

function Save-MySettings {
    # Written under another name first, so a stick pulled out too early doesn't leave half a file
    param([Parameter(Mandatory)][string]$ConfigDir, [Parameter(Mandatory)]$Settings)
    $f = Join-Path $ConfigDir $script:MyFile
    [IO.File]::WriteAllText("$f.tmp", ($Settings | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding $true))
    Move-Item -LiteralPath "$f.tmp" -Destination $f -Force -ErrorAction Stop
}

# Relays that all customers of a tool share, and places where anybody can get an address
$script:SharedRelays = 'hostedrmm.com', 'splashtop.com', 'splashtop.eu', 'anydesk.com', 'teamviewer.com', 'rustdesk.com', 'logmein.com', 'logmeinrescue.com', 'gotoassist.com', 'zohoassist.com', 'zoho.com', 'atera.com', 'ninjarmm.com', 'ninjaone.com', 'syncromsp.com', 'kaseya.com', 'dwservice.net', 'getscreen.me', 'remotepc.com', 'level.io', 'action1.com', 'google.com', 'microsoft.com', 'windows.net'
$script:SharedPlaces = 'screenconnect.com', 'myconnectwise.net', 'simple-help.com', 'duckdns.org', 'ddns.net', 'no-ip.org', 'hopto.org', 'zapto.org', 'sytes.net', 'dynu.net', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com', 'azurewebsites.net', 'cloudapp.net', 'azure.com', 'amazonaws.com', 'herokuapp.com', 'web.app', 'pages.dev', 'workers.dev', 'github.io', 'vercel.app', 'netlify.app'

function ConvertTo-HostEntry {
    # "https://Help.My-Msp.com:8040/x" -> help.my-msp.com
    param([string]$Text)
    return ($Text.Trim() -replace '^\w+://', '' -replace '[/?#].*$', '' -replace ':\d+$', '').ToLowerInvariant()
}

function Get-OwnRelay {
    # The address a tool reports to, if it says anything about who is behind it: not an account name, not the maker's own relay
    param([string]$Controller)
    $h = ConvertTo-HostEntry $Controller
    if ((Test-HostEntry $h) -or ($script:SharedRelays | Where-Object { $h -eq $_ -or $h -like "*.$_" })) { return '' }
    return $h
}

function Test-HostEntry {
    <#
        '' when the entry is fine, otherwise what is wrong with it. A wildcard on an
        address that everybody can rent a place on would trust attackers as well,
        and marking it as bad would report every honest user of it.
    #>
    param([string]$HostName, [switch]$Trusted)
    $part = '[a-z0-9]([a-z0-9-]*[a-z0-9])?'
    if ($HostName -match '^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$') { return '' }
    if ($HostName -notmatch "^(\*\.)?$part(\.$part)*\.[a-z][a-z0-9-]*[a-z0-9]$") { return "'$HostName' is not an address such as support.my-company.com" }
    if (-not $Trusted -and $HostName -like '`**') { return "'$HostName': name one address, without *" }
    $base = $HostName -replace '^\*\.', ''
    $wide = $script:SharedRelays -contains $base -or $script:SharedPlaces -contains $base -or $base -notmatch '\.' -or $base -match '^(co|com|org|net|gov|ac|edu)\.[a-z]{2}$'
    if ($wide) { return "'$HostName' is shared by many companies$(if ($Trusted) { ', attackers included' }). Enter the full address" }
    return ''
}

function Test-MySettings {
    # What is wrong with the addresses, one line each. Nothing = fine.
    param([Parameter(Mandatory)]$Settings)
    foreach ($h in @($Settings.trustedTenantHosts)) { $w = Test-HostEntry $h -Trusted; if ($w) { $w } }
    foreach ($h in @($Settings.knownBadHosts)) {
        $w = Test-HostEntry $h; if ($w) { $w }
        elseif (@($Settings.trustedTenantHosts) | Where-Object { $_ -and $h -like $_ }) { "'$h' is on both lists: yours and known-bad" }
    }
}

function Merge-MySettings {
    # The lists of the toolkit's own file and yours, together. Yours name one address each, so they must not match longer ones.
    param([Parameter(Mandatory)]$Watchlist, [Parameter(Mandatory)]$Settings)
    foreach ($l in $script:MyLists) {
        $mine = @($Settings.$l); if ($l -eq 'knownBadHosts') { $mine = @($mine | Where-Object { $_ } | ForEach-Object { '^' + [regex]::Escape($_) + '$' }) }
        $Watchlist | Add-Member -NotePropertyName $l -NotePropertyValue @(@($Watchlist.$l) + $mine | Where-Object { $_ } | Select-Object -Unique) -Force
    }
}

Export-ModuleMember -Function *
