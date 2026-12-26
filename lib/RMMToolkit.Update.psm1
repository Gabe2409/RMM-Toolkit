#Requires -Version 5.1
<#
    RMMToolkit.Update.psm1
    ----------------------
    Looks for a newer version on GitHub and puts it over this one. Nothing is
    replaced before the whole download is there and has been checked, and an
    update that is cut off (stick pulled out) is finished at the next start.
    Needs no other module of the toolkit, so it also works from a half-updated folder.

    checksums.txt, made with the download, lists every file of the toolkit. What
    is not in it is yours and is never touched.
#>

Set-StrictMode -Version 2.0

$script:Releases = 'https://github.com/Gabe2409/RMM-Toolkit/releases'
$script:ListFile = 'checksums.txt'
$script:Part = 'rmmtk-update.part'      # being written
$script:Ready = 'rmmtk-update'          # complete and checked: only needs to be put in place
$script:Yours = 'config/rmm-signatures.json', 'config/ioc-watchlist.json', 'config/company.json'      # the README says how to change these

function Get-Sha256([byte[]]$Bytes) {
    $h = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($h.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() } finally { $h.Dispose() }
}
function Get-FileSha256([string]$Path) { Get-Sha256 ([IO.File]::ReadAllBytes($Path)) }

# ---------------------------------------------------------------------------
# The list of files
# ---------------------------------------------------------------------------
function ConvertFrom-FileList([string]$Text) {
    # "# RMM Toolkit 2.5.0, 2026-12-27", then "<sha256>  lib/RMMToolkit.Common.psm1". A name can't lead out of the toolkit's folder.
    $l = [pscustomobject]@{ Version = ''; Built = [datetime]::MinValue; Files = @{} }
    foreach ($x in $Text -split '\r?\n') {
        if ($x -match '^# RMM Toolkit (\d+\.\d+\.\d+), (\d{4}-\d\d-\d\d)$') { $l.Version = $Matches[1]; $l.Built = [datetime]::ParseExact($Matches[2], 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }
        elseif ($x -match '^([0-9a-f]{64})  ((?!\.)[\w.-]+(/(?!\.)[\w.-]+)*)$') { $l.Files[$Matches[2]] = $Matches[1] }
        elseif ($x.Trim()) { throw "$($script:ListFile) has a line that doesn't belong there: $x" }
    }
    if (-not $l.Version -or -not $l.Files.Count) { throw "$($script:ListFile) is incomplete." }
    return $l
}
function Get-FileList([string]$Root) {
    # Nothing: not unpacked from a download, but a copy of the source
    $f = Join-Path $Root $script:ListFile
    if ([IO.File]::Exists($f)) { return ConvertFrom-FileList ([IO.File]::ReadAllText($f)) }
}
function Test-ToolkitFiles([string]$Root) {
    # What is not as it was published. Yours = a file you may change.
    $l = Get-FileList $Root; if (-not $l) { return }
    foreach ($p in ($l.Files.Keys | Sort-Object)) {
        $f = Join-Path $Root $p
        $state = if (-not [IO.File]::Exists($f)) { 'missing' } elseif ((Get-FileSha256 $f) -ne $l.Files[$p]) { 'changed' } else { continue }
        [pscustomobject]@{ Path = $p; State = $state; Yours = ($state -eq 'changed' -and $script:Yours -contains $p) }
    }
}

# ---------------------------------------------------------------------------
# GitHub
# ---------------------------------------------------------------------------
function Test-KnownRoot([string]$Thumbprint) {
    # Windows gets the authorities it trusts as a signed list from Microsoft and fetches the certificate itself when it first
    # needs it. One that somebody put on this PC is in neither place.
    $key = 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\AuthRoot'
    if (Test-Path -LiteralPath "$key\Certificates\$Thumbprint") { return $true }
    $list = (Get-Item -LiteralPath "$key\AutoUpdate" -ErrorAction SilentlyContinue)
    $list = if ($list) { $list.GetValue('EncodedCtl') }
    return [bool]($list -and [BitConverter]::ToString($list).Replace('-', '').IndexOf("0414$Thumbprint", [StringComparison]::Ordinal) -ge 0)
}
function Get-ForeignRoot {
    <#
        Who vouches for this certificate, if it isn't one of the authorities that Windows
        gets from Microsoft. Virus protection, company filters and attackers add their own
        to read along, and whoever reads along can also hand out another toolkit.
    #>
    [CmdletBinding()] param([Parameter(Mandatory)]$Certificate)
    $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = 'NoCheck'
    [void]$chain.Build((New-Object Security.Cryptography.X509Certificates.X509Certificate2 $Certificate))
    $all = @($chain.ChainElements | ForEach-Object { $_.Certificate })
    Write-Verbose (@($all | ForEach-Object { "$($_.Subject) [$($_.Thumbprint), $(Test-KnownRoot $_.Thumbprint)]" }) -join ' < ')
    if (Test-KnownRoot $all[-1].Thumbprint) { return '' }
    return $all[-1].GetNameInfo('SimpleName', $true)
}
function Open-Address([string]$Url, [string]$Method = 'GET', [switch]$NoRedirect) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]3072      # TLS 1.2: older Windows would start with less
    $safe = { param($Uri) if ($Uri.Scheme -ne 'https' -and -not $Uri.IsLoopback) { throw "$($Uri.Host) is asked without encryption: anybody in between could change the answer." } }
    & $safe ([uri]$Url)
    $q = [Net.WebRequest]::Create($Url)
    $q.Method = $Method; $q.Timeout = 20000; $q.ReadWriteTimeout = 20000; $q.UserAgent = 'RMM-Toolkit'; $q.AllowAutoRedirect = -not $NoRedirect
    $a = $q.GetResponse()
    try {
        & $safe $a.ResponseUri      # it may have sent us on
        if ($a.ResponseUri.Scheme -eq 'https' -and $q.ServicePoint.Certificate) {
            $who = Get-ForeignRoot $q.ServicePoint.Certificate
            if ($who) { throw "Something on this PC or in this network reads the connection to $($a.ResponseUri.Host) and could change the download: its certificate comes from '$who'. That can be virus protection, a company filter or an attacker. Download the new version on another PC." }
        }
    } catch { $a.Close(); throw }
    return $a
}
function Get-LatestVersion([string]$Source = $script:Releases) {
    # The page "latest" only points to the newest version. Unlike GitHub's interface for programs it has no limit per hour.
    $a = Open-Address "$Source/latest" -Method HEAD -NoRedirect
    try { $to = [string]$a.Headers['Location'] } finally { $a.Close() }
    if ($to -notmatch '/releases/tag/v(\d+\.\d+\.\d+)$') { throw "The answer of GitHub names no version: '$to'" }
    return $Matches[1]
}
function Get-Download([string]$Url) {
    # Kept in memory: on a disk somebody else's program could change it between the check and the use
    $a = Open-Address $Url
    try { $m = New-Object IO.MemoryStream; $a.GetResponseStream().CopyTo($m); return ,$m.ToArray() } finally { $a.Close() }
}
function Get-ReleasePage { $script:Releases }

# ---------------------------------------------------------------------------
# Putting it in place
# ---------------------------------------------------------------------------
function Read-UpdateZip([byte[]]$Zip, [string]$Version) {
    # Path -> content. Everything in the list must be there and fit, and nothing else.
    Add-Type -AssemblyName System.IO.Compression
    $files = @{}
    $z = New-Object IO.Compression.ZipArchive((New-Object IO.MemoryStream(,$Zip)), [IO.Compression.ZipArchiveMode]::Read)
    try {
        foreach ($e in $z.Entries) {
            $n = $e.FullName -replace '\\', '/'; if ($n.EndsWith('/')) { continue }
            if ($n -notlike 'RMM-Toolkit/*' -or $files.ContainsKey($n.Substring(12))) { throw "The download has a file that doesn't belong there: $n" }
            $m = New-Object IO.MemoryStream; $s = $e.Open(); try { $s.CopyTo($m) } finally { $s.Dispose() }
            $files[$n.Substring(12)] = $m.ToArray()
        }
    } finally { $z.Dispose() }
    if (-not $files.ContainsKey($script:ListFile)) { throw "Version $Version can't be installed this way. Download it from $($script:Releases) and copy it over this folder." }
    $l = ConvertFrom-FileList ([Text.Encoding]::UTF8.GetString($files[$script:ListFile]))
    if ($l.Version -ne $Version) { throw "The download says it is version $($l.Version), not $Version." }
    foreach ($p in $l.Files.Keys) { if (-not $files.ContainsKey($p) -or (Get-Sha256 $files[$p]) -ne $l.Files[$p]) { throw "The download is damaged: $p" } }
    foreach ($p in $files.Keys) { if ($p -ne $script:ListFile -and -not $l.Files.ContainsKey($p)) { throw "The download has a file that doesn't belong there: $p" } }
    return $files
}
function Move-Patiently([string]$From, [string]$To) {
    # In one step: whenever this is cut off, the old file is there or the new one, never half of one. A virus scanner may be looking at it right now.
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $To))
    for ($i = 1; ; $i++) {
        try {
            if ([IO.File]::Exists($To)) { [IO.File]::SetAttributes($To, 'Normal') }
            if ($PSVersionTable.PSVersion.Major -ge 6) { [IO.File]::Move($From, $To, $true); return }
            # .NET of Windows PowerShell can't replace that way
            if (-not ('Rmmtk.Move' -as [type])) { Add-Type -Namespace Rmmtk -Name Move -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern bool MoveFileEx(string from, string to, int how);' }
            if ([Rmmtk.Move]::MoveFileEx($From, $To, 9)) { return }      # 1 = replace, 8 = wait until it is on the disk
            throw (New-Object ComponentModel.Win32Exception ([Runtime.InteropServices.Marshal]::GetLastWin32Error()), "$To can't be replaced")
        } catch { if ($i -ge 20) { throw }; Start-Sleep -Milliseconds 250 }
    }
}
function Install-ToolkitUpdate {
    <#
        Replaces the toolkit in $Root. Until everything is written to the same disk and
        read back, nothing of the old version changes. Returns one line per file of yours
        that was kept.
    #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][byte[]]$Zip, [Parameter(Mandatory)][string]$Sha256, [Parameter(Mandatory)][string]$Version)
    $old = Get-FileList $Root
    if (-not $old) { throw "This is a copy of the source, not a download. Get the new version from $($script:Releases)." }
    if ([version]$Version -le [version]$old.Version) { throw "Version $Version is not newer than this one ($($old.Version))." }
    if ((Get-Sha256 $Zip) -ne $Sha256) { throw 'The download is damaged: its checksum is wrong. Try again.' }
    $files = Read-UpdateZip $Zip $Version
    $mine = @(Test-ToolkitFiles $Root | Where-Object { $_.Yours } | ForEach-Object { $_.Path })
    $part = Join-Path $Root $script:Part; $ready = Join-Path $Root $script:Ready
    try {
        foreach ($d in $part, $ready) { if ([IO.Directory]::Exists($d)) { [IO.Directory]::Delete($d, $true) } }
        foreach ($p in $files.Keys) {
            if ($p -eq 'config/company.json' -and $mine -contains $p) { "Kept: your $p"; continue }      # only details for the letter, nothing that gets old
            $f = Join-Path $part $p; [void][IO.Directory]::CreateDirectory((Split-Path -Parent $f)); [IO.File]::WriteAllBytes($f, $files[$p])
        }
        foreach ($f in [IO.Directory]::GetFiles($part, '*', 'AllDirectories')) {
            if ((Get-FileSha256 $f) -ne (Get-Sha256 $files[$f.Substring($part.Length + 1).Replace('\', '/')])) { throw "What was written can't be read back: $f. Is the stick full or worn out?" }
        }
        foreach ($p in ($mine | Where-Object { $_ -ne 'config/company.json' })) {
            $to = $p -replace '\.json$', ".before-$Version.json"; [IO.File]::Copy((Join-Path $Root $p), (Join-Path $Root $to), $true)
            "You had changed $p. The new version has its own; yours is saved as $to. Copy over what you still need"
        }
        [IO.Directory]::Move($part, $ready)
    } catch { if ([IO.Directory]::Exists($part)) { try { [IO.Directory]::Delete($part, $true) } catch { } }; throw }
    Complete-ToolkitUpdate -Root $Root
}
function Test-UnfinishedUpdate([string]$Root) { [IO.File]::Exists((Join-Path (Join-Path $Root $script:Ready) $script:ListFile)) }
function Complete-ToolkitUpdate([Parameter(Mandatory)][string]$Root) {
    # Can be cut off anywhere and done again: what is still in the folder of the update is what is missing. The list goes last.
    $ready = Join-Path $Root $script:Ready
    $new = Get-FileList $ready; $old = Get-FileList $Root
    foreach ($f in [IO.Directory]::GetFiles($ready, '*', 'AllDirectories')) {
        $p = $f.Substring($ready.Length + 1); if ($p -ne $script:ListFile) { Move-Patiently $f (Join-Path $Root $p) }
    }
    if ($old) {
        foreach ($p in $old.Files.Keys) {      # no longer part of the toolkit; if you changed it, it stays
            $f = Join-Path $Root $p
            if (-not $new.Files.ContainsKey($p) -and [IO.File]::Exists($f) -and (Get-FileSha256 $f) -eq $old.Files[$p]) { [IO.File]::Delete($f) }
        }
    }
    Move-Patiently (Join-Path $ready $script:ListFile) (Join-Path $Root $script:ListFile)
    [IO.Directory]::Delete($ready, $true)
}
function Get-WhatsNew([string]$Root, [string]$Since) {
    # The headlines of CHANGELOG.md for every version after $Since
    $take = $false
    foreach ($x in [IO.File]::ReadAllLines((Join-Path $Root 'CHANGELOG.md'))) {
        if ($x -match '^## (\d+\.\d+\.\d+)') { $take = [version]$Matches[1] -gt [version]$Since }
        elseif ($take -and $x -match '^- (?:\*\*(.+?)\.?\*\*|([^.]+))') { if ($Matches[1]) { $Matches[1] } else { $Matches[2] } }
    }
}

Export-ModuleMember -Function *
