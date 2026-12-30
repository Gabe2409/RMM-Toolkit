#Requires -Version 5.1
<#
.SYNOPSIS
    Fetches the lists of other projects again (less common remote tools from LOLRMM, dangerous
    drivers from LOLDrivers, bad browser extensions from chrome-mal-ids) and, if anything is new, makes the next version out of it.

.DESCRIPTION
    GitHub runs it once a week (.github\workflows\lists.yml), tests the result and asks
    for your approval. Raises the last number of the version and adds a section to
    CHANGELOG.md. A list that suddenly is much shorter, longer or different is refused: then something
    is wrong at the source, and somebody has to look at it.

    Writes the names of what is new to -NotesFile. Without anything new that file is not written.
#>
[CmdletBinding()]
param(
    [string]$RmmSource = 'https://lolrmm.io/api/rmm_tools.json',
    [Parameter(Mandatory)][string]$DriverSource,       # made by loldrivers-json.py
    [string]$ExtensionSource = 'https://raw.githubusercontent.com/The-Privacy-Commons-Institute/chrome-mal-ids/HEAD/data/current-list-meta.csv',
    [string]$Root = (Split-Path -Parent $PSScriptRoot),
    [string]$NotesFile = ''
)
$ErrorActionPreference = 'Stop'
$config = Join-Path $Root 'config'
$tmp = Join-Path ([IO.Path]::GetTempPath()) "rmmtk-lists-$([guid]::NewGuid().ToString('N'))"; New-Item -ItemType Directory $tmp | Out-Null
$utf8 = New-Object Text.UTF8Encoding $false
# From outside: only what a name needs, so nothing of it is a link or a command wherever it is shown
$clean = { param($t) $t = ("$t" -replace '[^\w .()+-]', ' ' -replace '\s+', ' ').Trim(); if ($t.Length -gt 60) { $t.Substring(0, 60).Trim() } else { $t } }
function Read-Tools([string]$File) { $h = @{}; foreach ($t in ([IO.File]::ReadAllText($File) | ConvertFrom-Json).tools) { $h[[string]$t.name] = $t | ConvertTo-Json -Compress -Depth 3 }; $h }
function Read-Drivers([string]$File) { $h = @{}; foreach ($l in [IO.File]::ReadAllLines($File)) { if ($l -and $l[0] -ne '#') { $f = $l -split "`t"; foreach ($x in $f[4] -split ' ') { $h[$x] = $f[0..3] -join "`t" } } }; $h }      # by fingerprint: names get corrected now and then
function Read-Extensions([string]$File) { $h = @{}; foreach ($l in [IO.File]::ReadAllLines($File)) { if ($l -and $l[0] -ne '#') { $id, $kind = $l -split "`t"; $h[$id] = "$kind" } }; $h }
function Compare-List([string]$What, [hashtable]$Old, [hashtable]$New) {
    if ($New.Count -lt $Old.Count * 0.8 -or $New.Count -gt $Old.Count * 1.5 + 20) { throw "${What}: $($New.Count) entries instead of $($Old.Count). That can't be right; look at the source before you use it." }
    $d = [pscustomobject]@{ Added = @($New.Keys | Where-Object { -not $Old.ContainsKey($_) } | Sort-Object); Changed = @($New.Keys | Where-Object { $Old.ContainsKey($_) -and $Old[$_] -cne $New[$_] }).Count; Gone = @($Old.Keys | Where-Object { -not $New.ContainsKey($_) }).Count }
    # Happened in 2026: the source suddenly came without names and makers
    if ($d.Changed -gt $Old.Count * 0.3) { throw "${What}: $($d.Changed) of $($Old.Count) entries have changed. The source probably looks different now; check it before you use it." }
    $d
}
$tell = { param($d, $one, $many) $p = @(); if ($d.Added.Count) { $p += "$($d.Added.Count) new" }; if ($d.Changed) { $p += "$($d.Changed) with corrected details" }; if ($d.Gone) { $p += "$($d.Gone) dropped" }; "$(if ($p.Count -eq 1 -and $p[0] -like '1 *') { $one } else { $many }): $($p -join ', ')" }

try {
    & (Join-Path $PSScriptRoot 'Update-RmmCatalog.ps1') -Source $RmmSource -OutFile "$tmp/lolrmm-catalog.json"
    & (Join-Path $PSScriptRoot 'Update-DriverList.ps1') -Source $DriverSource -OutFile "$tmp/bad-drivers.txt"
    & (Join-Path $PSScriptRoot 'Update-ExtensionList.ps1') -Source $ExtensionSource -OutFile "$tmp/bad-extensions.txt"
    $tools = Compare-List 'Remote tools' (Read-Tools "$config/lolrmm-catalog.json") (Read-Tools "$tmp/lolrmm-catalog.json")
    $drivers = Compare-List 'Drivers' (Read-Drivers "$config/bad-drivers.txt") (Read-Drivers "$tmp/bad-drivers.txt")
    $ext = Compare-List 'Extensions' (Read-Extensions "$config/bad-extensions.txt") (Read-Extensions "$tmp/bad-extensions.txt")
    $notes = @(
        if ($tools.Added.Count + $tools.Changed + $tools.Gone) {
            Copy-Item "$tmp/lolrmm-catalog.json" $config -Force
            "- **$(& $tell $tools 'Less common remote tool' 'Less common remote tools')** (LOLRMM)$(if ($tools.Added.Count) { ": $(@($tools.Added | Select-Object -First 15 | ForEach-Object { & $clean $_ }) -join ', ')$(if ($tools.Added.Count -gt 15) { ' and more' })" })"
        }
        if ($drivers.Added.Count + $drivers.Changed + $drivers.Gone) {
            Copy-Item "$tmp/bad-drivers.txt" $config -Force
            "- **$(& $tell $drivers 'Fingerprint of dangerous drivers' 'Fingerprints of dangerous drivers')** (LOLDrivers)"
        }
        if ($ext.Added.Count + $ext.Changed + $ext.Gone) {
            Copy-Item "$tmp/bad-extensions.txt" $config -Force
            "- **$(& $tell $ext 'Bad browser extension' 'Bad browser extensions')** (chrome-mal-ids)"
        }
    )
    if (-not $notes) { Write-Host 'Nothing new.'; return }

    $f = Join-Path $Root 'lib/RMMToolkit.Common.psm1'; $text = [IO.File]::ReadAllText($f)
    if ($text -notmatch "function Get-ToolkitVersion \{ '(\d+)\.(\d+)\.(\d+)' \}") { throw 'no version in RMMToolkit.Common.psm1' }
    $old = "$($Matches[1]).$($Matches[2]).$($Matches[3])"; $new = "$($Matches[1]).$($Matches[2]).$([int]$Matches[3] + 1)"
    [IO.File]::WriteAllText($f, $text.Replace("function Get-ToolkitVersion { '$old' }", "function Get-ToolkitVersion { '$new' }"), $utf8)
    $f = Join-Path $Root 'CHANGELOG.md'; $text = [IO.File]::ReadAllText($f)
    if ($text.IndexOf("## $old") -lt 0) { throw "CHANGELOG.md says nothing about $old" }
    [IO.File]::WriteAllText($f, $text.Insert($text.IndexOf("## $old"), "## $new`n`nNew lists, nothing else.`n`n$($notes -join "`n")`n`n"), $utf8)
    if ($NotesFile) { [IO.File]::WriteAllText($NotesFile, "$new`n$($notes -join "`n")`n", $utf8) }
    Write-Host "Version ${new}:`n$($notes -join "`n")"
} finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
