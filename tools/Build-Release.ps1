#Requires -Version 5.1
<#
.SYNOPSIS
    Builds RMM-Toolkit-<version>.zip: what a technician puts on a USB stick, without
    tests and development files, and a .sha256 file next to it.
.DESCRIPTION
    Used by GitHub when a version is published and in every test run. The version
    is the one in Get-ToolkitVersion. -Tag makes sure that a tag such as v2.1.0 fits it.
#>
param([string]$OutputFolder = (Join-Path $PSScriptRoot '..\release'), [string]$Tag = '')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if ((Get-Content -Raw (Join-Path $root 'lib\RMMToolkit.Common.psm1')) -notmatch "function Get-ToolkitVersion { '(\d+\.\d+\.\d+)' }") { throw 'no version in RMMToolkit.Common.psm1' }
$version = $Matches[1]
if ($Tag -and $Tag -ne "v$version") { throw "the tag is $Tag, but the toolkit says $version" }
$text = Get-Content -Raw -Encoding UTF8 (Join-Path $root 'CHANGELOG.md')
if ($text -notmatch "(?ms)^## $([regex]::Escape($version))[^\n]*\n(.+?)(?=^## |\z)") { throw "CHANGELOG.md says nothing about $version" }
$notes = $Matches[1].Trim()

$work = Join-Path ([IO.Path]::GetTempPath()) "rmmtk-build-$([guid]::NewGuid().ToString('N'))"
$dir = Join-Path $work 'RMM-Toolkit'
try {
    New-Item -ItemType Directory $dir -Force | Out-Null
    foreach ($x in 'Launch.bat', 'Toolkit-GUI.ps1', 'RMM-Triage.ps1', 'RMM-Cleanup.ps1', 'RMM-Fix.ps1', 'Second-Opinion.ps1', 'Switch-Network.ps1', 'Update-Toolkit.ps1', 'ScreenConnect-Cleanup.ps1', 'Get-InstalledPrograms.ps1', 'README.md', 'CHANGELOG.md', 'NOTICE', 'lib', 'ui', 'config', 'licenses', 'docs') {
        Copy-Item -LiteralPath (Join-Path $root $x) -Destination $dir -Recurse
    }
    # Somebody's own settings are never part of the download: copied over an older version it must not replace theirs
    Remove-Item (Join-Path $dir 'config\my-settings.json') -ErrorAction SilentlyContinue
    # Windows line endings, wherever this runs: cmd.exe misreads a batch file without them
    foreach ($f in (Get-ChildItem $dir -Recurse -File | Where-Object { $_.Extension -in '.bat', '.ps1', '.psm1' })) {
        [IO.File]::WriteAllText($f.FullName, ([IO.File]::ReadAllText($f.FullName) -replace '\r?\n', "`r`n"), (New-Object Text.UTF8Encoding($false)))
    }
    # Every file with its checksum: shows damage, and an update knows by it what is the toolkit's and what is yours
    $list = Get-ChildItem $dir -Recurse -File | ForEach-Object { '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), ($_.FullName.Substring($dir.Length + 1) -replace '\\', '/') }
    [IO.File]::WriteAllText((Join-Path $dir 'checksums.txt'), "# RMM Toolkit $version, $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd'))`n$(($list | Sort-Object { $_.Substring(66) }) -join "`n")`n")
    New-Item -ItemType Directory $OutputFolder -Force | Out-Null
    $zip = Join-Path (Resolve-Path $OutputFolder).ProviderPath "RMM-Toolkit-$version.zip"
    Remove-Item -LiteralPath $zip -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($work, $zip)
    $sha = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$zip.sha256", "$sha  RMM-Toolkit-$version.zip`n")
    [IO.File]::WriteAllText((Join-Path (Split-Path $zip) 'notes.md'), "$notes`n`nUnpack **RMM-Toolkit-$version.zip** onto a USB stick and start ``Launch.bat``.`n`nSHA256: ``$sha```n")
    Write-Host "$zip`n$sha"
} finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
