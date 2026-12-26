#Requires -Version 5.1
<#
.SYNOPSIS
    Looks for a newer version of the toolkit on GitHub and installs it.

.DESCRIPTION
    Without -Install it only says whether there is one. With it, the new version is
    downloaded, checked against its checksum and put over this one. Your settings
    (config\my-settings.json) and everything else in the folder that is not part of
    the toolkit stay. Do this on your own PC, not on one that you are cleaning.

.PARAMETER Install
    Install it if there is one.

.PARAMETER Source
    Where to look. For tests.

.EXAMPLE
    .\Update-Toolkit.ps1
    .\Update-Toolkit.ps1 -Install

.NOTES
    Exit code: 0 = this is the newest version, or it is now; 2 = there is a newer one; 1 = it did not work, nothing was changed.
#>
[CmdletBinding()]
param(
    [switch]$Install,
    [string]$Source = '',
    [string]$OutputRoot = '',       # the window passes it to every script
    [string]$ProgressFile = ''
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'lib\RMMToolkit.Update.psm1') -Force -DisableNameChecking
if (-not $Source) { $Source = Get-ReleasePage }
function Write-Line([string]$Text, [string]$Level = 'INFO') {
    Write-Host "[$Level] $Text"
    if ($ProgressFile) { [IO.File]::AppendAllText($ProgressFile, "L|$Level|$($Text -replace '\s+', ' ')`r`n") }
}
function Write-Percent([int]$Percent, [string]$Text) { if ($ProgressFile) { [IO.File]::AppendAllText($ProgressFile, "P|$Percent|$Text`r`n") } }

try {
    if (Test-UnfinishedUpdate $PSScriptRoot) { Complete-ToolkitUpdate -Root $PSScriptRoot; Write-Line 'An update that was cut off is finished.' }
    $here = Get-FileList $PSScriptRoot
    if (-not $here) { throw "This is a copy of the source, not a download, so it can't update itself. The newest version is at $Source" }
    Write-Percent 5 'Asking GitHub'
    $new = Get-LatestVersion -Source $Source
    if ([version]$new -le [version]$here.Version) { Write-Line "This is the newest version: $($here.Version)."; exit 0 }
    if (-not $Install) { Write-Line "Version $new is out, this is $($here.Version). To install it: .\Update-Toolkit.ps1 -Install"; exit 2 }
    Write-Percent 20 "Downloading version $new"
    $name = "$Source/download/v$new/RMM-Toolkit-$new.zip"
    $sum = [Text.Encoding]::ASCII.GetString((Get-Download "$name.sha256"))
    if ($sum -notmatch '^([0-9a-f]{64})\s') { throw 'The checksum of the new version is missing.' }
    $sum = $Matches[1]; $zip = Get-Download $name
    Write-Percent 60 'Checking it and putting it in place'
    foreach ($x in @(Install-ToolkitUpdate -Root $PSScriptRoot -Zip $zip -Sha256 $sum -Version $new)) { Write-Line $x 'WARN' }
    Write-Percent 100 'Done'
    Write-Line "Version $new is installed (it was $($here.Version))." 'OK'
    exit 0
} catch {
    $why = $_.Exception; while ($why.InnerException) { $why = $why.InnerException }
    $rest = if (Test-UnfinishedUpdate $PSScriptRoot) { 'The new version is complete, but not all of it is in place yet: open the toolkit again, it finishes that first.' } else { 'Nothing was changed.' }
    Write-Line "$($why.Message) $rest" 'ERROR'
    exit 1
}
