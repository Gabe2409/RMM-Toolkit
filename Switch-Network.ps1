#Requires -Version 5.1
<#
.SYNOPSIS
    Takes this PC off the internet, or puts it back.

.DESCRIPTION
    -Off uses the Wi-Fi switch of Windows where there is one, and switches off the
    adapters that are still connected. What it switched off is written down in the
    results folder, and -On puts exactly that back. Works after a restart, too.

.EXAMPLE
    .\Switch-Network.ps1 -Off
    .\Switch-Network.ps1 -On

.NOTES
    Exit code: 0 = done, 1 = something is still online, or could not be switched on again,
    10 = not administrator, 16 = this PC is used through Remote Desktop, which would be cut off.
#>
[CmdletBinding(DefaultParameterSetName = 'Off')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Off')][switch]$Off,
    [Parameter(Mandatory, ParameterSetName = 'On')][switch]$On,
    [string]$OutputRoot = 'C:\Users\Public\RMM-Triage',
    [string]$ProgressFile = ''
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'lib\RMMToolkit.OneClick.psm1') -Force -DisableNameChecking
function Write-Line([string]$Text, [string]$Level = 'INFO') {
    Write-Host "[$Level] $Text"
    if ($ProgressFile) { [IO.File]::AppendAllText($ProgressFile, "L|$Level|$($Text -replace '\s+', ' ')`r`n") }
}
if ($ProgressFile) { [IO.File]::AppendAllText($ProgressFile, "P|30|$(if ($Off) { 'Switching the network off' } else { 'Switching the network on' })`r`n") }
if (-not (Test-IsAdmin)) { Write-Line 'Needs administrator rights.' 'ERROR'; exit 10 }
try {
    if ($Off) {
        Add-Type -AssemblyName System.Windows.Forms
        if ([Windows.Forms.SystemInformation]::TerminalServerSession) { Write-Line 'You use this PC through Remote Desktop. Taking it offline would cut you off.' 'ERROR'; exit 16 }
        $still = @(Disable-Internet -OutputRoot $OutputRoot -Say { param($t) Write-Line $t })
        if ($still) { Write-Line "Still online through: $($still -join ', '). Pull the cable, or switch it off by hand." 'WARN'; exit 1 }
        Write-Line 'This PC is offline.' 'OK'
    } else {
        $still = @(Enable-Internet -OutputRoot $OutputRoot -Say { param($t) Write-Line $t })
        if ($still) { Write-Line "Could not switch on: $($still -join ', '). Do it in Windows' network settings." 'ERROR'; exit 1 }
        Write-Line 'The network is switched on again.' 'OK'
    }
    exit 0
} catch { Write-Line $_.Exception.Message 'ERROR'; exit 1 }
