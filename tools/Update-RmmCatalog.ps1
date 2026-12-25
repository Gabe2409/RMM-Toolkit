#Requires -Version 5.1
<#
.SYNOPSIS
    Rebuilds config\lolrmm-catalog.json from the open-source LOLRMM project
    (https://lolrmm.io, Apache-2.0). Run it on YOUR PC, not on a customer's.

.DESCRIPTION
    LOLRMM lists 350+ remote-access tools seen in the wild. The toolkit knows
    the common ones in depth (config\rmm-signatures.json); this catalog only
    adds names for the long tail so nothing goes unnoticed. Catalog hits are
    reported, never removed by the toolkit.

    Left out on purpose, because they caused false alarms:
      - tools already covered by rmm-signatures.json
      - clients that don't let anyone into this PC (PuTTY, WinSCP, mstsc...)
      - program names too generic to identify anything (agent.exe, setup.exe...)

.PARAMETER Source
    URL or path of LOLRMM's rmm_tools.json.

.EXAMPLE
    .\tools\Update-RmmCatalog.ps1
#>
[CmdletBinding()]
param(
    [string]$Source = 'https://lolrmm.io/api/rmm_tools.json',
    [string]$OutFile = (Join-Path $PSScriptRoot '..\config\lolrmm-catalog.json')
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\lib\RMMToolkit.Common.psm1') -Force -DisableNameChecking

# Not remote access INTO this PC: SSH/RDP/VNC viewers, file sync, screen readers, monitoring that can't control
$notRemoteAccess = '^(Access Remote PC|Adobe Connect|Apple Remote Desktop|Auvik|Basecamp|Bitvise SSH Client|Chicken|Chrome SSH|ConnectWise$|DeskNets|Devolutions|DragonDisk|Duet Display|Duplicati|ExtraPuTTY|Faronics Deep Freeze|Free Ping Tool|Free Tools Launcher|FreeRDP|Freshservice|GLPI|Guacamole|iDrive|Insync|JollysFastVNC|KiTTY|Koofr|MEGAsync|Mocha VNC|MobaXterm|Mouse Without Borders|mRemote|mstsc|MultCloud|Ninite|NordLocker|NVDA|OCS inventory|Onionshare|PSEXEC|PuTTY|Quick Assist|QQ IM|RDCMan|Rapid7|RdClient|RDPView|RdViewer|Remmina|Remote Desktop (Manager|Plus)|Royal |S3 Browser|SecureCRT|SmarTTY|SmartFTP|SmartCode|Solar-PuTTY|SuperPuTTY|Syncthing|Synergy|SysAid|Terminals|Teleport Connect|VNC$|WebEx|WinSCP|Xshell|Yandex|Zabbix|ZOC)'
# Names that belong to Windows or to half the software out there
$generic = '^(agent|client|connect|install|installer|launcher|server|service|setup|update|updater|upload|uninstall|goto|rmm|remote|host|viewer|support|supporttool|helper|manager|monitor|tray|sysdiag|installshield setup|nvda|ssh|sshd|plink|mstsc|osqueryi|winpty-agent|agentsetup-|agent-|agent-windows-amd64|agent-installer-any|agent_setup_5|agent(32|64|u)|manuallauncher|accessserver|remote desktop|online backup|monitoringagent|installcore|notificationhelper|usernotificationhelper|modulesupgrademgr|stahelper|update-shim|dashboard-windows-amd64|winpty-agent64|clboot32|httpget|httppush|recycler|closeapp|cpuchk|nuke32|selfupdater|regapps|prep64|vecwait|pidupdater|serverproxyservice|serviceproxylocalsys|dwm|svchost|rundll32|explorer|conhost|dllhost|taskhostw|msiexec|cmd|powershell|wscript|cscript|mshta|quickassist|.{1,4})$'

$raw = if ($Source -match '^https?://') { (Invoke-WebRequest -Uri $Source -UseBasicParsing).Content } else { Get-Content -Raw -LiteralPath $Source -Encoding UTF8 }
$tools = $raw | ConvertFrom-Json
$index = New-SignatureIndex (Get-Content -Raw (Join-Path $PSScriptRoot '..\config\rmm-signatures.json') | ConvertFrom-Json)
$val = { param($o, $n) if ($o -and $o.PSObject.Properties[$n]) { $o.$n } }

# Product names that are also everyday words
$commonWord = '^(Beacon|Borealis|Centurion|Monitic|Overlord|Roster|Sorillus|Weezo|Netmaster|IT Agent|VIZOR|CentraStage|Absolute|Acronis Cyber Protect|Barracuda|BeyondTrust|Fortra|RealVNC|RunSmart|Netreo)$'
$seen = @{}
$out = foreach ($t in ($tools | Sort-Object Name)) {
    if ($t.Name -match $notRemoteAccess) { continue }
    $details = & $val $t 'Details'; $art = & $val $t 'Artifacts'
    $paths = @(& $val $details 'InstallationPaths' | Where-Object { $_ } | ForEach-Object { ([string]$_) -replace '/', '\' -replace '\\\\', '\' })
    $files = @($paths | ForEach-Object { ($_ -split '\\')[-1] }) + @(& $val $details 'PEMetadata' | ForEach-Object { & $val $_ 'Filename' })
    $files = @($files | Where-Object { $_ -match '^[\w .*()+-]+\.exe$' } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)

    # Already known in depth? Then the detailed signature is the better source.
    $known = Find-RmmVendor -Signatures $index -Text @($t.Name) -Field names
    if (-not $known) { $known = $files | ForEach-Object { Find-RmmVendor -Signatures $index -Text @($_) -Field processes } | Select-Object -First 1 }
    if ($known) { continue }

    $files = @($files | Where-Object { ($_ -replace '\.exe$', '' -replace '[*]', '') -notmatch $generic })
    $services = @(& $val $art 'EventLog' | ForEach-Object { & $val $_ 'ServiceName' } | Where-Object { $_ -and $_ -notmatch '[*<]' -and $_.Length -ge 5 } | Select-Object -Unique)
    # "Pandora RC (eHorus)" and "Netop (Impero)" style names: only the part an installed-programs list would show
    $display = @(($t.Name -replace '\s*\(.*\)\s*$', '').Trim() | Where-Object { $_.Length -ge 6 -and $_ -notmatch $commonWord })
    if (-not $files -and -not $services -and -not $display) { continue }
    $id = ($display + $t.Name)[0]
    if ($seen.ContainsKey($id)) {   # LOLRMM lists some tools twice
        $o = $seen[$id]; $o.programs = @($o.programs + $files | Select-Object -Unique); $o.services = @($o.services + $services | Select-Object -Unique); continue
    }
    $seen[$id] = [pscustomobject][ordered]@{ name = $t.Name; names = $display; programs = $files; services = $services }
    $seen[$id]
}
$doc = [pscustomobject][ordered]@{
    _comment = 'Generated by tools\Update-RmmCatalog.ps1 from LOLRMM (https://lolrmm.io, Apache-2.0, see NOTICE). Report-only names for less common tools. Do not edit; add your own tools to rmm-signatures.json.'
    version  = (Get-Date -Format 'yyyy.MM.dd')
    tools    = @($out)
}
# One tool per line: small file, readable diffs
$lines = @($doc.tools | ForEach-Object { '    ' + ($_ | ConvertTo-Json -Compress -Depth 3) }) -join ",`n"
$text = "{`n  `"_comment`": $($doc._comment | ConvertTo-Json),`n  `"version`": `"$($doc.version)`",`n  `"tools`": [`n$lines`n  ]`n}`n"
[IO.File]::WriteAllText([IO.Path]::GetFullPath($OutFile), $text, (New-Object Text.UTF8Encoding $false))
Write-Host "$(@($out).Count) tools written to $OutFile"
