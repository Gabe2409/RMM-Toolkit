#Requires -Version 5.1
<#
    RMMToolkit.Removal.psm1
    -----------------------
    The only module that changes the system. Used by ScreenConnect-Cleanup.ps1
    and RMM-Cleanup.ps1. Every function:
      - does nothing but log "WHATIF" in a dry run
      - asks first, unless -Force was given
      - records what it did for actions.csv
    Needs RMMToolkit.Common.psm1 to be imported first.
#>

Set-StrictMode -Version 2.0

$script:DryRun = $true          # safe until Initialize-Removal says otherwise
$script:ApproveAll = $false
$script:Evidence = ''
$script:Actions = New-Object System.Collections.Generic.List[object]
$script:RegCount = 0

function Initialize-Removal {
    param([bool]$DryRun, [bool]$Force, [Parameter(Mandatory)][string]$EvidenceFolder)
    $script:DryRun = $DryRun; $script:ApproveAll = $Force; $script:Evidence = $EvidenceFolder
    $script:Actions = New-Object System.Collections.Generic.List[object]; $script:RegCount = 0
    New-Item -ItemType Directory -Path $EvidenceFolder -Force | Out-Null
}

function Approve-Step([string]$Target, [string]$Operation) {
    if ($script:DryRun) { Write-TriageLog "WHATIF: would $Operation -> $Target" -Level ACTION; Add-Action 'Preview' $Target $Operation -Quiet; return $false }
    if ($script:ApproveAll) { return $true }
    $a = Read-Host "$Operation -> $Target  [y]es / [n]o / [a]ll"
    if ($a -match '^a') { $script:ApproveAll = $true; return $true }
    return ($a -match '^y')
}

function Add-Action([string]$Step, [string]$Target, [string]$Result, [switch]$Quiet) {
    $script:Actions.Add([pscustomobject]@{ Time = Get-Date; Step = $Step; Target = $Target; Result = $Result })
    if ($Quiet) { return }
    $lvl = if ($Result -match 'FAIL|ERROR') { 'ERROR' } elseif ($Result -match '^(OK|Removed|Stopped|Disabled|Uninstalled|Moved)') { 'ACTION' } else { 'INFO' }
    Write-TriageLog "$Step | $Target | $Result" -Level $lvl
}

function Get-RemovalActions { $script:Actions.ToArray() }

# ---------------------------------------------------------------------------
# Evidence (also written in a dry run)
# ---------------------------------------------------------------------------

function Save-RegistryEvidence {
    # reg.exe export of each key; returns the file written for the last one, '' if it failed
    param([string[]]$Keys)
    $file = ''
    foreach ($r in ($Keys | Where-Object { $_ } | Select-Object -Unique)) {
        $r = $r -replace '^HKEY_LOCAL_MACHINE', 'HKLM' -replace '^HKEY_USERS', 'HKU' -replace '^HKEY_CURRENT_USER', 'HKCU'
        $script:RegCount++
        $file = Join-Path $script:Evidence ('reg-{0:00}-{1}.reg' -f $script:RegCount, (($r -split '\\')[-1] -replace '[^\w\-\(\)]', '_'))
        & "$env:SystemRoot\System32\reg.exe" export "$r" "$file" /y *> $null
        $ok = $LASTEXITCODE -eq 0
        if (-not $ok) { $file = '' }
        Add-Action 'Evidence' "reg export $r" $(if ($ok) { 'OK' } else { 'skipped (no such key)' })
    }
    return $file
}

function Save-FolderEvidence {
    # Hash and signer of every file, copies of settings and logs, and (size-limited) a zip of the folders
    param([string[]]$Folders, [switch]$SkipArchive, [long]$MaxZipBytes = 300MB)
    $rows = New-Object System.Collections.Generic.List[object]; $size = 0; $n = 0
    $keep = Join-Path $script:Evidence 'settings-and-logs'
    foreach ($f in ($Folders | Where-Object { $_ })) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        foreach ($i in (Get-ChildItem -LiteralPath $f -Recurse -File -Force -ErrorAction SilentlyContinue)) {
            $size += $i.Length
            $id = if ($i.Extension -in '.exe', '.dll', '.msi', '.sys') { Get-FileIdentity $i.FullName }
            $rows.Add([pscustomobject]@{ Path = $i.FullName; Size = $i.Length; Created = $i.CreationTime; Modified = $i.LastWriteTime; SHA256 = Get-FileHashSafe $i.FullName; Signer = $(if ($id) { $id.Signer }); Product = $(if ($id) { $id.Product }) })
            if ($i.Extension -in '.config', '.xml', '.log', '.txt', '.json', '.toml', '.conf', '.ini', '.msh', '.trace' -and $i.Length -lt 5MB) {
                New-Item -ItemType Directory -Path $keep -Force | Out-Null
                Copy-Item -LiteralPath $i.FullName -Destination (Join-Path $keep ('{0:000}_{1}' -f ++$n, $i.Name)) -ErrorAction SilentlyContinue
            }
        }
    }
    $rows | Export-Csv (Join-Path $script:Evidence 'file-hashes.csv') -NoTypeInformation -Encoding UTF8
    Add-Action 'Evidence' 'file hashes, settings and logs' "OK ($($rows.Count) files)"
    if ($SkipArchive -or -not $rows.Count) { return }
    if ($size -gt $MaxZipBytes) { Add-Action 'Evidence' 'program folders zipped' "skipped ($([math]::Round($size / 1MB)) MB is over the limit; hashes are recorded)"; return }
    if ($script:DryRun) { return }     # nothing is deleted in a dry run, so there's nothing to rescue yet
    try {
        $zip = Join-Path $script:Evidence 'program-folders.zip'
        Compress-Archive -Path @($Folders | Where-Object { $_ -and (Test-Path -LiteralPath $_) }) -DestinationPath $zip -CompressionLevel Fastest -Force -ErrorAction Stop
        Add-Action 'Evidence' 'program folders zipped' "OK ($([math]::Round((Get-Item $zip).Length / 1MB, 1)) MB)"
    } catch { Add-Action 'Evidence' 'program folders zipped' "skipped ($($_.Exception.Message)); hashes are recorded" }
}

# ---------------------------------------------------------------------------
# Stop
# ---------------------------------------------------------------------------

function Stop-ToolService {
    # Disabled first, so the service's own recovery settings can't bring it back
    param([Parameter(Mandatory)][string]$Name)
    if (-not (Approve-Step $Name 'Disable and stop service')) { return }
    try { Set-Service -Name $Name -StartupType Disabled -ErrorAction Stop; Add-Action 'Stop' $Name 'Disabled' } catch { Add-Action 'Stop' $Name "disable FAILED: $($_.Exception.Message)" }
    try {
        $svc = Get-Service -Name $Name -ErrorAction Stop
        if ($svc.Status -ne 'Stopped') { $svc.Stop(); $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20)) }
        Add-Action 'Stop' $Name 'Stopped'
    } catch { Add-Action 'Stop' $Name "didn't stop by itself ($($_.Exception.Message)); its program is ended next" }
}

function Stop-ToolProcess {
    param([Parameter(Mandatory)][int]$Id, [string]$Name, [string]$Path)
    if ($Id -le 4 -or $Id -eq $PID) { return }
    if (-not (Approve-Step "$Name (PID $Id)" 'End process')) { return }
    try {
        $p = Get-Process -Id $Id -ErrorAction Stop
        if ($Path -and $p.Path -and $p.Path -ine $Path) { return }      # the number was reused by another program meanwhile
        Stop-Process -Id $Id -Force -ErrorAction Stop; [void]$p.WaitForExit(5000)
        Add-Action 'Stop' "$Name PID $Id" 'Stopped'
    } catch [Microsoft.PowerShell.Commands.ProcessCommandException] { Add-Action 'Stop' "$Name PID $Id" 'already ended' }
    catch { Add-Action 'Stop' "$Name PID $Id" "FAILED: $($_.Exception.Message)" }
}

# ---------------------------------------------------------------------------
# Uninstall
# ---------------------------------------------------------------------------

function Invoke-WithTimeout {
    # Exit code, or $null when it had to be ended after -Seconds
    param([string]$File, [string]$Arguments, [int]$Seconds = 180)
    $p = Start-Process -FilePath $File -ArgumentList $Arguments -PassThru -WindowStyle Hidden -ErrorAction Stop
    [void]$p.Handle   # keeps ExitCode readable (PowerShell 5.1)
    if ($p.WaitForExit($Seconds * 1000)) { return $p.ExitCode }
    & "$env:SystemRoot\System32\taskkill.exe" /PID $p.Id /T /F *> $null
    return $null
}

function Uninstall-MsiProduct {
    param([Parameter(Mandatory)][ValidatePattern('^\{[0-9A-Fa-f\-]{36}\}$')][string]$ProductCode, [string]$Name)
    if (-not (Approve-Step "$Name $ProductCode".Trim() 'uninstall with Windows Installer (quiet)')) { return }
    $log = Join-Path $script:Evidence "msiexec-uninstall-$($ProductCode -replace '[{}]', '').log"
    try { $code = Invoke-WithTimeout "$env:SystemRoot\System32\msiexec.exe" "/x $ProductCode /qn /norestart /l*v `"$log`"" 300 }
    catch { Add-Action 'Uninstall' "$Name $ProductCode" "FAILED: $($_.Exception.Message)"; return }
    $meaning = switch ($code) { 0 { 'Uninstalled' } 3010 { 'Uninstalled (reboot required)' } 1605 { 'not installed (already gone)' } 1618 { 'FAILED: another install is running' } $null { 'FAILED: no answer after 5 minutes' } default { "FAILED: exit $code" } }
    Add-Action 'Uninstall' "$Name $ProductCode".Trim() $meaning
}

function Get-UninstallPlan {
    <#
        Pure decision: how to run a tool's registered uninstaller silently.
        Method 'Msi' (ProductCode), 'Exe' (File, Arguments) or 'Manual' (Why).
        The registry entry can be edited by whoever installed the tool, so an
        .exe is only run when it sits in a protected folder; the caller also
        checks that it is signed by the tool's own maker.
    #>
    param([Parameter(Mandatory)]$Entry, [string]$SilentArgs)
    $s = [string]$Entry.UninstallString; $q = [string]$Entry.QuietUninstall
    if ($s -match 'msiexec(\.exe)?["\s].*?(\{[0-9A-Fa-f\-]{36}\})') { return [pscustomobject]@{ Method = 'Msi'; ProductCode = $Matches[2].ToUpper(); File = ''; Arguments = ''; Why = '' } }
    $manual = { param($w) [pscustomobject]@{ Method = 'Manual'; ProductCode = ''; File = ''; Arguments = ''; Why = $w } }
    if (-not $s -and -not $q) { return & $manual 'no uninstaller registered' }
    $from = if ($q) { $q } else { $s }
    $file = Get-CommandTargetPath $from
    if ($file -notmatch '^[A-Za-z]:\\.+\.exe$') { return & $manual "uninstaller isn't a program: $from" }
    if ($file -match '\\\.{1,2}\\') { return & $manual "uninstaller path isn't direct: $file" }
    if (-not (Test-StandardPath $file)) { return & $manual "uninstaller is in a folder anyone can change: $file" }
    $rest = $from.Substring($from.IndexOf($file, [StringComparison]::OrdinalIgnoreCase) + $file.Length).TrimStart('"').Trim()
    $silent = if ($Entry.KeyName -match '_is1$' -or $file -match '\\unins\d{3}\.exe$') { '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' } elseif ($q) { $rest } elseif ($SilentArgs) { $SilentArgs } else { '' }
    if (-not $silent) { return & $manual 'its uninstaller has no known silent switch' }
    [pscustomobject]@{ Method = 'Exe'; ProductCode = ''; File = $file; Arguments = $silent; Why = '' }
}

function Uninstall-ToolEntry {
    # Runs a tool's registered uninstaller. $true when it ran to the end.
    param([Parameter(Mandatory)]$Entry, [Parameter(Mandatory)]$Vendor, [Parameter(Mandatory)]$Index)
    $plan = Get-UninstallPlan -Entry $Entry -SilentArgs ([string](Get-Prop $Vendor 'uninstallArgs'))
    if ($plan.Method -eq 'Msi') { Uninstall-MsiProduct -ProductCode $plan.ProductCode -Name $Entry.DisplayName; return }
    if ($plan.Method -eq 'Exe') {
        $sig = Get-SignatureSummary $plan.File; $id = Get-FileIdentity $plan.File
        $own = $id -and (Get-ProgramVendor -Path $plan.File -Index $Index -Identity { param($p) Get-FileIdentity $p })
        if (-not $id) { $plan = [pscustomobject]@{ Method = 'Manual'; Why = "uninstaller is missing: $($plan.File)" } }
        elseif ($sig.Status -ne 'Valid') { $plan = [pscustomobject]@{ Method = 'Manual'; Why = "uninstaller has no valid signature ($($sig.Status))" } }
        elseif (-not $own -or $own.Vendor.key -ne $Vendor.key) { $plan = [pscustomobject]@{ Method = 'Manual'; Why = "uninstaller is signed by someone else: $($id.Signer)" } }
    }
    if ($plan.Method -eq 'Manual') { Add-Action 'Uninstall' $Entry.DisplayName "not run: $($plan.Why). Its service, files and startup entries are removed directly instead."; return }
    if (-not (Approve-Step "$($plan.File) $($plan.Arguments)" 'run its own uninstaller')) { return }
    try { $code = Invoke-WithTimeout $plan.File $plan.Arguments 180 } catch { Add-Action 'Uninstall' $Entry.DisplayName "FAILED: $($_.Exception.Message)"; return }
    Add-Action 'Uninstall' $Entry.DisplayName $(if ($null -eq $code) { 'FAILED: no answer after 3 minutes; continuing by hand' } elseif ($code -in 0, 3010, 1641) { "Uninstalled (exit $code)" } else { "ended with exit $code; continuing by hand" })
    Start-Sleep -Seconds 3   # NSIS and Inno finish in a second process
}

# ---------------------------------------------------------------------------
# Remove what is left
# ---------------------------------------------------------------------------

function Remove-ToolService {
    param([Parameter(Mandatory)][string]$Name)
    if (-not (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name")) { if (-not $script:DryRun) { Add-Action 'Service' $Name 'Removed (already gone after uninstall)' } }
    elseif (Approve-Step $Name 'Delete service') {
        $r = & "$env:SystemRoot\System32\sc.exe" delete "$Name" 2>&1
        Add-Action 'Service' $Name $(if ($LASTEXITCODE -in 0, 1072) { 'Removed' } else { "FAILED: $r" })   # 1072 = already marked for deletion
    }
    foreach ($m in 'Network', 'Minimal') {     # permission to run in Safe Mode
        $k = "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\$m\$Name"
        if (-not (Test-Path -LiteralPath $k)) { continue }
        if (Approve-Step "SafeBoot\$m\$Name" 'Remove Safe Mode start') {
            try { Remove-Item -LiteralPath $k -Recurse -Force -ErrorAction Stop; Add-Action 'Service' "SafeBoot\$m\$Name" 'Removed' } catch { Add-Action 'Service' "SafeBoot\$m\$Name" "FAILED: $($_.Exception.Message)" }
        }
    }
}

function Remove-ToolTask {
    param([Parameter(Mandatory)]$Task)
    $full = "$($Task.TaskPath)$($Task.TaskName)"
    if ($Task.TaskPath -like '\Microsoft\*') { Add-Action 'Task' $full 'left alone (Windows task folder); check it by hand'; return }
    if (-not (Approve-Step $full 'Delete scheduled task')) { return }
    try {
        $xml = Export-ScheduledTask -TaskName $Task.TaskName -TaskPath $Task.TaskPath -ErrorAction SilentlyContinue
        if ($xml) { $xml | Set-Content (Join-Path $script:Evidence ('task_' + ($Task.TaskName -replace '[^\w\-]', '_') + '.xml')) -Encoding UTF8 }
        Unregister-ScheduledTask -TaskName $Task.TaskName -TaskPath $Task.TaskPath -Confirm:$false -ErrorAction Stop
        Add-Action 'Task' $full 'Removed'
    } catch { Add-Action 'Task' $full $(if (Get-ScheduledTask -TaskName $Task.TaskName -TaskPath $Task.TaskPath -ErrorAction SilentlyContinue) { "FAILED: $($_.Exception.Message)" } else { 'Removed (already gone after uninstall)' }) }
}

function Remove-ToolRunValue {
    param([Parameter(Mandatory)]$Entry)
    $full = "$($Entry.Location)\$($Entry.Name)"
    if (-not (Approve-Step $full 'Remove from startup (Run key)')) { return }
    try {
        $k = Get-Item -LiteralPath $Entry.Location -ErrorAction Stop
        if ($k.GetValueNames() -notcontains $Entry.Name) { Add-Action 'RunKey' $full 'Removed (already gone after uninstall)'; return }
        Remove-ItemProperty -LiteralPath $Entry.Location -Name ([Management.Automation.WildcardPattern]::Escape($Entry.Name)) -ErrorAction Stop
        Add-Action 'RunKey' $full "Removed (was: $($Entry.Command))"
    } catch { Add-Action 'RunKey' $full "FAILED: $($_.Exception.Message)" }
}

function Move-ToEvidence {
    # Files are moved, not destroyed: renamed so they can't be started by accident
    param([Parameter(Mandatory)][string]$Path, [string]$Step = 'File', [string]$Operation = 'move to the evidence folder')
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { if (-not $script:DryRun) { Add-Action $Step $Path 'Removed (already gone)' }; return }
    if (-not (Approve-Step $Path $Operation)) { return }
    try {
        $dir = Join-Path $script:Evidence 'removed-files'; New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $sha = Get-FileHashSafe $Path
        $dest = Join-Path $dir ((Split-Path -Leaf $Path) + '.' + $(if ($sha) { $sha.Substring(0, 8) } else { [guid]::NewGuid().ToString('N').Substring(0, 8) }) + '.removed')
        Move-Item -LiteralPath $Path -Destination $dest -Force -ErrorAction Stop
        Add-Action $Step $Path "Moved to evidence (SHA256 $sha)"
    } catch { Add-Action $Step $Path "FAILED: $($_.Exception.Message)" }
}

function Remove-InnerLinks([string]$Dir) {
    # Windows PowerShell's Remove-Item -Recurse can walk through a junction and delete what it points to, so links go first
    foreach ($d in [IO.Directory]::GetDirectories($Dir)) {
        if ([IO.File]::GetAttributes($d) -band [IO.FileAttributes]::ReparsePoint) { [IO.Directory]::Delete($d, $false) } else { Remove-InnerLinks $d }
    }
}

function Remove-ToolFolder {
    # -Allowed is the caller's safety rule, checked again right here. Links are removed as links, never followed.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][bool]$Allowed)
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { if (-not $script:DryRun) { Add-Action 'Folder' $Path 'Removed (already gone after uninstall)' }; return }
    if (-not $Allowed) { Add-Action 'Folder' $Path 'left alone (outside the safety rules)'; return }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { Add-Action 'Folder' $Path 'left alone (it is a link to another folder); check it by hand'; return }
    if (-not (Approve-Step $Path 'Delete folder')) { return }
    try {
        Remove-InnerLinks $Path
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
        Add-Action 'Folder' $Path 'Removed'
    } catch { Add-Action 'Folder' $Path "FAILED (probably in use, run again after the reboot): $($_.Exception.Message)" }
}

function Remove-UninstallEntry {
    # The leftover line in the installed-programs list, only once its program is really gone
    param([Parameter(Mandatory)]$Entry)
    $key = "Registry::$($Entry.RegistryPath)"
    if (-not (Test-Path -LiteralPath $key)) { return }
    if ($Entry.RegistryPath -notmatch '\\CurrentVersion\\Uninstall\\[^\\]+$') { return }
    if (-not (Approve-Step $Entry.DisplayName 'Remove its line from the installed-programs list')) { return }
    try { Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction Stop; Add-Action 'Entry' $Entry.DisplayName 'Removed' } catch { Add-Action 'Entry' $Entry.DisplayName "FAILED: $($_.Exception.Message)" }
}

Export-ModuleMember -Function *
