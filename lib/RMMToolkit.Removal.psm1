#Requires -Version 5.1
<#
    RMMToolkit.Removal.psm1
    -----------------------
    The only module that changes the system. Used by ScreenConnect-Cleanup.ps1
    and RMM-Cleanup.ps1. Every function:
      - does nothing but log "WHATIF" in a dry run
      - asks first, unless -Force was given
      - records what it did for actions.csv
    Needs RMMToolkit.Common.psm1, .Tools.psm1 and .Traces.psm1 to be imported first.
#>

Set-StrictMode -Version 2.0

$script:DryRun = $true          # safe until Initialize-Removal says otherwise
$script:ApproveAll = $false
$script:Evidence = ''
$script:Actions = [System.Collections.Generic.List[object]]::new()
$script:RegCount = 0
$script:AtRestart = [System.Collections.Generic.List[string]]::new()     # in use now, Windows deletes them while it starts

function Initialize-Removal {
    param([bool]$DryRun, [bool]$Force, [Parameter(Mandatory)][string]$EvidenceFolder)
    $script:DryRun = $DryRun; $script:ApproveAll = $Force; $script:Evidence = $EvidenceFolder
    $script:Actions = [System.Collections.Generic.List[object]]::new(); $script:RegCount = 0
    $script:AtRestart = [System.Collections.Generic.List[string]]::new()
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
function Get-AtRestart { $script:AtRestart.ToArray() }

function Test-WaitsForRestart {
    # Is this line of a verification something Windows has already been told to delete at the restart?
    param([string]$Line, [string[]]$Waiting = @(Get-AtRestart))
    foreach ($w in $Waiting) {
        if ($w -match '^service:(.+)$') { if ($Line -match ('(Service|Driver): ' + [regex]::Escape($Matches[1]) + '( \[|$)')) { return $true } }
        elseif ($Line -match ('(^|: )' + [regex]::Escape($w) + '(\\|$)')) { return $true }
    }
    return $false
}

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

function Get-FolderTree([string]$Dir) {
    <#
        Everything below a folder, outermost first. Links are listed but never
        entered: what they point to is somebody else's. A folder that can't be
        read is listed without its content.
    #>
    $todo = [System.Collections.Generic.Queue[string]]::new(); $todo.Enqueue($Dir)
    while ($todo.Count) {
        $d = $todo.Dequeue()
        try { $items = @([IO.DirectoryInfo]::new($d).GetFileSystemInfos()) } catch { continue }
        foreach ($i in $items) {
            $isDir = [bool]($i.Attributes -band [IO.FileAttributes]::Directory); $isLink = [bool]($i.Attributes -band [IO.FileAttributes]::ReparsePoint)
            [pscustomobject]@{ Path = $i.FullName; IsFolder = $isDir; IsLink = $isLink; Item = $i }
            if ($isDir -and -not $isLink) { $todo.Enqueue($i.FullName) }
        }
    }
}

function Save-Zip([string]$ZipPath, [string[]]$Files) {
    # Also reads files that are in use. Returns how many files could not be read.
    Add-Type -AssemblyName System.IO.Compression
    $missed = 0
    $out = [IO.File]::Open($ZipPath, 'Create')
    $zip = New-Object IO.Compression.ZipArchive($out, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($f in $Files) {
            $in = $null; $to = $null
            try {
                $in = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite, Delete')
                $to = $zip.CreateEntry(($f -replace '^([A-Za-z]):\\', '$1\' -replace '\\', '/'), [IO.Compression.CompressionLevel]::Fastest).Open()
                $in.CopyTo($to)
            } catch { $missed++ } finally { if ($to) { $to.Dispose() }; if ($in) { $in.Dispose() } }
        }
    } finally { $zip.Dispose(); $out.Dispose() }
    return $missed
}

function Save-FolderEvidence {
    # Hash and signer of every file, copies of settings and logs, and (size-limited) a zip of the folders
    param([string[]]$Folders, [switch]$SkipArchive, [long]$MaxZipBytes = 300MB)
    $rows = [System.Collections.Generic.List[object]]::new(); $size = 0; $n = 0
    $keep = Join-Path $script:Evidence 'settings-and-logs'
    foreach ($f in ($Folders | Where-Object { $_ })) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        foreach ($i in @(Get-FolderTree $f | Where-Object { -not $_.IsFolder -and -not $_.IsLink } | ForEach-Object { $_.Item })) {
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
        $missed = Save-Zip $zip @($rows | ForEach-Object { $_.Path })
        Add-Action 'Evidence' 'program folders zipped' "OK ($([math]::Round((Get-Item -LiteralPath $zip).Length / 1MB, 1)) MB$(if ($missed) { ", $missed files could not be read" }))"
    } catch { Add-Action 'Evidence' 'program folders zipped' "skipped ($($_.Exception.Message)); hashes are recorded" }
}

# ---------------------------------------------------------------------------
# Stop
# ---------------------------------------------------------------------------

function Enable-AdminRight([string]$Name) {
    # An administrator has these rights, but Windows keeps them switched off until a program asks
    if (-not ('RmmToolkit.Right' -as [type])) {
        Add-Type -Namespace RmmToolkit -Name Right -MemberDefinition @'
[StructLayout(LayoutKind.Sequential, Pack = 4)] struct State { public int Count; public long Luid; public int Attributes; }
[DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeValueW(string system, string name, out long luid);
[DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref State state, int length, IntPtr before, IntPtr needed);
[DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
[DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
public static void Enable(string name) {
    IntPtr t; if (!OpenProcessToken(GetCurrentProcess(), 0x28, out t)) return;
    State s = new State(); s.Count = 1; s.Attributes = 2;
    if (LookupPrivilegeValueW(null, name, out s.Luid)) AdjustTokenPrivileges(t, false, ref s, 0, IntPtr.Zero, IntPtr.Zero);
    CloseHandle(t);
}
'@
    }
    [RmmToolkit.Right]::Enable($Name)
}

function Repair-ServiceAccess {
    <#
        Some tools take the right to stop, change or even see their service away
        from administrators. An administrator may always take ownership, and the
        owner may set the permissions again: Windows' own defaults here.
    #>
    param([Parameter(Mandatory)][string]$Name)
    if (-not ('RmmToolkit.ServiceAccess' -as [type])) {
        Add-Type -Namespace RmmToolkit -Name ServiceAccess -MemberDefinition @'
[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr OpenSCManagerW(string machine, string database, uint access);
[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr OpenServiceW(IntPtr manager, string name, uint access);
[DllImport("advapi32.dll", SetLastError = true)] static extern bool SetServiceObjectSecurity(IntPtr service, uint what, byte[] descriptor);
[DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr h);
static int Set(string name, uint access, uint what, byte[] descriptor) {
    IntPtr m = OpenSCManagerW(null, null, 1); if (m == IntPtr.Zero) return Marshal.GetLastWin32Error();
    IntPtr s = OpenServiceW(m, name, access); int e = s == IntPtr.Zero ? Marshal.GetLastWin32Error() : 0;
    if (e == 0 && !SetServiceObjectSecurity(s, what, descriptor)) e = Marshal.GetLastWin32Error();
    if (s != IntPtr.Zero) CloseServiceHandle(s);
    CloseServiceHandle(m); return e;
}
// 0 = done, otherwise the Windows error number
public static int Reset(string name, byte[] owner, byte[] rights) {
    int e = Set(name, 0x80000, 1, owner); if (e != 0) return e;
    return Set(name, 0x40000, 4, rights);
}
'@
    }
    Enable-AdminRight 'SeTakeOwnershipPrivilege'
    $bytes = { param($sddl) $d = New-Object Security.AccessControl.RawSecurityDescriptor $sddl; $b = New-Object byte[] $d.BinaryLength; $d.GetBinaryForm($b, 0); ,$b }
    return [RmmToolkit.ServiceAccess]::Reset($Name, (& $bytes 'O:BA'), (& $bytes 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)'))
}

function Stop-ToolServices {
    <#
        All of them are disabled before the first one is stopped: tools with two
        services let each one start the other again. A disabled service isn't
        restarted by its own recovery settings either.
    #>
    param([string[]]$Names)
    $go = @(foreach ($n in ($Names | Where-Object { $_ } | Select-Object -Unique)) { if (Approve-Step $n 'Disable and stop service') { $n } })
    foreach ($n in $go) {
        $why = ''
        for ($try = 1; $try -le 2; $try++) {
            try { Set-Service -Name $n -StartupType Disabled -ErrorAction Stop; Add-Action 'Stop' $n "Disabled$(if ($try -eq 2) { ' (after taking back the right to change it)' })"; $why = ''; break }
            catch { $why = $_.Exception.Message; if ($try -eq 1 -and (Repair-ServiceAccess $n) -ne 0) { break } }
        }
        if (-not $why) { continue }
        # Last resort: the registry says the same thing, from the next start on
        try { if (-not (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$n")) { continue }; Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$n" -Name Start -Value 4 -Type DWord -ErrorAction Stop; Add-Action 'Stop' $n 'Disabled (in the registry)' }
        catch { Add-Action 'Stop' $n "disable FAILED: $why" }
    }
    foreach ($n in $go) {
        try {
            $svc = Get-Service -Name $n -ErrorAction Stop
            if ($svc.Status -ne 'Stopped') { $svc.Stop(); $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20)) }
            Add-Action 'Stop' $n 'Stopped'
        } catch { Add-Action 'Stop' $n 'did not stop by itself; its program is ended next' }
    }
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

function Wait-SecondUninstaller {
    # NSIS and Inno Setup copy themselves to Temp and return at once; the copy does the work
    param([int]$Seconds = 120)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Start-Sleep -Seconds 1
    while ($clock.Elapsed.TotalSeconds -lt $Seconds) {
        $busy = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -match '\\(~nsu[^\\]*\.tmp\\[^\\]+\.exe|_(iu|unins)[^\\]*\.(tmp|exe))$' })
        if (-not $busy) { return }
        Start-Sleep -Milliseconds 500
    }
}

function Get-UninstallPlan {
    <#
        Pure decision: how to run a tool's registered uninstaller silently.
        Method 'Msi' (ProductCode), 'Exe' (File, Arguments) or 'Manual' (Why).
        The registry entry can be edited by whoever installed the tool, so an
        .exe is only run when it sits in a protected folder. One exception: an
        Inno Setup uninstaller in the tool's own ProgramData folder, which is
        run from a copy in a protected folder (Copy). The caller also checks
        who made it.
    #>
    param([Parameter(Mandatory)]$Entry, [string]$SilentArgs, [string[]]$ToolFolders = @())
    $plan = { param($method, $code, $file, $arguments, $why, $copy = $false) [pscustomobject]@{ Method = $method; ProductCode = $code; File = $file; Arguments = $arguments; Why = $why; Copy = $copy } }
    $s = [string]$Entry.UninstallString; $q = [string]$Entry.QuietUninstall
    if ($s -match 'msiexec(\.exe)?["\s].*?(\{[0-9A-Fa-f\-]{36}\})') { return & $plan 'Msi' $Matches[2].ToUpper() '' '' '' }
    if (-not $s -and -not $q) { return & $plan 'Manual' '' '' '' 'no uninstaller registered' }
    $from = if ($q) { $q } else { $s }
    $file = Get-CommandTargetPath $from
    if ($file -notmatch '^[A-Za-z]:\\.+\.exe$') { return & $plan 'Manual' '' '' '' "uninstaller isn't a program: $from" }
    if ($file -match '\\\.{1,2}\\') { return & $plan 'Manual' '' '' '' "uninstaller path isn't direct: $file" }
    $inno = $file -match '\\unins\d{3}\.exe$'
    $copy = $false
    if (-not (Test-StandardPath $file)) {
        $own = @($ToolFolders | Where-Object { $_ -and $file.StartsWith("$($_.TrimEnd('\'))\", [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
        if (-not ($own -and $inno -and $file -match '^[A-Za-z]:\\ProgramData\\')) { return & $plan 'Manual' '' '' '' "uninstaller is in a folder anyone can change: $file" }
        $copy = $true
    }
    $rest = $from.Substring($from.IndexOf($file, [StringComparison]::OrdinalIgnoreCase) + $file.Length).TrimStart('"').Trim()
    $silent = if ($Entry.KeyName -match '_is1$' -or $inno) { '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' } elseif ($q) { $rest } elseif ($SilentArgs) { $SilentArgs } else { '' }
    if (-not $silent) { return & $plan 'Manual' '' '' '' 'its uninstaller has no known silent switch' }
    & $plan 'Exe' '' $file $silent '' $copy
}

function New-ProtectedFolder {
    # A fresh folder only administrators and Windows can write to
    $d = "$env:SystemRoot\Temp\rmmtk-$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $d -ErrorAction Stop | Out-Null
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))) }
    Set-Acl -LiteralPath $d -AclObject $acl -ErrorAction Stop
    return $d
}

function Test-UninstallerTrusted {
    <#
        Pure: may this uninstaller be run? '' = yes, otherwise why not. Signed by
        the tool's own maker, or an unsigned stock uninstaller (Inno Setup, NSIS)
        inside the tool's own folder: many honest tools ship that one unsigned.
        A damaged signature is never accepted.
    #>
    param([string]$File, [string]$SignatureStatus, [string]$MadeByKey, [string]$ToolKey, [bool]$InToolFolder, [string]$Signer = '')
    if ($SignatureStatus -eq 'Valid') { if ($MadeByKey -eq $ToolKey) { return '' }; return "uninstaller is signed by someone else: $Signer" }
    if ($SignatureStatus -eq 'NotSigned') {
        if ($InToolFolder -and $File -match '\\(unins\d{3}|uninst|uninstall)\.exe$') { return '' }
        return 'uninstaller is not signed'
    }
    return "uninstaller has no valid signature ($SignatureStatus)"
}

function Uninstall-ToolEntry {
    # Runs a tool's registered uninstaller. -Folders: the tool's own folders that were found.
    param([Parameter(Mandatory)]$Entry, [Parameter(Mandatory)]$Vendor, [Parameter(Mandatory)]$Index, [string[]]$Folders = @())
    $plan = Get-UninstallPlan -Entry $Entry -SilentArgs ([string](Get-Prop $Vendor 'uninstallArgs')) -ToolFolders $Folders
    if ($plan.Method -eq 'Msi') { Uninstall-MsiProduct -ProductCode $plan.ProductCode -Name $Entry.DisplayName; return }
    $why = $plan.Why
    if ($plan.Method -eq 'Exe') {
        $id = Get-FileIdentity $plan.File
        if (-not $id) { $why = "uninstaller is missing: $($plan.File)" }
        else {
            $sig = Get-SignatureSummary $plan.File
            $made = Get-ProgramVendor -Path $plan.File -Index $Index -Identity { param($p) Get-FileIdentity $p }
            $inside = @($Folders | Where-Object { $_ -and $plan.File.StartsWith("$($_.TrimEnd('\'))\", [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
            $why = Test-UninstallerTrusted -File $plan.File -SignatureStatus $sig.Status -MadeByKey $(if ($made) { $made.Vendor.key }) -ToolKey $Vendor.key -InToolFolder $inside -Signer $id.Signer
        }
    }
    if ($why) { Add-Action 'Uninstall' $Entry.DisplayName "not run: $why. Its service, files and startup entries are removed directly instead."; return }
    if (-not (Approve-Step "$($plan.File) $($plan.Arguments)" 'run its own uninstaller')) { return }
    $dir = ''
    try {
        $run = $plan.File
        if ($plan.Copy) {
            $dir = New-ProtectedFolder
            Get-ChildItem -LiteralPath (Split-Path -Parent $plan.File) -File -Force | Where-Object { $_.Name -like "$([IO.Path]::GetFileNameWithoutExtension($plan.File)).*" } | Copy-Item -Destination $dir -ErrorAction Stop
            $run = Join-Path $dir (Split-Path -Leaf $plan.File)
            if ((Get-FileHashSafe $run) -ne (Get-FileHashSafe $plan.File)) { throw 'the uninstaller changed while it was copied' }
        }
        $code = Invoke-WithTimeout $run $plan.Arguments 180
        Wait-SecondUninstaller
    } catch { Add-Action 'Uninstall' $Entry.DisplayName "FAILED: $($_.Exception.Message)"; return }
    finally { if ($dir) { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue } }
    Add-Action 'Uninstall' $Entry.DisplayName $(if ($null -eq $code) { 'FAILED: no answer after 3 minutes; continuing by hand' } elseif ($code -in 0, 3010, 1641) { "Uninstalled (exit $code)" } else { "ended with exit $code; continuing by hand" })
}

function Get-MsiRegistrationKeys {
    # Pure list of the places where Windows Installer keeps one product, from its packed code
    param([Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{32}$')][string]$PackedGuid, [string[]]$Users = @('S-1-5-18'))
    'HKEY_LOCAL_MACHINE\SOFTWARE\Classes\Installer\Products', 'HKEY_LOCAL_MACHINE\SOFTWARE\Classes\Installer\Features' | ForEach-Object { "$_\$PackedGuid" }
    foreach ($u in $Users) { "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\$u\Products\$PackedGuid" }
}

function Remove-MsiRegistration {
    <#
        Only for a product Windows Installer can't uninstall any more (its cached
        setup file is gone, for example): takes it off Windows Installer's list,
        as Microsoft's own install/uninstall troubleshooter does. Without this it
        would show up as installed forever.
    #>
    param([Parameter(Mandatory)][string]$ProductCode, [string]$Name)
    $reg = Get-MsiProductRegistrations | Where-Object { $_.ProductCode -ieq $ProductCode } | Select-Object -First 1
    if (-not $reg) { return }
    if (-not (Approve-Step "$Name $ProductCode" 'Remove its broken Windows Installer registration')) { return }
    $users = @(Get-RegSubKeyNames HKLM 'SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData')
    try {
        foreach ($k in (Get-MsiRegistrationKeys -PackedGuid $reg.PackedGuid -Users $users)) { if (Test-Path -LiteralPath "Registry::$k") { [void](Save-RegistryEvidence $k); Remove-RegistryTree $k } }
        foreach ($p in 'SOFTWARE\Classes\Installer\UpgradeCodes', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UpgradeCodes') {
            foreach ($u in (Get-RegSubKeyNames HKLM $p)) { $v = Get-RegValues HKLM "$p\$u"; if ($v -and $v.ContainsKey($reg.PackedGuid)) { Remove-ItemProperty -LiteralPath "HKLM:\$p\$u" -Name $reg.PackedGuid -ErrorAction Stop } }
        }
        foreach ($w in '', 'WOW6432Node\') { $k = "HKEY_LOCAL_MACHINE\SOFTWARE\$($w)Microsoft\Windows\CurrentVersion\Uninstall\$ProductCode"; if (Test-Path -LiteralPath "Registry::$k") { Remove-RegistryTree $k } }
        Add-Action 'Uninstall' "$Name $ProductCode" 'Removed from the Windows Installer list'
    } catch { Add-Action 'Uninstall' "$Name $ProductCode" "Windows Installer list FAILED: $($_.Exception.Message)" }
}

# ---------------------------------------------------------------------------
# Remove what is left
# ---------------------------------------------------------------------------

function Remove-RegistryTree {
    # Deletes one key with everything in it. Callers check first that the key is allowed to go.
    param([Parameter(Mandatory)][string]$Key)
    if ($Key -notmatch '^HKEY_(LOCAL_MACHINE|USERS)\\(.+)\\([^\\]+)$') { throw "not a key that can be removed: $Key" }
    $hive = if ($Matches[1] -eq 'USERS') { 'HKU' } else { 'HKLM' }; $parent = $Matches[2]; $leaf = $Matches[3]
    $k = (Get-RegistryHive $hive).OpenSubKey($parent, $true)
    if ($k) { try { $k.DeleteSubKeyTree($leaf, $false) } finally { $k.Dispose() } }
}

function Remove-ToolService {
    param([Parameter(Mandatory)][string]$Name)
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    if (-not (Test-Path -LiteralPath $key)) { if (-not $script:DryRun) { Add-Action 'Service' $Name 'Removed (already gone after uninstall)' }; return }
    if (-not (Approve-Step $Name 'Delete service')) { return }
    $r = & "$env:SystemRoot\System32\sc.exe" delete "$Name" 2>&1
    $code = $LASTEXITCODE
    if ($code -eq 5 -and (Repair-ServiceAccess $Name) -eq 0) { $r = & "$env:SystemRoot\System32\sc.exe" delete "$Name" 2>&1; $code = $LASTEXITCODE }
    if ($code -eq 0 -and -not (Test-Path -LiteralPath $key)) { Add-Action 'Service' $Name 'Removed'; return }
    if ($code -in 0, 1072) { $script:AtRestart.Add("service:$Name"); Add-Action 'Service' $Name 'Removed (Windows finishes this at the restart)'; return }   # 1072 = marked for deletion, something still has it open
    # Not allowed to delete it through Windows: take its registration away, so it can't start again
    try { Remove-RegistryTree "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$Name"; $script:AtRestart.Add("service:$Name"); Add-Action 'Service' $Name 'Removed from the registry (gone from the list after the restart)' }
    catch { Add-Action 'Service' $Name "FAILED: $("$r".Trim()) / $($_.Exception.Message)" }
}

function Remove-ToolTask {
    param([Parameter(Mandatory)]$Task)
    $full = "$($Task.TaskPath)$($Task.TaskName)"
    $hidden = [bool](Get-Prop $Task 'Hidden')
    $windowsOwn = @($Task.Actions -split ' \|\| ' | Where-Object { (Get-CommandTargetPath $_) -notmatch '^[A-Za-z]:\\' -or (Get-CommandTargetPath $_) -like "$env:SystemRoot\*" }).Count -gt 0
    if ($Task.TaskPath -like '\Microsoft\*' -and $windowsOwn -and -not $hidden) { Add-Action 'Task' $full 'left alone (Windows task folder); check it by hand'; return }
    $there = { (Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree$full") -or (Get-ScheduledTask -TaskName $Task.TaskName -TaskPath $Task.TaskPath -ErrorAction SilentlyContinue) }
    if (-not $script:DryRun -and -not (& $there)) {
        if (@(Get-RemovalActions | Where-Object { $_.Step -eq 'Task' -and $_.Target -eq $full }).Count -eq 0) { Add-Action 'Task' $full 'Removed (already gone after uninstall)' }
        return
    }
    if (-not (Approve-Step $full 'Delete scheduled task')) { return }
    if ($hidden) {   # put back what makes it visible; from then on it is a task like any other
        try { Repair-TaskAccess $full } catch { Add-Action 'Task' $full "still hidden: $($_.Exception.Message)" }
    }
    try {
        $xml = Export-ScheduledTask -TaskName $Task.TaskName -TaskPath $Task.TaskPath -ErrorAction SilentlyContinue
        if ($xml) { $xml | Set-Content (Join-Path $script:Evidence ('task_' + ($Task.TaskName -replace '[^\w\-]', '_') + '.xml')) -Encoding UTF8 }
        Unregister-ScheduledTask -TaskName $Task.TaskName -TaskPath $Task.TaskPath -Confirm:$false -ErrorAction Stop
        Add-Action 'Task' $full 'Removed'
    } catch {
        $why = $_.Exception.Message
        & schtasks.exe /delete /tn $full /f *> $null                        # works without WMI
        Add-Action 'Task' $full $(if (& $there) { "FAILED: $why" } else { 'Removed' })
    }
}

function Repair-TaskAccess([string]$FullName) {
    # Without its "SD" value (permissions) Windows runs a task but neither shows nor deletes it. Administrators may write it back with the restore right.
    if (-not ('RmmToolkit.TaskAccess' -as [type])) {
        Add-Type -Namespace RmmToolkit -Name TaskAccess -MemberDefinition @'
[DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegCreateKeyExW(IntPtr root, string key, int reserved, string cls, int options, int access, IntPtr security, out IntPtr result, out int isNew);
[DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegSetValueExW(IntPtr key, string name, int reserved, int type, byte[] data, int length);
[DllImport("advapi32.dll")] static extern int RegCloseKey(IntPtr key);
public static int SetBytes(string key, string name, byte[] data) {
    IntPtr k; int isNew; int e = RegCreateKeyExW(new IntPtr(unchecked((int)0x80000002)), key, 0, null, 4, 0x20006, IntPtr.Zero, out k, out isNew);
    if (e != 0) return e;
    e = RegSetValueExW(k, name, 0, 3, data, data.Length); RegCloseKey(k); return e;
}
'@
    }
    $key = "SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree$FullName"
    if (-not (Test-Path -LiteralPath "HKLM:\$key")) { return }
    foreach ($r in 'SeRestorePrivilege', 'SeBackupPrivilege') { Enable-AdminRight $r }
    $d = New-Object Security.AccessControl.RawSecurityDescriptor 'O:BAG:SYD:(A;;FA;;;BA)(A;;FA;;;SY)'
    $b = New-Object byte[] $d.BinaryLength; $d.GetBinaryForm($b, 0)
    $e = [RmmToolkit.TaskAccess]::SetBytes($key, 'SD', $b)
    if ($e) { throw (New-Object ComponentModel.Win32Exception $e) }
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

function Import-RestartType {
    if ('RmmToolkit.Restart' -as [type]) { return }
    Add-Type -Namespace RmmToolkit -Name Restart -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool MoveFileExW(string from, string to, int flags);
public static int Delete(string path) { return MoveFileExW(path, null, 4) ? 0 : Marshal.GetLastWin32Error(); }
[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr security, uint mode, uint flags, IntPtr template);
[DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
[DllImport("ntdll.dll")] static extern uint RtlGetLastNtStatus();
// 0 = can be opened, otherwise Windows' own reason. 0xC0000056 = deleted already, gone once the last program lets go of it
public static uint OpenStatus(string path) {
    IntPtr h = CreateFileW(path, 0x10000, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
    if (h == new IntPtr(-1)) return RtlGetLastNtStatus();
    CloseHandle(h); return 0;
}
'@
}

function Register-DeleteAtRestart {
    # Windows itself deletes these early in the next start, before anything can lock them again. Folders must come after their files.
    param([string[]]$Paths)
    Import-RestartType
    foreach ($p in $Paths) { $e = [RmmToolkit.Restart]::Delete($p); if ($e) { throw (New-Object ComponentModel.Win32Exception $e) } }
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
        try { Move-Item -LiteralPath $Path -Destination $dest -Force -ErrorAction Stop; Add-Action $Step $Path "Moved to evidence (SHA256 $sha)" }
        catch {
            Copy-Item -LiteralPath $Path -Destination $dest -Force -ErrorAction SilentlyContinue
            Register-DeleteAtRestart $Path; $script:AtRestart.Add($Path)
            Add-Action $Step $Path "Removed at the restart (in use now, SHA256 $sha)"
        }
    } catch { Add-Action $Step $Path "FAILED: $($_.Exception.Message)" }
}

function Remove-InnerLinks([string]$Dir) {
    # Windows PowerShell's Remove-Item -Recurse can walk through a junction and delete what it points to, so links go first
    foreach ($d in [IO.Directory]::GetDirectories($Dir)) {
        if ([IO.File]::GetAttributes($d) -band [IO.FileAttributes]::ReparsePoint) { [IO.Directory]::Delete($d, $false) } else { Remove-InnerLinks $d }
    }
}

function Repair-FolderAccess([string]$Dir) {
    # Take back a folder whose permissions were locked down (ZeroTier, for one, gives its own to Windows alone). Links are left as they are.
    foreach ($r in 'SeTakeOwnershipPrivilege', 'SeRestorePrivilege', 'SeBackupPrivilege') { Enable-AdminRight $r }
    $admins = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
    $take = {
        param($item, $isFolder)
        $type, $inherit = if ($isFolder) { 'DirectorySecurity', 'ContainerInherit, ObjectInherit' } else { 'FileSecurity', 'None' }
        $own = New-Object "Security.AccessControl.$type"; $own.SetOwner($admins)
        $acl = New-Object "Security.AccessControl.$type"; $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($admins, 'FullControl', $inherit, 'None', 'Allow')))
        try { $item.SetAccessControl($own); $item.SetAccessControl($acl) } catch { }
    }
    & $take ([IO.DirectoryInfo]::new($Dir)) $true
    # The walker reads a folder's content only when asked for the next item, so each folder has been taken back by then
    Get-FolderTree $Dir | ForEach-Object { if (-not $_.IsLink) { & $take $_.Item $_.IsFolder } }
}

function Remove-ToolFolder {
    <#
        -Allowed is the caller's safety rule, checked again right here. Links are removed as links, never followed.
        A folder that won't go: end whatever still runs from it, take back the permissions, and leave the rest to the restart.
        -Stop: known parents, which are never removed even when they end up empty.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][bool]$Allowed, [string[]]$Stop = @())
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { if (-not $script:DryRun) { Add-Action 'Folder' $Path 'Removed (already gone after uninstall)'; Remove-EmptyParent $Path $Stop }; return }
    if (-not $Allowed) { Add-Action 'Folder' $Path 'left alone (outside the safety rules)'; return }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { Add-Action 'Folder' $Path 'left alone (it is a link to another folder); check it by hand'; return }
    if (-not (Approve-Step $Path 'Delete folder')) { return }
    $err = ''
    for ($try = 1; $try -le 4; $try++) {
        try {
            Remove-InnerLinks $Path
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            Add-Action 'Folder' $Path 'Removed'; Remove-EmptyParent $Path $Stop
            return
        } catch { $err = $_.Exception.Message }
        # Paths beyond 260 characters and names ending in a dot are out of reach for PowerShell 5.1, not for rd. It doesn't follow links either.
        if ((Test-Path -LiteralPath $Path) -and $Path -notmatch '["%]') { & "$env:SystemRoot\System32\cmd.exe" /d /c "rd /s /q `"\\?\$Path`"" *> $null }
        if (-not (Test-Path -LiteralPath $Path)) { Add-Action 'Folder' $Path 'Removed'; Remove-EmptyParent $Path $Stop; return }
        foreach ($p in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith("$Path\", [StringComparison]::OrdinalIgnoreCase) })) { Stop-ToolProcess -Id $p.Id -Name $p.Name -Path $p.Path }
        if ($try -eq 2) { Repair-FolderAccess $Path }
        Start-Sleep -Milliseconds (700 * $try)
    }
    try {
        $left = @(Get-FolderTree $Path)
        $files = @($left | Where-Object { -not $_.IsFolder -or $_.IsLink } | ForEach-Object { $_.Path }); $dirs = @($left | Where-Object { $_.IsFolder -and -not $_.IsLink } | ForEach-Object { $_.Path })
        [array]::Reverse($dirs)      # innermost first
        Import-RestartType
        $open = @($files | Where-Object { [RmmToolkit.Restart]::OpenStatus($_) -ne 0xC0000056L })      # the others are deleted already and wait for a program to let go
        Register-DeleteAtRestart (@($open) + @($dirs) + $Path)
        $script:AtRestart.Add($Path)
        Add-Action 'Folder' $Path "Removed at the restart ($($files.Count) files in use now)"
    } catch {
        $what = @($files | Select-Object -First 3 | ForEach-Object { '{0} (0x{1:X8})' -f (Split-Path -Leaf $_), [RmmToolkit.Restart]::OpenStatus($_) }) -join ', '
        Add-Action 'Folder' $Path "FAILED: $err / at the restart: $($_.Exception.Message) $what"
    }
}

function Remove-EmptyParent([string]$Path, [string[]]$Stop) {
    # "Program Files\Maker\Tool" is gone: take the maker's folder along if nothing else is in it
    $up = [IO.Path]::GetDirectoryName($Path)
    if (-not $up -or @($Stop | Where-Object { $_ -and ($_.TrimEnd('\') -ieq $up -or $_.StartsWith("$up\", [StringComparison]::OrdinalIgnoreCase)) }).Count -or -not $Stop) { return }
    try { if ([IO.Directory]::Exists($up) -and -not @([IO.Directory]::GetFileSystemEntries($up)).Count) { [IO.Directory]::Delete($up, $false); Add-Action 'Folder' $up 'Removed (empty)' } } catch { }
}

# ---------------------------------------------------------------------------
# What Windows still remembers (see RMMToolkit.Traces.psm1)
# ---------------------------------------------------------------------------

function Save-TraceEvidence {
    param([AllowEmptyCollection()][object[]]$Traces = @())
    if (-not $Traces) { return }
    $Traces | Export-Csv (Join-Path $script:Evidence 'traces.csv') -NoTypeInformation -Encoding UTF8
    # Component registrations come by the hundred and say nothing the list doesn't
    Save-RegistryEvidence @($Traces | Where-Object { $_.Kind -in 'Settings', 'Sign-in add-on', 'Driver' } | ForEach-Object { $_.Key }) | Out-Null
}

function Remove-OneTrace {
    param([Parameter(Mandatory)]$Trace, [string[]]$Settings = @())
    switch ($Trace.Kind) {
        'Firewall rule'       { Remove-NetFirewallRule -Name $Trace.Value -ErrorAction Stop }
        'Antivirus exclusion' {
            $a = @{ $Trace.Value = $Trace.Name }
            for ($try = 1; ; $try++) { try { Remove-MpPreference @a -ErrorAction Stop; break } catch { if ($try -ge 5) { throw }; Start-Sleep -Seconds 2 } }      # no answer while Defender updates itself
        }
        'Driver package'      { $r = & "$env:SystemRoot\System32\pnputil.exe" /delete-driver $Trace.Value /uninstall /force 2>&1; if ($LASTEXITCODE -notin 0, 3010, 259) { throw "pnputil exit $LASTEXITCODE $((@($r) -join ' ').Trim())" } }
        'Driver'              { & "$env:SystemRoot\System32\sc.exe" stop $Trace.Name *> $null; $r = & "$env:SystemRoot\System32\sc.exe" delete $Trace.Name 2>&1; if ($LASTEXITCODE -notin 0, 1060, 1072) { throw "$r" }; if ($LASTEXITCODE -eq 1072 -or (Test-TracePresent $Trace)) { $script:AtRestart.Add("service:$($Trace.Name)") } }
        'Printer'             { Remove-Printer -Name $Trace.Name -ErrorAction Stop; if ($Trace.Detail) { Remove-PrinterDriver -Name $Trace.Detail -ErrorAction SilentlyContinue } }
        default {
            if (-not (Test-TraceKeyRemovable -Key $Trace.Key -Settings $Settings)) { throw 'left alone (outside the safety rules)' }
            Remove-RegistryTree $Trace.Key
            # "Maker\Tool" is gone: take the maker's key along if that was the last thing below it
            if ($Trace.Kind -eq 'Settings' -and $Trace.Name -match '^([^\\]+)\\' -and ((Test-CleanupRegistryRule $Matches[1]) -or $Matches[1] -eq 'VB and VBA Program Settings')) {
                $up = $Trace.Key.Substring(0, $Trace.Key.Length - $Trace.Name.Length + $Matches[1].Length)
                $h, $p = $up -split '\\', 2
                if (-not @(Get-RegSubKeyNames $(if ($h -eq 'HKEY_USERS') { 'HKU' } else { 'HKLM' }) $p).Count) { Remove-RegistryTree $up }
            }
        }
    }
}

function Remove-ToolTraces {
    # One question (or preview line) per kind, one record per item. Settings = the registry keys this tool's rules name.
    param([AllowEmptyCollection()][object[]]$Traces = @(), [string[]]$Settings = @())
    foreach ($kind in (Get-TraceKinds).Keys) {
        $set = @($Traces | Where-Object { $_ -and $_.Kind -eq $kind -and ($script:DryRun -or (Test-TracePresent $_)) })
        if (-not $set) { continue }
        if ($kind -in 'Shortcut', 'System file') {
            foreach ($t in $set) {
                $f = if ($kind -eq 'Shortcut') { $t.Key } else { $t.Path }
                Move-ToEvidence -Path $f -Step $kind -Operation "Remove $((Get-TraceKinds)[$kind])"
                if ($kind -eq 'Shortcut' -and -not $script:DryRun) { Remove-EmptyMenuFolder ([IO.Path]::GetDirectoryName($f)) }
            }
            continue
        }
        $names = @($set | ForEach-Object { if ($kind -eq 'Settings') { $_.Key } else { $_.Name } } | Select-Object -Unique)
        $list = ($names[0..([Math]::Min(3, $names.Count - 1))] -join ', ') + $(if ($names.Count -gt 4) { " and $($names.Count - 4) more" })
        if (-not (Approve-Step $list "Remove $($set.Count) $((Get-TraceKinds)[$kind])$(if ($set.Count -ne 1) { 's' })")) { continue }
        $ok = 0; $label = if ($kind -eq 'Component') { "$($set.Count) registrations" } else { '' }
        foreach ($t in $set) {
            $name = if ($kind -eq 'Settings') { $t.Key } else { $t.Name }
            try {
                Remove-OneTrace -Trace $t -Settings $Settings; $ok++
                if (-not $label) { Add-Action $kind $name $(if ((Get-AtRestart) -contains "service:$($t.Name)") { 'Removed (Windows finishes this at the restart)' } else { 'Removed' }) }
            } catch { Add-Action $kind $name $(if ($_.Exception.Message -like 'left alone*') { $_.Exception.Message } else { "FAILED: $($_.Exception.Message)" }) }
        }
        if ($label -and $ok) { Add-Action $kind $label 'Removed' }
    }
}

function Remove-EmptyMenuFolder([string]$Dir) {
    # The tool's own folder in the Start menu, once nothing is left in it
    while ($Dir -match '\\Start Menu\\Programs\\.+' -and [IO.Directory]::Exists($Dir)) {
        if (@([IO.Directory]::GetFileSystemEntries($Dir) | Where-Object { $_ -notmatch '\\desktop\.ini$' }).Count) { return }
        try { Remove-Item -LiteralPath $Dir -Recurse -Force -ErrorAction Stop } catch { return }
        $Dir = [IO.Path]::GetDirectoryName($Dir)
    }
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
