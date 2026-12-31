<#
.SYNOPSIS
    Drivers that attackers bring along. A driver runs inside Windows itself; with a
    malicious one, or an honest one with a hole, a program can end any virus
    protection. The fingerprints come from LOLDrivers (config\bad-drivers.txt,
    made by tools\Update-DriverList.ps1), so this works without internet.
    Read-only. Needs RMMToolkit.Common.psm1, and .Settings.psm1 for the fixes.

    Most of the weak drivers belong to everyday programs that read temperatures or
    set fan speeds. Finding one in its usual place is therefore only a hint.
#>
Set-StrictMode -Version 2.0
$script:BadDrivers = $null

function Get-BadDriverList {
    # Fingerprint -> Kind (m = malicious, v = vulnerable), Name, Company, Id
    param([string]$Path = ([IO.Path]::Combine($PSScriptRoot, '..', 'config', 'bad-drivers.txt')))
    if ($null -eq $script:BadDrivers) {
        $h = @{}
        foreach ($l in [IO.File]::ReadAllLines($Path)) {
            $p = $l.Split("`t"); if ($l.StartsWith('#') -or $p.Count -ne 5) { continue }
            $row = [pscustomobject]@{ Kind = $p[0]; Name = $p[1]; Company = $p[2]; Id = $p[3] }
            foreach ($x in $p[4].Split(' ')) { $h[$x] = $row }
        }
        $script:BadDrivers = $h
    }
    return $script:BadDrivers
}

function Get-DriverPrints {
    <#
        Two SHA256 fingerprints: the one Windows itself signs (Authentihash: everything but
        the checksum and the signature, so a new signature doesn't change it), and the whole file.
        Nothing for a file that isn't a program or is too large for a driver.
    #>
    param([Parameter(Mandatory)][string]$Path, [int]$MaxBytes = 60MB)
    $s = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]'ReadWrite, Delete'))
    try {
        if ($s.Length -gt $MaxBytes -or $s.Length -lt 512) { return }
        $b = New-Object byte[] ([int]$s.Length); $n = 0
        while ($n -lt $b.Length) { $r = $s.Read($b, $n, $b.Length - $n); if ($r -le 0) { return }; $n += $r }
    } finally { $s.Dispose() }
    if ($b[0] -ne 0x4D -or $b[1] -ne 0x5A) { return }
    $sha = [Security.Cryptography.SHA256]::Create(); $hex = { param($x) [BitConverter]::ToString($x).Replace('-', '').ToLowerInvariant() }
    try {
        & $hex $sha.ComputeHash($b)
        $pe = [BitConverter]::ToInt32($b, 0x3C); if ($pe -lt 0 -or $pe + 184 -gt $b.Length) { return }
        $sum = $pe + 88; $cert = $pe + 24 + $(if ([BitConverter]::ToUInt16($b, $pe + 24) -eq 0x20B) { 144 } else { 128 })
        $at = [long][BitConverter]::ToUInt32($b, $cert); $size = [long][BitConverter]::ToUInt32($b, $cert + 4)
        if (-not $at -or -not $size -or $at -lt $cert + 8 -or $at + $size -gt $b.Length) { $at = [long]$b.Length; $size = 0 }
        $sha.Initialize(); $part = { param($from, $to) if ($to -gt $from) { [void]$sha.TransformBlock($b, $from, ($to - $from), $null, 0) } }
        & $part 0 $sum; & $part ($sum + 4) $cert; & $part ($cert + 8) $at; & $part ($at + $size) $b.Length
        # Windows counts in steps of 8 bytes when it adds a signature
        $pad = (8 - (($b.Length - $size) % 8)) % 8
        [void]$sha.TransformFinalBlock((New-Object byte[] 8), 0, $pad); & $hex $sha.Hash
    } finally { $sha.Dispose() }
}

function Find-BadDriver {
    # What the list says about this file, or nothing
    param([string]$Path)
    $list = Get-BadDriverList
    try { foreach ($x in (Get-DriverPrints $Path)) { if ($list.ContainsKey($x)) { return $list[$x] } } } catch { }
}

function Resolve-DriverPath {
    # A driver's ImagePath as a normal path. Windows looks in System32\drivers when there is none.
    param([string]$Image, [string]$Name)
    $p = "$Image".Trim('"', ' '); if (-not $p) { return "$env:SystemRoot\System32\drivers\$Name.sys" }
    $p = [Environment]::ExpandEnvironmentVariables($p) -replace '^\\\?\?\\', '' -replace '^\\SystemRoot\\', "$env:SystemRoot\" -replace '^\\?(System32|SysWOW64)\\', "$env:SystemRoot\`$1\"
    if ($p -match '^\\[^\\]') { $p = "$env:SystemDrive$p" }
    return $p
}

function Get-DriverRating {
    # Pure. Kind = what the list says; Place = path; Loose = only a file, nothing starts it
    param([string]$Kind, [string]$Path, [bool]$Loose)
    if ($Kind -eq 'm') { return 'High' }
    if ($Loose) { return 'Medium' }
    if ($Path -match '^[A-Za-z]:\\(Windows\\System32\\(drivers|DriverStore)|Program Files|Program Files \(x86\))\\') { return 'Low' }
    return 'Medium'
}

function Get-FilterDrivers {
    # Drivers that sit in the way of disks, keyboards or the network: without them the PC may not start
    $h = @{}; $root = 'SYSTEM\CurrentControlSet\Control\Class'
    foreach ($c in (Get-RegSubKeyNames HKLM $root)) {
        $v = Get-RegValues HKLM "$root\$c"; if (-not $v) { continue }
        foreach ($n in 'UpperFilters', 'LowerFilters') { foreach ($x in @($v[$n])) { if ($x) { $h["$x"] = $true } } }
    }
    return $h
}

function New-DriverFix {
    # Not stopped, only kept from loading at the next start: taking a driver out of a running Windows can crash it
    param($Driver, $Filters, [switch]$On)
    if ($Driver.Start -eq 4 -or $Driver.Start -eq 0 -or $Filters.ContainsKey($Driver.Name)) { return $null }
    $k = "SYSTEM\CurrentControlSet\Services\$($Driver.Name)"
    New-Fix -Kind 'Registry' -Target "HKLM\$k\Start" -Value $Driver.Path -Text 'Keep the driver from loading (works from the next restart)' -Data @{ Changes = @(@{ Hive = 'HKLM'; Path = $k; Name = 'Start'; To = 4; Type = 'DWord' }) } -On:$On
}

function New-DriverFinding {
    param($Hit, [string]$Path, [string]$Name, [string]$State, $Fix)
    $loose = -not $Name; $bad = $Hit.Kind -eq 'm'; $rate = Get-DriverRating $Hit.Kind $Path $loose
    $what = "$($Hit.Name)$(if ($Hit.Company) { " ($($Hit.Company))" })"
    $why = if ($bad) { 'Known attack driver: with it, a program can switch off any virus protection.' }
        elseif ($rate -eq 'Low') { 'An honest driver with a hole that attackers use to switch off virus protection. It is in its usual place: update or uninstall the program it belongs to.' }
        else { 'An honest driver with a hole that attackers use to switch off virus protection. This is an unusual place for one, but programs that show temperatures or fan speeds do this too.' }
    New-SettingFinding $rate 'Driver' "$(if ($bad) { 'Malicious driver' } else { 'Driver with a known hole' })$(if ($loose) { ', only the file' }): $what" "$why $(if ($loose) { "File: $Path." } else { "'$Name', $State, $Path." }) More: https://www.loldrivers.io/drivers/$($Hit.Id)/" $Fix
}

function Get-DriverFindings {
    # Every driver Windows knows, whether it runs or not. Compared by content: names prove nothing.
    $running = @{}; foreach ($x in (Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue)) { $running[$x.Name] = [string]$x.State }
    $root = 'SYSTEM\CurrentControlSet\Services'; $filters = $null; $checked = @{}
    $drivers = @(foreach ($n in (Get-RegSubKeyNames HKLM $root)) {
        $v = Get-RegValues HKLM "$root\$n"
        if (-not $v -or [int]$v['Type'] -notin 1, 2) { continue }
        $path = Resolve-DriverPath $v['ImagePath'] $n; if ([IO.File]::Exists($path)) { [pscustomobject]@{ Name = $n; Values = $v; Path = $path } }
    })
    # Several hundred files, and the disk is what takes long when none of them was read since the PC started
    try { Import-FileTools; [RmmToolkit.FileReader]::Warm([string[]]@($drivers | ForEach-Object { $_.Path } | Select-Object -Unique), 60MB) } catch { Write-Verbose "Read one by one instead: $($_.Exception.Message)" }
    foreach ($x in $drivers) {
        $n = $x.Name; $v = $x.Values; $path = $x.Path
        if (-not $checked.ContainsKey($path)) { $checked[$path] = Find-BadDriver $path }
        $hit = $checked[$path]; if (-not $hit) { continue }
        if ($null -eq $filters) { $filters = Get-FilterDrivers }
        $d = [pscustomobject]@{ Name = $n; Path = $path; Start = $(if ($null -eq $v['Start']) { 3 } else { [int]$v['Start'] }) }
        $on = $running[$n] -eq 'Running'; if ($d.Start -eq 4 -and -not $on) { continue }      # switched off already
        New-DriverFinding -Hit $hit -Path $path -Name $n -State $(if ($d.Start -eq 4) { 'loaded until the next restart' } elseif ($on) { 'loaded now' } else { 'installed, not loaded' }) `
            -Fix $(if ((Get-DriverRating $hit.Kind $path $false) -ne 'Low') { New-DriverFix $d $filters -On:($hit.Kind -eq 'm') })
    }
}

function Get-LooseDriverFindings {
    # Driver files in places where users and droppers write. Known = the findings of Get-DriverFindings: an installed
    # driver has been reported already. Of a malicious one the file goes as well, but never when Windows needs it to
    # start (then its own finding has no fix either).
    param([string[]]$Paths, $Known = @())
    foreach ($p in $Paths) {
        $hit = Find-BadDriver $p; if (-not $hit) { continue }
        $same = @($Known | Where-Object { $_ -and $_.Detail.Contains(", $p. More") })
        if ($same -and ($hit.Kind -ne 'm' -or @($same | Where-Object { -not $_.Fix }).Count)) { continue }
        New-DriverFinding -Hit $hit -Path $p -Fix (New-FileFix $p -On:($hit.Kind -eq 'm'))
    }
}
