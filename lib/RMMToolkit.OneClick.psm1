#Requires -Version 5.1
<#
    The one-click job: one approval, then the window works through the steps by itself
    and only stops where a person has to decide. Here is what it has to remember (also
    across a restart), what comes next, and how the PC goes off the internet and back.
#>
Import-Module (Join-Path $PSScriptRoot 'RMMToolkit.Common.psm1') -DisableNameChecking

# ---------------------------------------------------------------------------
# What it remembers: one-click.json in the results folder
# ---------------------------------------------------------------------------

function New-OneClickJob {
    <#
        Keys = what was approved ('sc:<id>', tool key, 'fix:<id>'). Kept = what the scan had ticked and
        the technician unticked: a later scan must not tick it again. Tries, Cuts, Checks = how often it
        was removed, taken offline and verified. NoRestart = go on without. Done = finished or stopped.
    #>
    param([Parameter(Mandatory)][string[]]$Keys, [string[]]$Kept = @(), [datetime]$Now = (Get-Date))
    [pscustomobject][ordered]@{ Computer = $env:COMPUTERNAME; Time = $Now.ToString('o'); Keys = @($Keys); Kept = @($Kept | Where-Object { $_ }); Tries = 0; Cuts = 0; Checks = 0; NoRestart = $false; Done = $false }
}

function Save-OneClickJob {
    param([Parameter(Mandatory)][string]$OutputRoot, [Parameter(Mandatory)]$Job)
    if (-not (Test-Path -LiteralPath $OutputRoot)) { [void](New-Item -ItemType Directory -Path $OutputRoot -Force) }
    $f = Join-Path $OutputRoot 'one-click.json'
    [IO.File]::WriteAllText("$f.tmp", ($Job | ConvertTo-Json), (New-Object Text.UTF8Encoding $true)); Move-Item -LiteralPath "$f.tmp" -Destination $f -Force
}

function Get-OneClickJob {
    # The last one of this PC, $null when there is none, it is a week old or its file is damaged
    param([Parameter(Mandatory)][string]$OutputRoot, [datetime]$Now = (Get-Date))
    try {
        $j = [IO.File]::ReadAllText((Join-Path $OutputRoot 'one-click.json')) | ConvertFrom-Json
        $new = New-OneClickJob -Keys @($j.Keys | ForEach-Object { [string]$_ }) -Kept @($j.Kept | ForEach-Object { [string]$_ }) -Now ([datetime]$j.Time)
        foreach ($n in 'Tries', 'Cuts', 'Checks') { $new.$n = [int]$j.$n }; foreach ($n in 'NoRestart', 'Done') { $new.$n = [bool]$j.$n }
        if ($j.Computer -eq $env:COMPUTERNAME -and ($Now - [datetime]$j.Time).TotalDays -lt 7) { return $new }
    } catch { Write-Verbose "No one-click job: $($_.Exception.Message)" }
}

function Get-JobMove {
    <#
        What the job does next by itself. Pure. Guide = the answer of Get-ToolkitGuide for this job.
        Offline, Cleanup, Verify, Scan = do it now. Wait = the technician's turn (restart, pull the cable).
        End = there is a scan from after the removal, which says how it went.
        Nothing is tried without end: a tool that won't go must not keep the rest from being finished.
    #>
    param([Parameter(Mandatory)]$Job, [Parameter(Mandatory)]$Guide, [datetime]$LastScan, [string[]]$Online = @())
    if ($LastScan -gt [datetime]$Job.Time) { return 'End' }
    $tools = [bool]@($Job.Keys | Where-Object { $_ -notlike 'fix:*' }).Count
    switch ($Guide.Action) {
        'Network' { if ($Job.Tries -ge 2) { return 'Scan' }; if ($Job.Cuts -lt 2) { return 'Offline' }; return 'Wait' }
        'Cleanup' { if ($Job.Tries -ge 2) { return 'Scan' }; return 'Cleanup' }
        'Restart' { if ($Job.NoRestart -or $Job.Tries -ge 2) { return $(if ($Job.Checks -ge 3) { 'Scan' } else { 'Verify' }) }; return 'Wait' }
        'Verify' {
            # Wi-Fi may be back after the restart
            if ($tools -and $Online -and $Job.Cuts -lt 3) { return 'Offline' }
            return $(if ($Job.Checks -ge 3) { 'Scan' } else { 'Verify' })
        }
    }
    return 'Scan'
}

# ---------------------------------------------------------------------------
# After the restart: open the window again
# ---------------------------------------------------------------------------
$script:OnceName = 'RMM Toolkit'; $script:OncePath = 'Software\Microsoft\Windows\CurrentVersion\RunOnce'

function Get-DesktopUser {
    # Whoever is signed in at this screen. With a separate administrator password the toolkit itself runs as somebody else.
    $mine = [Diagnostics.Process]::GetCurrentProcess().SessionId
    foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe' AND SessionId=$mine" -ErrorAction SilentlyContinue)) {
        $sid = [string](Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -ErrorAction SilentlyContinue).Sid
        if ($sid) { return $sid }
    }
    return [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
}

function Set-OpenAgain {
    # Windows starts Launch.bat once at the next sign-in, which asks for administrator rights as always. Taken away again when the window opens.
    param([Parameter(Mandatory)][string]$Launcher)
    $k = [Microsoft.Win32.Registry]::Users.CreateSubKey("$(Get-DesktopUser)\$script:OncePath")
    try { $k.SetValue($script:OnceName, "`"$Launcher`"") } finally { $k.Close() }
}

function Clear-OpenAgain {
    foreach ($sid in [Microsoft.Win32.Registry]::Users.GetSubKeyNames()) {
        try { $k = [Microsoft.Win32.Registry]::Users.OpenSubKey("$sid\$script:OncePath", $true); if ($k) { $k.DeleteValue($script:OnceName, $false); $k.Close() } } catch { Write-Verbose "$sid`: $($_.Exception.Message)" }
    }
}

# ---------------------------------------------------------------------------
# Off the internet and back
# ---------------------------------------------------------------------------

function Get-NetworkOff {
    # What the toolkit switched off on this PC and has to switch on again, from network-off.json: Radios, Adapters (Id, Name). $null = nothing
    param([Parameter(Mandatory)][string]$OutputRoot)
    try {
        $x = [IO.File]::ReadAllText((Join-Path $OutputRoot 'network-off.json')) | ConvertFrom-Json
        if ($x.Computer -eq $env:COMPUTERNAME) { return [pscustomobject]@{ Computer = $x.Computer; Radios = @($x.Radios | Where-Object { $_ }); Adapters = @($x.Adapters | Where-Object { $_ -and $_.Id }) } }
    } catch { Write-Verbose "Nothing switched off: $($_.Exception.Message)" }
}

function Get-OnlineInterfaces {
    # The adapters behind Get-OnlineAdapters, with the number Windows knows them by
    $names = @(Get-OnlineAdapters)
    foreach ($n in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) { if ($names -contains $n.Name) { [pscustomobject]@{ Id = $n.Id; Name = $n.Name; Wireless = "$($n.NetworkInterfaceType)" -match '^(Wireless80211|Wwan)' } } }
}

function Wait-WinRt($Operation, [type]$Type) {
    # Windows PowerShell has no way to wait for one of Windows' own background operations
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    $asTask = @([WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
    $task = $asTask.MakeGenericMethod($Type).Invoke($null, @($Operation))
    if (-not $task.Wait(15000)) { throw 'Windows did not answer' }
    return , $task.Result
}

function Get-Radios {
    # Wi-Fi and mobile data, the same switches as in Windows' own settings
    [void][Windows.Devices.Radios.Radio,Windows.System.Devices,ContentType=WindowsRuntime]
    [void](Wait-WinRt ([Windows.Devices.Radios.Radio]::RequestAccessAsync()) ([Windows.Devices.Radios.RadioAccessStatus]))
    foreach ($r in (Wait-WinRt ([Windows.Devices.Radios.Radio]::GetRadiosAsync()) ([Collections.Generic.IReadOnlyList[Windows.Devices.Radios.Radio]]))) { if ("$($r.Kind)" -in 'WiFi', 'MobileBroadband') { $r } }
}

function Set-Radio($Radio, [ValidateSet('On', 'Off')][string]$To) {
    $said = Wait-WinRt ($Radio.SetStateAsync($To)) ([Windows.Devices.Radios.RadioAccessStatus])
    if ("$said" -ne 'Allowed') { throw "Windows refused it: $said" }
}

function Wait-Until([scriptblock]$Test, [int]$Seconds) { for ($i = 0; $i -lt $Seconds * 2; $i++) { if (& $Test) { return $true }; Start-Sleep -Milliseconds 500 }; return [bool](& $Test) }

function Disable-Internet {
    <#
        Takes this PC offline: Wi-Fi and mobile data by their own switch, everything else that is still
        connected by switching its adapter off. Written down before each change, so it can be put back
        whatever happens. Returns the names that are still online.
    #>
    param([Parameter(Mandatory)][string]$OutputRoot, [scriptblock]$Say = { })
    if (-not (Test-Path -LiteralPath $OutputRoot)) { [void](New-Item -ItemType Directory -Path $OutputRoot -Force) }
    $off = Get-NetworkOff -OutputRoot $OutputRoot; if (-not $off) { $off = [pscustomobject]@{ Computer = $env:COMPUTERNAME; Radios = @(); Adapters = @() } }
    $note = { [IO.File]::WriteAllText((Join-Path $OutputRoot 'network-off.json'), ($off | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding $true)) }
    if (@(Get-OnlineInterfaces | Where-Object { $_.Wireless })) {
        try {
            foreach ($r in @(Get-Radios | Where-Object { "$($_.State)" -eq 'On' })) {
                $off.Radios = @(@($off.Radios) + [string]$r.Name | Select-Object -Unique); & $note
                Set-Radio $r Off; & $Say "Switched off: $($r.Name)"
            }
            [void](Wait-Until { -not @(Get-OnlineInterfaces | Where-Object { $_.Wireless }) } 8)
        } catch { & $Say "The Wi-Fi switch did not work, so its adapter goes off instead: $($_.Exception.Message)" }
    }
    # Several rounds: with one connection gone, Windows may switch to another
    for ($i = 0; $i -lt 3; $i++) {
        $on = @(Get-OnlineInterfaces); if (-not $on) { break }
        foreach ($n in $on) {
            if (-not @($off.Adapters | Where-Object { $_.Id -eq $n.Id })) { $off.Adapters = @($off.Adapters) + [pscustomobject]@{ Id = $n.Id; Name = $n.Name }; & $note }
            try { Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object { $_.InterfaceGuid -eq $n.Id } | Disable-NetAdapter -Confirm:$false -ErrorAction Stop; & $Say "Switched off: $($n.Name)" }
            catch { & $Say "Could not switch off $($n.Name): $($_.Exception.Message)" }
        }
        [void](Wait-Until { -not (Get-OnlineAdapters) } 6)
    }
    return @(Get-OnlineAdapters)
}

function Enable-Internet {
    # Puts back what Disable-Internet switched off, and nothing else. Returns what could not be switched on.
    param([Parameter(Mandatory)][string]$OutputRoot, [scriptblock]$Say = { }, [int]$Wait = 20)
    $off = Get-NetworkOff -OutputRoot $OutputRoot; if (-not $off) { return }
    $left = @()
    foreach ($a in $off.Adapters) {
        try {
            $n = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object { $_.InterfaceGuid -eq $a.Id })[0]
            if (-not $n) { & $Say "$($a.Name) is not plugged in any more"; continue }
            $n | Enable-NetAdapter -Confirm:$false -ErrorAction Stop; & $Say "Switched on: $($a.Name)"
        } catch { $left += $a.Name; & $Say "Could not switch on $($a.Name): $($_.Exception.Message)" }
    }
    if ($off.Radios) {
        try {
            # An adapter that was off until now takes a moment to show its switch
            [void](Wait-Until { $have = @(Get-Radios | ForEach-Object { [string]$_.Name }); -not @($off.Radios | Where-Object { $have -notcontains $_ }) } 10)
            foreach ($r in @(Get-Radios | Where-Object { $off.Radios -contains [string]$_.Name })) { Set-Radio $r On; & $Say "Switched on: $($r.Name)" }
        } catch { $left += $off.Radios; & $Say "Could not switch on $($off.Radios -join ', '): $($_.Exception.Message)" }
    }
    if ($left) { return $left }
    Remove-Item -LiteralPath (Join-Path $OutputRoot 'network-off.json') -Force
    if ($off.Adapters.Count + $off.Radios.Count) { [void](Wait-Until { [bool]@(Get-OnlineAdapters) } $Wait) }
}

Export-ModuleMember -Function *
