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
        was removed, taken offline and verified. NoRestart = go on without. VirusScan = Microsoft's scanner looks over the PC at the end. Done = finished or stopped.
    #>
    param([Parameter(Mandatory)][string[]]$Keys, [string[]]$Kept = @(), [bool]$VirusScan = $false, [datetime]$Now = (Get-Date))
    [pscustomobject][ordered]@{ Computer = $env:COMPUTERNAME; Time = $Now.ToString('o'); Keys = @($Keys); Kept = @($Kept | Where-Object { $_ }); Tries = 0; Cuts = 0; Checks = 0; NoRestart = $false; VirusScan = $VirusScan; Done = $false }
}

function Save-OneClickJob {
    param([Parameter(Mandatory)][string]$OutputRoot, [Parameter(Mandatory)]$Job)
    Save-AdminFile -Path (Join-Path $OutputRoot 'one-click.json') -Text ($Job | ConvertTo-Json)
}

function Get-OneClickJob {
    # The last one of this PC, $null when there is none, it is a week old, or its file is damaged or was written by somebody else
    param([Parameter(Mandatory)][string]$OutputRoot, [datetime]$Now = (Get-Date))
    $j = Read-AdminFile (Join-Path $OutputRoot 'one-click.json'); if (-not $j) { return }
    try {
        $new = New-OneClickJob -Keys @($j.Keys | Where-Object { Test-ItemKey $_ } | ForEach-Object { [string]$_ }) -Kept @($j.Kept | ForEach-Object { [string]$_ }) -Now ([datetime]$j.Time)
        foreach ($n in 'Tries', 'Cuts', 'Checks') { $new.$n = [int]$j.$n }; foreach ($n in 'NoRestart', 'Done') { $new.$n = [bool]$j.$n }; $new.VirusScan = [bool](Get-Prop $j 'VirusScan')
        if (($Now - [datetime]$j.Time).TotalDays -lt 7) { return $new }
    } catch { Write-Verbose "No one-click job: $($_.Exception.Message)" }
}

function Get-KeptKeys {
    # Pure. What a later scan must leave unticked: only what this one had ticked and the technician unticked. Something harmless today can turn up as High next time.
    param([hashtable]$Picked, [string[]]$Unticked = @())
    return @($Unticked | Where-Object { $_ -and $Picked[$_] } | Select-Object -Unique)
}

function Get-OwnConnection($Scan) {
    # Pure. Remote tools the technician may be working through right now: trusted ones, and LogMeIn Rescue. Taking the PC offline would cut them off.
    $in = @(Get-Prop $Scan 'Connections' | Where-Object { $_ -and $_.State -eq 'Established' } | ForEach-Object { [string](Get-Prop $_ 'Tool') })
    foreach ($t in @(Get-Prop $Scan 'Tools' | Where-Object { $_ -and ($_.Trusted -or $_.Key -eq 'logmeinrescue') })) { if ($in -contains $t.Name) { [string]$t.Name } }
    # A connection of ScreenConnect carries the maker's full name, not the client it belongs to
    if (@(Get-Prop $Scan 'Instances' | Where-Object { $_ -and $_.Trusted }) -and @($in -like 'ScreenConnect*')) { 'ScreenConnect' }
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
    $tools = [bool]@($Job.Keys | Where-Object { Test-WayIn $_ }).Count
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
    $x = Read-AdminFile (Join-Path $OutputRoot 'network-off.json')
    if ($x) { return [pscustomobject]@{ Computer = $x.Computer; Radios = @(Get-Prop $x 'Radios' | Where-Object { $_ }); Adapters = @(Get-Prop $x 'Adapters' | Where-Object { $_ -and (Get-Prop $_ 'Id') }) } }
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
    $off = Get-NetworkOff -OutputRoot $OutputRoot; if (-not $off) { $off = [pscustomobject]@{ Computer = $env:COMPUTERNAME; Radios = @(); Adapters = @() } }
    $note = { Save-AdminFile -Path (Join-Path $OutputRoot 'network-off.json') -Text ($off | ConvertTo-Json -Depth 4) }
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
