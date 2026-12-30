<#
    Runs as SYSTEM at every start of the virtual machine, signed in or not. Tells run.sh
    twice a minute that Windows is still alive, and says after 4 and after 14 minutes
    what the PC is doing. For when a restart leads nowhere.
#>
$ProgressPreference = 'SilentlyContinue'
$logon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$since = [Diagnostics.Stopwatch]::StartNew(); $told = 0; '' | Set-Content C:\alive.txt
while ($true) {
    try { Invoke-WebRequest 'http://10.0.2.2:8099/alive' -Method Put -InFile C:\alive.txt -UseBasicParsing -TimeoutSec 20 | Out-Null } catch { }
    Start-Sleep 30
    if ($told -gt 1 -or $since.Elapsed.TotalSeconds -lt (240, 840)[$told]) { continue }
    $told++
    $l = Get-ItemProperty $logon
    $say = @(
        "$(Get-Date -Format 'HH:mm:ss'), running for $([int]([Environment]::TickCount / 60000)) min"
        "signed in: $((& quser.exe 2>&1 | ForEach-Object { "$_".Trim() }) -join ' / ')"
        "automatic sign-in: $($l.AutoAdminLogon), left: $($l.AutoLogonCount), user: $($l.DefaultUserName), password there: $([bool]$l.DefaultPassword); Userinit: $($l.Userinit); Shell: $($l.Shell)"
        "step: $(Get-Content C:\step.txt -ErrorAction SilentlyContinue); test task: $((& schtasks.exe /query /tn rmmtk-vm /v /fo list 2>&1 | Select-String 'Status|Last Run|Last Result' | ForEach-Object { ("$_" -replace '\s+', ' ').Trim() }) -join ', ')"
        "processes: $((Get-Process | Group-Object SessionId | ForEach-Object { "[$($_.Name)] " + (($_.Group | ForEach-Object ProcessName | Sort-Object -Unique) -join ' ') }) -join ' | ')"
        "not up: $((Get-Service | Where-Object { $_.Status -in 'StartPending', 'StopPending' } | ForEach-Object { "$($_.Name) $($_.Status)" }) -join ', ')"
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = (Get-Date).AddMinutes(-20) } -ErrorAction SilentlyContinue | Where-Object { $_.Level -in 1, 2, 3 -or $_.Id -in 1074, 6005, 6006, 6008, 7001, 7002 } | Select-Object -First 25 | ForEach-Object { "  $($_.TimeCreated.ToString('HH:mm:ss')) $($_.ProviderName) $($_.Id): $(("$($_.Message)" -replace '\s+', ' ').Trim())" } | ForEach-Object { $_.Substring(0, [Math]::Min(260, $_.Length)) }
    )
    $say | Set-Content C:\state.txt -Encoding UTF8
    try { Invoke-WebRequest 'http://10.0.2.2:8099/state.txt' -Method Put -InFile C:\state.txt -UseBasicParsing | Out-Null } catch { }
}
