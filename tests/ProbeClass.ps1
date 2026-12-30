# Finds out which program swaps the two classes that point to nothing. Only for throw-away PCs.
if ($env:RMMTK_THROWAWAY_PC -ne 'yes') { throw 'Only for throw-away PCs' }
$root = [Microsoft.Win32.Registry]::LocalMachine
function Get-Pair {
    $k = $root.OpenSubKey('SOFTWARE\Classes\CLSID'); $r = @{}
    foreach ($n in $k.GetSubKeyNames()) {
        $x = try { $k.OpenSubKey($n) } catch { }; if (-not $x) { continue }
        $a = [string]$x.GetValue('AppID')
        if ($a -and -not $x.SubKeyCount -and $x.ValueCount -eq 1) { $y = $root.OpenSubKey("SOFTWARE\Classes\AppID\$a"); if ($y) { $y.Close() } else { $r[$n] = $a } }
        $x.Close()
    }
    $k.Close(); $r
}
$start = Get-Date
& auditpol.exe /set '/subcategory:{0CCE921E-69AE-11D9-BED3-505054503030}' /success:enable
$acl = Get-Acl -Path 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID' -Audit
$all = New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'
$acl.AddAuditRule((New-Object Security.AccessControl.RegistryAuditRule $all, 'Delete', 'ContainerInherit', 'None', 'Success'))
$acl.AddAuditRule((New-Object Security.AccessControl.RegistryAuditRule $all, 'CreateSubKey', 'None', 'None', 'Success'))
try { Set-Acl -Path 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID' -AclObject $acl -ErrorAction Stop; "Watching since $start, set up in $([int]((Get-Date) - $start).TotalSeconds) s" } catch { "Can't watch: $_" }
$pair = Get-Pair
foreach ($n in $pair.Keys) { $o = Get-Acl "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\$n"; "  $n -> $($pair[$n])  owner $($o.Owner); $(@($o.Access | Where-Object { -not $_.IsInherited } | ForEach-Object { "$($_.IdentityReference) $($_.RegistryRights)" }) -join ', ')" }
$check = {
    param($What) $now = Get-Pair; $gone = @($pair.Keys | Where-Object { -not $now.ContainsKey($_) }); $new = @($now.Keys | Where-Object { -not $pair.ContainsKey($_) })
    if ($gone -or $new) { "$((Get-Date).ToString('HH:mm:ss')) CHANGED after ${What}: gone $($gone -join ', '); new $($new -join ', ')" }; $script:pair = $now
}
$who = {
    param($Since) Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4663; StartTime = $Since } -ErrorAction SilentlyContinue | ForEach-Object {
        $e = $_; $d = @{}; foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$x.Name] = $x.'#text' }
        if ($d.ObjectName -match 'Classes\\CLSID') { "  $($e.TimeCreated.ToString('HH:mm:ss')) $($d.AccessMask) $($d.ObjectName) by $($d.ProcessName) ($($d.ProcessId)) as $($d.SubjectUserName)" }
    } | Select-Object -Last 60
}
$svc = @(Get-CimInstance Win32_Service | Where-Object { $_.State -eq 'Running' } | Sort-Object Name)
"$($svc.Count) services are running"
foreach ($s in $svc) {
    if ($s.Name -match '^(RpcSs|RpcEptMapper|DcomLaunch|BrokerInfrastructure|SystemEventsBroker|LSM|SamSs|EventLog|Power|PlugPlay|ProfSvc|gpsvc|Dnscache|Dhcp|nsi|BFE|mpssvc|LanmanWorkstation|LanmanServer|NlaSvc|netprofm|WinRM|vmic\w+|.*[Aa]zure.*|RdAgent|WindowsAzure\w*|provjobd.*|hosted-compute-agent|CoreMessagingRegistrar|KeyIso|CryptSvc|docker|Schedule|UserManager|WdNisSvc|WinDefend|SENS|iphlpsvc|hns|vmcompute|HvHost)$') { continue }
    $job = Start-Job { param($n) Restart-Service -Name $n -Force -ErrorAction Stop } -ArgumentList $s.Name
    $ok = Wait-Job $job -Timeout 15; $state = if ($ok) { $job.State } else { 'no answer' }; Remove-Job $job -Force
    $x = & $check "restart of $($s.Name) ($state)"; if ($x) { $x }
}
"$((Get-Date).ToString('HH:mm:ss')) all services done"
foreach ($t in 1..12) { Start-Sleep 5; $x = & $check 'waiting'; if ($x) { $x } }
'Who deleted (0x10000) or created (0x4) classes:'; & $who $start
'Programs running:'; (Get-Process | Select-Object -ExpandProperty Name -Unique) -join ' '
