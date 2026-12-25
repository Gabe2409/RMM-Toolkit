#Requires -Version 5.1
<#
.SYNOPSIS
    The real thing on a THROW-AWAY Windows machine: installs ScreenConnect's own
    server from its maker, lets it build a client installer like the ones scammers
    send, installs that client, then checks that the toolkit finds the client,
    removes it without a trace, and never touches the server.
#>
param([string]$ServerMsi = '')
. (Join-Path $PSScriptRoot 'PcState.ps1')
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
$ProgressPreference = 'SilentlyContinue'

# --- The server ------------------------------------------------------------
# Only what its maker offers openly on its own download page
$urls = @($ServerMsi) + @(foreach ($page in 'https://www.screenconnect.com/download', 'https://www.screenconnect.com/download/archive') {
    try {
        $r = Invoke-WebRequest $page -UseBasicParsing -TimeoutSec 60
        $links = @($r.Links | ForEach-Object { [string]$_.href } | Where-Object { $_ -match 'download|\.msi|\.zip|cloudfront' } | Select-Object -Unique)
        Write-Host "$page -> $($r.Content.Length) characters. Links: $($links -join ' | ')"
        foreach ($m in [regex]::Matches($r.Content, '.{0,200}_Release\.(msi|zip).{0,200}')) { Write-Host "  ... $($m.Value)" }
        foreach ($m in [regex]::Matches(($r.Content -replace '<script.*?</script>|<style.*?</style>|<[^>]+>', ' ' -replace '\s+', ' '), '.{0,160}(licen[sc]e key|Stable release|Windows installer).{0,200}', 'IgnoreCase')) { Write-Host "  text: $($m.Value)" }
        $links | Where-Object { $_ -match '\.msi$' } | ForEach-Object { ([uri]::new([uri]$page, $_)).AbsoluteUri }
    } catch { Write-Host "$page -> $($_.Exception.Message)" }
}) | Where-Object { $_ } | Select-Object -Unique
$msi = Join-Path $env:TEMP 'sc-server.msi'
foreach ($u in ($urls | Select-Object -First 3)) { try { Invoke-WebRequest $u -OutFile $msi -UseBasicParsing -TimeoutSec 300; Write-Host "Downloaded $u, $((Get-Item $msi).Length) bytes, signature $((Get-AuthenticodeSignature $msi).Status) $((Get-AuthenticodeSignature $msi).SignerCertificate.Subject)"; break } catch { Write-Host "$u -> $($_.Exception.Message)" } }
if ((Test-Path $msi) -and (Get-AuthenticodeSignature $msi).Status -ne 'Valid') { Remove-Item $msi }
if (-not (Test-Path $msi)) { Write-Host 'SKIP  the ScreenConnect server could not be downloaded'; exit 0 }
$x = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart /l*v `"$env:TEMP\sc-server.log`"" -Wait -PassThru
Write-Host "Server installed: exit $($x.ExitCode)"
Start-Sleep 25
$services = @(Get-Service | Where-Object { $_.Name -like 'ScreenConnect*' })
$services | ForEach-Object { Write-Host "  $($_.Name) [$($_.Status)] $((Get-CimInstance Win32_Service -Filter "Name='$($_.Name)'").PathName)" }
if (-not $services) { Get-Content "$env:TEMP\sc-server.log" -Tail 30; Write-Host 'SKIP  the server did not install'; exit 0 }

# --- The client it hands out ----------------------------------------------
$client = Join-Path $env:TEMP 'Invitation.msi'
foreach ($path in 'Bin/ScreenConnect.ClientSetup.msi?e=Access&y=Guest&c=Test&c=&c=&c=&c=&c=&c=&c=', 'Bin/ConnectWiseControl.ClientSetup.msi?e=Access&y=Guest', 'Bin/ScreenConnect.ClientSetup.exe?e=Access&y=Guest') {
    try { Invoke-WebRequest "http://localhost:8040/$path" -OutFile $client -UseBasicParsing -TimeoutSec 120; $head = [IO.File]::ReadAllBytes($client)[0..3] -join ' '; Write-Host "$path -> $((Get-Item $client).Length) bytes, starts with $head"; if ($head -eq '208 207 17 224') { break } } catch { Write-Host "$path -> $($_.Exception.Message)" }
}
$withServer = Get-PcState
$x = Start-Process msiexec.exe -ArgumentList "/i `"$client`" /qn /norestart /l*v `"$env:TEMP\sc-client.log`"" -Wait -PassThru
Write-Host "Client installed: exit $($x.ExitCode)"
Start-Sleep 15
$svc = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -like 'ScreenConnect Client*' })
$svc | ForEach-Object { Write-Host "  $($_.Name) [$($_.State)] $($_.PathName)" }
if (-not $svc) { Get-Content "$env:TEMP\sc-client.log" -Tail 30; Write-Host 'SKIP  no client could be installed'; exit 0 }
$with = Get-PcState
$added = Compare-State $withServer $with
Write-Host "`n--- What the client added ($($added.Count)) ---"; $added | ForEach-Object { Write-Host "  + $_" }

# --- Find, preview, remove, compare -----------------------------------------
$t = Invoke-Toolkit 'RMM-Triage.ps1' '-SkipFileSweep'
$t.Text | Where-Object { $_ -match 'ScreenConnect|Read in|!!|FullyQualifiedErrorId' } | Select-Object -First 40 | ForEach-Object { Write-Host "  $_" }
$id = if ($svc[0].Name -match '\(([0-9a-f]{16})\)') { $Matches[1] }
Check (@($t.Result.Instances).Count -eq 1 -and $t.Result.Instances[0].Id -eq $id) "scan: finds the one client ($id), not the server"
Check (@($t.Result.Findings | Where-Object { $_.Title -match 'ScreenConnect SERVER' }).Count -eq 1) 'scan: says that this PC runs a server'
Check ($t.Errors -eq 0) 'scan: no PowerShell errors'
$p = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' "-ClientId $id -WhatIf"
$p.Text | Where-Object { $_ -match 'WHATIF|not run|FullyQualified|^At ' } | ForEach-Object { Write-Host "  $_" }
Check ($p.Exit -eq 0 -and $p.Errors -eq 0) 'preview: works'
Check ((Compare-State (Get-PcState) $with).Count -eq 0) 'preview: changed nothing'
$c = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' "-ClientId $id -Force"
$c.Text | Where-Object { $_ -match ' \| |REMAINING|AT THE RESTART|FullyQualified|^At |Exception' } | ForEach-Object { Write-Host "  $_" }
Check ($c.Exit -eq 0 -and $c.Errors -eq 0) "removal: nothing left by its own check (exit $($c.Exit))"
$waits = Compare-WithBefore $withServer
Check (@($services | Where-Object { (Get-Service $_.Name -ErrorAction SilentlyContinue).Status -eq 'Running' }).Count -eq @($services).Count) 'removal: every service of the server still runs'
$v = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' "-VerifyOnly -ClientId $id"
Check ($v.Exit -eq 0 -or $waits.Count) "verify: clean (exit $($v.Exit))"
# Without a client there is nothing to do, and still the server is safe
$z = Invoke-Toolkit 'ScreenConnect-Cleanup.ps1' '-AllInstances -Force'
$z.Text | Where-Object { $_ -match ' \| |WARN|ERROR' } | ForEach-Object { Write-Host "  $_" }
$gone = Compare-State (Get-PcState) $withServer
$gone | ForEach-Object { Write-Host "  LOST $_" }
Check ($gone.Count -eq 0) 'a second removal leaves the server alone'
Complete-Test
