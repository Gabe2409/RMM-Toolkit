#Requires -Version 5.1
<#
.SYNOPSIS
    Asks both scanners of Microsoft for their opinion on a THROW-AWAY Windows machine.
    The only "malware" is EICAR, the harmless text that every scanner recognises for tests.
    Microsoft Safety Scanner is downloaded from Microsoft for this.
#>
param([Parameter(Mandatory)][ValidateSet('Defender', 'SafetyScanner')][string]$Part)
. (Join-Path $PSScriptRoot 'PcState.ps1')
$outRoot = Join-Path $env:TEMP 'rmmtk-opinion'; Remove-Item $outRoot -Recurse -Force -ErrorAction SilentlyContinue
$eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
$s = Get-MpComputerStatus -ErrorAction SilentlyContinue
$s | Select-Object AMServiceEnabled, AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureAge, IsTamperProtected | Format-List | Out-String | Write-Host
Write-Host "  exceptions: $((Get-MpPreference -ErrorAction SilentlyContinue).ExclusionPath -join '; ')"
$say = { param($r) $r.Text | Where-Object { $_ -match '\S' } | Select-Object -Last 40 | ForEach-Object { Write-Host "  $_" }; Get-ChildItem $r.Dir -Filter '*-output.txt' -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  --- $($_.Name)"; Get-Content $_.FullName | Select-Object -First 60 | ForEach-Object { Write-Host "    $_" } } }

# A folder Defender was told to ignore, as attackers do. The exceptions GitHub made for its whole drives go first.
if ($Part -eq 'Defender' -and $s -and $s.AMServiceEnabled) {
    # Microsoft's scanners take provjobd.exe, with which GitHub steers its machines, for Trojan:Win32/Gracing. Defender would remove it, and the machine never answers again.
    $sw = [Diagnostics.Stopwatch]::StartNew(); $ids = @(Get-MpThreatCatalog -ErrorAction SilentlyContinue | Where-Object { $_.ThreatName -like 'Trojan:Win32/Gracing*' } | ForEach-Object { $_.ThreatID })
    if ($ids) { Set-MpPreference -ThreatIDDefaultAction_Ids $ids -ThreatIDDefaultAction_Actions @($ids | ForEach-Object { 6 }) }
    Write-Host "  left alone here: $($ids -join ', ') -> $((Get-MpPreference).ThreatIDDefaultAction_Actions -join ', ') ($([int]$sw.Elapsed.TotalSeconds) s)"
    foreach ($x in @((Get-MpPreference).ExclusionPath)) { if ($x) { Remove-MpPreference -ExclusionPath $x -ErrorAction SilentlyContinue } }
    $dir = 'C:\rmmtk-ignored'; New-Item -ItemType Directory $dir -Force | Out-Null; Add-MpPreference -ExclusionPath $dir
    Start-Sleep 3; [IO.File]::WriteAllText("$dir\test.com", $eicar)
    $sw = [Diagnostics.Stopwatch]::StartNew(); $r = Invoke-Toolkit 'Second-Opinion.ps1' '-MaxMinutes 10'; & $say $r
    Write-Host "  took $([int]$sw.Elapsed.TotalSeconds) s, exit $($r.Exit), $($r.Errors) errors"
    Check ($r.Errors -eq 0 -and $r.Exit -eq 2 -and $r.Result.Tool -eq 'Scanner' -and $r.Result.Verdict -eq 'Red') "Defender: $($r.Result.NextStep)"
    Check (@($r.Result.Findings | Where-Object { $_.Severity -eq 'High' -and $_.Title -match 'EICAR.*told to ignore' }).Count -eq 1) 'Defender: looks into the folder it was told to ignore'
    Check (Test-Path "$dir\test.com") 'Defender: only lists what is there'
    Remove-Item $dir -Recurse -Force; Remove-MpPreference -ExclusionPath $dir
    $r = Invoke-Toolkit 'Second-Opinion.ps1' '-MaxMinutes 20'; & $say $r
    Check ($r.Errors -eq 0 -and $r.Exit -eq 0 -and $r.Result.Verdict -eq 'Green') "Defender, clean PC: $($r.Result.NextStep)"
    $t = Invoke-Toolkit 'RMM-Triage.ps1' '-SkipFileSweep'
    Check (@($t.Result.Findings | Where-Object { $_.Title -match '^Second opinion of .*found nothing' }).Count -eq 1) 'the next scan mentions it'
} elseif ($Part -eq 'Defender') { Write-Host '  Defender does not run on this machine' }
if ($Part -eq 'Defender') { Complete-Test }

$ms = Join-Path $root 'msert.exe'
[IO.File]::WriteAllText($ms, 'MZ not a real one'); $r = Invoke-Toolkit 'Second-Opinion.ps1' '-Scanner SafetyScanner'
Check ($r.Exit -eq 17 -and "$($r.Text)" -match 'not signed by Microsoft') 'Safety Scanner: a file that only has its name is not started'
Remove-Item $ms
$r = Invoke-Toolkit 'Second-Opinion.ps1' '-Scanner SafetyScanner'; Check ($r.Exit -eq 17 -and "$($r.Text)" -match 'There is no msert\.exe') 'Safety Scanner: says how to get it'
$ProgressPreference = 'SilentlyContinue'
try { Invoke-WebRequest 'https://go.microsoft.com/fwlink/?LinkId=212732' -OutFile $ms -UseBasicParsing } catch { Write-Host "  download: $($_.Exception.Message)" }
if (Test-Path $ms) {
    $f = Get-Item $ms; Write-Host "  msert.exe: $([int]($f.Length / 1MB)) MB, $($f.VersionInfo.FileVersion), $((Get-AuthenticodeSignature $ms).SignerCertificate.Subject)"
    $dir = "$env:SystemDrive\Users\Public\Documents\rmmtk"; New-Item -ItemType Directory $dir -Force | Out-Null; [IO.File]::WriteAllText("$dir\test.com", $eicar)
    $sw = [Diagnostics.Stopwatch]::StartNew(); $r = Invoke-Toolkit 'Second-Opinion.ps1' '-Scanner SafetyScanner -MaxMinutes 30'; & $say $r
    Write-Host "  took $([int]$sw.Elapsed.TotalSeconds) s, exit $($r.Exit), $($r.Errors) errors"
    Check ($r.Errors -eq 0 -and $r.Exit -in 0, 2 -and $r.Result.Tool -eq 'Scanner') "Safety Scanner: $($r.Result.NextStep)"
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item $ms -Force
}
Complete-Test
