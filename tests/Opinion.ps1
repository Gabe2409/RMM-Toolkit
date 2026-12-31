#Requires -Version 5.1
<#
.SYNOPSIS
    Asks both scanners of Microsoft for their opinion on a THROW-AWAY Windows machine.
    The only "malware" is EICAR, the harmless text that every scanner recognises for tests.
    Microsoft Safety Scanner is downloaded from Microsoft by the toolkit itself.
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

# Another virus protection is in charge, as on most PCs in a shop: then the toolkit fetches Microsoft Safety Scanner by itself
$ms = Join-Path $root 'msert.exe'; [IO.File]::WriteAllText($ms, 'MZ not a real one')
foreach ($m in 'Common', 'Settings', 'OneClick', 'Report') { Import-Module (Join-Path $root "lib\RMMToolkit.$m.psm1") -DisableNameChecking }
$bait = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\rmmtk-test.com"; [IO.File]::WriteAllText($bait, $eicar)
Check (Test-Path $bait) 'planted: a harmless test virus among the programs that start by themselves'
$server = (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1
if ($server) {
    # Windows Server has no list of virus protection, so one can be made up
    $ns = ([wmiclass]'root:__Namespace').CreateInstance(); $ns.Name = 'SecurityCenter2'; [void]$ns.Put()
    $c = New-Object Management.ManagementClass 'root\SecurityCenter2', '', $null; $c['__CLASS'] = 'AntiVirusProduct'
    $c.Properties.Add('instanceGuid', [Management.CimType]::String, $false); $c.Properties['instanceGuid'].Qualifiers.Add('key', $true); $c.Properties.Add('displayName', [Management.CimType]::String, $false); $c.Properties.Add('productState', [Management.CimType]::UInt32, $false); [void]$c.Put()
    $i = $c.CreateInstance(); $i['instanceGuid'] = '{11111111-2222-3333-4444-555555555555}'; $i['displayName'] = 'Sample Antivirus'; $i['productState'] = 0x061100; [void]$i.Put()
    Check (@(Get-OtherProtection)[0].Name -eq 'Sample Antivirus') 'planted: another virus protection that says it is in charge'
    . (Join-Path $PSScriptRoot 'UseWindow.ps1')
    # A job without a remote tool: nothing has to go offline or restart, so it is about the virus scan alone
    $ad = "$env:LOCALAPPDATA\WaveBrowser"; New-Item -ItemType Directory $ad -Force | Out-Null; Copy-Item "$env:SystemRoot\System32\PING.EXE" "$ad\wavebrowser.exe"
    $un = New-Item 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WaveBrowser' -Force; New-ItemProperty $un.PSPath -Name DisplayName -Value 'Wave Browser' | Out-Null; New-ItemProperty $un.PSPath -Name InstallLocation -Value $ad | Out-Null
    Use-Window $outRoot {
        [void](& $wait 'Scan this PC' 30); & $click 'BtnMain'
        Check ((& $wait 'Unwanted software|found|Settings' 300) -match 'Unwanted software|Unwanted remote') "window: finds the unwanted browser ($(& $text 'TxtTitle'))"
        $box = $win.Find('id', 'ChkVirus'); Check ([bool]$box) 'window: offers a virus scan at the end'; $box.Toggle(); Start-Sleep 1
        Check ((Get-MySettings -ConfigDir "$root\config").virusScan) 'window: remembers that choice for the next PC'
        & $click 'BtnMain'; [void](& $answer 1)
        # Defender runs here next to the made-up protection and is switched off, so the job puts that right and wants a restart
        $title = & $wait '^Virus scan|^Restart' 400; if ($title -match '^Restart') { & $click 'BtnAlso'; $title = & $wait '^Virus scan' 400 }
        Check ($title -match '^Virus scan') "window: the virus scan starts by itself after the job ($title)"; if ($title -notmatch '^Virus scan') { & $show; return }
        for ($k = 0; $k -lt 60 -and ($busy = & $text 'TxtBusy') -notmatch 'Downloading Microsoft|Safety Scanner is scanning'; $k++) { Start-Sleep -Milliseconds 500 }; Check ($busy -match 'Downloading Microsoft|Safety Scanner is scanning') "window: $busy"      # a fast connection has it in 3 seconds
        $title = & $wait '^Scanning|^Check with|^No unwanted|^Action' 1700; Check ($title -match '^Scanning') "window: what it found gets a new scan ($title)"
        $title = & $wait '^Check with|^No unwanted|^Action|^Unwanted' 400; Write-Host "  at the end: $title, $(& $text 'BtnMain')"
    }
    Check (-not (Test-Path $ad)) 'the browser is gone'
    $run = @(Get-ToolkitResults -OutputRoot $outRoot | Sort-Object { [datetime]$_.Time }); $scan = @($run | Where-Object { $_.Tool -eq 'Triage' })[-1]; $opinion = @($run | Where-Object { $_.Tool -eq 'Scanner' })[-1]
    Write-Host "  $(@($run | ForEach-Object { "$($_.Tool) $($_.Verdict)" }) -join ', ')"
    Check (@(Get-ChildItem $outRoot -Recurse -Filter report.html).Count -gt 0) 'the report is made after the virus scan'
} else {
    $r = Invoke-Toolkit 'Second-Opinion.ps1' '-Scanner SafetyScanner -MaxMinutes 30'; & $say $r; $opinion = $r.Result
    $scan = (Invoke-Toolkit 'RMM-Triage.ps1' '-SkipFileSweep').Result
}
$f = Get-Item $ms; Write-Host "  msert.exe: $([int]($f.Length / 1MB)) MB, $($f.VersionInfo.FileVersion), $($f.VersionInfo.OriginalFilename), $((Get-AuthenticodeSignature $ms).SignerCertificate.Subject)"
Check ($f.Length -gt 50MB -and -not (Test-Path "$ms.new")) 'a file that only has its name was replaced by the real one from Microsoft'
Check ($opinion.ExitCode -eq 2 -and @($opinion.Targets)[0] -eq 'Microsoft Safety Scanner') "Safety Scanner: $($opinion.NextStep)"
$hit = @($scan.Findings | Where-Object { $_.Category -eq 'Virus scan' -and $_.Title -like '*EICAR*rmmtk-test.com' })[0]
foreach ($x in @($scan.Findings | Where-Object { $_.Category -eq 'Virus scan' })) { Write-Host "  [$($x.Severity)] $($x.Title) | $($x.Detail) | fix $([bool](Get-Prop $x 'Fix'))" }
Check ($hit -and $hit.Fix -and -not $hit.Fix.On -and (Test-Path $bait)) 'the find is on the list with a tick that nobody set yet, and still there'
if ($hit) {
    $r = Invoke-Toolkit 'RMM-Fix.ps1' "-Id $($hit.Fix.Id) -Force -NoRestorePoint"; Check ($r.Exit -eq 0 -and -not (Test-Path $bait)) "ticked: it is gone ($($r.Result.NextStep))"
    $j = Get-JobSummary -Results @(Get-ToolkitResults -OutputRoot $outRoot); Write-Host "  on the sheet: $($j.Scanner.Text) | $(@(Format-FixedList $j.Fixed) -join '; ')"
    $r = Invoke-Toolkit 'RMM-Fix.ps1' "-Undo -Id $($hit.Fix.Id) -Force"; Check ($r.Exit -eq 0 -and (Test-Path $bait) -and [IO.File]::ReadAllText($bait) -eq $eicar) 'undone: it is back as it was'
    [IO.File]::WriteAllText($bait, 'something else'); $r = Invoke-Toolkit 'RMM-Fix.ps1' "-Id $($hit.Fix.Id) -Force -NoRestorePoint"; Check (Test-Path $bait) 'another file at the same place is not touched'
}
Remove-Item $bait, $ms -Force -ErrorAction SilentlyContinue
Complete-Test
