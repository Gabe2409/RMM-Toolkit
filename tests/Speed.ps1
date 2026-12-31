#Requires -Version 5.1
<#
    Measures where the time of a scan goes. Reads only, changes nothing, except with
    -Fill: that makes a big user folder first, for THROW-AWAY machines.
    -Old: folder of another version, scanned in turns with this one; empties Windows' file memory before each scan (needs -Fill).
    The result (-Result: also in this file) holds times and counts, no names from the PC.
#>
param([switch]$Fill, [int]$Folders = 45000, [string]$Old = '', [string]$Result = '')
$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 2.0
$root = Split-Path -Parent $PSScriptRoot; $lib = Join-Path $root 'lib'; $work = Join-Path $env:TEMP 'rmmtk-speed'
function Say([string]$Text) { Write-Host $Text; if ($Result) { [IO.File]::AppendAllText($Result, "$Text`r`n") } }      # at once, so that it stays when something ends this halfway
trap { Write-Host $_.Exception.Message; Say "Stopped at line $($_.InvocationInfo.ScriptLineNumber): $($_.FullyQualifiedErrorId)"; exit 1 }
function Get-Time([string]$What, [scriptblock]$Do) {
    $c = [Diagnostics.Stopwatch]::StartNew(); $r = & $Do
    Say ('  {0,8:n2} s  {1}{2}' -f $c.Elapsed.TotalSeconds, $What, $(if ($r) { ": $r" }))
}
if (Test-Path $work) { throw "$work is there already" }
Say "$env:PROCESSOR_IDENTIFIER, $([Environment]::ProcessorCount) threads, PowerShell $($PSVersionTable.PSVersion), administrator: $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(544))"

if ($Fill) {
    if ($env:RMMTK_THROWAWAY_PC -ne 'yes') { throw 'Only for throw-away machines. Set RMMTK_THROWAWAY_PC=yes to run it.' }
    Add-Type -TypeDefinition 'using System.IO; public static class Fill { public static void Run(string at, int folders) { string[] n = { "index.js", "readme.md", "data.json", "photo.jpg", "notes.txt" }; for (int i = 0; i < folders; i++) { string d = Path.Combine(at, "p" + (i / 900), "q" + (i / 30 % 30), "r" + (i % 30)); Directory.CreateDirectory(d); foreach (string f in n) File.Create(Path.Combine(d, f)).Dispose(); if (i % 40 == 0) File.Create(Path.Combine(d, "tool" + i + ".exe")).Dispose(); } } }'
    Get-Time "made $Folders folders" { [Fill]::Run("$env:USERPROFILE\Projects", $Folders) }
    $src = @(Get-ChildItem "$env:ProgramFiles", "${env:ProgramFiles(x86)}" -Recurse -Filter *.exe -ErrorAction SilentlyContinue | Where-Object { $_.Length -gt 200KB } | Sort-Object Length -Descending | Select-Object -First 1500 | Get-Random -Count 300 -SetSeed 1)
    [void](New-Item -ItemType Directory "$env:USERPROFILE\Downloads" -Force); $i = 0
    Get-Time "copied $($src.Count) programs to Downloads" { foreach ($f in $src) { $script:i++; Copy-Item $f.FullName "$env:USERPROFILE\Downloads\setup$i.exe" }; '{0:n0} MB' -f (($src | Measure-Object Length -Sum).Sum / 1MB) }
}

function Measure-Scan([string]$Name, [string]$Kit = $root) {
    $out = Join-Path $work ($Name -replace '\W')
    Get-Time "the whole scan, $Name" { [void](& powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Kit\RMM-Triage.ps1" -IncludeBrowser -OutputRoot $out); "exit $LASTEXITCODE" }
    $log = Get-ChildItem $out -Recurse -Filter technician-log.txt | Select-Object -First 1
    foreach ($l in [IO.File]::ReadAllLines($log.FullName)) { if ($l -match '\] (Read in|Looked through|Seconds:) ') { Say "              $($l.Substring($l.IndexOf(']') + 2))" } }
}
Say "`nThe whole scan"
if ($Old -and $Fill) {
    Add-Type -Namespace Rmmtk -Name Memory -MemberDefinition @'
[DllImport("ntdll.dll")] static extern int NtSetSystemInformation(int what, ref int value, int length);
[DllImport("ntdll.dll")] static extern int RtlAdjustPrivilege(int privilege, bool on, bool thread, out bool was);
public static int Forget() { bool was; RtlAdjustPrivilege(13, true, false, out was); RtlAdjustPrivilege(5, true, false, out was); int e = 0; foreach (int step in new[] { 2, 3, 4 }) { int x = step; e |= NtSetSystemInformation(80, ref x, 4); } return e; }   // 80: empty the working sets, write what changed, purge the standby list
'@
    foreach ($n in 1..2) { foreach ($v in @('before', $Old), @('now', $root)) { $e = [Rmmtk.Memory]::Forget(); if ($e) { throw "Windows' file memory could not be emptied: $e" }; Measure-Scan "$($v[0]), from the disk, round $n" $v[1] } }
    Measure-Scan 'before, from memory' $Old
} else { Measure-Scan 'now' }
Measure-Scan 'now, from memory'

if ($Old -and $Fill) {
    Say "`nPieces from the disk, seconds of three rounds, each time in another order"
    $cfg0 = Get-Content (Join-Path $root 'config\ioc-watchlist.json') -Raw | ConvertFrom-Json
    $sw = @{ Roots = @("$env:USERPROFILE", 'C:\Users\Public', $env:ProgramData, "$env:SystemRoot\Temp"); ProgramNames = @($cfg0.recentProgramFileNames); BrowserDataNames = @($cfg0.browserDataFileNames); ExcludePattern = $cfg0.recentProgramExcludePattern; Since = (Get-Date).AddDays(-14); MaxSeconds = 600 }
    $oldMod = Import-Module "$Old\lib\RMMToolkit.Common.psm1" -Force -DisableNameChecking -PassThru -Prefix Old; $newMod = Import-Module "$lib\RMMToolkit.Common.psm1" -Force -DisableNameChecking -PassThru
    & $newMod { Import-FileTools }
    $down = @(Get-ChildItem "$env:USERPROFILE\Downloads" -Filter *.exe | ForEach-Object { $_.FullName })
    $ways = [ordered]@{ 'search, before' = { [void](& $oldMod { param($a) Invoke-FileSweep @a } $sw) } }
    foreach ($t in 1, 2, 4, 8) { $ways["search, $t threads"] = [scriptblock]::Create("
        `$w = New-Object RmmToolkit.FileSweep; `$none = [regex]'(?!)'; `$w.Hide = `$none; `$w.Program = [regex]'\.exe`$'; `$w.Browser = `$none; `$w.Exclude = `$none; `$w.Drop = `$none; `$w.Exe = `$none; `$w.OwnBrowser = `$none
        `$w.Prune = [regex]'^(node_modules|\.git|\.cache|WindowsApps|INetCache|WebCache|(Code |GPU|Shader|Dawn)?Cache(s|_Data)?|CacheStorage|Service Worker|IndexedDB|blob_storage|site-packages|WinSxS)`$'
        `$w.Since = (Get-Date).AddDays(-14); `$w.Depth = 6; `$w.MaxFolders = 200000; `$w.MaxSeconds = 600; `$w.Threads = $t; `$w.Run([string[]]`$sw.Roots)") }
    $ways['who made 300 downloads, before'] = { foreach ($f in $down) { [void](& $oldMod { param($f) $script:IdentityCache = @{}; Get-FileIdentity $f } $f) } }
    Add-Type -TypeDefinition 'public static class OneFile { public static void All(string[] f) { System.Threading.Tasks.Parallel.For(0, f.Length, new System.Threading.Tasks.ParallelOptions { MaxDegreeOfParallelism = 8 }, i => { try { System.Diagnostics.FileVersionInfo.GetVersionInfo(f[i]); } catch { } try { System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(f[i]); } catch { } }); } }'
    $ways['the same, at once, Windows way'] = { [OneFile]::All([string[]]$down) }
    $ways['who made 300 downloads, now'] = { [void][RmmToolkit.FileReader]::Makers([string[]]$down) }
    $times = @{}; $names = @($ways.Keys)
    foreach ($n in 0..2) { for ($i = 0; $i -lt $names.Count; $i++) { $w0 = $names[($i * 7 + $n * 4) % $names.Count]; $e = [Rmmtk.Memory]::Forget(); $k = [Diagnostics.Stopwatch]::StartNew(); & $ways[$w0]; $times[$w0] = @($times[$w0]) + @($k.Elapsed.TotalSeconds) } }
    foreach ($x in $names) { Say ('  {0,-34} {1}' -f $x, (($times[$x] | Where-Object { $_ } | ForEach-Object { '{0,6:n2}' -f $_ }) -join ' ')) }
    $diff = 0; $mk = [RmmToolkit.FileReader]::Makers([string[]]$down); for ($i = 0; $i -lt $down.Count; $i++) { $o = ''; try { $o = [Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($down[$i]).Subject } catch { }; if ($o -cne "$($mk[$i][4])") { $diff++; if ($diff -lt 5) { Say "  signer differs: '$o' / '$($mk[$i][4])', $((Get-AuthenticodeSignature $down[$i]).Status), $(Split-Path $down[$i] -Leaf)" } } }
    Say "  signers that differ between Windows' function and the short way: $diff of $($down.Count)"
}

Say "`nPieces"
Get-Time 'modules' { Get-ChildItem $lib -Filter *.psm1 | ForEach-Object { Import-Module $_.FullName -Force -DisableNameChecking } }
$programs = @(Get-ChildItem $env:ProgramFiles -Recurse -Include *.exe, *.dll -ErrorAction SilentlyContinue | Where-Object { $_.Length -gt 50KB } | Select-Object -First 4000 | Get-Random -Count 240 -SetSeed 2 | ForEach-Object { $_.FullName })
$part = { param($n) for ($i = $n; $i -lt $programs.Count; $i += 4) { $programs[$i] } }
Get-Time "who made $($programs.Count / 4) programs, one by one" { foreach ($p in (& $part 0)) { [void](Get-FileIdentity $p) } }
Get-Time 'the same number of others at once' { Read-IdentitiesAhead (& $part 1) }
Get-Time "signature of $($programs.Count / 4) programs, one by one" { foreach ($p in (& $part 2)) { [void](Get-SignatureSummary $p) } }
Get-Time 'the same number of others at once' { Read-SignaturesAhead (& $part 3) }
$logs = @('Windows PowerShell', 400, 4), @('Microsoft-Windows-PowerShell/Operational', 4104, 3); $from = (Get-Date).AddDays(-30)
foreach ($n in 1, 2) {
    Get-Time "log of what PowerShell ran, with Get-WinEvent, round $n" { $script:slow = @(foreach ($l in $logs) { foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = $l[0]; Id = $l[1]; Level = $l[2]; StartTime = $from } -MaxEvents 5000 -ErrorAction SilentlyContinue)) { "$($e.RecordId) $(@($e.Properties)[2].Value)" } }); "$($slow.Count) entries" }
    Get-Time "the same without the messages, round $n" { $script:quick = @(foreach ($l in $logs) { foreach ($e in @(Read-LogEvent $l[0] $l[1] $l[2] $from 5000)) { "$($e.RecordId) $(@($e.Properties)[2].Value)" } }); "$($quick.Count) entries, in one list only: $(@(Compare-Object $slow $quick).Count)" }
}
Get-Time 'scripts that ran' { "$(@(Get-ScriptRuns -Since $from -Watchlist (Get-Content (Join-Path $root 'config\ioc-watchlist.json') -Raw | ConvertFrom-Json)).Count) worth telling" }
$cfg = Import-ToolkitConfig -ConfigDir (Join-Path $root 'config')
$c = $null; Get-Time 'services, programs, tasks' { $script:c = Invoke-ParallelCollect -Work (Get-ToolSnapshotWork) -Modules @("$lib\RMMToolkit.Common.psm1", "$lib\RMMToolkit.Tools.psm1") }
$snap = New-ToolSnapshot -Collected $c -Files @(Get-LooseProgramPaths | Select-Object -First 300)
Get-Time 'folders of remote tools' { "$(@(Find-ToolFolders -Index $cfg.Index).Count) found" }
foreach ($n in 'which remote tools are here', 'again, every file known') { Get-Time $n { "$(@(Resolve-RemoteTools -Snapshot $snap -Index $cfg.Index -Catalog $cfg.Catalog).Count) found" } }
foreach ($q in 'Services', 'Processes', 'Uninstall', 'Msi', 'Tasks', 'Files') {
    $one = $snap.PSObject.Copy(); foreach ($x in 'Services', 'Processes', 'Uninstall', 'Msi', 'Tasks', 'RunKeys', 'Startup', 'Files', 'Connections') { if ($x -ne $q) { $one.$x = @() } }
    Get-Time "again, only $q" { [void](Resolve-RemoteTools -Snapshot $one -Index $cfg.Index -Catalog $cfg.Catalog); $one.$q.Count }
}
Remove-Item $work -Recurse -Force      # made above
Say "`nAll checks passed"
