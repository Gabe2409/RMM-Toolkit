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
public static int Forget() { bool was; RtlAdjustPrivilege(13, true, false, out was); int purge = 4; return NtSetSystemInformation(80, ref purge, 4); }   // 13 = profile single process, 80/4 = purge the standby list
'@
    foreach ($n in 1..3) { foreach ($v in @('before', $Old), @('now', $root)) { $e = [Rmmtk.Memory]::Forget(); if ($e) { throw "Windows' file memory could not be emptied: $e" }; Measure-Scan "$($v[0]), from the disk, round $n" $v[1] } }
    Measure-Scan 'before, from memory' $Old
} else { Measure-Scan 'now' }
Measure-Scan 'now, from memory'

Say "`nPieces"
Get-Time 'modules' { Get-ChildItem $lib -Filter *.psm1 | ForEach-Object { Import-Module $_.FullName -Force -DisableNameChecking } }
$programs = @(Get-ChildItem $env:ProgramFiles -Recurse -Include *.exe, *.dll -ErrorAction SilentlyContinue | Where-Object { $_.Length -gt 50KB } | Select-Object -First 4000 | Get-Random -Count 240 -SetSeed 2 | ForEach-Object { $_.FullName })
$part = { param($n) for ($i = $n; $i -lt $programs.Count; $i += 4) { $programs[$i] } }
Get-Time "who made $($programs.Count / 4) programs, one by one" { foreach ($p in (& $part 0)) { [void](Get-FileIdentity $p) } }
Get-Time 'the same number of others at once' { Read-IdentitiesAhead (& $part 1) }
Get-Time "signature of $($programs.Count / 4) programs, one by one" { foreach ($p in (& $part 2)) { [void](Get-SignatureSummary $p) } }
Get-Time 'the same number of others at once' { Read-SignaturesAhead (& $part 3) }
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
