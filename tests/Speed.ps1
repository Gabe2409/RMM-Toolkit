#Requires -Version 5.1
<#
    Measures where the time of a scan goes. Reads only, changes nothing, except with
    -Fill: that makes a big user folder first, for THROW-AWAY machines.
    The result (-Result: also in this file) holds times and counts, no names from the PC.
#>
param([switch]$Fill, [int]$Folders = 45000, [string]$Out = (Join-Path $env:TEMP 'rmmtk-speed'), [string]$Result = '')
$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 2.0
$root = Split-Path -Parent $PSScriptRoot; $lib = Join-Path $root 'lib'
function Say([string]$Text) { Write-Host $Text; if ($Result) { [IO.File]::AppendAllText($Result, "$Text`r`n") } }      # at once, so that it stays when something ends this halfway
trap { Write-Host $_.Exception.Message; Say "Stopped at line $($_.InvocationInfo.ScriptLineNumber): $($_.FullyQualifiedErrorId)"; exit 1 }
function Get-Time([string]$What, [scriptblock]$Do) {
    $c = [Diagnostics.Stopwatch]::StartNew(); $r = & $Do; $s = $c.Elapsed.TotalSeconds
    Say ('  {0,8:n2} s  {1}{2}' -f $s, $What, $(if ($r) { ": $r" })); $script:last = $r
}
Say "$env:PROCESSOR_IDENTIFIER, $([Environment]::ProcessorCount) threads, PowerShell $($PSVersionTable.PSVersion), administrator: $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(544))"

if ($Fill) {
    if ($env:RMMTK_THROWAWAY_PC -ne 'yes') { throw 'Only for throw-away machines. Set RMMTK_THROWAWAY_PC=yes to run it.' }
    Add-Type -TypeDefinition 'using System.IO; public static class Fill { public static void Run(string at, int folders) { string[] n = { "index.js", "readme.md", "data.json", "photo.jpg", "notes.txt" }; for (int i = 0; i < folders; i++) { string d = Path.Combine(at, "p" + (i / 900), "q" + (i / 30 % 30), "r" + (i % 30)); Directory.CreateDirectory(d); foreach (string f in n) File.Create(Path.Combine(d, f)).Dispose(); if (i % 40 == 0) File.Create(Path.Combine(d, "tool" + i + ".exe")).Dispose(); } } }'
    Get-Time "made $Folders folders" { [Fill]::Run("$env:USERPROFILE\Projects", $Folders) }
    $src = @(Get-ChildItem "$env:ProgramFiles", "${env:ProgramFiles(x86)}" -Recurse -Filter *.exe -ErrorAction SilentlyContinue | Where-Object { $_.Length -gt 200KB } | Sort-Object Length -Descending | Select-Object -First 1500 | Get-Random -Count 300 -SetSeed 1)
    [void](New-Item -ItemType Directory "$env:USERPROFILE\Downloads" -Force); $i = 0
    Get-Time "copied $($src.Count) programs to Downloads" { foreach ($f in $src) { $script:i++; Copy-Item $f.FullName "$env:USERPROFILE\Downloads\setup$i.exe" }; '{0:n0} MB' -f (($src | Measure-Object Length -Sum).Sum / 1MB) }
}

Say "`nLoading"
Get-Time 'modules' { Get-ChildItem $lib -Filter *.psm1 | ForEach-Object { Import-Module $_.FullName -Force -DisableNameChecking } }
Get-Time 'names and rules' { $script:cfg = Import-ToolkitConfig -ConfigDir (Join-Path $root 'config') }
$wl = $cfg.Watchlist; $since = (Get-Date).AddDays(-14)

Say "`nSearching the user folders"
$roots = @(Get-UserProfileFolders) + @('C:\Users\Public', "$env:ProgramData", "$env:SystemRoot\Temp")
$arg = @{ Roots = $roots; HidingNames = @(Get-HelperPatterns $wl); ProgramNames = @($wl.recentProgramFileNames); BrowserDataNames = @($wl.browserDataFileNames); ExcludePattern = $wl.recentProgramExcludePattern; Since = $since; MaxSeconds = 600 }
$say = { param($x) "$($x.Files) files in $($x.Folders) folders; $($x.Hiding.Count) hiding, $($x.NewPrograms.Count) new, $($x.DropPrograms.Count) downloads, $($x.Archives.Count) zips, $($x.BrowserData.Count) browser, $($x.Drivers.Count) drivers" }
Get-Time 'compiling' { Add-Type -TypeDefinition ([IO.File]::ReadAllText("$lib\FileSweep.cs")) }
$rx = { param($l, $o = 'IgnoreCase, CultureInvariant, Compiled') New-Object regex($(if ($l) { ($l | ForEach-Object { "(?:$_)" }) -join '|' } else { '(?!)' }), [Text.RegularExpressions.RegexOptions]$o) }
$fast = {
    param($Where, $Threads, $Depth)
    $w = New-Object RmmToolkit.FileSweep
    $w.Hide = & $rx $arg.HidingNames; $w.Program = & $rx $arg.ProgramNames; $w.Browser = & $rx $arg.BrowserDataNames; $w.Exclude = & $rx $arg.ExcludePattern
    $w.Prune = & $rx '^(node_modules|\.git|\.cache|WindowsApps|INetCache|WebCache|(Code |GPU|Shader|Dawn)?Cache(s|_Data)?|CacheStorage|Service Worker|IndexedDB|blob_storage|site-packages|WinSxS)$'
    $w.Drop = & $rx '\\(Downloads|Desktop|Documents|Temp|Public|OneDrive[^\\]*|Videos|Music|Pictures)(\\|$)'; $w.Exe = & $rx '\.(exe|msi|com|scr)$'; $w.OwnBrowser = & $rx '\\(User Data|Firefox\\Profiles|Opera Software)(\\|$)'
    $w.Since = $since; $w.Depth = $Depth; $w.MaxFolders = 200000; $w.MaxSeconds = 600; $w.Threads = $Threads; $w.Run([string[]]$Where); $w
}
# The first look comes from the disk, later ones from memory. So each way gets its own part of the folders for the first look.
$sub = { param($l) foreach ($d in $l) { try { foreach ($x in (New-Object IO.DirectoryInfo $d).GetDirectories()) { if (-not ($x.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $x.FullName } } } catch { } } }
$third = @(& $sub @(& $sub @(& $sub @(Get-UserProfileFolders)))) | Get-Random -Count 1000000 -SetSeed 1
$part1 = @(for ($i = 0; $i -lt $third.Count; $i += 3) { $third[$i] }); $part2 = @(for ($i = 1; $i -lt $third.Count; $i += 3) { $third[$i] }); $part3 = @(for ($i = 2; $i -lt $third.Count; $i += 3) { $third[$i] })
$rate = { param($x, $clock) '{0} files in {1} folders, {2:n0} files a second' -f $x.Files, $x.Folders, ($x.Files / [Math]::Max(0.001, $clock.Elapsed.TotalSeconds)) }
Get-Time 'first look, as it is' { $k = [Diagnostics.Stopwatch]::StartNew(); $h = $arg.Clone(); $h.Roots = $part1; $h.Depth = 3; & $rate (Invoke-FileSweep @h) $k }
Get-Time 'first look, compiled, 4 threads' { $k = [Diagnostics.Stopwatch]::StartNew(); & $rate (& $fast $part2 4 3) $k }
Get-Time 'first look, compiled, 16 threads' { $k = [Diagnostics.Stopwatch]::StartNew(); & $rate (& $fast $part3 16 3) $k }
foreach ($n in 1, 2) { Get-Time "everything as it is, round $n" { $script:old = Invoke-FileSweep @arg; & $say $old } }
foreach ($t in 1, 2, 4, 8) { Get-Time "everything compiled, $t threads" { $script:new = & $fast $roots $t 6; & $say $new } }
foreach ($p in 'Hiding', 'NewPrograms', 'DropPrograms', 'Archives', 'Drivers') {
    $d = @(Compare-Object @($old.$p | ForEach-Object { $_.FullName } | Sort-Object) @($new.$p) | Select-Object -First 5); if ($d) { Say "  different, ${p}: $($d.Count) or more$(if ($Fill) { ': ' + (($d | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }) -join '; ') })" }
}

Say "`nIdentifying remote tools"
Get-Time 'reading services, programs, tasks' { $script:c = Invoke-ParallelCollect -Work (Get-ToolSnapshotWork) -Modules @("$lib\RMMToolkit.Common.psm1", "$lib\RMMToolkit.Tools.psm1") }
$loose = @($old.DropPrograms | Sort-Object CreationTime -Descending | Select-Object -First 300 | ForEach-Object { $_.FullName })
$snap = New-ToolSnapshot -Collected $c -Files $loose
# Who made these downloads? One after the other, and several at once; again each with its own files
Add-Type -TypeDefinition 'using System.Threading.Tasks; public static class Makers { public static void Run(string[] files, int threads) { Parallel.ForEach(files, new ParallelOptions { MaxDegreeOfParallelism = threads }, f => { try { System.Diagnostics.FileVersionInfo.GetVersionInfo(f); } catch { } try { System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(f); } catch { } }); } }'
foreach ($n in 0, 1, 2) { $threads = (1, 4, 12)[$n]; $mine = [string[]]@(for ($i = $n; $i -lt $loose.Count; $i += 3) { $loose[$i] }); if ($mine) { Get-Time "first look into $($mine.Count) downloads, $threads at once" { [Makers]::Run($mine, $threads) } } }
Say "  $($snap.Services.Count) services, $($snap.Processes.Count) running, $($snap.Uninstall.Count) installed, $($snap.Msi.Count) installer records, $($snap.Tasks.Count) tasks, $($snap.RunKeys.Count) startup entries, $($loose.Count) downloads"
Get-Time 'known folders' { "$(@(Find-ToolFolders -Index $cfg.Index).Count) found" }
$time = @{ N = 0; Clock = New-Object Diagnostics.Stopwatch }
$id = { param($p) $time.N++; $time.Clock.Start(); try { Get-FileIdentity $p } finally { $time.Clock.Stop() } }
foreach ($part in 'Services', 'Processes', 'Uninstall', 'Msi', 'Tasks', 'RunKeys', 'Startup', 'Files') {
    $one = $snap.PSObject.Copy(); foreach ($q in 'Services', 'Processes', 'Uninstall', 'Msi', 'Tasks', 'RunKeys', 'Startup', 'Files', 'Connections') { if ($q -ne $part) { $one.$q = @() } }
    $time.N = 0; $time.Clock.Reset()
    Get-Time "matching $part" { $x = @(Resolve-RemoteTools -Snapshot $one -Index $cfg.Index -Catalog $cfg.Catalog -Identity $id); '{0} tools; {1:n2} s of it to look into {2} files' -f $x.Count, $time.Clock.Elapsed.TotalSeconds, $time.N }
}
Get-Time "the same $($loose.Count) downloads again: version" { foreach ($p in $loose) { [void][Diagnostics.FileVersionInfo]::GetVersionInfo($p) } }
Get-Time "the same $($loose.Count) downloads again: signer" { foreach ($p in $loose) { try { [void][Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($p) } catch { } } }
$text = @($snap.Processes | ForEach-Object { $_.Name }) + @($snap.Services | ForEach-Object { $_.Name })
foreach ($f in 'processes', 'paths', 'names', 'products', 'signers', 'services') {
    $r = $cfg.Index.Fields[$f]; if (-not $r) { continue }; $fast = New-Object regex($r.ToString(), ([Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant, Compiled')); [void]$fast.IsMatch('x')
    $c1 = [Diagnostics.Stopwatch]::StartNew(); foreach ($t in $text) { [void]$r.IsMatch($t) }; $a = $c1.Elapsed.TotalMilliseconds; $c1.Restart(); foreach ($t in $text) { [void]$fast.IsMatch($t) }
    Say ('  rule {0,-9} {1} characters, {2} texts: {3:n0} ms, compiled {4:n0} ms' -f $f, $r.ToString().Length, $text.Count, $a, $c1.Elapsed.TotalMilliseconds)
}

Say "`nThe whole scan"
if (Test-Path $Out) { throw "$Out is there already" }
$before = Get-Date
Get-Time 'RMM-Triage.ps1 -IncludeBrowser' { [void](& powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$root\RMM-Triage.ps1" -IncludeBrowser -OutputRoot $Out); "exit $LASTEXITCODE" }
$log = Get-ChildItem $Out -Recurse -Filter technician-log.txt | Sort-Object LastWriteTime | Select-Object -Last 1
$lastTime = $before; $step = 'starting'
foreach ($l in [IO.File]::ReadAllLines($log.FullName)) {
    if ($l -match 'Read in|Looked through') { Say "  $($l.Substring(20))" }
    if ($l -match '^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) .*--- (.+) ---') { $now = [datetime]$Matches[1]; Say ('  {0,5:n0} s  {1}' -f ($now - $lastTime).TotalSeconds, $step); $lastTime = $now; $step = $Matches[2] }
}
if (Test-Path $Out) { Remove-Item $Out -Recurse -Force }      # the scan's own folder, made above

# The way WizTree does it: the drive's own list of files (NTFS), here only names and folders. Last, because a virus protection may object.
Say "`nThe drive's own list, as WizTree reads it"
Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices; using System.Text; using System.Text.RegularExpressions; using Microsoft.Win32.SafeHandles;
public static class DriveIndex {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sec, uint c, uint f, IntPtr t);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool DeviceIoControl(SafeFileHandle h, uint code, long[] i, int il, byte[] o, int ol, out int got, IntPtr ov);
    public static string Run(string drive, Regex hit) {
        using (SafeFileHandle h = CreateFileW(@"\\.\" + drive, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            if (h.IsInvalid) return "not possible, error " + Marshal.GetLastWin32Error();
            Dictionary<ulong, KeyValuePair<ulong, string>> dirs = new Dictionary<ulong, KeyValuePair<ulong, string>>(); List<KeyValuePair<ulong, string>> hits = new List<KeyValuePair<ulong, string>>();
            long[] ask = { 0, 0, long.MaxValue }; byte[] b = new byte[1 << 20]; int got, files = 0;
            while (DeviceIoControl(h, 0x900b3, ask, 24, b, b.Length, out got, IntPtr.Zero) && got > 8) {
                ask[0] = BitConverter.ToInt64(b, 0);
                for (int p = 8; p < got; p += BitConverter.ToInt32(b, p)) {
                    string name = Encoding.Unicode.GetString(b, p + BitConverter.ToUInt16(b, p + 58), BitConverter.ToUInt16(b, p + 56)); ulong up = BitConverter.ToUInt64(b, p + 16);
                    if ((BitConverter.ToUInt32(b, p + 52) & 0x10) != 0) dirs[BitConverter.ToUInt64(b, p + 8)] = new KeyValuePair<ulong, string>(up, name); else files++;
                    if (hit.IsMatch(name)) hits.Add(new KeyValuePair<ulong, string>(up, name));
                }
            }
            int whole = 0; foreach (KeyValuePair<ulong, string> x in hits) { string path = x.Value; ulong up = x.Key; KeyValuePair<ulong, string> d; int n = 0; while (dirs.TryGetValue(up, out d) && n++ < 100) { path = d.Value + "\\" + path; up = d.Key; } if (n > 0) whole++; }
            return files + " files, " + dirs.Count + " folders on the whole drive, " + hits.Count + " names of interest, last error " + Marshal.GetLastWin32Error();
        }
    }
}
'@
$names = & $rx (@($arg.HidingNames) + @($arg.ProgramNames) + @($arg.BrowserDataNames))
Get-Time "the drive's own list" { [DriveIndex]::Run($env:SystemDrive, $names) }
Say "`nAll checks passed"
