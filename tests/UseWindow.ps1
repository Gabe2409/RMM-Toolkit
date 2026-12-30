# Shared by Integration.ps1 and Window.ps1. Needs $root (the toolkit's folder).
# Clicks through the real window from outside, the way a person would (UI Automation).
# Where Windows shows only the frame of a window to other programs, ClickFromInside.ps1 does the clicking.
if (-not ('Rmmtk.El' -as [type])) {
    # Windows brings the description of that interface along, in the file itself
    $uiaLib = Join-Path ([IO.Path]::GetFullPath($env:TEMP)) "rmmtk-uia-$PID.dll"
    Add-Type -TypeDefinition @"
using System; using System.IO; using System.Reflection; using System.Runtime.InteropServices;
namespace Rmmtk {
    public class Tlb : ITypeLibImporterNotifySink {
        [DllImport("oleaut32.dll", CharSet = CharSet.Unicode, PreserveSig = false)] static extern void LoadTypeLibEx(string file, int kind, [MarshalAs(UnmanagedType.Interface)] out object lib);
        public void ReportEvent(ImporterEventKind kind, int code, string text) { }
        public Assembly ResolveRef(object lib) { return null; }
        public static void Make(string from, string to) {
            object lib; LoadTypeLibEx(from, 2, out lib);
            new TypeLibConverter().ConvertTypeLibToAssembly(lib, to, TypeLibImporterFlags.None, new Tlb(), null, null, "UIAutomationClientLib", null).Save(Path.GetFileName(to));
        }
    }
}
"@
    [Rmmtk.Tlb]::Make("$env:SystemRoot\System32\UIAutomationCore.dll", $uiaLib)
    $uiaHow = New-Object CodeDom.Compiler.CompilerParameters; $uiaHow.GenerateInMemory = $true; $uiaHow.CompilerOptions = "/link:`"$uiaLib`""; $uiaHow.ReferencedAssemblies.AddRange(@('System.dll', 'System.Core.dll', 'Microsoft.CSharp.dll'))
    Add-Type -CompilerParameters $uiaHow -TypeDefinition @"
using System; using System.Collections.Generic; using System.Runtime.InteropServices; using UIAutomationClientLib;
namespace Rmmtk {
    public class El {      // one element on the screen
        static readonly IUIAutomation ui = new CUIAutomation();
        readonly IUIAutomationElement e;
        El(IUIAutomationElement x) { e = x; }
        public static El Root() { return new El(ui.GetRootElement()); }
        El First(int prop, object value, bool children) {
            try { IUIAutomationElement x = e.FindFirst(children ? TreeScope.TreeScope_Children : TreeScope.TreeScope_Descendants, ui.CreatePropertyCondition(prop, value)); return x == null ? null : new El(x); }
            catch (COMException) { return null; }      // gone, or not ready yet
        }
        public El Find(string how, string value, bool children) { return First(how == "id" ? 30011 : how == "name" ? 30005 : 30012, value, children); }
        public El Find(string how, string value) { return Find(how, value, false); }
        public El Row() { return First(30003, 50007, true); }
        public El[] All(bool children) {
            List<El> list = new List<El>();
            try { IUIAutomationElementArray a = e.FindAll(children ? TreeScope.TreeScope_Children : TreeScope.TreeScope_Descendants, ui.CreateTrueCondition()); for (int i = 0; i < a.Length; i++) list.Add(new El(a.GetElement(i))); } catch (COMException) { }
            return list.ToArray();
        }
        public string Name { get { try { return e.CurrentName ?? ""; } catch (COMException) { return ""; } } }
        public string Id { get { try { return e.CurrentAutomationId ?? ""; } catch (COMException) { return ""; } } }
        public string Class { get { try { return e.CurrentClassName ?? ""; } catch (COMException) { return ""; } } }
        public string Framework { get { try { return e.CurrentFrameworkId ?? ""; } catch (COMException) { return ""; } } }
        public int Kind { get { try { return e.CurrentControlType; } catch (COMException) { return 0; } } }
        public int ProcessId { get { try { return e.CurrentProcessId; } catch (COMException) { return 0; } } }
        object Can(int pattern) { object x = e.GetCurrentPattern(pattern); if (x == null) throw new InvalidOperationException("'" + Name + "' can't do that (" + pattern + ")"); return x; }
        public void Press() { ((IUIAutomationInvokePattern)Can(10000)).Invoke(); }
        public void Toggle() { ((IUIAutomationTogglePattern)Can(10015)).Toggle(); }
        public void Select() { ((IUIAutomationSelectionItemPattern)Can(10010)).Select(); }
        public void Type(string text) { ((IUIAutomationValuePattern)Can(10002)).SetValue(text); }
        public string Text { get { object x = e.GetCurrentPattern(10002); IUIAutomationValuePattern v = x as IUIAutomationValuePattern; return v == null ? Name : v.CurrentValue; } }
    }
}
"@
}
if (-not ('Rmmtk.Far' -as [type])) {
    # The same as El, by way of ClickFromInside.ps1: one file asks, one file answers
    Add-Type -TypeDefinition @"
using System; using System.Collections.Generic; using System.IO;
namespace Rmmtk {
    public class Seen { public string Name; public int Kind; }
    public class Far {
        static int n; readonly string dir, how = "", value = "", row = "";
        public Far(string talk) { dir = talk; }
        Far(Far win, string h, string v, string r) { dir = win.dir; how = h; value = v; row = r; }
        string[] Ask(string what, string text) {
            string id = (++n).ToString(), ask = Path.Combine(dir, "ask.txt"), answer = Path.Combine(dir, "answer-" + id + ".txt");
            bool asked = false; string[] a = null;
            for (int i = 0; i < 1200 && a == null; i++) {
                try {      // a virus scanner may be looking at a file right now: then again in a moment
                    if (!asked) { File.WriteAllLines(ask + ".tmp", new string[] { id, what, how, value, row, text }); File.Delete(ask); File.Move(ask + ".tmp", ask); asked = true; }
                    if (File.Exists(answer)) a = File.ReadAllLines(answer);
                } catch (IOException) { } catch (UnauthorizedAccessException) { }
                if (a == null) System.Threading.Thread.Sleep(50);
            }
            if (a != null) { if (a[0] == "error") throw new InvalidOperationException(a[1]); return a; }
            throw new TimeoutException("the window did not answer within a minute");
        }
        string Rest(string what) { string[] a = Ask(what, ""); return a.Length < 2 ? "" : string.Join("\r\n", a, 1, a.Length - 1); }
        void Do(string what, string text) { if (Ask(what, text)[0] != "ok") throw new InvalidOperationException("'" + value + "' is gone"); }
        public Far Find(string h, string v) { Far f = new Far(this, h, v, ""); return f.Ask("find", "")[0] == "ok" ? f : null; }
        public Far Row() { Far f = new Far(this, how, value, "row"); return f.Ask("find", "")[0] == "ok" ? f : null; }
        public Seen[] All(bool children) {
            List<Seen> list = new List<Seen>(); string[] a = Ask("all", "");
            for (int i = 1; i < a.Length; i++) { string[] x = a[i].Split(new char[] { '\t' }, 2); list.Add(new Seen { Kind = int.Parse(x[0]), Name = x[1] }); }
            return list.ToArray();
        }
        public string Name { get { return Rest("name"); } }
        public string Text { get { return Rest("text"); } }
        public void Press() { Do("press", ""); }
        public void Toggle() { Do("toggle", ""); }
        public void Select() { Do("select", ""); }
        public void Type(string text) { Do("type", text); }
    }
}
"@
}
$script:fromInside = $false
function Show-WhyNoWindow($Process) {
    # What is there instead: a message box, a crash, or just a slow PC
    $Process.Refresh(); $all = [Rmmtk.El]::Root().All($true)
    Write-Host "  NO WINDOW: session $([Diagnostics.Process]::GetCurrentProcess().SessionId), interactive $([Environment]::UserInteractive); program $(if ($Process.HasExited) { "ended with $($Process.ExitCode)" } else { "runs, $([int]$Process.TotalProcessorTime.TotalSeconds) s of work, title '$($Process.MainWindowTitle)'" })"
    Write-Host "  WINDOWS OPEN: $(@($all | ForEach-Object { "'$($_.Name)' ($($_.Class), $((Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue).Name))" }) -join '; ')"
    foreach ($e in $all) { if ($e.ProcessId -eq $Process.Id -and $e.Class -eq '#32770') { Write-Host "  IT SAYS: $(@($e.All($false) | ForEach-Object { $_.Name } | Where-Object { $_ }) -join ' | ')" } }
    $said = "$env:TEMP\rmmtk-window-said.txt"
    $try = Start-Process powershell.exe -PassThru -WindowStyle Hidden -RedirectStandardError $said -RedirectStandardOutput "$said.out" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$root\Toolkit-GUI.ps1`" -OutputRoot `"$env:TEMP\rmmtk-nothing`" -SavePicture `"$env:TEMP\rmmtk-window.png`""
    if (-not $try.WaitForExit(120000)) { & taskkill.exe /PID $try.Id /T /F *> $null; Write-Host '  Drawing it without showing it did not finish in 2 minutes' } else { Write-Host "  Drawing it without showing it: exit $($try.ExitCode), picture $(Test-Path "$env:TEMP\rmmtk-window.png")" }
    Get-Content $said, "$said.out" -ErrorAction SilentlyContinue | Where-Object { $_.Trim() } | Select-Object -First 20 | ForEach-Object { Write-Host "    $_" }
}
function Use-Window([string]$OutputRoot, [scriptblock]$Steps, [string]$More = '') {
    if ((Get-Content -Raw "$root\lib\RMMToolkit.Common.psm1") -match "function Get-ToolkitVersion { '([\d.]+)' }") { $version = $Matches[1] }
    $talk = Join-Path $env:TEMP "rmmtk-talk-$PID"; $p = $null
    $open = {
        $what = "`"$root\Toolkit-GUI.ps1`""
        if ($script:fromInside) { Remove-Item $talk -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $talk -Force | Out-Null; $what = "`"$root\tests\ClickFromInside.ps1`" -Talk `"$talk`"" }
        $x = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File $what -OutputRoot `"$OutputRoot`" $More" -PassThru -RedirectStandardError "$talk.err" -RedirectStandardOutput "$talk.out"
        $null = $x.Handle; $x
    }
    $see = {      # its frame, which is all that is needed to answer a message box
        $w = $null
        for ($i = 0; $i -lt 180 -and -not $w -and -not $p.HasExited; $i++) { Start-Sleep -Milliseconds 500; $w = [Rmmtk.El]::Root().Find('name', "RMM Toolkit $version - $env:COMPUTERNAME", $true) }
        if (-not $w) { Show-WhyNoWindow $p; throw 'the window did not open' }
        if ($i -gt 40) { Write-Host "  The window took $([int]($i / 2)) s to open" }
        $w
    }
    try {
        $p = & $open; $frame = & $see
        if (-not $script:fromInside) {
            for ($i = 0; $i -lt 10 -and $frame.Framework -ne 'WPF'; $i++) { Start-Sleep -Milliseconds 500 }
            if ($frame.Framework -ne 'WPF') { Write-Host "  This Windows shows other programs only the frame of the window ($($frame.Framework)): clicking from inside"; $script:fromInside = $true; & taskkill.exe /PID $p.Id /T /F *> $null; Start-Sleep 1; $p = & $open; $frame = & $see }
        }
        $win = if ($script:fromInside) { New-Object Rmmtk.Far $talk } else { $frame }
        # One element by its name in the layout, or by what is written on it
        $part  = { param($value, $how = 'id') $e = $null; for ($k = 0; $k -lt 10 -and -not $e; $k++) { if ($k) { Start-Sleep -Milliseconds 500 }; $e = $win.Find($how, $value) }; if (-not $e) { & $show; throw "the window has no $value" }; $e }
        # While the window redraws, Windows says for about a tenth of a second that something in it does not exist: look again
        $text  = { param($name) $t = ''; for ($k = 0; $k -lt 4 -and -not $t; $k++) { if ($k) { Start-Sleep -Milliseconds 150 }; $e = $win.Find('id', $name); if ($e) { $t = $e.Name } }; $t }
        $click = { param($name) (& $part $name).Press() }
        $wait  = { param($pattern, $seconds) $t = ''; for ($i = 0; $i -lt $seconds * 2; $i++) { $t = & $text 'TxtTitle'; if ($t -match $pattern) { break }; Start-Sleep -Milliseconds 500 }; $t }
        # A question of the window: 1 = OK, 2 = Cancel, 6 = Yes, 7 = No
        $answer = { param($button) for ($i = 0; $i -lt 20; $i++) { Start-Sleep -Milliseconds 300; $box = $frame.Find('class', '#32770'); if ($box) { $b = $box.Find('id', "$button"); if ($b) { $b.Press(); return $true } } }; $false }
        # What a person would see, for when a step fails
        $show  = {
            Write-Host "  ON SCREEN: $(@($win.All($false) | Where-Object { $_.Name -and $_.Kind -in 50000, 50019, 50020, 50032 } | ForEach-Object { $_.Name } | Select-Object -Unique -First 60) -join ' | ')"
            $e = $win.Find('id', 'TabLog'); if ($e) { $e.Select(); Start-Sleep 1 }
            $e = $win.Find('id', 'TxtLog'); if ($e) { Write-Host "  LOG: $($e.Text)" }
        }
        $failed = $script:fail
        & $Steps
        if ($script:fail -ne $failed) { & $show }
    } catch {
        # Without this the test would go on and end with "All checks passed"
        Check $false "window: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber); $(if (-not $p) { 'not started' } elseif ($p.HasExited) { "its program ended with $($p.ExitCode)" } else { 'its program still runs' }))"
        Write-Host "  AT: $($_.ScriptStackTrace -replace '\r?\n', ' < ')"
        Get-Content "$talk\stuck.txt", "$talk.err", "$talk.out" -ErrorAction SilentlyContinue | Where-Object { $_.Trim() } | Select-Object -First 60 | ForEach-Object { Write-Host "  IT SAYS: $_" }
    } finally { if ($p -and -not $p.HasExited) { & taskkill.exe /PID $p.Id /T /F *> $null } }
}
