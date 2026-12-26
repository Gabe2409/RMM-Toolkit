<#
    For UseWindow.ps1, on a Windows that shows other programs only the frame of a
    window (seen on 1809 without updates). Starts the real, unchanged window and
    answers from within: what does this element say, press that button. It uses
    what a screen reader would use, only without the way through Windows.
#>
param([Parameter(Mandatory)][string]$OutputRoot, [Parameter(Mandatory)][string]$Talk)
$parts = 'PresentationFramework', 'PresentationCore', 'WindowsBase', 'System.Xaml', 'UIAutomationProvider', 'UIAutomationTypes'
Add-Type -AssemblyName $parts
Add-Type -ReferencedAssemblies $parts -TypeDefinition @"
using System; using System.Collections.Generic; using System.IO; using System.Windows; using System.Windows.Automation.Peers; using System.Windows.Automation.Provider; using System.Windows.Threading;
namespace Rmmtk {
    public static class Inside {
        static string dir;
        public static void Start(string talk) {
            dir = talk; DispatcherTimer t = new DispatcherTimer(DispatcherPriority.Normal); t.Interval = TimeSpan.FromMilliseconds(50);
            t.Tick += delegate { Step(); }; t.Start();
        }
        static void Step() {
            string ask = Path.Combine(dir, "ask.txt"); if (!File.Exists(ask)) return;
            string[] a = File.ReadAllLines(ask); File.Delete(ask);      // number, what to do, id or name, which one, "row" or nothing, text
            List<string> say = new List<string>();
            try { Do(a, say); } catch (Exception x) { say.Clear(); say.Add("error"); say.Add(x.Message); }
            string to = Path.Combine(dir, "answer-" + a[0]); File.WriteAllLines(to + ".tmp", say.ToArray()); File.Move(to + ".tmp", to + ".txt");
        }
        static IEnumerable<AutomationPeer> Below(AutomationPeer p) {
            yield return p;
            p.ResetChildrenCache(); List<AutomationPeer> kids = p.GetChildren();
            if (kids != null) foreach (AutomationPeer k in kids) foreach (AutomationPeer x in Below(k)) yield return x;
        }
        static IEnumerable<AutomationPeer> Everything() {
            List<Window> all = new List<Window>();
            foreach (PresentationSource s in PresentationSource.CurrentSources) { Window w = s.RootVisual as Window; if (w != null && w.IsVisible) { if (w.Owner != null) all.Insert(0, w); else all.Add(w); } }
            foreach (Window w in all) foreach (AutomationPeer p in Below(UIElementAutomationPeer.CreatePeerForElement(w))) if (p.IsControlElement()) yield return p;
        }
        static T Can<T>(AutomationPeer p, PatternInterface what) where T : class {
            if (!p.IsEnabled()) throw new InvalidOperationException("'" + p.GetName() + "' is greyed out");
            T x = p.GetPattern(what) as T; if (x == null) throw new InvalidOperationException("'" + p.GetName() + "' can't do that"); return x;
        }
        static void Do(string[] a, List<string> say) {
            if (a[1] == "all") { say.Add("ok"); foreach (AutomationPeer x in Everything()) say.Add((50000 + (int)x.GetAutomationControlType()) + "\t" + x.GetName().Replace("\r", " ").Replace("\n", " ")); return; }
            AutomationPeer p = null;
            foreach (AutomationPeer x in Everything()) if ((a[2] == "id" ? x.GetAutomationId() : x.GetName()) == a[3]) { p = x; break; }
            if (p != null && a[4] == "row") { AutomationPeer list = p; p = null; list.ResetChildrenCache(); foreach (AutomationPeer x in list.GetChildren() ?? new List<AutomationPeer>()) if (x.GetAutomationControlType() == AutomationControlType.ListItem) { p = x; break; } }
            if (p == null) { say.Add("none"); return; }
            say.Add("ok");
            switch (a[1]) {
                case "name": say.Add(p.GetName()); break;
                case "text": IValueProvider v = p.GetPattern(PatternInterface.Value) as IValueProvider; say.Add(v == null ? p.GetName() : v.Value); break;
                case "press": Can<IInvokeProvider>(p, PatternInterface.Invoke).Invoke(); break;
                case "toggle": Can<IToggleProvider>(p, PatternInterface.Toggle).Toggle(); break;
                case "select": Can<ISelectionItemProvider>(p, PatternInterface.SelectionItem).Select(); break;
                case "type": Can<IValueProvider>(p, PatternInterface.Value).SetValue(a[5]); break;
            }
        }
    }
}
"@
[Rmmtk.Inside]::Start($Talk)
& (Join-Path (Split-Path $PSScriptRoot) 'Toolkit-GUI.ps1') -OutputRoot $OutputRoot
