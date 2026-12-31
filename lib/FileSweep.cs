// The few loops of the scan that go through thousands of files. Read-only.
// Compiled when they are used (Import-FileTools), because PowerShell can't do several at once cheaply. C# 5, for Windows PowerShell 5.1.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace RmmToolkit {
    public static class FileReader {
        // More than processors: a virus protection looks at every file that is opened, and that is mostly waiting
        static readonly ParallelOptions Several = new ParallelOptions { MaxDegreeOfParallelism = 8 };

        // Reads files once, so that Windows has them in memory for whoever needs them next
        public static void Warm(string[] files, long maxBytes) {
            Parallel.ForEach(files, Several, f => {
                try {
                    using (FileStream s = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
                        byte[] b = new byte[1 << 18]; if (s.Length <= maxBytes) while (s.Read(b, 0, b.Length) > 0) { }
                    }
                } catch { }
            });
        }

        // Product, description, original name, company and signer of each file, in the order of the files
        public static string[][] Makers(string[] files) {
            string[][] all = new string[files.Length][];
            Parallel.For(0, files.Length, Several, i => {
                string[] r = new string[5]; all[i] = r;
                try { FileVersionInfo v = FileVersionInfo.GetVersionInfo(files[i]); r[0] = v.ProductName; r[1] = v.FileDescription; r[2] = v.OriginalFilename; r[3] = v.CompanyName; } catch { }
                try { r[4] = Signer(files[i]); } catch { }
            });
            return all;
        }

        // Who signed a file. In a program the place of the signature stands in the header; Windows' own function goes through the whole file instead.
        public static string Signer(string file) {
            using (FileStream s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
                byte[] h = Take(s, 0, 4096); int pe = h.Length > 64 && h[0] == 'M' && h[1] == 'Z' ? BitConverter.ToInt32(h, 60) : -1;
                if (pe > 0 && pe + 184 <= h.Length && BitConverter.ToInt32(h, pe) == 0x4550) {
                    int dir = pe + (BitConverter.ToUInt16(h, pe + 24) == 0x20B ? 168 : 152); uint at = BitConverter.ToUInt32(h, dir), size = BitConverter.ToUInt32(h, dir + 4);
                    if (at == 0 || size == 0) return "";                               // not signed
                    if (size > 8 && size < 1 << 24) { byte[] c = Take(s, at + 8, (int)size - 8); try { return new X509Certificate(c).Subject; } catch { } }
                }
            }
            try { return X509Certificate.CreateFromSignedFile(file).Subject; } catch { return ""; }      // installers (msi) and anything odd
        }

        static byte[] Take(FileStream s, long at, int count) {
            byte[] b = new byte[count]; int n = 0, got; s.Position = at;
            while (n < count && (got = s.Read(b, n, count - n)) > 0) n += got;
            Array.Resize(ref b, n); return b;
        }
    }

    // The inner loop of Invoke-FileSweep: looks at names, dates and attributes only
    public class FileSweep {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct FindData {
            public uint Attributes; public uint CreatedLow, CreatedHigh, ReadLow, ReadHigh, WrittenLow, WrittenHigh; public uint SizeHigh, SizeLow, Tag, Reserved;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string ShortName;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindFirstFileExW(string path, int level, out FindData data, int op, IntPtr filter, int flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern bool FindNextFileW(IntPtr handle, out FindData data);
        [DllImport("kernel32.dll")]
        static extern bool FindClose(IntPtr handle);

        // What to look for; set before Run
        public Regex Hide, Program, Browser, Exclude, Prune, Drop, Exe, OwnBrowser;
        public DateTime Since; public int Depth, MaxFolders, MaxSeconds, Threads, Fetch = 2;
        // What was found: full paths
        public List<string> Hiding = new List<string>(), NewPrograms = new List<string>(), DropPrograms = new List<string>(), Archives = new List<string>(), BrowserData = new List<string>(), Drivers = new List<string>();
        public int Folders, Files; public bool Truncated;

        readonly Queue<KeyValuePair<string, int>> queue = new Queue<KeyValuePair<string, int>>();
        readonly HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly Stopwatch clock = new Stopwatch();
        long since; int busy; Exception error;

        public void Run(string[] roots) {
            since = Since == DateTime.MaxValue ? long.MaxValue : Since.ToFileTime();
            clock.Start();
            foreach (string r in roots) if (!string.IsNullOrEmpty(r) && Directory.Exists(r)) queue.Enqueue(new KeyValuePair<string, int>(r.TrimEnd('\\'), 0));
            Thread[] all = new Thread[Math.Max(1, Threads)];
            for (int i = 0; i < all.Length; i++) { all[i] = new Thread(Work); all[i].IsBackground = true; all[i].Start(); }
            foreach (Thread t in all) t.Join();
            if (error != null) throw error;
            // Several threads find things in any order; the same PC gives the same list
            foreach (List<string> l in new[] { Hiding, NewPrograms, DropPrograms, Archives, BrowserData, Drivers }) l.Sort(StringComparer.OrdinalIgnoreCase);
        }

        void Work() {
            try {
                while (true) {
                    KeyValuePair<string, int> item;
                    lock (queue) {
                        while (queue.Count == 0 && busy > 0 && error == null) Monitor.Wait(queue);
                        if (queue.Count == 0 || error != null) { Monitor.PulseAll(queue); return; }
                        item = queue.Dequeue();
                        if (!seen.Add(item.Key)) continue;      // overlapping roots
                        if (Folders >= MaxFolders || clock.Elapsed.TotalSeconds > MaxSeconds) { Truncated = true; queue.Clear(); Monitor.PulseAll(queue); return; }
                        Folders++; busy++;
                    }
                    List<string> down = new List<string>();
                    try { Read(item.Key, item.Value < Depth ? down : null); }
                    finally { lock (queue) { busy--; if (!Truncated) foreach (string d in down) queue.Enqueue(new KeyValuePair<string, int>(d, item.Value + 1)); Monitor.PulseAll(queue); } }
                }
            } catch (Exception e) { lock (queue) { error = e; Monitor.PulseAll(queue); } }
        }

        void Read(string dir, List<string> down) {
            FindData f; int files = 0;
            // 1 = no short names, 2 = large portions. \\?\ also reads paths over 260 characters.
            IntPtr h = FindFirstFileExW((dir.Length > 1 && dir[1] == ':' ? @"\\?\" : "") + dir + @"\*", 1, out f, 0, IntPtr.Zero, Fetch);
            if (h == new IntPtr(-1)) return;                    // not readable, or gone meanwhile
            try {
                bool drop = Drop.IsMatch(dir), excluded = Exclude.IsMatch(dir + "\\"), own = OwnBrowser.IsMatch(dir);
                do {
                    string name = f.Name;
                    if ((f.Attributes & 0x10) != 0) {
                        if (name == "." || name == "..") continue;
                        if (Hide.IsMatch(name)) Add(Hiding, dir, name);
                        if (down != null && (f.Attributes & 0x400) == 0 && !Prune.IsMatch(name)) down.Add(dir + "\\" + name);
                        continue;
                    }
                    files++;
                    bool fresh = (((long)f.CreatedHigh << 32) | f.CreatedLow) >= since;
                    if (Hide.IsMatch(name)) Add(Hiding, dir, name);
                    if (name.EndsWith(".sys", StringComparison.OrdinalIgnoreCase)) Add(Drivers, dir, name);
                    else if (drop && fresh && name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)) Add(Archives, dir, name);
                    else if (Program.IsMatch(name)) {
                        if (!excluded && fresh) Add(NewPrograms, dir, name);
                        if (drop && Exe.IsMatch(name)) Add(DropPrograms, dir, name);
                    } else if (!own && Browser.IsMatch(name)) Add(BrowserData, dir, name);
                } while (FindNextFileW(h, out f));
            } finally { FindClose(h); }
            Interlocked.Add(ref Files, files);
        }

        void Add(List<string> list, string dir, string name) { lock (list) list.Add(dir + "\\" + name); }
    }
}
