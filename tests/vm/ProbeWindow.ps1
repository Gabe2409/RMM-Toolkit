<#
    What the test tools can see of the toolkit's window from outside, tried in
    several ways. Prints only; Probe.ps1 decides nothing with it.
    -Show opens a window in this program and notes every error inside it:
    mini = a window with two buttons, real = the toolkit's own.
#>
param([string]$Show, [string]$Log)
$root = Split-Path (Split-Path $PSScriptRoot)
if ($Show) {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
    Add-Type -TypeDefinition @"
using System; using System.IO; using System.Collections.Generic;
public static class Notes {
    static Dictionary<string,int> seen = new Dictionary<string,int>(); static string file; [ThreadStatic] static bool busy;
    public static void Start(string f) { file = f; AppDomain.CurrentDomain.FirstChanceException += (s, e) => { if (busy) return; busy = true; try { string t = e.Exception.ToString(); if (t.Contains("utomation") || t.Contains("HwndTarget")) { int n; lock (seen) { seen.TryGetValue(t, out n); seen[t] = n + 1; if (n == 0) File.AppendAllText(file, t + "\r\n"); } } } catch { } finally { busy = false; } }; }
}
"@
    [Notes]::Start($Log)
    if ($Show -eq 'real') { & "$root\Toolkit-GUI.ps1" -OutputRoot "$env:TEMP\rmmtk-probe"; return }
    $w = [Windows.Markup.XamlReader]::Parse('<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" Title="RMM Toolkit mini" Width="300" Height="200"><StackPanel><Button x:Name="BtnMain" Content="One"/><Button AutomationProperties.AutomationId="BtnTwo" Content="Two"/></StackPanel></Window>')
    $w.Add_ContentRendered({ foreach ($b in $w.Content.Children) { $p = [Windows.Automation.Peers.UIElementAutomationPeer]::CreatePeerForElement($b); [IO.File]::AppendAllText($Log, "from inside: name '$($p.GetName())', id '$($p.GetAutomationId())', Name property '$($b.Name)'`r`n") } })
    [void]$w.ShowDialog(); return
}
$clock = [Diagnostics.Stopwatch]::StartNew()
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$native = Add-Type -PassThru -Namespace Rmmtk -Name Msg -MemberDefinition '[DllImport("user32.dll", SetLastError = true)] public static extern IntPtr SendMessageTimeout(IntPtr h, uint m, IntPtr w, IntPtr l, uint f, uint ms, out IntPtr r);'
$auto = [Windows.Automation.AutomationElement]; $all = [Windows.Automation.Condition]::TrueCondition
$say = { param($t) Write-Host "  $([int]$clock.Elapsed.TotalSeconds) s: $t" }
$prop = { param($p, $v) New-Object Windows.Automation.PropertyCondition($p, $v) }
$byId = { param($e, $v) $sw = [Diagnostics.Stopwatch]::StartNew(); $x = $e.FindFirst('Descendants', (& $prop $auto::AutomationIdProperty $v)); "id ${v}: $(if ($x) { "'$($x.Current.Name)'" } else { 'nothing' }) ($($sw.ElapsedMilliseconds) ms)" }
$byText = { param($e, $v) $sw = [Diagnostics.Stopwatch]::StartNew(); $x = $e.FindFirst('Descendants', (& $prop $auto::NameProperty $v)); "text ${v}: $(if ($x) { "id '$($x.Current.AutomationId)', framework $($x.Current.FrameworkId)" } else { 'nothing' }) ($($sw.ElapsedMilliseconds) ms)" }
$every = { param($e) $sw = [Diagnostics.Stopwatch]::StartNew(); $d = @($e.FindAll('Descendants', $all)); "everything: $($d.Count) ($($sw.ElapsedMilliseconds) ms) $(@($d | Select-Object -First 12 | ForEach-Object { "$($_.Current.AutomationId)=$($_.Current.Name)" }) -join '; ')" }
$ask = { param($h) $r = [IntPtr]::Zero; $ok = $native::SendMessageTimeout($h, 0x3D, [IntPtr]::Zero, [IntPtr]-25, 0, 20000, [ref]$r); "asked directly: sent $ok, answer 0x$($r.ToInt64().ToString('X'))" }
& $say "UIAutomationCore $((Get-Item "$env:SystemRoot\System32\UIAutomationCore.dll").VersionInfo.FileVersion), client $([Diagnostics.FileVersionInfo]::GetVersionInfo($auto.Assembly.Location).FileVersion), thread $([Threading.Thread]::CurrentThread.GetApartmentState())"
foreach ($kind in 'mini', 'real', 'real again') {
    $log = "C:\probe-$($kind -replace ' ', '-').log"; '' | Set-Content $log
    $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Show $(($kind -split ' ')[0]) -Log `"$log`"" -PassThru
    try {
        $win = $null; for ($i = 0; $i -lt 120 -and -not $win -and -not $p.HasExited; $i++) { Start-Sleep -Milliseconds 500; $win = @($auto::RootElement.FindAll('Children', $all) | Where-Object { try { $_.Current.ProcessId -eq $p.Id -and $_.Current.Name -like 'RMM Toolkit*' } catch { } })[0] }
        if (-not $win) { & $say "${kind}: no window"; continue }
        $p.Refresh(); $h = [IntPtr]$win.Current.NativeWindowHandle; $button = if ($kind -eq 'mini') { 'One' } else { 'Start scan' }
        & $say "--- ${kind}: '$($win.Current.Name)', framework $($win.Current.FrameworkId)"
        foreach ($pause in 0, 5, 20, 45, 60) {
            if ($kind -eq 'mini' -and $pause -gt 20) { break }
            Start-Sleep $pause
            try {
                # Whoever asks first may matter: by ID in one window, everything in the other
                if ($kind -eq 'real again') { & $say (& $every $win); & $say (& $byId $win 'BtnMain') } else { & $say (& $byId $win 'BtnMain'); & $say (& $byText $win $button); & $say (& $every $win) }
                if ($kind -eq 'mini') { & $say (& $byId $win 'BtnTwo') }
                & $say (& $ask $h); & $say "by handle: $(& $byId ($auto::FromHandle($h)) 'BtnMain')"
            } catch { & $say "$($_.Exception.Message)" }
        }
        Get-Content $log | Where-Object { $_.Trim() } | Select-Object -First 60 | ForEach-Object { Write-Host "    $_" }
    } finally { if (-not $p.HasExited) { & taskkill.exe /PID $p.Id /T /F *> $null } }
}
