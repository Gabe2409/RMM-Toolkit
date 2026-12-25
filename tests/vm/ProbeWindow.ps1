<#
    What the test tools can see of the toolkit's window from outside, tried in
    several ways. Prints only; Probe.ps1 decides nothing with it.
#>
$root = Split-Path (Split-Path $PSScriptRoot); $clock = [Diagnostics.Stopwatch]::StartNew()
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$A = [Windows.Automation.AutomationElement]; $all = [Windows.Automation.Condition]::TrueCondition
$say = { param($t) Write-Host "  $([int]$clock.Elapsed.TotalSeconds) s: $t" }
& $say "thread $([Threading.Thread]::CurrentThread.GetApartmentState()), UIAutomationCore $((Get-Item "$env:SystemRoot\System32\UIAutomationCore.dll").VersionInfo.FileVersion), client $([Diagnostics.FileVersionInfo]::GetVersionInfo($A.Assembly.Location).FileVersion)"
$look = {
    param($what, $e)
    if (-not $e) { & $say "${what}: nothing"; return }
    try {
        $sw = [Diagnostics.Stopwatch]::StartNew(); $c = $e.Current
        $kids = $e.FindAll('Children', $all).Count; $raw = 0; $w = [Windows.Automation.TreeWalker]::RawViewWalker; $k = $w.GetFirstChild($e); while ($k -and $raw -lt 50) { $raw++; $k = $w.GetNextSibling($k) }
        $deep = $e.FindAll('Descendants', $all); $ids = @($deep | ForEach-Object { $_.Current.AutomationId } | Where-Object { $_ } | Select-Object -First 8) -join ','
        & $say "${what}: '$($c.Name)' class $($c.ClassName), framework '$($c.FrameworkId)', enabled $($c.IsEnabled), $kids children, $raw raw, $($deep.Count) inside ($ids), $($sw.ElapsedMilliseconds) ms"
    } catch { & $say "${what}: $($_.Exception.Message)" }
}
$p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$root\Toolkit-GUI.ps1`" -OutputRoot `"$env:TEMP\rmmtk-probe`"" -PassThru
try {
    $byName = $null
    for ($i = 0; $i -lt 120 -and -not $byName -and -not $p.HasExited; $i++) { Start-Sleep -Milliseconds 500; $byName = @($A::RootElement.FindAll('Children', $all) | Where-Object { try { $_.Current.ProcessId -eq $p.Id -and $_.Current.Name -like 'RMM Toolkit*' } catch { } })[0] }
    & $look 'as soon as it is there' $byName
    foreach ($s in 5, 20) {
        Start-Sleep $s; $p.Refresh()
        & $say "program: answers $($p.Responding), $([int]$p.TotalProcessorTime.TotalSeconds) s of work, title '$($p.MainWindowTitle)', loaded: $(@($p.Modules | Where-Object { $_.ModuleName -match 'UIAutomation|PresentationFramework' } | ForEach-Object { $_.ModuleName }) -join ', ')"
        & $look 'the same one' $byName
        & $look 'looked up again' (@($A::RootElement.FindAll('Children', $all) | Where-Object { try { $_.Current.ProcessId -eq $p.Id } catch { } })[0])
        if ($p.MainWindowHandle -ne [IntPtr]::Zero) { & $look 'by its handle' ($A::FromHandle($p.MainWindowHandle)) }
    }
    foreach ($e in $A::RootElement.FindAll('Children', $all)) { & $look 'also open' $e }
} finally { if (-not $p.HasExited) { & taskkill.exe /PID $p.Id /T /F *> $null } }
