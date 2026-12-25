<#
    Can the tests see and press what is in the toolkit's window? Prints only; the
    window tests that follow decide. First with a window of two parts, then the real one.
#>
$root = Split-Path (Split-Path $PSScriptRoot); $clock = [Diagnostics.Stopwatch]::StartNew()
$say = { param($t) Write-Host "  $([int]$clock.Elapsed.TotalSeconds) s: $t" }
. "$root\tests\UseWindow.ps1"
& $say 'interface ready'
$mini = @'
Add-Type -AssemblyName PresentationFramework
$w = [Windows.Markup.XamlReader]::Parse('<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" Title="RMM Toolkit mini" Width="300" Height="200"><StackPanel><Button x:Name="BtnMain" Content="One"/><TextBox x:Name="Box" Text="abc"/></StackPanel></Window>')
$w.Content.Children[0].Add_Click({ $w.Content.Children[1].Text = 'pressed' })
[void]$w.ShowDialog()
'@
$code = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($mini))
foreach ($kind in 'mini', 'real') {
    $p = Start-Process powershell.exe -PassThru -ArgumentList $(if ($kind -eq 'mini') { "-NoProfile -EncodedCommand $code" } else { "-NoProfile -ExecutionPolicy Bypass -File `"$root\Toolkit-GUI.ps1`" -OutputRoot `"$env:TEMP\rmmtk-probe`"" })
    try {
        $win = $null; for ($i = 0; $i -lt 120 -and -not $win -and -not $p.HasExited; $i++) { Start-Sleep -Milliseconds 500; $win = @([Rmmtk.El]::Root().All($true) | Where-Object { $_.ProcessId -eq $p.Id -and $_.Name -like 'RMM Toolkit*' })[0] }
        if (-not $win) { & $say "${kind}: no window"; continue }
        foreach ($pause in 0, 5) {
            Start-Sleep $pause; $sw = [Diagnostics.Stopwatch]::StartNew(); $b = $win.Find('id', 'BtnMain'); $ms = $sw.ElapsedMilliseconds; $all = $win.All($false)
            & $say "${kind}: '$($win.Name)', framework $($win.Framework), BtnMain says '$(if ($b) { $b.Name })' ($ms ms), $($all.Count) elements: $(@($all | Select-Object -First 10 | ForEach-Object { "$($_.Id)=$($_.Name)" }) -join '; ')"
        }
        if ($kind -eq 'mini' -and $b) { $b.Press(); Start-Sleep 1; & $say "after pressing it: $($win.Find('id', 'Box').Text)" }
    } catch { & $say "${kind}: $($_.Exception.Message)" } finally { if (-not $p.HasExited) { & taskkill.exe /PID $p.Id /T /F *> $null } }
}
