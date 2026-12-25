# Shared by Integration.ps1 and Window.ps1. Needs $root (the toolkit's folder).
# Clicks through the real window from outside, the way a person would (UI Automation)
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
function Show-WhyNoWindow($Process) {
    # What is there instead: a message box, a crash, or just a slow PC
    $Process.Refresh(); $all = [Windows.Automation.AutomationElement]::RootElement.FindAll('Children', [Windows.Automation.Condition]::TrueCondition)
    Write-Host "  NO WINDOW: session $([Diagnostics.Process]::GetCurrentProcess().SessionId), interactive $([Environment]::UserInteractive); program $(if ($Process.HasExited) { "ended with $($Process.ExitCode)" } else { "runs, $([int]$Process.TotalProcessorTime.TotalSeconds) s of work, title '$($Process.MainWindowTitle)'" })"
    Write-Host "  WINDOWS OPEN: $(@($all | ForEach-Object { $e = $_; try { "'$($e.Current.Name)' ($($e.Current.ClassName), $((Get-Process -Id $e.Current.ProcessId).Name))" } catch { } }) -join '; ')"
    foreach ($e in $all) { try { if ($e.Current.ProcessId -eq $Process.Id -and $e.Current.ClassName -eq '#32770') { Write-Host "  IT SAYS: $(@($e.FindAll('Descendants', [Windows.Automation.Condition]::TrueCondition) | ForEach-Object { $_.Current.Name } | Where-Object { $_ }) -join ' | ')" } } catch { } }
    $said = "$env:TEMP\rmmtk-window-said.txt"
    $try = Start-Process powershell.exe -PassThru -WindowStyle Hidden -RedirectStandardError $said -RedirectStandardOutput "$said.out" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$root\Toolkit-GUI.ps1`" -OutputRoot `"$env:TEMP\rmmtk-nothing`" -SavePicture `"$env:TEMP\rmmtk-window.png`""
    if (-not $try.WaitForExit(120000)) { & taskkill.exe /PID $try.Id /T /F *> $null; Write-Host '  Drawing it without showing it did not finish in 2 minutes' } else { Write-Host "  Drawing it without showing it: exit $($try.ExitCode), picture $(Test-Path "$env:TEMP\rmmtk-window.png")" }
    Get-Content $said, "$said.out" -ErrorAction SilentlyContinue | Where-Object { $_.Trim() } | Select-Object -First 20 | ForEach-Object { Write-Host "    $_" }
}
function Use-Window([string]$OutputRoot, [scriptblock]$Steps) {
    if ((Get-Content -Raw "$root\lib\RMMToolkit.Common.psm1") -match "function Get-ToolkitVersion { '([\d.]+)' }") { $version = $Matches[1] }
    $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$root\Toolkit-GUI.ps1`" -OutputRoot `"$OutputRoot`"" -PassThru
    try {
        $find = { param($from, $prop, $value, $scope) $from.FindFirst($scope, (New-Object Windows.Automation.PropertyCondition($prop, $value))) }
        $id = [Windows.Automation.AutomationElement]::AutomationIdProperty
        $win = $null
        for ($i = 0; $i -lt 180 -and -not $win -and -not $p.HasExited; $i++) { Start-Sleep -Milliseconds 500; $win = & $find ([Windows.Automation.AutomationElement]::RootElement) ([Windows.Automation.AutomationElement]::NameProperty) "RMM Toolkit $version - $env:COMPUTERNAME" 'Children' }
        if (-not $win) { Show-WhyNoWindow $p; throw 'the window did not open' }
        if ($i -gt 40) { Write-Host "  The window took $([int]($i / 2)) s to open" }
        $text  = { param($name) $e = & $find $win $id $name 'Descendants'; if ($e) { [string]$e.Current.Name } else { '' } }
        $click = { param($name) $e = & $find $win $id $name 'Descendants'; if (-not $e) { & $show; throw "the window has no $name" }; $e.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke() }
        $wait  = { param($pattern, $seconds) $t = ''; for ($i = 0; $i -lt $seconds * 2; $i++) { $t = & $text 'TxtTitle'; if ($t -match $pattern) { break }; Start-Sleep -Milliseconds 500 }; $t }
        # A question of the window: 1 = OK, 2 = Cancel, 6 = Yes, 7 = No
        $answer = { param($button) for ($i = 0; $i -lt 20; $i++) { Start-Sleep -Milliseconds 300; $box = & $find $win ([Windows.Automation.AutomationElement]::ClassNameProperty) '#32770' 'Descendants'; if ($box) { $b = & $find $box $id "$button" 'Descendants'; if ($b) { $b.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke(); return $true } } }; $false }
        # What a person would see, for when a step fails
        $show  = {
            $all = $win.FindAll('Descendants', [Windows.Automation.Condition]::TrueCondition)
            Write-Host "  ON SCREEN: $(@($all | ForEach-Object { $_.Current } | Where-Object { $_.Name -and $_.ControlType.ProgrammaticName -match 'Text|Button|TabItem|Window' } | ForEach-Object { $_.Name } | Select-Object -Unique -First 60) -join ' | ')"
            $e = & $find $win $id 'TabLog' 'Descendants'; if ($e) { $e.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select(); Start-Sleep -Milliseconds 500 }
            $e = & $find $win $id 'TxtLog' 'Descendants'; if ($e) { try { Write-Host "  LOG: $($e.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).Current.Value)" } catch { Write-Host "  LOG: $($e.Current.Name)" } }
        }
        $failed = $script:fail
        & $Steps
        if ($script:fail -ne $failed) { & $show }
    } finally { if (-not $p.HasExited) { & taskkill.exe /PID $p.Id /T /F *> $null } }
}
