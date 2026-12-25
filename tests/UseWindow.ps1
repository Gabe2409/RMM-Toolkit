# Shared by Integration.ps1 and Window.ps1. Needs $root (the toolkit's folder).
# Clicks through the real window from outside, the way a person would (UI Automation)
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
function Use-Window([string]$OutputRoot, [scriptblock]$Steps) {
    if ((Get-Content -Raw "$root\lib\RMMToolkit.Common.psm1") -match "function Get-ToolkitVersion { '([\d.]+)' }") { $version = $Matches[1] }
    $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$root\Toolkit-GUI.ps1`" -OutputRoot `"$OutputRoot`"" -PassThru
    try {
        $find = { param($from, $prop, $value, $scope) $from.FindFirst($scope, (New-Object Windows.Automation.PropertyCondition($prop, $value))) }
        $id = [Windows.Automation.AutomationElement]::AutomationIdProperty
        $win = $null
        for ($i = 0; $i -lt 60 -and -not $win; $i++) { Start-Sleep -Milliseconds 500; $win = & $find ([Windows.Automation.AutomationElement]::RootElement) ([Windows.Automation.AutomationElement]::NameProperty) "RMM Toolkit $version - $env:COMPUTERNAME" 'Children' }
        if (-not $win) { throw 'the window did not open' }
        $text  = { param($name) $e = & $find $win $id $name 'Descendants'; if ($e) { $e.Current.Name } }
        $click = { param($name) $e = & $find $win $id $name 'Descendants'; $e.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke() }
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
