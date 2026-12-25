<#
    Loads the toolkit's window layouts piece by piece and names everything this
    Windows can't load. An unknown attribute is left out and the rest tried again,
    so one run in the virtual machine shows all of them.
#>
$root = Split-Path (Split-Path $PSScriptRoot)
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
$bad = 0
foreach ($name in 'MainWindow.xaml', 'SettingsWindow.xaml') {
    $lines = [IO.File]::ReadAllLines("$root\ui\$name")
    for ($i = 0; $i -lt 15; $i++) {
        try { $w = [Windows.Markup.XamlReader]::Load([Xml.XmlReader]::Create((New-Object IO.StringReader ($lines -join "`n")))); $w.Close(); Write-Host "PASS  $name loads$(if ($i) { " without $i attributes" })"; break }
        catch {
            $bad++; $x = $_.Exception; $at = $null
            while ($x) { Write-Host "  $($x.GetType().Name): $($x.Message)"; if ($x -is [Windows.Markup.XamlParseException] -and $x.LineNumber) { $at = $x }; $x = $x.InnerException }
            if (-not $at) { Write-Host "FAIL  $name, no line given"; break }
            $l = $lines[$at.LineNumber - 1]; Write-Host "FAIL  $name line $($at.LineNumber), position $($at.LinePosition): $($l.Trim())"
            $rest = $l.Substring([Math]::Min($at.LinePosition - 1, $l.Length)); $m = [regex]::Match($rest, '^[\w.:]+="[^"]*"')
            if (-not $m.Success) { break }
            $lines[$at.LineNumber - 1] = $l.Remove($at.LinePosition - 1, $m.Length)
        }
    }
}
foreach ($m in 'Common', 'Report', 'JobFile') { try { Import-Module "$root\lib\RMMToolkit.$m.psm1" -Force -DisableNameChecking -ErrorAction Stop } catch { $bad++; Write-Host "FAIL  module ${m}: $($_.Exception.Message)" } }
try { [void](Import-ToolkitConfig -ConfigDir "$root\config"); Write-Host 'PASS  configuration loads' } catch { $bad++; Write-Host "FAIL  configuration: $($_.Exception.Message) $($_.ScriptStackTrace)" }
# The way Toolkit-GUI.ps1 does it, in a program of its own
try { $xml = New-Object Xml.XmlDocument; $xml.Load("$root\ui\MainWindow.xaml"); $w = [Windows.Markup.XamlReader]::Load((New-Object Xml.XmlNodeReader $xml)); Write-Host "PASS  the way the toolkit loads it: $($w.Title)" } catch { $bad++; $x = $_.Exception; while ($x) { Write-Host "  $($x.GetType().Name): $($x.Message)"; $x = $x.InnerException }; Write-Host 'FAIL  the way the toolkit loads it' }
# Can the tests see what is in the window? Tried with both kinds of threads.
foreach ($t in '-STA', '-MTA') { & powershell.exe $t -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\ProbeWindow.ps1" }
if ($bad) { exit 1 } else { Write-Host 'All checks passed'; exit 0 }
