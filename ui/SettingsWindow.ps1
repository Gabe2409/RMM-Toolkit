# The settings window. Loaded by Toolkit-GUI.ps1. Layout: ui\SettingsWindow.xaml.
function Show-SettingsWindow {
    <#
        Edits config\my-settings.json. Returns $true when something was saved.
        Tools made for attacks can't be trusted, and ScreenConnect is trusted by address.
    #>
    param($Owner, [Parameter(Mandatory)][string]$ConfigDir, [Parameter(Mandatory)]$Vendors, [string]$SavePicture = '')
    $xml = New-Object Xml.XmlDocument; $xml.Load((Join-Path $PSScriptRoot 'SettingsWindow.xaml'))
    $w = [Windows.Markup.XamlReader]::Load((New-Object Xml.XmlNodeReader $xml))
    if ($Owner) { $w.Owner = $Owner }
    $c = @{}; foreach ($n in 'TxtName', 'TxtPhone', 'TxtEmail', 'TxtSite', 'TxtHosts', 'TxtBad', 'Tools', 'TxtError', 'TxtWhere', 'BtnSave', 'Root') { $c[$n] = $w.FindName($n) }
    $old = Get-MySettings -ConfigDir $ConfigDir
    $company = Import-CompanyInfo -ConfigDir $ConfigDir
    $c.TxtName.Text = [string](Get-Prop $company 'name'); $c.TxtPhone.Text = [string](Get-Prop $company 'phone'); $c.TxtEmail.Text = [string](Get-Prop $company 'email'); $c.TxtSite.Text = [string](Get-Prop $company 'website')
    $c.TxtHosts.Text = $old.trustedTenantHosts -join "`r`n"; $c.TxtBad.Text = $old.knownBadHosts -join "`r`n"
    foreach ($v in ($Vendors | Where-Object { $_.key -ne 'screenconnect' -and $_.name -notmatch 'attacks|\bfake\b' } | Sort-Object name)) {
        $b = New-Object Windows.Controls.CheckBox; $b.Content = New-Object Windows.Controls.TextBlock -Property @{ Text = $v.name; TextTrimming = 'CharacterEllipsis' }
        $b.Tag = $v.key; $b.IsChecked = $old.trustedTools -contains $v.key; $b.Margin = '0,3,8,3'; $b.ToolTip = $v.name
        [Windows.Automation.AutomationProperties]::SetName($b, $v.name)
        [void]$c.Tools.Children.Add($b)
    }
    $c.TxtWhere.Text = "Saved in $(Join-Path $ConfigDir 'my-settings.json'). A new version of the toolkit leaves this file alone when you copy it over the old one."
    $state = @{ Saved = $false }
    $c.BtnSave.Add_Click({
        try {
            $new = New-MySettings; $new.virusScan = $old.virusScan
            $new.company.name = $c.TxtName.Text.Trim(); $new.company.phone = $c.TxtPhone.Text.Trim(); $new.company.email = $c.TxtEmail.Text.Trim(); $new.company.website = $c.TxtSite.Text.Trim()
            foreach ($x in @('TxtHosts', 'trustedTenantHosts'), @('TxtBad', 'knownBadHosts')) { $new.($x[1]) = @($c[$x[0]].Text -split '[\r\n,;]+' | Where-Object { $_.Trim() } | ForEach-Object { ConvertTo-HostEntry $_ } | Select-Object -Unique) }
            $wrong = @(Test-MySettings $new)
            $new.trustedTools = @($c.Tools.Children | Where-Object { $_.IsChecked } | ForEach-Object { [string]$_.Tag })
            if ($wrong) { $c.TxtError.Text = "$($wrong[0])."; return }
            Save-MySettings -ConfigDir $ConfigDir -Settings $new
            $state.Saved = $true; $w.Close()
        } catch { $c.TxtError.Text = "Could not be saved: $($_.Exception.Message)" }
    }.GetNewClosure())
    if ($SavePicture) { $w.Show(); Save-WindowPicture $w $c.Root $SavePicture; $w.Close(); return $false }
    Limit-ToScreen $w
    [void]$w.ShowDialog()
    return $state.Saved
}
