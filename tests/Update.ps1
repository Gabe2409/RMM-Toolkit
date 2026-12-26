#Requires -Version 5.1
<#
.SYNOPSIS
    The toolkit updates itself: builds two versions, serves the newer one like GitHub does and
    installs it over the older one, by script and by clicking. Then all that can go wrong: no
    connection, damaged download, files in use, no room to write, stopped halfway, somebody
    reading along. Last, it asks the real GitHub. For THROW-AWAY Windows machines only.
#>
. (Join-Path $PSScriptRoot 'PcState.ps1')
. (Join-Path $PSScriptRoot 'UseWindow.ps1')
Import-Module (Join-Path $root 'lib\RMMToolkit.Update.psm1') -Force -DisableNameChecking
$source = $root; $work = 'C:\rmmtk update'; $stick = "$work\usb stick\RMM-Toolkit"; $web = "$work\web"; $port = 8123; $url = "http://127.0.0.1:$port/releases"
Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $web -Force | Out-Null

# Two versions: the newer one has another module, one page less and a headline
function New-TestVersion([string]$Version, [scriptblock]$Change) {
    $d = "$work\source $Version"; New-Item -ItemType Directory $d -Force | Out-Null
    Get-ChildItem $source | Where-Object { $_.Name -notin '.git', 'release', 'shots' } | Copy-Item -Destination $d -Recurse
    $f = "$d\lib\RMMToolkit.Common.psm1"; [IO.File]::WriteAllText($f, ([IO.File]::ReadAllText($f) -replace "function Get-ToolkitVersion \{ '[\d.]+' \}", "function Get-ToolkitVersion { '$Version' }"))
    & $Change $d
    & "$d\tools\Build-Release.ps1" -OutputFolder "$web\v$Version" *> $null
    if (-not (Test-Path "$web\v$Version\RMM-Toolkit-$Version.zip.sha256")) { throw "version $Version was not built" }
}
$log = { param($d, $text) $f = "$d\CHANGELOG.md"; [IO.File]::WriteAllText($f, ([IO.File]::ReadAllText($f) -replace '(?s)^# Changes\r?\n', "# Changes`n`n$text`n")) }
New-TestVersion '9.8.0' { param($d) & $log $d "## 9.8.0`n`n- **Older.** x`n" }
New-TestVersion '9.9.0' { param($d) & $log $d "## 9.9.0`n`n- **Headline of the test.** x`n`n## 9.8.0`n`n- **Older.** x`n"; Remove-Item "$d\docs\story.png"; [IO.File]::WriteAllText("$d\lib\RMMToolkit.Extra.psm1", "# new`r`n") }

# Answers like GitHub: "latest" only points to the newest version
$site = [hashtable]::Synchronized(@{ Latest = '9.9.0'; Folder = $web; Stop = $false })
$server = [PowerShell]::Create(); [void]$server.AddScript({
    param($Site, $Port)
    $l = New-Object Net.HttpListener; $l.Prefixes.Add("http://127.0.0.1:$Port/"); $l.Start(); $Site.Listener = $l
    while (-not $Site.Stop) {
        try { $c = $l.GetContext() } catch { break }
        try {
            $p = $c.Request.Url.AbsolutePath
            if ($p -eq '/releases/latest') { $c.Response.StatusCode = 302; $c.Response.Headers['Location'] = "http://127.0.0.1:$Port/releases/tag/v$($Site.Latest)" }
            elseif ($p -match '^/releases/download/(v[\d.]+/[\w.-]+)$' -and [IO.File]::Exists("$($Site.Folder)\$($Matches[1])")) { $b = [IO.File]::ReadAllBytes("$($Site.Folder)\$($Matches[1])"); $c.Response.OutputStream.Write($b, 0, $b.Length) }
            else { $c.Response.StatusCode = 404 }
        } catch { } finally { $c.Response.Close() }
    }
}).AddArgument($site).AddArgument($port); [void]$server.BeginInvoke()

function New-Stick([string]$Version = '9.8.0') {
    # A stick with that version and things of its owner on it
    if (Test-Path $stick) { & icacls.exe $stick /reset /t /q *> $null; Remove-Item $stick -Recurse -Force }
    if (-not (Test-Path (Split-Path $stick))) { New-Item -ItemType Directory (Split-Path $stick) -Force | Out-Null }; Expand-Archive "$web\v$Version\RMM-Toolkit-$Version.zip" (Split-Path $stick)
    [IO.File]::WriteAllText("$stick\config\my-settings.json", '{"company":{"name":"Test Company"},"trustedTenantHosts":["help.example.test"]}')
    [IO.File]::WriteAllText("$stick\customer.zip", 'a job file')
}
function Get-All { (Get-ChildItem $stick -Recurse -File -Force | Sort-Object FullName | ForEach-Object { "$($_.FullName) $((Get-FileHash -LiteralPath $_.FullName).Hash)" }) -join "`n" }
function Update-Stick([string]$Arguments = '-Install', [string]$From = $url) {
    $script:said = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& '$stick\Update-Toolkit.ps1' -Source '$From' $Arguments; exit `$LASTEXITCODE" 2>&1 | ForEach-Object { "$_" }) -join ' '
    Write-Host "  exit $LASTEXITCODE  $script:said"; $LASTEXITCODE
}
$is = { param($Version) (Get-FileList $stick).Version -eq $Version -and -not @(Test-ToolkitFiles $stick).Count -and [IO.File]::ReadAllText("$stick\lib\RMMToolkit.Common.psm1") -match "Get-ToolkitVersion \{ '$Version' \}" -and
    -not (Test-Path "$stick\rmmtk-update*") -and [IO.File]::ReadAllText("$stick\config\my-settings.json") -match 'Test Company' -and [IO.File]::ReadAllText("$stick\customer.zip") -eq 'a job file' }

Write-Host "`n--- The way it should go ---"
New-Stick; $was = Get-All
Check (& $is '9.8.0') 'the download has a list that fits its files'
Check ((Update-Stick '') -eq 2 -and $said -match 'Version 9\.9\.0 is out' -and (Get-All) -eq $was) 'says that there is a newer version, changes nothing'
Check ((Update-Stick) -eq 0) 'installs it'
Check (& $is '9.9.0') 'all files are those of the new version, settings and other files are still there'
Check ((Test-Path "$stick\lib\RMMToolkit.Extra.psm1") -and -not (Test-Path "$stick\docs\story.png")) 'new file is there, dropped file is gone'
Check ((Update-Stick) -eq 0 -and $said -match 'This is the newest version') 'then it is the newest'
$site.Latest = '9.8.0'; Check ((Update-Stick) -eq 0 -and (& $is '9.9.0')) 'never goes back to an older one'; $site.Latest = '9.9.0'
$root = $stick; $r = Invoke-Toolkit 'RMM-Triage.ps1' ''; $root = $source
Check ($r.Exit -le 2 -and $r.Result -and -not $r.Errors) 'the new version scans'

Write-Host "`n--- What can go wrong ---"
New-Stick; $was = Get-All
Check ((Update-Stick -From 'http://127.0.0.1:8124/releases') -eq 1 -and $said -match 'Nothing was changed' -and (Get-All) -eq $was) 'no connection'
$zip = "$web\v9.9.0\RMM-Toolkit-9.9.0.zip"; $good = [IO.File]::ReadAllBytes($zip)
[IO.File]::WriteAllBytes($zip, $good[0..200000]); Check ((Update-Stick) -eq 1 -and $said -match 'checksum is wrong' -and (Get-All) -eq $was) 'half a download'
Remove-Item $zip; Check ((Update-Stick) -eq 1 -and (Get-All) -eq $was) 'the download is missing'
[IO.File]::WriteAllBytes($zip, $good)
& icacls.exe $stick /deny '*S-1-1-0:(WD,AD)' /q *> $null
Check ((Update-Stick) -eq 1 -and $said -match 'Nothing was changed') 'a folder that can''t be written to'
& icacls.exe $stick /remove:d '*S-1-1-0' /q *> $null; Check ((Get-All) -eq $was) 'and it is unchanged'
$hold = [IO.File]::Open("$stick\lib\RMMToolkit.Tools.psm1", 'Open', 'Read', 'Read')
Check ((Update-Stick) -eq 1 -and $said -match 'it finishes that first') 'a file in use'
$hold.Dispose(); Check ((Update-Stick) -eq 0 -and $said -match 'cut off is finished' -and (& $is '9.9.0')) 'finished once the file is free'

# Stopped at any moment, again and again: afterwards it is one version or the other, never a mixture
# The second half on a stick as they are sold: FAT32
$disk = "$work\stick.vhd"; $first = $stick
$part = { param($lines) $f = "$work\diskpart.txt"; $lines | Set-Content $f -Encoding ASCII; $x = & diskpart.exe /s $f; if ($LASTEXITCODE) { Write-Host "  $($x -join ' ')" } }
& $part @("create vdisk file=`"$disk`" maximum=200 type=expandable", "select vdisk file=`"$disk`"", 'attach vdisk', 'create partition primary', 'format fs=fat32 quick label=STICK', 'assign letter=U')
$fat = (Get-Volume -DriveLetter U -ErrorAction SilentlyContinue).FileSystem; Check ($fat -eq 'FAT32') "there is a FAT32 stick ($fat)"
$cut = 0; $mixed = 0
foreach ($i in 1..16) {
    if ($i -gt 8 -and $fat) { $stick = 'U:\RMM-Toolkit' }
    New-Stick; $p = Start-Process powershell.exe -WindowStyle Hidden -PassThru -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$stick\Update-Toolkit.ps1`" -Install -Source $url"; $null = $p.Handle
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (-not $p.HasExited -and -not (Test-Path "$stick\rmmtk-update$(if ($i % 3 -eq 0) { '.part' })") -and $clock.Elapsed.TotalSeconds -lt 60) { }
    if ($i % 3) { [Threading.Thread]::Sleep(($i % 8) * 4) }
    if (-not $p.HasExited) { $p.Kill() }; $p.WaitForExit()
    if (Test-UnfinishedUpdate $stick) {
        $cut++; $x = @(Test-ToolkitFiles $stick).Count
        if ($i % 2) { [void](Update-Stick) } else { & powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File "$stick\Toolkit-GUI.ps1" -OutputRoot "$work\out" -SavePicture "$work\$i.png"; Check (Test-Path "$work\$i.png") "stopped halfway: the window finishes it ($x files were not from the old version)" }
        if (-not (& $is '9.9.0')) { $mixed++; Test-ToolkitFiles $stick | ForEach-Object { Write-Host "    $($_.Path) $($_.State)" } }
    } elseif (@(Test-ToolkitFiles $stick).Count) { $mixed++ }
}
$stick = $first; & $part @("select vdisk file=`"$disk`"", 'detach vdisk')
Check ($cut -gt 3 -and -not $mixed) "stopped 16 times, $cut of them while it put the files in place: never a mixture"

Write-Host "`n--- Somebody reads along ---"
$ca = New-SelfSignedCertificate -DnsName 'localhost' -CertStoreLocation Cert:\LocalMachine\My -FriendlyName 'rmmtk test'
$st = New-Object Security.Cryptography.X509Certificates.X509Store 'Root', 'LocalMachine'; $st.Open('ReadWrite'); $st.Add($ca)
foreach ($ip in '0.0.0.0:8125', '[::]:8125') { & netsh.exe http add sslcert ipport=$ip certhash=$($ca.Thumbprint) 'appid={5d3c1b7e-0000-4c0a-9a41-6b8e0f7d2c15}' | Out-Null }
$site.Listener.Prefixes.Add('https://localhost:8125/')
$plain = try { (Invoke-WebRequest 'https://localhost:8125/releases/latest' -MaximumRedirection 0 -UseBasicParsing -ErrorAction SilentlyContinue).StatusCode } catch { $_.Exception.Message }
New-Stick; $was = Get-All
Check ($plain -eq 302 -and (Update-Stick -From 'https://localhost:8125/releases') -eq 1 -and $said -match "reads the connection to localhost.+'localhost'" -and (Get-All) -eq $was) "refuses a connection with a certificate that somebody put on this PC (Windows itself accepts it: $plain)"
$site.Listener.Prefixes.Remove('https://localhost:8125/') | Out-Null; foreach ($ip in '0.0.0.0:8125', '[::]:8125') { & netsh.exe http delete sslcert ipport=$ip | Out-Null }; $st.Remove($ca); $st.Close(); Remove-Item "Cert:\LocalMachine\My\$($ca.Thumbprint)"

Write-Host "`n--- The real GitHub ---"
$q = [Net.WebRequest]::Create('https://github.com/'); $q.Method = 'HEAD'; $q.UserAgent = 'RMM-Toolkit'; $q.GetResponse().Close()
Check (-not (& (Get-Module RMMToolkit.Update) { param($c) Get-ForeignRoot $c -Verbose 4>&1 | ForEach-Object { if ($_ -is [Management.Automation.VerboseRecord]) { Write-Host "  $_" } else { $_ } } } $q.ServicePoint.Certificate)) 'its certificate comes from an authority that Windows got from Microsoft'
$latest = try { Get-LatestVersion } catch { Write-Host "  $($_.Exception.Message)"; '0.0.0' }
Check ($latest -match '^\d+\.\d+\.\d+$' -and [version]$latest -ge [version]'2.4.0') "finds the newest version there: $latest"
New-Stick; $f = "$stick\checksums.txt"; [IO.File]::WriteAllText($f, ([IO.File]::ReadAllText($f) -replace 'Toolkit 9\.8\.0', 'Toolkit 2.0.0')); $was = Get-All
$code = Update-Stick -From (Get-ReleasePage)
if ([version]$latest -lt [version]'2.5.0') { Check ($code -eq 1 -and $said -match "can't be installed this way" -and (Get-All) -eq $was) 'downloads it; a version from before 2.5.0 has no list of files and is refused' }
else { Check ($code -eq 0 -and (Get-FileList $stick).Version -eq $latest -and -not @(Test-ToolkitFiles $stick).Count) "installs version $latest from there" }

Write-Host "`n--- With the window ---"
function Save-Screen([string]$Name) {
    if (-not $env:RMMTK_SHOTS) { return }
    New-Item -ItemType Directory $env:RMMTK_SHOTS -Force | Out-Null; Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $a = [Windows.Forms.Screen]::PrimaryScreen.Bounds; $b = New-Object Drawing.Bitmap $a.Width, $a.Height
    $g = [Drawing.Graphics]::FromImage($b); try { $g.CopyFromScreen(0, 0, 0, 0, $b.Size); $b.Save("$env:RMMTK_SHOTS\$Name.png") } catch { Write-Host "  no picture: $($_.Exception.Message)" } finally { $g.Dispose(); $b.Dispose() }
}
New-Stick; Copy-Item "$source\tests" $stick -Recurse; $root = $stick; $out = "$work\window"; $new = $null
Use-Window $out -More "-UpdateSource $url" {
    for ($i = 0; $i -lt 60 -and (& $text 'BtnUpdate') -ne 'Get version 9.9.0'; $i++) { Start-Sleep -Milliseconds 500 }
    Check ((& $text 'BtnUpdate') -eq 'Get version 9.9.0') "window: offers the new version ($(& $text 'BtnUpdate'))"
    Save-Screen 'update-offered'
    Add-Type -AssemblyName System.Windows.Forms; if (-not ('Rmmtk.Place' -as [type])) { Add-Type -Namespace Rmmtk -Name Place -MemberDefinition '[DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr window, int[] place);' }
    $at = New-Object int[] 4; $p.Refresh(); [void][Rmmtk.Place]::GetWindowRect($p.MainWindowHandle, $at); $room = [Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    Check ($at[3] -gt 0 -and $at[1] -ge $room.Top -and $at[3] -le $room.Bottom -and $at[0] -ge $room.Left -and $at[2] -le $room.Right) "window: fits on the screen ($($at -join ', ') in $($room.Width) x $($room.Height))"
    & $click 'BtnUpdate'; Check (& $answer 7) 'window: asks first'; Start-Sleep 1; Check ((Get-FileList $stick).Version -eq '9.8.0') 'window: No changes nothing'
    & $click 'BtnUpdate'; [void](& $answer 6)
    for ($i = 0; $i -lt 180 -and -not $script:new; $i++) { Start-Sleep -Milliseconds 500; $script:new = [Rmmtk.El]::Root().Find('name', "RMM Toolkit 9.9.0 - $env:COMPUTERNAME", $true) }
    Check $script:new "window: opens again as the new version (after $([int]($i / 2)) s)"
    if ($script:new) {
        $box = $null; for ($i = 0; $i -lt 40 -and -not $box; $i++) { Start-Sleep -Milliseconds 300; $box = $script:new.Find('class', '#32770') }
        $words = if ($box) { @($box.All($false) | ForEach-Object { $_.Name }) -join ' ' }
        Save-Screen 'update-done'
        Check ($words -match '(?s)Version 9\.9\.0 is installed.+Headline of the test' -and $words -notmatch 'Older') "window: says what is new ($($words -replace '\s+', ' '))"
        Check ($p.WaitForExit(10000)) 'window: the old one is closed'
        & taskkill.exe /PID $script:new.ProcessId /T /F *> $null
    }
}
Check (& $is '9.9.0') 'window: everything is in place'
# Changed files are named when the window opens; your own lists are not
[IO.File]::AppendAllText("$stick\lib\RMMToolkit.Tools.psm1", '# changed'); [IO.File]::AppendAllText("$stick\config\rmm-signatures.json", ' ')
Use-Window $out -More "-UpdateSource $url" {
    $box = $null; for ($i = 0; $i -lt 40 -and -not $box; $i++) { Start-Sleep -Milliseconds 300; $box = $frame.Find('class', '#32770') }
    $words = if ($box) { @($box.All($false) | ForEach-Object { $_.Name }) -join ' ' }
    Check ($words -match '(?s)not as published.+Tools\.psm1: changed' -and $words -notmatch 'signatures') "window: warns about a changed file ($($words -replace '\s+', ' '))"
}
$root = $source; $site.Stop = $true; try { $site.Listener.Abort() } catch { }
Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
Complete-Test
