#Requires -Version 5.1
<#
    RMMToolkit.JobFile.psm1
    -----------------------
    One zip with everything about a job for your own records: reports, letter,
    logs and saved registry entries, with a checksum for each file. The removed
    programs themselves stay on the PC: no mail server or antivirus would let
    them through, and nobody should start them by accident.
    Needs RMMToolkit.Common.psm1 to be imported first.
#>

Set-StrictMode -Version 2.0

function Test-JobFileContent {
    # Pure: does a file of a result folder go into the job file? Path is relative to that folder.
    param([string]$Path, [long]$Size = 0)
    if ($Path -match '^evidence[\\/](removed-files|undo)[\\/]') { return $false }
    if ($Path -match '\.(exe|dll|msi|scr|com|sys|bat|cmd|ps1|vbs|vbe|js|hta|jar|lnk|zip|7z|rar|iso|tmp)$') { return $false }
    return $Size -le 25MB
}

function Get-JobFolders {
    # The result folders of this PC that belong to one job: everything in the week before the newest
    param([Parameter(Mandatory)][string]$OutputRoot, [int]$Days = 7)
    $all = @(foreach ($d in (Get-ChildItem -LiteralPath $OutputRoot -Directory -ErrorAction SilentlyContinue)) {
        $f = Join-Path $d.FullName 'result.json'
        if (-not [IO.File]::Exists($f)) { continue }
        try { $r = [IO.File]::ReadAllText($f) | ConvertFrom-Json } catch { continue }
        if ((Get-Prop $r 'Computer') -eq $env:COMPUTERNAME) { [pscustomobject]@{ Folder = $d.FullName; Name = $d.Name; Time = [datetime]$r.Time } }
    })
    if (-not $all) { return }
    $last = ($all | Sort-Object Time)[-1].Time
    $all | Where-Object { $_.Time -ge $last.AddDays(-$Days) } | Sort-Object Time
}

function New-JobFile {
    # Writes the zip and says what is in it: Files, LeftOut. Throws when nothing can be written.
    param([Parameter(Mandatory)][string]$OutputRoot, [Parameter(Mandatory)][string]$Path, [string]$Letter = '')
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $sums = [System.Collections.Generic.List[string]]::new(); $left = [System.Collections.Generic.List[string]]::new(); $n = 0
    $tmp = "$Path.tmp"
    if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) }
    $sha = [Security.Cryptography.SHA256]::Create()
    $zip = [IO.Compression.ZipFile]::Open($tmp, [IO.Compression.ZipArchiveMode]::Create)
    try {
        $put = {
            param($name, [byte[]]$bytes)
            $e = $zip.CreateEntry($name, [IO.Compression.CompressionLevel]::Optimal); $o = $e.Open()
            try { $o.Write($bytes, 0, $bytes.Length) } finally { $o.Dispose() }
            $sums.Add("$(([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant())  $name")
        }
        foreach ($d in (Get-JobFolders -OutputRoot $OutputRoot)) {
            foreach ($f in (Get-ChildItem -LiteralPath $d.Folder -Recurse -File -Force -ErrorAction SilentlyContinue)) {
                $rel = $f.FullName.Substring($d.Folder.Length + 1) -replace '\\', '/'
                if (-not (Test-JobFileContent $rel $f.Length)) { if ($rel -notmatch '\.tmp$|^evidence/undo/') { $left.Add("$($d.Name)/$rel ($([Math]::Ceiling($f.Length / 1KB)) KB)") }; continue }
                try {
                    # The log of a run in progress is still open for writing
                    $in = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
                    try { $b = New-Object byte[] $in.Length; $at = 0; while ($at -lt $b.Length -and ($got = $in.Read($b, $at, $b.Length - $at)) -gt 0) { $at += $got } } finally { $in.Dispose() }
                    & $put "$($d.Name)/$rel" $b; $n++
                } catch { $left.Add("$($d.Name)/$rel (could not be read: $($_.Exception.Message))") }
            }
        }
        $utf = New-Object Text.UTF8Encoding $true
        $text = { param($s) $utf.GetPreamble() + $utf.GetBytes($s) }
        if ($Letter) { & $put 'customer-letter.html' (& $text $Letter) }
        if ($left.Count) { & $put 'not-included.txt' (& $text ("These stay on the PC in ${OutputRoot}:`r`n`r`n" + ($left -join "`r`n") + "`r`n")) }
        & $put 'checksums.txt' (& $text ("SHA256 of every file in this zip, made $(Get-Date -Format 'yyyy-MM-dd HH:mm') on $env:COMPUTERNAME with RMM Toolkit $(Get-ToolkitVersion)`r`n`r`n" + ($sums -join "`r`n") + "`r`n"))
    } finally { $zip.Dispose(); $sha.Dispose() }
    if (-not $n) { [IO.File]::Delete($tmp); throw 'There are no results on this PC yet.' }
    Move-Item -LiteralPath $tmp -Destination $Path -Force -ErrorAction Stop
    [pscustomobject]@{ Files = $n; LeftOut = $left.Count }
}

Export-ModuleMember -Function *
