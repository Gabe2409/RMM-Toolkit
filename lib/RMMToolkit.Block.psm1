#Requires -Version 5.1
<#
    RMMToolkit.Block.psm1
    ---------------------
    Keeps a removed remote tool from running on this PC again, with Windows' own
    App Control (WDAC). The rules name the tool by what its programs say about
    themselves and by the maker's certificate, so a new download under another
    file name is stopped too. Everything else on the PC may run as before: the
    policy starts with Microsoft's own "allow all" and only adds what is blocked.

    Microsoft's commands to build such a policy don't exist on Windows Home, so
    New-BlockPolicy writes the file itself. tests\Block.ps1 checks on real Windows
    that it is byte for byte what Microsoft's ConvertFrom-CIPolicy makes.
    File format: github.com/mattifestation/WDACTools (Matt Graeber, BSD 3-Clause).

    Also here: policies of others that keep programs from starting.
    Needs RMMToolkit.Common.psm1.
#>

Set-StrictMode -Version 2.0

$script:PolicyId = '{5D3C1B7E-2F64-4C0A-9A41-6B8E0F7D2C15}'       # never change: older versions of the toolkit must find it
$script:CiDir = "$env:SystemRoot\System32\CodeIntegrity"
$script:CiTool = "$env:SystemRoot\System32\CiTool.exe"      # Windows 11 22H2 and newer
$script:OnePolicy = "$script:CiDir\SiPolicy.p7b"      # where a PC's only policy lives in the older way of doing this

function Get-BlockPath([ValidateSet('Policy', 'List')][string]$What) {
    # The policy itself, and next to it what it blocks. Only administrators can write there.
    if ($What -eq 'Policy') { "$script:CiDir\CiPolicies\Active\$script:PolicyId.cip" } else { "$script:CiDir\rmm-toolkit-blocked.json" }
}

function Test-BlockSupport {
    # '' when this Windows can do it, otherwise why not
    param([int]$Build = [Environment]::OSVersion.Version.Build, [int]$Update = $(Get-WindowsUpdateLevel))
    if ($Build -lt 19041) { return 'this Windows is too old for it (needs Windows 10 version 2004 or newer)' }
    if ($Build -lt 22000 -and $Build -ne 20348 -and $Update -lt 2788) { return 'install the Windows updates first' }      # KB5024351: before it, only some editions
    return ''
}

function Get-WindowsUpdateLevel { [int](Get-RegValues HKLM 'SOFTWARE\Microsoft\Windows NT\CurrentVersion')['UBR'] }

# ---------------------------------------------------------------------------
# How to recognise a tool: rules from its own programs
# ---------------------------------------------------------------------------

function Get-DerPart([byte[]]$Bytes, [int]$At) {
    # Where the content of an ASN.1 element starts and how long it is
    $n = [int]$Bytes[$At + 1]; $start = $At + 2
    if ($n -ge 0x80) { $count = $n -band 0x7F; $n = 0; for ($i = 0; $i -lt $count; $i++) { $n = $n * 256 + $Bytes[$start++] } }
    [pscustomobject]@{ Start = $start; Length = $n }
}

function Get-TbsHash($Certificate) {
    # How App Control names a certificate: the hash of its signed part, made the same way as for its signature
    $sha = switch ($Certificate.SignatureAlgorithm.Value) {
        { $_ -in '1.2.840.113549.1.1.5', '1.2.840.10045.4.1' } { [Security.Cryptography.SHA1]::Create() }
        { $_ -in '1.2.840.113549.1.1.11', '1.2.840.10045.4.3.2' } { [Security.Cryptography.SHA256]::Create() }
        { $_ -in '1.2.840.113549.1.1.12', '1.2.840.10045.4.3.3' } { [Security.Cryptography.SHA384]::Create() }
        { $_ -in '1.2.840.113549.1.1.13', '1.2.840.10045.4.3.4' } { [Security.Cryptography.SHA512]::Create() }
    }
    if (-not $sha) { return '' }
    $raw = $Certificate.RawData
    $at = (Get-DerPart $raw 0).Start; $tbs = Get-DerPart $raw $at
    try { return (-join ($sha.ComputeHash($raw, $at, $tbs.Start - $at + $tbs.Length) | ForEach-Object { $_.ToString('X2') })) } finally { $sha.Dispose() }
}

function Get-FileMaker {
    # Company in the file's signature and the certificate that stands behind it, both read from the file, nothing online
    param([string]$Path)
    $fs = $null
    try {
        $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete'); $r = New-Object IO.BinaryReader($fs)
        if ($r.ReadUInt16() -ne 0x5A4D) { return }
        $fs.Position = 0x3C; $pe = $r.ReadInt32(); $fs.Position = $pe; if ($r.ReadUInt32() -ne 0x4550) { return }
        $fs.Position = $pe + 24; $fs.Position = $pe + $(if ($r.ReadUInt16() -eq 0x20B) { 168 } else { 152 })      # where the header says the signature is
        $at = $r.ReadUInt32(); $size = $r.ReadUInt32()
        if (-not $at -or $size -lt 16 -or $size -gt 1MB -or $at + $size -gt $fs.Length) { return }
        $fs.Position = $at; $size = $r.ReadUInt32(); $null = $r.ReadUInt32()
        if ($size -lt 16 -or $size -gt 1MB) { return }
        Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
        $cms = New-Object Security.Cryptography.Pkcs.SignedCms; $cms.Decode($r.ReadBytes($size - 8))
        $leaf = $cms.SignerInfos[0].Certificate
        $above = @($cms.Certificates | Where-Object { $_.Subject -eq $leaf.Issuer -and $_.Thumbprint -ne $leaf.Thumbprint })[0]
        if ($above) { [pscustomobject]@{ Name = $leaf.GetNameInfo('SimpleName', $false); Tbs = Get-TbsHash $above } }
    } catch { } finally { if ($fs) { $fs.Dispose() } }
}

# Names that many programs share. A rule on one of them would stop other software.
$script:CommonNames = '^(setup|install(er)?|uninst\w*|unins\d*|updat(e|er)|service|agent|client|server|host|helper|launcher|viewer|main|app|start|run|tray|core|level|remote ?access)(32|64|_x\w+)?(\.(exe|dll))?$|^(microsoft|windows)\b|chromium|electron|crashpad|webview'

function Test-BlockRule {
    <#
        Only what clearly belongs to this tool may be blocked. Rules also come back
        from result files that anybody on the PC could have edited, so each one has
        to fit the tool's own signature.
    #>
    param($Rule, $Vendor)
    $name = [string](Get-Prop $Rule 'Name'); $tbs = [string](Get-Prop $Rule 'Tbs')
    if ($name.Trim().Length -lt 3 -or $name.Length -gt 200 -or $name -match '[*%\x00-\x1F]' -or $name -match $script:CommonNames) { return $false }
    $field = switch ([string](Get-Prop $Rule 'Kind')) { 'Maker' { 'signers' } 'Product' { 'products' } 'File' { 'processes' } }
    if (-not $field -or ($field -eq 'signers') -ne [bool]$tbs -or ($tbs -and $tbs -notmatch '^([0-9A-F]{40}|[0-9A-F]{64}|[0-9A-F]{96}|[0-9A-F]{128})$')) { return $false }
    if (@(Get-Prop (Get-Prop $Vendor 'block') $field) -contains $name) { return $true }
    return [bool](Test-PatternMatch -Text $name.Trim() -Patterns @(Get-Prop $Vendor $field | Where-Object { $_ }))
}

function Get-BlockRules {
    # Rules for one tool: names known from its signature, and what its programs on this PC say about themselves
    param([Parameter(Mandatory)]$Vendor, [string[]]$Files = @())
    $all = [ordered]@{}
    $add = { param($kind, $name, $tbs)
        $r = [pscustomobject][ordered]@{ Tool = $Vendor.key; Kind = $kind; Name = $name; Tbs = $tbs }
        if (Test-BlockRule $r $Vendor) { $all["$kind|$name|$tbs".ToLowerInvariant()] = $r } }
    $known = Get-Prop $Vendor 'block'
    foreach ($n in @(Get-Prop $known 'products')) { if ($n) { & $add 'Product' $n '' } }
    foreach ($n in @(Get-Prop $known 'processes')) { if ($n) { & $add 'File' $n '' } }
    foreach ($f in ($Files | Where-Object { $_ -match '\.(exe|dll)$' } | Select-Object -Unique -First 60)) {
        if (-not [IO.File]::Exists($f)) { continue }
        try { $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($f) } catch { continue }
        if ($v.ProductName) { & $add 'Product' $v.ProductName '' }       # not trimmed: Windows compares it exactly
        if ($v.OriginalFilename) { & $add 'File' $v.OriginalFilename '' }
        if (Get-Prop $Vendor 'signers') { $m = Get-FileMaker $f; if ($m -and $m.Tbs) { & $add 'Maker' $m.Name $m.Tbs } }
    }
    return @($all.Values)
}

function Get-ToolPrograms {
    # The program files of a tool as the scan found it
    param($Tool)
    @(@($Tool.Services | ForEach-Object { Get-CommandTargetPath $_.PathName }) + @($Tool.Processes | ForEach-Object { $_.ExecutablePath }) + @($Tool.Files) +
      @(foreach ($d in @($Tool.Folders)) { if ($d) { Get-ChildItem -LiteralPath $d -Filter *.exe -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 40 | ForEach-Object { $_.FullName } } }) | Where-Object { $_ } | Select-Object -Unique)
}

# ---------------------------------------------------------------------------
# The policy file
# ---------------------------------------------------------------------------

function New-BlockPolicy {
    <#
        Rules -> the bytes of an App Control policy: allow everything, except these.
        Layout: header, file rules, makers, scenarios (Windows itself = 131, programs
        = 12), settings, then one section per later version of the format.
    #>
    param([AllowEmptyCollection()][object[]]$Rules = @(), [string]$Info = '')
    $ms = New-Object IO.MemoryStream; $w = New-Object IO.BinaryWriter($ms)
    $num = { param($n) $w.Write([uint32]$n) }
    $blob = { param([byte[]]$b) $w.Write([uint32]$b.Length); if ($b.Length) { $w.Write($b, 0, $b.Length); for ($i = $b.Length; $i % 4; $i++) { $w.Write([byte]0) } } }
    $text = { param([string]$s) $b = [Text.Encoding]::Unicode.GetBytes($s); $w.Write([uint32]$b.Length); if ($b.Length) { $w.Write($b, 0, $b.Length); for ($i = $b.Length; $i % 4; $i++) { $w.Write([byte]0) } }; $w.Write([uint32]0) }
    $guid = { param([string]$g) $b = ([guid]$g).ToByteArray(); $w.Write($b, 0, 16) }
    # Same order as Microsoft's own command: refused before allowed, products before file names, each by name
    $files = @(foreach ($kind in 'Product', 'File') {
            $names = [string[]]@($Rules | Where-Object { $_.Kind -eq $kind } | ForEach-Object { $_.Name }); [Array]::Sort($names, [StringComparer]::OrdinalIgnoreCase)
            foreach ($n in $names) { [pscustomobject]@{ Allow = $false; File = $(if ($kind -eq 'File') { $n } else { '' }); Product = $(if ($kind -eq 'Product') { $n } else { '' }) } }
        }) + @([pscustomobject]@{ Allow = $true; File = '*'; Product = '' }, [pscustomobject]@{ Allow = $true; File = '*'; Product = '' })
    $windows = $files.Count - 2       # the "allow" for Windows itself; the last one is for programs
    $makers = @($Rules | Where-Object { $_.Kind -eq 'Maker' })

    # Header. Options: check programs, unsigned policy, start menu and audit mode when Windows can't start, leave scripts alone, take effect without a restart, keep Windows' own policy
    & $num 7; & $guid $script:PolicyId; & $guid '2E07F7E4-194C-4D20-B7C9-6F44A6C5A234'
    $w.Write([uint32]0x91CC0004L); & $num 0; & $num $files.Count; & $num $makers.Count; & $num 2
    $w.Write([uint64]0x000A000000000000L); & $num 64       # version 10.0.0.0, then how long the header is
    foreach ($f in $files) { & $num ([int]$f.Allow); & $text $f.File; $w.Write([uint64]$(if ($f.Allow) { 0 } else { [uint64]::MaxValue })); & $num 0 }
    foreach ($m in $makers) { & $num 0; & $blob ([byte[]]@(for ($i = 0; $i -lt $m.Tbs.Length; $i += 2) { [Convert]::ToByte($m.Tbs.Substring($i, 2), 16) })); & $num 0; & $text ''; & $text $m.Name; & $text ''; & $num 0 }
    & $num 0; & $num 0      # who may change the policy, who may sign for Windows: nobody in particular
    foreach ($s in 131, 12) {
        & $num $s; & $num 0; & $num 0x800C      # no older scenario to build on, no minimum hash
        & $num 0      # allowed makers
        if ($s -eq 131) { & $num 0; & $num 1; & $num $windows }
        else {
            & $num $makers.Count; for ($i = 0; $i -lt $makers.Count; $i++) { & $num $i; & $num 0 }
            & $num ($files.Count - 1); for ($i = 0; $i -lt $files.Count; $i++) { if ($i -ne $windows) { & $num $i } }
        }
        1..6 | ForEach-Object { & $num 0 }      # test signing: nothing
    }
    & $num 0
    & $num 2; foreach ($x in @(('Id', $Info), ('Name', 'RMM Toolkit: blocked remote tools'))) { & $text 'PolicyInfo'; & $text 'Information'; & $text $x[0]; & $num 3; & $text $x[1] }
    & $num 3; foreach ($f in $files) { $w.Write([uint64]0); & $num 0 }; foreach ($m in $makers) { $w.Write([uint64]0) }
    & $num 4; foreach ($f in $files) { & $text ''; & $text ''; & $text $f.Product }
    & $num 5; foreach ($f in $files) { & $text ''; $w.Write([uint64]0) }
    & $num 6; & $guid $script:PolicyId; & $guid $script:PolicyId; & $num 0
    & $num 7; foreach ($f in $files) { & $text '' }
    & $num 8
    $w.Flush(); return , $ms.ToArray()
}

# ---------------------------------------------------------------------------
# What is blocked now
# ---------------------------------------------------------------------------

function Get-ActivePolicies {
    # Windows' own answer which policies are in force; $null when this Windows can't say
    if (-not [IO.File]::Exists($script:CiTool)) { return $null }
    try { return @((& $script:CiTool -lp -json | Out-String | ConvertFrom-Json -ErrorAction Stop).Policies) } catch { return $null }
}

function Get-UserModeEnforced {
    # Older Windows only says whether any policy for programs is in force
    try { (Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop).UsermodeCodeIntegrityPolicyEnforcementStatus -eq 2 } catch { $null }
}

function Get-BlockState {
    # Rules, since when, and whether Windows really applies them ($null = can't tell)
    $list = Get-BlockPath List; $policy = Get-BlockPath Policy
    $s = [pscustomobject][ordered]@{ Rules = @(); Tools = @(); There = [IO.File]::Exists($policy); InForce = $null; Changed = $null }
    if ([IO.File]::Exists($list)) {
        try { $j = [IO.File]::ReadAllText($list) | ConvertFrom-Json -ErrorAction Stop; $s.Rules = @(Get-Prop $j 'Rules' | Where-Object { $_ }) } catch { Write-TriageLog "Can't read $($list): $($_.Exception.Message)" -Level WARN }
    }
    $s.Tools = @($s.Rules | ForEach-Object { $_.Tool } | Select-Object -Unique)
    if ($s.There) {
        $s.Changed = [IO.File]::GetLastWriteTime($policy)
        $all = Get-ActivePolicies
        if ($null -ne $all) { $s.InForce = [bool]@($all | Where-Object { "{$("$(Get-Prop $_ 'PolicyID')".Trim('{}'))}" -eq $script:PolicyId -and (Get-Prop $_ 'IsEnforced') }).Count }
        else { $s.InForce = Get-UserModeEnforced }
    } else { $s.InForce = $false }
    return $s
}

function Test-OwnPolicy([string]$Path) {
    # The toolkit's rules, whatever the file is called: the number of a policy is also inside it
    if (-not [IO.File]::Exists($Path)) { return $false }
    try { $b = [IO.File]::ReadAllBytes($Path) } catch { return $false }
    return $b.Length -ge 20 -and $b[0] -ne 0x30 -and (New-Object Guid (, [byte[]]$b[4..19])) -eq [guid]$script:PolicyId
}

function Update-CiPolicy([string]$File) {
    # Has Windows take over a policy file now. $false = it does at the next start.
    if ([IO.File]::Exists($script:CiTool)) {
        $r = & $script:CiTool --update-policy $File -json 2>&1 | Out-String
        if ($LASTEXITCODE) { throw "Windows did not take the policy: $($r.Trim())" }
        return $true
    }
    $policy = Get-BlockPath Policy; [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($policy)); [IO.File]::Copy($File, $policy, $true)
    # Without CiTool, Windows also writes what it loads to SiPolicy.p7b. Rules that somebody else has there must stay, and a copy of ours must not.
    if ([IO.File]::Exists($script:OnePolicy) -and -not (Test-OwnPolicy $script:OnePolicy)) { Write-TriageLog 'Takes effect at the next start: loading it now would overwrite the rules this PC has already'; return $false }
    try { $null = Invoke-CimMethod -Namespace root\Microsoft\Windows\CI -ClassName PS_UpdateAndCompareCIPolicy -MethodName Update -Arguments @{ FilePath = $policy } -ErrorAction Stop; return $true } catch { Write-TriageLog "Takes effect at the next start: $($_.Exception.Message)"; return $false }
    finally { if (Test-OwnPolicy $script:OnePolicy) { try { [IO.File]::Delete($script:OnePolicy) } catch { Write-TriageLog "Can't delete $($script:OnePolicy): $($_.Exception.Message)" -Level WARN } } }
}

function Set-BlockRules {
    # Makes these the blocked ones; none = the policy goes. Returns what the technician has to know, if anything.
    param([object[]]$Rules = @())
    $policy = Get-BlockPath Policy; $list = Get-BlockPath List; $old = Get-BlockState
    $Rules = @($Rules | Where-Object { $_ })
    if ($Rules) { $why = Test-BlockSupport; if ($why) { throw "left alone: $why" } }
    elseif (-not $old.There) { [IO.File]::Delete($list); return }
    $tools = @($Rules | ForEach-Object { $_.Tool } | Select-Object -Unique)
    $new = "$script:CiDir\rmm-toolkit-new.cip"; $before = if ($old.There) { [IO.File]::ReadAllBytes($policy) }
    try {
        # Without rules it allows everything. Windows keeps a removed policy until the next start, so the last one it gets has to be harmless.
        [IO.File]::WriteAllBytes($new, (New-BlockPolicy -Rules $Rules -Info ($tools -join ',')))
        $now = if ($Rules -or [Environment]::OSVersion.Version.Build -lt 26100) { Update-CiPolicy $new } else { $true }
        if (-not $Rules) { Remove-CiPolicy $script:PolicyId $policy; [IO.File]::Delete($list); return $(if (-not $now) { 'Works after a restart' }) }
        foreach ($r in $Rules) { if (-not (Get-Prop $r 'Since')) { $r | Add-Member -NotePropertyName Since -NotePropertyValue (Get-Date).ToString('yyyy-MM-dd HH:mm') -Force } }
        $j = [pscustomobject][ordered]@{ What = 'Remote tools that the RMM Toolkit keeps from running on this PC. To allow them again: start the toolkit, scan, tick them under Findings. By hand: delete CiPolicies\Active\' + $script:PolicyId + '.cip and restart.'
            Rules = $Rules }
        [IO.File]::WriteAllText($list, ($j | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding $true))
        if (-not $now -or -not (Get-BlockState).InForce) { return 'Works after a restart' }
    } catch {
        $what = $_.Exception.Message
        try { if ($before) { [IO.File]::WriteAllBytes($new, $before); [void](Update-CiPolicy $new) } else { Remove-CiPolicy $script:PolicyId $policy } } catch { }
        throw $what
    } finally { [IO.File]::Delete($new) }
}

function Remove-CiPolicy([string]$Id, [string]$File) {
    if (-not [IO.File]::Exists($File)) { return }
    if ([IO.File]::Exists($script:CiTool)) { $null = & $script:CiTool --remove-policy $Id -json 2>&1 }
    if ([IO.File]::Exists($File)) { [IO.File]::Delete($File) }
}

# ---------------------------------------------------------------------------
# What can be blocked or allowed again
# ---------------------------------------------------------------------------

function New-BlockFix { param([string]$Tool, [object[]]$Rules = @(), [switch]$On) New-Fix -Kind 'Block' -Target $Tool -Text 'Keep it from running on this PC again' -Data @{ Tool = $Tool; Rules = $Rules } -On:$On }
function New-UnblockFix { param([string]$Tool) New-Fix -Kind 'Unblock' -Target $Tool -Text 'Let it run on this PC again' -Data @{ Tool = $Tool } }

function Get-BlockName([string]$Key, $Vendors) { $v = @($Vendors | Where-Object { $_.key -eq $Key })[0]; if ($v) { $v.name } else { $Key } }

function Test-MayBlock {
    <#
        '' = this tool may be blocked. A company that uses the tool itself must not
        lock itself out: ScreenConnect counts as used as soon as one address is trusted.
    #>
    param([string]$Tool, $Watchlist)
    if (@($Watchlist.trustedTools) -contains $Tool) { return 'your company uses it' }
    if ($Tool -eq 'screenconnect' -and @($Watchlist.trustedTenantHosts | Where-Object { $_ }).Count) { return 'your company uses ScreenConnect itself' }
    return ''
}

function Test-BlockHolds($State, [string]$Tool, [datetime]$Boot = [datetime]::MaxValue) {
    # Blocked, and not found to be without effect although Windows was restarted since
    return $State.Tools -contains $Tool -and $State.There -and ($State.InForce -ne $false -or $State.Changed -gt $Boot)
}

function Get-BlockCandidates {
    <#
        For RMM-Fix.ps1: every tool that a scan found on this PC, with rules that
        are checked again here, and every blocked one, to allow it again.
    #>
    param($Results, $Config, $State = $(Get-BlockState), [string]$Support = $(Test-BlockSupport), [datetime]$Boot = $(Get-BootMoment))
    $give = { param($fix, $title) $fix | Add-Member -NotePropertyName Title -NotePropertyValue $title -Force; $fix }
    $seen = @{}
    $listed = @($State.Rules | Group-Object Tool | ForEach-Object { [pscustomobject]@{ Key = $_.Name; Rules = @($_.Group) } })
    foreach ($b in $listed + @($Results | Sort-Object { [datetime]$_.Time } -Descending | ForEach-Object { Get-Prop $_ 'Blockable' })) {
        $key = [string](Get-Prop $b 'Key'); if (-not $key -or $seen[$key]) { continue }; $seen[$key] = $true
        $v = @($Config.Index.Vendors | Where-Object { $_.key -eq $key })[0]
        if (-not $v -or $Support -or (Test-MayBlock $key $Config.Watchlist) -or (Test-BlockHolds $State $key $Boot)) { continue }
        $own = @($Config.Signatures.vendors | Where-Object { $_.key -eq $key })[0]
        $rules = @(@(Get-Prop $b 'Rules') + @(Get-BlockRules -Vendor $own) | Where-Object { $_ -and (Get-Prop $_ 'Tool') -eq $key -and (Test-BlockRule $_ $own) } | Sort-Object Kind, Name, Tbs -Unique)
        if ($rules) { & $give (New-BlockFix $key $rules) "Blocked on this PC: $($v.name)" }
    }
    foreach ($t in $State.Tools) { & $give (New-UnblockFix $t) "$(Get-BlockName $t $Config.Signatures.vendors) is blocked on this PC" }
}

function Get-Blockable {
    <#
        For the result file: which of the found tools could be blocked, with what is
        needed for it. Learned while the tool is still there, because afterwards its
        files are gone. Tools of earlier results are kept.
        Auto = block it together with the removal, without being asked for each tool.
    #>
    param($Tools, $Config, $Earlier = @())
    $all = [ordered]@{}; $auto = { param($vendor) [bool](Get-Prop $vendor 'abused') -and -not (Get-Prop $vendor 'neverBlock') }
    foreach ($t in $Tools) {
        $v = @($Config.Signatures.vendors | Where-Object { $_.key -eq $t.Key })[0]
        if (-not $v -or $t.Trusted -or -not ($t.Removable -or $t.Key -eq 'screenconnect') -or (Test-MayBlock $t.Key $Config.Watchlist)) { continue }
        $rules = @(Get-BlockRules -Vendor $v -Files (Get-ToolPrograms $t))
        if ($rules) { $all[$t.Key] = [pscustomobject][ordered]@{ Key = $t.Key; Name = $v.name; Here = $true; Auto = (& $auto $v); Rules = $rules } }
    }
    foreach ($b in ($Earlier | Sort-Object { [datetime]$_.Time } -Descending | ForEach-Object { Get-Prop $_ 'Blockable' })) {
        $k = [string](Get-Prop $b 'Key'); if (-not $k -or $all.Contains($k) -or (Test-MayBlock $k $Config.Watchlist)) { continue }
        $v = @($Config.Signatures.vendors | Where-Object { $_.key -eq $k })[0]; if (-not $v) { continue }
        $rules = @(Get-Prop $b 'Rules' | Where-Object { $_ -and (Get-Prop $_ 'Tool') -eq $k -and (Test-BlockRule $_ $v) })
        if ($rules) { $all[$k] = [pscustomobject][ordered]@{ Key = $k; Name = $v.name; Here = $false; Auto = (& $auto $v); Rules = $rules } }
    }
    return @($all.Values)
}

function Get-BlockFindings {
    # What the scan says about blocked tools, and about removed ones that nothing keeps out
    param($State, $Blockable = @(), $Config, [string]$Support = '', [datetime]$Boot = [datetime]::MaxValue, [object[]]$Refused = @())
    $row = { param($sev, $title, $detail, $fix, $kind = 'Keep out') [pscustomobject]@{ Severity = $sev; Category = $kind; Title = $title; Detail = $detail; Fix = $fix } }
    foreach ($t in $State.Tools) {
        $n = Get-BlockName $t $Config.Signatures.vendors; $when = [string](Get-Prop @($State.Rules | Where-Object { $_.Tool -eq $t })[0] 'Since')
        if (Test-BlockHolds $State $t $Boot) { & $row 'Info' "$n is blocked: Windows won't start it on this PC" "Blocked with this toolkit on $when. Tick to allow it again." (New-UnblockFix $t) }
        else { & $row 'Medium' "$n should be blocked, but Windows lets it run" "Blocked with this toolkit on $when; $(if ($State.There) { 'Windows does not apply the rules' } else { 'somebody deleted the rules since' })." (New-BlockFix $t @($State.Rules | Where-Object { $_.Tool -eq $t }) -On) }
    }
    foreach ($b in $Blockable) {
        if ($b.Here -or $Support -or $State.Tools -contains $b.Key) { continue }
        & $row 'Low' "$($b.Name) is gone, but can simply be installed again" 'Scammers call again. Tick to have Windows refuse it from now on; the customer can''t start it either. Can be undone.' (New-BlockFix $b.Key $b.Rules)
    }
    if ($Refused) {
        $last = @($Refused | Sort-Object Time)[-1]
        & $row 'Medium' "Somebody tried to start a blocked remote tool: $($Refused.Count) time$(if ($Refused.Count -ne 1) { 's' }), last $($last.Time.ToString('yyyy-MM-dd HH:mm'))" "Windows refused it: $(@($Refused | ForEach-Object { $_.Path } | Select-Object -Unique -First 4) -join ', '). Ask the customer who called." $null 'Blocked start'
    }
}

function Get-RefusedStarts {
    # Windows' own record of what the toolkit's rules stopped: programs (3077) and Windows Installer packages (8029)
    param([datetime]$Since)
    foreach ($q in @(@('Microsoft-Windows-CodeIntegrity/Operational', 3077), @('Microsoft-Windows-AppLocker/MSI and Script', 8029))) {
        try { $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $q[0]; Id = $q[1]; StartTime = $Since } -MaxEvents 500 -ErrorAction Stop) } catch { continue }
        foreach ($e in $ev) { $p = Get-RefusedPath $e.ToXml(); if ($p) { [pscustomobject]@{ Time = $e.TimeCreated; Path = $p } } }
    }
}

function Get-RefusedPath([string]$Xml) {
    # Pure. The file in such an event, or '' when other rules than the toolkit's stopped it
    $h = @{}; foreach ($d in ([xml]$Xml).Event.EventData.Data) { $h[$d.GetAttribute('Name')] = $d.InnerText }
    if ("{$("$($h['PolicyGUID'])".Trim('{}'))}" -ne $script:PolicyId) { return '' }
    return "$($h['File Name'])$($h['FilePath'])" -replace '^\\Device\\HarddiskVolume\d+', ''
}

function Get-BootMoment { try { (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime } catch { [datetime]::MaxValue } }

# ---------------------------------------------------------------------------
# Policies of others
# ---------------------------------------------------------------------------

function Read-CiPolicy {
    # Who signed a policy file, its name and every name in it. Text only: enough to say what it is about.
    param([string]$Path)
    $b = [IO.File]::ReadAllBytes($Path); $signer = ''
    if ($b.Length -gt 4 -and $b[0] -eq 0x30) {
        Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
        $cms = New-Object Security.Cryptography.Pkcs.SignedCms; $cms.Decode($b)
        $signer = $cms.SignerInfos[0].Certificate.Subject; $b = $cms.ContentInfo.Content
    }
    $words = @(foreach ($shift in 0, 1) { [regex]::Matches([Text.Encoding]::Unicode.GetString($b, $shift, ($b.Length - $shift)), '[\x20-\x7E\u00A0-\u017F]{3,}') | ForEach-Object { $_.Value } })
    $i = [array]::IndexOf($words, 'PolicyInfo'); $name = ''
    for ($n = 0; $n -lt $words.Count - 1; $n++) { if ($words[$n] -eq 'Name' -and $i -ge 0) { $name = $words[$n + 1]; break } }
    [pscustomobject]@{ Path = $Path; Id = [IO.Path]::GetFileNameWithoutExtension($Path); Signer = $signer; Name = $name; Words = $words }
}

$script:Protection = 'MsMpEng|MpCmdRun|Windows Defender|Malwarebytes|mbam|Sentinel(One|Agent)|CrowdStrike|CSFalcon|Kaspersky|Bitdefender|Sophos|\bESET\b|ekrn|Avast|\bAVG\b|McAfee|Symantec|Norton|Trend Micro|Huntress|Webroot|Cylance|Carbon ?Black|MsSense|Elastic(Agent|Endpoint)'

function Get-PolicyFindings {
    <#
        App Control policies on this PC that are neither Microsoft's nor the
        toolkit's own. Attackers with administrator rights add one to keep virus
        protection from starting; it even survives a restart. Changes nothing.
    #>
    param([bool]$Managed, [string]$Folder = $script:CiDir)
    $paths = @(foreach ($p in [IO.Path]::Combine($Folder, 'CiPolicies', 'Active'), $Folder) { if ([IO.Directory]::Exists($p)) { [IO.Directory]::GetFiles($p) | Where-Object { $_ -match '\.cip$|[\\/]SiPolicy\.p7b$' } } })
    foreach ($p in $paths) {
        $id = [IO.Path]::GetFileNameWithoutExtension($p); if ($id -eq $script:PolicyId -or $id -eq 'rmm-toolkit-new' -or ($id -eq 'SiPolicy' -and (Test-OwnPolicy $p))) { continue }
        try { $x = Read-CiPolicy $p } catch { [pscustomobject]@{ Severity = 'Low'; Title = "A rule set about which programs may start could not be read: $id"; Detail = "$p. $($_.Exception.Message)"; Fix = $null }; continue }
        if ($x.Signer -match 'O=Microsoft Corporation') { continue }
        $av = @($x.Words | Where-Object { $_ -match $script:Protection } | Select-Object -Unique -First 6)
        $sev = if ($Managed) { 'Info' } elseif ($av) { 'High' } else { 'Medium' }
        $fix = if (-not $Managed -and -not $x.Signer) { New-Fix -Kind 'Policy' -Target $p -Text 'Take this rule set away (works after a restart)' -Data @{ Path = $p; Id = $id } -On:([bool]$av) }
        [pscustomobject]@{ Severity = $sev; Title = "Somebody set rules about which programs may start on this PC$(if ($x.Name) { ": $($x.Name)" })$(if ($av) { ". They name virus protection: $($av -join ', ')" })"
            Detail = "$p, $(if ($x.Signer) { "signed by $(Get-CommonName $x.Signer)" } else { 'not signed' }). $(if ($Managed) { 'Set by this company.' } else { 'Attackers use this to keep virus protection from starting. A few people set such rules themselves; ask.' })$(if ($x.Signer -and -not $Managed) { ' Signed rules can only be taken away by who made them, or Windows won''t start.' })"; Fix = $fix }
    }
}

Export-ModuleMember -Function *
