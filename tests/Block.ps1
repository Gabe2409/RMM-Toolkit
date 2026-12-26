#Requires -Version 5.1
<#
.SYNOPSIS
    Blocks a harmless look-alike of a remote tool on a THROW-AWAY Windows machine with
    App Control, checks that Windows really refuses it and nothing else, and lifts it again.

    First part: the policy file the toolkit writes has to be byte for byte what
    Microsoft's own command makes from the same rules.
#>
. (Join-Path $PSScriptRoot 'PcState.ps1')
foreach ($m in 'Common', 'Settings', 'Drivers', 'Block') { Import-Module (Join-Path $root "lib\RMMToolkit.$m.psm1") -Force -DisableNameChecking }
$work = 'C:\rmmtk-block'; [void][IO.Directory]::CreateDirectory($work)
$build = [Environment]::OSVersion.Version.Build
$ciTool = [IO.File]::Exists("$env:SystemRoot\System32\CiTool.exe")
Write-Host "Windows build $build.$(Get-WindowsUpdateLevel), CiTool: $ciTool"

# ---------------------------------------------------------------------------
Write-Host "`n--- Drivers: same fingerprint as Windows itself works out, and how long all of them take ---"
$some = @(Get-ChildItem "$env:SystemRoot\System32\drivers\*.sys" | Get-Random -Count 12) + @(Get-ChildItem "$env:SystemRoot\System32\DriverStore\FileRepository\*\*.sys" | Get-Random -Count 12)
$same = @($some | Where-Object {
    $ms = "$((Get-AppLockerFileInformation -Path $_.FullName).Hash.HashDataString)" -replace '^0x'
    $own = @(Get-DriverPrints $_.FullName)[1]; $ok = "$ms" -ieq $own; if (-not $ok) { Write-Host "  $($_.FullName): $ms / $own" }; $ok })
Check ($same.Count -eq $some.Count) "drivers: $($same.Count) of $($some.Count) fingerprints are the same as Windows'"
$sw = [Diagnostics.Stopwatch]::StartNew(); $d = @(Get-DriverFindings); $all = @(Get-RegSubKeyNames HKLM 'SYSTEM\CurrentControlSet\Services' | Where-Object { (Get-RegValues HKLM "SYSTEM\CurrentControlSet\Services\$_")['Type'] -in 1, 2 }).Count
Write-Host "  $all drivers checked in $([Math]::Round($sw.Elapsed.TotalSeconds, 1)) s"; $d | ForEach-Object { Write-Host "  $($_.Severity) $($_.Title) | $($_.Detail)" }
Check (-not @($d | Where-Object { $_.Severity -ne 'Low' }).Count) 'drivers: no alarm on a normal Windows'

# ---------------------------------------------------------------------------
Write-Host "`n--- Same file as Microsoft's command ---"
function New-PolicyXml([object[]]$Rules, [string]$Info) {
    $e = { param($t) [Security.SecurityElement]::Escape($t) }
    $deny = @($Rules | Where-Object { $_.Kind -ne 'Maker' }); $makers = @($Rules | Where-Object { $_.Kind -eq 'Maker' }); $id = '{5D3C1B7E-2F64-4C0A-9A41-6B8E0F7D2C15}'
    $n = 0; $files = -join ($deny | ForEach-Object { $n++; "<Deny ID=`"ID_DENY_D_$n`" FriendlyName=`"$n`" $(if ($_.Kind -eq 'File') { 'FileName' } else { 'ProductName' })=`"$(& $e $_.Name)`" />" })
    $n = 0; $refs = -join ($deny | ForEach-Object { $n++; "<FileRuleRef RuleID=`"ID_DENY_D_$n`" />" })
    $n = 0; $signers = -join ($makers | ForEach-Object { $n++; "<Signer ID=`"ID_SIGNER_S_$n`" Name=`"$n`"><CertRoot Type=`"TBS`" Value=`"$($_.Tbs)`" /><CertPublisher Value=`"$(& $e $_.Name)`" /></Signer>" })
    $n = 0; $denied = -join ($makers | ForEach-Object { $n++; "<DeniedSigner SignerId=`"ID_SIGNER_S_$n`" />" })
    $options = 'Enabled:UMCI', 'Enabled:Inherit Default Policy', 'Enabled:Unsigned System Integrity Policy', 'Enabled:Boot Audit On Failure', 'Enabled:Advanced Boot Options Menu', 'Disabled:Script Enforcement', 'Enabled:Update Policy No Reboot'
    @"
<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy"><VersionEx>10.0.0.0</VersionEx><PlatformID>{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}</PlatformID>
<Rules>$(-join ($options | ForEach-Object { "<Rule><Option>$_</Option></Rule>" }))</Rules><EKUs />
<FileRules><Allow ID="ID_ALLOW_A_1" FriendlyName="Windows" FileName="*" /><Allow ID="ID_ALLOW_A_2" FriendlyName="Programs" FileName="*" />$files</FileRules>
<Signers>$signers</Signers>
<SigningScenarios>
<SigningScenario Value="131" ID="ID_SIGNINGSCENARIO_DRIVERS_1" FriendlyName="Windows"><ProductSigners><FileRulesRef><FileRuleRef RuleID="ID_ALLOW_A_1" /></FileRulesRef></ProductSigners></SigningScenario>
<SigningScenario Value="12" ID="ID_SIGNINGSCENARIO_WINDOWS" FriendlyName="Programs"><ProductSigners>$(if ($denied) { "<DeniedSigners>$denied</DeniedSigners>" })<FileRulesRef><FileRuleRef RuleID="ID_ALLOW_A_2" />$refs</FileRulesRef></ProductSigners></SigningScenario>
</SigningScenarios><UpdatePolicySigners /><CiSigners /><HvciOptions>0</HvciOptions>
<Settings><Setting Provider="PolicyInfo" Key="Information" ValueName="Id"><Value><String>$(& $e $Info)</String></Value></Setting><Setting Provider="PolicyInfo" Key="Information" ValueName="Name"><Value><String>RMM Toolkit: blocked remote tools</String></Value></Setting></Settings>
<BasePolicyID>$id</BasePolicyID><PolicyID>$id</PolicyID></SiPolicy>
"@
}
$rule = { param($kind, $name, $tbs = '') [pscustomobject]@{ Tool = 'anydesk'; Kind = $kind; Name = $name; Tbs = $tbs } }
$sets = [ordered]@{
    'one name'    = @(& $rule 'Product' 'AnyDesk')
    'names'       = @((& $rule 'File' 'AnyDesk.exe'), (& $rule 'Product' 'AnyDesk'), (& $rule 'Product' "Splashtop$([char]0xAE) Streamer  "), (& $rule 'File' 'odd & <name>.exe'))
    'any order'   = @((& $rule 'File' 'b.exe'), (& $rule 'Product' 'Zeta'), (& $rule 'File' 'A.exe'), (& $rule 'File' 'a-b.exe'), (& $rule 'Product' 'alpha'), (& $rule 'File' '_x.exe'), (& $rule 'Product' 'Beta 2'), (& $rule 'File' 'C1.exe'), (& $rule 'File' 'c.exe'), (& $rule 'Product' 'Beta'))
    'one maker'   = @(& $rule 'Maker' 'AnyDesk Software GmbH' ('A1' * 48))
    'everything'  = @((& $rule 'Maker' 'AnyDesk Software GmbH' ('A1' * 48)), (& $rule 'File' 'AnyDesk.exe'), (& $rule 'Maker' 'philandro Software GmbH' ('0B' * 32)), (& $rule 'Product' 'AnyDesk'), (& $rule 'Maker' 'Third, Inc.' ('7C' * 20)))
}
if (Get-Command ConvertFrom-CIPolicy -ErrorAction SilentlyContinue) {
    foreach ($s in $sets.Keys) {
        $xml = "$work\$s.xml"; $bin = "$work\$s.bin"
        [IO.File]::WriteAllText($xml, (New-PolicyXml $sets[$s] 'anydesk'))
        try { $null = ConvertFrom-CIPolicy -XmlFilePath $xml -BinaryFilePath $bin -ErrorAction Stop } catch { Check $false "Microsoft's command takes the rules: $s ($($_.Exception.Message))"; continue }
        $a = [IO.File]::ReadAllBytes($bin); $b = New-BlockPolicy -Rules $sets[$s] -Info 'anydesk'
        # Newer Windows writes a newer version of the format: same file with empty sections at the end. The toolkit writes the oldest that can do this.
        $off = @(for ($i = 0; $i -lt $b.Length; $i += 4) { if ($i -ge $a.Length -or [BitConverter]::ToInt32($a, $i) -ne [BitConverter]::ToInt32($b, $i)) { $i } })
        if ($off -and $off[0] -eq 0 -and $a[0] -in 7..12) { $off = @($off | Select-Object -Skip 1) }
        # Two rules are the same "allow everything": which of them belongs to Windows and which to programs is chance
        $sum = { param($x) ($off | ForEach-Object { [long][BitConverter]::ToInt32($x, $_) } | Measure-Object -Sum).Sum }
        if ($off.Count -eq 2 -and (& $sum $a) -eq (& $sum $b)) { $off = @() }
        $at = if ($off) { $off[0] } else { -1 }
        Check ($at -lt 0) "same bytes as Microsoft's command: $s ($($a.Length) bytes)"
        if ($at -ge 0) {
            Write-Host "  first difference at $at of $($a.Length) / $($b.Length)"
            foreach ($x in @(('theirs', $a), ('ours  ', $b))) { for ($i = 0; $i -lt $x[1].Length; $i += 32) { Write-Host ("  {0} {1:x4} {2}" -f $x[0], $i, (-join ($x[1][$i..([Math]::Min($i + 31, $x[1].Length - 1))] | ForEach-Object { $_.ToString('x2') }))) } }
        }
    }
} else { Write-Host 'This Windows has no ConvertFrom-CIPolicy' }

# ---------------------------------------------------------------------------
Write-Host "`n--- Policies that are here already ---"
foreach ($f in @(Get-ChildItem "$env:SystemRoot\System32\CodeIntegrity" -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.cip', '.p7b' })) {
    try { $x = Read-CiPolicy $f.FullName; Write-Host "  $($f.FullName) | $($f.Length) | '$($x.Name)' | $($x.Signer)" } catch { Write-Host "  $($f.FullName): $($_.Exception.Message)" }
}
Check (@(Get-PolicyFindings).Count -eq 0) 'nothing on a fresh Windows is reported as somebody else''s policy'

$one = "$env:SystemRoot\System32\CodeIntegrity\SiPolicy.p7b"      # the place for a PC's only policy: never the toolkit's business
function Test-NoTrace { -not (Test-Path -LiteralPath $one) -and @(Get-PolicyFindings).Count -eq 0 }

# ---------------------------------------------------------------------------
Write-Host "`n--- Blocking for real ---"
function New-Program([string]$Name, [string]$Product, [string]$Out) {
    Add-Type -TypeDefinition "using System.Reflection; [assembly: AssemblyProduct(`"$Product`")] public class P$([guid]::NewGuid().ToString('N')) { public static int Main() { return 7; } }" -OutputAssembly "$work\$Name" -OutputType ConsoleApplication
    if ($Out) { Move-Item "$work\$Name" "$work\$Out" -Force }
}
function Test-Runs([string]$Name) { try { $p = Start-Process "$work\$Name" -PassThru -Wait -WindowStyle Hidden -ErrorAction Stop; return $p.ExitCode -eq 7 } catch { Write-Host "  $($Name): $($_.Exception.Message)"; return $false } }
New-Program 'one.exe' 'AnyDesk' 'invoice.exe'          # renamed: only the product name gives it away
New-Program 'AnyDesk.exe' 'Nothing special' 'photos.exe'      # only the original file name gives it away
New-Program 'AnyNote.exe' 'AnyDesktop notes' ''
foreach ($n in 'invoice.exe', 'photos.exe', 'AnyNote.exe') { Check (Test-Runs $n) "before: $n runs" }
$why = Test-BlockSupport; Write-Host "  support: $(if ($why) { $why } else { 'yes' })"
if (-not $why) {
    $note = Set-BlockRules -Rules $sets['names']
    $s = Get-BlockState; Write-Host "  note: '$note' | in force: $($s.InForce) | tools: $($s.Tools -join ',') | since $($s.Since)"
    Check ($s.There -and $s.Tools -contains 'anydesk') 'the policy is in place'
    Check (Test-NoTrace) 'only once, and not taken for somebody else''s'
    Write-Host "  renamed copy runs: $(Test-Runs 'invoice.exe')"
    Check ([bool]$s.InForce) 'in force without a restart'
    if ($s.InForce) {
        Check (-not (Test-Runs 'invoice.exe')) 'renamed copy is refused by its product name'
        Check (-not (Test-Runs 'photos.exe')) 'renamed copy is refused by its original name'
        Check (Test-Runs 'AnyNote.exe') 'a program with a similar name still runs'
        Check ((& powershell.exe -NoProfile -Command '$ExecutionContext.SessionState.LanguageMode') -eq 'FullLanguage') 'PowerShell is not restricted'
        Check ((& cmd.exe /c echo ok) -eq 'ok') 'Windows'' own programs run'
        Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 12 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  event $($_.Id): $(("$($_.Message)" -replace '\s+', ' ').Substring(0, [Math]::Min(170, "$($_.Message)".Length)))" }
    }
    $r = @(Get-RefusedStarts -Since (Get-Date).AddMinutes(-15)); $r | ForEach-Object { Write-Host "  refused $($_.Time) $($_.Path)" }
    Check (@($r | Where-Object { $_.Path -match 'invoice\.exe$' }).Count -ge 1) 'the refused start is found in the log'

    # By who signed it: any program from another company will do
    $node = @(Get-Command node.exe, git.exe, gh.exe, 7z.exe -ErrorAction SilentlyContinue | ForEach-Object { $_.Source } | Where-Object { Get-FileMaker $_ })[0]
    if ($node) {
        $m = Get-FileMaker $node; Write-Host "  $node is signed by $($m.Name), $($m.Tbs)"
        $run = { try { $null = & $node --version 2>&1; $LASTEXITCODE -eq 0 } catch { Write-Host "  $($_.Exception.Message)"; $false } }
        Check (& $run) 'before: a signed program runs'
        $null = Set-BlockRules -Rules @(@($sets['names']) + (& $rule 'Maker' $m.Name $m.Tbs))
        Check (-not (& $run)) 'refused by its maker'
        Check (-not (Test-Runs 'invoice.exe')) 'the rules from before still hold'
        $null = Set-BlockRules -Rules $sets['names']
        Check (& $run) 'only this maker allowed again: runs again'
    } else { Check $false 'a signed program to test with' }
    $note = Set-BlockRules
    $s = Get-BlockState; Write-Host "  lifted: '$note' | there: $($s.There)"
    Check (-not $note) 'lifted: no restart needed'
    Check (-not $s.There -and -not $s.Tools.Count) 'lifted: policy and list are gone'
    Check (Test-Runs 'invoice.exe') 'lifted: it runs again'
    Check (Test-NoTrace) 'lifted: no copy stays behind'

    # A company's own rules in the old place. Never loaded here: this PC does not restart.
    $theirs = New-BlockPolicy -Rules @(& $rule 'File' 'game.exe'); $theirs[4] = $theirs[4] -bxor 1; [IO.File]::WriteAllBytes($one, $theirs)
    $same = { [Convert]::ToBase64String([IO.File]::ReadAllBytes($one)) -eq [Convert]::ToBase64String($theirs) }
    $note = Set-BlockRules -Rules $sets['names']; Write-Host "  with rules of somebody else: '$note'"
    Check ((& $same) -and (Get-BlockState).There) 'rules of somebody else are not touched'
    Check ($ciTool -or $note -eq 'Works after a restart') 'and it says when a restart is needed'
    Check (@(Get-PolicyFindings).Count -eq 1) 'they are still reported'
    $null = Set-BlockRules
    Check ((& $same) -and -not (Get-BlockState).There) 'lifted: they are still there'
    [IO.File]::Delete($one)
}
Complete-Test
