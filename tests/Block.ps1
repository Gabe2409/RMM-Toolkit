#Requires -Version 5.1
<#
.SYNOPSIS
    Blocks a harmless look-alike of a remote tool on a THROW-AWAY Windows machine with
    App Control, checks that Windows really refuses it and nothing else, and lifts it again.

    First part: the policy file the toolkit writes has to be byte for byte what
    Microsoft's own command makes from the same rules.
#>
. (Join-Path $PSScriptRoot 'PcState.ps1')
foreach ($m in 'Common', 'Block') { Import-Module (Join-Path $root "lib\RMMToolkit.$m.psm1") -Force -DisableNameChecking }
$work = 'C:\rmmtk-block'; [void][IO.Directory]::CreateDirectory($work)
$build = [Environment]::OSVersion.Version.Build
$ciTool = [IO.File]::Exists("$env:SystemRoot\System32\CiTool.exe")
Write-Host "Windows build $build.$(Get-WindowsUpdateLevel), CiTool: $ciTool"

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
    'one maker'   = @(& $rule 'Maker' 'AnyDesk Software GmbH' ('A1' * 48))
    'everything'  = @((& $rule 'Maker' 'AnyDesk Software GmbH' ('A1' * 48)), (& $rule 'File' 'AnyDesk.exe'), (& $rule 'Maker' 'philandro Software GmbH' ('0B' * 32)), (& $rule 'Product' 'AnyDesk'), (& $rule 'Maker' 'Third, Inc.' ('7C' * 20)))
}
if (Get-Command ConvertFrom-CIPolicy -ErrorAction SilentlyContinue) {
    foreach ($s in $sets.Keys) {
        $xml = "$work\$s.xml"; $bin = "$work\$s.bin"
        [IO.File]::WriteAllText($xml, (New-PolicyXml $sets[$s] 'anydesk'))
        try { $null = ConvertFrom-CIPolicy -XmlFilePath $xml -BinaryFilePath $bin -ErrorAction Stop } catch { Check $false "Microsoft's command takes the rules: $s ($($_.Exception.Message))"; continue }
        $a = [IO.File]::ReadAllBytes($bin); $b = New-BlockPolicy -Rules $sets[$s] -Info 'anydesk'
        $at = -1; for ($i = 0; $i -lt [Math]::Max($a.Length, $b.Length); $i++) { if ($i -ge $a.Length -or $i -ge $b.Length -or $a[$i] -ne $b[$i]) { $at = $i; break } }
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
    if (-not $s.InForce) {
        # Older Windows: a restart is needed. Try Windows' own update call, only to see what the policy does here.
        try { $r = Invoke-CimMethod -Namespace root\Microsoft\Windows\CI -ClassName PS_UpdateAndCompareCIPolicy -MethodName Update -Arguments @{ FilePath = (Get-BlockPath Policy) } -ErrorAction Stop; Write-Host "  update call: $($r.ReturnValue)" } catch { Write-Host "  update call: $($_.Exception.Message)" }
        $s = Get-BlockState; Write-Host "  in force now: $($s.InForce)"
    }
    if ($ciTool) { Check ([bool]$s.InForce) 'in force without a restart' }
    if ($s.InForce) {
        Check (-not (Test-Runs 'invoice.exe')) 'renamed copy is refused by its product name'
        Check (-not (Test-Runs 'photos.exe')) 'renamed copy is refused by its original name'
        Check (Test-Runs 'AnyNote.exe') 'a program with a similar name still runs'
        Check ((& powershell.exe -NoProfile -Command '$ExecutionContext.SessionState.LanguageMode') -eq 'FullLanguage') 'PowerShell is not restricted'
        Check ((& cmd.exe /c echo ok) -eq 'ok') 'Windows'' own programs run'
        Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 12 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  event $($_.Id): $(("$($_.Message)" -replace '\s+', ' ').Substring(0, [Math]::Min(170, "$($_.Message)".Length)))" }
    }
    $note = Set-BlockRules
    $s = Get-BlockState; Write-Host "  lifted: '$note' | there: $($s.There)"
    Check (-not $s.There -and -not $s.Tools.Count) 'lifted: policy and list are gone'
    if ($ciTool -and $build -ge 26100) { Check (Test-Runs 'invoice.exe') 'lifted: it runs again' }
}
Complete-Test
