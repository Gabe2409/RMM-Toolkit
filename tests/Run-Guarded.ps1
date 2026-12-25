# Runs one of the big tests as its own process and only believes a clear "All checks passed".
# An antivirus that ends the test halfway leaves exit code 0 behind, which must not count as passed. Neither must an error that
# PowerShell only mentions before it goes on with the next line.
# Usage: .\tests\Run-Guarded.ps1 Fixes.ps1 [the test's own arguments]
$test = $args[0]; $rest = @($args | Select-Object -Skip 1)       # @(): a single text would be passed on letter by letter
$last = ''; $errors = 0; $ErrorActionPreference = 'Continue'      # GitHub's 'Stop' would end this at the first line of an error
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot $test) @rest 2>&1 | ForEach-Object { "$_"; if ("$_".Trim() -and $_ -isnot [Management.Automation.ErrorRecord]) { $last = "$_" }; if ("$_" -match '^\s*\+ FullyQualifiedErrorId') { $errors++ } }
$code = $LASTEXITCODE
if ($errors) { Write-Host "FAIL  $test met $errors error(s) it did not expect, see above" }
if ($code -eq 0 -and -not $errors -and $last -match 'All checks passed|^SKIP') { exit 0 }
if ($last -notmatch 'All checks passed|check\(s\) failed') {
    Write-Host "FAIL  $test ended halfway, exit code $code. Last line: $last"
    Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 1121, 1122; StartTime = (Get-Date).AddMinutes(-30) } -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  Defender $($_.TimeCreated.ToString('HH:mm:ss')) $($_.Message)" }
}
exit 1
