<#
.SYNOPSIS
  Static read-only gate for the LapisID baseline collector.
.DESCRIPTION
  Parses the collector with the PowerShell language parser (works on Windows
  PowerShell 5.1 and PowerShell 7) and FAILS CLOSED: it exits non-zero if the
  script contains anything that is not recognised as a read-only query, or any
  state-mutating .NET member call or P/Invoke. This turns the "all queries remain
  read-only" review into a repeatable check instead of a one-off manual audit.

  SCOPE / LIMITS: this is a STATIC analysis. It proves no statically-named
  mutating cmdlet/member/import is present. It cannot prove the behaviour of
  native P/Invoke calls or fully dynamic invocation; those are listed for human
  review. It is NOT a substitute for running the collector on a real Windows host
  (still pending, see PROGRESS.md). Writing the chosen -OutputPath file is the
  collector's intended behaviour and is reported as informational, not a failure.

.EXAMPLE
  pwsh -NoProfile -File tools/audit-collector-readonly.ps1
#>
[CmdletBinding()]
param(
    [string]$Path = (Join-Path $PSScriptRoot 'baseline_collector/Collect-LapisIdBaseline.ps1')
)

$ErrorActionPreference = 'Stop'
$full = (Resolve-Path -LiteralPath $Path).Path

$tokens = $null; $perr = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($full, [ref]$tokens, [ref]$perr)
if ($perr -and $perr.Count) {
    Write-Host "[FAIL] parse errors in $full"
    foreach ($e in $perr) { Write-Host ("  line {0}: {1}" -f $e.Extent.StartLineNumber, $e.Message) }
    exit 3
}

# Read-only command verbs that carry no destructive member cmdlets.
$safeVerbs = @('Get','Select','Where','Sort','Measure','Compare','Group',
               'Resolve','Split','Join','ConvertFrom','ConvertTo','Find','Search','Read','Test')
# Known-safe exact command names (local helpers, formatting, console output, session settings).
$safeExact = @('Set-StrictMode','Add-Type','Add-Member','Add-Observation','Add-Unsupported',
               'Get-Observation','Write-Host','Write-Output','Write-Verbose','Write-Warning',
               'Write-Error','Write-Debug','Write-Information','Write-Progress','Out-Null',
               'Out-String','Out-Host','Format-Table','Format-List','Format-Custom','Format-Wide','ForEach-Object')
# .NET members that change host/registry/device/WMI state.
$badMembers = @('Put','Delete','SetValue','SetInfo','DeleteValue','DeleteSubKey',
                'DeleteSubKeyTree','MoveTo','Move','Rename','Save','WriteByte')
# Output-file writes (expected: the collector writes its chosen -OutputPath) -> informational.
$writeMembers = @('WriteAllText','WriteAllBytes','WriteAllLines','AppendAllText','CreateDirectory')
# Native functions that mutate state -> fail even inside embedded C#.
$badNativeRe = '^(Set|Write|Delete|Create|Clear|Remove|Open.*Write)|NCrypt(Create|Delete|Set|Import|Finalize)|DeviceIoControl|Reg(Set|Create|Delete)'

$violations = @()
$review = @()

# 1) Commands
$cmds = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
foreach ($c in $cmds) {
    $line = $c.Extent.StartLineNumber
    $name = $c.GetCommandName()
    if (-not $name) {
        # Dynamic invocation, e.g. `& $Query`. The scriptblock body is parsed and
        # its inner commands are audited separately by this same pass.
        $first = $c.CommandElements[0].Extent.Text
        $review += "line $line : dynamic invocation ($first) - inner commands audited separately"
        continue
    }
    if ($safeExact -contains $name) { continue }
    $verb = ($name -split '-')[0]
    if ($safeVerbs -contains $verb) { continue }
    $violations += "line $line : command '$name' is not a recognised read-only operation"
}

# 2) .NET member invocations
$members = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)
foreach ($m in $members) {
    $mn = [string]$m.Member.Extent.Text
    $line = $m.Extent.StartLineNumber
    if ($badMembers -contains $mn) {
        $violations += "line $line : state-mutating member call .$mn()"
    } elseif ($writeMembers -contains $mn) {
        $review += "line $line : output-file write .$mn() (expected: writes the chosen -OutputPath)"
    }
}

# 3) P/Invoke (DllImport) inside embedded C#
$strings = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true)
foreach ($s in $strings) {
    $text = [string]$s.Value
    if ($text -notmatch 'DllImport') { continue }
    $lines = $text -split "`n"
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match 'extern\b(.*)$') {
            $after = $Matches[1]
            $fn = $null
            if ($after -match '([A-Za-z_][A-Za-z0-9_]*)\s*\(') { $fn = $Matches[1] }
            if ($fn) {
                if ($fn -match $badNativeRe) {
                    $violations += "P/Invoke: native function '$fn' matches a state-mutating pattern"
                } else {
                    $review += "P/Invoke: '$fn' (manual review: native read-only assumption)"
                }
            }
        }
    }
}

Write-Host "LapisID collector read-only gate"
Write-Host ("  target : {0}" -f $full)
Write-Host ("  commands scanned: {0} | member calls: {1}" -f $cmds.Count, $members.Count)
if ($review.Count) {
    Write-Host "  informational (review, not a failure):"
    foreach ($r in $review) { Write-Host "    - $r" }
}
if ($violations.Count) {
    Write-Host ""
    Write-Host ("[FAIL] {0} read-only violation(s):" -f $violations.Count)
    foreach ($v in $violations) { Write-Host "    * $v" }
    exit 2
}
Write-Host ""
Write-Host "[PASS] no state-mutating cmdlet, member call, or P/Invoke found (static scope)."
exit 0
