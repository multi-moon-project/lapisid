<#
.SYNOPSIS
  Unit tests for the LapisID collector: helpers, SMBIOS parser, embedded C# and pre-flight refusals.
.DESCRIPTION
  The collector body never runs in this process. Its helper functions and state initialisers
  are taken from the parsed script (AST) and defined here; every SMBIOS table and EK structure
  below is synthetic. The two embedded C# blocks are compiled in renamed namespaces to prove
  that they compile with Windows PowerShell 5.1 Add-Type; only TpmPublic.CheckRsaPublic is
  called, on synthetic bytes. No firmware, TPM, CIM or network function is invoked.

  Pre-flight refusals start a copy of the real collector, placed in a temporary synthetic
  repository, in a child powershell.exe with an argument it must refuse before its first query
  (folder, trailing separator, non-file-system provider, UNC path, repository path outside
  lab-output, existing file without -Force, empty CaseId). Each must exit 1 with the expected
  message, create no file and leave the existing file unchanged. The ConstrainedLanguage refusal
  runs the copy in a runspace whose language mode is ConstrainedLanguage. Every case is arranged
  so that a second guard would still stop the run if the guard under test regressed.

  Exit code: 0 all checks passed | 1 a check failed.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy RemoteSigned -File tests\powershell\Test-CollectorUnits.ps1
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repo = [IO.Path]::GetFullPath([IO.Path]::Combine($PSScriptRoot, '..', '..'))
$collector = [IO.Path]::Combine($repo, 'tools', 'baseline_collector', 'Collect-LapisIdBaseline.ps1')
$tokens = $null; $perr = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($collector, [ref]$tokens, [ref]$perr)
if ($perr.Count) { throw "Test setup: the collector does not parse ($($perr.Count) errors)." }

$script:checks = 0
$script:failures = [System.Collections.Generic.List[string]]::new()
function Test-Check([string]$Id, [bool]$Ok, [string]$Detail = '') {
    $script:checks++
    if ($Ok) { Write-Host ("ok    {0}" -f $Id) }
    else { Write-Host ("FAIL  {0}: {1}" -f $Id, $Detail); $script:failures.Add($Id) }
}
function Invoke-Safe([scriptblock]$Block) {
    try {
        $v = & $Block
        if ($null -eq $v) { return [pscustomobject]@{ Kind = 'null'; Value = $null; Ex = '' } }
        return [pscustomobject]@{ Kind = 'value'; Value = $v; Ex = '' }
    } catch {
        return [pscustomobject]@{ Kind = 'throw'; Value = $null; Ex = $_.Exception.GetBaseException().GetType().FullName }
    }
}
function Assert-Result([string]$Id, [scriptblock]$Block, [string]$Kind, $Expected = $null, [string]$ExType = '') {
    $r = Invoke-Safe $Block
    $ok = ($r.Kind -eq $Kind)
    if ($ok -and $Kind -eq 'value') { $ok = ([string]$r.Value -ceq [string]$Expected) }
    if ($ok -and $Kind -eq 'throw' -and $ExType) { $ok = ($r.Ex -eq $ExType) }
    $got = switch ($r.Kind) { 'throw' { 'throw ' + $r.Ex } 'value' { "value '" + $r.Value + "'" } default { 'null' } }
    Test-Check $Id $ok ("expected {0} {1}{2}; got {3}" -f $Kind, $Expected, $ExType, $got)
}
function Get-Rows { $rows = @{}; foreach ($o in $script:observations) { $rows[$o.path] = $o }; return $rows }

# ---------------------------------------------------------------- load the collector's helpers
$definitions = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false))
foreach ($definition in $definitions) { . ([scriptblock]::Create($definition.Extent.Text)) }
Test-Check 'setup-helpers-loaded' ($definitions.Count -eq 10) "found $($definitions.Count) function definitions"
# The helpers' script-scope state, initialised with the collector's own statements.
$stateNames = @('$script:observations', '$script:recordedPaths', '$script:abortedSections', '$script:strictUtf8')
$stateStatements = @{}
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [System.Management.Automation.Language.AssignmentStatementAst] -and $stateNames -contains $statement.Left.Extent.Text) {
        $stateStatements[$statement.Left.Extent.Text] = $statement.Extent.Text
    }
}
Test-Check 'setup-state-statements' ($stateStatements.Count -eq 4) "found $($stateStatements.Count) of 4"
function Reset-CollectorState { foreach ($name in $stateNames) { . ([scriptblock]::Create($stateStatements[$name])) } }
Reset-CollectorState
$secret = 'LAB-SENTINEL-' + [guid]::NewGuid().ToString('N')

# ---------------------------------------------------------------- Test-EmptyEvidence
$emptyCases = @(
    @{ Id = 'null'; Value = $null; Empty = $true }
    @{ Id = 'empty-string'; Value = ''; Empty = $true }
    @{ Id = 'whitespace'; Value = " `t "; Empty = $true }
    @{ Id = 'zero'; Value = 0; Empty = $false }
    @{ Id = 'false'; Value = $false; Empty = $false }
    @{ Id = 'datetime'; Value = [datetime]::new(2026, 1, 1); Empty = $false }
    @{ Id = 'text'; Value = 'x'; Empty = $false }
    @{ Id = 'empty-array'; Value = @(); Empty = $true }
    @{ Id = 'array-of-empties'; Value = @($null, '', ' '); Empty = $true }
    @{ Id = 'array-with-zero'; Value = @($null, 0); Empty = $false }
    @{ Id = 'dict-of-empties'; Value = [ordered]@{ a = $null; b = ' ' }; Empty = $true }
    @{ Id = 'dict-with-false'; Value = [ordered]@{ a = $null; b = $false }; Empty = $false }
    @{ Id = 'object-of-empties'; Value = [pscustomobject]@{ a = $null }; Empty = $true }
    @{ Id = 'nested-empties'; Value = [ordered]@{ a = @([ordered]@{ b = @($null) }) }; Empty = $true }
    @{ Id = 'nested-value'; Value = [ordered]@{ a = @([ordered]@{ b = @('x') }) }; Empty = $false }
)
foreach ($case in $emptyCases) {
    $actual = Test-EmptyEvidence $case.Value
    Test-Check ('empty-evidence-' + $case.Id) ($actual -eq $case.Empty) "returned $actual"
}

# ---------------------------------------------------------------- Add-Observation
Reset-CollectorState
Add-Observation -Path 'unit.observed' -Group 'g' -Source 's' -Status observed -Value ([ordered]@{ a = 1 })
Add-Observation -Path 'unit.empty-observed' -Group 'g' -Source 's' -Status observed -Value ' '
Add-Observation -Path 'unit.error-with-value' -Group 'g' -Source 's' -Status error -Value $secret -Note 'n'
$rows = Get-Rows
Test-Check 'add-observation-observed' ($rows['unit.observed'].status -eq 'observed' -and $rows['unit.observed'].value['a'] -eq 1)
Test-Check 'add-observation-empty-observed-is-error' ($rows['unit.empty-observed'].status -eq 'error' -and $null -eq $rows['unit.empty-observed'].value -and $rows['unit.empty-observed'].note -match 'refused an empty')
Test-Check 'add-observation-non-observed-drops-value' ($rows['unit.error-with-value'].status -eq 'error' -and $null -eq $rows['unit.error-with-value'].value)
Assert-Result 'add-observation-duplicate-path-throws' { Add-Observation -Path 'unit.observed' -Group 'g' -Source 's' -Status unsupported } throw
Assert-Result 'add-observation-case-variant-path-throws' { Add-Observation -Path 'UNIT.Observed' -Group 'g' -Source 's' -Status unsupported } throw
Assert-Result 'add-observation-unknown-status-throws' { Add-Observation -Path 'unit.bad-status' -Group 'g' -Source 's' -Status passthrough } throw
Test-Check 'add-observation-field-order' ((@($script:observations[0].PSObject.Properties | ForEach-Object { $_.Name }) -join ',') -eq 'path,group,source,status,value,note')

# ---------------------------------------------------------------- Get-FailureNote (type names and codes only)
function New-TestError([Exception]$Exception, [string]$ErrorId = 'LapisIdUnitTest') {
    [System.Management.Automation.ErrorRecord]::new($Exception, $ErrorId, [System.Management.Automation.ErrorCategory]::NotSpecified, $null)
}
$note = Get-FailureNote (New-TestError ([System.InvalidOperationException]::new($secret + ' C:\Users\lab\private')))
Test-Check 'failure-note-type-only' ($note -eq 'System.InvalidOperationException') "note: $note"
$note = Get-FailureNote (New-TestError ([System.ComponentModel.Win32Exception]::new(5)))
Test-Check 'failure-note-win32-code' ($note -eq 'System.ComponentModel.Win32Exception (0x00000005)') "note: $note"
$note = Get-FailureNote (New-TestError ([System.Exception]::new('outer', [System.IO.InvalidDataException]::new($secret))))
Test-Check 'failure-note-base-exception' ($note -eq 'System.IO.InvalidDataException') "note: $note"
$note = Get-FailureNote (New-TestError ([System.InvalidOperationException]::new('x')) 'SOURCE_CODE_ERROR,Microsoft.PowerShell.Commands.AddTypeCommand')
Test-Check 'failure-note-add-type-compile-error' ($note -eq 'System.InvalidOperationException [SOURCE_CODE_ERROR]') "note: $note"
$note = Get-FailureNote $null
Test-Check 'failure-note-null' ($note -eq 'unclassified failure') "note: $note"

# ---------------------------------------------------------------- Get-Observation / Get-QueryResult / Get-CollectionItems
Reset-CollectorState
Get-Observation -Path 'obs.value' -Group 'g' -Source 's' -Query { 'LAB-VALUE' }
Get-Observation -Path 'obs.null' -Group 'g' -Source 's' -EmptyNote 'nothing here' -Query { $null }
Get-Observation -Path 'obs.throws' -Group 'g' -Source 's' -Query { throw [System.UnauthorizedAccessException]::new($secret) }
$script:queryRan = $false
Get-Observation -Path 'obs.requires-failed' -Group 'g' -Source 's' -Requires ([pscustomobject]@{ Ok = $false; Items = @(); Error = 'System.UnauthorizedAccessException' }) -Query { $script:queryRan = $true; 'x' }
$rows = Get-Rows
Test-Check 'get-observation-observed' ($rows['obs.value'].status -eq 'observed' -and $rows['obs.value'].value -eq 'LAB-VALUE')
Test-Check 'get-observation-empty-is-unavailable' ($rows['obs.null'].status -eq 'unavailable' -and $rows['obs.null'].note -eq 'nothing here')
Test-Check 'get-observation-throw-is-error-without-message' ($rows['obs.throws'].status -eq 'error' -and $rows['obs.throws'].note -eq 'Read-only query failed: System.UnauthorizedAccessException' -and -not $rows['obs.throws'].note.Contains($secret))
Test-Check 'get-observation-failed-requirement-skips-query' ($rows['obs.requires-failed'].status -eq 'error' -and -not $script:queryRan -and $rows['obs.requires-failed'].note -eq 'Read-only query failed: System.UnauthorizedAccessException')
$okResult = Get-QueryResult -SourceQuery { 'a'; 'b' }
Test-Check 'query-result-ok' ($okResult.Ok -and $okResult.Items.Count -eq 2 -and $okResult.Error -eq '')
$singleResult = Get-QueryResult -SourceQuery { 'a' }
Test-Check 'query-result-single-item-is-array' ($singleResult.Items -is [array] -and $singleResult.Items.Count -eq 1)
$noneResult = Get-QueryResult -SourceQuery { }
Test-Check 'query-result-empty' ($noneResult.Ok -and $noneResult.Items.Count -eq 0)
$badResult = Get-QueryResult -SourceQuery { throw [System.TimeoutException]::new($secret) }
Test-Check 'query-result-failure' (-not $badResult.Ok -and $badResult.Items.Count -eq 0 -and $badResult.Error -eq 'System.TimeoutException')
Reset-CollectorState
$items = Get-CollectionItems -Result $okResult -Path 'col.ok' -Group 'g' -Source 's'
$noItems = Get-CollectionItems -Result $noneResult -Path 'col.none' -Group 'g' -Source 's'
$failedItems = Get-CollectionItems -Result $badResult -Path 'col.failed' -Group 'g' -Source 's'
$rows = Get-Rows
Test-Check 'collection-items-observed-count' ($items.Count -eq 2 -and $rows['col.ok'].status -eq 'observed' -and $rows['col.ok'].value['count'] -eq 2)
Test-Check 'collection-items-none-is-unavailable' ($noItems.Count -eq 0 -and $rows['col.none'].status -eq 'unavailable')
Test-Check 'collection-items-failure-is-error' ($failedItems.Count -eq 0 -and $rows['col.failed'].status -eq 'error' -and $rows['col.failed'].note -eq 'Read-only query failed: System.TimeoutException')

# ---------------------------------------------------------------- Invoke-CollectorSection
Reset-CollectorState
Invoke-CollectorSection -Section 'unit-ok' -Body { Add-Observation -Path 'sec.ok' -Group 'g' -Source 's' -Status unsupported -Note 'n' }
Invoke-CollectorSection -Section 'unit-abort' -Body {
    Add-Observation -Path 'sec.before' -Group 'g' -Source 's' -Status unsupported -Note 'n'
    throw [System.InvalidOperationException]::new($secret)
}
$rows = Get-Rows
Test-Check 'section-ok-not-aborted' ($script:abortedSections.Count -eq 1 -and -not $script:abortedSections.Contains('unit-ok'))
Test-Check 'section-abort-recorded' ($script:abortedSections.Contains('unit-abort') -and $rows['collector.aborted.unit-abort'].status -eq 'error' -and $rows['collector.aborted.unit-abort'].note -eq 'Collector section aborted: System.InvalidOperationException' -and $rows.ContainsKey('sec.before'))
Invoke-CollectorSection -Section 'unit-abort' -Body { throw 'again' }
Test-Check 'section-second-abort-still-counted' (@($script:abortedSections | Where-Object { $_ -eq 'unit-abort' }).Count -eq 2)

# ---------------------------------------------------------------- SMBIOS parser (synthetic tables, no RawSMBIOSData header)
function New-Struct {
    param([byte]$Type, [byte[]]$Formatted = @(), [string[]]$Strings = @(), [int]$Handle = 0, [byte[]]$StringSet = $null, [int]$LengthOverride = -1)
    $l = [System.Collections.Generic.List[byte]]::new()
    $len = if ($LengthOverride -ge 0) { $LengthOverride } else { 4 + $Formatted.Length }
    $l.Add($Type); $l.Add([byte]$len); $l.Add([byte]($Handle -band 0xFF)); $l.Add([byte](($Handle -shr 8) -band 0xFF))
    if ($Formatted.Length) { $l.AddRange($Formatted) }
    if ($null -ne $StringSet) { if ($StringSet.Length) { $l.AddRange($StringSet) } }
    elseif ($Strings.Count -eq 0) { $l.Add(0); $l.Add(0) }
    else { foreach ($s in $Strings) { $l.AddRange([Text.Encoding]::ASCII.GetBytes($s)); $l.Add(0) }; $l.Add(0) }
    return ,($l.ToArray())
}
function Join-Bytes([object[]]$Parts) {
    $l = [System.Collections.Generic.List[byte]]::new()
    foreach ($p in $Parts) { if ($p -is [string]) { $l.AddRange([Text.Encoding]::ASCII.GetBytes($p)) } else { $l.AddRange([byte[]]$p) } }
    return ,($l.ToArray())
}
function Read-Field([byte[]]$Table, [int]$Type, [int]$Offset, [int]$Instance = 0) {
    # Same selection as the collector's smbios-raw section: the k-th structure of the type, in table order.
    $structures = ConvertFrom-SmbiosTable -Table $Table
    $instances = @(foreach ($s in $structures) { if ($s.Type -eq $Type) { $s } })
    if ($instances.Count -le $Instance) { return 'ABSENT' }
    return Get-SmbiosString -Table $Table -Structure $instances[$Instance] -FieldOffset $Offset
}
function Read-Uuid([byte[]]$Table) {
    # Mirror of the collector's uuid_le expression: Type 1 offset 08h, 16 bytes, needs length >= 18h.
    $structures = ConvertFrom-SmbiosTable -Table $Table
    $type1 = @(foreach ($s in $structures) { if ($s.Type -eq 1) { $s } })
    if ($type1[0].Length -lt 24) { return $null }
    return [BitConverter]::ToString($Table, $type1[0].Offset + 8, 16).Replace('-', '').ToLowerInvariant()
}
function Get-TypeList([byte[]]$Table) { $structures = ConvertFrom-SmbiosTable -Table $Table; return (($structures | ForEach-Object { $_.Type }) -join ',') }

$uuidLe = ([guid]'10000000-2000-4000-8000-000000000001').ToByteArray()
function New-Type1Formatted([int]$SerialNo = 4) { return ,([byte[]](@(1, 2, 3, $SerialNo) + $uuidLe + @(6, 5, 6))) }   # length 1Bh
$t1Strings = 'LAB-MFR', 'LAB-PRODUCT', 'LAB-VER', 'LAB-SYS-SERIAL', 'LAB-SKU', 'LAB-FAMILY'
$t1 = New-Struct -Type 1 -Formatted (New-Type1Formatted) -Strings $t1Strings -Handle 1
$t2F = [byte[]](1, 2, 3, 4, 5, 1, 6, 3, 0, 0x0A, 0)                                                     # length 0Fh
$t2 = New-Struct -Type 2 -Formatted $t2F -Strings 'LAB-BB-MFR', 'LAB-BB-PROD', 'LAB-BB-VER', 'LAB-BB-SERIAL', 'LAB-BB-ASSET', 'LAB-BB-LOC' -Handle 2
$t3 = New-Struct -Type 3 -Formatted ([byte[]](1, 3, 2, 3, 4, 3, 3, 3, 3, 0, 0, 0, 0, 0, 1, 0, 0)) -Strings 'LAB-CH-MFR', 'LAB-CH-VER', 'LAB-CH-SERIAL', 'LAB-CH-ASSET' -Handle 3
$t4F = [byte[]](1, 3, 0xC6, 2, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0x8C, 0x64, 0, 0xB8, 0x0B, 0xB8, 0x0B, 0x41, 1)   # length 1Ah
$t4a = New-Struct -Type 4 -Formatted $t4F -Strings 'LAB-SOCKET0', 'LAB-CPU-MFR', 'LAB-CPU-VERSION-0' -Handle 4
$t4b = New-Struct -Type 4 -Formatted $t4F -Strings 'LAB-SOCKET1', 'LAB-CPU-MFR', 'LAB-CPU-VERSION-1' -Handle 5
$t127 = New-Struct -Type 127 -Handle 0xFEFF
$good = Join-Bytes @($t1, $t2, $t3, $t4a, $t4b, $t127)
$IDE = 'System.IO.InvalidDataException'

Assert-Result 'smbios-walk-types' { Get-TypeList $good } value '1,2,3,4,4,127'
Assert-Result 'smbios-uuid-bytes-as-stored' { Read-Uuid $good } value '00000010002000408000000000000001'
Assert-Result 'smbios-type1-serial-07h' { Read-Field $good 1 7 } value 'LAB-SYS-SERIAL'
Assert-Result 'smbios-type1-last-string-1Ah' { Read-Field $good 1 0x1A } value 'LAB-FAMILY'
Assert-Result 'smbios-type2-serial-07h' { Read-Field $good 2 7 } value 'LAB-BB-SERIAL'
Assert-Result 'smbios-type2-asset-tag-08h' { Read-Field $good 2 8 } value 'LAB-BB-ASSET'
Assert-Result 'smbios-type3-serial-07h' { Read-Field $good 3 7 } value 'LAB-CH-SERIAL'
Assert-Result 'smbios-type4-version-instance-0' { Read-Field $good 4 0x10 0 } value 'LAB-CPU-VERSION-0'
Assert-Result 'smbios-type4-version-instance-1' { Read-Field $good 4 0x10 1 } value 'LAB-CPU-VERSION-1'
Assert-Result 'smbios-type9-absent' { Read-Field $good 9 4 } value 'ABSENT'
Assert-Result 'smbios-field-beyond-formatted-area-is-null' { Read-Field $good 4 0x1A } null
Assert-Result 'smbios-header-offset-rejected' { Read-Field $good 1 2 } throw -ExType 'System.ArgumentOutOfRangeException'
$withRsmbHeader = Join-Bytes @([byte[]](0, 3, 3, 0), [BitConverter]::GetBytes([uint32]$good.Length), $good)
Assert-Result 'smbios-rawsmbiosdata-header-is-not-a-structure' { Get-TypeList $withRsmbHeader } throw -ExType $IDE
$t1Over8 = New-Struct -Type 1 -Formatted (New-Type1Formatted -SerialNo 8) -Strings $t1Strings -Handle 1
$t1Over7 = New-Struct -Type 1 -Formatted (New-Type1Formatted -SerialNo 7) -Strings $t1Strings -Handle 1
Assert-Result 'smbios-string-8-of-6-rejected' { Read-Field (Join-Bytes @($t1Over8, $t2, $t127)) 1 7 } throw -ExType $IDE
Assert-Result 'smbios-string-7-of-6-rejected' { Read-Field (Join-Bytes @($t1Over7, $t2, $t127)) 1 7 } throw -ExType $IDE
$t2Zero = New-Struct -Type 2 -Formatted ([byte[]](1, 2, 3, 0, 5, 1, 6, 3, 0, 0x0A, 0)) -Strings 'LAB-BB-MFR', 'LAB-BB-PROD', 'LAB-BB-VER', 'LAB-BB-OTHER', 'LAB-BB-ASSET', 'LAB-BB-LOC' -Handle 2
Assert-Result 'smbios-string-number-0-is-null' { Read-Field (Join-Bytes @($t1, $t2Zero, $t127)) 2 7 } null
$t1v20 = New-Struct -Type 1 -Formatted ([byte[]](1, 2, 3, 4)) -Strings 'LAB-MFR', 'LAB-PRODUCT', 'LAB-VER', 'LAB-SYS-SERIAL' -Handle 1
Assert-Result 'smbios-2.0-type1-has-no-uuid' { Read-Uuid (Join-Bytes @($t1v20, $t127)) } null
Assert-Result 'smbios-2.0-type1-serial-still-read' { Read-Field (Join-Bytes @($t1v20, $t127)) 1 7 } value 'LAB-SYS-SERIAL'
$t2Len7 = New-Struct -Type 2 -Formatted ([byte[]](1, 2, 3)) -Strings 'A', 'B', 'C' -Handle 2
Assert-Result 'smbios-short-type2-serial-is-null' { Read-Field (Join-Bytes @($t1, $t2Len7, $t127)) 2 7 } null
$bad3 = New-Struct -Type 2 -Formatted @() -LengthOverride 3 -Strings 'X'
Assert-Result 'smbios-length-below-4-rejected' { Get-TypeList (Join-Bytes @($t1, $bad3, $t127)) } throw -ExType $IDE
$past = New-Struct -Type 2 -Formatted ([byte[]](1, 2)) -LengthOverride 0xF0 -Strings 'X'
Assert-Result 'smbios-length-past-table-end-rejected' { Get-TypeList (Join-Bytes @($t1, $past)) } throw -ExType $IDE
$unterminated = New-Struct -Type 2 -Formatted $t2F -StringSet (Join-Bytes @('LAB-BB-MFR', [byte[]](0)))
Assert-Result 'smbios-unterminated-string-set-rejected' { Get-TypeList (Join-Bytes @($t1, $unterminated)) } throw -ExType $IDE
$t2EmptySet = New-Struct -Type 2 -Formatted $t2F -Strings @() -Handle 2
Assert-Result 'smbios-empty-string-set-walks' { Get-TypeList (Join-Bytes @($t1, $t2EmptySet, $t127)) } value '1,2,127'
Assert-Result 'smbios-empty-string-set-string-4-rejected' { Read-Field (Join-Bytes @($t1, $t2EmptySet, $t127)) 2 7 } throw -ExType $IDE
$leadingNul = New-Struct -Type 2 -Formatted $t2F -StringSet (Join-Bytes @([byte[]](0), 'LAB-BB-MFR', [byte[]](0, 0)))
Assert-Result 'smbios-leading-nul-string-set-rejected' { Read-Field (Join-Bytes @($t1, $leadingNul, $t127)) 2 4 } throw -ExType $IDE
Assert-Result 'smbios-no-type127-exact-end-walks' { Get-TypeList (Join-Bytes @($t1, $t2)) } value '1,2'
Assert-Result 'smbios-stray-bytes-rejected' { Get-TypeList (Join-Bytes @($t1, $t2, [byte[]](5, 0))) } throw -ExType $IDE
Assert-Result 'smbios-structures-after-type127-ignored' { Get-TypeList (Join-Bytes @($t1, $t127, $t2)) } value '1,127'
$t126 = New-Struct -Type 126 -Formatted $t2F -Strings 'OLD-MFR', 'OLD', 'OLD', 'OLD-SERIAL', 'OLD', 'OLD' -Handle 9
Assert-Result 'smbios-inactive-type126-skipped' { Read-Field (Join-Bytes @($t1, $t126, $t2, $t127)) 2 7 } value 'LAB-BB-SERIAL'
$setInvalid = Join-Bytes @('LAB-MFR', [byte[]](0), 'LAB-PRODUCT', [byte[]](0), 'LAB-VER', [byte[]](0), [byte[]](0x4C, 0xFF, 0xFE), [byte[]](0), 'LAB-SKU', [byte[]](0), 'LAB-FAMILY', [byte[]](0, 0))
$tInvalid = New-Struct -Type 1 -Formatted (New-Type1Formatted) -StringSet $setInvalid -Handle 1
Assert-Result 'smbios-invalid-utf8-is-an-error-not-a-lossy-value' { Read-Field (Join-Bytes @($tInvalid, $t127)) 1 7 } throw -ExType 'System.Text.DecoderFallbackException'
$setUtf8 = Join-Bytes @('LAB-MFR', [byte[]](0), 'LAB-PRODUCT', [byte[]](0), 'LAB-VER', [byte[]](0), 'caf', [byte[]](0xC3, 0xA9), [byte[]](0), 'LAB-SKU', [byte[]](0), 'LAB-FAMILY', [byte[]](0, 0))
$tUtf8 = New-Struct -Type 1 -Formatted (New-Type1Formatted) -StringSet $setUtf8 -Handle 1
Assert-Result 'smbios-valid-utf8-decoded' { Read-Field (Join-Bytes @($tUtf8, $t127)) 1 7 } value ('caf' + [char]0xE9)

# ---------------------------------------------------------------- embedded C# (compile only; CheckRsaPublic on synthetic bytes)
$hereStrings = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.StringConstantType -eq 'SingleQuotedHereString' }, $true))
$firmwareSource = @(foreach ($h in $hereStrings) { if ($h.Value -match 'class FirmwareTable') { $h.Value } })
$tpmSource = @(foreach ($h in $hereStrings) { if ($h.Value -match 'class TpmPublic') { $h.Value } })
Test-Check 'csharp-blocks-found' ($firmwareSource.Count -eq 1 -and $tpmSource.Count -eq 1) "FirmwareTable $($firmwareSource.Count), TpmPublic $($tpmSource.Count)"
$namespaceRoot = 'LapisIdUnitTest.N' + [guid]::NewGuid().ToString('N')
function Add-TestType([string]$Source, [string]$Namespace) {
    $renamed = $Source -replace 'namespace LapisId\.ReadOnlyInventory', ('namespace ' + $Namespace)
    try { Add-Type -TypeDefinition $renamed -ErrorAction Stop; return '' }
    catch { return ($_.Exception.GetType().FullName + ' [' + $_.FullyQualifiedErrorId + ']') }
}
$firmwareCompile = Add-TestType $firmwareSource[0] ($namespaceRoot + '.Firmware')
Test-Check 'csharp-firmwaretable-compiles-with-ps51-add-type' ($firmwareCompile -eq '') $firmwareCompile
$tpmCompile = Add-TestType $tpmSource[0] ($namespaceRoot + '.Tpm')
Test-Check 'csharp-tpmpublic-compiles-with-ps51-add-type' ($tpmCompile -eq '') $tpmCompile
if ($tpmCompile -eq '') {
    $tpmType = ($namespaceRoot + '.Tpm.TpmPublic') -as [type]
    function New-RsaBlob {
        param([uint32]$Magic = 0x31415352, [uint32]$Bits = 2048, [int]$ExpLength = 3, [int]$ModLength = 256,
            [uint32]$Prime1 = 0, [uint32]$Prime2 = 0, [int]$Extra = 0, [long]$DeclaredExp = -1, [long]$DeclaredMod = -1)
        $l = [System.Collections.Generic.List[byte]]::new()
        $dExp = if ($DeclaredExp -ge 0) { $DeclaredExp } else { $ExpLength }
        $dMod = if ($DeclaredMod -ge 0) { $DeclaredMod } else { $ModLength }
        foreach ($v in @([uint32]$Magic, [uint32]$Bits, [uint32]$dExp, [uint32]$dMod, [uint32]$Prime1, [uint32]$Prime2)) { $l.AddRange([BitConverter]::GetBytes($v)) }
        for ($i = 0; $i -lt $ExpLength; $i++) { $l.Add([byte](1 - ($i % 2))) }
        for ($i = 0; $i -lt $ModLength; $i++) { $l.Add([byte](($i * 7 + 3) % 256)) }
        for ($i = 0; $i -lt $Extra; $i++) { $l.Add(0) }
        return ,($l.ToArray())
    }
    Assert-Result 'ek-rsa1-public-accepted' { $tpmType::CheckRsaPublic((New-RsaBlob)) } null
    Assert-Result 'ek-rsa2-private-magic-rejected' { $tpmType::CheckRsaPublic((New-RsaBlob -Magic 0x32415352)) } throw -ExType $IDE
    Assert-Result 'ek-prime-lengths-rejected' { $tpmType::CheckRsaPublic((New-RsaBlob -Prime1 128 -Prime2 128)) } throw -ExType $IDE
    Assert-Result 'ek-truncated-rejected' { $tpmType::CheckRsaPublic([byte[]](0x52, 0x53, 0x41, 0x31)) } throw -ExType $IDE
    Assert-Result 'ek-null-rejected' { $tpmType::CheckRsaPublic($null) } throw -ExType $IDE
    Assert-Result 'ek-trailing-byte-rejected' { $tpmType::CheckRsaPublic((New-RsaBlob -Extra 1)) } throw -ExType $IDE
    Assert-Result 'ek-bit-length-mismatch-rejected' { $tpmType::CheckRsaPublic((New-RsaBlob -Bits 2056)) } throw -ExType $IDE
    Assert-Result 'ek-empty-exponent-rejected' { $tpmType::CheckRsaPublic((New-RsaBlob -ExpLength 0)) } throw -ExType $IDE
    Assert-Result 'ek-declared-modulus-overflow-rejected' { $tpmType::CheckRsaPublic((New-RsaBlob -DeclaredMod 4294967295)) } throw -ExType $IDE
}

# ---------------------------------------------------------------- pre-flight refusals (child process; no query runs)
$work = [IO.Path]::Combine([IO.Path]::GetTempPath(), 'lapisid-unit-' + [guid]::NewGuid().ToString('N'))
$fakeRepo = [IO.Path]::Combine($work, 'repo')
$fakeCollectorDir = [IO.Path]::Combine($fakeRepo, 'tools', 'baseline_collector')
$null = [IO.Directory]::CreateDirectory($fakeCollectorDir)
$null = [IO.Directory]::CreateDirectory([IO.Path]::Combine($fakeRepo, 'lab-output'))
$fakeCollector = [IO.Path]::Combine($fakeCollectorDir, 'Collect-LapisIdBaseline.ps1')
[IO.File]::Copy($collector, $fakeCollector)
# A copy without its '#Requires -Version 5.1 -PSEdition Desktop' line exercises the second layer, the
# runtime-engine guard in the pre-flight, which the #Requires line otherwise keeps PowerShell 7 from reaching.
$requiresLine = '#Requires -Version 5.1 -PSEdition Desktop'
$collectorText = [IO.File]::ReadAllText($collector)
if (([regex]::Matches($collectorText, '(?m)^' + [regex]::Escape($requiresLine) + '\r?$')).Count -ne 1) { throw "Test setup: the collector must contain the line '$requiresLine' exactly once." }
$fakeCollectorNoRequires = [IO.Path]::Combine($fakeCollectorDir, 'Collect-NoRequires.ps1')
[IO.File]::WriteAllText($fakeCollectorNoRequires, ($collectorText -replace ('(?m)^' + [regex]::Escape($requiresLine) + '\r?\n'), ''), (New-Object System.Text.UTF8Encoding($false)))
[IO.File]::WriteAllText([IO.Path]::Combine($fakeRepo, 'PROJECT_BRIEF.md'), 'Synthetic marker for the repository output guard test.')
$marker = '{"marker":"synthetic, must stay unchanged"}'
$repoExisting = [IO.Path]::Combine($fakeRepo, 'existing.json')
$labExisting = [IO.Path]::Combine($fakeRepo, 'lab-output', 'existing.json')
[IO.File]::WriteAllText($repoExisting, $marker)
[IO.File]::WriteAllText($labExisting, $marker)
function Get-FileList { return ((@([IO.Directory]::GetFiles($work, '*', [IO.SearchOption]::AllDirectories)) | Sort-Object) -join '|') }
function Invoke-Refusal([string[]]$Arguments, [string]$Shell = 'powershell.exe', [string]$Script = $fakeCollector) {
    # Native stderr lines become ErrorRecords in Windows PowerShell 5.1; 'Continue' keeps them as output.
    $ErrorActionPreference = 'Continue'
    $savedDirectory = [Environment]::CurrentDirectory
    # PowerShell 7 colours its error view when TERM is set (Git Bash, Windows Terminal), and escape
    # codes would split the wrapped message. NO_COLOR asks for plain text; any escape left is removed.
    $savedNoColor = $env:NO_COLOR
    try {
        # A relative fallback path would resolve inside the synthetic repository (repository guard).
        [Environment]::CurrentDirectory = $fakeRepo
        $env:NO_COLOR = '1'
        $out = & $Shell -NoProfile -ExecutionPolicy RemoteSigned -File $Script @Arguments 2>&1 | Out-String -Width 4096
        $code = $LASTEXITCODE
    } finally {
        [Environment]::CurrentDirectory = $savedDirectory
        $env:NO_COLOR = $savedNoColor
    }
    $out = $out -replace ([string][char]27 + '\[[0-9;?]*[A-Za-z]'), ''
    return [pscustomobject]@{ Code = $code; Output = $out }
}
$refusals = @(
    @{ Id = 'refuse-folder'; Args = @('-OutputPath', [IO.Path]::Combine($fakeRepo, 'tools')); Expect = 'must name a file, not a folder' }
    @{ Id = 'refuse-trailing-separator'; Args = @('-OutputPath', ([IO.Path]::Combine($fakeRepo, 'newdir') + '\')); Expect = 'must name a file, not a folder' }
    @{ Id = 'refuse-registry-provider'; Args = @('-OutputPath', 'HKCU:\Software\LapisIdUnitTestNoSuchKey\x.json'); Expect = 'must be a file system path' }
    @{ Id = 'refuse-unc-path'; Args = @('-OutputPath', '\\localhost\lapisid-no-such-share\x.json'); Expect = 'must be on a local drive' }
    @{ Id = 'refuse-repository-outside-lab-output'; Args = @('-OutputPath', $repoExisting); Expect = 'inside the LapisID repository but not under lab-output' }
    @{ Id = 'refuse-existing-file-without-force'; Args = @('-OutputPath', $labExisting); Expect = 'Refusing to overwrite the existing evidence file' }
    @{ Id = 'refuse-empty-case-id'; Args = @('-OutputPath', $repoExisting, '-CaseId', ' '); Expect = 'CaseId must not be empty' }
)
# A 32-bit (WOW64) Windows PowerShell passes the OS architecture check; the collector must refuse
# the process itself. Its output path exists in the synthetic repository, so later guards would
# also refuse. Hosts without WOW64 skip this case.
$wow64Shell = [IO.Path]::Combine($env:windir, 'SysWOW64', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
if ([IO.File]::Exists($wow64Shell)) {
    $refusals += @{ Id = 'refuse-32-bit-process'; Args = @('-OutputPath', $repoExisting); Shell = $wow64Shell; Expect = 'This is a 32-bit PowerShell process' }
} else {
    Write-Host 'skip  refuse-32-bit-process (no SysWOW64 powershell.exe on this host; not counted)'
}
# PowerShell 7 (Core) was audited and is deliberately rejected (docs/10). Two layers: the #Requires
# line refuses it before parameter binding (PowerShell's own message; no collector code runs, so the
# collector's 'No data was collected' must be absent), and the runtime-engine guard in the pre-flight
# refuses it when that line is missing. Hosts without pwsh skip both.
$pwshCmd = Microsoft.PowerShell.Core\Get-Command 'pwsh.exe' -ErrorAction SilentlyContinue
$pwshShell = if ($pwshCmd) { $pwshCmd.Source } else { [IO.Path]::Combine($env:ProgramFiles, 'PowerShell', '7', 'pwsh.exe') }
if ([IO.File]::Exists($pwshShell)) {
    $refusals += @{ Id = 'refuse-powershell7'; Args = @('-OutputPath', $repoExisting); Shell = $pwshShell; Expect = 'cannot be run because it contained a "#requires" statement for PowerShell editions ''Desktop'''; EngineRefusal = $true }
    $refusals += @{ Id = 'refuse-powershell7-engine-guard'; Args = @('-OutputPath', $repoExisting); Shell = $pwshShell; Script = $fakeCollectorNoRequires; Expect = 'PowerShell 7 was audited and is deliberately rejected' }
} else {
    Write-Host 'skip  refuse-powershell7, refuse-powershell7-engine-guard (no pwsh.exe on this host; not counted)'
}
function Invoke-ConstrainedCollector([string]$Variant) {
    # ConstrainedLanguage: a process-level __PSLockdownPolicy is not honoured by current Windows
    # PowerShell 5.1 builds, so the collector runs in a runspace whose language mode is set to
    # ConstrainedLanguage (as under an enforced WDAC/AppLocker policy). Its output path is in the
    # synthetic repository and exists, so two later guards would also refuse. Returns the runspace's
    # language mode and the message of the error that stopped the collector.
    $sessionState = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $sessionState.LanguageMode = [System.Management.Automation.PSLanguageMode]::ConstrainedLanguage
    $runspace = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($sessionState)
    $runspace.Open()
    $shell = [System.Management.Automation.PowerShell]::Create()
    $shell.Runspace = $runspace
    switch ($Variant) {
        'plain' { $null = $shell.AddCommand($fakeCollector).AddParameter('OutputPath', $repoExisting) }
        'erroraction-silentlycontinue' { $null = $shell.AddCommand($fakeCollector).AddParameter('OutputPath', $repoExisting).AddParameter('ErrorAction', 'SilentlyContinue') }
        'erroraction-ignore' { $null = $shell.AddCommand($fakeCollector).AddParameter('OutputPath', $repoExisting).AddParameter('ErrorAction', 'Ignore') }
        # A caller's preference, inherited by a script started with '&'.
        'inherited-preference' { $null = $shell.AddScript('$ErrorActionPreference = "SilentlyContinue"; & $args[0] -OutputPath $args[1]').AddArgument($fakeCollector).AddArgument($repoExisting) }
        default { throw "Test setup: unknown ConstrainedLanguage variant $Variant" }
    }
    $message = 'no refusal'
    try { $null = $shell.Invoke() } catch { $message = $_.Exception.GetBaseException().Message }
    $mode = [string]$runspace.SessionStateProxy.LanguageMode
    $shell.Dispose(); $runspace.Dispose()
    return [pscustomobject]@{ Mode = $mode; Message = $message }
}
try {
    foreach ($case in $refusals) {
        $before = Get-FileList
        $r = if ($case.ContainsKey('Script')) { Invoke-Refusal $case.Args $case.Shell $case.Script } elseif ($case.ContainsKey('Shell')) { Invoke-Refusal $case.Args $case.Shell } else { Invoke-Refusal $case.Args }
        $after = Get-FileList
        $unchanged = ([IO.File]::ReadAllText($repoExisting) -ceq $marker) -and ([IO.File]::ReadAllText($labExisting) -ceq $marker)
        # PowerShell 7 renders a script throw in ConciseView: a '|' gutter with the message wrapped
        # across lines, which splits phrases such as 'No data was collected'. Rejoin gutter lines and
        # collapse whitespace so the refusal text is matched the same way under 5.1 and 7.
        $flat = (($r.Output -replace "`r?`n[ \t]*\|[ \t]?", ' ') -replace '\s+', ' ')
        # A refusal by the collector ends with 'No data was collected'; a refusal by the engine itself
        # (#Requires) runs no collector code, so that text must be absent.
        $collectorRan = ($flat -match 'No data was collected')
        $textOk = if ($case.ContainsKey('EngineRefusal')) { -not $collectorRan } else { $collectorRan }
        $ok = ($r.Code -eq 1) -and ($flat -match [regex]::Escape($case.Expect)) -and $textOk -and ($before -eq $after) -and $unchanged
        $firstLine = (@($r.Output -split "`r?`n" | Where-Object { $_.Trim() }) | Select-Object -First 1)
        Test-Check $case.Id $ok ("exit {0}; files unchanged {1}; markers unchanged {2}; output: {3}" -f $r.Code, ($before -eq $after), $unchanged, $firstLine)
    }
    # The language-mode refusal must stop the collector whatever the caller's error preference: Windows
    # PowerShell 5.1 skips a script-level throw under SilentlyContinue/Ignore, so the collector sets
    # $ErrorActionPreference = "Stop" before that refusal (review A-3; collector v0.2.0 set it after, and
    # these three variants then got past the refusal).
    foreach ($variant in 'plain', 'erroraction-silentlycontinue', 'erroraction-ignore', 'inherited-preference') {
        $before = Get-FileList
        $c = Invoke-ConstrainedCollector $variant
        $after = Get-FileList
        $unchanged = ([IO.File]::ReadAllText($repoExisting) -ceq $marker)
        $ok = ($c.Mode -eq 'ConstrainedLanguage') -and ($c.Message -match 'requires FullLanguage mode; current mode: ConstrainedLanguage\. No data was collected\.') -and ($before -eq $after) -and $unchanged
        $id = if ($variant -eq 'plain') { 'refuse-constrained-language' } else { 'refuse-constrained-language-' + $variant }
        Test-Check $id $ok ("runspace mode {0}; files unchanged {1}; marker unchanged {2}; message: {3}" -f $c.Mode, ($before -eq $after), $unchanged, $c.Message)
    }
} finally {
    [IO.Directory]::Delete($work, $true)
}

Write-Host ''
if ($script:failures.Count) {
    Write-Host ("[FAIL] {0} of {1} collector unit checks failed: {2}" -f $script:failures.Count, $script:checks, ($script:failures -join ', '))
    exit 1
}
Write-Host ("[PASS] {0} collector unit checks (helpers, SMBIOS parser, embedded C#, pre-flight refusals); no host query was made." -f $script:checks)
exit 0
