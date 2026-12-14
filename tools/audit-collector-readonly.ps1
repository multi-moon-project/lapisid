<#
.SYNOPSIS
  Static read-only gate for the LapisID baseline collector (allowlist, fail-closed).
.DESCRIPTION
  Parses (never executes) the collector with the PowerShell language parser and FAILS
  CLOSED: every command (module-qualified) and parameter, CIM query, .NET type, static and
  instance member call, assignment target, redirection, dynamic invocation and embedded C#
  token must be on an explicit allowlist derived from the reviewed collector. Anything new
  is a violation until a human reviews it and extends the allowlist in this file.

  Pinned constructs (exact reviewed text, assigned once at top level, before first use):
  the module path ($env:PSModulePath = $PSHOME\Modules, before the first command), the
  output path chain ($resolvedOutput -> $target -> $parent), the repository guard
  ($repoRoot), the collections that may receive .Add(), the encoders and the hash object,
  every path-taking static call, and every CIM query as a (namespace, class, filter)
  combination. Dynamic invocation is limited to & $Query / & $SourceQuery / & $Body inside
  the reviewed helpers, and every call site must pass a literal scriptblock. Embedded C# may
  only P/Invoke four audited dll!function pairs, with the property and provider names fixed
  to PCP_EKPUB and the Microsoft Platform Crypto Provider.

  Structural rules: only the statement and expression kinds (AST node types) the reviewed
  collector uses are allowed, so a new kind (switch -File reads any path, trap, do loops,
  $using:, redirection) is refused until reviewed. No pipeline may pass input to a command:
  parameters bound from pipeline input never appear in the command text, so they would
  escape the parameter and CIM-query pins. Each embedded C# block must match the SHA-256 of
  a reviewed block exactly, because a pointer or buffer length can be changed with allowed
  identifiers alone; the token checks then explain what changed.

  SCOPE / LIMITS: static analysis only. It cannot prove what a native function or a CIM
  provider does at run time; the allowlisted P/Invoke functions are listed for human
  review. Verified on Windows PowerShell 5.1 only (it refuses to run elsewhere). It is NOT
  a substitute for a runtime audit on real Windows. Writing the chosen -OutputPath file
  (and creating its folder) is the collector's intended behaviour and is reported as
  informational.

  Exit codes: 0 PASS | 2 violation(s) | 3 parse error | 1 usage/internal error or not
  Windows PowerShell 5.1 (the gate did not run to a verdict).
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy RemoteSigned -File tools\audit-collector-readonly.ps1
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy RemoteSigned -File tools\audit-collector-readonly.ps1 -Path tools\baseline_collector\Collect-LapisIdBaseline.ps1
#>
[CmdletBinding()]
param(
    [string]$Path
)
# Same hardening as the collector: resolve modules only from the Windows PowerShell system
# folder, and call every command module-qualified.
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$ErrorActionPreference = 'Stop'
Microsoft.PowerShell.Core\Set-StrictMode -Version 3.0
if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -lt 1) {
    Microsoft.PowerShell.Utility\Write-Host '[ERROR] This gate is verified on Windows PowerShell 5.1 (powershell.exe) only; PowerShell 7 is not audited yet. No verdict.'
    exit 1
}
# Windows PowerShell 5.1 leaves $PSScriptRoot empty inside param() defaults of an advanced
# script launched with -File, so the default target is resolved here, in the body.
if (-not $PSBoundParameters.ContainsKey('Path')) {
    if (-not $PSScriptRoot) { throw 'Cannot locate the collector next to this gate; pass -Path explicitly.' }
    $Path = [IO.Path]::Combine($PSScriptRoot, 'baseline_collector', 'Collect-LapisIdBaseline.ps1')
}
$full = (Microsoft.PowerShell.Management\Resolve-Path -LiteralPath $Path).ProviderPath

$tokens = $null; $perr = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($full, [ref]$tokens, [ref]$perr)
if ($perr -and $perr.Count) {
    Microsoft.PowerShell.Utility\Write-Host "[FAIL] parse errors in $full"
    foreach ($e in $perr) { Microsoft.PowerShell.Utility\Write-Host ("  line {0}: {1}" -f $e.Extent.StartLineNumber, $e.Message) }
    exit 3
}

# ---------------------------------------------------------------- allowlists
# Derived from the reviewed collector (v0.2.0) AST. Extending any list is a review decision.
$helperFunctions = @('Test-EmptyEvidence', 'Get-FailureNote', 'Add-Observation', 'Get-Observation',
    'Add-Unsupported', 'Get-QueryResult', 'Get-CollectionItems', 'Invoke-CollectorSection',
    'ConvertFrom-SmbiosTable', 'Get-SmbiosString')
# Command -> exact (full, case-sensitive) parameter names allowed. Commands that are not helpers
# must be module-qualified exactly as listed (the module path is pinned to $PSHOME\Modules);
# aliases, abbreviations, other qualifiers and splatting are rejected.
$commandRules = @{
    'Test-EmptyEvidence'                              = @('Value')
    'Get-FailureNote'                                 = @('Failure')
    'Add-Observation'                                 = @('Path', 'Group', 'Source', 'Status', 'Value', 'Note')
    'Get-Observation'                                 = @('Path', 'Group', 'Source', 'Query', 'Requires', 'EmptyNote')
    'Add-Unsupported'                                 = @('Path', 'Group', 'Source', 'Reason')
    'Get-QueryResult'                                 = @('SourceQuery')
    'Get-CollectionItems'                             = @('Result', 'Path', 'Group', 'Source')
    'Invoke-CollectorSection'                         = @('Section', 'Body')
    'ConvertFrom-SmbiosTable'                         = @('Table')
    'Get-SmbiosString'                                = @('Table', 'Structure', 'FieldOffset')
    'Microsoft.PowerShell.Core\Set-StrictMode'        = @('Version')
    'CimCmdlets\Get-CimInstance'                      = @('ClassName', 'Namespace', 'Filter', 'OperationTimeoutSec')
    'NetAdapter\Get-NetAdapter'                       = @('IncludeHidden', 'ErrorAction')
    'TrustedPlatformModule\Get-TpmEndorsementKeyInfo' = @()
    'Microsoft.PowerShell.Utility\Add-Type'           = @('TypeDefinition')
    'Microsoft.PowerShell.Utility\ConvertTo-Json'     = @('InputObject', 'Depth')
    'Microsoft.PowerShell.Utility\Write-Host'         = @('Object')
}
$unqualifiedNames = @{}
foreach ($k in $commandRules.Keys) { if ($k.Contains('\')) { $unqualifiedNames[$k.Substring($k.LastIndexOf('\') + 1)] = $k } }
# Commands that must not take positional arguments (a positional value binds to a parameter
# this gate never sees by name).
$noPositional = @('Microsoft.PowerShell.Core\Set-StrictMode', 'CimCmdlets\Get-CimInstance', 'NetAdapter\Get-NetAdapter',
    'TrustedPlatformModule\Get-TpmEndorsementKeyInfo', 'Microsoft.PowerShell.Utility\Add-Type',
    'Microsoft.PowerShell.Utility\ConvertTo-Json', 'ConvertFrom-SmbiosTable', 'Get-SmbiosString')
$switchParameters = @('IncludeHidden')
# Argument pins: the value must be a constant from this list.
$argumentPins = @{ 'NetAdapter\Get-NetAdapter:ErrorAction' = @('Stop') }
$requiredParameters = @{ 'CimCmdlets\Get-CimInstance' = @('ClassName') }
# Every CIM query as "<namespace>|<class>|<filter>" (empty = parameter not given). Some CIM classes
# are not inert to enumerate (Win32_Product makes Windows Installer verify and reconfigure every
# product), so the query list is reviewed like code.
$cimQueries = @(
    '|Win32_OperatingSystem|', '|Win32_ComputerSystem|', '|Win32_ComputerSystemProduct|', '|Win32_BaseBoard|',
    '|Win32_SystemEnclosure|', '|Win32_BIOS|', '|Win32_Processor|', '|Win32_DiskDrive|', '|Win32_VideoController|',
    "|Win32_PnPEntity|PNPDeviceID LIKE 'USB%'",
    'root/wmi|MSSmBios_RawSMBiosTables|', 'root/Microsoft/Windows/DeviceGuard|Win32_DeviceGuard|',
    'root/Microsoft/Windows/Storage|MSFT_PhysicalDisk|', 'root/cimv2/Security/MicrosoftTpm|Win32_Tpm|')
# Helper -> [scriptblock] parameter that the helper may invoke with &. Every call site of the
# helper must pass a literal scriptblock to it, and the variable may never be reassigned.
$dynamicInvocations = @{ 'Get-Observation' = 'Query'; 'Get-QueryResult' = 'SourceQuery'; 'Invoke-CollectorSection' = 'Body' }
# The one environment write: the module path, before the first command.
$modulePathPin = '$env:PSModulePath = [IO.Path]::Combine($PSHOME, "Modules")'
# Statement and expression kinds (exact AST node types) the reviewed collector uses. Any other kind
# is refused until reviewed: some read files or change control flow without a command or member
# call the rules below could see (switch -File, trap, do loops, $using:, subexpressions, redirection).
$allowedAstTypes = @('ArrayExpressionAst', 'ArrayLiteralAst', 'AssignmentStatementAst', 'AttributeAst',
    'BinaryExpressionAst', 'BreakStatementAst', 'CatchClauseAst', 'CommandAst', 'CommandExpressionAst',
    'CommandParameterAst', 'ConstantExpressionAst', 'ContinueStatementAst', 'ConvertExpressionAst',
    'ExitStatementAst', 'ExpandableStringExpressionAst', 'ForEachStatementAst', 'ForStatementAst',
    'FunctionDefinitionAst', 'HashtableAst', 'IfStatementAst', 'IndexExpressionAst', 'InvokeMemberExpressionAst',
    'MemberExpressionAst', 'NamedAttributeArgumentAst', 'NamedBlockAst', 'ParamBlockAst', 'ParameterAst',
    'ParenExpressionAst', 'PipelineAst', 'ReturnStatementAst', 'ScriptBlockAst', 'ScriptBlockExpressionAst',
    'StatementBlockAst', 'StringConstantExpressionAst', 'ThrowStatementAst', 'TryStatementAst',
    'TypeConstraintAst', 'TypeExpressionAst', 'UnaryExpressionAst', 'VariableExpressionAst', 'WhileStatementAst')

# Static calls as written ("System." prefix ignored): Type::Member.
$allowedStaticCalls = @(
    'guid::NewGuid', 'string::IsNullOrWhiteSpace', 'string::IsNullOrEmpty',
    'BitConverter::ToString', 'BitConverter::ToUInt32', 'convert::ToBase64String',
    'Collections.Generic.List[object]::new', 'Collections.Generic.List[string]::new',
    'Collections.Generic.HashSet[string]::new', 'Text.UTF8Encoding::new', 'UnauthorizedAccessException::new',
    'IO.InvalidDataException::new', 'ArgumentOutOfRangeException::new',
    'Security.Principal.WindowsIdentity::GetCurrent', 'Security.Principal.WindowsPrincipal::new',
    'Security.Cryptography.SHA256::Create',
    'IO.Path::GetFullPath', 'IO.Path::Combine', 'IO.Path::GetDirectoryName', 'IO.Path::GetPathRoot', 'IO.Path::GetTempPath',
    'IO.DriveInfo::new', 'IO.File::Exists', 'IO.File::ReadAllText', 'IO.Directory::Exists', 'IO.Directory::CreateDirectory',
    'IO.File::WriteAllText',
    'LapisId.ReadOnlyInventory.FirmwareTable::ReadRsmb', 'LapisId.ReadOnlyInventory.TpmPublic::Export')
# Path-taking and name-taking calls: only these exact reviewed texts. A literal or UNC path would
# touch the file system or the network (Exists on \\host\share makes an SMB connection), and
# SHA256.Create(name) instantiates a type chosen by name.
$exactCalls = @{
    'IO.Path::GetFullPath'                 = @('[IO.Path]::GetFullPath($resolvedOutput)', '[IO.Path]::GetFullPath([IO.Path]::Combine($PSScriptRoot, "..", ".."))')
    'IO.Path::Combine'                     = @('[IO.Path]::Combine($PSHOME, "Modules")', '[IO.Path]::Combine($PSScriptRoot, "..", "..")', '[IO.Path]::Combine($repoRoot, "PROJECT_BRIEF.md")')
    'IO.Path::GetDirectoryName'            = @('[IO.Path]::GetDirectoryName($target)')
    'IO.Path::GetPathRoot'                 = @('[IO.Path]::GetPathRoot($target)')
    'IO.Path::GetTempPath'                 = @('[IO.Path]::GetTempPath()')
    'IO.DriveInfo::new'                    = @('[IO.DriveInfo]::new([IO.Path]::GetPathRoot($target))')
    'IO.File::Exists'                      = @('[IO.File]::Exists($target)', '[IO.File]::Exists([IO.Path]::Combine($repoRoot, "PROJECT_BRIEF.md"))')
    'IO.File::ReadAllText'                 = @('[IO.File]::ReadAllText($PSCommandPath)')
    'IO.Directory::Exists'                 = @('[IO.Directory]::Exists($target)', '[IO.Directory]::Exists($parent)')
    'IO.Directory::CreateDirectory'        = @('[IO.Directory]::CreateDirectory($parent)')
    'IO.File::WriteAllText'                = @('[IO.File]::WriteAllText($target, $json, [Text.UTF8Encoding]::new($false))')
    'Security.Cryptography.SHA256::Create' = @('[System.Security.Cryptography.SHA256]::Create()')
}
# The only writes: must be at top level (not inside a function or scriptblock).
$outputWrites = @('IO.File::WriteAllText', 'IO.Directory::CreateDirectory')
$allowedStaticProperties = @('DateTime::UtcNow', 'Globalization.CultureInfo::InvariantCulture', 'StringComparer::OrdinalIgnoreCase',
    'StringComparison::OrdinalIgnoreCase', 'Security.Principal.WindowsBuiltInRole::Administrator',
    'Text.Encoding::Default', 'Text.Encoding::UTF8', 'Environment::Is64BitProcess', 'Environment::MachineName',
    'Runtime.InteropServices.RuntimeInformation::OSArchitecture', 'Runtime.InteropServices.Architecture::X64',
    'IO.DriveType::Network')
$allowedInstanceCalls = @('ToString', 'ToLowerInvariant', 'Replace', 'Add', 'GetBaseException', 'GetType',
    'ToUniversalTime', 'EndsWith', 'StartsWith', 'TrimEnd', 'IsInRole', 'GetUnresolvedProviderPathFromPSPath',
    'GetString', 'GetBytes', 'ComputeHash')
# Instance calls whose receiver is pinned to an exact reviewed expression.
$receiverPins = @{
    'Add'                                 = @('$script:observations', '$script:recordedPaths', '$script:abortedSections')
    'GetUnresolvedProviderPathFromPSPath' = @('$ExecutionContext.SessionState.Path')
    'IsInRole'                            = @('[Security.Principal.WindowsPrincipal]::new($currentIdentity)')
    'GetString'                           = @('$script:strictUtf8', '$ansiEncoding')
    'GetBytes'                            = @('$ansiEncoding', '[System.Text.Encoding]::UTF8')
    'ComputeHash'                         = @('$sha256')
}
$allowedTypeExpressions = @('BitConverter', 'convert', 'DateTime', 'guid', 'string', 'byte[]', 'IO.Path', 'IO.Directory',
    'IO.File', 'IO.DriveInfo', 'IO.DriveType', 'IO.InvalidDataException', 'Collections.Generic.List[object]',
    'Collections.Generic.List[string]', 'Collections.Generic.HashSet[string]', 'StringComparer', 'StringComparison',
    'Text.UTF8Encoding', 'Text.Encoding', 'Globalization.CultureInfo', 'Environment',
    'Runtime.InteropServices.RuntimeInformation', 'Runtime.InteropServices.Architecture',
    'Security.Principal.WindowsIdentity', 'Security.Principal.WindowsPrincipal', 'Security.Principal.WindowsBuiltInRole',
    'Security.Cryptography.SHA256', 'Collections.IDictionary', 'Collections.IEnumerable',
    'Management.Automation.PSCustomObject', 'ComponentModel.Win32Exception', 'UnauthorizedAccessException',
    'ArgumentOutOfRangeException', 'LapisId.ReadOnlyInventory.FirmwareTable', 'LapisId.ReadOnlyInventory.TpmPublic')
# Side-effect-free value/collection casts only (no type with a file/stream/WMI constructor).
$allowedTypeConstraints = @('byte', 'object', 'ordered', 'pscustomobject', 'string', 'switch', 'int', 'bool',
    'void', 'ref', 'byte[]', 'string[]', 'object[]', 'uint32', 'int32', 'int64', 'long', 'char', 'double', 'array',
    'hashtable', 'datetime', 'guid')
$allowedAttributes = @('CmdletBinding', 'Parameter', 'ValidateSet', 'AllowNull')
# Engine variables that redirect or alter other commands: any reference is a violation,
# except the exact reviewed expressions in $allowedEngineChains.
$reservedVariables = @('PSDefaultParameterValues', 'PSModuleAutoLoadingPreference', 'ExecutionContext', 'Host', 'PSCmdlet')
$allowedEngineChains = @('$ExecutionContext.SessionState.LanguageMode',
    '$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath, [ref]$outProvider, [ref]$outDrive)')
# Variables that must never be assigned: output path, repository root, script path, module folder,
# version table (edition check), invoked scriptblocks, and the caller's consent switches.
$deniedVariables = @('OutputPath', 'PSScriptRoot', 'PSCommandPath', 'PSHOME', 'PSVersionTable', 'Query', 'SourceQuery',
    'Body', 'Force', 'IncludeFirmwareTableApi', 'IncludeTpmPublic', 'IncludeTpmCertificateMetadata', 'PSBoundParameters')
# Pinned variables: assigned exactly once, at top level, from this exact expression, before first use.
$pinnedAssignments = @{
    'observations'    = '[System.Collections.Generic.List[object]]::new()'
    'recordedPaths'   = '[System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)'
    'abortedSections' = '[System.Collections.Generic.List[string]]::new()'
    'strictUtf8'      = '[System.Text.UTF8Encoding]::new($false, $true)'
    'ansiEncoding'    = '[System.Text.Encoding]::Default'
    'sha256'          = '[System.Security.Cryptography.SHA256]::Create()'
    'resolvedOutput'  = '$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath, [ref]$outProvider, [ref]$outDrive)'
    'target'          = '[IO.Path]::GetFullPath($resolvedOutput)'
    'parent'          = '[IO.Path]::GetDirectoryName($target)'
    'repoRoot'        = '[IO.Path]::GetFullPath([IO.Path]::Combine($PSScriptRoot, "..", ".."))'
}
# Embedded C#: SHA-256 (UTF-8, LF line endings) of each reviewed -TypeDefinition text. Native calls
# take pointers and buffer lengths (IntPtr.Zero + n, a larger cbOutput, a reversed Marshal.Copy use
# only allowed identifiers), so every C# edit needs a fresh review and a new digest here.
$csReviewedSha256 = @{
    '0e4d7dfe5dfce406dad8a36b1ab61d5486b00ef77d1a2c9b220ff44f6e8686ba' = 'FirmwareTable (RSMB cross-check)'
    '416cb5b978d8820cd80b7cec384c07f4067a73056ff4f2303e13f15eed07e876' = 'TpmPublic (PCP_EKPUB)'
}
# Embedded C#: only these dll!function pairs, call-site literals and identifiers (case-sensitive).
$csAllowedDlls = @('kernel32.dll', 'ncrypt.dll')
$csAllowedNative = @('kernel32.dll!GetSystemFirmwareTable', 'ncrypt.dll!NCryptOpenStorageProvider',
    'ncrypt.dll!NCryptGetProperty', 'ncrypt.dll!NCryptFreeObject')
$csPinnedCallArgs = @{ 'NCryptGetProperty' = '"PCP_EKPUB"'; 'NCryptOpenStorageProvider' = '"Microsoft Platform Crypto Provider"' }
# Exactly the identifiers of the two reviewed blocks (FirmwareTable.ReadRsmb, TpmPublic.Export).
$csAllowedIdentifiers = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'AllocHGlobal', 'Array', 'CharSet', 'CheckRsaPublic', 'ComponentModel', 'Copy', 'DllImport', 'Export',
    'FirmwareTable', 'FreeHGlobal', 'GetLastWin32Error', 'GetSystemFirmwareTable', 'HeaderSize', 'IO', 'IntPtr',
    'InteropServices', 'InvalidDataException', 'LapisId', 'Length', 'Marshal', 'NCryptFreeObject', 'NCryptGetProperty',
    'NCryptOpenStorageProvider', 'ReadOnlyInventory', 'ReadRsmb', 'Resize', 'RsaPublicMagic', 'Runtime', 'SetLastError',
    'SilentFlag', 'System', 'TpmPublic', 'U32', 'Unicode', 'Win32Exception', 'Zero', 'b', 'bits', 'buffer', 'byte',
    'cbExp', 'cbMod', 'cbOutput', 'class', 'const', 'data', 'dwFlags', 'ek', 'extern', 'finally', 'hObject', 'if', 'int',
    'namespace', 'new', 'null', 'o', 'out', 'pbOutput', 'pcbResult', 'phProvider', 'provider', 'pszProperty',
    'pszProviderName', 'public', 'ref', 'result', 'return', 'size', 'static', 'status', 'string', 'tableId', 'throw',
    'true', 'try', 'uint', 'ulong', 'using', 'void'), [System.StringComparer]::Ordinal)
# Conservative managed/native mutation and code-loading patterns (clear messages; the
# identifier allowlist above already rejects them).
$csForbiddenRe = '\b(EntryPoint|Microsoft|Registry\w*|File\w*|Directory\w*|Drive\w*|\w*Stream\w*|\w*Writer|' +
    'Process\w*|Environment|Activator|AppDomain|Assembly\w*|Reflection|Emit|Dynamic\w*|ComImport|' +
    'CoCreateInstance|\w*FunctionPointer\w*|GetProcAddress|LoadLibrary\w*|DeviceIoControl|Tbsi\w*|' +
    'Tbsip\w*|Management|Wbem\w*|Web\w*|Http\w*|Socket\w*|Net|Diagnostics|Threading|unsafe|fixed|' +
    'stackalloc|delegate|Invoke\w*|Type|GetType|NCryptExportKey|NCryptOpenKey|NCrypt\w*Key\w*)\b'
$csLexRe = '(?s)//[^\r\n]*|/\*.*?\*/|@"(?:[^"]|"")*"|"(?:[^"\\\r\n]|\\.)*"|''(?:[^''\\\r\n]|\\.)*'''

# ---------------------------------------------------------------- helpers
$violations = [System.Collections.Generic.List[string]]::new()
$review = [System.Collections.Generic.List[string]]::new()
function Add-Violation($Node, [string]$Message) {
    $ln = 0; if ($Node) { $ln = $Node.Extent.StartLineNumber }
    $violations.Add(("line {0} : {1}" -f $ln, $Message))
}
# One walk over the AST, grouped by node type; Find-Ast returns every node that is an instance
# of the requested type (subclasses included), in source order.
$nodesByType = @{}
foreach ($node in $ast.FindAll({ $true }, $true)) {
    $nodeType = $node.GetType()
    if (-not $nodesByType.ContainsKey($nodeType)) { $nodesByType[$nodeType] = [System.Collections.Generic.List[object]]::new() }
    $nodesByType[$nodeType].Add($node)
}
$findCache = @{}
function Find-Ast([string]$TypeName) {
    # Writes the matching nodes one by one (callers collect them with @()).
    if (-not $findCache.ContainsKey($TypeName)) {
        $t = [type]("System.Management.Automation.Language.$TypeName")
        $groups = @(foreach ($nodeType in $nodesByType.Keys) { if ($t.IsAssignableFrom($nodeType)) { ,$nodesByType[$nodeType] } })
        if ($groups.Count -eq 0) {
            $findCache[$TypeName] = @()
        } elseif ($groups.Count -eq 1) {
            # FindAll visits nodes in source order, so one group is already ordered.
            $findCache[$TypeName] = $groups[0].ToArray()
        } else {
            $merged = [System.Collections.Generic.List[object]]::new()
            foreach ($g in $groups) { $merged.AddRange($g) }
            $findCache[$TypeName] = @($merged.ToArray() | Microsoft.PowerShell.Utility\Sort-Object -Property { $_.Extent.StartOffset }, { -$_.Extent.EndOffset })
        }
    }
    return $findCache[$TypeName]
}
function Get-TypeKey([string]$Name) { $Name -replace '^System\.', '' }
function Get-ShortText($Node) {
    $t = $Node.Extent.Text -replace '\s+', ' '
    if ($t.Length -gt 70) { $t = $t.Substring(0, 67) + '...' }
    return $t
}
function Get-BareName($VariablePath) { ($VariablePath.UserPath -split ':')[-1] }
function Get-ParamArgument($Command, [string]$ParameterName) {
    $els = $Command.CommandElements
    for ($i = 1; $i -lt $els.Count; $i++) {
        $el = $els[$i]
        if ($el -is [System.Management.Automation.Language.CommandParameterAst] -and $el.ParameterName -eq $ParameterName) {
            if ($el.Argument) { return $el.Argument }
            if ($i + 1 -lt $els.Count) { return $els[$i + 1] }
        }
    }
    return $null
}
function Get-EnclosingFunction($Node) {
    $p = $Node.Parent
    while ($p -and -not ($p -is [System.Management.Automation.Language.FunctionDefinitionAst])) { $p = $p.Parent }
    return $p
}
function Test-TopLevel($Node) {
    $p = $Node.Parent
    while ($p -and $p -ne $ast) {
        if ($p -is [System.Management.Automation.Language.ScriptBlockExpressionAst] -or $p -is [System.Management.Automation.Language.FunctionDefinitionAst]) { return $false }
        $p = $p.Parent
    }
    return $true
}
function Test-TopStatement($Node) {
    # A statement directly in the script's own top-level block: runs unconditionally, in order.
    return ($Node.Parent -is [System.Management.Automation.Language.NamedBlockAst] -and $Node.Parent.Parent -eq $ast)
}
function Test-AssignTarget($Node, $Target) {
    if ($Target -is [System.Management.Automation.Language.VariableExpressionAst]) {
        $vp = $Target.VariablePath
        if ($vp.IsDriveQualified -or $vp.UserPath -match '^variable:') { Add-Violation $Node "assignment to provider path `${$($vp.UserPath)} (variable:/alias:/function:/env:/file writes)"; return }
        $bare = Get-BareName $vp
        if ($deniedVariables -contains $bare) { Add-Violation $Node "assignment to reserved variable `$$bare" }
        return
    }
    if ($Target -is [System.Management.Automation.Language.ConvertExpressionAst]) { Test-AssignTarget $Node $Target.Child; return }
    if ($Target -is [System.Management.Automation.Language.ArrayLiteralAst]) { foreach ($x in $Target.Elements) { Test-AssignTarget $Node $x }; return }
    Add-Violation $Node ("assignment to '{0}' (property/index of another object can change external state)" -f $Target.Extent.Text)
}
function Test-CSharp($Node, [string]$Source) {
    $strings = [System.Collections.Generic.List[string]]::new()
    $noComments = [regex]::Replace($Source, $csLexRe, { param($m) if ($m.Value.StartsWith('/')) { ' ' } else { $m.Value } })
    $code = [regex]::Replace($Source, $csLexRe, { param($m) if (-not $m.Value.StartsWith('/')) { $strings.Add($m.Value) }; ' ' })
    if ($Source -match '[^\x00-\x7F]') { Add-Violation $Node 'C#: non-ASCII character in the source (U+0085/U+2028/U+2029 end // comments for the C# compiler but not for this lexer)' }
    # Raw (""" C# 11, PowerShell 7 Add-Type) and verbatim (@") strings can make this lexer see code as
    # string and string as code. The reviewed C# uses neither.
    if ($Source -match '"""|@"') { Add-Violation $Node 'C#: raw (""") or verbatim (@") string literal (this lexer only verifies plain "..." strings)' }
    if ($code -match '["''$@\\]') { Add-Violation $Node 'C#: quote, $, @ or backslash outside literals (interpolated/raw/verbatim-identifier syntax this lexer cannot verify)' }
    $dllKw = [regex]::Matches($noComments, '\bDllImport(Attribute)?\b').Count
    # The whole attribute must match: a constant expression such as "ncrypt.dll" + "\\..\\x.dll" loads another DLL.
    $dllLit = [regex]::Matches($noComments, '\bDllImport(?:Attribute)?\s*\(\s*"([^"\\]*)"\s*(?:,\s*(?:SetLastError\s*=\s*true|CharSet\s*=\s*CharSet\.Unicode)\s*)*\)')
    if ($dllLit.Count -ne $dllKw) { Add-Violation $Node 'C#: DllImport must be exactly DllImport("<allowlisted dll>"[, SetLastError = true][, CharSet = CharSet.Unicode])' }
    foreach ($d in $dllLit) {
        if ($csAllowedDlls -cnotcontains $d.Groups[1].Value) { Add-Violation $Node ("C#: DllImport library '{0}' is not on the allowlist" -f $d.Groups[1].Value) }
    }
    foreach ($s in $strings) {
        if ($s -match 'private|blob|opaque|pkcs|transport|wrap') { Add-Violation $Node "C#: key-export/blob string $s is not allowed" }
    }
    # Every extern must be declared directly under its DllImport, and the dll!function pair must be audited.
    $externKw = [regex]::Matches($code, '\bextern\b').Count
    $pairs = [regex]::Matches($noComments, '\[\s*DllImport\s*\(\s*"([^"\\]*)"[^\]]*\)\s*\]\s*(?:(?:public|private|internal|static)\s+)*extern\s+[A-Za-z_][\w\[\]]*\s+([A-Za-z_]\w*)\s*\(')
    if ($pairs.Count -ne $externKw -or $pairs.Count -ne $dllKw) { Add-Violation $Node 'C#: every extern must directly follow its own [DllImport(...)] (declaration the gate cannot pair)' }
    foreach ($x in $pairs) {
        $key = $x.Groups[1].Value + '!' + $x.Groups[2].Value
        if ($csAllowedNative -cnotcontains $key) { Add-Violation $Node "C#: P/Invoke '$key' is not on the audited allowlist" }
        else { $review.Add("P/Invoke: '$key' (audited allowlist; manual review: native read-only assumption)") }
    }
    # Call sites of property/provider readers must pass the reviewed literal.
    foreach ($fn in $csPinnedCallArgs.Keys) {
        $callRe = '(?<!\bextern\s+[\w\[\]]+\s+)\b' + $fn + '\s*\('
        $all = [regex]::Matches($noComments, $callRe).Count
        $pinned = [regex]::Matches($noComments, $callRe + '\s*[^,()]+?\s*,\s*("[^"\\]*")\s*,')
        if ($pinned.Count -ne $all) { Add-Violation $Node "C#: $fn call whose name argument the gate cannot verify" }
        foreach ($pc in $pinned) {
            if ($pc.Groups[1].Value -cne $csPinnedCallArgs[$fn]) { Add-Violation $Node ("C#: {0} argument {1} is not the literal {2}" -f $fn, $pc.Groups[1].Value, $csPinnedCallArgs[$fn]) }
        }
    }
    foreach ($f in [regex]::Matches($code, $csForbiddenRe)) { Add-Violation $Node ("C#: forbidden API/keyword '{0}'" -f $f.Value) }
    $code = [regex]::Replace($code, '\b(0[xX][0-9A-Fa-f]+|\d+[uUlLfFdDmM]*)\b', ' ')
    $unknown = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($id in [regex]::Matches($code, '[A-Za-z_][A-Za-z0-9_]*')) {
        if (-not $csAllowedIdentifiers.Contains($id.Value)) { [void]$unknown.Add($id.Value) }
    }
    if ($unknown.Count) { Add-Violation $Node ("C#: unreviewed identifier(s): {0}" -f (@($unknown) -join ', ')) }
}

# ---------------------------------------------------------------- 0) file-level
$bytes = [IO.File]::ReadAllBytes($full)
foreach ($b in $bytes) { if ($b -gt 0x7F) { Add-Violation $null 'target contains non-ASCII bytes (PS 5.1 and 7 decode BOM-less files differently)'; break } }
$rq = $ast.ScriptRequirements
if ($rq) {
    foreach ($pn in 'RequiredModules', 'RequiredAssemblies', 'RequiresPSSnapIns') {
        $p = $rq.PSObject.Properties[$pn]
        if ($p -and $p.Value -and @($p.Value).Count) { Add-Violation $null "#requires $pn loads code at run time" }
    }
}
foreach ($u in (Find-Ast 'UsingStatementAst')) { Add-Violation $u ("'using {0}' statement" -f $u.UsingStatementKind) }
foreach ($t in (Find-Ast 'TypeDefinitionAst')) { Add-Violation $t "class/enum definition '$($t.Name)'" }
foreach ($k in (Find-Ast 'ConfigurationDefinitionAst')) { Add-Violation $k 'DSC configuration definition' }
foreach ($k in (Find-Ast 'DynamicKeywordStatementAst')) { Add-Violation $k 'dynamic keyword (DSC configuration)' }
foreach ($nodeType in @($nodesByType.Keys | Microsoft.PowerShell.Utility\Sort-Object -Property Name)) {
    if ($nodeType.Namespace -ne 'System.Management.Automation.Language' -or $allowedAstTypes -cnotcontains $nodeType.Name) {
        $firstNode = $nodesByType[$nodeType][0]
        Add-Violation $firstNode ("{0} '{1}' ({2} node(s)) is not a statement/expression kind the reviewed collector uses" -f $nodeType.Name, (Get-ShortText $firstNode), $nodesByType[$nodeType].Count)
    }
}
$definedFunctions = @(Find-Ast 'FunctionDefinitionAst')
$definedCount = @{}
foreach ($f in $definedFunctions) {
    if ($helperFunctions -notcontains $f.Name) { Add-Violation $f "function definition '$($f.Name)' is not a reviewed helper" }
    if (-not (Test-TopLevel $f)) { Add-Violation $f "function '$($f.Name)' must be defined at top level" }
    $wf = $f.PSObject.Properties['IsWorkflow']
    if ($wf -and $wf.Value) { Add-Violation $f "workflow '$($f.Name)'" }
    $definedCount[$f.Name] = 1 + $(if ($definedCount.ContainsKey($f.Name)) { $definedCount[$f.Name] } else { 0 })
}
foreach ($h in $helperFunctions) {
    $n = $(if ($definedCount.ContainsKey($h)) { $definedCount[$h] } else { 0 })
    if ($n -ne 1) { Add-Violation $null "reviewed helper '$h' must be defined exactly once (found $n)" }
}

# ---------------------------------------------------------------- 1) commands
$cmds = @(Find-Ast 'CommandAst')
$csSha = [System.Security.Cryptography.SHA256]::Create()
$csharpNodes = @()
foreach ($c in $cmds) {
    $name = $c.GetCommandName()
    if (-not $name) {
        # Only `& $<param>` inside the helper that declares <param> as [scriptblock].
        $ok = $false
        $el0 = $c.CommandElements[0]
        if ($c.InvocationOperator -eq 'Ampersand' -and $c.CommandElements.Count -eq 1 -and
            $el0 -is [System.Management.Automation.Language.VariableExpressionAst] -and -not $el0.VariablePath.IsDriveQualified) {
            $fn = Get-EnclosingFunction $c
            if ($fn -and $dynamicInvocations.ContainsKey($fn.Name) -and $el0.VariablePath.UserPath -eq $dynamicInvocations[$fn.Name] -and $fn.Body.ParamBlock) {
                foreach ($pa in $fn.Body.ParamBlock.Parameters) {
                    if ($pa.Name.VariablePath.UserPath -eq $dynamicInvocations[$fn.Name] -and $pa.StaticType -eq [scriptblock]) { $ok = $true }
                }
            }
        }
        if ($ok) { $review.Add(("line {0} : dynamic invocation {1} (pinned: [scriptblock] parameter, literal at every call site)" -f $c.Extent.StartLineNumber, $c.Extent.Text)) }
        else { Add-Violation $c ("dynamic invocation '{0}' (only & `$Query / & `$SourceQuery / & `$Body inside their reviewed helper)" -f $c.Extent.Text) }
        continue
    }
    if ($c.InvocationOperator -eq 'Dot') { Add-Violation $c "dot-sourcing '$name'"; continue }
    if (-not $commandRules.ContainsKey($name)) {
        if ($unqualifiedNames.ContainsKey($name)) { Add-Violation $c ("command '{0}' must be module-qualified as '{1}' (an unqualified name can resolve to a planted function or module)" -f $name, $unqualifiedNames[$name]) }
        else { Add-Violation $c "command '$name' is not on the reviewed allowlist" }
        continue
    }
    $allowedParams = $commandRules[$name]
    $positional = @()
    $els = $c.CommandElements
    for ($i = 1; $i -lt $els.Count; $i++) {
        $el = $els[$i]
        if ($el -is [System.Management.Automation.Language.CommandParameterAst]) {
            if ($allowedParams -cnotcontains $el.ParameterName) { Add-Violation $c "parameter -$($el.ParameterName) of $name is not on the allowlist (exact full names only)" }
        } elseif ($el -is [System.Management.Automation.Language.VariableExpressionAst] -and $el.Splatted) {
            Add-Violation $c "splatting @$($el.VariablePath.UserPath) hides the parameters of $name"
        } else {
            $prev = $els[$i - 1]
            if (-not ($prev -is [System.Management.Automation.Language.CommandParameterAst] -and -not $prev.Argument -and $switchParameters -notcontains $prev.ParameterName)) { $positional += $el }
        }
    }
    if ($positional.Count -and $noPositional -contains $name) { Add-Violation $c "positional argument '$($positional[0].Extent.Text)' to $name (name every parameter)" }
    if ($requiredParameters.ContainsKey($name)) {
        foreach ($rp in $requiredParameters[$name]) {
            if (-not (Get-ParamArgument $c $rp)) { Add-Violation $c "$name must name -$rp explicitly" }
        }
    }
    for ($i = 1; $i -lt $els.Count; $i++) {
        $el = $els[$i]
        if (-not ($el -is [System.Management.Automation.Language.CommandParameterAst])) { continue }
        $pinKey = $name + ':' + $el.ParameterName
        if (-not $argumentPins.ContainsKey($pinKey)) { continue }
        $pv = Get-ParamArgument $c $el.ParameterName
        if (-not ($pv -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or $argumentPins[$pinKey] -cnotcontains $pv.Value) {
            Add-Violation $c ("{0} -{1} '{2}' is not a reviewed constant ({3})" -f $name, $el.ParameterName, $(if ($pv) { $pv.Extent.Text } else { '' }), ($argumentPins[$pinKey] -join ', '))
        }
    }
    if ($dynamicInvocations.ContainsKey($name)) {
        $sb = Get-ParamArgument $c $dynamicInvocations[$name]
        if (-not ($sb -is [System.Management.Automation.Language.ScriptBlockExpressionAst])) { Add-Violation $c ("{0} -{1} must be a literal scriptblock" -f $name, $dynamicInvocations[$name]) }
    }
    if ($name -eq 'CimCmdlets\Get-CimInstance') {
        # The (namespace, class, filter) combination must be a reviewed query, built from constants only.
        $queryParts = @()
        $constant = $true
        foreach ($qp in 'Namespace', 'ClassName', 'Filter') {
            $qv = Get-ParamArgument $c $qp
            if ($null -eq $qv) { $queryParts += '' }
            elseif ($qv -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $queryParts += $qv.Value }
            else { $constant = $false; Add-Violation $c ("Get-CimInstance -{0} '{1}' is not a constant (the query must be reviewed text)" -f $qp, $qv.Extent.Text) }
        }
        $queryKey = $queryParts -join '|'
        if ($constant -and $cimQueries -cnotcontains $queryKey) {
            Add-Violation $c ("CIM query '{0}' (namespace|class|filter) is not on the reviewed list" -f $queryKey)
        }
    }
    if ($name -eq 'Microsoft.PowerShell.Utility\Add-Type') {
        $td = Get-ParamArgument $c 'TypeDefinition'
        if ($positional.Count -or -not ($td -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or $td.StringConstantType -ne 'SingleQuotedHereString') {
            Add-Violation $c "Add-Type must be exactly: Add-Type -TypeDefinition @'...'@ (single-quoted here-string; no -Path/-LiteralPath/-AssemblyName/-OutputAssembly, no expandable string)"
        } else {
            Test-CSharp $td $td.Value; $csharpNodes += $td
            $csText = $td.Value -replace "`r`n", "`n"
            $csDigest = [BitConverter]::ToString($csSha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($csText))).Replace('-', '').ToLowerInvariant()
            if (-not $csReviewedSha256.ContainsKey($csDigest)) {
                Add-Violation $td ("C#: block text does not match a reviewed SHA-256 (got {0}); any C# edit needs a fresh review" -f $csDigest)
            }
        }
    }
}
# Pipeline input binds parameters by value or by property name (Get-CimInstance takes -ComputerName,
# -Namespace and -Filter from a piped object's properties); they never appear in CommandElements, so
# the parameter and query pins above cannot see them. The reviewed collector pipes nothing.
foreach ($pl in (Find-Ast 'PipelineAst')) {
    if ($pl.PipelineElements.Count -gt 1) {
        Add-Violation $pl ("pipeline into '{0}' (pipeline input binds parameters, e.g. -ComputerName by property name, that the allowlist cannot see)" -f (Get-ShortText $pl.PipelineElements[1]))
    }
}
# Any C#-looking text that is not a validated Add-Type -TypeDefinition literal.
$strs = @(Find-Ast 'StringConstantExpressionAst') + @(Find-Ast 'ExpandableStringExpressionAst')
foreach ($s in $strs) {
    if ($s.Value -match 'DllImport|\bextern\b|InteropServices' -and $csharpNodes -notcontains $s) { Add-Violation $s 'C#/P-Invoke text outside a validated Add-Type -TypeDefinition literal' }
}

# ---------------------------------------------------------------- 2) members
$members = @(Find-Ast 'InvokeMemberExpressionAst')
$writeCount = 0
foreach ($m in $members) {
    if (-not ($m.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or
        $m.Member.StringConstantType -ne 'BareWord') { Add-Violation $m "dynamic or quoted member name '$($m.Member.Extent.Text)'"; continue }
    $mn = $m.Member.Value
    if ($m.Static) {
        if (-not ($m.Expression -is [System.Management.Automation.Language.TypeExpressionAst])) { Add-Violation $m "static call ::$mn on a non-literal type"; continue }
        $key = (Get-TypeKey $m.Expression.TypeName.FullName) + '::' + $mn
        if ($allowedStaticCalls -notcontains $key) { Add-Violation $m "static call [$($m.Expression.TypeName.FullName)]::$mn() is not on the allowlist"; continue }
        if ($exactCalls.ContainsKey($key) -and $exactCalls[$key] -cnotcontains $m.Extent.Text) {
            Add-Violation $m ("{0} must be one of the reviewed calls: {1}" -f $key, ($exactCalls[$key] -join ' | '))
            continue
        }
        if ($outputWrites -contains $key) {
            if ($key -eq 'IO.File::WriteAllText') { $writeCount++ }
            if (-not (Test-TopLevel $m)) { Add-Violation $m 'output write must be at top level (not inside a function/scriptblock)' }
            else { $review.Add(("line {0} : output write {1} (expected: the chosen -OutputPath)" -f $m.Extent.StartLineNumber, $m.Extent.Text)) }
        }
    } else {
        if ($allowedInstanceCalls -cnotcontains $mn) { Add-Violation $m "instance call .$mn() is not on the allowlist"; continue }
        $x = $m.Expression
        if ($receiverPins.ContainsKey($mn) -and $receiverPins[$mn] -cnotcontains $x.Extent.Text) {
            Add-Violation $m (".{0}() on '{1}' (pinned to {2})" -f $mn, $x.Extent.Text, ($receiverPins[$mn] -join ' | '))
        }
        if ($mn -eq 'Replace' -and -not ($x -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $x.Static -and
            $x.Expression -is [System.Management.Automation.Language.TypeExpressionAst] -and
            (Get-TypeKey $x.Expression.TypeName.FullName) -eq 'BitConverter')) { Add-Violation $m '.Replace() is pinned to [BitConverter]::ToString(...) (FileInfo.Replace overwrites files)' }
    }
}
if ($writeCount -ne 1) { Add-Violation $null "expected exactly one output write [IO.File]::WriteAllText (found $writeCount)" }
foreach ($mx in (Find-Ast 'MemberExpressionAst')) {
    if ($mx -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) { continue }
    if (-not ($mx.Member -is [System.Management.Automation.Language.StringConstantExpressionAst])) { Add-Violation $mx "dynamic member access '$($mx.Extent.Text)'"; continue }
    if ($mx.Static) {
        if (-not ($mx.Expression -is [System.Management.Automation.Language.TypeExpressionAst])) { Add-Violation $mx 'static member access on a non-literal type'; continue }
        $key = (Get-TypeKey $mx.Expression.TypeName.FullName) + '::' + $mx.Member.Value
        if ($allowedStaticProperties -notcontains $key) { Add-Violation $mx "static member $key is not on the allowlist (method groups can be .Invoke()d)" }
    }
}

# ---------------------------------------------------------------- 3) types
foreach ($t in (Find-Ast 'TypeExpressionAst')) {
    if ($allowedTypeExpressions -notcontains (Get-TypeKey $t.TypeName.FullName)) { Add-Violation $t "type [$($t.TypeName.FullName)] is not on the allowlist" }
}
foreach ($t in (Find-Ast 'TypeConstraintAst')) {
    $tn = Get-TypeKey $t.TypeName.FullName
    if ($tn -eq 'scriptblock' -and $t.Parent -is [System.Management.Automation.Language.ParameterAst]) { continue }
    if ($allowedTypeConstraints -notcontains $tn) { Add-Violation $t "type constraint/cast [$($t.TypeName.FullName)] is not on the allowlist (casts can run constructors)" }
}
foreach ($a in (Find-Ast 'AttributeAst')) {
    if ($allowedAttributes -notcontains $a.TypeName.FullName) { Add-Violation $a "attribute [$($a.TypeName.FullName)] is not on the allowlist" }
}

# ---------------------------------------------------------------- 4) assignments / redirection / variables
$allAssignments = @(Find-Ast 'AssignmentStatementAst')
# The module path pin: exactly one, the exact reviewed text, a top-level statement before the first command.
$modulePathAssignments = @(foreach ($as in $allAssignments) {
    if ($as.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $as.Left.VariablePath.DriveName -eq 'env' -and
        (Get-BareName $as.Left.VariablePath) -eq 'PSModulePath') { $as }
})
$firstCommandOffset = [int]::MaxValue
foreach ($c in $cmds) { if ($c.Extent.StartOffset -lt $firstCommandOffset) { $firstCommandOffset = $c.Extent.StartOffset } }
$modulePinNode = $null
if ($modulePathAssignments.Count -eq 1 -and $modulePathAssignments[0].Extent.Text -ceq $modulePathPin -and
    (Test-TopStatement $modulePathAssignments[0]) -and $modulePathAssignments[0].Extent.EndOffset -lt $firstCommandOffset) {
    $modulePinNode = $modulePathAssignments[0]
    $review.Add(("line {0} : module path pinned for this process: {1}" -f $modulePinNode.Extent.StartLineNumber, $modulePinNode.Extent.Text))
} else {
    Add-Violation $null ("the script must pin the module path exactly once, as a top-level statement before the first command: {0}" -f $modulePathPin)
}
foreach ($as in $allAssignments) {
    if ($null -ne $modulePinNode -and [object]::ReferenceEquals($as, $modulePinNode)) { continue }
    Test-AssignTarget $as $as.Left
}
foreach ($u in (Find-Ast 'UnaryExpressionAst')) {
    if ($u.TokenKind -in @('PlusPlus', 'MinusMinus', 'PostfixPlusPlus', 'PostfixMinusMinus')) { Test-AssignTarget $u $u.Child }
}
foreach ($r in (Find-Ast 'FileRedirectionAst')) {
    $loc = $r.Location
    if (-not ($loc -is [System.Management.Automation.Language.VariableExpressionAst] -and $loc.VariablePath.UserPath -eq 'null')) {
        Add-Violation $r "file redirection to '$($loc.Extent.Text)'"
    }
}
$allVariables = @(Find-Ast 'VariableExpressionAst')
$referencesByName = @{}
foreach ($v in $allVariables) {
    $vp = $v.VariablePath
    $bare = Get-BareName $vp
    if (-not $referencesByName.ContainsKey($bare)) { $referencesByName[$bare] = [System.Collections.Generic.List[object]]::new() }
    $referencesByName[$bare].Add($v)
    if ($reservedVariables -contains $bare) {
        $top = $v
        while ($top.Parent -is [System.Management.Automation.Language.MemberExpressionAst] -and $top.Parent.Expression -eq $top) { $top = $top.Parent }
        if ($bare -ne 'ExecutionContext' -or $allowedEngineChains -cnotcontains $top.Extent.Text) {
            Add-Violation $v "reference to engine variable `$$bare (alters other commands) in '$($top.Extent.Text)'"
        }
    }
    if (($vp.IsDriveQualified -and $vp.DriveName -ne 'env') -or $vp.UserPath -match '^variable:') { Add-Violation $v "provider-qualified variable '$($v.Extent.Text)' (variable:/function:/alias:/file paths bypass the variable rules)" }
}
foreach ($d in (Find-Ast 'DataStatementAst')) { Add-Violation $d 'data section (assigns a variable without an assignment statement)' }
$loopVariables = @{}
foreach ($fe in (Find-Ast 'ForEachStatementAst')) {
    Test-AssignTarget $fe $fe.Variable
    $loopVariables[(Get-BareName $fe.Variable.VariablePath)] = $true
}
foreach ($b in (Find-Ast 'BinaryExpressionAst')) {
    if ($b.Operator -eq 'As' -and -not ($b.Right -is [System.Management.Automation.Language.TypeExpressionAst])) { Add-Violation $b "-as with a non-literal type '$($b.Right.Extent.Text)' (conversion runs constructors, e.g. StreamWriter(string) truncates a file)" }
}
foreach ($pa in (Find-Ast 'ParameterAst')) {
    $pn = $pa.Name.VariablePath.UserPath
    if ($pinnedAssignments.ContainsKey($pn)) { Add-Violation $pa "parameter `$$pn shadows a pinned variable" }
    if ($pn -eq 'PSScriptRoot') { Add-Violation $pa 'parameter $PSScriptRoot shadows the automatic variable' }
    if ($deniedVariables -contains $pn -and $pa.DefaultValue) { Add-Violation $pa "parameter `$$pn must not have a default value (output path must be chosen by the caller)" }
}
# Pinned variables: assigned exactly once, at top level, from the reviewed expression,
# before any other reference; never a loop variable.
function Get-AssignedNames($Target) {
    if ($Target -is [System.Management.Automation.Language.VariableExpressionAst]) { return @(Get-BareName $Target.VariablePath) }
    if ($Target -is [System.Management.Automation.Language.ConvertExpressionAst]) { return @(Get-AssignedNames $Target.Child) }
    if ($Target -is [System.Management.Automation.Language.ArrayLiteralAst]) { $r = @(); foreach ($e in $Target.Elements) { $r += @(Get-AssignedNames $e) }; return $r }
    return @()
}
$assignmentsByName = @{}
foreach ($as in $allAssignments) {
    foreach ($assignedName in @(Get-AssignedNames $as.Left)) {
        if (-not $assignmentsByName.ContainsKey($assignedName)) { $assignmentsByName[$assignedName] = [System.Collections.Generic.List[object]]::new() }
        $assignmentsByName[$assignedName].Add($as)
    }
}
foreach ($pinName in $pinnedAssignments.Keys) {
    $expected = $pinnedAssignments[$pinName]
    $asg = @(if ($assignmentsByName.ContainsKey($pinName)) { $assignmentsByName[$pinName] })
    $late = $false
    if ($asg.Count -eq 1 -and $referencesByName.ContainsKey($pinName)) {
        foreach ($ref in $referencesByName[$pinName]) {
            if ($ref.Extent.StartOffset -ge $asg[0].Left.Extent.StartOffset -and $ref.Extent.EndOffset -le $asg[0].Left.Extent.EndOffset) { continue }
            if ($ref.Extent.StartOffset -lt $asg[0].Extent.EndOffset) { $late = $true }
        }
    }
    if ($loopVariables.ContainsKey($pinName) -or $asg.Count -ne 1 -or -not (Test-TopStatement $asg[0]) -or $late -or $asg[0].Right.Extent.Text -cne $expected) {
        Add-Violation $null ("`${0} must be assigned exactly once, at top level, from {1}, before any other use" -f $pinName, $expected)
    }
}
if ($cmds.Count -eq 0 -and $members.Count -eq 0 -and $allAssignments.Count -eq 0) { Add-Violation $null 'target is vacuous (no commands, member calls or assignments)' }

# ---------------------------------------------------------------- report
# Same digest as the collector records (collector.source_sha256_lf): SHA-256 of the file with CRLF read as LF.
$norm = [IO.File]::ReadAllText($full) -replace "`r`n", "`n"
$sha = [System.Security.Cryptography.SHA256]::Create()
$hash = [BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($norm))).Replace('-', '').ToLowerInvariant()
# Required-presence pin: the collector must keep its own runtime-engine guard. This gate's
# read-only proof is only valid for the engine that parsed the file (Windows PowerShell 5.1);
# the same allowlisted AST can mean something else under PowerShell 7 (.NET Core runtime
# deltas). If the collector dropped this refusal, a PASS here could be carried to a file then
# run under PS7. See docs/10 (PS7 audit, PS7-05).
$requiredEngineGuard = '$PSVersionTable.PSEdition -ne "Desktop" -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -lt 1'
if (-not $norm.Contains($requiredEngineGuard)) {
    Add-Violation $null 'collector is missing its runtime-engine guard (the $PSVersionTable Desktop/5.1 refusal); a read-only PASS is only valid for the parsing engine, so this guard must be present verbatim'
}
# Show the target relative to the repo root so pasted evidence carries no local profile path.
$shown = $full
if ($PSScriptRoot) {
    $repoRoot = [IO.Path]::GetDirectoryName($PSScriptRoot)
    if ($full.StartsWith($repoRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { $shown = $full.Substring($repoRoot.Length + 1) }
}
Microsoft.PowerShell.Utility\Write-Host "LapisID collector read-only gate (allowlist)"
Microsoft.PowerShell.Utility\Write-Host ("  target : {0}" -f $shown)
Microsoft.PowerShell.Utility\Write-Host ("  sha256(LF-normalised): {0}" -f $hash)
Microsoft.PowerShell.Utility\Write-Host ("  commands: {0} | member calls: {1} | C# blocks: {2}" -f $cmds.Count, $members.Count, $csharpNodes.Count)
if ($review.Count) {
    Microsoft.PowerShell.Utility\Write-Host "  informational (review, not a failure):"
    foreach ($r in $review) { Microsoft.PowerShell.Utility\Write-Host "    - $r" }
}
if ($violations.Count) {
    Microsoft.PowerShell.Utility\Write-Host ""
    Microsoft.PowerShell.Utility\Write-Host ("[FAIL] {0} read-only violation(s):" -f $violations.Count)
    foreach ($v in $violations) { Microsoft.PowerShell.Utility\Write-Host "    * $v" }
    exit 2
}
Microsoft.PowerShell.Utility\Write-Host ""
Microsoft.PowerShell.Utility\Write-Host "[PASS] every statement kind, command, CIM query, member, type, assignment and embedded C# block is on the reviewed allowlist; nothing is piped; the collector keeps its runtime-engine guard (static scope)."
exit 0
