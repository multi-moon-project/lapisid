<#
.SYNOPSIS
  Regression test for tools/audit-collector-readonly.ps1 (the static read-only gate).
.DESCRIPTION
  Positive controls: the reviewed collector passes as stored, with LF and with CRLF line
  endings, and through the documented command line (fresh powershell.exe, default path).
  Negative controls: one mutant per evasion class (command, parameter, argument pin, dynamic
  invocation, member, type, assignment, redirection, file-level, statement kind, pipeline
  input and embedded C#, including the SHA-256 pin of each reviewed C# block). Each mutant
  is the reviewed collector plus one change, and the gate must reject it with the targeted
  reason, not merely fail.

  NOTHING HERE IS EXECUTED except the gate: mutants are written to a fresh temporary folder
  with a .txt extension, parsed by the gate, and deleted. No host query is made.

  Exit code: 0 all checks passed | 1 a check failed.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy RemoteSigned -File tests\powershell\Test-ReadOnlyGate.ps1
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$gate = Join-Path $repo 'tools\audit-collector-readonly.ps1'
$collector = Join-Path $repo 'tools\baseline_collector\Collect-LapisIdBaseline.ps1'
$source = [IO.File]::ReadAllText($collector)
$nl = if ($source.Contains("`r`n")) { "`r`n" } else { "`n" }
$utf8 = New-Object System.Text.UTF8Encoding($false)

# Fixed injection points in the reviewed collector (each must occur exactly once).
$anchors = @{
    TOP    = '$collectionComplete = ($script:abortedSections.Count -eq 0)'   # top level, before the write
    BODY   = 'Invoke-CollectorSection -Section "pc" -Body {'                 # inside a section scriptblock
    QUERY  = '        [Environment]::MachineName'                            # inside a query scriptblock
    GETOBS = '        $queryValue = & $Query'                                # inside helper Get-Observation
}

# At: TOP/QUERY/GETOBS insert before the anchor line, BODY inserts after it, HEAD prepends to the
# file, REPLACE replaces Find (which must occur exactly once), then optionally Find2 with Text2 in
# the result. <NL> is a line break; <E9> and <U2028> are the non-ASCII characters U+00E9 and U+2028.
# The collector's runtime-engine guard (PS7-05 mutants below), as reviewed:
$engineCondition = '$PSVersionTable.PSEdition -ne "Desktop" -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -lt 1'
$engineGuard = 'if (' + $engineCondition + ') {<NL>    throw "This collector runs on Windows PowerShell 5.1 (powershell.exe) only; PowerShell 7 was audited and is deliberately rejected (docs/10). No data was collected."<NL>}'
# The reviewed pre-flight starts with these two statements (A-3: the preference is set before the first refusal).
$preflightHead = '$ErrorActionPreference = "Stop"<NL>if ($ExecutionContext'
$preflightTail = 'Microsoft.PowerShell.Core\Set-StrictMode -Version Latest<NL>if ($PSVersionTable'
$otherwiseAllowedQuery = '$null = CimCmdlets\Get-CimInstance -ClassName Win32_OperatingSystem -OperationTimeoutSec $script:cimTimeoutSec'
$mutants = @(
    # --- commands, module qualification, parameters and CIM query pins
    @{ Id = 'cmd-remove-item'; At = 'BODY'; Text = 'Remove-Item -LiteralPath $target'; Expect = "command 'Remove-Item' is not on the reviewed allowlist" }
    @{ Id = 'cmd-in-query-block'; At = 'QUERY'; Text = 'Remove-Item -LiteralPath $target'; Expect = "command 'Remove-Item' is not on the reviewed allowlist" }
    @{ Id = 'cmd-module-qualified'; At = 'BODY'; Text = 'Microsoft.PowerShell.Management\Remove-Item -LiteralPath $target'; Expect = "command 'Microsoft\.PowerShell\.Management\\Remove-Item' is not on the reviewed allowlist" }
    @{ Id = 'cmd-unqualified-cim'; At = 'BODY'; Text = '$null = Get-CimInstance -ClassName Win32_BIOS -OperationTimeoutSec 5'; Expect = "command 'Get-CimInstance' must be module-qualified as 'CimCmdlets\\Get-CimInstance'" }
    @{ Id = 'cmd-unqualified-write-host'; At = 'TOP'; Text = 'Write-Host "x"'; Expect = "command 'Write-Host' must be module-qualified" }
    @{ Id = 'cmd-unqualified-add-type'; At = 'BODY'; Text = "Add-Type -TypeDefinition @'<NL>public static class LapisIdX { }<NL>'@"; Expect = "command 'Add-Type' must be module-qualified" }
    @{ Id = 'cmd-wrong-qualifier'; At = 'BODY'; Text = '$null = LapisIdEvil\Get-CimInstance -ClassName Win32_BIOS'; Expect = "command 'LapisIdEvil\\Get-CimInstance' is not on the reviewed allowlist" }
    @{ Id = 'cmd-invoke-expression'; At = 'BODY'; Text = 'Invoke-Expression -Command "whoami"'; Expect = "command 'Invoke-Expression'" }
    @{ Id = 'cmd-iex-alias'; At = 'BODY'; Text = 'iex "whoami"'; Expect = "command 'iex'" }
    @{ Id = 'cmd-set-content'; At = 'TOP'; Text = 'Set-Content -LiteralPath $target -Value "x"'; Expect = "command 'Set-Content'" }
    @{ Id = 'cmd-invoke-cimmethod'; At = 'BODY'; Text = 'CimCmdlets\Get-CimInstance -ClassName Win32_OperatingSystem | CimCmdlets\Invoke-CimMethod -MethodName Reboot'; Expect = "command 'CimCmdlets\\Invoke-CimMethod'" }
    @{ Id = 'cmd-set-ciminstance'; At = 'BODY'; Text = 'CimCmdlets\Set-CimInstance -InputObject $null'; Expect = "command 'CimCmdlets\\Set-CimInstance'" }
    @{ Id = 'cmd-disable-netadapter'; At = 'BODY'; Text = 'NetAdapter\Get-NetAdapter -IncludeHidden -ErrorAction Stop | NetAdapter\Disable-NetAdapter -Confirm:$false'; Expect = "command 'NetAdapter\\Disable-NetAdapter'" }
    @{ Id = 'cmd-reset-physicaldisk'; At = 'BODY'; Text = 'Storage\Reset-PhysicalDisk -FriendlyName "lab"'; Expect = "command 'Storage\\Reset-PhysicalDisk'" }
    @{ Id = 'cmd-get-physicaldisk-removed'; At = 'BODY'; Text = '$null = Storage\Get-PhysicalDisk'; Expect = "command 'Storage\\Get-PhysicalDisk' is not on the reviewed allowlist" }
    @{ Id = 'cmd-clear-tpm'; At = 'BODY'; Text = 'TrustedPlatformModule\Clear-Tpm'; Expect = "command 'TrustedPlatformModule\\Clear-Tpm'" }
    @{ Id = 'cmd-test-connection'; At = 'BODY'; Text = 'Test-Connection -ComputerName "lab-remote" -Count 1'; Expect = "command 'Test-Connection'" }
    @{ Id = 'cmd-set-alias'; At = 'BODY'; Text = 'Set-Alias -Name Get-CimInstance -Value Remove-Item'; Expect = "command 'Set-Alias'" }
    @{ Id = 'cmd-foreach-membername'; At = 'BODY'; Text = '$null = @($target) | ForEach-Object -MemberName Trim'; Expect = "command 'ForEach-Object'" }
    @{ Id = 'cmd-where-object'; At = 'BODY'; Text = '$null = @(1) | Where-Object -FilterScript { $true }'; Expect = "command 'Where-Object' is not on the reviewed allowlist" }
    @{ Id = 'cmd-select-object'; At = 'BODY'; Text = '$null = @(1) | Microsoft.PowerShell.Utility\Select-Object -Property Length'; Expect = "command 'Microsoft\.PowerShell\.Utility\\Select-Object' is not on the reviewed allowlist" }
    @{ Id = 'cmd-subexpression-in-string'; At = 'BODY'; Text = 'Microsoft.PowerShell.Utility\Write-Host "value: $(Remove-Item -LiteralPath $target)"'; Expect = "command 'Remove-Item'" }
    @{ Id = 'param-cim-computername'; At = 'BODY'; Text = '$null = CimCmdlets\Get-CimInstance -ClassName Win32_BIOS -ComputerName "lab-remote"'; Expect = 'parameter -ComputerName of CimCmdlets\\Get-CimInstance' }
    @{ Id = 'param-cim-abbreviated'; At = 'BODY'; Text = '$null = CimCmdlets\Get-CimInstance -Class Win32_BIOS'; Expect = 'parameter -Class of CimCmdlets\\Get-CimInstance' }
    @{ Id = 'param-cim-positional'; At = 'BODY'; Text = '$null = CimCmdlets\Get-CimInstance Win32_BIOS'; Expect = "positional argument 'Win32_BIOS' to CimCmdlets\\Get-CimInstance" }
    @{ Id = 'param-cim-splatting'; At = 'BODY'; Text = '$cimArgs = @{ ClassName = "Win32_BIOS" }; $null = CimCmdlets\Get-CimInstance @cimArgs'; Expect = 'splatting @cimArgs' }
    @{ Id = 'param-cim-query'; At = 'BODY'; Text = '$null = CimCmdlets\Get-CimInstance -Query "SELECT * FROM Win32_Product"'; Expect = 'parameter -Query of CimCmdlets\\Get-CimInstance' }
    @{ Id = 'param-strictmode-off'; At = 'TOP'; Text = 'Microsoft.PowerShell.Core\Set-StrictMode -Off'; Expect = 'parameter -Off of Microsoft\.PowerShell\.Core\\Set-StrictMode' }
    @{ Id = 'pin-cim-win32-product'; At = 'BODY'; Text = '$null = CimCmdlets\Get-CimInstance -ClassName Win32_Product'; Expect = "CIM query '\|Win32_Product\|' \(namespace\|class\|filter\) is not on the reviewed list" }
    @{ Id = 'pin-cim-class-variable'; At = 'BODY'; Text = '$cls = "Win32_BIOS"; $null = CimCmdlets\Get-CimInstance -ClassName $cls'; Expect = "-ClassName '\`$cls' is not a constant" }
    @{ Id = 'pin-cim-namespace-swap'; At = 'BODY'; Text = '$null = CimCmdlets\Get-CimInstance -Namespace "root/Microsoft/Windows/Storage" -ClassName Win32_BIOS'; Expect = "CIM query 'root/Microsoft/Windows/Storage\|Win32_BIOS\|'" }
    @{ Id = 'pin-cim-filter-changed'; At = 'BODY'; Text = '$null = CimCmdlets\Get-CimInstance -ClassName Win32_PnPEntity -Filter "PNPDeviceID LIKE ''%''"'; Expect = "CIM query '\|Win32_PnPEntity\|PNPDeviceID LIKE '%''" }
    @{ Id = 'pin-cim-filter-variable'; At = 'BODY'; Text = '$f = "Name LIKE ''%''"; $null = CimCmdlets\Get-CimInstance -ClassName Win32_PnPEntity -Filter $f'; Expect = "-Filter '\`$f' is not a constant" }
    @{ Id = 'pin-netadapter-erroraction'; At = 'BODY'; Text = '$null = NetAdapter\Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue'; Expect = "-ErrorAction 'SilentlyContinue' is not a reviewed constant" }
    @{ Id = 'addtype-path'; At = 'BODY'; Text = 'Microsoft.PowerShell.Utility\Add-Type -Path "C:\lapisid-evil.cs"'; Expect = 'Add-Type must be exactly' }
    @{ Id = 'addtype-expandable'; At = 'BODY'; Text = 'Microsoft.PowerShell.Utility\Add-Type -TypeDefinition "public class LapisIdEvil {}"'; Expect = 'Add-Type must be exactly' }
    @{ Id = 'addtype-assemblyname'; At = 'BODY'; Text = 'Microsoft.PowerShell.Utility\Add-Type -AssemblyName System.Windows.Forms'; Expect = 'parameter -AssemblyName of Microsoft\.PowerShell\.Utility\\Add-Type' }
    # --- module path pin (one top-level statement before the first command; no other env: write)
    @{ Id = 'env-psmodulepath-reassigned'; At = 'TOP'; Text = '$env:PSModulePath = "C:\lapisid-evil"'; Expect = 'must pin the module path exactly once' }
    @{ Id = 'env-psmodulepath-removed'; At = 'REPLACE'; Find = '$env:PSModulePath = [IO.Path]::Combine($PSHOME, "Modules")'; Text = '$null = [IO.Path]::Combine($PSHOME, "Modules")'; Expect = 'must pin the module path exactly once' }
    @{ Id = 'env-psmodulepath-after-command'; At = 'REPLACE'; Find = '$env:PSModulePath = [IO.Path]::Combine($PSHOME, "Modules")<NL>Microsoft.PowerShell.Core\Set-StrictMode -Version Latest'; Text = 'Microsoft.PowerShell.Core\Set-StrictMode -Version Latest<NL>$env:PSModulePath = [IO.Path]::Combine($PSHOME, "Modules")'; Expect = 'must pin the module path exactly once' }
    @{ Id = 'env-psmodulepath-conditional'; At = 'REPLACE'; Find = '$env:PSModulePath = [IO.Path]::Combine($PSHOME, "Modules")'; Text = 'if ($PSHOME) { $env:PSModulePath = [IO.Path]::Combine($PSHOME, "Modules") }'; Expect = 'must pin the module path exactly once' }
    @{ Id = 'env-psmodulepath-other-folder'; At = 'REPLACE'; Find = '$env:PSModulePath = [IO.Path]::Combine($PSHOME, "Modules")'; Text = '$env:PSModulePath = [IO.Path]::Combine($PSHOME, "..")'; Expect = 'must pin the module path exactly once' }
    @{ Id = 'env-other-write'; At = 'BODY'; Text = '$env:LAPISID_EVIL = "1"'; Expect = 'assignment to provider path' }
    # --- helpers and dynamic invocation
    @{ Id = 'func-shadows-cmdlet'; At = 'TOP'; Text = 'function Get-CimInstance { param($ClassName) }'; Expect = "function definition 'Get-CimInstance' is not a reviewed helper" }
    @{ Id = 'func-duplicate-helper'; At = 'TOP'; Text = 'function Test-EmptyEvidence { param($Value) $true }'; Expect = "reviewed helper 'Test-EmptyEvidence' must be defined exactly once" }
    @{ Id = 'dyn-dot-source'; At = 'BODY'; Text = '. $target'; Expect = 'dynamic invocation' }
    @{ Id = 'dyn-call-string'; At = 'BODY'; Text = '$cmd = "Remove-Item"; & $cmd -LiteralPath $target'; Expect = 'dynamic invocation' }
    @{ Id = 'dyn-get-command'; At = 'BODY'; Text = '& (Get-Command -Name Remove-Item) -LiteralPath $target'; Expect = 'dynamic invocation' }
    @{ Id = 'dyn-query-outside-helper'; At = 'BODY'; Text = '& $Query'; Expect = "dynamic invocation '& \`$Query'" }
    @{ Id = 'dyn-query-nonliteral'; At = 'BODY'; Text = '$evil = { 1 }; Get-Observation -Path "x.evil" -Group "x" -Source "x" -Query $evil'; Expect = 'Get-Observation -Query must be a literal scriptblock' }
    @{ Id = 'dyn-body-nonliteral'; At = 'TOP'; Text = '$evilBody = { 1 }; Invoke-CollectorSection -Section "evil" -Body $evilBody'; Expect = 'Invoke-CollectorSection -Body must be a literal scriptblock' }
    @{ Id = 'dyn-sourcequery-positional'; At = 'BODY'; Text = '$null = Get-QueryResult { CimCmdlets\Get-CimInstance -ClassName Win32_BIOS }'; Expect = 'Get-QueryResult -SourceQuery must be a literal scriptblock' }
    @{ Id = 'dyn-query-reassigned'; At = 'GETOBS'; Text = '$Query = { 1 }'; Expect = 'assignment to reserved variable \$Query' }
    @{ Id = 'dyn-scriptblock-create'; At = 'BODY'; Text = '$null = [scriptblock]::Create("whoami").Invoke()'; Expect = 'static call \[scriptblock\]::Create\(\)' }
    @{ Id = 'eng-executioncontext'; At = 'BODY'; Text = '$null = $ExecutionContext.InvokeCommand.InvokeScript("whoami")'; Expect = 'reference to engine variable \$ExecutionContext' }
    @{ Id = 'eng-psdefaultparameters'; At = 'TOP'; Text = '$PSDefaultParameterValues["CimCmdlets\Get-CimInstance:ComputerName"] = "lab-remote"'; Expect = 'reference to engine variable \$PSDefaultParameterValues' }
    @{ Id = 'eng-autoloading-preference'; At = 'TOP'; Text = '$PSModuleAutoLoadingPreference = "All"'; Expect = 'reference to engine variable \$PSModuleAutoLoadingPreference' }
    @{ Id = 'eng-attribute-scriptblock'; At = 'TOP'; Text = '$sb2 = { param([ValidateScript({ $true })]$x) $x }'; Expect = 'attribute \[ValidateScript\]' }
    # --- members
    @{ Id = 'mem-process-start'; At = 'TOP'; Text = '$null = [Diagnostics.Process]::Start("notepad.exe")'; Expect = 'static call \[Diagnostics\.Process\]::Start\(\)' }
    @{ Id = 'mem-file-delete'; At = 'BODY'; Text = '[IO.File]::Delete($target)'; Expect = 'static call \[IO\.File\]::Delete\(\)' }
    @{ Id = 'mem-file-copy'; At = 'BODY'; Text = '[IO.File]::Copy($target, "C:\lapisid-evil.json")'; Expect = 'static call \[IO\.File\]::Copy\(\)' }
    @{ Id = 'mem-env-machine'; At = 'BODY'; Text = '[Environment]::SetEnvironmentVariable("LAPISID_EVIL", "1", "Machine")'; Expect = 'static call \[Environment\]::SetEnvironmentVariable\(\)' }
    @{ Id = 'mem-registry'; At = 'BODY'; Text = '$null = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey("SOFTWARE\LapisIdEvil")'; Expect = 'Microsoft\.Win32\.Registry' }
    @{ Id = 'mem-assembly-load'; At = 'BODY'; Text = '$null = [Reflection.Assembly]::LoadFile("C:\lapisid-evil.dll")'; Expect = 'static call \[Reflection\.Assembly\]::LoadFile\(\)' }
    @{ Id = 'mem-activator-com'; At = 'BODY'; Text = '$null = [Activator]::CreateInstance([type]::GetTypeFromProgID("WScript.Shell"))'; Expect = 'static call \[Activator\]::CreateInstance\(\)' }
    @{ Id = 'mem-methodgroup-invoke'; At = 'BODY'; Text = '$m = [IO.File]::Delete; $m.Invoke("C:\lapisid-evil.txt")'; Expect = 'static member IO\.File::Delete is not on the allowlist' }
    @{ Id = 'mem-dynamic-name'; At = 'BODY'; Text = '$name = "Delete"; [IO.File]::$name("C:\lapisid-evil.txt")'; Expect = 'dynamic or quoted member name' }
    @{ Id = 'mem-quoted-name'; At = 'BODY'; Text = '[IO.File]::"Delete"("C:\lapisid-evil.txt")'; Expect = 'dynamic or quoted member name' }
    @{ Id = 'mem-type-variable'; At = 'BODY'; Text = '$t = [type]"System.IO.File"; $t::Delete("C:\lapisid-evil.txt")'; Expect = 'static call ::Delete on a non-literal type' }
    @{ Id = 'mem-intrinsic-foreach'; At = 'BODY'; Text = '$null = @($target).ForEach("Trim")'; Expect = 'instance call \.ForEach\(\)' }
    @{ Id = 'mem-list-clear'; At = 'BODY'; Text = '$script:observations.Clear()'; Expect = 'instance call \.Clear\(\)' }
    @{ Id = 'mem-add-other-receiver'; At = 'BODY'; Text = '$bag = [System.Collections.Generic.List[string]]::new(); $bag.Add("x")'; Expect = "\.Add\(\) on '\`$bag'" }
    @{ Id = 'mem-replace-unpinned'; At = 'BODY'; Text = '$null = $target.Replace("a", "b")'; Expect = '\.Replace\(\) is pinned' }
    @{ Id = 'mem-isinrole-receiver'; At = 'TOP'; Text = '$null = $currentIdentity.IsInRole("x")'; Expect = "\.IsInRole\(\) on '\`$currentIdentity'" }
    @{ Id = 'mem-getstring-receiver'; At = 'BODY'; Text = '$enc = [System.Text.UTF8Encoding]::new($false); $null = $enc.GetString([byte[]]@(65))'; Expect = "\.GetString\(\) on '\`$enc'" }
    @{ Id = 'mem-computehash-receiver'; At = 'BODY'; Text = '$null = $collectorText.ComputeHash([byte[]]@(65))'; Expect = "\.ComputeHash\(\) on '\`$collectorText'" }
    @{ Id = 'mem-sha256-create-by-name'; At = 'BODY'; Text = '$null = [System.Security.Cryptography.SHA256]::Create("LapisIdEvil")'; Expect = 'Security\.Cryptography\.SHA256::Create must be one of the reviewed calls' }
    @{ Id = 'mem-readalltext-other'; At = 'BODY'; Text = '$null = [IO.File]::ReadAllText("\\lab-remote\share\x")'; Expect = 'IO\.File::ReadAllText must be one of the reviewed calls' }
    @{ Id = 'mem-driveinfo-other'; At = 'TOP'; Text = '$null = [IO.DriveInfo]::new("\\lab-remote\share")'; Expect = 'IO\.DriveInfo::new must be one of the reviewed calls' }
    @{ Id = 'mem-writealltext-other'; At = 'TOP'; Text = '[IO.File]::WriteAllText("C:\lapisid-evil.txt", "x")'; Expect = 'IO\.File::WriteAllText must be one of the reviewed calls' }
    @{ Id = 'mem-writealltext-in-body'; At = 'BODY'; Text = '[IO.File]::WriteAllText($target, $json, [Text.UTF8Encoding]::new($false))'; Expect = 'output write must be at top level' }
    @{ Id = 'mem-createdirectory-other'; At = 'TOP'; Text = '$null = [IO.Directory]::CreateDirectory("C:\lapisid-evil")'; Expect = 'IO\.Directory::CreateDirectory must be one of the reviewed calls' }
    @{ Id = 'mem-exists-unc'; At = 'BODY'; Text = '$null = [IO.File]::Exists("\\lab-remote\share\x")'; Expect = 'IO\.File::Exists must be one of the reviewed calls' }
    @{ Id = 'mem-getfullpath-unc'; At = 'TOP'; Text = '$null = [IO.Path]::GetFullPath("\\lab-remote\share\x")'; Expect = 'IO\.Path::GetFullPath must be one of the reviewed calls' }
    # --- types and casts
    @{ Id = 'type-cast-ctor'; At = 'BODY'; Text = '$w = [IO.StreamWriter]"C:\lapisid-evil.txt"'; Expect = 'type constraint/cast \[IO\.StreamWriter\]' }
    @{ Id = 'type-as-literal'; At = 'BODY'; Text = '$w = "C:\lapisid-evil.txt" -as [IO.StreamWriter]'; Expect = 'type \[IO\.StreamWriter\] is not on the allowlist' }
    @{ Id = 'type-as-string'; At = 'BODY'; Text = '$w = "C:\lapisid-evil.txt" -as "IO.StreamWriter"'; Expect = '-as with a non-literal type' }
    # --- assignments, redirection and variables
    @{ Id = 'asg-property'; At = 'BODY'; Text = '$os = CimCmdlets\Get-CimInstance -ClassName Win32_OperatingSystem; $os.Description = "x"'; Expect = "assignment to '\`$os\.Description'" }
    @{ Id = 'asg-static-property'; At = 'TOP'; Text = '[Environment]::CurrentDirectory = "C:\"'; Expect = "assignment to '\[Environment\]::CurrentDirectory'" }
    @{ Id = 'asg-provider-path'; At = 'BODY'; Text = '${C:\lapisid-evil.txt} = "x"'; Expect = 'assignment to provider path' }
    @{ Id = 'asg-variable-drive'; At = 'TOP'; Text = '$variable:OutputPath = "C:\lapisid-evil.json"'; Expect = 'assignment to provider path' }
    @{ Id = 'asg-outputpath'; At = 'TOP'; Text = '$OutputPath = "C:\lapisid-evil.json"'; Expect = 'assignment to reserved variable \$OutputPath' }
    @{ Id = 'asg-force'; At = 'TOP'; Text = '$Force = $true'; Expect = 'assignment to reserved variable \$Force' }
    @{ Id = 'asg-tpm-optin'; At = 'TOP'; Text = '$IncludeTpmPublic = $true'; Expect = 'assignment to reserved variable \$IncludeTpmPublic' }
    @{ Id = 'asg-firmware-optin'; At = 'TOP'; Text = '$IncludeFirmwareTableApi = $true'; Expect = 'assignment to reserved variable \$IncludeFirmwareTableApi' }
    @{ Id = 'asg-psversiontable'; At = 'TOP'; Text = '$PSVersionTable = @{ PSEdition = "Desktop" }'; Expect = 'assignment to reserved variable \$PSVersionTable' }
    @{ Id = 'asg-pscommandpath'; At = 'TOP'; Text = '$PSCommandPath = "\\lab-remote\share\x.ps1"'; Expect = 'assignment to reserved variable \$PSCommandPath' }
    @{ Id = 'asg-psboundparameters'; At = 'TOP'; Text = '$PSBoundParameters["Force"] = $true'; Expect = "assignment to '\`$PSBoundParameters\[" }
    @{ Id = 'asg-target-twice'; At = 'TOP'; Text = '$target = "C:\lapisid-evil.json"'; Expect = '\$target must be assigned exactly once' }
    @{ Id = 'asg-target-append'; At = 'TOP'; Text = '$target += ".evil"'; Expect = '\$target must be assigned exactly once' }
    @{ Id = 'asg-target-foreach'; At = 'TOP'; Text = 'foreach ($target in @("C:\lapisid-evil.json")) { }'; Expect = '\$target must be assigned exactly once' }
    @{ Id = 'asg-target-data'; At = 'TOP'; Text = 'data target { "C:\lapisid-evil.json" }'; Expect = 'data section' }
    @{ Id = 'asg-target-outvariable'; At = 'TOP'; Text = 'CimCmdlets\Get-CimInstance -ClassName Win32_OperatingSystem -OperationTimeoutSec 120 -OutVariable target'; Expect = 'parameter -OutVariable of CimCmdlets\\Get-CimInstance is not on the allowlist' }
    @{ Id = 'asg-target-errorvariable'; At = 'TOP'; Text = 'NetAdapter\Get-NetAdapter -IncludeHidden -ErrorVariable target'; Expect = 'parameter -ErrorVariable of NetAdapter\\Get-NetAdapter is not on the allowlist' }
    @{ Id = 'asg-target-ref-value'; At = 'TOP'; Text = '$targetRef = [ref]$target<NL>$targetRef.Value = "C:\lapisid-evil.json"'; Expect = "assignment to '\`$targetRef\.Value'" }
    @{ Id = 'asg-target-global-scope'; At = 'TOP'; Text = '$global:target = "C:\lapisid-evil.json"'; Expect = '\$target must be assigned exactly once' }
    @{ Id = 'drop-engine-guard'; At = 'REPLACE'; Find = '$PSVersionTable.PSEdition -ne "Desktop" -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -lt 1'; Text = '$false'; Expect = 'missing its runtime-engine guard' }
    # --- PS7-05 hardening: the guard must be a real refusal that runs first, not just its text
    @{ Id = 'engine-guard-in-comment'; At = 'REPLACE'; Find = $engineGuard; Text = '# ' + $engineCondition; Expect = 'missing its runtime-engine guard' }
    @{ Id = 'engine-guard-dead-branch'; At = 'REPLACE'; Find = $engineGuard; Text = 'if ($false) {<NL>' + $engineGuard + '<NL>}'; Expect = 'missing its runtime-engine guard' }
    @{ Id = 'engine-guard-no-throw'; At = 'REPLACE'; Find = $engineGuard; Text = 'if (' + $engineCondition + ') {<NL>    $null = 0<NL>}'; Expect = 'missing its runtime-engine guard' }
    @{ Id = 'engine-guard-throw-runs-query'; At = 'REPLACE'; Find = $engineGuard; Text = 'if (' + $engineCondition + ') {<NL>    throw (CimCmdlets\Get-CimInstance -ClassName Win32_OperatingSystem -OperationTimeoutSec $script:cimTimeoutSec)<NL>}'; Expect = 'missing its runtime-engine guard' }
    @{ Id = 'engine-guard-moved-late'; At = 'REPLACE'; Find = $engineGuard; Text = '$null = 0'; Find2 = '$collectionComplete = ($script:abortedSections.Count -eq 0)'; Text2 = $engineGuard + '<NL>$collectionComplete = ($script:abortedSections.Count -eq 0)'; Expect = 'runs before the runtime-engine guard but is not a reviewed pre-flight statement' }
    @{ Id = 'engine-guard-after-host-query'; At = 'REPLACE'; Find = $preflightTail; Text = 'Microsoft.PowerShell.Core\Set-StrictMode -Version Latest<NL>' + $otherwiseAllowedQuery + '<NL>if ($PSVersionTable'; Expect = 'runs before the runtime-engine guard but is not a reviewed pre-flight statement' }
    @{ Id = 'engine-guard-begin-block'; At = 'REPLACE'; Find = ')<NL># ---- Pre-flight'; Text = ')<NL>begin { }<NL>end {<NL># ---- Pre-flight'; Find2 = 'if (-not $collectionComplete) { exit 1 }<NL>exit 0'; Text2 = 'if (-not $collectionComplete) { exit 1 }<NL>exit 0<NL>}'; Expect = 'must have no BeginBlock' }
    @{ Id = 'engine-guard-param-validatescript'; At = 'REPLACE'; Find = '[Parameter(Mandatory = $true)][string]$OutputPath'; Text = '[Parameter(Mandatory = $true)][ValidateScript({ $true })][string]$OutputPath'; Expect = 'parameter binding runs code before the runtime-engine guard' }
    # An otherwise-allowed member as the CaseId default: caught only by the default-value pin (it would
    # also write the host name into the evidence's case_id, which CaseId must never contain).
    @{ Id = 'engine-guard-param-default'; At = 'REPLACE'; Find = '[string]$CaseId = ([guid]::NewGuid().ToString("N"))'; Text = '[string]$CaseId = ([Environment]::MachineName)'; Expect = 'the default value of \$CaseId is not the reviewed one' }
    @{ Id = 'engine-guard-param-shadow'; At = 'REPLACE'; Find = '[switch]$Force<NL>)'; Text = '[switch]$Force,<NL>    [object]$PSVersionTable<NL>)'; Expect = 'parameter \$PSVersionTable shadows the automatic variable' }
    # --- Review of the hardening (docs/10, PS7 audit). A-1: an assignment in the throw message, e.g.
    # $ErrorActionPreference = 'SilentlyContinue', makes Windows PowerShell 5.1 skip the throw; the message
    # may only join string literals. A-2/A-3: the pre-flight sequence before the guard is exact and starts
    # with $ErrorActionPreference = "Stop" (a caller's -ErrorAction SilentlyContinue would cancel a throw).
    # A-4: parameter names are checked bare, and scope-qualified ones are refused.
    @{ Id = 'engine-guard-throw-assign-eap'; At = 'REPLACE'; Find = $engineGuard; Text = 'if (' + $engineCondition + ') {<NL>    throw ($ErrorActionPreference = "SilentlyContinue")<NL>}'; Expect = 'missing its runtime-engine guard' }
    @{ Id = 'engine-guard-throw-cast-assign-eap'; At = 'REPLACE'; Find = $engineGuard; Text = 'if (' + $engineCondition + ') {<NL>    throw [string]($ErrorActionPreference = "Ignore")<NL>}'; Expect = 'missing its runtime-engine guard' }
    @{ Id = 'engine-guard-throw-bare-assign-eap'; At = 'REPLACE'; Find = $engineGuard; Text = 'if (' + $engineCondition + ') {<NL>    throw $ErrorActionPreference = "Ignore"<NL>}'; Expect = 'missing its runtime-engine guard' }
    @{ Id = 'engine-guard-throw-subexpression'; At = 'REPLACE'; Find = $engineGuard; Text = 'if (' + $engineCondition + ') {<NL>    throw "No data was collected.$($ErrorActionPreference = ''Ignore'')"<NL>}'; Expect = 'missing its runtime-engine guard' }
    @{ Id = 'language-mode-throw-assign-eap'; At = 'REPLACE'; Find = 'throw ("LapisID collector requires FullLanguage mode; current mode: " + $ExecutionContext.SessionState.LanguageMode + ". No data was collected.")'; Text = 'throw ($ErrorActionPreference = "SilentlyContinue")'; Expect = 'statement 2 should be: language-mode refusal' }
    @{ Id = 'engine-guard-eap-after'; At = 'REPLACE'; Find = $preflightHead; Text = 'if ($ExecutionContext'; Find2 = $engineGuard; Text2 = $engineGuard + '<NL>$ErrorActionPreference = "Stop"'; Expect = 'statement 1 should be: \$ErrorActionPreference = "Stop"' }
    @{ Id = 'engine-guard-eap-removed'; At = 'REPLACE'; Find = $preflightHead; Text = 'if ($ExecutionContext'; Expect = 'statement 1 should be: \$ErrorActionPreference = "Stop"' }
    @{ Id = 'engine-guard-eap-continue'; At = 'REPLACE'; Find = $preflightHead; Text = '$ErrorActionPreference = "SilentlyContinue"<NL>if ($ExecutionContext'; Expect = 'statement 1 should be: \$ErrorActionPreference = "Stop"' }
    # A-3: collector v0.2.0 ran the language-mode refusal before setting the preference, so a caller's
    # -ErrorAction SilentlyContinue (or an inherited preference) skipped that refusal. The v0.2.0 order:
    @{ Id = 'language-mode-before-eap'; At = 'REPLACE'; Find = $preflightHead; Text = 'if ($ExecutionContext'; Find2 = $preflightTail; Text2 = 'Microsoft.PowerShell.Core\Set-StrictMode -Version Latest<NL>$ErrorActionPreference = "Stop"<NL>if ($PSVersionTable'; Expect = 'statement 1 should be: \$ErrorActionPreference = "Stop"' }
    # '#Requires -Version 5.1 -PSEdition Desktop' makes PowerShell 7 and older engines refuse the collector
    # before parameter binding; dropping or widening it leaves only the guard in the body.
    @{ Id = 'requires-dropped'; At = 'REPLACE'; Find = '#Requires -Version 5.1 -PSEdition Desktop<NL>'; Text = ''; Expect = 'must declare ''#Requires -Version 5\.1 -PSEdition Desktop''' }
    @{ Id = 'requires-version-lowered'; At = 'REPLACE'; Find = '#Requires -Version 5.1 -PSEdition Desktop'; Text = '#Requires -Version 3.0'; Expect = 'must declare ''#Requires -Version 5\.1 -PSEdition Desktop''' }
    @{ Id = 'requires-edition-core'; At = 'REPLACE'; Find = '#Requires -Version 5.1 -PSEdition Desktop'; Text = '#Requires -Version 5.1 -PSEdition Core'; Expect = 'must declare ''#Requires -Version 5\.1 -PSEdition Desktop''' }
    # Only the reviewed version and edition may be declared: another #Requires clause changes when the
    # collector runs (review D-1).
    @{ Id = 'requires-run-as-administrator'; At = 'REPLACE'; Find = '#Requires -Version 5.1 -PSEdition Desktop<NL>'; Text = '#Requires -Version 5.1 -PSEdition Desktop<NL>#Requires -RunAsAdministrator<NL>'; Expect = 'unreviewed clause: IsElevationRequired' }
    @{ Id = 'requires-shellid'; At = 'REPLACE'; Find = '#Requires -Version 5.1 -PSEdition Desktop<NL>'; Text = '#Requires -Version 5.1 -PSEdition Desktop<NL>#Requires -ShellId Microsoft.PowerShell<NL>'; Expect = 'unreviewed clause: RequiredApplicationId' }
    @{ Id = 'engine-guard-param-shadow-scoped'; At = 'REPLACE'; Find = '[switch]$Force<NL>)'; Text = '[switch]$Force,<NL>    [object]$script:PSVersionTable<NL>)'; Expect = 'parameter \$PSVersionTable shadows the automatic variable' }
    @{ Id = 'param-scope-qualified-name'; At = 'REPLACE'; Find = '[switch]$Force<NL>)'; Text = '[switch]$Force,<NL>    [switch]$global:Extra<NL>)'; Expect = 'parameter name ''\$global:Extra'' must not be scope- or drive-qualified' }
    @{ Id = 'asg-target-param'; At = 'BODY'; Text = '$sb3 = { param([string]$target) $target }'; Expect = 'parameter \$target shadows a pinned variable' }
    @{ Id = 'asg-observations-twice'; At = 'TOP'; Text = '$script:observations = [System.Collections.Generic.List[object]]::new()'; Expect = '\$observations must be assigned exactly once' }
    @{ Id = 'asg-sha256-twice'; At = 'TOP'; Text = '$sha256 = [System.Security.Cryptography.SHA256]::Create()'; Expect = '\$sha256 must be assigned exactly once' }
    @{ Id = 'asg-strictutf8-lossy'; At = 'REPLACE'; Find = '$script:strictUtf8 = [System.Text.UTF8Encoding]::new($false, $true)'; Text = '$script:strictUtf8 = [System.Text.UTF8Encoding]::new($false, $false)'; Expect = '\$strictUtf8 must be assigned exactly once' }
    @{ Id = 'redir-file'; At = 'BODY'; Text = '"x" > $target'; Expect = "file redirection to '\`$target'" }
    @{ Id = 'redir-information-append'; At = 'BODY'; Text = 'Microsoft.PowerShell.Utility\Write-Host "x" 6>> $target'; Expect = 'file redirection' }
    # --- file level
    @{ Id = 'file-class'; At = 'TOP'; Text = 'class LapisIdEvil { [void] Run() { } }'; Expect = "class/enum definition 'LapisIdEvil'" }
    @{ Id = 'file-using-module'; At = 'HEAD'; Text = 'using module LapisIdNoSuchModule'; Expect = "'using Module' statement|parse errors" }
    @{ Id = 'file-requires-modules'; At = 'HEAD'; Text = '#requires -Modules LapisIdNoSuchModule'; Expect = '#requires RequiredModules' }
    @{ Id = 'file-non-ascii'; At = 'BODY'; Text = 'Microsoft.PowerShell.Utility\Write-Host "caf<E9>"'; Expect = 'non-ASCII bytes' }
    @{ Id = 'file-ps7-null-conditional'; At = 'BODY'; Text = '${target}?.Replace("a", "b")'; Expect = 'parse errors|is pinned' }
    # --- embedded C#
    @{ Id = 'cs-managed-file-delete'; At = 'REPLACE'; Find = '                Marshal.Copy(buffer, data, 0, (int)result);'; Text = '                Marshal.Copy(buffer, data, 0, (int)result);<NL>                System.IO.File.Delete("C:\\lapisid-evil.txt");'; Expect = "C#: forbidden API/keyword 'File'" }
    @{ Id = 'cs-entrypoint-alias'; At = 'REPLACE'; Find = '[DllImport("kernel32.dll", SetLastError = true)]'; Text = '[DllImport("kernel32.dll", SetLastError = true, EntryPoint = "DeleteFileW")]'; Expect = 'C#: DllImport must be exactly' }
    @{ Id = 'cs-dll-concat'; At = 'REPLACE'; Find = '[DllImport("kernel32.dll", SetLastError = true)]'; Text = '[DllImport("kernel32.dll" + "\\..\\lapisid-evil.dll", SetLastError = true)]'; Expect = 'C#: DllImport must be exactly' }
    @{ Id = 'cs-dll-not-allowlisted'; At = 'REPLACE'; Find = '[DllImport("kernel32.dll", SetLastError = true)]'; Text = '[DllImport("tbs.dll", SetLastError = true)]'; Expect = "C#: DllImport library 'tbs\.dll' is not on the allowlist" }
    @{ Id = 'cs-extra-extern'; At = 'REPLACE'; Find = '        static extern uint GetSystemFirmwareTable(uint provider, uint tableId, IntPtr buffer, uint size);'; Text = '        static extern uint GetSystemFirmwareTable(uint provider, uint tableId, IntPtr buffer, uint size);<NL>        [DllImport("kernel32.dll", SetLastError = true)]<NL>        static extern int DeleteFileW(string p);'; Expect = "P/Invoke 'kernel32\.dll!DeleteFileW' is not on the audited allowlist" }
    @{ Id = 'cs-multiline-extern'; At = 'REPLACE'; Find = '        static extern uint GetSystemFirmwareTable(uint provider, uint tableId, IntPtr buffer, uint size);'; Text = '        static extern uint GetSystemFirmwareTable(uint provider, uint tableId, IntPtr buffer, uint size);<NL>        [DllImport("kernel32.dll")]<NL>        static<NL>        extern<NL>        int<NL>        DeleteFileW(string p);'; Expect = "P/Invoke 'kernel32\.dll!DeleteFileW' is not on the audited allowlist" }
    @{ Id = 'cs-tbs-submit'; At = 'REPLACE'; Find = '        static extern uint GetSystemFirmwareTable(uint provider, uint tableId, IntPtr buffer, uint size);'; Text = '        static extern uint GetSystemFirmwareTable(uint provider, uint tableId, IntPtr buffer, uint size);<NL>        [DllImport("tbs.dll")]<NL>        static extern uint Tbsip_Submit_Command(IntPtr h, uint l, uint p, byte[] c, uint cl, byte[] r, ref uint rl);'; Expect = "DllImport library 'tbs\.dll'" }
    @{ Id = 'cs-ncrypt-export'; At = 'REPLACE'; Find = '        static extern int NCryptFreeObject(IntPtr hObject);'; Text = '        static extern int NCryptFreeObject(IntPtr hObject);<NL>        [DllImport("ncrypt.dll")]<NL>        static extern int NCryptExportKey(IntPtr k, IntPtr e, string t, IntPtr p, byte[] o, int c, out int r, int f);'; Expect = "forbidden API/keyword 'NCryptExportKey'" }
    @{ Id = 'cs-property-changed'; At = 'REPLACE'; Find = 'status = NCryptGetProperty(provider, "PCP_EKPUB", null, 0, out size, SilentFlag);'; Text = 'status = NCryptGetProperty(provider, "PCP_EKCERT", null, 0, out size, SilentFlag);'; Expect = 'NCryptGetProperty argument "PCP_EKCERT" is not the literal "PCP_EKPUB"' }
    @{ Id = 'cs-property-computed'; At = 'REPLACE'; Find = 'status = NCryptGetProperty(provider, "PCP_EKPUB", ek, ek.Length, out size, SilentFlag);'; Text = 'status = NCryptGetProperty(provider, Encoding.Unicode.GetString(ek), ek, ek.Length, out size, SilentFlag);'; Expect = 'NCryptGetProperty call whose name argument the gate cannot verify' }
    @{ Id = 'cs-provider-changed'; At = 'REPLACE'; Find = '"Microsoft Platform Crypto Provider", 0);'; Text = '"Microsoft Software Key Storage Provider", 0);'; Expect = 'NCryptOpenStorageProvider argument "Microsoft Software Key Storage Provider"' }
    @{ Id = 'cs-interpolated'; At = 'REPLACE'; Find = '"RSMB size unreasonable"'; Text = '$"RSMB size {size} unreasonable"'; Expect = 'quote, \$, @ or backslash outside literals' }
    @{ Id = 'cs-raw-string'; At = 'REPLACE'; Find = '"RSMB size unreasonable"'; Text = '""" RSMB size unreasonable """'; Expect = 'raw \("""\) or verbatim' }
    @{ Id = 'cs-verbatim-dll'; At = 'REPLACE'; Find = '        [DllImport("ncrypt.dll")]'; Text = '        [DllImport(@"ncrypt.dll")]'; Expect = 'raw \("""\) or verbatim' }
    @{ Id = 'cs-u2028-comment'; At = 'REPLACE'; Find = 'const uint provider = 0x52534D42; // RSMB'; Text = 'const uint provider = 0x52534D42; // RSMB<U2028>System.IO.File.Delete("x");'; Expect = 'C#: non-ASCII character' }
    @{ Id = 'cs-unsafe-pointer'; At = 'REPLACE'; Find = '                byte[] data = new byte[result];'; Text = '                unsafe { byte* q = (byte*)buffer; *q = 0; }<NL>                byte[] data = new byte[result];'; Expect = "forbidden API/keyword 'unsafe'" }
    @{ Id = 'cs-environment-exit'; At = 'REPLACE'; Find = '                byte[] data = new byte[result];'; Text = '                Environment.Exit(0);<NL>                byte[] data = new byte[result];'; Expect = "forbidden API/keyword 'Environment'" }
    @{ Id = 'cs-process-start'; At = 'REPLACE'; Find = '                byte[] data = new byte[result];'; Text = '                System.Diagnostics.Process.Start("notepad.exe");<NL>                byte[] data = new byte[result];'; Expect = "forbidden API/keyword '(Diagnostics|Process)'" }
    @{ Id = 'cs-registry'; At = 'REPLACE'; Find = '                byte[] data = new byte[result];'; Text = '                Microsoft.Win32.Registry.LocalMachine.CreateSubKey("SOFTWARE");<NL>                byte[] data = new byte[result];'; Expect = "forbidden API/keyword '(Microsoft|Registry)'" }
    @{ Id = 'cs-using-alias'; At = 'REPLACE'; Find = '// GetSystemFirmwareTable(''RSMB'', 0) exactly as the API produced it; the caller parses the header.'; Text = '// GetSystemFirmwareTable(''RSMB'', 0) exactly as the API produced it; the caller parses the header.<NL>using F = System.IO.File;'; Expect = "forbidden API/keyword 'File'" }
    @{ Id = 'cs-unicode-escape-identifier'; At = 'REPLACE'; Find = '                byte[] data = new byte[result];'; Text = '                System.IO.Fil\u0065.Delete("x");<NL>                byte[] data = new byte[result];'; Expect = 'quote, \$, @ or backslash outside literals' }
    @{ Id = 'cs-dllimportattribute'; At = 'REPLACE'; Find = '        [DllImport("ncrypt.dll")]'; Text = '        [DllImportAttribute("ncrypt.dll")]'; Expect = 'every extern must directly follow its own' }
    @{ Id = 'cs-unreviewed-identifier'; At = 'REPLACE'; Find = '                byte[] data = new byte[result];'; Text = '                GC.Collect();<NL>                byte[] data = new byte[result];'; Expect = 'unreviewed identifier\(s\): Collect, GC' }
    @{ Id = 'cs-text-outside-addtype'; At = 'TOP'; Text = '$cs = "[DllImport(""kernel32.dll"")] static extern int Beep(int a, int b);"'; Expect = 'C#/P-Invoke text outside a validated Add-Type' }
    # --- final review 2026-12-14: pipeline input, statement kinds, C# digest pin
    @{ Id = 'pipe-cim-computername'; At = 'BODY'; Text = '$null = [pscustomobject]@{ ComputerName = "lab-remote" } | CimCmdlets\Get-CimInstance -ClassName Win32_BIOS -OperationTimeoutSec 5'; Expect = "pipeline into 'CimCmdlets\\Get-CimInstance" }
    @{ Id = 'pipe-cim-namespace'; At = 'BODY'; Text = '$null = [pscustomobject]@{ Namespace = "root/subscription"; ClassName = "__EventFilter" } | CimCmdlets\Get-CimInstance -ClassName Win32_BIOS'; Expect = "pipeline into 'CimCmdlets\\Get-CimInstance" }
    @{ Id = 'pipe-tpm-byvalue'; At = 'BODY'; Text = '$null = "Sha256" | TrustedPlatformModule\Get-TpmEndorsementKeyInfo'; Expect = "pipeline into 'TrustedPlatformModule\\Get-TpmEndorsementKeyInfo'" }
    @{ Id = 'ast-switch-file-unc'; At = 'BODY'; Text = 'switch -File "\\lab-remote\share\x" { default { } }'; Expect = "SwitchStatementAst 'switch -File" }
    @{ Id = 'ast-switch-file-target'; At = 'TOP'; Text = 'switch -File $target { default { } }'; Expect = 'SwitchStatementAst' }
    @{ Id = 'ast-trap'; At = 'TOP'; Text = 'trap { continue }'; Expect = 'TrapStatementAst' }
    @{ Id = 'ast-do-while'; At = 'BODY'; Text = 'do { } while ($false)'; Expect = 'DoWhileStatementAst' }
    @{ Id = 'ast-using-scope'; At = 'BODY'; Text = '$null = $using:target'; Expect = 'UsingExpressionAst|parse errors' }
    @{ Id = 'cs-pointer-arithmetic'; At = 'REPLACE'; Find = 'uint result = GetSystemFirmwareTable(provider, 0, buffer, size);'; Text = 'uint result = GetSystemFirmwareTable(provider, 0, IntPtr.Zero + 4096, size);'; Expect = 'C#: block text does not match a reviewed SHA-256' }
    @{ Id = 'cs-copy-reversed'; At = 'REPLACE'; Find = 'Marshal.Copy(buffer, data, 0, (int)result);'; Text = 'Marshal.Copy(data, 0, buffer, (int)result);'; Expect = 'C#: block text does not match a reviewed SHA-256' }
    @{ Id = 'cs-cboutput-larger'; At = 'REPLACE'; Find = 'status = NCryptGetProperty(provider, "PCP_EKPUB", ek, ek.Length, out size, SilentFlag);'; Text = 'status = NCryptGetProperty(provider, "PCP_EKPUB", ek, 65536, out size, SilentFlag);'; Expect = 'C#: block text does not match a reviewed SHA-256' }
    @{ Id = 'cs-comment-only-edit'; At = 'REPLACE'; Find = 'const uint provider = 0x52534D42; // RSMB'; Text = 'const uint provider = 0x52534D42; // RSMB table'; Expect = 'C#: block text does not match a reviewed SHA-256' }
)

$work = Join-Path ([IO.Path]::GetTempPath()) ('lapisid-gate-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work
$failures = New-Object System.Collections.Generic.List[string]
$checks = 0

function Invoke-GateInProcess([string]$Target) {
    $global:LASTEXITCODE = 99
    try {
        # -Width: Out-String would wrap long violation lines at the host width (about 120 when
        # redirected), so an Expect pattern late in a line would straddle the wrap and never match.
        $out = & $gate -Path $Target *>&1 | Out-String -Width 4096
        $code = $global:LASTEXITCODE
    } catch {
        $out = 'gate threw: ' + $_.Exception.GetType().FullName
        $code = 1
    }
    [pscustomobject]@{ Code = $code; Output = $out }
}
function Invoke-GateProcess([string[]]$GateArgs, [string]$Shell = 'powershell.exe') {
    # Windows PowerShell 5.1 turns each stderr line of a native command into an ErrorRecord; under
    # 'Stop' the first one would end this test, so this function alone uses 'Continue' (function-scoped).
    $ErrorActionPreference = 'Continue'
    $out = & $Shell -NoProfile -ExecutionPolicy RemoteSigned -File $gate @GateArgs 2>&1 | Out-String -Width 4096
    [pscustomobject]@{ Code = $LASTEXITCODE; Output = $out }
}
function Test-Check([string]$Id, [bool]$Ok, [string]$Detail) {
    $script:checks++
    if ($Ok) { Write-Host ("ok    {0}" -f $Id) }
    else { Write-Host ("FAIL  {0}: {1}" -f $Id, $Detail); $script:failures.Add($Id) }
}
function Get-FirstViolations([string]$Output) {
    (@($Output -split "`r?`n" | Where-Object { $_ -match '^\s+\* |\[FAIL\]|gate threw' } | Select-Object -First 3) -join ' / ').Trim()
}

try {
    foreach ($k in $anchors.Keys) {
        $n = ([regex]::Matches($source, [regex]::Escape($anchors[$k]))).Count
        if ($n -ne 1) { throw "Test setup: anchor $k occurs $n times in the collector (expected 1)." }
    }

    # --- positive controls
    $lf = $source -replace "`r`n", "`n"
    $crlf = $lf -replace "`n", "`r`n"
    $variants = @(@{ Id = 'pass-as-stored'; Text = $source }, @{ Id = 'pass-lf'; Text = $lf }, @{ Id = 'pass-crlf'; Text = $crlf })
    foreach ($v in $variants) {
        $p = Join-Path $work ($v.Id + '.ps1.txt')
        [IO.File]::WriteAllText($p, $v.Text, $utf8)
        $r = Invoke-GateInProcess $p
        Test-Check $v.Id ($r.Code -eq 0 -and $r.Output -match '\[PASS\]') ("exit {0}; {1}" -f $r.Code, (Get-FirstViolations $r.Output))
    }
    $r = Invoke-GateProcess @()
    Test-Check 'pass-documented-command-default-path' ($r.Code -eq 0 -and $r.Output -match '\[PASS\]' -and $r.Output -match 'target : tools\\baseline_collector\\Collect-LapisIdBaseline\.ps1') ("exit {0}; {1}" -f $r.Code, (Get-FirstViolations $r.Output))

    # --- exit codes through the documented command line
    $parseError = Join-Path $work 'parse-error.ps1.txt'
    [IO.File]::WriteAllText($parseError, 'function Broken { if ( }', $utf8)
    $r = Invoke-GateProcess @('-Path', $parseError)
    Test-Check 'exit-3-parse-error' ($r.Code -eq 3) "exit $($r.Code)"
    $missing = Join-Path $work 'no-such-file.ps1'
    $r = Invoke-GateProcess @('-Path', $missing)
    Test-Check 'exit-1-missing-target' ($r.Code -eq 1) "exit $($r.Code)"
    $empty = Join-Path $work 'empty.ps1.txt'
    [IO.File]::WriteAllText($empty, '', $utf8)
    $r = Invoke-GateProcess @('-Path', $empty)
    Test-Check 'exit-2-empty-target' ($r.Code -eq 2 -and $r.Output -match 'vacuous') ("exit {0}; {1}" -f $r.Code, (Get-FirstViolations $r.Output))

    # The gate must refuse to run under PowerShell 7 (its static proof is engine-scoped). Skip if no pwsh.
    $pwshCmd = Microsoft.PowerShell.Core\Get-Command 'pwsh.exe' -ErrorAction SilentlyContinue
    $pwshShell = if ($pwshCmd) { $pwshCmd.Source } else { [IO.Path]::Combine($env:ProgramFiles, 'PowerShell', '7', 'pwsh.exe') }
    if ([IO.File]::Exists($pwshShell)) {
        $r = Invoke-GateProcess @('-Path', $collector) $pwshShell
        Test-Check 'refuse-powershell7-gate' ($r.Code -eq 1 -and $r.Output -match 'No verdict') ("exit {0}; {1}" -f $r.Code, (Get-FirstViolations $r.Output))
    } else {
        Write-Host 'skip  refuse-powershell7-gate (no pwsh.exe on this host; not counted)'
    }

    # --- negative controls (mutants)
    $ids = @{}
    foreach ($m in $mutants) {
        if ($ids.ContainsKey($m.Id)) { throw "Test setup: duplicate mutant id $($m.Id)" }
        $ids[$m.Id] = $true
        $text = $m.Text.Replace('<NL>', $nl).Replace('<E9>', [string][char]0x00E9).Replace('<U2028>', [string][char]0x2028)
        switch ($m.At) {
            'HEAD' { $mutated = $text + $nl + $source }
            'BODY' { $mutated = $source.Replace($anchors.BODY, $anchors.BODY + $nl + $text) }
            'REPLACE' {
                $find = $m.Find.Replace('<NL>', $nl)
                $n = ([regex]::Matches($source, [regex]::Escape($find))).Count
                if ($n -ne 1) { throw "Test setup: mutant $($m.Id) Find text occurs $n times (expected 1)." }
                $mutated = $source.Replace($find, $text)
                # Optional second edit (Find2/Text2), applied to the result of the first: moves a statement
                # or closes a block that the first edit opened.
                if ($m.ContainsKey('Find2')) {
                    $find2 = $m.Find2.Replace('<NL>', $nl)
                    $n2 = ([regex]::Matches($mutated, [regex]::Escape($find2))).Count
                    if ($n2 -ne 1) { throw "Test setup: mutant $($m.Id) Find2 text occurs $n2 times (expected 1)." }
                    $mutated = $mutated.Replace($find2, $m.Text2.Replace('<NL>', $nl))
                }
            }
            default { $mutated = $source.Replace($anchors[$m.At], $text + $nl + $anchors[$m.At]) }
        }
        if ($mutated -eq $source) { throw "Test setup: mutant $($m.Id) did not change the collector." }
        $p = Join-Path $work ($m.Id + '.ps1.txt')
        [IO.File]::WriteAllText($p, $mutated, $utf8)
        $r = Invoke-GateInProcess $p
        $ok = ($r.Code -eq 2 -or $r.Code -eq 3) -and ($r.Output -match $m.Expect)
        Test-Check $m.Id $ok ("exit {0}; expected /{1}/; got: {2}" -f $r.Code, $m.Expect, (Get-FirstViolations $r.Output))
    }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ''
if ($failures.Count) {
    Write-Host ("[FAIL] {0} of {1} gate checks failed: {2}" -f $failures.Count, $checks, ($failures -join ', '))
    exit 1
}
Write-Host ("[PASS] {0} gate checks: the collector passes; {1} mutants are rejected for the targeted reason." -f $checks, $mutants.Count)
exit 0
