<#
.SYNOPSIS
  Read-only, local, per-source Windows identity inventory for LapisID.
.DESCRIPTION
  Query-only collector for Windows PowerShell 5.1. It issues no CIM Set/Invoke mutator,
  installs no driver, writes no WMI property, registry value, TPM state, disk or network
  setting and submits no IOCTL. A default run writes only the -OutputPath evidence file
  and, when missing, its folder. The two Add-Type switches below also make the C#
  compiler write and delete temporary files under %TEMP% (the reviewed C# source and its
  compiled assembly; no host data).

  Sources: CIM/WMI classes read with Get-CimInstance, Get-NetAdapter -IncludeHidden and,
  only on request, Get-TpmEndorsementKeyInfo. The raw SMBIOS table comes from
  root/wmi MSSmBios_RawSMBiosTables and is parsed in PowerShell, so a default run compiles
  no code. Embedded C# (Add-Type) is used only by two opt-in switches:
  -IncludeFirmwareTableApi calls kernel32!GetSystemFirmwareTable('RSMB') to cross-check
  the WMI table, and -IncludeTpmPublic calls ncrypt!NCryptOpenStorageProvider /
  NCryptGetProperty(PCP_EKPUB) / NCryptFreeObject. The collector builds no TPM command
  bytes; the Windows Platform Crypto Provider may itself send read-only TPM commands
  through TBS to answer PCP_EKPUB. No private key is read or exported.

  Hardening: before any command runs, PSModulePath is pinned to the Windows PowerShell
  system module folder ($PSHOME\Modules) for this process, and every command is
  module-qualified, so a module or function planted elsewhere cannot replace a reviewed
  command. Run every collection in a fresh powershell.exe process (the documented
  command); inside an existing session the pinned module path would remain in effect.

  Every observation path is recorded exactly once with an explicit status (observed /
  unavailable / unsupported / error / absent). A failing source becomes an 'error' row.
  An unexpected failure aborts only its section: the collector records
  collector.aborted.<section>, sets collection_complete=false and exits with code 1, but
  still writes the evidence file.

  Output is sensitive host-private evidence. Write it under .\lab-output\ (git-ignored),
  never commit it and never open it in an AI assistant or AI-enabled editor. Share only
  the status lines printed at the end, or 'python tools\lapisid_diff.py summary <file>'.
.PARAMETER OutputPath
  Evidence file to create, resolved against the PowerShell location. It must be a file
  on a local drive (UNC paths and network drives are refused); inside the LapisID
  repository it must be under lab-output\. An existing file is never replaced unless
  -Force is given.
.PARAMETER CaseId
  Identifier written to the evidence (default: a random GUID). Never use a host name or
  serial number.
.PARAMETER IncludeFirmwareTableApi
  Also read the SMBIOS table through kernel32!GetSystemFirmwareTable('RSMB') (embedded C#)
  and record whether it is byte-identical to the WMI table.
.PARAMETER IncludeTpmPublic
  Also read the TPM EK public key (PCP_EKPUB, public part only; embedded C#).
.PARAMETER IncludeTpmCertificateMetadata
  Also read EK certificate metadata with Get-TpmEndorsementKeyInfo (needs an elevated
  session; without elevation the row is recorded as 'error').
.PARAMETER Force
  Replace an existing evidence file.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy RemoteSigned -File tools\baseline_collector\Collect-LapisIdBaseline.ps1 -OutputPath .\lab-output\baseline.json
#>
# PowerShell 7 and engines older than 5.1 refuse the script here, before parameter binding; the
# runtime-engine guard in the pre-flight below is the second layer.
#Requires -Version 5.1 -PSEdition Desktop
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [string]$CaseId = ([guid]::NewGuid().ToString("N")),
    [switch]$IncludeFirmwareTableApi,
    [switch]$IncludeTpmPublic,
    [switch]$IncludeTpmCertificateMetadata,
    [switch]$Force
)
# ---- Pre-flight. $ErrorActionPreference comes first: Windows PowerShell 5.1 skips a script-level
# throw when the preference is SilentlyContinue or Ignore (a caller's -ErrorAction, or a preference
# inherited by a script started with '&'), and every refusal below must stop the script. The
# language-mode check needs no command, so it comes next; then the module path is pinned before the
# first command (all commands below are module-qualified).
$ErrorActionPreference = "Stop"
if ($ExecutionContext.SessionState.LanguageMode -ne "FullLanguage") {
    throw ("LapisID collector requires FullLanguage mode; current mode: " + $ExecutionContext.SessionState.LanguageMode + ". No data was collected.")
}
$env:PSModulePath = [IO.Path]::Combine($PSHOME, "Modules")
Microsoft.PowerShell.Core\Set-StrictMode -Version Latest
if ($PSVersionTable.PSEdition -ne "Desktop" -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -lt 1) {
    throw "This collector runs on Windows PowerShell 5.1 (powershell.exe) only; PowerShell 7 was audited and is deliberately rejected (docs/10). No data was collected."
}
if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne [System.Runtime.InteropServices.Architecture]::X64) {
    throw "LapisID targets Windows x64; this operating system is not x64. No data was collected."
}
if (-not [Environment]::Is64BitProcess) {
    throw "This is a 32-bit PowerShell process; run the 64-bit powershell.exe (System32, not SysWOW64). No data was collected."
}
if ([string]::IsNullOrWhiteSpace($CaseId)) {
    throw "CaseId must not be empty. No data was collected."
}
if ([string]::IsNullOrEmpty($PSScriptRoot) -or [string]::IsNullOrEmpty($PSCommandPath)) {
    throw "Run the collector as a script file (powershell -File ...); its location is needed for the repository output guard and the source digest. No data was collected."
}

# ---- Output path: resolved against the PowerShell location and checked before any query runs.
$outProvider = $null
$outDrive = $null
$resolvedOutput = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath, [ref]$outProvider, [ref]$outDrive)
if ($outProvider.Name -ne "FileSystem") {
    throw ("OutputPath must be a file system path (provider: " + $outProvider.Name + "). No data was collected.")
}
$target = [IO.Path]::GetFullPath($resolvedOutput)
# The evidence must not leave this host: no UNC/device paths and no mapped network drives. Checked
# first, before any file system call that could open a connection to a share.
if ($target.StartsWith("\\") -or [IO.DriveInfo]::new([IO.Path]::GetPathRoot($target)).DriveType -eq [IO.DriveType]::Network) {
    throw "OutputPath must be on a local drive (UNC paths and network drives are refused): $OutputPath. No data was collected."
}
if ($target.EndsWith("\") -or $target.EndsWith("/") -or [IO.Directory]::Exists($target)) {
    throw "OutputPath must name a file, not a folder: $OutputPath. No data was collected."
}
# Best-effort guard (not a security boundary): inside the LapisID repository, host-private
# evidence may only be written under lab-output\, which .gitignore excludes.
$repoRoot = [IO.Path]::GetFullPath([IO.Path]::Combine($PSScriptRoot, "..", ".."))
if ([IO.File]::Exists([IO.Path]::Combine($repoRoot, "PROJECT_BRIEF.md"))) {
    $repoPrefix = $repoRoot.TrimEnd("\") + "\"
    $labPrefix = $repoPrefix + "lab-output\"
    if ($target.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase) -and -not $target.StartsWith($labPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "OutputPath $OutputPath is inside the LapisID repository but not under lab-output\ (git-ignored). No data was collected."
    }
}
if ([IO.File]::Exists($target) -and -not $Force) {
    throw "Refusing to overwrite the existing evidence file $OutputPath (use -Force). No data was collected."
}
$parent = [IO.Path]::GetDirectoryName($target)
if (-not [IO.Directory]::Exists($parent)) {
    $null = [IO.Directory]::CreateDirectory($parent)
}

# ---- Run context (booleans, versions and digests only).
$elevated = $null
try {
    $currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $elevated = [Security.Principal.WindowsPrincipal]::new($currentIdentity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch {
    $elevated = $null
}
# Same digest as tools\audit-collector-readonly.ps1 prints: SHA-256 of this file with CRLF read as LF.
$sha256 = [System.Security.Cryptography.SHA256]::Create()
$collectorText = [IO.File]::ReadAllText($PSCommandPath) -replace "`r`n", "`n"
$sourceDigest = [BitConverter]::ToString($sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($collectorText))).Replace("-", "").ToLowerInvariant()
# Windows PowerShell 5.1 Add-Type cannot compile when the TEMP path has characters outside the
# ANSI code page; the opt-in C# paths check this first and record a specific error instead.
$ansiEncoding = [System.Text.Encoding]::Default
$tempPath = [IO.Path]::GetTempPath()
$addTypeTempUsable = ($ansiEncoding.GetString($ansiEncoding.GetBytes($tempPath)) -ceq $tempPath)

$script:observations = [System.Collections.Generic.List[object]]::new()
$script:recordedPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$script:abortedSections = [System.Collections.Generic.List[string]]::new()
$script:strictUtf8 = [System.Text.UTF8Encoding]::new($false, $true)
$script:cimTimeoutSec = 120
$script:osBuild = $null
$script:systemArchitecture = $null
$script:bootTimeUtc = $null
$script:wmiSmbiosTableBase64 = $null

function Test-EmptyEvidence {
    # True when a value carries no observed data. 0, $false and dates are real readings.
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $true }
    if ($Value -is [string]) { return [string]::IsNullOrWhiteSpace($Value) }
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($item in $Value.Values) { if (-not (Test-EmptyEvidence $item)) { return $false } }
        return $true
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        foreach ($property in $Value.PSObject.Properties) { if (-not (Test-EmptyEvidence $property.Value)) { return $false } }
        return $true
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        foreach ($item in $Value) { if (-not (Test-EmptyEvidence $item)) { return $false } }
        return $true
    }
    return $false
}

function Get-FailureNote {
    # Exception type names and error codes only: messages can contain local paths or values.
    param([AllowNull()][object]$Failure)
    try {
        $baseException = $Failure.Exception.GetBaseException()
        $text = $baseException.GetType().FullName
        if ($text -eq "Microsoft.Management.Infrastructure.CimException") {
            $text = $text + " (" + [string]$baseException.NativeErrorCode + ")"
        } elseif ($baseException -is [System.ComponentModel.Win32Exception]) {
            $text = $text + " (0x" + $baseException.NativeErrorCode.ToString("X8", [Globalization.CultureInfo]::InvariantCulture) + ")"
        }
        $errorId = [string]$Failure.FullyQualifiedErrorId
        if ($errorId.StartsWith("SOURCE_CODE_ERROR,") -or $errorId.StartsWith("TYPE_ALREADY_EXISTS,")) {
            $text = $text + " [" + ($errorId -split ",")[0] + "]"
        }
        return $text
    } catch {
        return "unclassified failure"
    }
}

function Add-Observation {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Group,
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][ValidateSet("observed", "unavailable", "unsupported", "error", "absent")][string]$Status,
        [AllowNull()][object]$Value = $null,
        [string]$Note = ""
    )
    if ($Status -eq "observed" -and (Test-EmptyEvidence $Value)) {
        $Status = "error"
        $Value = $null
        $Note = "Collector refused an empty 'observed' value."
    }
    if ($Status -ne "observed") { $Value = $null }
    # Paths are compared case-insensitively, as lapisid_diff.py validates them. A second record for a
    # path is a collector bug: abort the section instead of silently replacing or duplicating evidence.
    if (-not $script:recordedPaths.Add($Path)) {
        throw "Collector bug: observation path recorded twice: $Path"
    }
    $script:observations.Add([pscustomobject][ordered]@{
        path = $Path; group = $Group; source = $Source
        status = $Status; value = $Value; note = $Note
    })
}

function Get-Observation {
    # The query block runs synchronously in a child scope of this function (no GetNewClosure, so
    # StrictMode applies). It must not use the names $Path, $Group, $Source, $Query, $Requires,
    # $EmptyNote or $queryValue. -Requires takes a Get-QueryResult result: if that source query
    # failed, the path is recorded as 'error' and the query block is not run.
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Group,
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][scriptblock]$Query,
        [AllowNull()][object]$Requires = $null,
        [string]$EmptyNote = "Query returned no value."
    )
    if ($null -ne $Requires -and -not $Requires.Ok) {
        Add-Observation -Path $Path -Group $Group -Source $Source -Status error -Note ("Read-only query failed: " + $Requires.Error)
        return
    }
    try {
        $queryValue = & $Query
    } catch {
        Add-Observation -Path $Path -Group $Group -Source $Source -Status error -Note ("Read-only query failed: " + (Get-FailureNote $_))
        return
    }
    if (Test-EmptyEvidence $queryValue) {
        Add-Observation -Path $Path -Group $Group -Source $Source -Status unavailable -Note $EmptyNote
    } else {
        Add-Observation -Path $Path -Group $Group -Source $Source -Status observed -Value $queryValue
    }
}

function Add-Unsupported {
    param([string]$Path, [string]$Group, [string]$Source, [string]$Reason)
    Add-Observation -Path $Path -Group $Group -Source $Source -Status unsupported -Note $Reason
}

function Get-QueryResult {
    # Runs one read-only source query and never throws. Items is always an array.
    param([Parameter(Mandatory = $true)][scriptblock]$SourceQuery)
    try {
        $items = @(& $SourceQuery)
        return [pscustomobject]@{ Ok = $true; Items = $items; Error = "" }
    } catch {
        return [pscustomobject]@{ Ok = $false; Items = @(); Error = (Get-FailureNote $_) }
    }
}

function Get-CollectionItems {
    # Records the collection-level path exactly once and returns the items to enumerate.
    param(
        [Parameter(Mandatory = $true)][object]$Result,
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Group,
        [Parameter(Mandatory = $true)][string]$Source
    )
    if (-not $Result.Ok) {
        Add-Observation -Path $Path -Group $Group -Source $Source -Status error -Note ("Read-only query failed: " + $Result.Error)
    } elseif ($Result.Items.Count -eq 0) {
        Add-Observation -Path $Path -Group $Group -Source $Source -Status unavailable -Note "Query returned no items."
    } else {
        Add-Observation -Path $Path -Group $Group -Source $Source -Status observed -Value ([ordered]@{ count = $Result.Items.Count })
    }
    return ,$Result.Items
}

function Invoke-CollectorSection {
    # An unexpected failure aborts only this section; it is recorded, never hidden.
    param([Parameter(Mandatory = $true)][string]$Section, [Parameter(Mandatory = $true)][scriptblock]$Body)
    try {
        $null = & $Body
    } catch {
        $script:abortedSections.Add($Section)
        $abortNote = "Collector section aborted: " + (Get-FailureNote $_)
        try {
            Add-Observation -Path ("collector.aborted." + $Section) -Group "collector" -Source "collector" -Status error -Note $abortNote
        } catch {
            # The abort is still counted in abortedSections (collection_complete=false, exit 1).
        }
    }
}

function ConvertFrom-SmbiosTable {
    # Pure DSP0134 walk over an SMBIOS structure table (no RawSMBIOSData header). Every structure
    # needs a 4-byte header and a formatted length of at least 4 inside the table; its string-set
    # ends at the first double NUL inside the table (an empty string-set is exactly two NULs). The
    # walk stops after Type 127 or exactly at the table end. Anything else throws
    # InvalidDataException (fail closed). Returns Type, Offset, Length (formatted area) and SetEnd
    # (exclusive end of the string-set) per structure.
    param([Parameter(Mandatory = $true)][byte[]]$Table)
    $structures = @()
    $end = $Table.Length
    $i = 0
    while ($i -lt $end) {
        if ($end - $i -lt 4) { throw [System.IO.InvalidDataException]::new("Truncated SMBIOS structure header.") }
        $length = [int]$Table[$i + 1]
        if ($length -lt 4 -or $length -gt $end - $i) { throw [System.IO.InvalidDataException]::new("SMBIOS structure length invalid.") }
        $setEnd = -1
        for ($p = $i + $length; $p + 1 -lt $end; $p++) {
            if ($Table[$p] -eq 0 -and $Table[$p + 1] -eq 0) { $setEnd = $p + 2; break }
        }
        if ($setEnd -lt 0) { throw [System.IO.InvalidDataException]::new("Unterminated SMBIOS string-set.") }
        $structures += [pscustomobject]@{ Type = [int]$Table[$i]; Offset = $i; Length = $length; SetEnd = $setEnd }
        if ($Table[$i] -eq 127) { break }
        $i = $setEnd
    }
    return ,$structures
}

function Get-SmbiosString {
    # String field of one structure: the byte at FieldOffset is a 1-based string number. Returns $null
    # when the formatted area is too short for the field (older SMBIOS version) or the number is 0
    # (no string, DSP0134). A number beyond the string-set throws InvalidDataException, and bytes that
    # are not valid UTF-8 throw DecoderFallbackException (never a lossy value).
    param(
        [Parameter(Mandatory = $true)][byte[]]$Table,
        [Parameter(Mandatory = $true)][object]$Structure,
        [Parameter(Mandatory = $true)][int]$FieldOffset
    )
    if ($FieldOffset -lt 4) { throw [System.ArgumentOutOfRangeException]::new("FieldOffset") }
    if ($FieldOffset -ge $Structure.Length) { return $null }
    $number = [int]$Table[$Structure.Offset + $FieldOffset]
    if ($number -eq 0) { return $null }
    $p = $Structure.Offset + $Structure.Length
    $last = $Structure.SetEnd - 1
    for ($n = 1; $p -lt $last -and $Table[$p] -ne 0; $n++) {
        $start = $p
        while ($Table[$p] -ne 0) { $p++ }
        if ($n -eq $number) { return $script:strictUtf8.GetString($Table, $start, $p - $start) }
        $p++
    }
    throw [System.IO.InvalidDataException]::new("SMBIOS string number beyond the string-set.")
}

# ---- Host context
Invoke-CollectorSection -Section "host" -Body {
    $osResult = Get-QueryResult -SourceQuery { CimCmdlets\Get-CimInstance -ClassName Win32_OperatingSystem -OperationTimeoutSec $script:cimTimeoutSec }
    $os = if ($osResult.Items.Count) { $osResult.Items[0] } else { $null }
    Get-Observation -Path "host.os" -Group "host" -Source "CIM:Win32_OperatingSystem (BuildNumber, Version, LastBootUpTime)" -Requires $osResult -Query {
        if ($null -eq $os) { return $null }
        $bootText = $null
        if ($os.LastBootUpTime -is [datetime]) {
            $bootText = $os.LastBootUpTime.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
        }
        [ordered]@{ build = $os.BuildNumber; version = $os.Version; boot_time_utc = $bootText }
    }
    if ($null -ne $os) {
        $script:osBuild = $os.BuildNumber
        if ($os.LastBootUpTime -is [datetime]) {
            $script:bootTimeUtc = $os.LastBootUpTime.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
        }
    }
    $computerResult = Get-QueryResult -SourceQuery { CimCmdlets\Get-CimInstance -ClassName Win32_ComputerSystem -OperationTimeoutSec $script:cimTimeoutSec }
    $computer = if ($computerResult.Items.Count) { $computerResult.Items[0] } else { $null }
    Get-Observation -Path "host.system_type" -Group "host" -Source "CIM:Win32_ComputerSystem.SystemType" -Requires $computerResult -Query {
        if ($null -eq $computer) { return $null }
        $computer.SystemType
    }
    # Anti-stealth context: a hypervisor below Windows must be visible in the evidence.
    Get-Observation -Path "platform.hypervisor_present" -Group "platform.virtualization" -Source "CIM:Win32_ComputerSystem.HypervisorPresent" -Requires $computerResult -Query {
        if ($null -eq $computer) { return $null }
        $computer.HypervisorPresent
    }
    if ($null -ne $computer) { $script:systemArchitecture = $computer.SystemType }
}

# ---- Virtualization-based security state (read-only; no change to any policy)
Invoke-CollectorSection -Section "platform" -Body {
    Get-Observation -Path "platform.device_guard" -Group "platform.virtualization" -Source "CIM:root/Microsoft/Windows/DeviceGuard:Win32_DeviceGuard" -Query {
        $deviceGuard = @(CimCmdlets\Get-CimInstance -Namespace "root/Microsoft/Windows/DeviceGuard" -ClassName Win32_DeviceGuard -OperationTimeoutSec $script:cimTimeoutSec)
        if ($deviceGuard.Count -eq 0) { return $null }
        [ordered]@{
            vbs_status = $deviceGuard[0].VirtualizationBasedSecurityStatus
            security_services_configured = $deviceGuard[0].SecurityServicesConfigured
            security_services_running = $deviceGuard[0].SecurityServicesRunning
        }
    }
}

# ---- SMBIOS as reported by WMI/CIM
Invoke-CollectorSection -Section "smbios-wmi" -Body {
    $systemResult = Get-QueryResult -SourceQuery { CimCmdlets\Get-CimInstance -ClassName Win32_ComputerSystemProduct -OperationTimeoutSec $script:cimTimeoutSec }
    $baseboardResult = Get-QueryResult -SourceQuery { CimCmdlets\Get-CimInstance -ClassName Win32_BaseBoard -OperationTimeoutSec $script:cimTimeoutSec }
    $chassisResult = Get-QueryResult -SourceQuery { CimCmdlets\Get-CimInstance -ClassName Win32_SystemEnclosure -OperationTimeoutSec $script:cimTimeoutSec }
    $biosResult = Get-QueryResult -SourceQuery { CimCmdlets\Get-CimInstance -ClassName Win32_BIOS -OperationTimeoutSec $script:cimTimeoutSec }
    $system = if ($systemResult.Items.Count) { $systemResult.Items[0] } else { $null }
    $baseboard = if ($baseboardResult.Items.Count) { $baseboardResult.Items[0] } else { $null }
    $chassis = if ($chassisResult.Items.Count) { $chassisResult.Items[0] } else { $null }
    $bios = if ($biosResult.Items.Count) { $biosResult.Items[0] } else { $null }

    Get-Observation -Path "wmi.system.serial" -Group "smbios.system" -Source "CIM:Win32_ComputerSystemProduct.IdentifyingNumber" -Requires $systemResult -Query {
        if ($null -eq $system) { return $null }
        $system.IdentifyingNumber
    }
    Get-Observation -Path "wmi.system.uuid" -Group "smbios.uuid" -Source "CIM:Win32_ComputerSystemProduct.UUID" -Requires $systemResult -EmptyNote "No UUID, or the all-00h/all-FFh SMBIOS sentinel (UUID not present / not set, DSP0134)." -Query {
        if ($null -eq $system -or $null -eq $system.UUID) { return $null }
        $uuidText = $system.UUID.ToString().ToLowerInvariant()
        if ($uuidText -match '^(0{8}-0{4}-0{4}-0{4}-0{12}|f{8}-f{4}-f{4}-f{4}-f{12})$') { return $null }
        $uuidText
    }
    Get-Observation -Path "smbios.system" -Group "smbios.system" -Source "CIM:Win32_ComputerSystemProduct" -Requires $systemResult -Query {
        if ($null -eq $system) { return $null }
        [ordered]@{ manufacturer = $system.Vendor; product = $system.Name; version = $system.Version; serial = $system.IdentifyingNumber }
    }
    # Win32_BaseBoard.Tag is the CIM key ('Base Board'), not the SMBIOS asset tag; the Type 2
    # asset tag is read from the raw table (raw.smbios.type2.asset_tag).
    Get-Observation -Path "wmi.baseboard" -Group "smbios.baseboard" -Source "CIM:Win32_BaseBoard" -Requires $baseboardResult -Query {
        if ($null -eq $baseboard) { return $null }
        [ordered]@{ manufacturer = $baseboard.Manufacturer; product = $baseboard.Product; version = $baseboard.Version; serial = $baseboard.SerialNumber }
    }
    Get-Observation -Path "wmi.chassis" -Group "smbios.chassis" -Source "CIM:Win32_SystemEnclosure" -Requires $chassisResult -Query {
        if ($null -eq $chassis) { return $null }
        [ordered]@{ manufacturer = $chassis.Manufacturer; serial = $chassis.SerialNumber; asset_tag = $chassis.SMBIOSAssetTag }
    }
    Get-Observation -Path "wmi.bios" -Group "smbios.bios" -Source "CIM:Win32_BIOS" -Requires $biosResult -Query {
        if ($null -eq $bios) { return $null }
        # CIM converts the DMTF (UTC) date to a local DateTime; only ToUniversalTime() gives back
        # the firmware date in every time zone.
        $releaseDate = $null
        if ($bios.ReleaseDate -is [datetime]) {
            $releaseDate = $bios.ReleaseDate.ToUniversalTime().ToString("yyyy-MM-dd", [Globalization.CultureInfo]::InvariantCulture)
        }
        [ordered]@{ vendor = $bios.Manufacturer; version = $bios.SMBIOSBIOSVersion; release_date = $releaseDate }
    }
}

# ---- CPU (read-through observation only; no CPU serial is inferred)
Invoke-CollectorSection -Section "cpu" -Body {
    $processors = Get-CollectionItems -Result (Get-QueryResult -SourceQuery { CimCmdlets\Get-CimInstance -ClassName Win32_Processor -OperationTimeoutSec $script:cimTimeoutSec }) -Path "cpu.processors" -Group "cpu.functional" -Source "CIM:Win32_Processor"
    for ($i = 0; $i -lt $processors.Count; $i++) {
        $cpu = $processors[$i]
        Get-Observation -Path ("cpu.brand_string." + $i) -Group "cpu.name" -Source "CIM:Win32_Processor.Name / observed brand" -Query {
            $cpu.Name
        }
        Get-Observation -Path ("cpu.topology." + $i) -Group "cpu.functional" -Source "CIM:Win32_Processor read-only observation" -Query {
            # Win32_Processor has no 'Model' property. Family is the SMBIOS family code; Level and
            # Revision are recorded raw, not decoded.
            [ordered]@{ smbios_family = $cpu.Family; level = $cpu.Level; revision = $cpu.Revision; stepping = $cpu.Stepping; cores = $cpu.NumberOfCores; logical_processors = $cpu.NumberOfLogicalProcessors }
        }
        # While a hypervisor runs below Windows these flags read False (it hides them); that is an observation, not an error.
        Get-Observation -Path ("cpu.virtualization." + $i) -Group "platform.virtualization" -Source "CIM:Win32_Processor (VirtualizationFirmwareEnabled, VMMonitorModeExtensions, SecondLevelAddressTranslationExtensions)" -Query {
            [ordered]@{ firmware_enabled = $cpu.VirtualizationFirmwareEnabled; vm_monitor_mode_extensions = $cpu.VMMonitorModeExtensions; second_level_address_translation = $cpu.SecondLevelAddressTranslationExtensions }
        }
        Add-Unsupported -Path ("cpu.psn." + $i) -Group "cpu.psn" -Source "CPUID/MSR" -Reason "No CPU PSN source is inferred from ProcessorId. Availability requires architecture-specific audit."
    }
}

# ---- Raw SMBIOS table (root/wmi MSSmBios_RawSMBiosTables, parsed in PowerShell; nothing is compiled)
Invoke-CollectorSection -Section "smbios-raw" -Body {
    $rawSource = "CIM:root/wmi:MSSmBios_RawSMBiosTables"
    $rawFields = @(
        @{ Path = "raw.smbios.type1.serial"; Group = "smbios.system"; Type = 1; Offset = 7 },
        @{ Path = "raw.smbios.type2.serial"; Group = "smbios.baseboard"; Type = 2; Offset = 7 },
        @{ Path = "raw.smbios.type2.asset_tag"; Group = "smbios.baseboard"; Type = 2; Offset = 8 },
        @{ Path = "raw.smbios.type3.serial"; Group = "smbios.chassis"; Type = 3; Offset = 7 },
        @{ Path = "raw.smbios.type4.version"; Group = "cpu.name"; Type = 4; Offset = 16 }
    )
    $tableResult = Get-QueryResult -SourceQuery { CimCmdlets\Get-CimInstance -Namespace "root/wmi" -ClassName MSSmBios_RawSMBiosTables -OperationTimeoutSec $script:cimTimeoutSec }
    $rawFailure = $null
    $tableEntry = $null
    if (-not $tableResult.Ok) {
        $rawFailure = "Read-only query failed: " + $tableResult.Error
    } elseif ($tableResult.Items.Count -ne 1) {
        $rawFailure = "Expected exactly one MSSmBios_RawSMBiosTables instance, found " + $tableResult.Items.Count + "."
    } else {
        $tableEntry = $tableResult.Items[0]
        if (-not ($tableEntry.SMBiosData -is [byte[]]) -or $tableEntry.SMBiosData.Length -eq 0 -or $tableEntry.Size -ne $tableEntry.SMBiosData.Length) {
            $rawFailure = "MSSmBios_RawSMBiosTables returned no table, or Size does not match the data length."
        }
    }
    if ($null -ne $tableEntry) {
        Get-Observation -Path "raw.smbios.version" -Group "smbios.raw" -Source ($rawSource + ".SmbiosMajorVersion/SmbiosMinorVersion") -Query {
            if ($null -eq $tableEntry.SmbiosMajorVersion -or $null -eq $tableEntry.SmbiosMinorVersion) { return $null }
            [string]$tableEntry.SmbiosMajorVersion + "." + [string]$tableEntry.SmbiosMinorVersion
        }
    } else {
        Add-Observation -Path "raw.smbios.version" -Group "smbios.raw" -Source ($rawSource + ".SmbiosMajorVersion/SmbiosMinorVersion") -Status error -Note $rawFailure
    }
    $structures = $null
    $table = $null
    if ($null -eq $rawFailure) {
        $table = $tableEntry.SMBiosData
        $script:wmiSmbiosTableBase64 = [convert]::ToBase64String($table)
        Add-Observation -Path "raw.smbios.table" -Group "smbios.raw" -Source ($rawSource + ".SMBiosData") -Status observed -Value $script:wmiSmbiosTableBase64 -Note "SMBIOS structure table (DSP0134, without the RawSMBIOSData header). Sensitive raw table; local file only."
        try {
            $structures = ConvertFrom-SmbiosTable -Table $table
        } catch {
            $rawFailure = "Raw table structure invalid: " + (Get-FailureNote $_)
        }
    } else {
        Add-Observation -Path "raw.smbios.table" -Group "smbios.raw" -Source ($rawSource + ".SMBiosData") -Status error -Note $rawFailure
    }
    if ($null -ne $rawFailure) {
        Add-Observation -Path "raw.smbios.uuid_le" -Group "smbios.uuid" -Source ($rawSource + ", Type 1 offset 08h") -Status error -Note $rawFailure
        foreach ($entry in $rawFields) {
            Add-Observation -Path $entry.Path -Group $entry.Group -Source ($rawSource + ", Type " + $entry.Type) -Status error -Note $rawFailure
        }
        return
    }
    $type1 = @(foreach ($structure in $structures) { if ($structure.Type -eq 1) { $structure } })
    if ($type1.Count -eq 0) {
        Add-Observation -Path "raw.smbios.uuid_le" -Group "smbios.uuid" -Source ($rawSource + ", Type 1 offset 08h") -Status absent -Note "No Type 1 structure in the SMBIOS table."
    } else {
        Get-Observation -Path "raw.smbios.uuid_le" -Group "smbios.uuid" -Source ($rawSource + ", Type 1 offset 08h, 16 bytes as stored") -EmptyNote "No UUID field (SMBIOS < 2.1), or the all-00h/all-FFh sentinel (UUID not present / not set, DSP0134)." -Query {
            # The UUID occupies offsets 08h..17h, so the formatted area must be at least 18h bytes long.
            if ($type1[0].Length -lt 24) { return $null }
            $uuidHex = [BitConverter]::ToString($table, $type1[0].Offset + 8, 16).Replace("-", "").ToLowerInvariant()
            if ($uuidHex -match '^(0{32}|f{32})$') { return $null }
            $uuidHex
        }
    }
    foreach ($entry in $rawFields) {
        $fieldSource = $rawSource + ", Type " + $entry.Type + (", offset {0:X2}h" -f $entry.Offset)
        $instances = @(foreach ($structure in $structures) { if ($structure.Type -eq $entry.Type) { $structure } })
        if ($instances.Count -eq 0) {
            Add-Observation -Path $entry.Path -Group $entry.Group -Source $fieldSource -Status absent -Note "Structure type not present in the SMBIOS table."
            continue
        }
        for ($k = 0; $k -lt $instances.Count; $k++) {
            $instancePath = if ($k -eq 0) { $entry.Path } else { $entry.Path + "." + $k }
            $instance = $instances[$k]
            Get-Observation -Path $instancePath -Group $entry.Group -Source ($fieldSource + ", instance " + $k) -Query {
                Get-SmbiosString -Table $table -Structure $instance -FieldOffset $entry.Offset
            }
        }
    }
}

# ---- Optional cross-check through kernel32!GetSystemFirmwareTable('RSMB') (embedded C#)
Invoke-CollectorSection -Section "smbios-rsmb" -Body {
    $rsmbSource = "kernel32:GetSystemFirmwareTable(RSMB) compared with CIM:root/wmi:MSSmBios_RawSMBiosTables"
    if (-not $IncludeFirmwareTableApi) {
        Add-Unsupported -Path "raw.smbios.rsmb_crosscheck" -Group "smbios.raw" -Source $rsmbSource -Reason "Requires -IncludeFirmwareTableApi (compiles embedded C# with Add-Type)."
        return
    }
    if (-not $addTypeTempUsable) {
        Add-Observation -Path "raw.smbios.rsmb_crosscheck" -Group "smbios.raw" -Source $rsmbSource -Status error -Note "Not attempted: the TEMP path has characters outside the ANSI code page, so Windows PowerShell 5.1 Add-Type cannot compile."
        return
    }
    Get-Observation -Path "raw.smbios.rsmb_crosscheck" -Group "smbios.raw" -Source $rsmbSource -Query {
        Microsoft.PowerShell.Utility\Add-Type -TypeDefinition @'
// C# 5 (Windows PowerShell 5.1 Add-Type). Returns the RawSMBIOSData buffer of
// GetSystemFirmwareTable('RSMB', 0) exactly as the API produced it; the caller parses the header.
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

namespace LapisId.ReadOnlyInventory {
    public static class FirmwareTable {
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint GetSystemFirmwareTable(uint provider, uint tableId, IntPtr buffer, uint size);

        public static byte[] ReadRsmb() {
            const uint provider = 0x52534D42; // RSMB
            uint size = GetSystemFirmwareTable(provider, 0, IntPtr.Zero, 0);
            if (size == 0) throw new Win32Exception(Marshal.GetLastWin32Error(), "RSMB size query failed");
            if (size < 8 || size > 67108864) throw new InvalidDataException("RSMB size unreasonable");
            IntPtr buffer = Marshal.AllocHGlobal((int)size);
            try {
                uint result = GetSystemFirmwareTable(provider, 0, buffer, size);
                if (result == 0) throw new Win32Exception(Marshal.GetLastWin32Error(), "RSMB read failed");
                if (result > size) throw new InvalidDataException("RSMB size changed between calls");
                byte[] data = new byte[result];
                Marshal.Copy(buffer, data, 0, (int)result);
                return data;
            } finally {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }
}
'@
        $rsmb = [LapisId.ReadOnlyInventory.FirmwareTable]::ReadRsmb()
        if ($rsmb.Length -lt 8) { throw [System.IO.InvalidDataException]::new("RawSMBIOSData header truncated.") }
        $rsmbLength = [BitConverter]::ToUInt32($rsmb, 4)
        if ($rsmbLength -gt $rsmb.Length - 8) { throw [System.IO.InvalidDataException]::new("RawSMBIOSData Length exceeds the returned buffer.") }
        $identical = $null
        if ($null -ne $script:wmiSmbiosTableBase64) {
            $identical = ([convert]::ToBase64String($rsmb, 8, [int]$rsmbLength) -ceq $script:wmiSmbiosTableBase64)
        }
        [ordered]@{ rsmb_version = [string]$rsmb[1] + "." + [string]$rsmb[2]; rsmb_table_length = $rsmbLength; identical_to_wmi_table = $identical }
    }
}

# ---- Storage (inventory queries only; no IOCTL or protocol command)
Invoke-CollectorSection -Section "storage" -Body {
    foreach ($scope in @(
        @{ Path = "controller.nvme.identify"; Group = "storage.protocol"; Source = "NVMe Admin Identify" },
        @{ Path = "controller.sata.identify"; Group = "storage.protocol"; Source = "ATA IDENTIFY" },
        @{ Path = "controller.scsi.vpd"; Group = "storage.protocol"; Source = "SCSI VPD 80h/83h" },
        @{ Path = "controller.raid.management"; Group = "storage.raid"; Source = "RAID vendor interface" }
    )) {
        Add-Unsupported -Path $scope.Path -Group $scope.Group -Source $scope.Source -Reason "No IOCTL is submitted. Protocol path must be enabled only after a controller lab audit; failure is not success."
    }
    $physicalDisks = Get-CollectionItems -Result (Get-QueryResult -SourceQuery { CimCmdlets\Get-CimInstance -Namespace "root/Microsoft/Windows/Storage" -ClassName MSFT_PhysicalDisk -OperationTimeoutSec $script:cimTimeoutSec }) -Path "storage.physical" -Group "storage" -Source "CIM:root/Microsoft/Windows/Storage:MSFT_PhysicalDisk"
    for ($i = 0; $i -lt $physicalDisks.Count; $i++) {
        $disk = $physicalDisks[$i]
        Get-Observation -Path ("storage.physical." + $i) -Group "storage" -Source "CIM:MSFT_PhysicalDisk" -Query {
            [ordered]@{ device_id = $disk.DeviceId; friendly_name = $disk.FriendlyName; serial = $disk.SerialNumber; model = $disk.Model; unique_id = $disk.UniqueId; bus_type = $disk.BusType }
        }
        Get-Observation -Path ("storage.functional." + $i) -Group "storage.functional" -Source "CIM:MSFT_PhysicalDisk inventory only (raw codes)" -Query {
            [ordered]@{ size = $disk.Size; health_status = $disk.HealthStatus; media_type = $disk.MediaType }
        }
    }
    $diskDrives = Get-CollectionItems -Result (Get-QueryResult -SourceQuery { CimCmdlets\Get-CimInstance -ClassName Win32_DiskDrive -OperationTimeoutSec $script:cimTimeoutSec }) -Path "wmi.disk" -Group "storage" -Source "CIM:Win32_DiskDrive"
    for ($i = 0; $i -lt $diskDrives.Count; $i++) {
        $drive = $diskDrives[$i]
        Get-Observation -Path ("wmi.disk." + $i) -Group "storage" -Source "CIM:Win32_DiskDrive" -Query {
            [ordered]@{ model = $drive.Model; serial = $drive.SerialNumber; pnp_device_id = $drive.PNPDeviceID; capacity = $drive.Size }
        }
    }
}

# ---- TPM (no TPM command is constructed by the collector)
Invoke-CollectorSection -Section "tpm" -Body {
    Get-Observation -Path "wmi.tpm.properties" -Group "tpm.properties" -Source "CIM:root/cimv2/Security/MicrosoftTpm:Win32_Tpm (needs an elevated session)" -Query {
        $tpm = @(CimCmdlets\Get-CimInstance -Namespace "root/cimv2/Security/MicrosoftTpm" -ClassName Win32_Tpm -OperationTimeoutSec $script:cimTimeoutSec)
        if ($tpm.Count -eq 0) { return $null }
        [ordered]@{
            manufacturer_id = $tpm[0].ManufacturerId; manufacturer_id_txt = $tpm[0].ManufacturerIdTxt
            manufacturer_version = $tpm[0].ManufacturerVersion; manufacturer_version_info = $tpm[0].ManufacturerVersionInfo
            spec_version = $tpm[0].SpecVersion; is_enabled_initial = $tpm[0].IsEnabled_InitialValue; is_activated_initial = $tpm[0].IsActivated_InitialValue
        }
    }
    Add-Unsupported -Path "tpm.cc.audit" -Group "tpm.command_coverage" -Source "TCG command byte stream" -Reason "Collector does not send TPM commands. Unaudited commands must not auto-passthrough in a mediator."
    Add-Unsupported -Path "tpm.cert.endorsement" -Group "tpm.certificate" -Source "TPM NV certificate raw read" -Reason "Raw NV read not implemented; metadata export is separate and opt-in."
    if ($IncludeTpmCertificateMetadata) {
        Get-Observation -Path "tpm.cert.metadata" -Group "tpm.certificate" -Source "Get-TpmEndorsementKeyInfo (needs an elevated session)" -Query {
            $ekInfo = @(TrustedPlatformModule\Get-TpmEndorsementKeyInfo)
            # Without elevation the cmdlet writes a message string instead of an EK object.
            if ($ekInfo.Count -ne 1 -or $null -eq $ekInfo[0] -or $ekInfo[0] -is [string] -or $null -eq $ekInfo[0].PSObject.Properties["ManufacturerCertificates"]) {
                throw [System.UnauthorizedAccessException]::new("Get-TpmEndorsementKeyInfo did not return an endorsement key object (requires an elevated session).")
            }
            $certificates = @(foreach ($certSet in @(@{ Kind = "manufacturer"; Certs = $ekInfo[0].ManufacturerCertificates }, @{ Kind = "additional"; Certs = $ekInfo[0].AdditionalCertificates })) {
                foreach ($cert in @($certSet.Certs)) {
                    if ($null -eq $cert) { continue }
                    [ordered]@{
                        kind = $certSet.Kind; subject = $cert.Subject; issuer = $cert.Issuer; serial = $cert.SerialNumber
                        not_before_utc = $cert.NotBefore.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
                        not_after_utc = $cert.NotAfter.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
                        thumbprint_sha1 = $cert.Thumbprint; signature_algorithm = $cert.SignatureAlgorithm.Value; public_key_algorithm = $cert.PublicKey.Oid.Value
                    }
                }
            })
            if ($certificates.Count -eq 0) { return $null }
            [ordered]@{ certificates = $certificates }
        }
    } else {
        Add-Unsupported -Path "tpm.cert.metadata" -Group "tpm.certificate" -Source "Get-TpmEndorsementKeyInfo" -Reason "Requires -IncludeTpmCertificateMetadata (needs an elevated session)."
    }
    if (-not $IncludeTpmPublic) {
        Add-Observation -Path "tpm.ek.rsa_public" -Group "tpm.ek" -Source "NCrypt public read (PCP_EKPUB)" -Status unsupported -Note "Requires -IncludeTpmPublic. No private key is read."
    } elseif (-not $addTypeTempUsable) {
        Add-Observation -Path "tpm.ek.rsa_public" -Group "tpm.ek" -Source "NCrypt public read (PCP_EKPUB)" -Status error -Note "Not attempted: the TEMP path has characters outside the ANSI code page, so Windows PowerShell 5.1 Add-Type cannot compile."
    } else {
        Get-Observation -Path "tpm.ek.rsa_public" -Group "tpm.ek" -Source "NCrypt:Microsoft Platform Crypto Provider/PCP_EKPUB (BCRYPT_RSAKEY_BLOB RSA1, public part only)" -Query {
            Microsoft.PowerShell.Utility\Add-Type -TypeDefinition @'
// C# 5 only (Windows PowerShell 5.1 Add-Type). Read-only EK public read through the TPM Platform
// Crypto Provider (PCP): open the provider and read its PCP_EKPUB property (ncrypt.h
// NCRYPT_PCP_EKPUB_PROPERTY). No key handle is opened, no key is created, imported or finalized,
// and this code builds no TPM command bytes; the provider itself may send read-only TPM commands
// through TBS to answer the property. Only an RSA public structure (magic RSA1, zero prime
// lengths, consistent sizes) is accepted.
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

namespace LapisId.ReadOnlyInventory {
    public static class TpmPublic {
        const uint RsaPublicMagic = 0x31415352;    // BCRYPT_RSAPUBLIC_MAGIC (RSA1)
        const int HeaderSize = 24;                  // 6 x ULONG
        const int SilentFlag = 0x40;                // NCRYPT_SILENT_FLAG: never show UI

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        static extern int NCryptOpenStorageProvider(out IntPtr phProvider, string pszProviderName, int dwFlags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        static extern int NCryptGetProperty(IntPtr hObject, string pszProperty, byte[] pbOutput, int cbOutput, out int pcbResult, int dwFlags);
        [DllImport("ncrypt.dll")]
        static extern int NCryptFreeObject(IntPtr hObject);

        static uint U32(byte[] b, int o) {
            return (uint)b[o] | ((uint)b[o + 1] << 8) | ((uint)b[o + 2] << 16) | ((uint)b[o + 3] << 24);
        }

        public static byte[] Export() {
            IntPtr provider = IntPtr.Zero;
            try {
                int status = NCryptOpenStorageProvider(out provider, "Microsoft Platform Crypto Provider", 0);
                if (status != 0) throw new Win32Exception(status, "Platform crypto provider unavailable");
                int size;
                status = NCryptGetProperty(provider, "PCP_EKPUB", null, 0, out size, SilentFlag);
                if (status != 0) throw new Win32Exception(status, "PCP_EKPUB size query failed");
                if (size < HeaderSize || size > 65536) throw new InvalidDataException("PCP_EKPUB size unreasonable");
                byte[] ek = new byte[size];
                status = NCryptGetProperty(provider, "PCP_EKPUB", ek, ek.Length, out size, SilentFlag);
                if (status != 0) throw new Win32Exception(status, "PCP_EKPUB read failed");
                if (size < HeaderSize || size > ek.Length) throw new InvalidDataException("PCP_EKPUB size changed between calls");
                if (size != ek.Length) Array.Resize(ref ek, size);
                CheckRsaPublic(ek);
                return ek;
            } finally {
                if (provider != IntPtr.Zero) NCryptFreeObject(provider);
            }
        }

        // Layout: Magic, BitLength, cbPublicExp, cbModulus, cbPrime1, cbPrime2 (ULONG, little-endian),
        // then PublicExponent[cbPublicExp] and Modulus[cbModulus] (big-endian).
        public static void CheckRsaPublic(byte[] ek) {
            if (ek == null || ek.Length < HeaderSize) throw new InvalidDataException("EK public structure truncated");
            if (U32(ek, 0) != RsaPublicMagic) throw new InvalidDataException("EK public structure is not RSA1");
            if (U32(ek, 16) != 0 || U32(ek, 20) != 0) throw new InvalidDataException("EK structure declares prime lengths; refusing");
            ulong bits = U32(ek, 4);
            ulong cbExp = U32(ek, 8);
            ulong cbMod = U32(ek, 12);
            if (cbExp == 0 || cbMod == 0 || (bits + 7UL) / 8UL != cbMod || (ulong)HeaderSize + cbExp + cbMod != (ulong)ek.Length)
                throw new InvalidDataException("EK public structure layout invalid");
        }
    }
}
'@
            [convert]::ToBase64String([LapisId.ReadOnlyInventory.TpmPublic]::Export())
        }
    }
}

# ---- USB (PnP inventory only; no USB transfer). Filtered by the CIM provider, so no CIM object
# passes through a pipeline cmdlet (PowerShell module logging would record its device ID).
Invoke-CollectorSection -Section "usb" -Body {
    $usbDevices = Get-CollectionItems -Result (Get-QueryResult -SourceQuery { CimCmdlets\Get-CimInstance -ClassName Win32_PnPEntity -Filter "PNPDeviceID LIKE 'USB%'" -OperationTimeoutSec $script:cimTimeoutSec }) -Path "usb" -Group "usb" -Source "CIM:Win32_PnPEntity (PNPDeviceID LIKE 'USB%')"
    for ($i = 0; $i -lt $usbDevices.Count; $i++) {
        $device = $usbDevices[$i]
        Get-Observation -Path ("usb." + $i) -Group "usb" -Source "CIM:Win32_PnPEntity" -Query {
            [ordered]@{ pnp_device_id = $device.PNPDeviceID; hardware_id = $device.HardwareID; description = $device.Description }
        }
    }
    Add-Unsupported -Path "usb.descriptors.raw" -Group "usb.descriptor" -Source "USB string descriptor/raw protocol" -Reason "No USB transfer submitted by collector; needs lab/device audit."
}

# ---- Network adapters (no register, EEPROM or ARP access). Get-NetAdapter -IncludeHidden is kept
# because plain CIM enumeration of MSFT_NetAdapter omits hidden adapters; it has no operation timeout.
Invoke-CollectorSection -Section "nic" -Body {
    $adapters = Get-CollectionItems -Result (Get-QueryResult -SourceQuery { NetAdapter\Get-NetAdapter -IncludeHidden -ErrorAction Stop }) -Path "nic.adapters" -Group "network.mac" -Source "Get-NetAdapter -IncludeHidden"
    for ($i = 0; $i -lt $adapters.Count; $i++) {
        $nic = $adapters[$i]
        Get-Observation -Path ("nic.active." + $i) -Group "network.mac" -Source "Get-NetAdapter.MacAddress (NetworkAddresses[0])" -Query {
            $nic.MacAddress
        }
        Get-Observation -Path ("nic.permanent." + $i) -Group "network.permanent" -Source "Get-NetAdapter.PermanentAddress" -Query {
            $nic.PermanentAddress
        }
    }
    Add-Unsupported -Path "nic.eeprom_or_register" -Group "network.permanent" -Source "NIC hardware interface" -Reason "No direct register or EEPROM reads. Leak coverage for that path is not tested."
}

# ---- Display adapters
Invoke-CollectorSection -Section "gpu" -Body {
    $gpus = Get-CollectionItems -Result (Get-QueryResult -SourceQuery { CimCmdlets\Get-CimInstance -ClassName Win32_VideoController -OperationTimeoutSec $script:cimTimeoutSec }) -Path "gpu" -Group "gpu" -Source "CIM:Win32_VideoController"
    for ($i = 0; $i -lt $gpus.Count; $i++) {
        $gpu = $gpus[$i]
        Get-Observation -Path ("gpu." + $i) -Group "gpu" -Source "CIM:Win32_VideoController" -Query {
            [ordered]@{ name = $gpu.Name; description = $gpu.Description; pnp_device_id = $gpu.PNPDeviceID }
        }
    }
}

# ---- Windows computer name (separate Windows configuration, not hardware identity)
Invoke-CollectorSection -Section "pc" -Body {
    Get-Observation -Path "pc.hostname" -Group "pc.name" -Source "Environment.MachineName (separate Windows config)" -Query {
        [Environment]::MachineName
    }
}

$collectionComplete = ($script:abortedSections.Count -eq 0)
$queriedSources = @("CimCmdlets\Get-CimInstance", "NetAdapter\Get-NetAdapter")
if ($IncludeTpmCertificateMetadata) { $queriedSources += "TrustedPlatformModule\Get-TpmEndorsementKeyInfo" }
if ($IncludeFirmwareTableApi) { $queriedSources += "kernel32!GetSystemFirmwareTable(RSMB)" }
if ($IncludeTpmPublic) { $queriedSources += "ncrypt!NCryptGetProperty(PCP_EKPUB)" }
$payload = [ordered]@{
    schema = "lapisid.baseline.v1"; case_id = $CaseId
    platform = "windows-x64"
    collected_at = [DateTime]::UtcNow.ToString("o")
    sensitivity = "host-private"
    collection_complete = $collectionComplete
    elevated = $elevated
    collector = [ordered]@{
        name = "lapisid-read-only-baseline"; version = "0.2.1"
        source_sha256_lf = $sourceDigest
        powershell = $PSVersionTable.PSVersion.ToString(); edition = [string]$PSVersionTable.PSEdition
        process_64bit = [Environment]::Is64BitProcess
        language_mode = [string]$ExecutionContext.SessionState.LanguageMode
        switches = [ordered]@{ IncludeFirmwareTableApi = [bool]$IncludeFirmwareTableApi; IncludeTpmPublic = [bool]$IncludeTpmPublic; IncludeTpmCertificateMetadata = [bool]$IncludeTpmCertificateMetadata; Force = [bool]$Force }
        commands = $queriedSources
    }
    os_build = $script:osBuild
    system_architecture = $script:systemArchitecture
    boot_time_utc = $script:bootTimeUtc
    observations = $script:observations
}
# Scalar or shallow values only, so -Depth never truncates silently. UTF-8 without BOM.
$json = Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $payload -Depth 12
if ([IO.File]::Exists($target) -and -not $Force) {
    throw "Refusing to overwrite the evidence file $OutputPath, created during collection (use -Force)."
}
[IO.File]::WriteAllText($target, $json, [Text.UTF8Encoding]::new($false))
$evidenceDigest = [BitConverter]::ToString($sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($json))).Replace("-", "").ToLowerInvariant()

$statusSummary = @(foreach ($statusName in @("observed", "unavailable", "unsupported", "error", "absent")) {
    $statusCount = 0
    foreach ($observation in $script:observations) { if ($observation.status -eq $statusName) { $statusCount++ } }
    $statusName + "=" + $statusCount
})
$elevatedText = if ($null -eq $elevated) { "unknown" } else { [string]$elevated }
Microsoft.PowerShell.Utility\Write-Host ("Wrote " + $OutputPath + " (" + $script:observations.Count + " observations). Sensitive host-private data: never commit it and never open it in an AI assistant.")
Microsoft.PowerShell.Utility\Write-Host ("Status counts (no values): " + ($statusSummary -join " ") + "; collection_complete=" + $collectionComplete + "; elevated=" + $elevatedText)
Microsoft.PowerShell.Utility\Write-Host ("Evidence file sha256: " + $evidenceDigest + "; collector source sha256 (LF): " + $sourceDigest)
if (-not $collectionComplete) {
    Microsoft.PowerShell.Utility\Write-Host ("Aborted sections: " + ($script:abortedSections -join ", ") + ". The evidence is incomplete.")
}
Microsoft.PowerShell.Utility\Write-Host "Missing/error/unsupported is not a mediation pass."
if (-not $collectionComplete) { exit 1 }
exit 0
