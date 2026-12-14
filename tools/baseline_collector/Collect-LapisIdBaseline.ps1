<#
.SYNOPSIS
  Read-only, local, per-source Windows identity inventory for LapisID.
.DESCRIPTION
  Uses query APIs. No CIM Set/Invoke mutator, driver installation, WMI property
  write, registry write, TPM clear/NV change, disk IO control, or network change.
  Add-Type compiles temporary helper code; it does not load a proxy/stub into
  applications. Opt-in TPM public export does not collect any private key.

  Output is sensitive host-private evidence. Never commit it to a public repo.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [string]$CaseId = ([guid]::NewGuid().ToString("N")),
    [switch]$IncludeTpmPublic,
    [switch]$IncludeTpmCertificateMetadata
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
if ($env:OS -ne "Windows_NT") {
    throw "This collector requires Windows. It makes no claim on macOS/Linux hosts."
}
if ($PSVersionTable.PSVersion.Major -lt 5) {
    throw "Windows PowerShell 5.1 or newer is required."
}

$script:observations = [System.Collections.Generic.List[object]]::new()
function Add-Observation {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$Group,
        [Parameter(Mandatory=$true)][string]$Source,
        [Parameter(Mandatory=$true)][ValidateSet("observed", "unavailable", "unsupported", "error", "absent")][string]$Status,
        [object]$Value = $null,
        [string]$Note = ""
    )
    if ($Status -eq "observed" -and ($null -eq $Value -or $Value -eq "")) {
        throw "An observed value may not be fabricated for $Path"
    }
    $script:observations.Add([pscustomobject][ordered]@{
        path = $Path; group = $Group; source = $Source
        status = $Status; value = $Value; note = $Note
    })
}
function Get-Observation {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$Group,
        [Parameter(Mandatory=$true)][string]$Source,
        [Parameter(Mandatory=$true)][scriptblock]$Query
    )
    try {
        $value = & $Query
        if ($null -eq $value -or ($value -is [string] -and [string]::IsNullOrWhiteSpace($value))) {
            Add-Observation -Path $Path -Group $Group -Source $Source -Status unavailable -Note "Query returned no value."
        } else {
            Add-Observation -Path $Path -Group $Group -Source $Source -Status observed -Value $value
        }
    } catch {
        Add-Observation -Path $Path -Group $Group -Source $Source -Status error -Note ("Read-only query failed: " + $_.Exception.GetType().FullName)
    }
}
function Add-Unsupported {
    param([string]$Path, [string]$Group, [string]$Source, [string]$Reason)
    Add-Observation -Path $Path -Group $Group -Source $Source -Status unsupported -Note $Reason
}

$hostInfo = Get-CimInstance Win32_ComputerSystem
$osInfo = Get-CimInstance Win32_OperatingSystem
$baseboardList = @(Get-CimInstance Win32_BaseBoard)
$baseboard = if ($baseboardList.Count) { $baseboardList[0] } else { $null }
$systemList = @(Get-CimInstance Win32_ComputerSystemProduct)
$system = if ($systemList.Count) { $systemList[0] } else { $null }
$biosList = @(Get-CimInstance Win32_BIOS)
$bios = if ($biosList.Count) { $biosList[0] } else { $null }
$chassisList = @(Get-CimInstance Win32_SystemEnclosure)
$chassis = if ($chassisList.Count) { $chassisList[0] } else { $null }
$processorList = @(Get-CimInstance Win32_Processor)

Get-Observation -Path "wmi.system.serial" -Group "smbios.system" -Source "CIM:Win32_ComputerSystemProduct.IdentifyingNumber" -Query { $system.IdentifyingNumber }
Get-Observation -Path "wmi.system.uuid" -Group "smbios.uuid" -Source "CIM:Win32_ComputerSystemProduct.UUID" -Query { $system.UUID.ToString().ToLowerInvariant() }
Get-Observation -Path "smbios.system" -Group "smbios.system" -Source "CIM:Win32_ComputerSystemProduct" -Query {
    [ordered]@{ manufacturer = $system.Vendor; product = $system.Name; version = $system.Version; serial = $system.IdentifyingNumber }
}
Get-Observation -Path "wmi.baseboard" -Group "smbios.baseboard" -Source "CIM:Win32_BaseBoard" -Query {
    if ($null -eq $baseboard) { return $null }
    [ordered]@{ manufacturer = $baseboard.Manufacturer; product = $baseboard.Product; version = $baseboard.Version; serial = $baseboard.SerialNumber; asset_tag = $baseboard.Tag }
}
Get-Observation -Path "wmi.chassis" -Group "smbios.chassis" -Source "CIM:Win32_SystemEnclosure" -Query {
    if ($null -eq $chassis) { return $null }
    [ordered]@{ manufacturer = $chassis.Manufacturer; serial = $chassis.SerialNumber; asset_tag = $chassis.SMBIOSAssetTag }
}
Get-Observation -Path "wmi.bios" -Group "smbios.bios" -Source "CIM:Win32_BIOS" -Query {
    [ordered]@{ vendor = $bios.Manufacturer; version = $bios.SMBIOSBIOSVersion; release_date = $bios.ReleaseDate }
}
for ($i = 0; $i -lt $processorList.Count; $i++) {
    $cpu = $processorList[$i]
    Get-Observation -Path "cpu.brand_string.$i" -Group "cpu.name" -Source "CIM:Win32_Processor.Name / observed brand" -Query { $cpu.Name }
    Get-Observation -Path "cpu.topology.$i" -Group "cpu.functional" -Source "CIM:Win32_Processor read-only observation" -Query {
        [ordered]@{ family = $cpu.Family; model = $cpu.Model; stepping = $cpu.Stepping; cores = $cpu.NumberOfCores; logical_processors = $cpu.NumberOfLogicalProcessors }
    }
    Add-Unsupported -Path "cpu.psn.$i" -Group "cpu.psn" -Source "CPUID/MSR" -Reason "No CPU PSN source is inferred from ProcessorId. Availability requires architecture-specific audit."
}

Add-Type -TypeDefinition @"
using System.IO;

using System.Runtime.InteropServices;
namespace LapisId.ReadOnlyInventory {
    public static class RawSmbios {
        [DllImport("kernel32.dll", SetLastError=true)]
        static extern uint GetSystemFirmwareTable(uint provider, uint tableId, IntPtr buffer, uint size);
        static int End(byte[] data, int offset) {
            for (int i = offset; i + 1 < data.Length; i++)
                if (data[i] == 0 && data[i+1] == 0) return i + 2;
            throw new InvalidDataException("Unterminated SMBIOS string table");
        }
        static byte[] Structure(byte[] data, byte type) {
            for (int i = 0; i + 3 < data.Length;) {
                int length = data[i+1];
                if (length < 4 || i + length > data.Length) throw new InvalidDataException("SMBIOS length invalid");
                if (data[i] == type) return data;
                i = End(data, i + length);
            }
            throw new InvalidDataException("Requested SMBIOS structure not present");
        }        static int OffsetOf(byte[] data, byte type) {
            int i = 0;
            while (i + 3 < data.Length) {
                int length = data[i+1];
                if (length < 4) throw new InvalidDataException("SMBIOS length invalid");
                if (data[i] == type) return i;
                i = End(data, i + length);
            }
            throw new InvalidDataException("Requested SMBIOS structure not present");
        }
        public static string String(byte[] data, byte type, byte fieldOffset) {
            byte[] s = Structure(data, type);
            int i = OffsetOf(data, type);
            if (s[i+1] <= fieldOffset || s[i+fieldOffset] == 0) return null;
            int p = i + s[i+1];
            for (byte n = 1; n < s[i+fieldOffset]; n++) {
                while (data[p] != 0) p++;
                p++;
            }
            int start = p;
            while (p < data.Length && data[p] != 0) p++;
            return Encoding.UTF8.GetString(data, start, p - start);
        }
        public static byte[] Bytes(byte[] data, byte type, byte offset, byte count) {
            int i = OffsetOf(data, type);
            if (i + offset + count > data.Length || i + offset + count > i + data[i+1])
                throw new InvalidDataException("SMBIOS field out of bounds");
            byte[] result = new byte[count];
            Buffer.BlockCopy(data, i + offset, result, 0, count);
            return result;
        }
        public static byte[] Read() {
            uint provider = 0x52534d42; // RSMB, public firmware inventory API
            uint size = GetSystemFirmwareTable(provider, 0, IntPtr.Zero, 0);
            if (size == 0 || size > 67108864) throw new InvalidOperationException("Firmware table unavailable or unreasonable size");
            IntPtr buffer = Marshal.AllocHGlobal((int)size);
            try {
                uint result = GetSystemFirmwareTable(provider, 0, buffer, size);
                if (result == 0 || result > size) throw new InvalidOperationException("Firmware table read failed");
                byte[] data = new byte[result];
                Marshal.Copy(buffer, data, 0, (int)result);
                return data;
            } finally { Marshal.FreeHGlobal(buffer); }
        }
    }
}
"@
try {
    $raw = [LapisId.ReadOnlyInventory.RawSmbios]::Read()
    Add-Observation -Path "raw.smbios.table" -Group "smbios.raw" -Source "kernel32:GetSystemFirmwareTable(RSMB)" -Status observed -Value ([convert]::ToBase64String($raw)) -Note "Sensitive raw table; local file only."
    Add-Observation -Path "raw.smbios.uuid_le" -Group "smbios.uuid" -Source "Raw SMBIOS Type 1 offset 8" -Status observed -Value ([BitConverter]::ToString([LapisId.ReadOnlyInventory.RawSmbios]::Bytes($raw, 1, 8, 16)).Replace("-", "").ToLowerInvariant())
    foreach ($entry in @(
        @{Path="raw.smbios.type1.serial"; Group="smbios.system"; Type=1; Offset=7},
        @{Path="raw.smbios.type2.serial"; Group="smbios.baseboard"; Type=2; Offset=7},  # Type 2 Serial Number = offset 7 (offset 8 is Asset Tag)
        @{Path="raw.smbios.type3.serial"; Group="smbios.chassis"; Type=3; Offset=7},
        @{Path="raw.smbios.type4.version"; Group="cpu.name"; Type=4; Offset=16}
    )) {
        Get-Observation -Path $entry.Path -Group $entry.Group -Source "GetSystemFirmwareTable(RSMB), Type $($entry.Type)" -Query {
            [LapisId.ReadOnlyInventory.RawSmbios]::String($raw, [byte]$entry.Type, [byte]$entry.Offset)
        }.GetNewClosure()
    }
} catch {
    Add-Observation -Path "raw.smbios.table" -Group "smbios.raw" -Source "GetSystemFirmwareTable(RSMB)" -Status error -Note ("Raw table read/parsing failed: " + $_.Exception.GetType().FullName)
}

foreach ($scope in @(
    @{Path="controller.nvme.identify"; Group="storage.protocol"; Source="NVMe Admin Identify"},
    @{Path="controller.sata.identify"; Group="storage.protocol"; Source="ATA IDENTIFY"},
    @{Path="controller.scsi.vpd"; Group="storage.protocol"; Source="SCSI VPD 80h/83h"},
    @{Path="controller.raid.management"; Group="storage.raid"; Source="RAID vendor interface"}
)) {
    Add-Unsupported -Path $scope.Path -Group $scope.Group -Source $scope.Source -Reason "No IOCTL is submitted. Protocol path must be enabled only after a controller lab audit; failure is not success."
}

$physicalDisks = @()
try { $physicalDisks = @(Get-PhysicalDisk -ErrorAction Stop) } catch {
    Add-Observation -Path "storage.physical" -Group "storage" -Source "Get-PhysicalDisk" -Status error -Note "Read-only storage query failed."
}
for ($i = 0; $i -lt $physicalDisks.Count; $i++) {
    $disk = $physicalDisks[$i]
    Get-Observation -Path "storage.physical.$i" -Group "storage" -Source "Get-PhysicalDisk" -Query {
        [ordered]@{ device_id = $disk.DeviceId; friendly_name = $disk.FriendlyName; serial = $disk.SerialNumber; model = $disk.Model; unique_id = $disk.UniqueId; bus_type = $disk.BusType }
    }.GetNewClosure()
    Get-Observation -Path "storage.functional.$i" -Group "storage.functional" -Source "Get-PhysicalDisk inventory only" -Query {
        [ordered]@{ size = $disk.Size; health = $disk.HealthStatus; media = $disk.MediaType }
    }.GetNewClosure()
}
$diskList = @(Get-CimInstance Win32_DiskDrive)
for ($i = 0; $i -lt $diskList.Count; $i++) {
    $disk = $diskList[$i]
    Get-Observation -Path "wmi.disk.$i" -Group "storage" -Source "CIM:Win32_DiskDrive" -Query {
        [ordered]@{ model = $disk.Model; serial = $disk.SerialNumber; pnp_device_id = $disk.PNPDeviceID; capacity = $disk.Size }
    }.GetNewClosure()
}

Get-Observation -Path "wmi.tpm.properties" -Group "tpm.properties" -Source "CIM:root/cimv2/Security/MicrosoftTpm:Win32_Tpm" -Query {
    $tpm = Get-CimInstance -Namespace "root/cimv2/Security/MicrosoftTpm" -ClassName Win32_Tpm
    if ($null -eq $tpm) { return $null }
    $tpm | Select-Object ManufacturerId, ManufacturerIdTxt, ManufacturerVersion, ManufacturerVersionInfo, SpecVersion, IsEnabled_InitialValue, IsActivated_InitialValue
}
Add-Unsupported -Path "tpm.cc.audit" -Group "tpm.command_coverage" -Source "TCG command byte stream" -Reason "Collector does not send TPM commands. Unaudited commands must not auto-passthrough in a mediator."
Add-Unsupported -Path "tpm.cert.endorsement" -Group "tpm.certificate" -Source "TPM NV certificate raw read" -Reason "Raw NV read not implemented; metadata export is separate and opt-in."
if ($IncludeTpmCertificateMetadata) {
    Get-Observation -Path "tpm.cert.metadata" -Group "tpm.certificate" -Source "Get-TpmEndorsementKeyInfo" -Query {
        $info = Get-TpmEndorsementKeyInfo
        if ($null -eq $info) { return $null }
        $info | Select-Object ManufacturerCertificates, AdditionalCertificates
    }
}
if ($IncludeTpmPublic) {
    Get-Observation -Path "tpm.ek.rsa_public" -Group "tpm.ek" -Source "NCrypt:MS_PLATFORM_KEY_PROVIDER/ENDORSEMENT_KEY public export" -Query {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
namespace LapisId.ReadOnlyInventory {
 public static class TpmPublic {
  [DllImport("ncrypt.dll", CharSet=CharSet.Unicode)] public static extern int NCryptOpenStorageProvider(out IntPtr p, string n, uint f);
  [DllImport("ncrypt.dll", CharSet=CharSet.Unicode)] public static extern int NCryptOpenKey(IntPtr p, out IntPtr k, string n, uint l, uint f);
  [DllImport("ncrypt.dll", CharSet=CharSet.Unicode)] public static extern int NCryptExportKey(IntPtr k, IntPtr s, string t, IntPtr p, byte[] b, int n, out int r, uint f);
  [DllImport("ncrypt.dll")] public static extern int NCryptFreeObject(IntPtr o);
  public static byte[] Export() {
   IntPtr p = IntPtr.Zero, k = IntPtr.Zero; int result = 0;
   try {
    if (NCryptOpenStorageProvider(out p, "MS_PLATFORM_KEY_PROVIDER", 0) != 0) throw new InvalidOperationException("Provider denied");
    if (NCryptOpenKey(p, out k, "ENDORSEMENT_KEY", 0, 0) != 0) throw new InvalidOperationException("Public key unavailable");
    if (NCryptExportKey(k, IntPtr.Zero, "RSAPUBLICBLOB", IntPtr.Zero, null, 0, out result, 0) != 0 || result <= 0) throw new InvalidOperationException("Public size unavailable");
    byte[] b = new byte[result];
    if (NCryptExportKey(k, IntPtr.Zero, "RSAPUBLICBLOB", IntPtr.Zero, b, b.Length, out result, 0) != 0) throw new InvalidOperationException("Public export unavailable");
    Array.Resize(ref b, result); return b;
   } finally { if (k != IntPtr.Zero) NCryptFreeObject(k); if (p != IntPtr.Zero) NCryptFreeObject(p); }
  }
 }
}
"@
    [convert]::ToBase64String([LapisId.ReadOnlyInventory.TpmPublic]::Export())
}
} else {
    Add-Observation -Path "tpm.ek.rsa_public" -Group "tpm.ek" -Source "NCrypt public export" -Status unsupported -Note "Require -IncludeTpmPublic. No private key is exported."
}

$usbDevices = @(Get-CimInstance Win32_PnPEntity | Where-Object { $_.PNPDeviceID -like "USB*" })
for ($i = 0; $i -lt $usbDevices.Count; $i++) {
    $device = $usbDevices[$i]
    Get-Observation -Path "usb.$i" -Group "usb" -Source "CIM:Win32_PnPEntity" -Query {
        [ordered]@{ pnp_device_id = $device.PNPDeviceID; hardware_id = $device.HardwareID; description = $device.Description }
    }.GetNewClosure()
}
Add-Unsupported -Path "usb.descriptors.raw" -Group "usb.descriptor" -Source "USB string descriptor/raw protocol" -Reason "No USB transfer submitted by collector; needs lab/device audit."

$nicList = @()
try { $nicList = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop) } catch {
    Add-Observation -Path "nic.active" -Group "network.mac" -Source "Get-NetAdapter" -Status error -Note "Read-only NIC query failed."
}
for ($i = 0; $i -lt $nicList.Count; $i++) {
    $nic = $nicList[$i]
    Get-Observation -Path "nic.active.$i" -Group "network.mac" -Source "Get-NetAdapter.MacAddress" -Query { $nic.MacAddress }.GetNewClosure()
    Get-Observation -Path "nic.permanent.$i" -Group "network.permanent" -Source "Get-NetAdapter.PermanentAddress" -Query {
        if ([string]::IsNullOrWhiteSpace($nic.PermanentAddress)) { return $null }
        $nic.PermanentAddress
    }.GetNewClosure()
}
Add-Unsupported -Path "nic.eeprom_or_register" -Group "network.permanent" -Source "NIC hardware interface" -Reason "No direct register or EEPROM reads. Leak coverage for that path is not tested."
$gpuList = @(Get-CimInstance Win32_VideoController)
for ($i = 0; $i -lt $gpuList.Count; $i++) {
    $gpu = $gpuList[$i]
    Get-Observation -Path "gpu.$i" -Group "gpu" -Source "CIM:Win32_VideoController" -Query {
        [ordered]@{ name = $gpu.Name; description = $gpu.Description; pnp_device_id = $gpu.PNPDeviceID; serial = $null }
    }.GetNewClosure()
}
Add-Observation -Path "pc.hostname" -Group "pc.name" -Source "Environment.MachineName (separate Windows config)" -Status observed -Value $env:COMPUTERNAME

$payload = [ordered]@{
    schema = "lapisid.baseline.v1"; case_id = $CaseId
    platform = "windows-x64"
    collected_at = [DateTime]::UtcNow.ToString("o")
    sensitivity = "host-private"
    collector = [ordered]@{ name = "lapisid-read-only-baseline"; version = "0.1.0"; commands = @("Get-CimInstance", "Get-PhysicalDisk", "Get-NetAdapter", "GetSystemFirmwareTable(RSMB)") }
    os_build = $osInfo.BuildNumber
    system_architecture = $hostInfo.SystemType
    observations = $script:observations
}
$target = [IO.Path]::GetFullPath($OutputPath)
$parent = [IO.Path]::GetDirectoryName($target)
if (-not [IO.Directory]::Exists($parent)) { [IO.Directory]::CreateDirectory($parent) | Out-Null }
# UTF-8 without BOM works on both Windows PowerShell 5.1 and Python readers.
$json = $payload | ConvertTo-Json -Depth 8
[IO.File]::WriteAllText($target, $json, [Text.UTF8Encoding]::new($false))
Write-Host "Wrote $target. Treat this output as sensitive host-private data."
Write-Host "Queries may have failed or be unsupported. Missing/error/unsupported is not a mediation pass."
