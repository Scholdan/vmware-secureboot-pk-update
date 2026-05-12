<#
.SYNOPSIS
Automates Secure Boot KEK update workflow for a vSphere VM.

.DESCRIPTION
Separate entrypoint for Key Exchange Key (KEK) enrollment. It reuses the
existing PK workflow implementation in-memory, then applies KEK-specific
defaults, tags, CSV column names, and firmware navigation.
#>

param(
    [Parameter(Mandatory = $false)]
    [string]$VMName,

    [Parameter(Mandatory = $false)]
    [Alias("csv")]
    [string]$CsvPath,

    [Parameter(Mandatory = $false)]
    [string]$VCServer,

    [Parameter(Mandatory = $false)]
    [string]$Username,

    [Parameter(Mandatory = $false)]
    [SecureString]$Password,

    [Parameter(Mandatory = $false)]
    [string]$DiskPath = "[iso] securebootkek.vmdk",

    [Parameter(Mandatory = $false)]
    [string]$SnapshotName = ("pre-kek-update-" + (Get-Date -Format "yyyyMMdd-HHmmss")),

    [Parameter(Mandatory = $false)]
    [string]$LogPath = "./kek-update-log.jsonl",

    [Parameter(Mandatory = $false)]
    [double]$InitialDelaySec = 0,

    [Parameter(Mandatory = $false)]
    [double]$KeyHoldMs = 100,

    [Parameter(Mandatory = $false)]
    [double]$InterKeyMs = 200,

    [Parameter(Mandatory = $false)]
    [double]$StepWaitSec = 0.8,

    [Parameter(Mandatory = $false)]
    [switch]$CleanupArtifactsOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($env:SECUREBOOT_DISK_PATH -and -not $PSBoundParameters.ContainsKey("DiskPath")) {
    $DiskPath = $env:SECUREBOOT_DISK_PATH
}

$pkScriptPath = Join-Path -Path $PSScriptRoot -ChildPath "Invoke-PkUpdate.ps1"
if (-not (Test-Path -LiteralPath $pkScriptPath)) {
    throw "Required workflow script was not found: $pkScriptPath"
}

$source = Get-Content -LiteralPath $pkScriptPath -Raw

$kekHidSequence = @'
function Invoke-HidSequence {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM
    )

    # USB HID keyboard usage IDs.
    $hid = @{
        ENTER = 0x28
        UP    = 0x52
        DOWN  = 0x51
    }

    $vmView = Get-CurrentVMView -VM $VM
    if ($InitialDelaySec -gt 0) {
        Write-Status "Sequence starts in $InitialDelaySec sec..."
        Start-Sleep -Seconds $InitialDelaySec
    }

    # KEK route: Enter Setup > Secure Boot Configuration > KEK Options > Enroll KEK.
    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.DOWN -Repeat 20 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "DOWN"
    Wait-Step -Seconds 1.0 -Reason "after 20 DOWN"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.UP -Repeat 2 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "UP"
    Wait-Step -Seconds $StepWaitSec -Reason "after 2 UP"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.ENTER -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "ENTER"
    Wait-Step -Seconds $StepWaitSec -Reason "after first ENTER"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.DOWN -Repeat 3 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "DOWN"
    Wait-Step -Seconds $StepWaitSec -Reason "after 3 DOWN"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.ENTER -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "ENTER"
    Wait-Step -Seconds $StepWaitSec -Reason "Select Secure Boot Configuration"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.DOWN -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "DOWN"
    Wait-Step -Seconds $StepWaitSec -Reason "Select KEK Options"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.ENTER -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "ENTER"
    Wait-Step -Seconds $StepWaitSec -Reason "Open KEK Options"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.ENTER -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "ENTER"
    Wait-Step -Seconds $StepWaitSec -Reason "Select Enroll KEK"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.ENTER -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "ENTER"
    Wait-Step -Seconds $StepWaitSec -Reason "Open file picker"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.DOWN -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "DOWN"
    Wait-Step -Seconds 1.0 -Reason "Select cert disk"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.ENTER -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "ENTER"
    Wait-Step -Seconds $StepWaitSec -Reason "Open cert disk"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.DOWN -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "DOWN"
    Wait-Step -Seconds $StepWaitSec -Reason "Select KEK file"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.ENTER -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "ENTER"
    Wait-Step -Seconds $StepWaitSec -Reason "Confirm KEK file"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.DOWN -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "DOWN"
    Wait-Step -Seconds 1.0 -Reason "Select Commit Changes and Exit"
    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.ENTER -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "ENTER"
    Wait-Step -Seconds $StepWaitSec -Reason "Commit KEK update"
}
'@

$source = $source -replace 'function Invoke-HidSequence \{[\s\S]*?\n\}\r?\n\r?\nfunction Invoke-PkUpdateForVm', ($kekHidSequence + "`n`nfunction Invoke-PkUpdateForVm")
$source = $source.Replace('"PK-Fixed"', '"KEK-Fixed"')
$source = $source.Replace('"PK Update Status"', '"KEK Update Status"')
$source = $source.Replace('pre-pk-update-', 'pre-kek-update-')
$source = $source.Replace('pre-pk-update-*', 'pre-kek-update-*')
$source = $source.Replace('pk-update-log.jsonl', 'kek-update-log.jsonl')
$source = $source.Replace('Microsoft PK enrollment', 'Microsoft KEK enrollment')
$source = $source.Replace('PK enrollment', 'KEK enrollment')
$source = $source.Replace('PK update', 'KEK update')
$source = $source.Replace('PK disk', 'KEK disk')
$source = $source.Replace('sourcePkDiskPath', 'sourceDiskPath')
$source = $source.Replace('attachPkDiskPath', 'attachDiskPath')
$source = $source.Replace('["PkDiskPath"]', '["DiskPath"]')

$workflow = [ScriptBlock]::Create($source)
$arguments = @{
    PkDiskPath         = $DiskPath
    SnapshotName       = $SnapshotName
    LogPath            = $LogPath
    InitialDelaySec    = $InitialDelaySec
    KeyHoldMs          = $KeyHoldMs
    InterKeyMs         = $InterKeyMs
    StepWaitSec        = $StepWaitSec
    CleanupArtifactsOnly = $CleanupArtifactsOnly
}

if ($VMName) { $arguments.VMName = $VMName }
if ($CsvPath) { $arguments.CsvPath = $CsvPath }
if ($VCServer) { $arguments.VCServer = $VCServer }
if ($Username) { $arguments.Username = $Username }
if ($Password) { $arguments.Password = $Password }

& $workflow @arguments
