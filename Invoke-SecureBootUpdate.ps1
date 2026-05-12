<#
.SYNOPSIS
Automates Secure Boot PK or KEK update workflow for a vSphere VM.

.DESCRIPTION
This script performs an end-to-end Secure Boot variable enrollment flow:
1) Pre-check snapshot state
2) Stage update VMDK in VM datastore folder
3) Attach disk and snapshot VM
4) Enable EFI auth bypass + force firmware setup
5) Send HID key sequence for enrollment menus
6) Cleanup VM settings and power state

Use -CleanupArtifactsOnly to remove snapshots, detach the update disk, and
delete the staged VMDK from the VM folder after validation.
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
    [ValidateSet("PK", "KEK")]
    [string]$UpdateType = "PK",

    [Parameter(Mandatory = $false)]
    [string]$DiskPath,

    [Parameter(Mandatory = $false)]
    [string]$SnapshotName,

    [Parameter(Mandatory = $false)]
    [string]$LogPath,

    [Parameter(Mandatory = $false)]
    [double]$InitialDelaySec = 0,

    [Parameter(Mandatory = $false)]
    [double]$KeyHoldMs = 100,

    [Parameter(Mandatory = $false)]
    [double]$InterKeyMs = 200,

    [Parameter(Mandatory = $false)]
    [double]$StepWaitSec = 0.8
,
    [Parameter(Mandatory = $false)]
    [switch]$CleanupArtifactsOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($env:VC_SERVER -and -not $PSBoundParameters.ContainsKey("VCServer")) {
    $VCServer = $env:VC_SERVER
}

if ($env:VC_USER -and -not $PSBoundParameters.ContainsKey("Username")) {
    $Username = $env:VC_USER
}

if ($env:VC_PASS -and -not $PSBoundParameters.ContainsKey("Password")) {
    $Password = ConvertTo-SecureString $env:VC_PASS -AsPlainText -Force
}

if (-not $PSBoundParameters.ContainsKey("DiskPath")) {
    if ($UpdateType -eq "PK" -and $env:PK_VMDK_PATH) {
        $DiskPath = $env:PK_VMDK_PATH
    }
    elseif ($UpdateType -eq "KEK" -and $env:KEK_VMDK_PATH) {
        $DiskPath = $env:KEK_VMDK_PATH
    }
    elseif ($env:SECUREBOOT_DISK_PATH) {
        $DiskPath = $env:SECUREBOOT_DISK_PATH
    }
}

$updateConfig = switch ($UpdateType) {
    "PK" {
        [pscustomobject]@{
            DiskPath           = "[iso] secureboot.vmdk"
            SnapshotPrefix     = "pre-pk-update"
            LogPath            = "./pk-update-log.jsonl"
            TagName            = "PK-Fixed"
            TagCategoryName    = "PK Update Status"
            SnapshotDescription = "Pre Microsoft PK enrollment"
            VariableName       = "PK"
        }
    }
    "KEK" {
        [pscustomobject]@{
            DiskPath           = "[iso] securebootkek.vmdk"
            SnapshotPrefix     = "pre-kek-update"
            LogPath            = "./kek-update-log.jsonl"
            TagName            = "KEK-Fixed"
            TagCategoryName    = "KEK Update Status"
            SnapshotDescription = "Pre Microsoft KEK enrollment"
            VariableName       = "KEK"
        }
    }
}

if (-not $DiskPath) {
    $DiskPath = $updateConfig.DiskPath
}

if (-not $SnapshotName) {
    $SnapshotName = "$($updateConfig.SnapshotPrefix)-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
}

if (-not $LogPath) {
    $LogPath = $updateConfig.LogPath
}

if (Get-Command Set-PowerCLIConfiguration -ErrorAction SilentlyContinue) {
    Set-PowerCLIConfiguration -Scope Session -InvalidCertificateAction Ignore -Confirm:$false | Out-Null
}

$runId = [Guid]::NewGuid().ToString()
$snapshotCreatedAtUtc = $null
$status = "started"
$failureMessage = $null
$sourceDiskPath = $DiskPath
$attachDiskPath = $DiskPath
$fixedTagName = $updateConfig.TagName
$fixedTagCategoryName = $updateConfig.TagCategoryName
$openedVIServerConnection = $false
$activeVIServerConnection = $null
$currentVMName = $VMName
$batchResults = @()

function Write-Status {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,

        [Parameter(Mandatory = $false)]
        [ConsoleColor]$Color = [ConsoleColor]::Green
    )

    Write-Host $Message -ForegroundColor $Color
}

function Write-StatusWarning {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    Write-Host "WARNING: $Message" -ForegroundColor Yellow
}

function Write-StatusError {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    Write-Host "ERROR: $Message" -ForegroundColor Red
}

function Write-RunLog {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Status,

        [Parameter(Mandatory = $false)]
        [string]$ErrorMessage,

        [Parameter(Mandatory = $false)]
        [string]$SnapshotCreatedUtc,

        [Parameter(Mandatory = $false)]
        [string]$SnapshotNameValue
    )

    $entry = [ordered]@{
        runId                = $runId
        timestampUtc         = (Get-Date).ToUniversalTime().ToString("o")
        vcServer             = $VCServer
        vmName               = $currentVMName
        updateType           = $UpdateType
        sourceDiskPath       = $sourceDiskPath
        attachDiskPath       = $attachDiskPath
        snapshotName         = $SnapshotNameValue
        snapshotCreatedAtUtc = $SnapshotCreatedUtc
        status               = $Status
        error                = $ErrorMessage
    }

    $jsonLine = $entry | ConvertTo-Json -Compress
    Add-Content -Path $LogPath -Value $jsonLine
}

function New-GeneratedSnapshotName {
    param(
        [Parameter(Mandatory = $true)]
        [string]$TargetVMName
    )

    return "$($updateConfig.SnapshotPrefix)-$TargetVMName-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
}

function Get-TargetVmSpecs {
    param(
        [Parameter(Mandatory = $false)]
        [string]$SingleVMName,

        [Parameter(Mandatory = $false)]
        [string]$CsvFilePath
    )

    if ($SingleVMName -and $CsvFilePath) {
        throw "Specify either -VMName or -CsvPath, not both."
    }

    if (-not $SingleVMName -and -not $CsvFilePath) {
        throw "Specify -VMName for a single VM or -CsvPath for batch mode."
    }

    if ($SingleVMName) {
        return @([pscustomobject]@{
            VMName       = $SingleVMName
            UpdateType   = $UpdateType
            DiskPath     = $DiskPath
            SnapshotName = $SnapshotName
        })
    }

    $resolvedCsvPath = Resolve-Path -Path $CsvFilePath -ErrorAction Stop
    $rows = @(Import-Csv -Path $resolvedCsvPath)
    if ($rows.Count -eq 0) {
        throw "CSV file '$resolvedCsvPath' does not contain any rows."
    }

    $targets = @()
    foreach ($row in $rows) {
        $rowVmName = $row.PSObject.Properties["VMName"]
        if (-not $rowVmName -or [string]::IsNullOrWhiteSpace([string]$rowVmName.Value)) {
            throw "CSV file '$resolvedCsvPath' must contain a non-empty 'VMName' column for every row."
        }

        $rowUpdateType = $UpdateType
        $rowDiskPath = $DiskPath
        $rowSnapshotName = New-GeneratedSnapshotName -TargetVMName ([string]$rowVmName.Value)

        $updateTypeProperty = $row.PSObject.Properties["UpdateType"]
        if ($updateTypeProperty -and -not [string]::IsNullOrWhiteSpace([string]$updateTypeProperty.Value)) {
            $csvUpdateType = ([string]$updateTypeProperty.Value).ToUpperInvariant()
            if ($csvUpdateType -notin @("PK", "KEK")) {
                throw "CSV file '$resolvedCsvPath' has invalid UpdateType '$csvUpdateType' for VM '$($rowVmName.Value)'. Valid values are PK and KEK."
            }

            if ($csvUpdateType -ne $UpdateType) {
                throw "CSV file '$resolvedCsvPath' has UpdateType '$csvUpdateType' for VM '$($rowVmName.Value)', but this run is '$UpdateType'. Run PK and KEK batches separately."
            }
        }

        $diskProperty = $row.PSObject.Properties["DiskPath"]
        if ($diskProperty -and -not [string]::IsNullOrWhiteSpace([string]$diskProperty.Value)) {
            $rowDiskPath = [string]$diskProperty.Value
        }

        $snapshotProperty = $row.PSObject.Properties["SnapshotName"]
        if ($snapshotProperty -and -not [string]::IsNullOrWhiteSpace([string]$snapshotProperty.Value)) {
            $rowSnapshotName = [string]$snapshotProperty.Value
        }

        $targets += [pscustomobject]@{
            VMName       = [string]$rowVmName.Value
            UpdateType   = $rowUpdateType
            DiskPath     = $rowDiskPath
            SnapshotName = $rowSnapshotName
        }
    }

    return $targets
}

function Get-LoginCredential {
    param(
        [string]$User,
        [SecureString]$Pass
    )

    if ($User -and $Pass) {
        return New-Object System.Management.Automation.PSCredential($User, $Pass)
    }

    if ($User -and -not $Pass) {
        return $null
    }

    if (-not $User -and $Pass) {
        throw "Password was provided without Username. Provide both, or neither."
    }

    return $null
}

function Get-ConnectedVIServer {
    param(
        [Parameter(Mandatory = $false)]
        [string]$ServerName
    )

    $connectedServers = @()

    $defaultVIServerVar = Get-Variable -Name DefaultVIServer -Scope Global -ErrorAction SilentlyContinue
    if ($defaultVIServerVar -and $null -ne $defaultVIServerVar.Value) {
        $connectedServers += @($defaultVIServerVar.Value)
    }

    $defaultVIServersVar = Get-Variable -Name DefaultVIServers -Scope Global -ErrorAction SilentlyContinue
    if ($defaultVIServersVar -and $null -ne $defaultVIServersVar.Value) {
        $connectedServers += @($defaultVIServersVar.Value)
    }

    $connectedServers = @(
        $connectedServers |
        Where-Object {
            $null -ne $_ -and
            $_ -isnot [string] -and
            $_.PSObject.Properties["Name"] -and
            $_.PSObject.Properties["IsConnected"] -and
            $_.IsConnected
        } |
        Sort-Object { Get-VIServerName -Server $_ } -Unique
    )

    if ($connectedServers.Count -eq 0) {
        return @()
    }

    if ($ServerName) {
        $matchedServer = $connectedServers | Where-Object { (Get-VIServerName -Server $_) -eq $ServerName } | Select-Object -First 1
        if ($null -ne $matchedServer) {
            return $matchedServer
        }

        return @()
    }

    if ($connectedServers.Count -eq 1) {
        return $connectedServers[0]
    }

    return @()
}

function Get-VIServerName {
    param(
        [Parameter(Mandatory = $true)]
        $Server
    )

    if ($null -eq $Server) {
        return $null
    }

    $nameProperty = $Server.PSObject.Properties["Name"]
    if ($nameProperty) {
        return [string]$nameProperty.Value
    }

    return [string]$Server
}

function Get-TaskErrorMessage {
    param(
        [Parameter(Mandatory = $false)]
        $TaskError
    )

    if ($null -eq $TaskError) {
        return "Unknown task error."
    }

    if ($TaskError -is [System.Array] -or $TaskError -is [System.Collections.IEnumerable] -and $TaskError -isnot [string]) {
        $messages = @()
        foreach ($item in $TaskError) {
            $itemMessage = Get-TaskErrorMessage -TaskError $item
            if ($itemMessage) {
                $messages += $itemMessage
            }
        }

        $messages = @($messages | Where-Object { $_ } | Select-Object -Unique)
        if ($messages.Count -gt 0) {
            return ($messages -join "; ")
        }
    }

    foreach ($propertyName in @("LocalizedMessage", "Message")) {
        $property = $TaskError.PSObject.Properties[$propertyName]
        if ($property -and $property.Value) {
            return [string]$property.Value
        }
    }

    $faultProperty = $TaskError.PSObject.Properties["Fault"]
    if ($faultProperty -and $faultProperty.Value) {
        return Get-TaskErrorMessage -TaskError $faultProperty.Value
    }

    return [string]$TaskError
}

function Resolve-VM {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        $VIServer
    )

    $matches = @(Get-VM -Name $Name -Server $VIServer -ErrorAction Stop)
    if ($matches.Count -eq 0) {
        throw "VM '$Name' was not found on vCenter '$($VIServer.Name)'."
    }

    if ($matches.Count -gt 1) {
        $ids = ($matches | Select-Object -ExpandProperty Id) -join ", "
        throw "Multiple VMs named '$Name' were found on vCenter '$($VIServer.Name)': $ids"
    }

    return $matches[0]
}

function Get-CurrentVM {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM
    )

    return Get-VM -Id $VM.Id -Server $activeVIServerConnection -ErrorAction Stop
}

function Get-CurrentVMView {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM
    )

    return Get-View -Id $VM.Id -Server $activeVIServerConnection -ErrorAction Stop
}

function Ensure-VmTag {
    param(
        [Parameter(Mandatory = $true)]
        [string]$TagName,

        [Parameter(Mandatory = $true)]
        [string]$CategoryName
    )

    $category = Get-TagCategory -Server $activeVIServerConnection -Name $CategoryName -ErrorAction SilentlyContinue
    if (-not $category) {
        Write-Status "Creating tag category '$CategoryName'..."
        $category = New-TagCategory -Server $activeVIServerConnection -Name $CategoryName -Cardinality Single -EntityType VirtualMachine
    }

    $tag = Get-Tag -Server $activeVIServerConnection -Name $TagName -Category $category -ErrorAction SilentlyContinue
    if (-not $tag) {
        Write-Status "Creating tag '$TagName'..."
        $tag = New-Tag -Server $activeVIServerConnection -Name $TagName -Category $category
    }

    return $tag
}

function Set-FixedTag {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM
    )

    $tag = Ensure-VmTag -TagName $fixedTagName -CategoryName $fixedTagCategoryName
    $existingAssignment = Get-TagAssignment -Server $activeVIServerConnection -Entity $VM -Tag $tag -ErrorAction SilentlyContinue
    if ($existingAssignment) {
        Write-Status "Tag '$fixedTagName' is already assigned to VM '$($VM.Name)'."
        return
    }

    Write-Status "Assigning tag '$fixedTagName' to VM '$($VM.Name)'..."
    New-TagAssignment -Server $activeVIServerConnection -Entity $VM -Tag $tag | Out-Null
}

function Ensure-PoweredOff {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM
    )

    $vmCurrent = Get-CurrentVM -VM $VM
    if ($vmCurrent.PowerState -eq "PoweredOff") {
        return
    }

    Write-Status "Shutting down guest on VM '$($vmCurrent.Name)'..."
    try {
        Shutdown-VMGuest -VM $vmCurrent -Confirm:$false | Out-Null
    }
    catch {
        Write-StatusWarning "Guest shutdown request failed. Falling back to hard power off."
    }

    $deadline = (Get-Date).AddMinutes(5)
    do {
        Start-Sleep -Seconds 5
        $vmCurrent = Get-CurrentVM -VM $VM
    } until ($vmCurrent.PowerState -eq "PoweredOff" -or (Get-Date) -gt $deadline)

    if ($vmCurrent.PowerState -ne "PoweredOff") {
        Write-StatusWarning "Graceful shutdown timed out. Forcing power off."
        Stop-VM -VM $vmCurrent -Confirm:$false | Out-Null
        $vmCurrent = Get-CurrentVM -VM $VM
    }

    if ($vmCurrent.PowerState -ne "PoweredOff") {
        throw "VM '$($vmCurrent.Name)' did not reach PoweredOff state."
    }
}

function Ensure-PoweredOn {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM
    )

    $vmCurrent = Get-CurrentVM -VM $VM
    if ($vmCurrent.PowerState -eq "PoweredOn") {
        return
    }

    Start-VM -VM $vmCurrent -Confirm:$false | Out-Null
}

function Force-PoweredOff {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM
    )

    $vmCurrent = Get-CurrentVM -VM $VM
    if ($vmCurrent.PowerState -eq "PoweredOff") {
        return
    }

    Write-Status "Powering off VM '$($vmCurrent.Name)'..."
    Stop-VM -VM $vmCurrent -Confirm:$false | Out-Null

    $vmCurrent = Get-CurrentVM -VM $VM
    if ($vmCurrent.PowerState -ne "PoweredOff") {
        throw "VM '$($vmCurrent.Name)' did not reach PoweredOff state after hard power off."
    }
}

function Set-EnterFirmwareSetup {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM,

        [Parameter(Mandatory = $true)]
        [bool]$Enabled
    )

    $vmView = Get-CurrentVMView -VM $VM
    $spec = New-Object VMware.Vim.VirtualMachineConfigSpec
    $spec.BootOptions = New-Object VMware.Vim.VirtualMachineBootOptions
    $spec.BootOptions.EnterBIOSSetup = $Enabled

    $taskRef = $vmView.ReconfigVM_Task($spec)
    $taskView = Get-View -Id $taskRef -Server $activeVIServerConnection

    while ($taskView.Info.State -eq "running" -or $taskView.Info.State -eq "queued") {
        Start-Sleep -Seconds 1
        $taskView = Get-View -Id $taskRef -Server $activeVIServerConnection
    }

    if ($taskView.Info.State -ne "success") {
        $errMsg = Get-TaskErrorMessage -TaskError $taskView.Info.Error
        throw "Failed to update boot options: $errMsg"
    }
}

function Set-AuthBypass {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM,

        [Parameter(Mandatory = $true)]
        [bool]$Enabled
    )

    $name = "uefi.allowAuthBypass"
    $existing = Get-AdvancedSetting -Entity $VM -Name $name -ErrorAction SilentlyContinue

    if ($Enabled) {
        if ($existing) {
            Set-AdvancedSetting -AdvancedSetting $existing -Value "TRUE" -Confirm:$false | Out-Null
        }
        else {
            New-AdvancedSetting -Entity $VM -Name $name -Value "TRUE" -Confirm:$false | Out-Null
        }
    }
    elseif ($existing) {
        Remove-AdvancedSetting -AdvancedSetting $existing -Confirm:$false | Out-Null
    }
}

function Parse-DatastorePath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$PathValue
    )

    $normalizedPathValue = [string]$PathValue
    if ($normalizedPathValue -notmatch '^\[(?<ds>[^\]]+)\]\s(?<rel>.+)$') {
        throw "Datastore path '$PathValue' is not in expected format: [datastore] folder/file.vmdk"
    }

    return [ordered]@{
        Datastore = $Matches.ds
        Relative  = $Matches.rel
    }
}

function Resolve-UpdateDiskPathForVm {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM,

        [Parameter(Mandatory = $true)]
        [string]$SourceDiskPath
    )

    $sourceParts = Parse-DatastorePath -PathValue $SourceDiskPath
    $sourceFileName = ($sourceParts.Relative -split '/')[-1]

    $vmView = Get-CurrentVMView -VM $VM
    $vmPath = $vmView.Config.Files.VmPathName
    $vmPathParts = Parse-DatastorePath -PathValue $vmPath
    $vmPathTokens = $vmPathParts.Relative -split '/'

    if ($vmPathTokens.Length -lt 2) {
        throw "Unable to determine VM folder from path '$vmPath'."
    }

    $vmFolder = ($vmPathTokens[0..($vmPathTokens.Length - 2)] -join '/')
    $destinationDiskPath = "[$($vmPathParts.Datastore)] $vmFolder/$sourceFileName"

    if ($destinationDiskPath -eq $SourceDiskPath) {
        Write-Status "$($updateConfig.VariableName) disk already on VM datastore/folder: '$destinationDiskPath'."
        return $destinationDiskPath
    }

    Write-Status "Copying $($updateConfig.VariableName) disk to VM datastore folder..."
    Write-Status "  Source: $SourceDiskPath"
    Write-Status "  Dest:   $destinationDiskPath"

    $datacenterView = ($VM | Get-Datacenter | Select-Object -First 1 | Get-View)
    $serviceInstance = Get-View ServiceInstance
    $vdm = Get-View -Id $serviceInstance.Content.VirtualDiskManager

    try {
        $copyTaskRef = $vdm.CopyVirtualDisk_Task(
            $SourceDiskPath,
            $datacenterView.MoRef,
            $destinationDiskPath,
            $datacenterView.MoRef,
            $null,
            $false
        )

        $copyTask = Get-View -Id $copyTaskRef
        while ($copyTask.Info.State -eq "running" -or $copyTask.Info.State -eq "queued") {
            Start-Sleep -Seconds 2
            $copyTask = Get-View -Id $copyTaskRef
        }

        if ($copyTask.Info.State -ne "success") {
            $copyError = Get-TaskErrorMessage -TaskError $copyTask.Info.Error
            if ($copyError -and $copyError -match "already exists") {
                Write-Status "Destination $($updateConfig.VariableName) disk already exists, reusing it."
            }
            else {
                throw "CopyVirtualDisk_Task failed: $copyError"
            }
        }
    }
    catch {
        $msg = $_.Exception.Message
        if ($msg -match "already exists") {
            Write-Status "Destination $($updateConfig.VariableName) disk already exists, reusing it."
        }
        else {
            throw
        }
    }

    return $destinationDiskPath
}

function Get-VmFolderDiskPath {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM,

        [Parameter(Mandatory = $true)]
        [string]$SourceDiskPath
    )

    $sourceParts = Parse-DatastorePath -PathValue $SourceDiskPath
    $sourceFileName = ($sourceParts.Relative -split '/')[-1]

    $vmView = Get-CurrentVMView -VM $VM
    $vmPath = $vmView.Config.Files.VmPathName
    $vmPathParts = Parse-DatastorePath -PathValue $vmPath
    $vmPathTokens = $vmPathParts.Relative -split '/'

    if ($vmPathTokens.Length -lt 2) {
        throw "Unable to determine VM folder from path '$vmPath'."
    }

    $vmFolder = ($vmPathTokens[0..($vmPathTokens.Length - 2)] -join '/')
    return "[$($vmPathParts.Datastore)] $vmFolder/$sourceFileName"
}

function Remove-VimTaskAndWait {
    param(
        [Parameter(Mandatory = $true)]
        $TaskRef,

        [Parameter(Mandatory = $true)]
        [string]$ActionName
    )

    $taskView = Get-View -Id $TaskRef -Server $activeVIServerConnection
    while ($taskView.Info.State -eq "running" -or $taskView.Info.State -eq "queued") {
        Start-Sleep -Seconds 2
        $taskView = Get-View -Id $TaskRef -Server $activeVIServerConnection
    }

    if ($taskView.Info.State -ne "success") {
        $errMsg = Get-TaskErrorMessage -TaskError $taskView.Info.Error
        throw "$ActionName failed: $errMsg"
    }
}

function Cleanup-UpdateArtifacts {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM,

        [Parameter(Mandatory = $true)]
        [string]$SourceDiskPath,

        [Parameter(Mandatory = $false)]
        [string]$SnapshotNameFilter = "$($updateConfig.SnapshotPrefix)-*"
    )

    $targetPath = Get-VmFolderDiskPath -VM $VM -SourceDiskPath $SourceDiskPath
    $targetLeaf = ((Parse-DatastorePath -PathValue $targetPath).Relative -split '/')[-1]
    $targetStem = [System.IO.Path]::GetFileNameWithoutExtension($targetLeaf)

    # Remove update snapshots before disk detach/delete.
    $snapshots = Get-Snapshot -VM $VM -ErrorAction SilentlyContinue
    if ($snapshots) {
        $targetSnapshots = @($snapshots | Where-Object { $_.Name -like $SnapshotNameFilter })
        if ($targetSnapshots.Count -eq 0) {
            $targetSnapshots = @($snapshots)
        }

        $snapNames = ($targetSnapshots | Select-Object -ExpandProperty Name) -join ", "
        Write-Status "Removing snapshot(s): $snapNames"
        $targetSnapshots | Remove-Snapshot -Confirm:$false | Out-Null
    }

    # Match both base and snapshot-derived secureboot disk names.
    $disksToDetach = @(Get-HardDisk -VM $VM | Where-Object {
        $f = $_.Filename
        if (-not $f) { $f = $_.FileName }
        $f -and (
            $f -eq $targetPath -or
            $f.EndsWith("/$targetLeaf") -or
            $f -match "/$([regex]::Escape($targetStem))(-\d+)?\.vmdk$"
        )
    })

    if ($disksToDetach.Count -gt 0) {
        $detachPaths = ($disksToDetach | ForEach-Object { if ($_.Filename) { $_.Filename } else { $_.FileName } }) -join ", "
        Write-Status "Detaching $($updateConfig.VariableName) disk(s): $detachPaths"
        $disksToDetach | Remove-HardDisk -Confirm:$false -DeletePermanently:$false | Out-Null
    }
    else {
        Write-Status "No attached $($updateConfig.VariableName) disk found to detach."
    }

    $datacenterView = ($VM | Get-Datacenter | Select-Object -First 1 | Get-View)
    $serviceInstance = Get-View ServiceInstance
    $vdm = Get-View -Id $serviceInstance.Content.VirtualDiskManager

    # Delete only the staged update disk in the VM folder.
    Write-Status "Deleting $($updateConfig.VariableName) disk in VM folder: $targetPath"
    try {
        $deleteTaskRef = $vdm.DeleteVirtualDisk_Task($targetPath, $datacenterView.MoRef)
        Remove-VimTaskAndWait -TaskRef $deleteTaskRef -ActionName "DeleteVirtualDisk_Task"
    }
    catch {
        $msg = $_.Exception.Message
        if ($msg -match "Could not find" -or $msg -match "No such file" -or $msg -match "was not found") {
            Write-Status "$($updateConfig.VariableName) disk file already absent in VM folder."
        }
        else {
            throw
        }
    }
}

function Find-UpdateHardDisk {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM,

        [Parameter(Mandatory = $true)]
        [string]$TargetDatastorePath
    )

    $targetParts = Parse-DatastorePath -PathValue $TargetDatastorePath
    $targetRelative = $targetParts.Relative
    $targetLeaf = ($targetRelative -split '/')[-1]

    $allDisks = Get-HardDisk -VM $VM

    $exact = $allDisks | Where-Object {
        ($_.Filename -eq $TargetDatastorePath) -or ($_.FileName -eq $TargetDatastorePath)
    }
    if ($exact) {
        return @($exact)
    }

    $byRelativePath = $allDisks | Where-Object {
        $f = $_.Filename
        if (-not $f) { $f = $_.FileName }
        $f -and $f.EndsWith($targetRelative)
    }
    if ($byRelativePath) {
        return @($byRelativePath)
    }

    $byLeaf = $allDisks | Where-Object {
        $f = $_.Filename
        if (-not $f) { $f = $_.FileName }
        $f -and $f.EndsWith("/$targetLeaf")
    }

    return @($byLeaf)
}

function Get-UpdateDiskScsiAddress {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM,

        [Parameter(Mandatory = $true)]
        [string]$TargetDatastorePath
    )

    $targetParts = Parse-DatastorePath -PathValue $TargetDatastorePath
    $targetRelative = $targetParts.Relative
    $targetLeaf = ($targetRelative -split '/')[-1]

    $vmView = Get-CurrentVMView -VM $VM
    $controllersByKey = @{}
    foreach ($device in $vmView.Config.Hardware.Device) {
        if ($device -is [VMware.Vim.VirtualSCSIController]) {
            $controllersByKey[[int]$device.Key] = $device
        }
    }

    $matches = @($vmView.Config.Hardware.Device | Where-Object {
        ($_ -is [VMware.Vim.VirtualDisk]) -and $_.Backing -and $_.Backing.FileName -and (
            $_.Backing.FileName -eq $TargetDatastorePath -or
            $_.Backing.FileName.EndsWith($targetRelative) -or
            $_.Backing.FileName.EndsWith("/$targetLeaf")
        )
    })

    if ($matches.Count -eq 0) {
        throw "Attached $($updateConfig.VariableName) disk '$TargetDatastorePath' could not be found on VM '$($VM.Name)' after attach."
    }

    if ($matches.Count -gt 1) {
        $paths = ($matches | ForEach-Object { $_.Backing.FileName }) -join ", "
        throw "Attached $($updateConfig.VariableName) disk '$TargetDatastorePath' matched multiple VM disks: $paths"
    }

    $disk = $matches[0]
    $controller = $controllersByKey[[int]$disk.ControllerKey]
    if (-not $controller) {
        throw "Unable to resolve SCSI controller for attached $($updateConfig.VariableName) disk '$TargetDatastorePath'."
    }

    return [pscustomobject]@{
        BusNumber  = [int]$controller.BusNumber
        UnitNumber = [int]$disk.UnitNumber
    }
}

function Move-UpdateDiskToLastScsiUnit {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM,

        [Parameter(Mandatory = $true)]
        [string]$TargetDatastorePath
    )

    $updateDisk = @(Find-UpdateHardDisk -VM $VM -TargetDatastorePath $TargetDatastorePath)
    if ($updateDisk.Count -ne 1) {
        throw "Expected exactly one attached $($updateConfig.VariableName) disk for '$TargetDatastorePath', found $($updateDisk.Count)."
    }

    $vmView = Get-CurrentVMView -VM $VM
    $updateDiskDevice = $updateDisk[0].ExtensionData
    $controllers = @($vmView.Config.Hardware.Device | Where-Object {
        $_ -is [VMware.Vim.VirtualSCSIController]
    } | Sort-Object -Property BusNumber -Descending)

    if ($controllers.Count -eq 0) {
        throw "VM '$($VM.Name)' has no SCSI controllers."
    }

    $targetController = $null
    $targetUnit = $null
    foreach ($controller in $controllers) {
        $usedUnits = @($vmView.Config.Hardware.Device | Where-Object {
            ($_ -is [VMware.Vim.VirtualDisk]) -and
            $_.ControllerKey -eq $controller.Key -and
            $_.Key -ne $updateDiskDevice.Key
        } | ForEach-Object { [int]$_.UnitNumber })

        $maxUnit = 15
        if ($controller -is [VMware.Vim.ParaVirtualSCSIController]) {
            $maxUnit = 64
        }

        $unit = @($maxUnit..0) |
            Where-Object { $_ -ne 7 -and $usedUnits -notcontains $_ } |
            Select-Object -First 1

        if ($null -ne $unit) {
            $targetController = $controller
            $targetUnit = [int]$unit
            break
        }
    }

    if ($null -eq $targetUnit) {
        throw "No available SCSI unit found on existing SCSI controllers for $($updateConfig.VariableName) disk."
    }

    if ([int]$updateDiskDevice.ControllerKey -eq [int]$targetController.Key -and [int]$updateDiskDevice.UnitNumber -eq [int]$targetUnit) {
        Write-Status "$($updateConfig.VariableName) disk already attached at SCSI $($targetController.BusNumber):$targetUnit."
        return
    }

    $spec = New-Object VMware.Vim.VirtualMachineConfigSpec
    $spec.DeviceChange = @(New-Object VMware.Vim.VirtualDeviceConfigSpec)
    $spec.DeviceChange[0].Operation = "edit"
    $spec.DeviceChange[0].Device = $updateDiskDevice
    $spec.DeviceChange[0].Device.ControllerKey = $targetController.Key
    $spec.DeviceChange[0].Device.UnitNumber = [int]$targetUnit

    Write-Status "Moving $($updateConfig.VariableName) disk to SCSI $($targetController.BusNumber):$targetUnit..."
    $taskRef = $vmView.ReconfigVM_Task($spec)
    Remove-VimTaskAndWait -TaskRef $taskRef -ActionName "ReconfigVM_Task move $($updateConfig.VariableName) disk"
}

function New-UsbKeyEvent {
    param(
        [Parameter(Mandatory = $true)]
        [int]$UsbHidCode
    )

    $event = New-Object VMware.Vim.UsbScanCodeSpecKeyEvent
    $event.UsbHidCode = ([int64]$UsbHidCode -shl 16) -bor 7
    $mods = New-Object VMware.Vim.UsbScanCodeSpecModifierType
    $mods.LeftControl = $false
    $mods.LeftShift = $false
    $mods.LeftAlt = $false
    $mods.LeftGui = $false
    $mods.RightControl = $false
    $mods.RightShift = $false
    $mods.RightAlt = $false
    $mods.RightGui = $false
    $event.Modifiers = $mods
    return $event
}

function Send-UsbKeyPress {
    param(
        [Parameter(Mandatory = $true)]
        $VMView,

        [Parameter(Mandatory = $true)]
        [int]$UsbHidCode,

        [Parameter(Mandatory = $false)]
        [int]$Repeat = 1,

        [Parameter(Mandatory = $false)]
        [double]$HoldMs = 100,

        [Parameter(Mandatory = $false)]
        [double]$GapMs = 200,

        [Parameter(Mandatory = $false)]
        [string]$Label = ""
    )

    $spec = New-Object VMware.Vim.UsbScanCodeSpec
    for ($i = 1; $i -le $Repeat; $i++) {
        if ($Label) {
            Write-Status "Sending $Label ($i/$Repeat)"
        }

        $event = New-UsbKeyEvent -UsbHidCode $UsbHidCode
        $spec.KeyEvents = @($event)
        $null = $VMView.PutUsbScanCodes($spec)
        Start-Sleep -Milliseconds ([int]$HoldMs)
        Start-Sleep -Milliseconds ([int]$GapMs)
    }
}

function Wait-Step {
    param(
        [Parameter(Mandatory = $true)]
        [double]$Seconds,

        [Parameter(Mandatory = $false)]
        [string]$Reason = ""
    )

    if ($Reason) {
        Write-Status "Waiting $Seconds sec: $Reason"
    }
    else {
        Write-Status "Waiting $Seconds sec"
    }

    Start-Sleep -Seconds $Seconds
}

function Invoke-PkHidSequence {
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

    # Firmware menu navigation sequence validated for this workflow.
    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.DOWN -Repeat 20 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "DOWN"
    Wait-Step -Seconds 1.0 -Reason "after 20 DOWN"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.UP -Repeat 2 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "UP"
    Wait-Step -Seconds $StepWaitSec -Reason "after 2 UP"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.ENTER -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "ENTER"
    Wait-Step -Seconds $StepWaitSec -Reason "after first ENTER"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.DOWN -Repeat 3 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "DOWN"
    Wait-Step -Seconds $StepWaitSec -Reason "after 3 DOWN"

    for ($enterIdx = 1; $enterIdx -le 4; $enterIdx++) {
        Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.ENTER -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "ENTER"
        if ($enterIdx -lt 4) {
            Wait-Step -Seconds $StepWaitSec -Reason "after ENTER $enterIdx"
        }
    }

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.DOWN -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "DOWN"
    Wait-Step -Seconds 1.0 -Reason "Select cert disk"

    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.ENTER -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "ENTER"
    Wait-Step -Seconds $StepWaitSec -Reason "after additional ENTER"
    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.DOWN -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "DOWN"
    Wait-Step -Seconds $StepWaitSec -Reason "after additional 1 DOWN"
    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.ENTER -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "ENTER"
    Wait-Step -Seconds $StepWaitSec -Reason "Select file"
    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.DOWN -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "DOWN"
    Wait-Step -Seconds 1.0 -Reason "Select Commit Changes and Exit"
    Send-UsbKeyPress -VMView $vmView -UsbHidCode $hid.ENTER -Repeat 1 -HoldMs $KeyHoldMs -GapMs $InterKeyMs -Label "ENTER"
    Wait-Step -Seconds $StepWaitSec -Reason "FIRE!"
}

function Invoke-KekHidSequence {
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

function Invoke-HidSequence {
    param(
        [Parameter(Mandatory = $true)]
        [VMware.VimAutomation.ViCore.Types.V1.Inventory.VirtualMachine]$VM
    )

    if ($UpdateType -eq "KEK") {
        Invoke-KekHidSequence -VM $VM
    }
    else {
        Invoke-PkHidSequence -VM $VM
    }
}

function Invoke-SecureBootUpdateForVm {
    param(
        [Parameter(Mandatory = $true)]
        [psobject]$Target
    )

    $script:currentVMName = $Target.VMName
    $script:runId = [Guid]::NewGuid().ToString()
    $script:snapshotCreatedAtUtc = $null
    $script:status = "started"
    $script:failureMessage = $null
    $script:sourceDiskPath = $Target.DiskPath
    $script:attachDiskPath = $Target.DiskPath

    try {
        $vm = Resolve-VM -Name $Target.VMName -VIServer $activeVIServerConnection

        if ($CleanupArtifactsOnly) {
            Write-Status "Running cleanup-only mode for VM '$($Target.VMName)'..."
        Cleanup-UpdateArtifacts -VM $vm -SourceDiskPath $sourceDiskPath
            $script:status = "success"
            Write-Status "Cleanup-only workflow completed for VM '$($Target.VMName)'."
            return [pscustomobject]@{
                VMName = $Target.VMName
                Status = $status
                Error  = $null
            }
        }

        $existingSnapshots = Get-Snapshot -VM $vm -ErrorAction SilentlyContinue
        if ($existingSnapshots) {
            $snapshotList = ($existingSnapshots | Select-Object -ExpandProperty Name) -join ", "
            $script:status = "aborted"
            Write-StatusError "VM '$($Target.VMName)' already has snapshot(s): $snapshotList. Aborting."
            Write-RunLog -Status $status -ErrorMessage "Existing snapshots found: $snapshotList" -SnapshotNameValue $Target.SnapshotName
            return [pscustomobject]@{
                VMName = $Target.VMName
                Status = $status
                Error  = "Existing snapshots found: $snapshotList"
            }
        }

        Ensure-PoweredOff -VM $vm

        $script:attachDiskPath = Resolve-UpdateDiskPathForVm -VM $vm -SourceDiskPath $sourceDiskPath

        Write-Status "Attaching $($updateConfig.VariableName) disk '$attachDiskPath'..."
        $updateDiskExisting = @(Find-UpdateHardDisk -VM $vm -TargetDatastorePath $attachDiskPath)
        if ($updateDiskExisting.Count -eq 0) {
            New-HardDisk -VM $vm -DiskPath $attachDiskPath -Confirm:$false | Out-Null
        }
        else {
            Write-Status "$($updateConfig.VariableName) disk already attached, continuing."
        }

        Move-UpdateDiskToLastScsiUnit -VM $vm -TargetDatastorePath $attachDiskPath

        $updateDiskScsiAddress = Get-UpdateDiskScsiAddress -VM $vm -TargetDatastorePath $attachDiskPath
        Write-Status "$($updateConfig.VariableName) disk attached at SCSI $($updateDiskScsiAddress.BusNumber):$($updateDiskScsiAddress.UnitNumber)."

        Write-Status "Creating snapshot '$($Target.SnapshotName)'..."
        New-Snapshot -VM $vm -Name $Target.SnapshotName -Description $updateConfig.SnapshotDescription -Memory:$false -Quiesce:$false | Out-Null
        $script:snapshotCreatedAtUtc = (Get-Date).ToUniversalTime().ToString("o")
        Write-RunLog -Status "snapshot_created" -SnapshotCreatedUtc $snapshotCreatedAtUtc -SnapshotNameValue $Target.SnapshotName

        Write-Status "Setting uefi.allowAuthBypass=TRUE..."
        Set-AuthBypass -VM $vm -Enabled $true

        Write-Status "Forcing next boot into firmware setup..."
        Set-EnterFirmwareSetup -VM $vm -Enabled $true

        Write-Status "Powering on VM '$($Target.VMName)'..."
        Ensure-PoweredOn -VM $vm

        Write-Status "Running HID enrollment sequence..."
        Invoke-HidSequence -VM $vm

        Force-PoweredOff -VM $vm

        Write-Status "Removing uefi.allowAuthBypass..."
        Set-AuthBypass -VM $vm -Enabled $false

        Write-Status "Clearing forced firmware setup flag..."
        Set-EnterFirmwareSetup -VM $vm -Enabled $false

        Write-Status "Detaching $($updateConfig.VariableName) disk '$attachDiskPath'..."
        $postUpdateSnapshots = Get-Snapshot -VM $vm -ErrorAction SilentlyContinue
        if ($postUpdateSnapshots) {
            Write-StatusWarning "Skipping $($updateConfig.VariableName) disk detach: snapshot(s) exist. Remove snapshot(s) first, then detach the disk."
        }
        else {
            $updateDisk = @(Find-UpdateHardDisk -VM $vm -TargetDatastorePath $attachDiskPath)

            if ($updateDisk.Count -eq 1) {
                $updateDisk | Remove-HardDisk -Confirm:$false -DeletePermanently:$false | Out-Null
            }
            elseif ($updateDisk.Count -gt 1) {
                $paths = ($updateDisk | ForEach-Object { if ($_.Filename) { $_.Filename } else { $_.FileName } }) -join ", "
                Write-StatusWarning "Multiple matching $($updateConfig.VariableName) disks found: $paths. Remove manually to avoid detaching the wrong disk."
            }
            else {
                Write-StatusWarning "$($updateConfig.VariableName) disk not found by path. Remove manually if still attached."
            }
        }

        Write-Status "Powering on VM '$($Target.VMName)'..."
        Ensure-PoweredOn -VM $vm

        Set-FixedTag -VM $vm

        $script:status = "success"
        Write-Status "$($updateConfig.VariableName) update workflow completed for VM '$($Target.VMName)'."
        return [pscustomobject]@{
            VMName = $Target.VMName
            Status = $status
            Error  = $null
        }
    }
    catch {
        $script:status = "failed"
        $script:failureMessage = $_.Exception.Message
        Write-StatusError "VM '$($Target.VMName)' failed: $failureMessage"
        return [pscustomobject]@{
            VMName = $Target.VMName
            Status = $status
            Error  = $failureMessage
        }
    }
    finally {
        if ($status -ne "aborted") {
            Write-RunLog -Status $status -ErrorMessage $failureMessage -SnapshotCreatedUtc $snapshotCreatedAtUtc -SnapshotNameValue $Target.SnapshotName
        }
    }
}

$cred = Get-LoginCredential -User $Username -Pass $Password
$targets = @(Get-TargetVmSpecs -SingleVMName $VMName -CsvFilePath $CsvPath)

try {
    $existingConnection = @(Get-ConnectedVIServer -ServerName $VCServer)
    if ($existingConnection.Count -gt 0) {
        $activeVIServerConnection = $existingConnection[0]
        $VCServer = Get-VIServerName -Server $activeVIServerConnection
        Write-Status "Using existing vCenter connection to '$VCServer'."
        $Username = $null
        $Password = $null
        $cred = $null
    }
    else {
        if (-not $VCServer) {
            $existingConnection = @(Get-ConnectedVIServer)
            if ($existingConnection.Count -eq 1) {
                $activeVIServerConnection = $existingConnection[0]
                $VCServer = Get-VIServerName -Server $activeVIServerConnection
                Write-Status "Using existing vCenter connection to '$VCServer'."
            }
            elseif ($existingConnection.Count -gt 1) {
                throw "Multiple vCenter connections are already open. Pass -VCServer to choose which one to use."
            }
            else {
                throw "VCServer is required when no existing vCenter connection is available. Pass -VCServer or set VC_SERVER."
            }
        }

        if ($cred) {
            $activeVIServerConnection = Connect-VIServer -Server $VCServer -Credential $cred
            $openedVIServerConnection = $true
        }
        elseif ($Username) {
            try {
                $activeVIServerConnection = Connect-VIServer -Server $VCServer -User $Username -ErrorAction Stop
                $openedVIServerConnection = $true
            }
            catch {
                throw "Unable to authenticate for '$Username' on '$VCServer'. Provide -Password, set VC_PASS, or save credentials in PowerCLI credential store."
            }
        }
        else {
            throw "No existing vCenter connection was found in this PowerShell process, and no credentials were provided. If you are starting the script with 'pwsh -NoProfile -File', pass -Username/-Password (or set VC_USER/VC_PASS), or run it from the same PowerShell session that already has an active Connect-VIServer connection."
        }
    }

    if (-not $activeVIServerConnection) {
        throw "Unable to resolve an active vCenter connection for '$VCServer'."
    }

    foreach ($target in $targets) {
        Write-Status "Starting VM '$($target.VMName)'..."
        $batchResults += @(Invoke-SecureBootUpdateForVm -Target $target)
    }

    $failedTargets = @($batchResults | Where-Object { $_.Status -eq "failed" })
    $abortedTargets = @($batchResults | Where-Object { $_.Status -eq "aborted" })
    $successfulTargets = @($batchResults | Where-Object { $_.Status -eq "success" })

    Write-Status "Batch summary: $($successfulTargets.Count) succeeded, $($abortedTargets.Count) aborted, $($failedTargets.Count) failed."

    if ($failedTargets.Count -gt 0 -or $abortedTargets.Count -gt 0) {
        $failedNames = @($failedTargets + $abortedTargets | Select-Object -ExpandProperty VMName)
        throw "One or more VM operations did not complete successfully: $($failedNames -join ', ')"
    }
}
catch {
    $status = "failed"
    $failureMessage = $_.Exception.Message
    Write-StatusError $failureMessage
    throw
}
finally {
    if ($openedVIServerConnection -and $activeVIServerConnection) {
        Disconnect-VIServer -Server $activeVIServerConnection -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    }
}
