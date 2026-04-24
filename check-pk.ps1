param(
    [Parameter(Mandatory = $false)]
    [string]$VCServer,

    [Parameter(Mandatory = $false)]
    [string]$Username,

    [Parameter(Mandatory = $false)]
    [SecureString]$Password
,
    [Parameter(Mandatory = $false)]
    [string]$CsvPath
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

if (Get-Command Set-PowerCLIConfiguration -ErrorAction SilentlyContinue) {
    Set-PowerCLIConfiguration -Scope Session -InvalidCertificateAction Ignore -Confirm:$false | Out-Null
}

function Get-VIServerName {
    param(
        [Parameter(Mandatory = $true)]
        $Server
    )

    $nameProperty = $Server.PSObject.Properties["Name"]
    if ($nameProperty) {
        return [string]$nameProperty.Value
    }

    return [string]$Server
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

    if ($ServerName) {
        return @($connectedServers | Where-Object { (Get-VIServerName -Server $_) -eq $ServerName } | Select-Object -First 1)
    }

    return $connectedServers
}

$openedVIServerConnection = $false
$activeVIServerConnection = $null

try {
    $existingConnection = @(Get-ConnectedVIServer -ServerName $VCServer)
    if ($existingConnection.Count -gt 0) {
        $activeVIServerConnection = $existingConnection[0]
    }
    else {
        if (-not $VCServer) {
            $existingConnection = @(Get-ConnectedVIServer)
            if ($existingConnection.Count -eq 1) {
                $activeVIServerConnection = $existingConnection[0]
            }
            elseif ($existingConnection.Count -gt 1) {
                throw "Multiple vCenter connections are already open. Pass -VCServer to choose which one to use."
            }
            else {
                throw "Not connected to vCenter. Pass -VCServer or set VC_SERVER."
            }
        }

        if (-not $activeVIServerConnection) {
            if ($Username -and $Password) {
                $credential = New-Object System.Management.Automation.PSCredential($Username, $Password)
                $activeVIServerConnection = Connect-VIServer -Server $VCServer -Credential $credential
            }
            elseif ($Username -and -not $Password) {
                $activeVIServerConnection = Connect-VIServer -Server $VCServer -User $Username
            }
            elseif (-not $Username -and $Password) {
                throw "Password was provided without Username. Provide both, or neither."
            }
            else {
                $activeVIServerConnection = Connect-VIServer -Server $VCServer
            }

            $openedVIServerConnection = $true
        }
    }

    if ($CsvPath) {
        $resolvedCsvPath = Resolve-Path -Path $CsvPath -ErrorAction Stop
        $csvRows = @(Import-Csv -Path $resolvedCsvPath)
        if ($csvRows.Count -eq 0) {
            throw "CSV file '$resolvedCsvPath' does not contain any rows."
        }

        $Report = foreach ($row in $csvRows) {
            $vmNameProperty = $row.PSObject.Properties["VMName"]
            if (-not $vmNameProperty -or [string]::IsNullOrWhiteSpace([string]$vmNameProperty.Value)) {
                throw "CSV file '$resolvedCsvPath' must contain a non-empty 'VMName' column for every row."
            }

            $targetVmName = [string]$vmNameProperty.Value
            $vm = Get-VM -Name $targetVmName -Server $activeVIServerConnection -ErrorAction SilentlyContinue | Select-Object -First 1
            if (-not $vm) {
                [PSCustomObject]@{
                    VMName      = $targetVmName
                    PowerState  = "N/A"
                    Firmware    = "N/A"
                    SecureBoot  = "N/A"
                    FixedStatus = "VM Not Found"
                }
                continue
            }

            $vmView = Get-View -Id $vm.Id -Server $activeVIServerConnection -Property Name, Config.Firmware, Config.BootOptions, Summary.Runtime.PowerState
            $hasPkFixedTag = @(Get-TagAssignment -Entity $vm -Server $activeVIServerConnection -ErrorAction SilentlyContinue | Where-Object {
                $_.Tag.Name -eq "PK-Fixed"
            }).Count -gt 0

            $isAffected = $vmView.Config.Firmware -eq "efi" -and $vmView.Config.BootOptions.EfiSecureBootEnabled -eq $true

            [PSCustomObject]@{
                VMName      = $vmView.Name
                PowerState  = $vmView.Summary.Runtime.PowerState
                Firmware    = $vmView.Config.Firmware
                SecureBoot  = $vmView.Config.BootOptions.EfiSecureBootEnabled
                FixedStatus = if (-not $isAffected) { "Not Affected" } elseif ($hasPkFixedTag) { "Fixed" } else { "Not Fixed" }
            }
        }

        Write-Host "Target VM count: $(@($Report).Count)"
    }
    else {
        $AffectedVMs = Get-VM -Server $activeVIServerConnection | Get-View -Property Name, Config.Firmware, Config.BootOptions, Runtime.Host, Summary.Runtime.PowerState | Where-Object {
            $_.Config.Firmware -eq "efi" -and
            $_.Config.BootOptions.EfiSecureBootEnabled -eq $true
        }

        $Report = foreach ($vmView in $AffectedVMs) {
            $vm = Get-VM -Id $vmView.MoRef -Server $activeVIServerConnection
            $hasPkFixedTag = @(Get-TagAssignment -Entity $vm -Server $activeVIServerConnection -ErrorAction SilentlyContinue | Where-Object {
                $_.Tag.Name -eq "PK-Fixed"
            }).Count -gt 0

            [PSCustomObject]@{
                VMName      = $vmView.Name
                PowerState  = $vmView.Summary.Runtime.PowerState
                Firmware    = $vmView.Config.Firmware
                SecureBoot  = $vmView.Config.BootOptions.EfiSecureBootEnabled
                FixedStatus = if ($hasPkFixedTag) { "Fixed" } else { "Not Fixed" }
            }
        }

        Write-Host "Affected VM count: $(@($Report).Count)"
    }

    if (@($Report).Count -gt 0) {
        $header = "{0,-30} {1,-12} {2,-10} {3,-12} {4,-10}" -f `
            "VMName", "PowerState", "Firmware", "SecureBoot", "Status"
        Write-Host $header
        Write-Host ("-" * $header.Length)

        foreach ($vm in $Report) {
            $line = "{0,-30} {1,-12} {2,-10} {3,-12} {4,-10}" -f `
                $vm.VMName, $vm.PowerState, $vm.Firmware, $vm.SecureBoot, $vm.FixedStatus

            if ($vm.FixedStatus -eq "Fixed") {
                Write-Host $line -ForegroundColor Green
            }
            else {
                Write-Host $line -ForegroundColor Red
            }
        }
    }
    else {
        if ($CsvPath) {
            Write-Host "No target VMs found in report."
        }
        else {
            Write-Host "No affected VMs found."
        }
    }
}
finally {
    if ($openedVIServerConnection -and $activeVIServerConnection) {
        Disconnect-VIServer -Server $activeVIServerConnection -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    }
}

# Optional: Export to CSV
# $Report | Export-Csv -Path "Affected_SecureBoot_VMs.csv" -NoTypeInformation
