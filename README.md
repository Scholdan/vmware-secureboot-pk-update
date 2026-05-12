# vmware-secureboot-pk-update

PowerCLI automation for VMware Secure Boot Platform Key (PK) enrollment with snapshot-aware safety checks, HID firmware navigation, and artifact cleanup.

## Features

- Pre-checks VM snapshot state before starting.
- Copies PK VMDK to the target VM datastore folder.
- Attaches PK disk, creates snapshot, and enables required EFI settings.
- Sends USB HID keystrokes to drive firmware enrollment menus.
- Cleans up EFI settings and restores normal boot behavior.
- Supports cleanup-only mode to remove snapshots, detach disk, and delete staged PK VMDK.
- Adds a `PK-Fixed` vCenter tag to mark completed VMs.
- Writes append-only JSONL run logs.
- Supports single VM or batch mode via CSV.
- Reuses existing vCenter connection if already connected.

## Requirements

- PowerShell 7+
- VMware PowerCLI (`VMware.PowerCLI`)
- vCenter permissions for:
  - VM reconfiguration
  - Snapshot create/remove
  - Virtual disk copy/delete

## Scripts

- `Invoke-PkUpdate.ps1` - Main workflow
- `Invoke-KekUpdate.ps1` - Separate KEK update workflow
- `check-pk.ps1` - Status checker (lists UEFI VMs and their PK-Fixed tag status)

## Environment Variables

Optional environment-based configuration:

- `VC_SERVER`
- `VC_USER`
- `VC_PASS`
- `PK_VMDK_PATH`
- `SECUREBOOT_DISK_PATH` for `Invoke-KekUpdate.ps1`

Linux/macOS shell example:

```bash
export VC_SERVER="vcenter.example.local"
export VC_USER="administrator@vsphere.local"
read -rsp 'vCenter password: ' VC_PASS; echo
export VC_PASS
export PK_VMDK_PATH='[iso] secureboot.vmdk'
export SECUREBOOT_DISK_PATH='[iso] securebootkek.vmdk'
```

Windows PowerShell example:

```powershell
$env:VC_SERVER = "vcenter.example.local"
$env:VC_USER = "administrator@vsphere.local"
$env:VC_PASS = Read-Host "vCenter password"
$env:PK_VMDK_PATH = "[iso] secureboot.vmdk"
$env:SECUREBOOT_DISK_PATH = "[iso] securebootkek.vmdk"
```

## Usage

`Invoke-PkUpdate.ps1` does not prompt for credentials when started with `-File`.
Use one of these approaches:

1. Connect first in the same PowerShell process (`Connect-VIServer ...`) and then run the script.
2. Pass `-VCServer`, `-Username`, and `-Password`.
3. Set `VC_SERVER`, `VC_USER`, and `VC_PASS` environment variables.

Important: set environment variables in the same shell/process family that launches `pwsh`.
`export` in WSL/bash does not populate `$env:*` in Windows PowerShell sessions (and vice versa).

Path style note:

- Linux/macOS shells typically use `./Invoke-PkUpdate.ps1`.
- Windows PowerShell typically uses `.\Invoke-PkUpdate.ps1`.

### Single VM Mode

Run full PK update workflow:

```bash
pwsh -NoProfile -File ./Invoke-PkUpdate.ps1 -VCServer "vcenter.example.local" -VMName "target-vm"
```

Windows PowerShell equivalent:

```powershell
.\Invoke-PkUpdate.ps1 -VCServer "vcenter.example.local" -VMName "target-vm" -Username "administrator@vsphere.local" -Password (Read-Host "vCenter password" -AsSecureString)
```

Run cleanup-only mode:

```bash
pwsh -NoProfile -File ./Invoke-PkUpdate.ps1 -VCServer "vcenter.example.local" -VMName "target-vm" -CleanupArtifactsOnly
```

Override PK disk path directly:

```bash
pwsh -NoProfile -File ./Invoke-PkUpdate.ps1 -VCServer "vcenter.example.local" -VMName "target-vm" -PkDiskPath "[iso] secureboot.vmdk"
```

Run the separate KEK update workflow using the same certificate disk path:

```bash
pwsh -NoProfile -File ./Invoke-KekUpdate.ps1 -VCServer "vcenter.example.local" -VMName "target-vm" -DiskPath "[iso] securebootkek.vmdk"
```

### Batch Mode (CSV)

Create a CSV file with the following columns:

- `VMName` (required)
- `PkDiskPath` (optional - defaults to global `-PkDiskPath`)
- `SnapshotName` (optional - auto-generated if omitted)

For `Invoke-KekUpdate.ps1`, use `DiskPath` instead of `PkDiskPath`:

- `VMName` (required)
- `DiskPath` (optional - defaults to global `-DiskPath`)
- `SnapshotName` (optional - auto-generated if omitted)

Example `vms.csv`:

```csv
VMName,PkDiskPath,SnapshotName
vmware-linux,[iso] secureboot.vmdk,pre-pk-update-vmware-linux-20260410
webserver-01,[iso] secureboot.vmdk,
db-server-02,
```

Example KEK CSV:

```csv
VMName,DiskPath,SnapshotName
vmware-linux,[iso] securebootkek.vmdk,pre-kek-update-vmware-linux-20260410
webserver-01,[iso] securebootkek.vmdk,
db-server-02,
```

Run batch mode:

```bash
pwsh -NoProfile -File ./Invoke-PkUpdate.ps1 -VCServer "vcenter.example.local" -CsvPath "./vms.csv"
```

Run KEK batch mode:

```bash
pwsh -NoProfile -File ./Invoke-KekUpdate.ps1 -VCServer "vcenter.example.local" -CsvPath "./kek-vms.csv"
```

Batch behavior:

- The script processes each VM row in order and prints a batch summary at the end.
- If any VM fails or is aborted, the script throws at the end so automation can detect a non-success run.

### Connection Reuse

If you already have an active vCenter connection in your PowerShell session, you can omit `-VCServer`.
This only works when `Connect-VIServer` and `Invoke-PkUpdate.ps1` run in the same PowerShell process/session:

```powershell
Connect-VIServer -Server "vcenter.example.local"  # once
.\Invoke-PkUpdate.ps1 -VMName "target-vm"  # reuses the same PowerShell session connection
```

## PK Disk Preparation (VMDK)

Prepare a temporary 128 MB FAT32 disk that contains the Microsoft PK certificate (`WindowsOEMDevicesPK.der`).

Linux (Ubuntu/Debian) example:

```bash
# identify new disk (example /dev/sdb)
lsblk

# format as FAT32
sudo mkfs.vfat -F 32 -n KEYUPDATE /dev/sdb

# mount and copy certificate
sudo mkdir -p /mnt/keys
sudo mount /dev/sdb /mnt/keys
sudo cp WindowsOEMDevicesPK.der /mnt/keys/

# unmount when done
sudo umount /mnt/keys
```

Windows example:

- Add a 128 MB disk.
- Format as FAT32 (Disk Management or `format /FS:FAT32 X:`).
- Copy `WindowsOEMDevicesPK.der` to the new volume.

Then place or upload the prepared VMDK in a datastore and set `PK_VMDK_PATH`.

For KEK updates, copy `KEK-2023.der` to the same FAT32 disk and run `Invoke-KekUpdate.ps1` with `-DiskPath` or `SECUREBOOT_DISK_PATH`.

## Tagging

On successful completion, the script adds a vCenter tag (`PK-Fixed`) to the VM in the category `PK Update Status`. This helps track which VMs have been updated.

`Invoke-KekUpdate.ps1` assigns `KEK-Fixed` in the `KEK Update Status` category.

## Status Checker

Run `check-pk.ps1` to list all UEFI VMs with Secure Boot enabled and their `PK-Fixed` status:

```bash
pwsh -NoProfile -File ./check-pk.ps1
```

To check only specific VMs from a CSV:

```bash
pwsh -NoProfile -File ./check-pk.ps1 -VCServer "vcenter.example.local" -CsvPath "./vms.csv"
```

CSV format:

```csv
VMName
vmware-linux
webserver-01
```

`check-pk.ps1` also requires either an active `Connect-VIServer` connection in the same session or `VC_SERVER`/`VC_USER`/`VC_PASS` to be set first.

## Troubleshooting

If you see this error:

`No existing vCenter connection was found in this PowerShell process, and no credentials were provided.`

it means the script started without reusable `Connect-VIServer` context and without credentials.
Fix by either connecting first in the same shell, or by passing `-Username`/`-Password` (or setting `VC_USER`/`VC_PASS`).

Quick check:

```bash
pwsh -NoProfile -Command '"VC_SERVER=$env:VC_SERVER"; "VC_USER=$env:VC_USER"; "VC_PASS_SET=$([bool]$env:VC_PASS)"'
```

If any value is missing, set it in the shell where you run `pwsh -File`.

## Logging

Default log file:

- `./pk-update-log.jsonl`

Each run appends one JSON line including status, VM, vCenter, snapshot info, disk paths, and error details.

## Safety Notes

- Keep the pre-update snapshot until validation is complete.
- VMware does not allow detaching a disk that is part of an active snapshot chain.
- Cleanup mode removes snapshots and then detaches/deletes staged PK disk artifacts without changing VM power state.

## License

MIT

## Reference

- Broadcom KB: <https://knowledge.broadcom.com/external/article/423919/manual-update-of-secure-boot-variables-i.html>
