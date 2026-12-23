# Try Basalt in QEMU

Boot the x86_64 Base OS, inspect the running services and shut down. You can run it from a temporary RAM disk or install it onto a virtual NVMe drive inside a disposable VM.

## Before you start

Install `qemu-system-x86_64` and OVMF on Linux, macOS or Windows. The manual command below uses `/usr/share/edk2/x64/` on Linux. Adjust both paths if your distribution stores OVMF elsewhere.

Run commands from the repository root. If you already have `artifacts/basalt-base-x64.iso` or a downloaded release ISO, [skip to boot](#boot-the-console) and use its path in the commands below.

## Build the x64 image

On a Linux x86_64 host, install the [.NET 11 SDK](../global.json), Clang and LLD. The build restores the [G#](https://github.com/davidobando/gsharp) SDK through NuGet.

```sh
dotnet restore build/Basalt.Toolchain.csproj
dotnet run --project tools/Basalt.ImageBuilder/Basalt.ImageBuilder.csproj -c Release -- --arch x64 --base-only
```

This creates `artifacts/basalt-base-x64.iso` using development signing keys. Keep development images in a disposable VM.

## Boot the console

### Persistent virtual NVMe disk (recommended)

The launcher scripts enable an IOMMU and attach a blank virtual NVMe disk alongside the ISO. The console reports the blank disk on first boot. Run `install run` to install to it, then `system halt`. Start the launcher again to boot from the installed disk. A `system reboot` also closes the VM because the launcher uses the QEMU `-no-reboot` option.

Linux and macOS:

```sh
bash scripts/run-qemu.sh --iso artifacts/basalt-base-x64.iso
```

Windows (PowerShell):

```powershell
.\scripts\run-qemu.ps1 -Iso artifacts\basalt-base-x64.iso
```

VMware has not been tested. [basalt-vmware-x64.vmx](../scripts/basalt-vmware-x64.vmx) is a starting profile. Create an NVMe virtual disk named `basalt-x64.vmdk` next to it and point the CD-ROM drive at the x64 ISO.

### Temporary RAM disk only

This manual Linux KVM command attaches only the read-only ISO with no persistent disk, no IOMMU and no network. Nothing you write survives a restart.

```sh
qemu-system-x86_64 \
  -nodefaults -display none -vga std -monitor none -serial stdio -no-reboot \
  -machine q35,i8042=off -accel kvm -cpu host,+x2apic,+tsc-deadline -smp 4 -m 512M \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/edk2/x64/OVMF_CODE.4m.fd \
  -drive if=pflash,format=raw,snapshot=on,file=/usr/share/edk2/x64/OVMF_VARS.4m.fd \
  -drive if=none,id=base,format=raw,readonly=on,file=artifacts/basalt-base-x64.iso \
  -device virtio-blk-pci,drive=base,bootindex=1 -boot strict=on \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
```

Wait for `[PASS] BOOT_READY` in the terminal, then enter commands one at a time.

| Command | What to look for |
| --- | --- |
| `system version` | OS name, release version, build commit and architecture |
| `system status` | Version, CPUs, IOMMU state (`disabled` without VT-d) and storage backend |
| `service list` | `BLK.NVME` and `FS.ROOT` online (`HID.IN` stopped without IOMMU) |
| `pkg list` | An empty list on a fresh system |
| `install run` | Installs to a blank NVMe disk or free GPT space when an IOMMU is active. Use `install run target:ahci` for a SATA disk |
| `system halt` | Stops QEMU and returns you to the host shell |

Without an IOMMU, Basalt keeps PCIe drivers disabled and the NVMe service provides a RAM disk. QEMU returns exit code 33 on a normal halt when its debug exit device is attached.

## Disk safety and reinstall behavior

- **Refused disks.** `install run` refuses MBR disks, damaged or unsupported GPT tables, disks with non-zero trailing data past `AlternateLBA`, raw unpartitioned filesystems, and unreadable or non-512-byte disks without writing anything. Use `install inspect` to check layout, size and serial, and pass `install run target:nvme confirm:erase` (or `target:ahci`) only when you want to erase the entire target disk. Blank-disk detection scans the first 1 MB and last 1 MB of a disk, so unpartitioned data stored only in the middle is not detected.
- **Reinstalling preserves data.** Reinstalling onto an existing Basalt disk keeps the BasaltFS partition and user files intact while updating the EFI boot files.
- **Shared EFI fallback loader.** If another operating system installed `\EFI\BOOT\BOOTX64.EFI` (or `BOOTAA64.EFI`), the installer saves it as `BOOTX64.OLD` (or `BOOTAA64.OLD`) before installing Basalt. To restore the prior loader, rename the `.OLD` file back to `.EFI` on the EFI System Partition.
- **Unrecognized BasaltFS partitions.** If a BasaltFS partition is not recognized at boot, `FS.EXE` leaves it untouched, starts in temporary RAM storage and prints a notice on screen and serial. Run `volume format confirm:yes` only if you want to erase that partition and start fresh.

## If the VM does not start

- **KVM unavailable.** Check access to `/dev/kvm`. For software emulation, replace `-accel kvm -cpu host,+x2apic,+tsc-deadline` with `-accel tcg -cpu max`.
- **Firmware file missing.** Use a matching pair of 4 MB OVMF code and variables files from the same firmware package.
- **No graphical window.** The manual command uses a serial console. Enter commands in the terminal that started QEMU.

[How Basalt works](architecture.md) · [Build and test both architectures](verification.md)
