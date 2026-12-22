# Try Basalt in QEMU

Boot the x86_64 Base OS, inspect the running services and shut down. This VM uses a RAM disk, temporary firmware settings and no network. Nothing you write in the guest survives a restart.

## Before you start

Use a Linux x86_64 host with `qemu-system-x86_64` and OVMF. The command below uses the firmware files in `/usr/share/edk2/x64/`. If your distribution puts them elsewhere, adjust both paths. The example uses KVM. [Software emulation](#if-the-vm-does-not-start) also works.

Run the commands from the repository root. If you already have `artifacts/basalt-base-x64.iso`, [skip to boot](#boot-the-console).

## Build the x64 image

Install the [.NET 11 SDK](../global.json), Clang, LLD, LLVM, GCC and Rust. The build restores the [G#](https://github.com/davidobando/gsharp) SDK through NuGet.

```sh
dotnet restore build/Basalt.Toolchain.csproj
dotnet run --project tools/Basalt.ImageBuilder/Basalt.ImageBuilder.csproj -c Release -- --arch x64
```

Use `artifacts/basalt-base-x64.iso` for this session. The build uses development signing keys. Keep the image in a disposable VM.

## Boot the console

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

Wait for `[PASS] BOOT_READY` in the same terminal. Enter each command separately.

| Command | What to look for |
| --- | --- |
| `system status` | Four CPUs, `iommu disabled` and `RAMDisk` |
| `service list` | `BLK.NVME` and `FS.ROOT` online, `HID.IN` stopped |
| `pkg list` | An empty list on the fresh RAM disk |
| `system halt` | QEMU stops and returns you to the host shell |

The VM has no IOMMU, so Basalt keeps PCIe drivers disabled. The NVMe service provides the RAM disk. The console reads from the serial port. QEMU returns exit code 33 on a normal halt because this command uses its debug exit device.

## If the VM does not start

- **KVM unavailable.** Check access to `/dev/kvm`. For software emulation, replace `-accel kvm -cpu host,+x2apic,+tsc-deadline` with `-accel tcg -cpu max`.
- **Firmware file missing.** Use a matching pair of 4 MB OVMF code and variables files from the same firmware package.
- **No graphical window.** The example uses a serial console. Enter commands in the terminal that started QEMU.

[How Basalt works](architecture.md) · [Build and test both architectures](verification.md)
