# Build and verify Basalt

Use a Linux x64 host. Run the commands from the repository root. Keep the generated images and test keys in a disposable environment.

## Check the inventory

Install Bash, Python 3 and the .NET 11 SDK specified in [global.json](../global.json). The SDK pin allows the latest patch in the same feature band. Restore uses [NuGet.org](../NuGet.Config).

```sh
bash scripts/verify.sh catalog
```

Look for `catalog passed all gates`. This mode checks document style, project inventory, source references, console nouns and any staged Base OS service directories. It can pass with open release items and without building or booting an image.

## Build both images and run the suite

| Dependency | Used for |
| --- | --- |
| `Gsharp.NET.Sdk` 0.6.85 and `gslint` on PATH or in `~/.local/bin` | Compile and lint G# services |
| Clang, LLD (`lld-link`, `ld.lld`), LLVM (`llvm-ar`, `llvm-objdump`), GCC toolchain and `rustc` | Native code, binary audits and verification guests |
| `qemu-system-x86_64` with KVM access, IOMMU and GPU device models | x64 boot, isolation, installer and timing checks |
| `OVMF_CODE.4m.fd`, `OVMF_CODE.secboot.4m.fd` and `OVMF_VARS.4m.fd` under `/usr/share/edk2/x64/` | UEFI and Secure Boot checks |
| `qemu-system-aarch64` and AArch64 EDK II firmware | Live ARM64 tests. See [firmware paths](../tools/Basalt.Verify/QemuArm64CheckRunner.cs) |

```sh
dotnet restore build/Basalt.Toolchain.csproj
bash scripts/verify.sh
```

The [runner](../tools/Basalt.Verify/VerifyProgram.cs) runs host tests, builds the images twice for comparison, audits the outputs and boots QEMU. Inspect the log for **both** architectures. The default command can skip live ARM64 tests when QEMU or its firmware is absent. Use `bash scripts/verify.sh arm64-checks` to require that environment explicitly.

Treat warnings as errors even if the script exits successfully. The C# and F# sample builds currently emit NativeAOT warnings.

The Base OS images are `artifacts/basalt-base-x64.iso` and `artifacts/basalt-arm64-base.iso`. The larger verification ESPs include test programs. Keep them separate from the Base OS images.

## Boot the x64 console

After the build, run this on the same KVM host. It attaches only the ISO as a read-only disk and uses temporary firmware variables. The guest has no NIC or persistent data disk.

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

Wait for `[PASS] BOOT_READY`. Type these commands in the terminal, one at a time.

```text
system status
pkg list
system halt
```

Expect `volume_backend` to show `RAMDisk` and an empty package list. Changes disappear on shutdown. QEMU exits with status 33 for a successful halt through the debug exit device. The verification script itself returns 0 on success.

> [!NOTE]
> This example intentionally omits an IOMMU. Check the early kernel event for `active=0 kind=none`. The console can incorrectly print `iommu active`. See [known issues](release-status.md#known-issues).

## Focused checks

| Goal | Command |
| --- | --- |
| Host tests without a VM | `dotnet run --project tests/Basalt.Kernel.Tests/Basalt.Kernel.Tests.csproj -c Release` |
| Replay memory and capability tests | `bash scripts/verify.sh memory-caps --seed 0x123456789ABCDEF0` |
| x64 boot, services, installer and hybrid ISO | `bash scripts/verify.sh boot` |
| DMA isolation | `bash scripts/verify.sh iommu-dma` |
| ARM64 boot and service checks | `bash scripts/verify.sh arm64-checks` |

See [verification modes](../tools/Basalt.Verify/VerifyOptions.cs) for the full list. Keep raw serial logs and firmware files private. For a test report, record the commit, architecture, seed, failed check and a redacted excerpt.
