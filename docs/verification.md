# Build and verify Basalt

Use a Linux x64 host. Run the commands from the repository root. Keep generated images and test keys in a disposable environment.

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
| Clang, LLD (`lld-link`, `ld.lld`), LLVM (`llvm-objdump`) and GCC toolchain | Native code, binary audits and verification guests |
| `qemu-system-x86_64` with KVM access and IOMMU device models | x64 boot, isolation, installer and timing checks |
| `OVMF_CODE.4m.fd`, `OVMF_CODE.secboot.4m.fd` and `OVMF_VARS.4m.fd` under `/usr/share/edk2/x64/` | UEFI and Secure Boot checks |
| `qemu-system-aarch64` and AArch64 EDK II firmware | Live ARM64 tests. See [firmware paths](../tools/Basalt.Verify/QemuArm64CheckRunner.cs) |

```sh
dotnet restore build/Basalt.Toolchain.csproj
bash scripts/verify.sh
```

The [runner](../tools/Basalt.Verify/VerifyProgram.cs) runs all 25 host test suites, builds the images twice for comparison, audits XML docs across all 28 assemblies and boots live QEMU suites on both architectures. The default run requires both x86_64 and ARM64 QEMU and firmware and fails if either is missing.

Treat any compiler, NativeAOT, assembler, linter or linker warning as a failure. All 28 assemblies and both C# and F# sample builds compile with zero warnings under `--warnaserror`.

The Base OS images are `artifacts/basalt-base-x64.iso` and `artifacts/basalt-arm64-base.iso`. The larger verification ESPs include test programs. Keep them separate from the Base OS images.

## Boot the x64 console

For a persistent virtual NVMe disk with VT-d enabled, run `bash scripts/run-qemu.sh --iso artifacts/basalt-base-x64.iso` (or `.\scripts\run-qemu.ps1 -Iso artifacts\basalt-base-x64.iso` on Windows). See [Try Basalt in QEMU](try-basalt.md) for install steps and VMware configuration.

For a read-only RAM-disk session with no NIC, no IOMMU and temporary firmware variables:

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

Wait for `[PASS] BOOT_READY`. Type these commands one at a time.

```text
system version
system status
pkg list
system halt
```

Without an IOMMU, `system status` reports `iommu disabled` and `volume_backend` reports `RAMDisk`. Changes disappear on shutdown. QEMU exits with status 33 for a normal halt through the debug exit device. The verification script returns 0 on success.

## Release builds

Use the single-file .NET 11 script [release.cs](../scripts/release.cs) on a trusted Linux host to generate external keys, build version-stamped release ISOs and OTA `.bpkg` bundles, verify checksums, tag and publish. Keep private keys strictly outside the repository.

| Goal | Command |
| --- | --- |
| Generate external release keys and public anchors once | `dotnet run scripts/release.cs -- keygen --keys-dir <external-keys-dir>` |
| Verify and build signed release ISOs, OTA bundles and `SHA256SUMS` | `dotnet run scripts/release.cs -- build --version <ver> --sdk-version <sdk-ver> --keys-dir <external-keys-dir> --out-dir <external-out-dir> --expected-anchors <prev-anchors.txt> --upgrade-from <prev-release-dir> --prev-version <prev-ver>` |
| Verify staged release ISOs and OTA bundles offline and in live QEMU | `bash scripts/verify.sh release-iso --release-dir <external-out-dir>/release-v<ver> --version <ver> --commit <12-hex>` |
| Reproduce unsigned Base OS hashes using public anchors only | `dotnet run scripts/release.cs -- unsigned --version <ver> --anchors-dir <public-anchors-dir> --out-dir <external-out-dir>` |
| Create and push a release tag | `dotnet run scripts/release.cs -- tag --version <ver> --remote <remote> --sign --push` |
| Verify `SHA256SUMS` and publish a GitHub Release | `dotnet run scripts/release.cs -- publish --version <ver> --release-dir <external-out-dir>/release-v<ver>` |

Base OS OTA bundles derive monotonic anti-rollback timestamps from the semantic version (`1800000000 + major*10000000 + minor*10000 + patch*10`, giving `1800010010` for `v0.1.1` and `1800010020` for `v0.1.2`). Release builds read required release notes from `docs/releases/v<ver>.md` and run `verify.sh release-iso` automatically after staging. Pass `--upgrade-from` and `--prev-version` together to run live cross-version OTA upgrade, downgrade refusal and `BASALT.PREV` rollback checks during the release build.

UEFI Secure Boot is optional. Public enrollment certificates and `.auth` files are bundled in `basalt-v<ver>-secboot.zip` for users who choose to enroll them.

## Focused checks

| Goal | Command |
| --- | --- |
| Host tests without a VM | `dotnet run --project tests/Basalt.Kernel.Tests/Basalt.Kernel.Tests.csproj -c Release` |
| Replay memory and capability tests | `bash scripts/verify.sh memory-caps --seed 0x123456789ABCDEF0` |
| x64 boot, services, installer and hybrid ISO | `bash scripts/verify.sh boot` |
| DMA isolation | `bash scripts/verify.sh iommu-dma` |
| ARM64 boot and service checks | `bash scripts/verify.sh arm64-checks` |

See [verification modes](../tools/Basalt.Verify/VerifyOptions.cs) for the full list. Keep raw serial logs and firmware files private. For a test report, record the commit, architecture, seed, failed check and a redacted excerpt.
