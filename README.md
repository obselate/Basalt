# Basalt

Basalt is a capability-based hybrid microkernel operating system built in .NET 11 NativeAOT (`C# 15` in Ring 0, `G#` in Ring 3) with Vulkan as its sole graphics and compute ABI. Every hardware driver, filesystem, compositor, and foreign OS personality executes in Ring 3 over zero-copy shared-memory rings and hardware IOMMU isolation.

## Current Verified Status

- **Stage 1 (Verified):** Direct 64-bit UEFI `PE32+` boot (`BOOTX64.EFI`), mandatory `2020+ x86_64` `CPUID` floor, ACPI 2.0+ `RSDP`, `ExitBootServices`, `GDT`/`TSS` (`IST1`/`IST2`)/256-entry `IDT`, 4-level `W^X` `PML4` with higher-half direct map, and live `#PF`/`#GP` recovery.
- **Stage 2 (Verified):** Physical `4 KiB`/`2 MiB` zero-on-allocate frame allocator, isolated Ring-3 `CR3` tasks in `PML4[1..255]`, 64-bit generational capability handles, sealed syscall trampoline, `VmoCreate`/`VmoMap`/`VmoGrant`/`VmoRevoke`, `KillAndNotify` and `TaskFlags.FreezeOnFault`, and exact zero-leak reclamation.
- **Verification Infrastructure (Verified):** Dual-target host unit and 50,000-step seeded fuzz suite (`tests/Basalt.Kernel.Tests`), double-entry RAM and `PML4` invariant auditor (`KernelAudit.VerifyAll`), runtime `\EFI\BASALT\BOOT.CFG` and UEFI `LoadOptions` mode control, structured `@EVENT` serial telemetry, reproducible `/Brepro` SHA-256 gate, and 100% XML documentation coverage across all assemblies and tools.

## Prerequisites

- `.NET 11.0.100` SDK
- `clang`, `lld-link`, `mtools` (`mformat`, `mmd`, `mcopy`)
- `qemu-system-x86_64` and `OVMF` (`/usr/share/edk2/x64/OVMF_CODE.4m.fd`)

## Build and Verify

Run the full verification pipeline (docs lint, host tests and 50,000-step seeded fuzz, `/Brepro` determinism check, 100% XML-doc coverage audit, PE32+ `W^X` and LoC gates, plus `QEMU` `stage1`, `stage2`, and `boot` runs using one identical `BOOTX64.EFI`):

```sh
bash scripts/verify.sh
```

Or run targeted modes or custom seeds with the modular `.NET 11` verifier:

```sh
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- all
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage1
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage2 --seed 0x123456789ABCDEF0
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- boot
dotnet run --project tests/Basalt.Kernel.Tests/Basalt.Kernel.Tests.csproj -c Release
```

## Links

- [Agent Directory](AGENTS.md)
- [Engineering Invariants (MUST and NEVER)](docs/engineering-invariants.md)
- [Architecture Specification](docs/architecture.md)
- [Six-Stage Kernel Proof Specifications](docs/kernel-proof-specifications.md)
