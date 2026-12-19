# Basalt

Basalt is a capability-based microkernel operating system built in `.NET 11` NativeAOT (`C# 15` in Ring 0, `G#` in Ring 3) for `x86_64` and `ARM64` UEFI platforms. Ring 0 exposes 15 frozen capability calls while every driver, filesystem, network stack, compositor, and foreign OS runtime runs in Ring 3 behind hardware IOMMU isolation.

## Shippable Base OS vs Package Tier

The Shippable Base OS ESP contains strictly one architecture kernel (`BOOTX64.EFI` or `BOOTAA64.EFI`), `BOOT.CFG`, and seven Ring-3 `G#` services. Everything else installs into `/pkgs/` as signed `.bpkg` packages.

| Tier | Binaries | Role |
|---|---|---|
| **Ring 0 Microkernel** | `BOOTX64.EFI`, `BOOTAA64.EFI` | Frozen 15-call zero-GC capability kernel (`src/Basalt.Kernel/`) |
| **Base OS SIPs (7)** | `SUPERVISOR.EXE`, `NVME.EXE`, `AHCI.EXE`, `FS.EXE`, `XHCI.EXE`, `NET.EXE`, `CONSOLE.EXE` | Minimum boot, storage, `BasaltFS v2`, USB/HID, networking, `.bpkg` host, console, and installer (`user/Base/`) |
| **Optional Packages** | `COMP.EXE`, `SHELL.EXE`, `GPUDRV.EXE`, `PICOHOST.EXE`, `KVSTORE.EXE`, `SURFSAM.EXE`, `IWLWIFI.EXE`, driver `.bpkg`s | Desktop UI, 3D Vulkan GPU capsules, Linux/Win64 Pico-processes, foreign filesystems (`user/Packages/`) |

## Current Verified Status

| Subsystem | Verified Capabilities |
|---|---|
| **Ring-0 Microkernel** | Dual-arch `x86-64-v1` and `ARMv8.0-A` UEFI `2.0+` boot, higher-half `W^X` paging, dynamic scaling (`1..1,024` CPUs, `64 TB` RAM, `2^20` handles/task), tickless one-shot SMP scheduler, `VT-d`/`AMD-Vi`/`SMMUv3` default-deny IOMMU + MSI/MSI-X mediation, `KernelAudit` conservation (`delta=0`), 4 KB `BFLT0001` flight recorder + GOP QR cards, ACPI S5/`PSCI` power-off |
| **Storage and `BasaltFS v2`** | IOMMU-isolated `NVME.EXE`, `AHCI.EXE`, and `XHCI.EXE` (`BLK.USB`) drivers, dual-superblock Copy-on-Write `BasaltFS v2` (`16 TB`, `8.38M` inodes, hashed `255`-byte UTF-8 dirs, 5 pinned root dirs, `32` scoped sessions, multi-GB streaming I/O) |
| **Networking** | `virtio-net`, Intel `e1000e`/`igb`/`igc`, Realtek `RTL8111`/`8168`/`8125`, and USB Ethernet (`CDC-ECM`/`NCM`/`RTL8153`), IPv4/DHCPv4, DNS (`A`/`AAAA`), reliable TCP, pure-G# TLS 1.3 (`X25519`, `ChaCha20-Poly1305`, `AES-128-GCM`), HTTPS |
| **Packages and Installer** | Hybrid `Ed25519 + ML-DSA-65` (FIPS 204) signed `.bpkg` v1 bundles, dynamic `SUPERVISOR.EXE` service hosting and crash respawn, deterministic PE32+ Authenticode + UEFI Secure Boot (`PK`/`KEK`/`db`), non-destructive A/B dual-boot USB installer (`Boot005A`, `BASALT.PREV` fallback), read-only `profile=hwcheck` |
| **Optional Packages** | Ring-3 Vulkan GPU capsule (`GPUDRV.EXE`), multi-window compositor (`COMP.EXE`), graphical shell (`SHELL.EXE`), and Drawbridge `PICOHOST.EXE` running unmodified Linux `ELF64` and Win64 `PE32+` apps |
| **Verification Pipeline** | `25` dual-target host test suites (`100,000`-step ABI model checker, `50,000`-step seeded fuzzer, adversarial ACPI/crypto/installer tests), `35` assemblies at 100% XML-doc coverage, `/Brepro` determinism, Ring-0 vector audit, `InvariantCodeAudit`, `BaseOsCatalogAudit` (`docs/base-os-catalog.json`), and dual-arch `x86_64` + `ARM64` QEMU suites |

## Prerequisites

- `.NET 11.0.100` SDK and `Gsharp.NET.Sdk 0.6.85` (pinned in `global.json`)
- `clang`, `lld-link`, `ld.lld`, and `gslint`
- `qemu-system-x86_64` and `OVMF` (`/usr/share/edk2/x64/OVMF_CODE.4m.fd`)
- Optional `qemu-system-aarch64` and `edk2-aarch64` (`QEMU_EFI.fd`) for local ARM64 runs

## Build and Verify

```sh
bash scripts/verify.sh
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- catalog
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- early-boot
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- memory-caps --seed 0x123456789ABCDEF0
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- smp-preempt
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- ipc-supervisor
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- pico-isolation
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- iommu-dma
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- abi-chaos
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- boot
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- arm64-checks
dotnet run --project tests/Basalt.Kernel.Tests/Basalt.Kernel.Tests.csproj -c Release
```

## Documentation

- [Architecture Specification](docs/architecture.md)
- [Base OS Inventory and Gap Catalog](docs/base-os-catalog.json)
- [v1.0 Base OS Roadmap](docs/roadmap.md)
- [Engineering Invariants (MUST and NEVER)](docs/engineering-invariants.md)
- [Six-Stage Kernel Proof Specifications](docs/kernel-proof-specifications.md)
- [FAQ](docs/faq.md)
- [Agent Directory](AGENTS.md)
