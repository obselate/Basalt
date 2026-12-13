# Basalt

Basalt is a capability-based hybrid microkernel operating system built in .NET 11 NativeAOT (`C# 15` in Ring 0, `G#` in Ring 3) with Vulkan as its sole graphics and compute ABI. Every hardware driver, filesystem, compositor, and foreign OS personality executes in Ring 3 over zero-copy shared-memory rings and hardware IOMMU isolation.

## Prerequisites

- `.NET 11.0.100` SDK
- `clang`, `lld-link`, `mtools` (`mformat`, `mmd`, `mcopy`)
- `qemu-system-x86_64` and `OVMF` (`/usr/share/edk2/x64/OVMF_CODE.4m.fd`)

## Build and Verify

```sh
bash scripts/verify.sh
```

Or invoke a specific stage with the single-file `.NET 11` verifier:

```sh
dotnet run --file tools/verify.cs -- stage1
dotnet run --file tools/verify.cs -- stage2
```

## Links

- [Architecture Specification](docs/architecture.md)
- [Six-Stage Kernel Proof Specifications](docs/kernel-proof-specifications.md)
