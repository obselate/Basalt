<h1 align="center">
  <img src="assets/basalt.svg" width="72" height="72" alt="">
  <br>
  Basalt
</h1>

<p align="center">
  A microkernel operating system for x86_64 and ARM64
</p>

<p align="center">
  <strong><a href="docs/try-basalt.md">Try Basalt in QEMU</a></strong>
  ·
  <a href="docs/release-status.md">Tested platforms</a>
  ·
  <a href="docs/README.md">Documentation</a>
</p>

Basalt boots through UEFI to a text console. The kernel is written in C# and the seven system services in [G#](https://github.com/davidobando/gsharp). Both compile to native code with .NET 11 NativeAOT.

> [!WARNING]
> **Pre-release.** The default images use development keys. Run them in a disposable VM with no physical disks or production networks attached. Leave your firmware keys unchanged.

## Development status

| Area | What works today | Still in development |
| --- | --- | --- |
| Boot and console | **QEMU** boots x86_64 and ARM64 to a shell with file, service and package commands. | More firmware and hardware testing |
| Storage and devices | **QEMU** tests cover NVMe, SATA, USB input, wired networking and installation on a virtual disk. | Device coverage on physical machines |
| Other platforms | **Limited testing** confirmed a working VirtualBox session and a boot on one Intel Surface Pro 9. | VirtualBox device checks and physical AMD and ARM64 testing |
| Updates | **Local server** tests cover OS upgrades on both architectures. Unconfirmed boots roll back automatically. | Public package and update servers, release certificates and recovery tests |
| Signing | **Implemented** with external keys. Release builds reject development keys. | Production key provisioning |

See the [v1.0 roadmap](docs/roadmap.md) for the remaining release work.

## How Basalt reads a file

![Exploded view of a file read. The shell requests a file, the filesystem and storage driver fetch the data, the kernel checks access rights and the IOMMU limits where the device can write.](docs/images/basalt-file-read.svg)

[Follow a file read](docs/architecture.md#reading-a-file) or [see what each service does](docs/architecture.md#system-services).

## Building and testing

The [build and test guide](docs/verification.md) covers the [Base OS inventory](docs/base-os-catalog.json), 25 host test suites, documentation checks across 39 assemblies and live QEMU tests on both architectures.
