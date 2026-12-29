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
> **Pre-release.** Run Basalt in a disposable VM with no physical disks or production networks attached. Release downloads are signed with release keys. Images you build from source use development keys that anyone can derive from the code. Leave your firmware keys unchanged.

## Optional Packages

A list of all the optional packages that are public and ready to use in Basalt

| Package | Link | Description |
| --- | --- | --- |
| basalt-desktop | [basalt-desktop](https://github.com/obselate/basalt-desktop) | The Official Basalt desktop package |
| basalt-pico | [basalt-pico](https://github.com/obselate/basalt-pico) | Modular Ring-3 Pico-process host (`basalt.pico`) and CLI (`basalt.pico-ctl`) for running foreign OS binaries |
| basalt.pico-linux | [basalt.pico-linux](https://github.com/obselate/basalt-pico/tree/main/packages/basalt.pico-linux) | Linux ELF64 and Wayland personality package for `basalt-pico` |
| basalt.pico-windows | [basalt.pico-windows](https://github.com/obselate/basalt-pico/tree/main/packages/basalt.pico-windows) | Windows PE32+ and Win32/GDI personality package for `basalt-pico` |

## Development status

| Area | What works today | Still in development |
| --- | --- | --- |
| Boot and console | **QEMU** boots x86_64 and ARM64 to a shell with file, service and package commands. | More firmware and hardware testing |
| Storage and devices | **QEMU** tests cover NVMe, SATA, USB input, wired networking and installation on a virtual disk. | Device coverage on physical machines |
| Other platforms | **Limited testing** confirmed VirtualBox UEFI boot and a boot on one Intel Surface Pro 9. | VirtualBox device checks, VMware runs and physical AMD and ARM64 testing |
| Updates | **Local server** tests cover A/B OS upgrades and automatic rollback of an unconfirmed update on both architectures. On x86_64 they also recover from a damaged update and a half-finished switch, simulated by editing the disk image. | Public package and update servers, production certificates and tests that cut power during an update |
| Signing | **Implemented** with external keys. Release downloads are signed with release keys, and release builds reject development keys. | Offline key backup and key rotation |

See the [v1.0 roadmap](docs/roadmap.md) for the remaining release work.

## How Basalt reads a file

![Exploded view of a file read. The shell requests a file, the filesystem and storage driver fetch the data, the kernel checks access rights and the IOMMU limits where the device can write.](docs/images/basalt-file-read.svg)

[Follow a file read](docs/architecture.md#reading-a-file) or [see what each service does](docs/architecture.md#system-services).

## Building and testing

The [build and test guide](docs/verification.md) covers the [Base OS inventory](docs/base-os-catalog.json), 25 host test suites, documentation checks across 28 assemblies and live QEMU tests on both architectures.
