# Basalt

Basalt is a microkernel operating system for x86_64 and ARM64. It boots through UEFI to a text console. The kernel is written in C# and the system services in G#. Both compile to native code with .NET 11 NativeAOT.

> [!WARNING]
> **Pre-release.** Try Basalt in a disposable VM. The images use development keys. Keep them off physical disks and production networks, and leave your firmware keys unchanged.

[Build and run in QEMU](docs/verification.md) · [Tested platforms](docs/release-status.md) · [Documentation](docs/README.md)

## What works today

The Base OS boots in QEMU on both architectures. Tests cover persistent files on NVMe and SATA, USB input, wired networking and installation on a virtual disk. VirtualBox has also worked in limited testing.

The [seven system services](docs/architecture.md#system-services) run outside the kernel. An application uses handles to access resources, so a service can give it access to a single directory or a shared memory buffer.

## Still in development

Production signing, public updates and recovery after interrupted upgrades are [open work for v1.0](docs/roadmap.md). Optional packages, including the graphical desktop, are experimental and excluded from the Base OS image.

## Check the source tree

On Linux x64 with Bash, Python 3 and the [.NET SDK](global.json), run the inventory check from the repository root.

```sh
bash scripts/verify.sh catalog
```

This checks the [Base OS inventory](docs/base-os-catalog.json) against the source. The [full build](docs/verification.md#build-both-images-and-run-the-suite) also runs 25 host test suites, checks documentation across 39 assemblies and boots the images in QEMU.
