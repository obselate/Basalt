# Basalt OS Public v1.0 Shippable Base OS Roadmap

This document tracks the concrete requirements separating the verified Basalt OS bootstrap image from a public v1.0 Shippable Base OS release suitable for arbitrary 64-bit UEFI hardware.

## Shippable Base OS Boundary (`TIER-01`)

The Shippable Base OS is a minimal, deterministic, capability-isolated bootstrap image containing exactly one architecture kernel (`BOOTX64.EFI` or `BOOTAA64.EFI`), `BOOT.CFG`, and seven Ring-3 `G#` base services (`SUPERVISOR.EXE`, `NVME.EXE`, `AHCI.EXE`, `FS.EXE`, `XHCI.EXE`, `NET.EXE`, and `CONSOLE.EXE`). Desktop compositors, vendor 3D GPU drivers, proprietary peripheral drivers, and foreign-OS `PicoHost` layers remain optional Ring-3 `.NET` and `G#` packages installed on top of the Base OS.

Ring 0 (`Basalt.Kernel`) already delivers dual-architecture `x86_64` and `ARM64` UEFI boot, Zircon/NT dynamic boot-proportional scaling (`1..1,024` CPUs, `128 MiB..64 TiB` RAM, up to `2^20` demand-paged handles per task), hardware IOMMU isolation (`VT-d`, `AMD-Vi`, `SMMUv3`), tickless one-shot scheduling, a frozen 15-call syscall ABI, deterministic `/Brepro` builds, a 100,000-step differential model checker, and continuous randomized matrix fuzzing.

## v1.0 Release Readiness Matrix

| Component | Current State | Public v1.0 Requirement | Verification Gate |
|---|---|---|---|
| Kernel (`src/Basalt.Kernel/`) | Dual-arch UEFI, Zircon/NT scaling, `VT-d`/`AMD-Vi`/`SMMUv3`, frozen 15-call ABI, continuous `halo-strix` fuzzing | Broad bare-metal hardware qualification and firmware quirk hardening | Multi-vendor physical `x86_64` and `ARM64` boot and `KernelAudit` `delta == 0` |
| Filesystem (`user/Base/Basalt.Sip.Fs/`) | Crash-safe `BasaltFS v1` fixed table (`512` max inodes, `16`-byte ASCII names, `64 MiB` max file, `32 GiB` max partition) | `BasaltFS v2` with dynamic inodes, extent trees, `255`-byte UTF-8 names, and multi-TiB partitions | Power-loss crash-consistency fuzzing plus multi-GiB file and 10,000+ inode tests |
| Networking (`user/Base/Basalt.Sip.Network/`) | `virtio-net` driver with ARP, IPv4, ICMP, UDP, and DHCP | Physical NIC drivers behind IOMMU DMA plus TCP, DNS, and zero-C TLS 1.3 | Live HTTPS package download on bare-metal Ethernet and USB NICs |
| Package Manager (`user/Base/Basalt.Sip.Supervisor/`, `user/Base/Basalt.ConsoleCore/`) | Services load only from boot-time ESP RAM inventory, and `pkg` copies local flat files into `/pkgs` without signatures | Ed25519-signed `.NET` and `G#` package bundles, capability manifests, HTTPS fetch, and dynamic `SUPERVISOR` activation from `BasaltFS` | Signed install, signature tamper rejection, live service upgrade, and clean revocation |
| Installer and Secure Boot (`tools/Basalt.ImageBuilder/`) | Host-packed ESP image staged externally, Secure Boot disabled on bare metal | Bootable USB installer (GPT ESP + `BasaltFS` provisioning, UEFI NVRAM boot entry) and Authenticode/shim signing | Clean bare-metal install from USB with UEFI Secure Boot enabled |
| Bare-Metal Platform | Verified on 12-core Intel Surface Pro (`VT-d`, GOP, xHCI) and QEMU `x86_64`/`ARM64` matrices | Physical Intel (`VT-d`), AMD (`AMD-Vi`), and ARM64 (`SMMUv3`) qualification, ACPI S5 poweroff, and optional vendor input packages | Repeat bare-metal auto-qualification across Intel, AMD, and ARM64 hosts |

## Milestone 1: `BasaltFS v2` Scalable Volume Format

- Replace the fixed 128 KiB inode table (`512` inodes), 16-byte inline ASCII filenames, `64 MiB` single-file scratch cap, and `32 GiB` bitmap cap in `user/Base/Basalt.Sip.Fs/BasaltFsVolume.gs`.
- Implement dynamic inode allocation, B-tree or extent-tree block mapping, `255`-byte UTF-8 filenames, streaming chunked file I/O beyond `64 MiB`, and multi-TiB GPT partition scaling.
- Preserve dual-superblock copy-on-write atomic commits, strict BasaltFS GPT partition-type scoping (never touch foreign OS partitions), and clean recovery after sudden power loss or `BLK.NVME` / `BLK.AHCI` driver restarts.

## Milestone 2: Physical Networking, TCP, DNS, and TLS 1.3

- Extend `user/Base/Basalt.Sip.Network/` beyond `VirtioNetDevice.gs` and `Ipv4Stack.gs` with IOMMU-isolated Ring-3 drivers for common bare-metal interfaces: USB CDC-NCM and Realtek RTL8153 adapters (via `XHCI.EXE`), Intel I225/I226/e1000e, and Realtek RTL8111/8125 PCIe Ethernet.
- Implement a reliable TCP state machine, DNS stub resolver, and IPv4/IPv6 dual-stack routing inside `NET.EXE` with zero C dependencies.
- Add zero-C TLS 1.3 (X25519, AES-GCM or ChaCha20-Poly1305, SHA-256/384) and Ed25519 signature verification so the Base OS can fetch and authenticate remote packages over untrusted networks.

## Milestone 3: Signed Package Bundles and Dynamic Supervisor Activation

- Define a deterministic Basalt package bundle format carrying architecture-tagged binaries (`x64`, `arm64`), a declarative capability manifest (requested IPC services, PCI class filters, memory ceilings), and an Ed25519 signature.
- Upgrade `SUPERVISOR.EXE` (`user/Base/Basalt.Sip.Supervisor/Supervisor.gs`) to discover, verify, launch, upgrade, and revoke installed services directly from `BasaltFS` rather than relying solely on the boot-time `\EFI\BASALT\` `BasaltBootInfo` RAM inventory.
- Upgrade the `pkg` command in `user/Base/Basalt.ConsoleCore/CommandExecutor.gs` (`pkg install`, `pkg upgrade`, `pkg remove`, `pkg verify`) to pull signed packages over HTTPS, reject tampered or unauthorized manifests before mapping executable pages, and persist installed packages across reboots.

## Milestone 4: Self-Hosting Bare-Metal Installer and UEFI Secure Boot

- Ship a self-hosting install workflow booted from a standard USB drive (`BLK.USB`) that inspects GPT tables non-destructively, creates or reuses a UEFI ESP and a BasaltFS GPT partition, writes `BOOTX64.EFI` or `BOOTAA64.EFI` plus Base SIPs, and registers a UEFI `Boot####` NVRAM entry.
- Add Authenticode signing and UEFI Secure Boot shim compatibility so physical machines boot Basalt without disabling Secure Boot or showing firmware unlock banners.
- Keep build reproducibility intact (`/Brepro` and `--build-id=none`) with detached reproducible signatures verifiable on any host.

## Milestone 5: Multi-Platform Bare-Metal Hardware and Firmware Qualification

- Qualify the Shippable Base OS on physical Intel (`VT-d`), AMD (`AMD-Vi`), and ARM64 (`SMMUv3`) UEFI hardware beyond QEMU matrices and single-device Surface Pro tests.
- Harden ACPI and PCIe ECAM parsers against real-world firmware quirks (split DMAR/IVRS/IORT tables, overlapping RMRRs, non-standard MADT APIC IDs, and PCIe hotplug/power states).
- Complete clean ACPI S5 poweroff alongside platform reset (`system halt` and `system reboot`) and validate optional Ring-3 hardware package extensibility on physical devices (such as Surface Type Cover SPI/HID and vendor Vulkan GPUs).
