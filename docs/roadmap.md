# Basalt OS Public v1.0 Shippable Base OS Roadmap

This document tracks the concrete requirements and architecture designs separating the verified Basalt OS bootstrap image from a public v1.0 Shippable Base OS release suitable for arbitrary 64-bit UEFI hardware.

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

## Filesystem and Disk Layout Design (`BasaltFS v2`)

Traditional operating systems scatter mutable state across dozens of overlapping global directories (`/usr/bin`, `/usr/lib`, `/etc`, `/var/lib`, `/opt`, or `System32`, `Program Files`, `AppData`, `ProgramData`) and grant ambient filesystem visibility unless layered ACLs block it. Basalt replaces that model with a strict two-partition disk layout and five top-level directories aligned directly with Ring-0 capabilities.

### Two-Partition Physical Disk Topology

1. **UEFI System Partition (FAT32, 256 to 512 MiB):** Contains only `\EFI\BOOT\BOOTX64.EFI` (or `BOOTAA64.EFI`), `\EFI\BASALT\BOOT.CFG`, the seven active Base OS bootstrap SIPs in `\EFI\BASALT\`, and the previous known-good Base OS snapshot in `\EFI\BASALT.PREV\`. Base OS updates write to the inactive slot and flip the active pointer atomically so a failed kernel or base-service update rolls back cleanly without bricking boot.
2. **`BasaltFS v2` Volume Partition (GPT Type GUID `BA5A1701-4653-4F53-8000-424153414C54`):** Holds all system configuration, installed packages, per-app state, and user workspaces. `FS.EXE` mounts only partitions carrying the BasaltFS GPT type GUID and never writes to foreign OS partitions (NTFS, ext4, APFS).

### Five Top-Level Directories (Zero Global File Soup)

| Path | Mutability | Owner and Capability Boundary | Purpose |
|---|---|---|---|
| `/system/` | Restricted | Owned by `SUPERVISOR.EXE` and `FS.EXE` (`boot/`, `keys/`, `services/`, bounded `logs/`) | Persistent Base OS boot config, trusted root signing keys, enabled service list, and ring logs. Zero third-party app files ever write here. |
| `/pkgs/<publisher>.<name>@<version>/` | Immutable read-only | Mounted read-only by `SUPERVISOR.EXE` (`manifest.json`, `signature.ed25519`, `bin/`, `assets/`) | Self-contained extracted package folders. No global `/usr/lib` or `System32` dumping ground. Uninstalling a package deletes one folder once no active service references it. |
| `/apps/<publisher>.<name>/` | Per-app mutable | Scoped directory capability handle granted exclusively to that app (`config/`, `data/`, `cache/`) | Holds 100% of an application's settings, databases, and caches. Deleting `/apps/<publisher>.<name>/` wipes all app state with zero orphan files left behind. |
| `/users/<account>/` | User-owned | Zero ambient access for apps (`work/`, `downloads/`, `media/`) | Personal documents and project trees. Apps receive attenuated file or subfolder capability handles only when the user explicitly opens or passes a target. |
| `/volumes/<label>/` | Removable or secondary | Explicit capability mount points | Attached USB mass storage drives and secondary NVMe or SATA data partitions. |

### `BasaltFS v2` On-Disk Scaling

- Replace the fixed 128 KiB inode table (`512` inodes), 16-byte inline ASCII filenames, `64 MiB` scratch cap, and `32 GiB` allocation bitmap in `user/Base/Basalt.Sip.Fs/BasaltFsVolume.gs`.
- Implement copy-on-write B-tree inode tables, extent-tree block maps, `255`-byte UTF-8 directory entries, streaming chunked VMO I/O beyond `64 MiB`, and multi-TiB partition scaling while retaining A/B dual atomic superblocks and clean recovery across `BLK.NVME` or `BLK.AHCI` driver restarts.

## Package Architecture and Scalable Signing

Basalt explicitly avoids three failure modes common in existing package ecosystems:

1. **The `npm` micro-dependency trap:** Hundreds of transitive runtime dependencies resolved on the user's machine, paired with install-time scripts that run arbitrary code with user privileges.
2. **The Linux `/usr/lib` lockstep trap:** One global shared library version (`glibc`, `openssl`, `libpng`) that forces every installed application and the base OS to upgrade in lockstep or break ABI.
3. **The `NixOS` store-closure trap:** Requiring users and maintainers to adopt a custom functional DSL and manage multi-gigabyte hash-addressed closure graphs where changing one flag rebuilds or redownloads gigabytes of cryptic store paths.

### Self-Contained NativeAOT `.bpkg` Bundles

- **Compile-time resolution, zero install-time SAT solver:** Package authors resolve `.NET` NuGet or `G#` libraries at build time and compile ahead of time into one self-contained `.bpkg` bundle containing `manifest.json`, `signature.ed25519`, `bin/x64/` and/or `bin/arm64/` executables, and static assets.
- **Zero install scripts:** Installing a `.bpkg` verifies the signature, checks the static capability manifest, and extracts read-only files into `/pkgs/<publisher>.<name>@<version>/`. Nothing executes during `pkg install`.
- **Composition via IPC service contracts, not shared DLL versions:** Packages cooperate across process boundaries strictly through versioned Ring-3 IPC protocols (`BLK.*`, `FS.ROOT`, `NET.TCP`, `UI.COMP`, `HID.INPUT`). Two applications compiled against different library versions run side-by-side forever without conflict, and `BasaltFS` can transparently deduplicate identical read-only VMO pages by content hash without exposing a mutable global library directory.

### Two-Tier Decentralized Ed25519 Signing

- **Tier 1 (Offline Root + Short-Lived Release Keys for Base OS):** Base OS kernels, Base SIPs, and official core packages are signed by short-lived Ed25519 release keys certified by an offline root key stored in `/system/keys/`. Timestamped snapshot metadata (TUF-style) defeats rollback and freeze attacks without forcing a giant central database.
- **Tier 2 (Decentralized Publisher Keys + Namespace Pinning):** Third-party developers sign `.bpkg` bundles directly with their own Ed25519 key without needing central store approval. On personal machines, trusting a publisher pins `<publisher>.*` to that publisher's Ed25519 key (with signed key-rotation certificates for planned rollover) so no third party can hijack future updates. On managed enterprise machines, the Ring-3 Policy Broker enforces an organization allowlist of trusted publisher keys.
- **Static Capability-Diff Gate on Upgrade:** Every `manifest.json` statically declares requested capabilities (for example `net.client`, `pci:0x030000`, `usb.hid`, `storage.app`). On `pkg upgrade`, `SUPERVISOR.EXE` compares the new manifest against the installed grant set and blocks any silent privilege escalation until explicitly approved.

## Supporting Untested Bare-Metal Platforms Without Per-User Troubleshooting

Supporting arbitrary 64-bit hardware without 1-on-1 user debugging requires designing the Base OS to rely only on universal standards, degrade non-fatally when firmware lies, and produce self-contained diagnostics without serial cables.

1. **Universal Class-Driver Boot Floor:** Critical boot depends exclusively on architectural interfaces mandatory on modern 64-bit UEFI 2.0+ platforms: UEFI GOP framebuffer and memory map, ACPI 2.0+ (`MADT`, `MCFG`, `FADT`, `DMAR`, `IVRS`, `IORT`), architectural CPU timers (`TSC`/LAPIC on `x86_64`, Generic Timer and `GICv3` on `ARM64`), and standard PCI class drivers (`NVMe 1.0+`, `SATA AHCI 1.0+`, `USB xHCI 1.0+`). No vendor GPU, Wi-Fi, or chipset driver is ever required to reach a working console.
2. **Non-Fatal Firmware Quarantine and Tiered Fallbacks:** Real-world BIOS and UEFI tables frequently ship truncated MCFG regions, overlapping RMRRs, sparse APIC IDs, unaligned USB descriptors, or broken MSI-X tables. Ring-0 and Ring-3 parsers validate bounds and checksums defensively, quarantine single faulty PCI devices rather than panicking the host, step down cleanly along standard tiers (`MSI-X` to `MSI`, `48`-bit to `39`-bit IOMMU width), and display the exact BIOS setting to enable when consumer firmware ships with `VT-d` or `AMD-Vi` turned off.
3. **Zero-Serial Black-Box Flight Recorder (`LASTBOOT.LOG` + GOP QR Code):** Almost no end user owns a UART cable. Every boot maintains a fixed-size structured flight-recorder ring (ACPI table headers, PCI BDF and class inventory, IOMMU unit state, last 64 `@EVENT` telemetry entries, and fault RIP/register dumps, with zero personal data). On halt or fault, Basalt flushes `\EFI\BASALT\LASTBOOT.LOG` to the boot ESP/USB when writable and renders a HiDPI GOP diagnostic card plus a scannable QR code on screen when storage cannot be mounted. Users submit complete hardware diagnostics with one phone photo or one 4 KB file.
4. **Adversarial Real-World `acpidump` Corpus in CI:** Collected and mutated real-world `acpidump` snapshots from diverse Intel, AMD, and ARM64 boards run continuously inside `tests/Basalt.Kernel.Tests/` and the `halo-strix` harness (covering split DMAR/IVRS/IORT units, 256+ sparse APIC IDs, multi-segment PCIe, above-4G 64-bit BARs, and malformed descriptors) so every discovered firmware quirk becomes a permanent deterministic regression test.
5. **Non-Destructive USB `Hardware Compatibility Check` Mode:** Every public release USB includes a read-only boot option (`Hardware Compatibility Check`) that exercises SMP wakeup, timers, IOMMU translation, storage enumeration, xHCI input, and GOP scanout without modifying internal disks, outputting a clear pass/warn summary before the user ever installs Basalt.

## Implementation Milestones

### Milestone 1: `BasaltFS v2` Scalable Volume Format

- Implement dynamic B-tree inodes, extent trees, `255`-byte UTF-8 filenames, streaming chunked VMO I/O, and the five-directory root layout (`/system`, `/pkgs`, `/apps`, `/users`, `/volumes`) in `user/Base/Basalt.Sip.Fs/`.
- Preserve dual-superblock copy-on-write atomic commits, strict BasaltFS GPT partition-type scoping, and crash-recovery fuzz testing.

### Milestone 2: Physical Networking, TCP, DNS, and TLS 1.3

- Extend `user/Base/Basalt.Sip.Network/` beyond `VirtioNetDevice.gs` and `Ipv4Stack.gs` with IOMMU-isolated Ring-3 drivers for USB CDC-NCM and Realtek RTL8153 adapters (via `XHCI.EXE`), Intel I225/I226/e1000e, and Realtek RTL8111/8125 PCIe Ethernet.
- Implement a reliable TCP state machine, DNS stub resolver, IPv4/IPv6 routing, zero-C TLS 1.3 (X25519, AES-GCM or ChaCha20-Poly1305, SHA-256/384), and Ed25519 verification inside `NET.EXE`.

### Milestone 3: Signed `.bpkg` Bundles and Dynamic Supervisor Activation

- Implement the `.bpkg` archive reader, Ed25519 two-tier verification, publisher key pinning, and static capability-diff checks in `user/Base/Basalt.Sip.Supervisor/` and `user/Base/Basalt.ConsoleCore/`.
- Upgrade `SUPERVISOR.EXE` to discover, verify, launch, upgrade, and revoke services from `/pkgs/` and `/system/services/` on `BasaltFS` without repacking the ESP.

### Milestone 4: Self-Hosting Bare-Metal Installer and UEFI Secure Boot

- Ship a bootable USB installer workflow (`BLK.USB`) that inspects GPT tables non-destructively, creates or reuses an A/B UEFI ESP and a `BasaltFS v2` GPT partition, writes `BOOTX64.EFI` or `BOOTAA64.EFI` plus Base SIPs, and registers a UEFI `Boot####` NVRAM entry.
- Add Authenticode and UEFI Secure Boot shim signing while keeping deterministic `/Brepro` and `--build-id=none` builds verifiable on any host.

### Milestone 5: Multi-Platform Bare-Metal Qualification and Flight Recorder

- Implement the black-box flight recorder (`\EFI\BASALT\LASTBOOT.LOG` plus on-screen GOP QR code), the non-destructive USB `Hardware Compatibility Check` mode, and the adversarial `acpidump` CI corpus.
- Qualify physical Intel (`VT-d`), AMD (`AMD-Vi`), and ARM64 (`SMMUv3`) machines, complete ACPI S5 poweroff alongside platform reset, and validate optional Ring-3 hardware driver packages (such as Surface Type Cover SPI/HID and vendor Vulkan GPUs).
