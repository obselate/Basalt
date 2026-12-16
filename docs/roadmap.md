# Basalt OS Public v1.0 Shippable Base OS Roadmap

This document tracks the concrete requirements and architecture designs separating the verified Basalt OS bootstrap image from a public v1.0 Shippable Base OS release suitable for arbitrary 64-bit UEFI hardware.

## Shippable Base OS Boundary (`TIER-01`)

The Shippable Base OS is a minimal, deterministic, capability-isolated bootstrap image containing exactly one architecture kernel (`BOOTX64.EFI` or `BOOTAA64.EFI`), `BOOT.CFG`, and seven Ring-3 `G#` base services (`SUPERVISOR.EXE`, `NVME.EXE`, `AHCI.EXE`, `FS.EXE`, `XHCI.EXE`, `NET.EXE`, and `CONSOLE.EXE`). Desktop compositors, vendor 3D GPU drivers, proprietary peripheral drivers, and foreign-OS `PicoHost` layers remain optional Ring-3 `.NET` and `G#` packages installed on top of the Base OS.

Ring 0 (`Basalt.Kernel`) already delivers dual-architecture `x86_64` and `ARM64` UEFI boot, Zircon/NT dynamic boot-proportional scaling (`1..1,024` CPUs, `128 MB..64 TB` RAM, up to `2^20` demand-paged handles per task), hardware IOMMU isolation (`VT-d`, `AMD-Vi`, `SMMUv3`), tickless one-shot scheduling, a frozen 15-call syscall ABI, deterministic `/Brepro` builds, a 100,000-step differential model checker, and continuous randomized matrix fuzzing.

## v1.0 Release Readiness Matrix

| Component | Current State | Public v1.0 Requirement | Verification Gate |
|---|---|---|---|
| Kernel (`src/Basalt.Kernel/`) | Dual-arch UEFI, Zircon/NT scaling, `VT-d`/`AMD-Vi`/`SMMUv3`, frozen 15-call ABI, continuous `halo-strix` fuzzing | Broad bare-metal hardware qualification and firmware quirk hardening | Multi-vendor physical `x86_64` and `ARM64` boot and `KernelAudit` `delta == 0` |
| Filesystem (`user/Base/Basalt.Sip.Fs/`) | `BasaltFS v2` with CoW allocation groups (`128 MB`), 3-level CoW inode tree (`8.3M` inodes), inline+tree extents, `255`-byte UTF-8 directories, 5 protected root dirs, scoped sessions, and chunked multi-GB streaming I/O | Multi-TB field qualification and optional Ring-3 foreign filesystem `.bpkg` drivers (`basalt.ntfs`, `basalt.ext4`) | Power-loss crash-consistency tearing, `10,000+` inode, fragmented extent, scoped session, and `> 64 MB` streaming gates |
| Networking (`user/Base/Basalt.Sip.Network/`, `user/Base/Basalt.Sip.UsbInput/`) | IOMMU-isolated `virtio-net`, Intel `e1000e`/`igb`/`igc`, Realtek `RTL8111`/`RTL8168`/`RTL8125`, and USB `CDC-ECM`/`CDC-NCM`/`RTL8153` drivers with IPv4/IPv6 routing, DHCPv4, UDP/TCP DNS, reliable streaming TCP, zero-C TLS 1.3 (`X25519`, `ChaCha20-Poly1305`, `AES-128-GCM`, `Ed25519` X.509v3), HTTPS client, and console `net` noun | Broad physical NIC field qualification and optional Wi-Fi `.bpkg` drivers | Live TLS 1.3 HTTPS package download across `virtio-net`, `e1000e`, `igb`, and `usb-net` on `x86_64` and `ARM64` plus adversarial TLS/TCP/DNS checks |
| Package Manager (`user/Base/Basalt.Sip.Supervisor/`, `user/Base/Basalt.ConsoleCore/`) | Hybrid `Ed25519 + ML-DSA-65` (NIST FIPS 204) signed `.bpkg` v1 archives, Tier-1 offline root delegation + anti-rollback, Tier-2 publisher TOFU key pinning + signed key rotation, Tier-3 local-dev packing, static capability-diff upgrade gate, declarative `file open` media-type handlers, and dynamic `SUPERVISOR` activation/respawn from `BasaltFS v2` | Public release package index hosting and optional third-party `.bpkg` ecosystem packages | Dual-arch HTTPS install, cold-reboot `SVC.KV` autostart, tamper/hijack/rollback/traversal rejection, live crash respawn, capability-diff upgrade, and clean revocation |
| Installer and Secure Boot (`tools/Basalt.ImageBuilder/`, `user/Base/Basalt.ConsoleCore/`) | Deterministic pure-C# PE32+ Authenticode + UEFI Secure Boot (`PK`/`KEK`/`db`) signing, Ring-3 `PeAuthenticodeVerifier` + `DiskProvisionGuard`, non-destructive GPT/FAT32 A/B USB installer (`install` noun), and pre-`ExitBootServices` `NVRAM.REQ` -> `Boot005A` registration | Public release UEFI CA/shim enrollment and physical bare-metal dual-boot field qualification | OVMF SMM Secure Boot enrollment, 1-byte tamper blocking, non-destructive dual-boot USB-to-NVMe install (`x86_64` and `ARM64`), cold NVMe `Boot005A` boot, and A/B Slot B fallback |
| Bare-Metal Platform | Verified on 12-core Intel Surface Pro (`VT-d`, GOP, xHCI), QEMU `x86_64`/`ARM64` matrices, hardware ACPI S5 soft-off, 4 KB `BFLT0001` flight recorder + Version-4 QR GOP cards, read-only `profile=hwcheck` mode, and Suite 25 adversarial ACPI corpus | Repeat multi-vendor physical Intel (`VT-d`), AMD (`AMD-Vi`), and ARM64 (`SMMUv3`) field qualification and optional vendor input/GPU `.bpkg` packages | Repeat bare-metal auto-qualification across physical Intel, AMD, and ARM64 hosts |

## Remaining Base OS Gaps (Tracked in `docs/base-os-catalog.json`)

All Base OS gaps, current hard limits, and package-tier exclusions are tracked in [docs/base-os-catalog.json](base-os-catalog.json) and audited on every build via `dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- catalog`.

| ID | Status | Owner | Remaining Base OS Requirement |
|---|---|---|---|
| `sec-csprng` | Missing | `BOOT*.EFI`, `NET.EXE`, `SUPERVISOR.EXE` | Seed `BasaltBootInfo` via `EFI_RNG_PROTOCOL` and mix `RDRAND`/`RDSEED`/`RNDR` into a reseeded CSPRNG (replacing `TSC + MAC + counter` hashing in `Tls13Client`) |
| `sec-utc-clock` | Missing | `BOOT*.EFI`, `NET.EXE`, `FS.EXE` | Capture UEFI `GetTime` at boot, add SNTP sync in `NET.EXE`, stamp `BasaltFS v2` inodes, and check X.509 expiry against UTC |
| `pkg-kindapp-cli` | Missing | `CONSOLE.EXE`, `SUPERVISOR.EXE` | Implement foreground native `KindApp` execution (`pkg run`) with scoped capabilities and console stdin/stdout ring piping |
| `fs-multi-volume` | Missing | `FS.EXE`, `CONSOLE.EXE` | Add `/volumes/<label>` mount table (`volume list`, `mount`, `unmount`) for secondary disks, removable FAT32 USB drives, and `KindFsDriver` packages |
| `pkg-remote-catalog` | Missing | `CONSOLE.EXE`, `SUPERVISOR.EXE` | Add signed remote catalog index lookup (`pkg sync`, `pkg search`, `pkg install <publisher>.<name>`) |
| `con-headless-input` | Missing | `CONSOLE.EXE` | Add serial UART console input for headless hosts and a fallback path when no USB xHCI keyboard is present |
| `con-editor-ux` | Missing | `CONSOLE.EXE` | Add built-in text editor and pager, non-US keymaps, multi-user workspaces, and gate `window` commands on `UI.COMP` |
| `net-webpki-tls` | Bounded | `NET.EXE` | Add ECDSA `P-256`/`P-384` and `RSA-PSS` X.509 verification, `/system/keys/` root CA store, and bounded HTTP `301`/`302`/`307`/`308` redirects |
| `net-tcp-multistream` | Bounded | `NET.EXE` | Replace single global TCP/TLS state with multi-socket client and listener tables, stream `> 4 MB` HTTPS downloads to `BasaltFS v2`, and renew DHCPv4 leases |
| `net-ipv6-global` | Bounded | `NET.EXE` | Add ICMPv6 Router Advertisement SLAAC global prefix configuration and dual-stack TCP/TLS |
| `pkg-host-scaling` | Bounded | `SUPERVISOR.EXE` | Scale `PackageServiceHost` dynamically past `16` packages, `8` services, and `4 MB` archive VMOs |
| `inst-ota-bundle` | Bounded | `CONSOLE.EXE` | Support atomic HTTPS download and staging of Tier-1 signed multi-binary Base OS release bundles into the inactive A/B ESP slot |
| `hw-baremetal-field` | Bounded | `BOOTX64.EFI`, `BOOTAA64.EFI` | Run physical AMD (`AMD-Vi`) and ARM64 (`SMMUv3`) `profile=hwcheck` and dual-boot qualification |

## Platform and Hypervisor Boot Matrix

Current boot status across virtual machines and physical hardware (audited in [docs/base-os-catalog.json](base-os-catalog.json)):

| Target | Status | IOMMU and I/O Path | Current Behavior and Requirements |
|---|---|---|---|
| QEMU `x86_64` (`q35` + `OVMF`) | Verified | Emulated `VT-d` (`intremap=on`) and `AMD-Vi`, `MCFG`, NVMe/AHCI, xHCI, NICs | Full Base OS, Secure Boot, A/B installer, `hwcheck`, and ACPI S5 pass continuously on `halo-strix` |
| QEMU `ARM64` (`virt` + `QEMU_EFI`) | Verified | Emulated `SMMUv3` + `GICv3 ITS` (`IORT`), `MCFG`, NVMe/AHCI, xHCI, `e1000e` | Full ARM64 Base OS, `SMMUv3` DMA isolation, dual-boot installer, and `hwcheck` pass |
| VMware Workstation and ESXi | Conditional | Optional virtual `VT-d` (off by default, needs Interrupt Remapping), NVMe/SATA, USB 3.1 xHCI, `e1000e` | Fails closed on defaults. Requires UEFI, `"Virtualize IOMMU"` with Interrupt Remapping, NVMe/SATA, xHCI, and `e1000e` |
| Oracle VirtualBox | Blocked | No guest `vIOMMU`, default `PIIX3` lacks `MCFG`, default NIC is older `82540EM` | Boots kernel and GOP console onto 64 MB RAMDisk, then blocks PCIe disk, USB input, and NIC (`IommuRequired`) |
| Microsoft Hyper-V Generation 2 | Blocked | No guest `vIOMMU`, proprietary `VMBus` (`StorVSC`, `NetVSC`, `SynthHID`) | Boots kernel and GOP console onto 64 MB RAMDisk with zero storage, keyboard, or network drivers |
| Intel `x86_64` Bare Metal | Conditional | Physical `VT-d` + Interrupt Remapping + `RMRR`, NVMe/AHCI, xHCI, Intel/Realtek/USB NICs | Verified on 12-core Intel Surface Pro. Needs BIOS `VT-d` on, Secure Boot off or key enrolled, USB keyboard on non-USB laptops, and wired/USB NIC |
| AMD `x86_64` Bare Metal | Unverified | Physical `AMD-Vi` (`IVRS`) + `IVMD`, NVMe/AHCI, xHCI, Intel/Realtek/USB NICs | Passes QEMU and Suite 25 IVRS corpora, awaiting first physical Ryzen or EPYC boot (BIOS IOMMU on) |
| `ARM64` Bare Metal (ACPI vs DeviceTree) | Unverified | Physical `SMMUv3` + `GICv3 ITS` via ACPI `IORT` | Targets ServerReady ACPI boards (unverified on silicon). Consumer DeviceTree ARM64 laptops halt at early boot |

## Filesystem and Disk Layout Design (`BasaltFS v2`)

Traditional operating systems scatter mutable state across dozens of overlapping global directories (`/usr/bin`, `/usr/lib`, `/etc`, `/var/lib`, `/opt`, or `System32`, `Program Files`, `AppData`, `ProgramData`) and grant ambient filesystem visibility unless layered ACLs block it. Basalt replaces that model with a strict two-partition disk layout and five top-level directories aligned directly with Ring-0 capabilities.

### Two-Partition Physical Disk Topology

1. **UEFI System Partition (FAT32, 256 to 512 MB):** Contains only `\EFI\BOOT\BOOTX64.EFI` (or `BOOTAA64.EFI`), `\EFI\BASALT\BOOT.CFG`, the seven active Base OS bootstrap SIPs in `\EFI\BASALT\`, and the previous known-good Base OS snapshot in `\EFI\BASALT.PREV\`. Base OS updates write to the inactive slot and flip the active pointer atomically so a failed kernel or base-service update rolls back cleanly without bricking boot.
2. **`BasaltFS v2` Volume Partition (GPT Type GUID `BA5A1701-4653-4F53-8000-424153414C54`):** Holds all system configuration, installed packages, per-app state, and user workspaces. `FS.EXE` mounts only partitions carrying the BasaltFS GPT type GUID and never writes to foreign OS partitions (NTFS, ext4, APFS).

### Five Top-Level Directories (Zero Global File Soup)

| Path | Mutability | Owner and Capability Boundary | Purpose |
|---|---|---|---|
| `/system/` | Restricted | Owned by `SUPERVISOR.EXE` and `FS.EXE` (`boot/`, `keys/`, `services/`, bounded `logs/`) | Persistent Base OS boot config, trusted root signing keys, enabled service list, and ring logs. Zero third-party app files ever write here. |
| `/pkgs/<publisher>.<name>/` | Immutable read-only | Mounted read-only by `SUPERVISOR.EXE` (`manifest.json`, `signature.sig`, `bin/`, `assets/`) | One self-contained active package folder per app (dropping `@<version>` side-by-side folders so stale versioned directories never accumulate or require garbage collection). Uninstalling deletes one folder once no active service references it. |
| `/apps/<publisher>.<name>/` | Per-app mutable | Scoped directory capability handle granted exclusively to that app (`config/`, `data/`, `cache/`) | Holds 100% of an application's settings, databases, and caches. Deleting `/apps/<publisher>.<name>/` wipes all app state with zero orphan files left behind. |
| `/users/<account>/` | User-owned | Zero ambient access for apps (`work/`, `downloads/`, `media/`) | Personal documents and project trees. Apps receive attenuated file or subfolder capability handles only when the user explicitly opens or passes a target. |
| `/volumes/<label>/` | Removable or secondary | Explicit capability mount points | Attached USB mass storage drives and secondary NVMe or SATA data partitions. |

### `BasaltFS v2` On-Disk Scaling and Format Policy

- **A/B Copy-on-Write Superblocks (`0xBA5A174653563032`):** Dual 4 KB superblocks at blocks `0` and `1` with 64-bit 4 KB block indices, deferred-free CoW commit ordering (`Write CoW blocks -> Flush -> Write inactive Superblock -> Flush`), and zero journal replay or `fsck`.
- **Dynamic Scaling Structures:** `128 MB` Copy-on-Write allocation groups (`32,768` blocks per group with lazy uninitialized bitmaps and a uniform 2-level group descriptor tree up to `16 TB`), a uniform 3-level CoW inode radix tree (`up to 8,388,608` dynamic 128-byte inodes), `4` inline extents spilling to a 2-level CoW extent tree (`131,072` extents per file), and 1-or-2-level 510-bucket hashed directories supporting `1..255` byte validated case-sensitive UTF-8 names.
- **Scoped Capabilities and Streaming I/O:** The five top-level directories (`/system`, `/pkgs`, `/apps`, `/users`, `/volumes`) are pinned with `SystemProtected` flags. `FsOpOpenScopedSession` mints subtree-locked `ReadOnly` or `ReadWrite` channels, unused upper bytes (`+0x840..+0xFFF`) of each 4 KB session ring carry UTF-8 paths with zero extra VMOs, zero-copy `FsOpReadFileRoVmo` serves cached files up to `64 MB`, and chunked streaming RPCs (`FsOpOpenWriteStream`, `FsOpWriteStreamChunk`, `FsOpCommitWriteStream`, `FsOpReadRange`) support multi-GB files.
- **Header-Magic Format Validation and Pluggable Ring-3 Filesystems:** Storage is format-agnostic raw bytes, while actions (`file read`, `file info`, `file open`, `task run`, `pkg install`) inspect actual file magic headers rather than trusting filename extensions or a global registry. Foreign disk formats (NTFS, ext4, APFS) are refused by `FS.EXE` and supported via optional unprivileged Ring-3 `.bpkg` filesystem drivers (`kind: "fs"`) bound to scoped partition block rings.

## Package Architecture and Scalable Signing

Basalt explicitly avoids three failure modes common in existing package ecosystems:

1. **The `npm` micro-dependency trap:** Hundreds of transitive runtime dependencies resolved on the user's machine, paired with install-time scripts that run arbitrary code with user privileges.
2. **The Linux `/usr/lib` lockstep trap:** One global shared library version (`glibc`, `openssl`, `libpng`) that forces every installed application and the base OS to upgrade in lockstep or break ABI.
3. **The `NixOS` store-closure trap:** Requiring users and maintainers to adopt a custom functional DSL and manage multi-gigabyte hash-addressed closure graphs where changing one flag rebuilds or redownloads gigabytes of cryptic store paths.

### Self-Contained NativeAOT `.bpkg` Bundles and Optional `.NET` JIT

- **Compile-time resolution, zero install-time SAT solver:** Package authors resolve `.NET` NuGet or `G#` libraries at build time and compile ahead of time via `dotnet publish` NativeAOT (`ilc` dead-code tree-shaking keeps core services to `35..160 KB`) into one self-contained `.bpkg` bundle containing `manifest.json`, `signature.sig`, `bin/x64/` and/or `bin/arm64/` executables, and static assets.
- **Zero install scripts and single-folder installs:** Installing a `.bpkg` verifies the signature and `SHA-256` file hashes in memory, checks the static capability manifest, and extracts read-only files into one active folder `/pkgs/<publisher>.<name>/`. Upgrades swap the folder atomically in place without leaving `@<version>` store clutter or requiring garbage collection.
- **Composition via IPC service contracts and extent deduplication:** Heavy subsystems (`BLK.*`, `FS.ROOT`, `NET.TCP`, `GPU.VK`, `UI.COMP`, `HID.IN`) are shared over versioned Ring-3 IPC rings rather than duplicated per app. Identical read-only assets or foreign `.dll`/`.so` libraries can be deduplicated by `SHA-256` content hash inside `BasaltFS v2` without exposing a mutable global library directory.
- **Declarative file handlers and optional `.NET` JIT:** `manifest.json` statically declares handled media types so `file open` grants the viewer a single-file read-only capability handle rather than ambient `/users` access. Base OS services stay 100% NativeAOT, while JIT `.NET` workloads run via an optional `basalt.dotnet.jit` package using strict `RW` to `RX` (`W^X` `MapProt.Replace`) page transitions gated by an explicit `codegen.wx` capability.

### Two-Tier Hybrid Post-Quantum Signing (`Ed25519 + ML-DSA-65`)

- **Tier 1 (Offline Root + Short-Lived Release Keys for Base OS):** Base OS kernels, Base SIPs, and official core packages are signed with hybrid `Ed25519 + ML-DSA-65` (NIST FIPS 204 post-quantum) signatures over `SHA-256` file manifests, certified by an offline root key stored in `/system/keys/` with TUF-style timestamped snapshots to defeat rollback and freeze attacks.
- **Tier 2 (Decentralized Publisher Keys, Namespace Pinning, and Local Dev Mode):** Third-party developers sign `.bpkg` bundles with their own `Ed25519 + ML-DSA-65` key pair without central store approval. Package IDs are normalized lowercase ASCII (`<publisher>.<name>`) and pinned to the publisher's public key on first install (with signed rotation certificates) so colliding names cannot hijack existing packages. Local developer builds auto-sign with a local machine key for zero-friction compile-and-run iteration.
- **Static Capability-Diff Gate on Upgrade:** Every `manifest.json` statically declares requested capabilities (for example `net.client`, `pci:0x030000`, `usb.hid`, `storage.app`, `codegen.wx`). On `pkg upgrade`, `SUPERVISOR.EXE` compares the new manifest against the installed grant set and blocks any silent privilege escalation until explicitly approved.

## Supporting Untested Bare-Metal Platforms Without Per-User Troubleshooting

Supporting arbitrary 64-bit hardware without 1-on-1 user debugging requires designing the Base OS to rely only on universal standards, degrade non-fatally when firmware lies, and produce self-contained diagnostics without serial cables.

1. **Universal Class-Driver Boot Floor:** Critical boot depends exclusively on architectural interfaces mandatory on modern 64-bit UEFI 2.0+ platforms: UEFI GOP framebuffer and memory map, ACPI 2.0+ (`MADT`, `MCFG`, `FADT`, `DMAR`, `IVRS`, `IORT`), architectural CPU timers (`TSC`/LAPIC on `x86_64`, Generic Timer and `GICv3` on `ARM64`), and standard PCI class drivers (`NVMe 1.0+`, `SATA AHCI 1.0+`, `USB xHCI 1.0+`). No vendor GPU, Wi-Fi, or chipset driver is ever required to reach a working console.
2. **Non-Fatal Firmware Quarantine and Tiered Fallbacks:** Real-world BIOS and UEFI tables frequently ship truncated MCFG regions, overlapping RMRRs, sparse APIC IDs, unaligned USB descriptors, or broken MSI-X tables. Ring-0 and Ring-3 parsers validate bounds and checksums defensively, quarantine single faulty PCI devices rather than panicking the host, step down cleanly along standard tiers (`MSI-X` to `MSI`, `48`-bit to `39`-bit IOMMU width), and display the exact BIOS setting to enable when consumer firmware ships with `VT-d` or `AMD-Vi` turned off.
3. **Zero-Serial Black-Box Flight Recorder (`LASTBOOT.LOG` + GOP QR Code):** Almost no end user owns a UART cable. Every boot maintains a fixed-size structured flight-recorder ring (ACPI table headers, PCI BDF and class inventory, IOMMU unit state, last 64 `@EVENT` telemetry entries, and fault RIP/register dumps, with zero personal data). On halt or fault, Basalt flushes `\EFI\BASALT\LASTBOOT.LOG` to the boot ESP/USB when writable and renders a HiDPI GOP diagnostic card plus a scannable QR code on screen when storage cannot be mounted. Users submit complete hardware diagnostics with one phone photo or one 4 KB file.
4. **Adversarial Real-World `acpidump` Corpus in CI:** Collected and mutated real-world `acpidump` snapshots from diverse Intel, AMD, and ARM64 boards run continuously inside `tests/Basalt.Kernel.Tests/` and the `halo-strix` harness (covering split DMAR/IVRS/IORT units, 256+ sparse APIC IDs, multi-segment PCIe, above-4G 64-bit BARs, and malformed descriptors) so every discovered firmware quirk becomes a permanent deterministic regression test.
5. **Non-Destructive USB `Hardware Compatibility Check` Mode:** Every public release USB includes a read-only boot option (`Hardware Compatibility Check`) that exercises SMP wakeup, timers, IOMMU translation, storage enumeration, xHCI input, and GOP scanout without modifying internal disks, outputting a clear pass/warn summary before the user ever installs Basalt.

## Implementation Milestones

### Milestone 1: `BasaltFS v2` Scalable Volume Format (Implemented)

- Implemented `128 MB` CoW allocation groups, uniform 3-level CoW inode radix tree (`up to 8,388,608` inodes), inline+tree extents, `255`-byte UTF-8 hashed directory trees, chunked streaming multi-GB VMO I/O, capability-scoped directory sessions, `FileFormatInspector`, and the five protected root directories (`/system`, `/pkgs`, `/apps`, `/users`, `/volumes`) in `user/Base/Basalt.Sip.Fs/` and `user/Base/Basalt.ConsoleCore/`.
- Preserved dual-superblock deferred-free CoW atomic commits, strict BasaltFS GPT partition-type scoping, `BLK.*` driver-restart recovery, and deterministic power-loss tearing plus `10,000+` inode qualification gates.

### Milestone 2: Physical Networking, TCP, DNS, and TLS 1.3 (Implemented)

- Extended `user/Base/Basalt.Sip.Network/` and `user/Base/Basalt.Sip.UsbInput/` with IOMMU-isolated Ring-3 drivers for Intel `e1000e`, Intel `igb`/`igc` (`I210`/`I211`/`I225`/`I226`), Realtek `RTL8111`/`RTL8168`/`RTL8125`, and USB `CDC-ECM`/`CDC-NCM`/`RTL8153` Ethernet bridged over the `128 KB` `NET.USB` shared VMO ring, with `SUPERVISOR.EXE` live driver restart support.
- Implemented dynamic IPv4/IPv6 routing, DHCPv4 configuration, UDP/TCP-53 DNS stub resolution (`A`, `AAAA`, `TC=1` fallback, cache, `NXDOMAIN`), reliable streaming TCP (`250 ms` tickless RTO retransmission and out-of-order reassembly), pure-G# zero-C TLS 1.3 (`SHA-256`/`384`/`512`, `HKDF`, `X25519`, `ChaCha20-Poly1305`, `AES-128-GCM`, `Ed25519` X.509v3 with RFC 6125 SAN verification), HTTPS (`Content-Length` and chunked), and the Basalt console `net` noun (`status`, `dhcp`, `dns`, `ping`, `fetch`).
- Added deterministic crypto self-tests, adversarial TLS rejection gates (untrusted CA, hostname mismatch, bad `CertificateVerify`, tampered AEAD tag), TCP loss/out-of-order stress, and live `x86_64` (`e1000e`, `igb` with `NET.IP` respawn, `usb-net`) plus `ARM64` (`e1000e` behind `SMMUv3`) HTTPS-to-`BasaltFS v2` verification.

### Milestone 3: Signed `.bpkg` Bundles and Dynamic Supervisor Activation (Implemented)

- Implemented `.bpkg` v1 binary archive reader/validator, pure-G# and pure-C# NIST FIPS 204 `ML-DSA-65` + RFC 8032 `Ed25519` hybrid two-tier verification (Tier-1 offline root delegation and anti-rollback timestamps, Tier-2 decentralized publisher TOFU pinning and signed key rotation, Tier-3 machine-local developer packing), static capability-diff upgrade gating, and declarative `file open` single-file read-only VMO media-type resolution in `user/Sdk/Basalt.Sdk/`, `user/Base/Basalt.Sip.Supervisor/`, and `user/Base/Basalt.ConsoleCore/`.
- Upgraded `SUPERVISOR.EXE` (`PackageServiceHost.gs`) to verify, extract into single unversioned `/pkgs/<id>/` folders, provision scoped `/apps/<id>/` storage sessions, launch, filter `SUP.DIR` capabilities, auto-respawn on fault, live-upgrade, cold-boot auto-start, and cleanly revoke dual-architecture Ring-3 packages (verified with dual-arch `KVSTORE.EXE` `SVC.KV` on `x86_64` and `ARM64`) from `BasaltFS v2` without repacking the Shippable Base OS ESP (`images_verified == 7`).

### Milestone 4: Self-Hosting Bare-Metal Installer and UEFI Secure Boot (Implemented)

- Implemented deterministic pure-C# PE32+ Authenticode and UEFI Secure Boot (`PK`, `KEK`, `db`, and `SECENROL.EFI`) signing in `tools/Basalt.ImageBuilder/` while preserving `/Brepro` and `--build-id=none` bit-identical rebuilds across `x86_64` and `ARM64`.
- Implemented Ring-3 RSA-2048 Authenticode pre-write verification (`PeAuthenticodeVerifier.gs`), non-destructive foreign-partition write lockout (`DiskProvisionGuard.gs`), privileged `SUP.DIR` admin block brokering across `NVME.EXE`, `AHCI.EXE`, and `XHCI.EXE`, a pure-G# GPT/FAT32 ESP provisioner (`Fat32EspProvisioner.gs`), and the Basalt console `install` noun (`status`, `inspect`, `run`, `update`, `rollback`).
- Extended Ring-0 pre-`ExitBootServices` UEFI handoff (`UefiBootVariables.cs`, `UefiSipImageReader.cs`) to report `SecureBoot`/`SetupMode`, consume `\EFI\BASALT\NVRAM.REQ` into `Boot005A` and `BootOrder`, and fall back automatically from `\EFI\BASALT\` to `\EFI\BASALT.PREV\` on missing or damaged Slot A images, verified in Suite 24, Ring-3 `InstallerSecurityRunner`, and live OVMF SMM Secure Boot + dual-boot USB-to-NVMe QEMU gates on `x86_64` and `ARM64`.

### Milestone 5: Multi-Platform Bare-Metal Qualification and Flight Recorder (Software Complete, Field Runs Pending)

- Implemented the zero-allocation 4 KB `BFLT0001` black-box flight recorder (`FlightRecorder.cs`), pure-integer ISO/IEC 18004 Version 4-L GF(256) Reed-Solomon QR encoder (`QrCodeV4.cs`), HiDPI GOP fatal and hardware-compatibility QR cards (`DiagnosticQrCard.cs`), pre-`ExitBootServices` `\EFI\BASALT\LASTBOOT.LOG` persistence, and console `system compat` and `system log` (`/system/lastboot.log`) commands.
- Implemented non-destructive read-only USB `Hardware Compatibility Check` mode (`profile=hwcheck`) enforcing zero physical media writes across `NVME.EXE`, `AHCI.EXE`, `XHCI.EXE`, and `FS.EXE` (verified bit-for-bit against SHA-256 canary disks on both `x86_64` VT-d and `ARM64` SMMUv3).
- Implemented hardware ACPI S5 soft power-off (`AcpiFadtS5.cs`, supporting legacy `PM1a`/`PM1b`, `X_PM1a`/`X_PM1b`, HW-Reduced `SLEEP_CONTROL_REG`, and DSDT AML `\_S5_`), verified without `isa-debug-exit` (`ExitCode == 0`), plus Suite 25 adversarial multi-vendor ACPI corpus tests.
- Remaining field items awaiting physical host availability (`surface-1` currently offline): repeat bare-metal runs across physical Intel (`VT-d`), AMD (`AMD-Vi`), and ARM64 (`SMMUv3`) machines and optional vendor driver `.bpkg` packages (such as Surface Type Cover SPI/HID and vendor Vulkan GPUs).
