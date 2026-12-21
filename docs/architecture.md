# Basalt OS Architecture Specification

Basalt is a capability-based microkernel operating system written in `.NET 11` NativeAOT (`C# 15` in Ring 0, `G#` in Ring 3). Ring 0 exposes 15 frozen capability calls, and every driver, filesystem, network stack, compositor, and foreign OS runtime runs in Ring 3 behind hardware IOMMU isolation.

```gsharp
struct FrameSubmit {
    SurfaceVmo: uint64
    FenceValue: uint64
    Width: uint32
    Height: uint32
}

fn SubmitFrame(channel: Channel, frame: FrameSubmit) -> int32 {
    guard let slot = channel.TryReserveRingSlot() else {
        return -1
    }
    slot.Write(frame)
    return channel.SignalRing()
}
```

## 1. Shippable Base OS Hard Line (`TIER-01`)

A component belongs in the Base OS only if a 64-bit UEFI machine cannot securely boot, isolate hardware DMA, mount its root volume, reach an authenticated HTTPS endpoint, verify and launch signed `.bpkg` packages, or operate an administrative console without it. Every higher layer ships as an unprivileged `.bpkg` package under `/pkgs/`.

### Exact Base OS ESP Payload

The Shippable Base OS UEFI System Partition contains one kernel per architecture (`BOOTX64.EFI` or `BOOTAA64.EFI`), `BOOT.CFG`, and seven Ring-3 `G#` services. No other binary may enter `user/Base/` or `\EFI\BASALT\`.

| Binary | Source | Service Tag | Bare-Minimum Responsibility |
|---|---|---|---|
| `BOOTX64.EFI` / `BOOTAA64.EFI` | `src/Basalt.Kernel/` | Ring 0 | 15 frozen capability calls, paging, SMP tickless scheduler, hardware IOMMU jail, UEFI handoff |
| `SUPERVISOR.EXE` | `user/Base/Basalt.Sip.Supervisor/` | `SUP.DIR` | Service broker, crash-respawn supervisor, hybrid `Ed448 + ML-DSA-87` (`BSLTSIG2`) `.bpkg` v2 package host |
| `NVME.EXE` | `user/Base/Basalt.Sip.NvmeDriver/` | `BLK.NVME` | IOMMU-isolated PCIe NVMe block service and RAMDisk fallback |
| `AHCI.EXE` | `user/Base/Basalt.Sip.AhciDriver/` | `BLK.AHCI` | IOMMU-isolated PCIe SATA AHCI block service |
| `FS.EXE` | `user/Base/Basalt.Sip.Fs/` | `FS.ROOT` | `BasaltFS v2` Copy-on-Write root volume, scoped directory sessions, and `/volumes/` mount router |
| `XHCI.EXE` | `user/Base/Basalt.Sip.UsbInput/` | `HID.IN`, `BLK.USB`, `NET.USB` | PCIe USB xHCI 1.2 controllers, hubs, hotplug, HID input, USB mass storage, USB Ethernet |
| `NET.EXE` | `user/Base/Basalt.Sip.Network/` | `NET.IP` | IOMMU-isolated PCIe and USB NICs, IPv4/IPv6, DHCP, DNS, TCP, TLS 1.3, SNTP, HTTPS |
| `CONSOLE.EXE` | `user/Base/Basalt.Sip.Console/` + `Basalt.ConsoleCore` | None | UEFI GOP text console, structured noun-verb shell, and A/B UEFI Secure Boot installer |

### Explicitly Excluded from Base OS (Package Tier Only)

These capabilities must never enter `src/Basalt.Kernel/` or `user/Base/`. They install into `/pkgs/<publisher>.<name>/` as signed `.bpkg` packages.

| Excluded Area | Package Example | Why Excluded |
|---|---|---|
| [Basalt Desktop](desktop.md) windowing and UI | `COMP.EXE`, `SHELL.EXE` (`user/Packages/`) | Headless and minimal installs need only the administrative console |
| 3D Vulkan GPU drivers | `GPUDRV.EXE`, vendor RDNA / Xe / GSP ICDs | Vendor GPU stacks are large and hardware-specific |
| Foreign OS personalities | `PICOHOST.EXE` (Linux `ELF64`, Win64 `PE32+`, `DX12`) | App compatibility stays isolated per process in `/pkgs/` |
| Foreign filesystems | `basalt.fs.ntfs`, `basalt.fs.ext4`, `basalt.fs.exfat` | `FS.EXE` mounts only BasaltFS partitions and delegates foreign formats to `KindFsDriver` packages |
| Wireless, audio, and vendor buses | Wi-Fi, Bluetooth, HDA/USB audio, SPI/I2C laptop HID | Large firmware and device-specific stacks do not belong in the bootstrap ESP |
| Dynamic `.NET` JIT | `basalt.dotnet.jit` | Base OS stays 100% NativeAOT with zero JIT attack surface |

## 2. System Topology

```mermaid
flowchart TD
    subgraph PkgTier["Optional .bpkg Packages (/pkgs/)"]
        Desktop["Compositor (UI.COMP) and Desktop Shell"]
        GpuPkg["Ring-3 Vulkan GPU Capsule (GPU.VK)"]
        PicoPkg["Foreign Library-OS Host (PICOHOST.EXE: Linux ELF64, Win64 PE32+)"]
        ExtPkg["Native Apps, Foreign FS Drivers, Wi-Fi, Audio, .NET JIT"]
    end

    subgraph BaseTier["Shippable Base OS Ring-3 SIPs (ESP)"]
        Sup["SUPERVISOR.EXE (SUP.DIR + .bpkg Host)"]
        Con["CONSOLE.EXE (GOP Console + A/B Installer)"]
        Fs["FS.EXE (BasaltFS v2 FS.ROOT)"]
        Blk["NVME.EXE (BLK.NVME) and AHCI.EXE (BLK.AHCI)"]
        Usb["XHCI.EXE (HID.IN, BLK.USB, NET.USB)"]
        Net["NET.EXE (NICs, IP, TCP, TLS 1.3, HTTPS)"]
    end

    ABI["Frozen 15-Call Capability ABI (Calls 0..14), Zero-Copy VMO Rings"]
    Kernel["Ring-0 Microkernel (BOOTX64.EFI / BOOTAA64.EFI): Paging, SMP Tickless Scheduler, IOMMU, Pico Trap Bounce"]
    HW["64-Bit UEFI 2.0+ Hardware: x86-64-v1 / ARMv8.0-A, ACPI, VT-d / AMD-Vi / SMMUv3"]

    Desktop --> ABI
    GpuPkg --> ABI
    PicoPkg --> ABI
    ExtPkg --> ABI
    Sup --> ABI
    Con --> ABI
    Fs --> ABI
    Blk --> ABI
    Usb --> ABI
    Net --> ABI
    ABI --> Kernel
    Kernel --> HW
```

## 3. Ring-0 Microkernel Requirements (`ARCH-K01..K07`)

| ID | Requirement | Specification |
|---|---|---|
| `ARCH-K01` | Frozen 15-call zero-GC TCB | Ring 0 compiles `<NoStdLib>true</NoStdLib>` against `Basalt.ZeroCore` with zero GC heap, zero drivers, zero filesystems, zero networking, zero graphics state, and zero syscalls beyond Calls `0..14`. |
| `ARCH-K02` | Universal 64-bit UEFI floor | Boot directly from 64-bit UEFI `2.0+` + ACPI `2.0+` on baseline `x86-64-v1` (`BOOTX64.EFI`, `x2APIC`/`xAPIC`, `TSC-Deadline`/one-shot LAPIC) and `ARMv8.0-A` (`BOOTAA64.EFI`, 4 KB granule, `PSCI`, `GICv3` + `ITS`, Generic Timer) behind `ArchHal`. |
| `ARCH-K03` | Address split and `W^X` | Rebase Ring 0 permanently into `0xFFFF_8000_0000_0000+` (`U=0`), keep `0x0..0xFFFF` unmapped, open `0x10000..0x0000_7FFF_FFFF_FFFF` (`U=1`) to Ring 3, fix the sealed syscall trampoline at `0x0000_7FFF_FFFF_0000`, and enforce strict `W^X` everywhere. |
| `ARCH-K04` | Boot-proportional scaling | Zero fixed `.bss` machine ceilings. Dynamically size bitmaps and `InitEpoch` arenas for `1..1,024` CPUs, `128 MB..64 TB` RAM, demand-paged `2^20`-slot generational handle tables (`[Gen:32 | Rights:8 | Kind:4 | Slot:20]`), and `32 GB` radix RAM VMOs. |
| `ARCH-K05` | Tickless preemptive scheduling | Use per-CPU `CpuLocal` (`SWAPGS` / `TPIDR_EL1`), `O(1)` per-core runqueues, `IF=1` Ring-3 execution, extended vector/TLS state preservation, and one-shot deadline timers disarmed whenever `<= 1` thread is runnable. |
| `ARCH-K06` | Mandatory default-deny IOMMU | Boot `VT-d` (`DMAR`), `AMD-Vi` (`IVRS`), and `SMMUv3` (`IORT`) in default-deny with `RMRR`/`IVMD` unity maps. Fail closed (`IommuRequired`) when inactive, exclude MSI-X Table/PBA pages from `MmioMapBar`, mediate MSI/MSI-X via `IrqBindEvent`, and quarantine frames on `IOTLB` timeout. |
| `ARCH-K07` | Conservation and diagnostics | Maintain exact double-entry physical frame conservation (`KernelAudit.VerifyAll` `delta == 0`), a 4 KB `BFLT0001` flight recorder (`LASTBOOT.LOG` + Version-4 GOP QR card), and ACPI S5 / `PSCI` power-off and reset. |

### Frozen 15-Call Ring-0 ABI

| Primitive Group | Calls | Scope |
|---|---|---|
| Virtual Memory and Capabilities | `0 VmoCreate`, `1 VmoMap`, `2 CapGrant`, `3 CapRevoke` | Zeroed physical RAM VMOs, `W^X` mapping and `MapProt.Replace` reprotect, monotonic attenuation, and authoritative revocation |
| IPC Channels and Rings | `4 ChannelCreate`, `5 RingSignal`, `6 HandleTransfer` | Zero-copy shared-memory ring signaling and atomic linear handle transfer |
| Execution and Sync | `7 ThreadSpawn`, `8 ThreadYield`, `9 WaitSetWait` | Preemptive guard-paged threads and tickless `WaitAny` / `WaitAll` multi-object wait sets |
| Sandboxes and Hardware | `10 TaskCreate`, `11 PicoTrapRegister`, `12 IommuBindVmo`, `13 MmioMapBar`, `14 IrqBindEvent` | Native and Pico-process tasks, Ring-3 syscall reflection, hardware DMA binding, BAR mapping, and IRQ delivery |

## 4. Bare-Minimum Base OS Subsystem Requirements (`ARCH-B01..B06`)

Each Base OS service links `Basalt.Sip.Runtime` for a private VMO-backed local heap reclaimed in `O(1)` time on exit or crash respawn.

| ID | Subsystem | Bare-Minimum Base OS Requirement |
|---|---|---|
| `ARCH-B01` | `SUPERVISOR.EXE` (`SUP.DIR`) | Start core Base SIPs, broker session channels by linear transfer, respawn crashed services via fault rings, verify hybrid `Ed448 + ML-DSA-87` (`BSLTSIG2`) `.bpkg` v2 bundles into `/pkgs/<id>/`, provision scoped `/apps/<id>/`, enforce static capability-diff upgrades, and launch native `KindService` and foreground `KindApp` packages. |
| `ARCH-B02` | `NVME.EXE`, `AHCI.EXE`, `XHCI.EXE` (`BLK.*`) | Serve zero-copy IOMMU-isolated block read, write, and flush rings, enforce non-destructive foreign-partition write lockout (`DiskProvisionGuard`), and honor zero-write `profile=hwcheck` mode. |
| `ARCH-B03` | `FS.EXE` (`FS.ROOT`) | Format and mount crash-consistent `BasaltFS v2` A/B CoW volumes (up to `16 TB`, `8.38M` inodes, hashed `255`-byte UTF-8 dirs), pin the five root directories (`/system`, `/pkgs`, `/apps`, `/users`, `/volumes`), enforce subtree-scoped sessions, stream multi-GB I/O, and route secondary or removable mounts under `/volumes/<label>`. |
| `ARCH-B04` | `XHCI.EXE` (`HID.IN`, `NET.USB`) | Drive PCIe xHCI 1.2 controllers, USB 2.0/3.0 hubs, live hotplug/unplug, HID keyboards and mice, USB BOT mass storage, and USB CDC-ECM/NCM/RTL8153 Ethernet. |
| `ARCH-B05` | `NET.EXE` (`NET.IP`) | Drive IOMMU-isolated PCIe and USB NICs (`virtio-net`, `e1000e`, `igb`/`igc`, `RTL8111`/`8168`/`8125`, USB Ethernet), configure IPv4/IPv6 and DHCP, resolve DNS, multiplex TCP/TLS 1.3 streams using a hardware-seeded CSPRNG and SNTP UTC clock, verify X.509 chains against `/system/keys/`, and stream HTTPS downloads directly to `BasaltFS v2`. |
| `ARCH-B06` | `CONSOLE.EXE` + `Basalt.ConsoleCore` | Render a HiDPI UEFI GOP administrative console with headless UART input fallback, execute structured `<noun> <verb> [target] [key:value]` tables with `where`, `sort`, `select`, and `take` pipes, manage signed `.bpkg` packages, and run the non-destructive A/B UEFI Secure Boot installer (`\EFI\BASALT\` and `\EFI\BASALT.PREV\`, `Boot005A`). |

### Two-Partition Disk Layout and Five Root Directories

1. **UEFI System Partition (FAT32, 256 to 512 MB):** Holds `\EFI\BOOT\BOOTX64.EFI` (or `BOOTAA64.EFI`), active `\EFI\BASALT\` (7 Base SIPs + `BOOT.CFG`), and fallback `\EFI\BASALT.PREV\`.
2. **`BasaltFS v2` Partition (GPT Type `BA5A1701-4653-4F53-8000-424153414C54`):** Holds strictly five pinned top-level directories: `/system` (config, trust keys, service list, ring logs), `/pkgs` (immutable active package folders), `/apps` (per-app scoped mutable state), `/users` (user workspaces with zero ambient app access), and `/volumes` (secondary and removable mount points).

## 5. Package Extension Contracts (`ARCH-P01..P04`)

| ID | Extension Layer | Contract Against Base OS |
|---|---|---|
| `ARCH-P01` | Self-contained `.bpkg` v2 bundles | Compile NativeAOT binaries at build time via `zero-gc` (`C#`/`G#`) or `full-bcl` (`C#`/`F#` `.NET 11` NativeAOT PAL) profiles with zero install scripts or runtime dependency solver. Support multi-component bundles (`components[]`) and declarative `requires[]` package dependencies signed with hybrid cofactored `Ed448 + ML-DSA-87` (`BSLTSIG2`, Tier-1 offline root, Tier-2 publisher TOFU pinning, Tier-3 local dev). |
| `ARCH-P02` | Vulkan GPU capsule and compositor | Run vendor GPU drivers (`GPU.VK`) inside an IOMMU-isolated Ring-3 package and desktop compositors (`UI.COMP`) over shared swapchain VMOs and timeline fences. |
| `ARCH-P03` | Drawbridge foreign Pico-processes | Map one shared read-only `PICOHOST.EXE` VMO into isolated `TaskFlags.PicoProcess` tasks using `Call 11` (`PicoTrapRegister`) to host unmodified Linux `ELF64` and Win64 `PE32+` GameCore binaries with zero Ring-0 OS personalities. |
| `ARCH-P04` | Pluggable filesystems and `.NET` JIT | Mount foreign disk formats via unprivileged `KindFsDriver` `.bpkg` services bound to one partition block ring. Run optional `.NET` JIT workloads via `basalt.dotnet.jit` gated by `codegen.wx` (`MapProt.Replace` `RW` to `RX`). |

## 6. Specification and Drift Governance

- **Live Base OS inventory and gap tracker:** [docs/base-os-catalog.json](base-os-catalog.json), enforced on every build by `BaseOsCatalogAudit` (`dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- catalog`).
- **Mandatory invariants (`MUST` / `NEVER`):** [docs/engineering-invariants.md](engineering-invariants.md).
- **ABI wire layouts and stage pass gates:** [docs/kernel-proof-specifications.md](kernel-proof-specifications.md).
- **Release roadmap and hardware qualification:** [docs/roadmap.md](roadmap.md).
