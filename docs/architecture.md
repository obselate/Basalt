# Basalt OS Architecture

A capability-based hybrid microkernel operating system modeled on Dave Cutler's modular Windows NT 3.1 architecture and Microsoft Research's Singularity, Midori, and Drawbridge designs. The entire native system compiles to standalone machine code via `.NET 11 NativeAOT` (`C# 15` in Ring 0, `G#` across user space) and exposes **Vulkan** as its sole graphics and compute ABI. Every hardware driver, filesystem, compositor, and foreign OS personality runs in Ring 3 over zero-copy shared-memory rings, allowing native `.NET` software and unmodified 64-bit Windows, Linux, and Android applications to execute side by side on bare metal.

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

## System Topology

```mermaid
flowchart TD
    subgraph NativeSIPs["User Space: Native G# Software-Isolated Processes"]
        Apps["G# and .NET Native Apps"]
        Comp["G# Vulkan Compositor and Audio Server"]
        Shell["G# Structured Object Shell"]
        Drivers["G# Drivers (NVMe, xHCI, Filesystems, TCP/IP)"]
    end

    subgraph ForeignPico["User Space: Foreign App Pico-Processes"]
        WinApp["Windows 64-bit PE32+ App + Shared G# GameCore Library-OS VMO (ntdll, kernelbase, vulkan-1.dll)"]
        LinApp["Linux and Android ELF App + Per-App POSIX/Bionic Library OS (libvulkan.so.1, Wayland, PipeWire)"]
    end

    subgraph GpuCapsule["User Space: Hardware-Jailed GPU Capsule"]
        GpuDrv["Ring-3 GPU Driver Process (amdgpu + RADV, nvidia-open + GSP, Intel xe + ANV)"]
    end

    ABI["Capability Kernel ABI (15 Calls), Zero-Copy VMO Rings, Hardware Timeline Fences"]
    Kernel["Ring-0 Microkernel (C# 15 + Basalt.ZeroCore): CR3 Page Tables, Double-Entry Audit, IOMMU Grants, NTSYNC Wait Sets, Syscall Trap Bounce"]
    Asm["CPU Boot and Trap Stub (boot_trap.S: LGDT, LIDT, CR3, MSR, iretq, sysretq, Ring-3 Trampoline)"]
    HW["64-bit UEFI (PE32+ BOOTX64.EFI), CPU Ring 0/3 MMU, IOMMU (VT-d / AMD-Vi), PCIe ReBAR GPU and NVMe"]

    Apps --> ABI
    Comp --> ABI
    Shell --> ABI
    Drivers --> ABI
    WinApp --> ABI
    LinApp --> ABI
    GpuDrv --> ABI
    ABI --> Kernel
    Kernel --> Asm
    Asm --> HW
```

## 1. Ring-0 Microkernel and Boot Pipeline

The kernel targets a minimal Ring-0 Trusted Computing Base limited strictly to the 15 capability calls in allocation-free `C# 15` plus assembly, built deterministically with official `.NET 11` NativeAOT tooling.

- **Direct 64-bit UEFI boot:** `Basalt.Kernel` compiles against `Basalt.ZeroCore` (`<NoStdLib>true</NoStdLib>`) through `.NET 11.0.100` (pinned in `global.json`) and direct `ilc 11.0.0` (`--systemmodule:Basalt.ZeroCore --targetos:windows --targetarch:x64|arm64 --noscan --noinlinetls -O`) with `[module: SkipLocalsInit]`, assembled with `clang -Werror` and linked with stock `lld-link /subsystem:efi_application /entry:EfiMain /nodefaultlib /base:0x100000 /Brepro /WX` into reproducible `PE32+` `BOOTX64.EFI` and `BOOTAA64.EFI` images without any 16-bit real-mode stage. `x86_64` Ring 0 and native Ring-3 `SIP`s target baseline 64-bit `x86-64-v1` + UEFI `2.0+` with runtime CPUID feature upgrades (`XSAVE`/`XSAVEOPT`, `AVX`/`AVX2`, `FSGSBASE`, `SMEP`, `SMAP`, `UMIP`, `PCID`/`INVPCID`, `x2APIC`, `TSC-Deadline`, `CLFLUSHOPT`). `ARM64` (`BOOTAA64.EFI` + native `0xAA64` G# `SIP`s behind the `ArchHal` seam) targets baseline `ARMv8.0-A` (`VMSAv8-64` 4 KiB granule, `EL2` to `EL1h` drop, `PSCI` `1,024`-CPU SMP, `GICv3` + `GICv3 ITS` LPI MSI-X, `ARM Generic Timer` tickless `CNTP_CVAL_EL0`, and `ACPI IORT` `SMMUv3` DMA isolation).
- **Minimal assembly boundary:** `src/Basalt.Kernel/Arch/x86_64/boot_trap.S` supplies only privileged CPU instructions and low-level entry stubs unavailable in CIL (`LGDT`, `LIDT`, `CR3` switches, `STAR`/`LSTAR`/`SFMASK` MSR wiring, `FXSAVE64`/`XSAVE`/`XSAVEOPT` and `MSR`/`FSGSBASE` context switches, deferred `XMM0..5` preservation with a trimmed zero-XMM `BasaltSyscallFastDispatch` `sysretq` exit, 256-entry ISR dispatch frames, `iretq`, sanitized `sysretq`, and the sealed Ring-3 capability syscall trampoline).
- **Zero-GC Ring-0 execution and Zircon/NT dynamic scaling:** Kernel `C#` uses `[RuntimeExport]`, `[UnmanagedCallersOnly]`, explicit `StructLayout`, `Span<T>`, boot-proportional page-backed kernel arenas (`PhysicalAllocator.CarvePermanentArenaBytes` keyed by `InitEpoch` with zero multi-megabyte `.bss` bloat), and demand-paged generational object trees. Physical frame bitmaps (`FreeBitmap`, `SeenBitmap`, `QuarantinedBitmap`) and the `64 TiB` higher-half direct physical map scale dynamically to discovered RAM without a `64 GiB` ceiling. Multi-word `CpuMask` (`up to 1,024` CPUs), dynamic per-CPU `CpuLocal`/`GDT`/`TSS` structures, `O(1)` intrusive per-core runqueues, boot-proportional `Tasks`/`Threads`/`Vmos`/`Channels`/`WaitSlots`/`Devices`/`DmaBindings`/`IrqEvents`, demand-paged 2-level `1,048,576`-slot (`2^20`) per-task generational handle tables with monotonic `FloorGeneration` ABA protection, multi-level radix VMOs (`up to 32 GiB` per RAM VMO plus unbounded physical MMIO ReBAR VMOs and `2 MiB` WC huge-page `MmioMapBar`), a root supervisor emergency frame reserve, and dynamic UEFI memory-map, staged-image, and `BasaltBootInfo` sizing allow the exact same kernel binary to scale from tiny 64-bit devices to multi-socket terabyte servers. Ring 0 holds zero garbage-collected heap, zero filesystems, zero network stacks, zero graphics state, and zero foreign OS syscalls.
- **Strict supervisor and user address-space split:** In Stages 1 and 2 early boot, `PML4[0]` (`0..512 GiB` identity image region) and `PML4[256..511]` (`0xFFFF_8000_0000_0000` higher-half direct physical map) are supervisor-only (`U=0`), while Ring 3 occupies `PML4[1..255]`. At Stage 3 entry, Ring 0 rebases `RIP`, `RSP`, `GDTR`, and `IDTR` exclusively into `PML4[256..511]` and clears `PML4[0]`, leaving `0x0..0xFFFF` unmapped for null-deref trapping and opening `0x10000..0x0000_7FFF_FFFF_FFFF` (`PML4[0..255]`) to native `G#` and foreign `ELF`/`PE32+` images (`U=1`). The sealed read-only executable syscall trampoline remains fixed at `0x0000_7FFF_FFFF_0000`.
- **Mandatory engineering invariants:** All Ring-0 and Ring-3 subsystems follow the paired `MUST` and `NEVER` rules in [engineering-invariants.md](engineering-invariants.md) (tickless one-shot timers, higher-half-only kernel execution, per-core `SWAPGS` `CpuLocal`, and zero legacy PC fallbacks).

| Kernel primitive group | Operations | Responsibility |
|---|---|---|
| **Virtual Memory Objects** | `VmoCreate`, `VmoMap`, `CapGrant`, `CapRevoke` | Physical page allocation, shared zero-copy mappings with selective `MapProt.None` unmap and `MapProt.Replace` `W^X` reprotect, monotonic VMO and revocable `DeviceCap` lease attenuation, and authoritative capability revocation (VMOs, devices, channels, tasks, threads, IRQs) |
| **IPC Rings and Channels** | `ChannelCreate`, `RingSignal`, `HandleTransfer` | Typed capability endpoints, lock-free shared-memory rings, and linear handle passing |
| **Execution and Sync** | `ThreadSpawn`, `ThreadYield`, `WaitSetWait` | Preemptive scheduling, per-core runqueues, thread reaping, and `NTSYNC`-style multi-object wait sets |
| **Hardware and Sandbox** | `TaskCreate`, `PicoTrapRegister`, `IommuBindVmo`, `MmioMapBar`, `IrqBindEvent` | Native and Pico-process task creation, syscall trap reflection, device PCIe BAR mapping, hardware DMA pinning, and IRQ delivery |

## 2. Verification-First Architecture and Documentation Contract

Checkability and deterministic testing are built into Ring 0 from the ground up rather than retrofitted after bring-up.

- **Dual-target host verification (`KernelPlatform` seam):** Pure Ring-0 subsystems (`CapabilityTypes`, `CapabilityTableOps`, `BootOptions`, `AcpiMadt`, `TicklessPolicy`, `IrqSpinLock`, `PhysicalAllocator`, `PageTables`, `VmoStore`, `ChannelStore`, `PeImageLoader`, `PicoTrap`, `AcpiIommu`, `PciConfig`, `IommuDomainStore`, `SyscallContractCore`, and `KernelAudit`) depend only on the minimal `KernelPlatform` hardware seam (`PhysToVirt`, `InvalidatePage`, `FlushTlbGlobal`, `AtomicReadFencedU64`, `ReadMmioU8..64`/`WriteMmioU8..64`, `IommuSyncDomain`/`IommuSyncIotlb`/`IommuSyncIotlbRange`/`IommuProgramIrteAndMsix`, `Panic`). The exact same `.cs` files compile untouched with zero preprocessor conditionals into both `BOOTX64.EFI` and the Linux host runner `tests/Basalt.Kernel.Tests`, which runs 17 suites, a 50,000-step deterministic `XorShift64` fuzzer, VT-d timeout fault injection, and a 100,000-step stateful differential ABI model checker over a 64 MiB aligned arena in about one second.
- **Double-entry RAM, reachability, and `PML4` invariant auditor:** `KernelAudit.VerifyAll()` verifies compiled storage layout sizes, independently popcounts the boot-proportional physical frame bitmap, proves exact 1-to-1 physical frame uniqueness and conservation (`FreeBitmapPopcount == FreeFrameCount` and `Free + KernelTableFrames + CpuFrames + TaskFrames + ThreadFrames + VmoFrames + IommuFrames == TotalFrames`), walks every permanent and quarantined IOMMU frame, every task handle directory and leaf page, every VMO radix and overflow page, and every active device SLPT tree, checks exact VMO-to-PTE and SLPT leaf mappings, zero `W^X` violations across kernel and task page tables, strict supervisor-only `U=0` enforcement in `PML4[256..511]`, non-root child task reachability, and complete capability handle, generation, channel endpoint, two-tier `DeviceCap`, `IrqEvent`, and VMO cross-reference integrity.
- **Single-binary runtime mode control and autonomous Ring-3 boot handoff:** One identical `BOOTX64.EFI` binary (`280,064` bytes `<= 512 KiB`) reads `\EFI\BASALT\BOOT.CFG` and UEFI `LoadOptions` before `ExitBootServices`, dynamically stages up to `32` binaries (`32 MiB`/image) from `\EFI\BASALT\`, and selects `mode=boot` (launching root `SUPERVISOR.EXE` with read-only `BasaltBootInfo` v1 containing calibrated `TscHz`, root `DeviceCap` handles with BAR prefetchable/physical metadata, a Write-Combining UEFI GOP physical MMIO VMO plus geometry, and all fourteen staged image VMOs) or `mode=verify` with target `stage` (`1` to `6`) and non-zero deterministic 64-bit `seed` without recompiling the kernel.
- **Structured `@EVENT` telemetry:** Kernel bring-up and verification gates emit single-line `@EVENT stage=... gate=... status=...` key-value records over `COM1` parsed directly by `tools/Basalt.Verify` (rejecting duplicate keys and duplicate `(stage, gate)` pairs) for exact numeric assertions.
- **Reproducible builds, immutable ABI V1 snapshot, Ring-0 vector audit, frozen ABI latency, and 100% XML documentation:** Every build packs the `256 MiB` GPT/FAT32 UEFI disk image with a pure-C# deterministic writer (`Fat32PartitionWriter.cs`, zero `mtools` dependency), verifies matching `/Brepro` and `--build-id=none` SHA-256 digests across all 15 built binaries (`BOOTX64.EFI`, `SUPERVISOR.EXE`, `RINGBENCH.EXE`, `PICOHOST.EXE`, `NVME.EXE`, `FS.EXE`, `SHELL.EXE`, `GPUDRV.EXE`, `COMP.EXE`, `ABIFUZZ.EXE`, `CHAOS.EXE`, `WAVE3A.EXE`, `ABICLIENT.EXE`, `GUESTELF.ELF`, and `GUESTPE.EXE`), verifies immutable `tests/AbiSnapshots/ABICLIENT_V1.EXE` (`\EFI\BASALT\ABIV1.EXE`) against its pinned SHA-256 digest, audits `Basalt.Kernel.obj` via `llvm-objdump` for zero `%ymm`/`%zmm`/`%xmm6..15` emissions globally plus zero `%xmm` across all `67` symbols reachable from `BasaltSyscallFastDispatch`, enforces 100% XML documentation coverage (`<GenerateDocumentationFile>true</GenerateDocumentationFile>`) across every metadata symbol across all 19 assemblies (`5,721` metadata members) via `System.Reflection.Metadata`, and qualifies the frozen V1 15-call Ring-0 ABI (`Calls 0..14`) through Stage 6 with 100-window `p50`/`p99`/`p100` tail-latency gates across all 26 ABI metrics (`623` `p50` / `673` `p100` cycles/hop cross-SIP IPC, `191` `p50` / `202` `p100` cycles/bounce Pico reflection).

## 3. Native User-Space Stack (`G#` Software-Isolated Processes)

All native system components above Ring 0 are written in **`G#`** (`Gsharp.NET.Sdk` targeting `net11.0` `NativeAOT`), keeping the user-space codebase in one memory-safe language with direct CLR and byref interop, explicit numeric widths (`uint64`, `int32`), slices (`[]T`), fixed arrays (`[n]T`), and strict `nil` handling (`if let`, `guard let`).

- **Isolated drivers and services:** `NVMe` block storage (`Basalt.Sip.NvmeDriver` Mode `10` `NvmeBlockService.gs`), persistent crash-consistent `BasaltFS v1` (`Basalt.Sip.Fs`), the hardware-jailed Ring-3 Vulkan GPU driver capsule (`Basalt.Sip.GpuDriver` serving `"GPU.VK"`), the Ring-3 `G#` desktop compositor (`Basalt.Sip.Compositor` serving `"UI.COMP"`), the root capability service bus (`Basalt.Sip.Supervisor` `ServiceBus.gs` + `GraphicsServiceHost.gs` brokering `"BLK.NVME"`, `"FS.ROOT"`, `"GPU.VK"`, `"UI.COMP"`, and `"SUP.DIR"` over `SipServiceProtocol.gs` and `VulkanCapsuleProtocol.gs` zero-copy session rings), `xHCI` USB, TCP/IP networking, and audio mixing run as independent user-space services (`NVMe`, `BasaltFS v1`, `GPUDRV.EXE`, `COMP.EXE`, and `ServiceBus` verified live in Waves 3B and 3C with mid-flight NVMe and GPU crash recovery).
- **Per-service local heaps and `O(1)` recovery:** Modeled on Singularity and Midori Software-Isolated Processes (`SIPs`), each service links `Basalt.Sip.Runtime` (and `Basalt.Sip.Heap` bridge) for a private VMO-backed local heap (`256 KiB` arena segments at `0x0000_0040_0000_0000` with segregated free-list recycling across `32..4096` B via `SipHeap.Release`, dedicated VMOs `> 64 KiB` at `0x0000_0044_0000_0000`, zero background GC threads) plus `.NET 11.0.0` ReadyToRun object, array, `.cctor`, `GCStaticRegion` (`0xC9`), and interface dispatch, exchanging uniquely owned VMO descriptors over typed shared-memory rings. Stopping, upgrading, or restarting a driver or filesystem reclaims its entire heap immediately in `O(1)` time via Ring-0 task teardown without global GC pauses or disrupting client processes.
- **Structured object shell:** System administration uses a NativeAOT `G#` shell (`Basalt.Sip.Shell`, `SHELL.EXE`, verified in Waves 3B, 3C, and 3D) that pipes typed capability handles and structured `ShellObject` records across composable `IShellStage` stages and drives end-to-end graphics, compositor, and Drawbridge foreign application verification (`ShellGraphicsPipeline.gs`, `ShellPicoPipeline.gs`) rather than parsing unstructured text streams.

## 4. Hardware DMA Isolation and Universal Vulkan Stack

Graphics and compute standardize on **Vulkan** across the entire OS while keeping vendor GPU drivers strictly outside Ring 0.

- **Ring-3 GPU driver capsule:** `Basalt.Sip.GpuDriver` (`GPUDRV.EXE`, verified in Wave 3C over `virtio-gpu-pci` `0x1AF4:0x1050` VT-d DMA + MSI-X `WaitSetWait` with Write-Combining UEFI GOP fallback/mirror) and future vendor driver stacks (`amdgpu` + `Mesa RADV`, `nvidia-open` + on-board RISC-V GSP firmware + Vulkan ICD, Intel `xe` + `ANV`) run inside an unprivileged Ring-3 driver process mapped only to the GPU's PCIe MMIO/VRAM BARs, Write-Combining GOP VMO, and IRQ event handles, exposing `"GPU.VK"` over zero-copy session rings (`VulkanCapsuleProtocol.gs`).
- **Hardware `IOMMU` enforcement:** The CPU's `IOMMU` (`VT-d` / `AMD-Vi`) boots in strict default-deny mode with Interrupt Remapping (`IRTE` `SVT=01b`) and restricts PCIe bus-master DMA exclusively to VMO pages explicitly bound via `IommuBindVmo` (`Verified` in Stage 5 with Ring-3 `G#` `NvmeDriver.gs` and in Wave 3C with `GPUDRV.EXE` `virtio-gpu-pci` VT-d DMA + live crash/respawn VT-d teardown). A crashing or compromised vendor driver cannot read or overwrite arbitrary host memory or destabilize Ring 0.
- **Single zero-copy Vulkan graphics pipeline:**
  - Native `G#` applications, compute workloads, and the `G#` desktop compositor (`Basalt.Sip.Compositor`, `COMP.EXE`, serving `"UI.COMP"` with double-buffered `640x480` scanout swapchains, Z-order window composition, and transparent `GPU.VK` crash recovery, verified in Wave 3C against `Wave3CFrameOracle` digest `0x237AEEA4B83F9673`) submit Vulkan command buffers directly and present shared swapchain VMOs synchronized by hardware timeline semaphores.
  - Foreign personalities expose thin `vulkan-1.dll` (Windows `PE32+`) and `libvulkan.so.1` (Linux and Android `ELF`) dispatchers forwarding identical core Vulkan calls to the GPU capsule, requiring only compact window-surface bindings (`VK_KHR_win32_surface`, `VK_KHR_wayland_surface`) wired straight into compositor swapchain VMOs (`Verified` live in Wave 3D across concurrent `APPELF.ELF` and `APPPE.EXE` rendering into `COMP.EXE` with `Wave3DFrameOracle` digest `0x75D4A3FFC4795A12`).

## 5. Cross-OS Application Execution (Pico-Processes and Per-App Library OSes)

Foreign applications run natively on the host CPU without full-machine virtualization by combining Ring-3 **Pico-processes** with the **Drawbridge** per-application Library-OS security model.

- **Pico-process trap reflection:** A Pico-process (`TaskFlags.PicoProcess`) is an isolated Ring-3 `CR3` address space whose Library-OS host (`Basalt.Sip.PicoHost`, linked at `0x70_0000_0000` so `0x400000` and `0x140000000` remain open for unmodified `ELF64` and `PE32+` guests) registers a per-thread `trapHandlerRip` and `trapFrameVaddr` via `Call 11` (`PicoTrapRegister`). When guest code executes `syscall` outside the sealed trampoline page, Ring 0 writes all 15 guest GPRs, `GuestRip`, `GuestRsp`, and sanitized `GuestRflags` through `SMAP`-clean `PhysToVirt` translation without indexing the native call table and returns straight to the Ring-3 handler on `HandlerRsp` (`Verified` in Stage 4).
- **Per-process Library-OS containment (not per-app builds):** "Per-app" refers to per-process runtime isolation (Drawbridge model), not compiling separate compatibility binaries for every application or rewriting every Windows `.dll`. Every foreign process maps the same shared immutable read-only `RX`/`RO` OS-boundary Library-OS section VMOs simultaneously into its own private Pico-process alongside private writable `.data` VMOs and receives only the explicit capability channels (pre-brokered `FS.ROOT`, `GPU.VK`, and `UI.COMP` sessions plus scoped directory inode, with zero `SUP.DIR` capability) granted at launch (`Verified` live in Wave 3D via `ShellPicoPipeline.gs` and `PicoLibraryOsHost.gs`). There is no central global translation daemon bottleneck, and any defect inside a compatibility library remains trapped inside that single application's address space.
- **Three-layer Windows `PE32+` stack (one `G#` boundary binary, unmodified user-mode DLLs above):** Compiling separate NativeAOT `.dll` files for every Windows module would duplicate the NativeAOT runtime and rebuild a 5-million-line Win32 clone. Instead, only the bottom OS boundary is implemented in **one** shared read-only `G#` NativeAOT Library-OS VMO (`Basalt.Sip.PicoHost`, `Win64ModuleProjector.gs`, verified live in Wave 3D) whose PE loader projects read-only `PE32+` export tables at `0x6FFF000000..0x6FFF030000` for the lowest entry modules (`ntdll.dll`, `kernelbase.dll` with `kernel32.dll` alias, `user32.dll`, and `vulkan-1.dll`), links them into `PEB->Ldr`, and patches genuine `.idata` `DataDirectory[1]` IATs during `W^X` staging. Every higher-level Windows `.dll` runs as unmodified `PE32+` machine code:

| Layer inside a Windows Pico-Process | Examples | Execution model on Basalt |
|---|---|---|
| **1. App and Engine Binaries** | `game.exe`, `UnityPlayer.dll`, `SDL3.dll`, `fmod.dll` | Unmodified `PE32+` machine code |
| **2. User-Mode Runtime and Graphics DLLs** | `ucrtbase.dll`, `vcruntime140.dll`, `d3d11.dll` / `d3d12.dll` / `dxgi.dll` (`DXVK` / `vkd3d-proton`) | Unmodified `PE32+` machine code calling Layer 3 |
| **3. Bottom OS Boundary (`G#` Library OS)** | `ntdll.dll`, `kernelbase.dll` (`kernel32` forwarders), `vulkan-1.dll`, minimal `user32` / `wasapi` / `ws2_32` | **One** shared read-only `G#` NativeAOT VMO projecting PE export tables onto Basalt VMOs, rings, and wait sets |

- **GameCore rationale and legacy Win32 expansion path:** The initial Windows boundary targets the modern 64-bit GameCore / OneCore surface (`VirtualAlloc`, threads, `WaitOnAddress`/`SRWLock`/`IOCP`, files, sockets, raw input, audio rings, and one `HWND` for a Vulkan or DXGI swapchain), deliberately omitting legacy 1990s GDI software drawing, Win95 `comctl32` controls, out-of-process COM/OLE/ActiveX, Registry daemons, and 32-bit `WoW64`. Legacy GDI/MFC/COM desktop apps are outside the GameCore target, and if full legacy desktop GUI compatibility is ever needed later, the `G#` boundary can be narrowed strictly to `ntdll.dll` + `win32u.dll` + `vulkan-1.dll` with unmodified open user-mode `PE32+` Win32 DLLs loaded above them and zero changes to the frozen Ring-0 kernel.

| Application target | Binary format | User-space runtime and integration |
|---|---|---|
| **Native `G#` and `.NET`** | NativeAOT / CIL | Executes directly over native capability channels and Vulkan, while pure CIL `.NET` assemblies run natively without OS shims |
| **Windows 64-bit** | `PE32+` | One shared read-only `G#` NativeAOT GameCore Library-OS VMO mapped per Pico-process, projecting export tables for the ~5 bottom OS boundary modules (`ntdll.dll`, `kernelbase.dll`/`kernel32.dll`, `vulkan-1.dll`, minimal `user32`/`wasapi`/`ws2_32`) while all C/C++ runtime, engine, app, and `DXVK`/`vkd3d-proton` DLLs load as unmodified `PE32+` binaries |
| **Linux 64-bit and Android** | `ELF` | Per-app user-space POSIX and Bionic Library OS (`Starnix` / Drawbridge pattern) mapping descriptors, `futex`, `mmap`, and sockets onto native VMOs and rings, paired with `libvulkan.so.1`, Wayland, and PipeWire user-space bridges |
| **Darwin CLI subset** | `Mach-O` | Per-app user-space Mach-O loader and POSIX/Mach trap library for command-line and server workloads |

## 6. Prior Architectural Layers and Why They Are Unnecessary

| Historical concept | Original purpose | Why this architecture supersedes it |
|---|---|---|
| **Ring-0 windowing and monolithic syscall kernels** (`win32k.sys`, 450+ ring-0 POSIX syscalls) | Eliminated IPC copy and context-switch bottlenecks on 1990s CPUs by pulling graphics and OS personalities into Ring 0 | Zero-copy shared VMO rings, GPU-driven Vulkan compositing, and `SIP` local heaps preserve monolithic throughput while keeping all personalities and windowing safely in Ring 3 |
| **Process-global C standard library ABIs** (shared dynamic `libc` TLS, `malloc`, and `dlopen`) | Provided a uniform user-space runtime over minimal Unix kernel syscalls | Native `.NET NativeAOT` services bind directly to the 15 capability kernel calls with private allocators and zero shared `libc`, while foreign `libc` binaries stay isolated inside per-app Pico-processes |
| **Full-machine hypervisors and virtual device emulation** (`VT-x`/`AMD-V` + `VirtIO` VMs) | Isolated untrusted guest OS binaries and hardware drivers behind nested page tables and emulated PCI hardware | Ring-3 `CR3` Pico-processes paired with hardware `IOMMU` DMA locks provide hardware memory isolation with a compact kernel and zero emulated chipset attack surface |
| **POSIX-backed Win32 translation daemons** | Bridged NT handles, multi-object waits, and `PE32+` images onto Unix `fork`, POSIX signals, and central coordination sockets | The native kernel directly provides NT-style capability handles, multi-wait sets, and `PE32+` loading, enabling compact `G#` GameCore `.dll` shims to map 1-to-1 in user space |
| **OS-bundled DirectX and OpenGL driver stacks** | Maintained parallel graphics API pipelines inside the operating system | Standardizing the OS strictly on Vulkan unifies native and cross-OS rendering, while legacy DirectX or OpenGL translation remains an optional per-application user-space `.dll` or `.so` layered over `vulkan-1.dll` |
| **Custom binary linkers and multi-language systems toolchains** | Worked around 16-bit BIOS bootloaders, fragmented C cross-compilers, and mismatched language runtimes | Direct 64-bit UEFI `PE32+` boot, `.NET 11` `ilc` + `lld-link /Brepro` with a compact `.S` stub, and unified `.NET` CIL compilation cover both Ring-0 `C#` and user-space `G#` in one deterministic toolchain |

---

## 7. Roadmap

With the Ring-0 15-call capability ABI frozen (`ABI-03`), post-freeze development progresses through five focused tracks without breaking binary compatibility:

1. **Interactive Ring-3 I/O Drivers (`XHCI.EXE` and `NET.EXE`):** Hardware Ring-3 USB 3.0 xHCI HID keyboard and mouse input (`HID.IN`) and VirtIO-Net Ethernet/ARP/IPv4/ICMP/UDP/TCP networking (`NET.IP`) running strictly behind hardware `IOMMU` DMA isolation and mediated `MSI-X`, wired into interactive compositor pointer focus and Z-order management.
2. **Dynamic Shared-Library Loading:** Ring-3 ELF `PT_INTERP` dynamic linker (`ld-linux-x86-64.so.2` / `musl` libc) and multi-DLL PE32+ transitive import resolution inside `PICOHOST.EXE` so dynamically linked Linux and Windows binaries execute without static-PIE recompilation.
3. **Broader C++ and DirectX Compatibility:** Expanded Win64 / POSIX Library-OS surface in `PICOHOST.EXE` covering C++ exception unwinding, sockets over `NET.IP`, input event routing over `HID.IN`, and `DXGI` / `D3D12` translation onto the Ring-3 Vulkan GPU capsule (`GPU.VK`).
4. **Hardware AMD-Vi and Bare-Metal Vendor GPU Bring-Up:** Real bare-metal validation of AMD-Vi (`IVRS`) alongside Intel VT-d (`DMAR`), native PCIe vendor GPU drivers (AMD RDNA / Intel Xe / NVIDIA OpenRM) in isolated Ring-3 `GPU.VK` capsules, and real-hardware NVMe / USB / NIC qualification.
5. **User-Space Desktop Experience and `.NET` Package Extensibility:** Designing how Basalt presents itself to users as an interactive desktop environment (window management, launcher, terminal, file browser, and capability-scoped app permissions) paired with a capability-aware `.NET` NativeAOT package manager allowing users to install modular Ring-3 user-space extensions and compatibility personalities (such as POSIX or BSD service packages) without bloating the minimal base OS image.
