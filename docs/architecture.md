# Basalt OS Architecture

A capability-based hybrid microkernel operating system modeled on Dave Cutler's modular Windows NT 3.1 architecture and Microsoft Research's Singularity, Midori, and Drawbridge designs. The entire native system compiles to standalone machine code via `.NET NativeAOT` (`C#` in ring 0, `G#` across user space) and exposes **Vulkan** as its sole graphics and compute ABI. Every hardware driver, filesystem, compositor, and foreign OS personality runs in Ring 3 over zero-copy shared-memory rings, allowing native `.NET` software and unmodified 64-bit Windows, Linux, and Android applications to execute side by side on bare metal.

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
        WinApp["Windows 64-bit PE32+ App + Per-App G# GameCore Library OS (ntdll, kernelbase, vulkan-1.dll)"]
        LinApp["Linux and Android ELF App + Per-App POSIX/Bionic Library OS (libvulkan.so.1, Wayland, PipeWire)"]
    end

    subgraph GpuCapsule["User Space: Hardware-Jailed GPU Capsule"]
        GpuDrv["Ring-3 GPU Driver Process (amdgpu + RADV, nvidia-open + GSP, Intel xe + ANV)"]
    end

    ABI["Capability Kernel ABI (~15 Calls), Zero-Copy VMO Rings, Hardware Timeline Fences"]
    Kernel["Ring-0 Microkernel (C# stdlib:zero, ~5k LoC): CR3 Page Tables, IOMMU Grants, NTSYNC Wait Sets, Syscall Trap Bounce"]
    Asm["CPU Boot and Trap Stub (~200 Lines Assembly: LGDT, LIDT, CR3, MSR, iretq, sysretq)"]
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

The kernel targets a minimal Ring-0 Trusted Computing Base (~5,000 lines of allocation-free `C#` plus ~200 lines of assembly) built with standard `.NET NativeAOT` tooling.

- **Direct 64-bit UEFI boot:** Compiles directly to a standard `PE32+` `BOOTX64.EFI` image using `bflat` (`--stdlib:zero`) and stock `lld`, entering 64-bit long mode directly from firmware without a 16-bit real-mode stage.
- **Minimal assembly boundary:** A single ~200-line `.S` file supplies only privileged CPU instructions unavailable in CIL (`LGDT`, `LIDT`, `CR3` switches, `STAR`/`LSTAR` MSR setup, `iretq`, `sysretq`, and interrupt register frames).
- **Zero-GC Ring-0 execution:** Kernel `C#` compiles against a stripped runtime using `[RuntimeExport]`, `[UnmanagedCallersOnly]`, explicit `StructLayout`, and `Span<T>`. Ring 0 holds zero garbage-collected heap, zero filesystems, zero network stacks, zero graphics state, and zero foreign OS syscalls.

| Kernel primitive group | Operations | Responsibility |
|---|---|---|
| **Virtual Memory Objects** | `VmoCreate`, `VmoMap`, `VmoGrant`, `VmoRevoke` | Physical page allocation, shared zero-copy mappings, and revocable memory grants |
| **IPC Rings and Channels** | `ChannelCreate`, `RingSignal`, `HandleTransfer` | Typed capability endpoints, lock-free shared-memory rings, and linear handle passing |
| **Execution and Sync** | `ThreadSpawn`, `ThreadYield`, `WaitSetWait` | Preemptive scheduling and `NTSYNC`-style multi-object wait sets |
| **Hardware and Sandbox** | `IommuBindVmo`, `MmioMapBar`, `IrqBindEvent`, `PicoCreate`, `PicoTrapRegister` | Device PCIe BAR mapping, hardware DMA pinning, IRQ delivery, and Pico-process syscall reflection |

## 2. Native User-Space Stack (`G#` Software-Isolated Processes)

All native system components above ring 0 are written in **`G#`** (`Gsharp.NET.Sdk` targeting `NativeAOT`), keeping the user-space codebase in one memory-safe language with direct CLR and byref interop, explicit numeric widths (`uint64`, `int32`), slices (`[]T`), fixed arrays (`[n]T`), and strict `nil` handling (`if let`, `guard let`).

- **Isolated drivers and services:** `NVMe` block storage, `xHCI` USB, filesystems, TCP/IP networking, audio mixing, and the desktop compositor run as independent user-space services.
- **Per-service local heaps and `O(1)` recovery:** Modeled on Singularity and Midori Software-Isolated Processes (`SIPs`), each service owns a private local heap and exchanges uniquely owned VMO descriptors over typed shared-memory rings. Stopping, upgrading, or restarting a driver or filesystem reclaims its entire heap immediately without global GC pauses or disrupting client processes.
- **Structured object shell:** System administration uses a NativeAOT `G#` shell that pipes typed capability handles and structured records between commands rather than parsing unstructured text streams.

## 3. Hardware DMA Isolation and Universal Vulkan Stack

Graphics and compute standardize on **Vulkan** across the entire OS while keeping vendor GPU drivers strictly outside Ring 0.

- **Ring-3 GPU driver capsule:** Vendor driver stacks (`amdgpu` + `Mesa RADV`, `nvidia-open` + on-board RISC-V GSP firmware + Vulkan ICD, Intel `xe` + `ANV`) run inside an unprivileged Ring-3 driver process mapped only to the GPU's PCIe MMIO/VRAM BARs and IRQ event handle.
- **Hardware `IOMMU` enforcement:** The CPU's `IOMMU` (`VT-d` / `AMD-Vi`) restricts PCIe bus-master DMA exclusively to VMO pages explicitly bound via `IommuBindVmo`. A crashing or compromised vendor driver cannot read or overwrite arbitrary host memory or destabilize Ring 0.
- **Single zero-copy Vulkan graphics pipeline:**
  - Native `G#` applications, compute workloads, and the `G#` desktop compositor submit Vulkan command buffers directly and present shared swapchain VMOs synchronized by hardware timeline semaphores.
  - Foreign personalities expose thin `vulkan-1.dll` (Windows `PE32+`) and `libvulkan.so.1` (Linux and Android `ELF`) dispatchers forwarding identical core Vulkan calls to the GPU capsule, requiring only ~50-line window-surface bindings (`VK_KHR_win32_surface`, `VK_KHR_wayland_surface`) wired straight into compositor swapchain VMOs.

## 4. Cross-OS Application Execution (Pico-Processes and Per-App Library OSes)

Foreign applications run natively on the host CPU without full-machine virtualization by combining Ring-3 **Pico-processes** with the **Drawbridge** per-application Library-OS security model.

- **Pico-process trap reflection:** A Pico-process is an empty Ring-3 `CR3` address space holding zero direct kernel syscall permissions. When guest code executes `syscall`, a ~150-line Ring-0 trap stub bounces control directly to an unprivileged handler address registered inside that same process.
- **Per-app Library-OS containment:** Each foreign executable loads its OS personality shim as an ordinary user-space library inside its own Pico-process and receives only the explicit capability channels (window surface VMO, scoped directory handle, network ring) granted at launch. Any defect inside a compatibility library remains trapped inside that single application's address space.

| Application target | Binary format | User-space runtime and integration |
|---|---|---|
| **Native `G#` and `.NET`** | NativeAOT / CIL | Executes directly over native capability channels and Vulkan, while pure CIL `.NET` assemblies run natively without OS shims |
| **Windows 64-bit** | `PE32+` | Per-app `G#` NativeAOT `[UnmanagedCallersOnly]` `.dll` shims (`ntdll.dll`, `kernelbase.dll`, `user32`, `wasapi`, `vulkan-1.dll`) covering the ~200-call modern GameCore and SDL surface (`VirtualAlloc`, `IOCP`, `WaitOnAddress`, raw input, audio rings, files, sockets) mapped 1-to-1 onto native NT-style handles while omitting legacy 32-bit, GDI, ActiveX, OLE, and Registry subsystems |
| **Linux 64-bit and Android** | `ELF` | Per-app user-space POSIX and Bionic Library OS (`Starnix` / Drawbridge pattern) mapping descriptors, `futex`, `mmap`, and sockets onto native VMOs and rings, paired with `libvulkan.so.1`, Wayland, and PipeWire user-space bridges |
| **Darwin CLI subset** | `Mach-O` | Per-app user-space Mach-O loader and POSIX/Mach trap library for command-line and server workloads |

## 5. Prior Architectural Layers and Why They Are Unnecessary

| Historical concept | Original purpose | Why this architecture supersedes it |
|---|---|---|
| **Ring-0 windowing and monolithic syscall kernels** (`win32k.sys`, 450+ ring-0 POSIX syscalls) | Eliminated IPC copy and context-switch bottlenecks on 1990s CPUs by pulling graphics and OS personalities into Ring 0 | Zero-copy shared VMO rings, GPU-driven Vulkan compositing, and `SIP` local heaps preserve monolithic throughput while keeping all personalities and windowing safely in Ring 3 |
| **Process-global C standard library ABIs** (shared dynamic `libc` TLS, `malloc`, and `dlopen`) | Provided a uniform user-space runtime over minimal Unix kernel syscalls | Native `.NET NativeAOT` services bind directly to the ~15 capability kernel calls with private allocators and zero shared `libc`, while foreign `libc` binaries stay isolated inside per-app Pico-processes |
| **Full-machine hypervisors and virtual device emulation** (`VT-x`/`AMD-V` + `VirtIO` VMs) | Isolated untrusted guest OS binaries and hardware drivers behind nested page tables and emulated PCI hardware | Ring-3 `CR3` Pico-processes paired with hardware `IOMMU` DMA locks provide hardware memory isolation with a ~5k-line kernel and zero emulated chipset attack surface |
| **POSIX-backed Win32 translation daemons** | Bridged NT handles, multi-object waits, and `PE32+` images onto Unix `fork`, POSIX signals, and central coordination sockets | The native kernel directly provides NT-style capability handles, multi-wait sets, and `PE32+` loading, enabling compact `G#` GameCore `.dll` shims to map 1-to-1 in user space |
| **OS-bundled DirectX and OpenGL driver stacks** | Maintained parallel graphics API pipelines inside the operating system | Standardizing the OS strictly on Vulkan unifies native and cross-OS rendering, while legacy DirectX or OpenGL translation remains an optional per-application user-space `.dll` or `.so` layered over `vulkan-1.dll` |
| **Custom binary linkers and multi-language systems toolchains** | Worked around 16-bit BIOS bootloaders, fragmented C cross-compilers, and mismatched language runtimes | Direct 64-bit UEFI `PE32+` boot, stock `bflat` and `lld` linking with a 200-line `.S` stub, and unified `.NET` CIL compilation cover both Ring-0 `C#` and user-space `G#` in one toolchain |
