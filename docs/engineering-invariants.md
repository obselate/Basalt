# Basalt Engineering Invariants (MUST and NEVER)

Every kernel and user-space subsystem in Basalt must be built in its final higher-half, multicore, capability-isolated, tickless form on first implementation. Bring-up shortcuts that assume one core, fixed periodic ticks, identity-mapped lower-half kernel residency, or legacy PC hardware are prohibited because they force later rewrites and hide concurrency or isolation defects.

Each rule pairs the prohibited shortcut (`NEVER`) directly with the mandatory first-time-right design (`MUST`) and the automated gate that enforces it.

## 1. Boot, CPU Mode, and Virtual Memory

| ID | Area | NEVER (Prohibited Shortcut) | MUST (Mandatory Implementation) | Verification Gate |
|---|---|---|---|---|
| `MEM-01` | Lower-half address space | Keep Ring-0 code, stacks, or data in `PML4[0..255]` past early `CR3` activation, or squat on low canonical addresses (`0x400000`, `0x140000000`) required by unmodified `ELF` and `PE32+` apps | Rebase `RIP`, `RSP`, `GDTR`, and `IDTR` into higher-half `PML4[256..511]` (`0xFFFF_8000_0000_0000+`), clear `PML4[0]`, keep `0x0..0xFFFF` permanently unmapped to trap null dereferences, and reserve `0x10000..0x0000_7FFF_FFFF_FFFF` exclusively for Ring 3 (`U=1`) | `PageTables.AuditSupervisorBoundary` + `KernelAudit.VerifyAll` |
| `MEM-02` | `W^X` and supervisor boundary | Link or map any section or page with both `Write` and executable (`NX=0`) permissions, clear `CR0.WP`, or set `U=1` under `PML4[256..511]` | Enforce strict `W^X` in `PE32+` verification, `VmoMap`, `MapUser4K`, and recursive `PML4` audits with `CR0.WP=1`, `EFER.NXE=1`, `CR4.SMEP=1`, and `CR4.SMAP=1` | `PeImageAudit` + `KernelAudit.VerifyAll` (`rwx=0`, `sup=0`) |
| `MEM-03` | `SMAP` user-pointer hygiene | Dereference raw Ring-3 virtual pointers directly from Ring 0 or wrap syscall handlers in `stac`/`clac` windows | Pass small arguments in registers and read or write shared user payloads strictly through pinned `VMO` physical frames translated via higher-half `PhysToVirt` | `InvariantCodeAudit` (`MEM-03`) + Stage 6 adversarial `SMAP` fuzz gate |
| `MEM-04` | Physical frame allocator | Expose unzeroed frames to Ring 3, scan the 512 KiB bitmap linearly from word `0` on every allocation, or allow non-idempotent frees | Zero every `4 KiB` and `2 MiB` frame before mapping, advance a roving word cursor with hardware bit-scan (`tzcnt`), lock mutations with an IRQ-safe ticket spinlock, and maintain exact bitmap popcount conservation | `Basalt.Kernel.Tests` + `KernelAudit.VerifyAll` (`delta=0`) |
| `MEM-05` | Cross-core TLB coherency | Flush only the local core's TLB on `VmoRevoke`, unmap, or task teardown when multiple cores may execute that `CR3` | Track an atomic active-core bitmask per task `PML4` and finish synchronous IPI `INVPCID` (or `INVLPG` / `CR3` reload fallback) shootdowns across all active cores before returning `KernelStatus.Ok` or freeing frames | Stage 3 SMP revocation + Stage 6 chaos gate |

## 2. Multicore SMP, Per-CPU State, and Interrupts

| ID | Area | NEVER (Prohibited Shortcut) | MUST (Mandatory Implementation) | Verification Gate |
|---|---|---|---|---|
| `SMP-01` | Per-CPU state and `TSS` | Store `CurrentThread`, `CurrentTask`, syscall scratch `RSP`, kernel syscall stack, or `TSS` in single-instance static globals | Allocate one cache-line-aligned `CpuLocal` block, private `GDT` + `TSS` (`RSP0`, `IST1`, `IST2`), and private syscall stack per core, addressed strictly through `GS` (`IA32_KERNEL_GS_BASE` + `swapgs` on Ring-3/Ring-0 transitions) | Stage 3 4-vCPU SMP stress (`-smp 4`) |
| `SMP-02` | Legacy PC hardware | Program or fall back to 8259 PIC IRQs (beyond masking `0x21`/`0xA1` once at boot), 8254 PIT, CMOS periodic timers, PS/2 polling, 16-bit BIOS services, or legacy IDE/SATA PIO | Use local `x2APIC` (with MMIO `xAPIC` fallback where `CPUID` omits `x2APIC`), static ACPI `MADT`, IOMMU-remapped PCIe MSI-X (`IRTE`), and Ring-3 `NVMe` and `xHCI` drivers | `CpuIdFloor` + Stage 3/5 `QEMU` gates |
| `SMP-03` | Kernel locking and lock order | Mutate shared tables unlocked, spin with `IF=1` on an IRQ-reachable lock, allocate dynamic heap memory in Ring 0, or acquire nested locks out of rank order | Protect fixed static tables with IRQ-saving ticket spinlocks (`pushfq` + `cli`, `pause` spin with `TlbShootdown` IPI polling, restore `IF` on release) strictly ordered `TaskTable(1) -> Scheduler(2) -> VmoTable(3) -> PhysicalAllocator(4) -> SerialTelemetry(5)` | Host concurrency tests + Stage 3A/6 SMP soak |

## 3. Scheduling, Timers, and Thread Context

| ID | Area | NEVER (Prohibited Shortcut) | MUST (Mandatory Implementation) | Verification Gate |
|---|---|---|---|---|
| `SCHED-01` | Tickless one-shot timers | Run a fixed periodic timer tick (`100 Hz`, `250 Hz`, or `1 kHz`) in production (`mode=boot`) | Program one-shot `TSC-Deadline` (or one-shot calibrated local APIC timer) strictly for `min(next_wait_deadline, quantum_deadline)`, disarming slice timers whenever a core has `<= 1` runnable thread. Enable `1 kHz` preemption slices only inside `mode=verify` stress tests | Stage 3 `mode=boot` idle tick count + `mode=verify` preemption gate |
| `SCHED-02` | Preemptive threads and `IF=1` | Run Ring-3 code with interrupts masked (`RFLAGS.IF == 0`), conflate `Task` with `Thread`, or use cooperative `AsmEnterRing3` call-stack bouncing | Separate `TaskControlBlock` (`CR3` + `HandleTable`) from `ThreadControlBlock` (full `TrapFrame`, `CPUID.0Dh`-sized 64-byte-aligned `XSAVE` buffer, kernel stack, wait node), enter Ring 3 with `RFLAGS = 0x202` (`IF=1`), and save/restore extended registers with `XSAVEOPT`/`XRSTOR` | Stage 3 16-thread 4-core preemption proof |
| `SCHED-03` | Integer-only Ring-0 codegen | Emit AVX/SSE vector instructions in Ring-0 C# or clobber `XMM`/`YMM` registers in ISRs or syscalls before saving user `XSAVE` state | Compile Ring-0 assemblies with `--instruction-set:base,-optimistic` and keep trap/syscall fast paths strictly integer-only | `InvariantCodeAudit` (`SCHED-03`) + Stage 3 AVX2 corruption test |

## 4. Capability ABI and Pico-Process Boundary

| ID | Area | NEVER (Prohibited Shortcut) | MUST (Mandatory Implementation) | Verification Gate |
|---|---|---|---|---|
| `ABI-01` | Syscall origin and `sysretq` safety | Dispatch native calls `0..14` from arbitrary user `RIP`s, or execute `sysretq` without checking that `RCX` (`UserRip`) and `UserRsp` are canonical lower-half addresses (`< 0x0000_8000_0000_0000`) and sanitizing `RFLAGS` | Dispatch native calls `0..14` only when `RCX == TrampolineReturnRip`, reflect all non-trampoline `syscall` traps in Pico-processes to their registered Ring-3 handler, and reject or return via `iretq` for any non-canonical target to prevent Ring-0 `#GP` escalation | Stage 2 trampoline test + Stage 4 adversarial `sysretq` test |
| `ABI-02` | Generational capability handles | Expose raw pointers or table indices as handles, permit rights escalation in `VmoGrant`, or duplicate handles across IPC without explicit transfer rights | Pack 64-bit `[Generation:32 | Rights:8 | Kind:4 | Slot:20]` tokens, increment `Generation` (never `0`) on close/revoke, enforce `(newRights & ~sourceRights) == 0`, and implement `HandleTransfer` as an atomic linear move | `Basalt.Kernel.Tests` + Stage 2/3 verification gates |
| `ABI-03` | Ring-0 TCB freeze | Add filesystems, device drivers, network stacks, graphics state, foreign OS syscalls, or a GC heap to Ring 0 | Limit Ring 0 strictly to the 15 capability calls and host every driver, filesystem, compositor, and foreign Library OS in unprivileged Ring-3 `G#` `SIPs` or Pico-processes | `PeImageAudit` + `SourceHygieneAudit` footprint telemetry |

## 5. Task Loading and User-Space `G#` `SIPs`

| ID | Area | NEVER (Prohibited Shortcut) | MUST (Mandatory Implementation) | Verification Gate |
|---|---|---|---|---|
| `SIP-01` | `PE32+` loader and guard stacks | Restrict Ring-3 tasks to single `4 KiB` raw code/stack blobs or map thread stacks without unmapped guard pages | Load multi-section `PE32+` `G#` NativeAOT images by mapping per-section `W^X` `VMO` slices (`.text` `RX`, `.rdata` `RO+NX`, `.data`/`.bss` `RW+NX`) and surround every thread stack VMO with unmapped guard pages so overflow traps deterministically | Stage 3 `Supervisor.gs` and `RingBench.gs` loader tests |
| `SIP-02` | Zero-copy IPC and `SIP` isolation | Copy bulk IPC payloads through Ring-0 buffers, share mutable heaps across services, or depend on host `libc` in native `SIPs` | Exchange bulk payloads over shared `VMO` rings synchronized by `RingSignal` and `WaitSetWait`, keep private per-`SIP` heaps for `O(1)` restart via `Supervisor.gs`, and compile all native Ring-3 services with `Gsharp.NET.Sdk` (`net11.0` NativeAOT) | Stage 3 10,000,000-message benchmark + kill/respawn test |

## 6. Hardware DMA, PCIe, and Vulkan

| ID | Area | NEVER (Prohibited Shortcut) | MUST (Mandatory Implementation) | Verification Gate |
|---|---|---|---|---|
| `HW-01` | Default-deny `IOMMU` and `IOTLB` | Allow `MmioMapBar` or `IommuBindVmo` without active `VT-d`/`AMD-Vi` DMA and interrupt remapping, expose raw PCIe MSI-X tables unmediated, or free bound `VMO` frames before synchronous `IOTLB` flush | Boot IOMMU tables in default-deny (`0` mapped IOVAs per `BDF`), return `KernelStatus.IommuRequired` when absent, mediate MSI-X through `IrqBindEvent` `IRTE` slots, and complete `BME=0 -> context clear -> synchronous IOTLB wait` before freeing any DMA-bound frame | Stage 5 rogue-DMA canary test + Stage 6 1,000x mid-DMA kill loop |
| `HW-02` | Vulkan-only graphics and isolation | Place GPU drivers or compositors in Ring 0, rely on hypervisor VMs or POSIX Win32 daemons, or maintain OS-level DirectX/OpenGL stacks | Run vendor GPU stacks in a Ring-3 IOMMU capsule exposing Vulkan as the sole OS graphics and compute ABI, with foreign personalities forwarding `vulkan-1.dll` / `libvulkan.so.1` over shared swapchain VMOs and hardware timeline semaphores | Architecture review + Ring-0 TCB freeze |

## 7. Build, Verification, and Documentation

| ID | Area | NEVER (Prohibited Shortcut) | MUST (Mandatory Implementation) | Verification Gate |
|---|---|---|---|---|
| `VER-01` | Determinism, docs, and dual-target tests | Compile separate test/debug kernel binaries, ship warnings or non-`///` narrative comments, leave any metadata member undocumented, or drop host unit/fuzz parity | Run one `BOOTX64.EFI` controlled via `BOOT.CFG` and `LoadOptions`, require matching `/Brepro` SHA-256 across clean rebuilds, enforce 100% `MetadataReader` XML documentation across all five assemblies, emit `@EVENT` telemetry for every gate, and compile pure Ring-0 modules untouched into `tests/Basalt.Kernel.Tests` with zero `#if` directives | `bash scripts/verify.sh` (`Basalt.Verify` + `XmlDocCoverageAudit`) |
| `VER-02` | Modular single-responsibility boundaries | Bundle unrelated subsystems into multi-purpose monoliths, keep loose top-level `tools/*.cs` scripts, or enforce arbitrary line-count caps that force artificial splits | Organize kernel, test, and host-tool projects (`tools/Basalt.ImageBuilder`, `tools/Basalt.Verify`) into files governed strictly by single-responsibility ownership boundaries | `InvariantCodeAudit` (`VER-02`) + architecture review |

## 8. Pre-Stage-3 Remediation Gate (Stage 3 Step 0 Verified)

All five bring-up placeholders from Stages 1 and 2 have been replaced and verified before Stage 3A SMP AP bring-up or IPC calls (`4..9`):

1. **Higher-half Ring-0 transition (`MEM-01`, Verified):** Rebased `RIP`, `RSP`, `GDTR`, `IDTR`, and `GS_BASE` into `0xFFFF_8000_0000_0000+` via PE32+ `DIR64` relocations (`473` fixups), cleared `PML4[0]` (`66` temporary table frames reclaimed), opened `0x10000..0x0000_7FFF_FFFF_FFFF` (`PML4[0..255]`) to Ring 3, and enforced `stage1/higher_half`, `PageTables.AuditSupervisorBoundary`, and `InvariantCodeAudit` (`MEM-01`).
2. **Per-CPU `CpuLocal` + `SWAPGS` + per-core `TSS` + 8259 PIC remap (`SMP-01`, `SMP-02`, Verified):** Replaced all single-core global stacks and scratch symbols with per-CPU `GS`-addressed `CpuLocalData` (`gs:[0x00..0x48]`), `SWAPGS`, per-core `GDT`/`TSS` + `16 KiB` stacks, and 8259 PIC remapping to `0x20..0x2F` before masking (`stage1/cpu_local`, `stage1/descriptor_tables`, `InvariantCodeAudit` `SMP-01`).
3. **First-class preemptive `Thread` + `IF=1` + `XSAVEOPT` (`SCHED-02`, Verified):** Split `ThreadControlBlock` (full 22-qword `TrapFrame`, `RFLAGS = 0x202` with `IF=1`, `4 KiB` `XSAVEOPT`/`XRSTOR` buffer initialized with `FCW=0x037F` and `MXCSR=0x1F80`) from `TaskControlBlock`, verified live with `XMM3` preservation across thread switches (`stage2/pe_loader_pml4_zero`, `InvariantCodeAudit` `SCHED-02`).
4. **Multi-section `PE32+` VMO loader and guard-paged stacks (`SIP-01`, Verified):** Implemented dual-target `Tasks/PeImageLoader.cs` mapping `.text` (`RX`), `.rdata` (`RO+NX`), `.data`/`.bss` (`RW+NX`), and `.reloc` `DIR64` fixups via `VmoStore`, plus guard-paged `16 KiB` thread stack VMOs verified live at `0x0000_0001_4000_0000` with null-guard (`CR2 == 0`) and lower stack-guard `#PF` proofs (`stage2/pe_loader_pml4_zero` and `Basalt.Kernel.Tests`).
5. **IRQ-safe ticket spinlocks, roving `tzcnt` allocator, and active-core TLB mask (`MEM-04`, `MEM-05`, `SMP-03`, Verified):** Added ranked FIFO `IrqSpinLock` (`TaskTable(1) -> Scheduler(2) -> VmoTable(3) -> PhysicalAllocator(4) -> SerialTelemetry(5)`) with runtime rank-violation panics and `TlbShootdown` IPI spin polling, roving `tzcnt` bitmap search with `AllocZeroContiguous4K`, and per-task `ActiveCpuMask` TLB shootdown tracking verified by the 8-thread parallel stress suite in `Basalt.Kernel.Tests`.

## 9. Stage 3A Multicore SMP and Tickless Scheduler Gate (Verified)

All Stage 3A multicore hardware, cross-core coherency, and tickless scheduling invariants are implemented and verified on 4-vCPU `QEMU` (`-smp 4`, `BOOTX64.EFI` = `111,104` bytes `<= 256 KiB`, `1,728` XML-documented members across 5 assemblies, 10 host suites + 50,000-step fuzz):

1. **ACPI `MADT`/`FADT`, `x2APIC`, and 4-Core AP Bring-Up (`SMP-01`, `SMP-02`, Verified):** Pure dual-target `AcpiMadt` parses ACPI 2.0+ `XSDT`/`MADT` (Type 0, 5, 9) and `FADT` (`PM_TMR_BLK`), `LocalApic` drives `x2APIC` (with MMIO `xAPIC` fallback) and `TSC-Deadline` (with ACPI PM Timer calibrated one-shot fallback, zero PIT/CMOS), and `SmpBoot` launches all 3 Application Processors via `INIT-SIPI-SIPI` into permanent higher-half Ring 0 (`online=4`, `discovered=4`, `cpu_frames=80`, lower-half trampoline page restored and unmapped).
2. **Tickless One-Shot Deadline Policy (`SCHED-01`, Verified):** Pure dual-target `TicklessPolicy` and `Scheduler` disarm slice timers on idle or single-thread cores (`boot/tickless_idle` = `0` timer IRQs across 4 cores, `stage3a/tickless_policy` idle = `0`, sole-thread = `0`, explicit one-shot = `1` with clean auto-disarm, enforced statically by `InvariantCodeAudit` `SCHED-01`).
3. **16-Thread 4-Core AVX2 Preemption (`SCHED-02`, `SCHED-03`, Verified):** Four isolated `PE32+` tasks running 16 concurrent Ring-3 AVX2 threads across 4 cores under `1 kHz` verify-mode preemption complete with `26` hardware preemptions, `0` YMM/GPR corruptions, live and post-teardown `KernelAudit.VerifyAll()` `delta=0`, and `leaked=0`.
4. **Synchronous Cross-Core IPI TLB Shootdowns (`MEM-05`, Verified):** Three remote APs cache a shared `RO` VMO mapping before BSP executes `VmoStore.Revoke`, receiving `3` synchronous remote IPI acknowledgements (`remote_acks=3`) before `VmoRevoke` returns and triggering immediate post-revoke `#PF` (`vec=14`, `cr2=0x0000008000600000`) on the remote AP with `leaked=0`.

Next milestone: **Stage 3B** (IPC capability calls `4..7, 9` plus initial Ring-3 `G#` NativeAOT `SIPs` `Supervisor.gs` and `RingBench.gs`).
