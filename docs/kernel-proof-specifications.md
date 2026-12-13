# Basalt Six-Stage Kernel Proof Specifications (.NET 11 x86_64)

This specification defines the executable build, ABI, security invariant, and verification gates required to qualify and freeze the ~5k-line Ring-0 `x86_64` capability microkernel described in [architecture.md](architecture.md). Each stage closes with an automated headless `QEMU` and bare-metal pass gate before advancing. Ring 0 freezes permanently once all four Stage 6 qualification gates pass.

```gsharp
struct FaultRecord {
    FaultingTask: uint64
    FaultKind: uint32
    ExtraCode: uint32
    FaultRip: uint64
    FaultAddress: uint64
    FrozenStateHandle: uint64
}

fn HandleSupervisorFault(fault: FaultRecord, debugger: Channel) -> int32 {
    if fault.FrozenStateHandle != 0 {
        return ForwardFrozenTask(debugger, fault)
    }
    return RespawnService(fault.FaultingTask)
}
```

## 0. Toolchain, Hardware Floor, and ABI Contract

### Toolchain and Build Pipeline

| Component | Toolchain | Output and Role |
|---|---|---|
| **Ring-0 Microkernel** | `.NET 11` SDK (`net11.0`, `C# 15`), direct `ilc` (`Microsoft.DotNet.ILCompiler` 11.0), `<NoStdLib>true</NoStdLib>`, ~350-line `ZeroCoreLib`, stock `lld`, ~200-line `x86_64` `.S` stub | Standalone 64-bit `PE32+` `BOOTX64.EFI` (`/subsystem:efi_application /entry:EfiMain`) with zero GC heap in Ring 0 |
| **Ring-3 Native `SIPs`** | `G#` (`Gsharp.NET.Sdk` targeting `net11.0` NativeAOT) | Isolated user-space services (`Supervisor.gs`, `RingBench.gs`, `NvmeDriver.gs`, fuzz and chaos workers) |
| **Host Build and CI Runners** | `.NET 11` file-based single-file execution (`dotnet run tools/mkimage.cs`, `dotnet run tools/verify.cs`) | Builds FAT32 UEFI disk images, launches `QEMU` (`OVMF` + `intel-iommu`), parses `COM1` results, and drives Stage 1 to 6 gates |

### Mandatory 2020+ `x86_64` Hardware Floor

| Requirement | Hardware or Firmware Feature | Enforcement Behavior When Missing |
|---|---|---|
| **Firmware** | 64-bit UEFI 2.8+ with GOP and ACPI 2.0+ RSDP | Halts during `EfiMain` with diagnostic on GOP and `COM1` |
| **CPU ISA** | `x86-64-v3` (AVX2, BMI1, BMI2, FMA, LZCNT, POPCNT) | Aborts before `ExitBootServices` |
| **Protection and Paging** | Hard floor: `NX`, `SMEP`, `SMAP`, `UMIP`, `FSGSBASE`, 4-level paging. Opportunistic: `PCID`, `INVPCID` | Aborts on hard floor before `ExitBootServices`, falls back to `INVLPG` when `PCID`/`INVPCID` is absent |
| **Interrupts and Timers** | Hard floor: local `APIC`, static ACPI `MADT`. Opportunistic: `X2APIC`, `TSC-Deadline` | Aborts if local `APIC` or `MADT` is absent, falls back to MMIO `xAPIC` and calibrated APIC timer when `X2APIC` or `TSC-Deadline` is absent |
| **PCIe and Storage** | PCIe ECAM via static ACPI `MCFG`, `NVMe` block controller | Refuses legacy IDE/SATA bring-up |
| **DMA and IRQ Isolation** | Hardware `IOMMU` via static ACPI `DMAR` (`Intel VT-d`) or `IVRS` (`AMD-Vi`) with DMA and interrupt remapping | Refuses `MmioMapBar` and `IommuBindVmo` with `KernelStatus.IommuRequired` and blocks untrusted driver bring-up |

### 64-Bit Generational Handle Layout

| Bits | Field | Type | Semantics |
|---|---|---|---|
| `[63:32]` | `Generation` | `uint32` | Monotonic counter incremented on slot close or `VmoRevoke` to invalidate stale handles |
| `[31:24]` | `RightsMask` | `uint8` | Bitmask: `Read`, `Write`, `Execute`, `Map`, `Grant`, `Transfer`, `Manage` |
| `[23:20]` | `ObjectKind` | `uint4` | Tagged kind: `Vmo`, `Channel`, `Task`, `Thread`, `IrqEvent`, `DeviceCap` |
| `[19:0]` | `SlotIndex` | `uint20` | Direct `O(1)` index into the owning task's fixed capability table |

### Syscall Register Convention and 15-Call Master Table

Native Ring-3 calls enter Ring 0 via `syscall` exclusively from the sealed capability trampoline page. Call ID (`0` to `14`) passes in `RAX`. Arguments pass in `RDI`, `RSI`, `RDX`, `R10`, `R8`, and `R9`, avoiding `RCX` and `R11` clobbered by the CPU `syscall` instruction. Ring 0 returns `KernelStatus` (`int32`) in `RAX` and the primary output handle or address in `RDX` (secondary output handle in `R8` for `ChannelCreate`).

| ID | Call | Arguments | Outputs | Stage |
|---:|---|---|---|---|
| `0` | `VmoCreate` | `byteLength: uint64`, `flags: VmoFlags` | `status`, `vmoHandle` | Stage 2 |
| `1` | `VmoMap` | `task`, `vmo`, `vaddrHint`, `offset`, `length`, `prot: MapProt` | `status`, `mappedVaddr` | Stage 2 |
| `2` | `VmoGrant` | `vmo`, `restrictedRights: RightsMask` | `status`, `derivedHandle` | Stage 2 |
| `3` | `VmoRevoke` | `vmo` | `status` | Stage 2 |
| `4` | `ChannelCreate` | `ringVmo`, `capacityPow2: uint32` | `status`, `endpointA`, `endpointB` | Stage 3 |
| `5` | `RingSignal` | `channelEndpoint` | `status` | Stage 3 |
| `6` | `HandleTransfer` | `channelEndpoint`, `handleToMove` | `status`, `slotToken` | Stage 3 |
| `7` | `ThreadSpawn` | `task`, `entryRip`, `stackRsp`, `arg0` | `status`, `threadHandle` | Stage 3 |
| `8` | `ThreadYield` | none | `status` | Stage 3 |
| `9` | `WaitSetWait` | `handlesPtr`, `count: uint32`, `mode: WaitMode`, `timeoutTicks` | `status`, `signaledIndex` | Stage 3 |
| `10` | `PicoCreate` | `flags: TaskFlags` | `status`, `picoTaskHandle` | Stage 4 |
| `11` | `PicoTrapRegister` | `trapHandlerRip`, `trapFrameVaddr` | `status` | Stage 4 |
| `12` | `IommuBindVmo` | `deviceCap`, `vmo`, `iova: uint64`, `rights: DmaRights` | `status` | Stage 5 |
| `13` | `MmioMapBar` | `deviceCap`, `barIndex: uint32`, `targetVaddr` | `status`, `mappedBarVaddr` | Stage 5 |
| `14` | `IrqBindEvent` | `deviceCap`, `vectorIndex: uint32` | `status`, `irqEventHandle` | Stage 5 |

### Fault Handling and `FreezeOnFault` Policy

- **Default (`KillAndNotify`):** Any unhandled Ring-3 exception (`#PF`, `#GP`, `#UD`), capability violation, or `IOMMU` DMA fault synchronously disables device Bus Master Enable and flushes `IOTLB` for any owned devices, unmaps and reclaims task frames in `O(1)`, and delivers a `FaultRecord` (`FrozenStateHandle == 0`) to the Ring-3 `G#` Supervisor channel so stateless services auto-restart cleanly.
- **Debug Mode (`TaskFlags.FreezeOnFault`):** When a task is created with `TaskFlags.FreezeOnFault`, Ring 0 halts all threads in that task across cores via IPI, revokes any active hardware DMA bindings immediately, preserves its `TrapFrame` and VMO mappings, and delivers a `FaultRecord` carrying a non-zero `FrozenStateHandle` so an authorized Ring-3 inspector `SIP` can read registers and memory before issuing explicit termination.

## Stage 1: UEFI Boot, CPU Protection Tables, and `W^X` Paging

### Deliverables

- `ZeroCoreLib` (~350 lines `C# 15`): minimal `Object`, `ValueType`, `Enum`, `Void`, `Span<T>`, `ReadOnlySpan<T>`, `RuntimeHelpers`, `[RuntimeExport]`, `[UnmanagedCallersOnly]`, and zero-allocation `KernelStatus` union result types.
- `EfiMain` UEFI loader: validates every mandatory `2020+ x86_64` `CPUID` bit, records GOP framebuffer and ACPI RSDP pointers, writes structured logs to `COM1` (`0x3F8`, 115200 8N1) and GOP, reads the UEFI memory map, and invokes `ExitBootServices`.
- CPU descriptor tables and `~200`-line `.S` stub: 64-bit `GDT` ordered for `syscall`/`sysretq` (`Null`, `KernelCode`, `KernelData`, `UserData`, `UserCode`, `Tss`), `TSS` with dedicated `IST1` (`#DF` double fault) and `IST2` (`#NMI` and stack-overflow `#PF`), 256-entry `IDT`, and 16-byte aligned `TrapFrame` (`16` GPRs, vector, error code, `RIP`, `CS`, `RFLAGS`, `RSP`, `SS`).
- 4-level `PML4` virtual memory: higher-half direct physical map at `0xFFFF_8000_0000_0000`, `RX` kernel text (`RW=0`, `NX=0`), `RW+NX` kernel data and stacks, `CR4` configured with `SMEP | SMAP | UMIP | FSGSBASE | PCIDE | OSXSAVE`, and `EFER` configured with `NXE | SCE`.

### Invariants

- No page table entry anywhere in `PML4` may set `Write` and clear `NX` simultaneously (`W^X`).
- Every mandatory `CPUID` floor bit is verified before calling `ExitBootServices`.

### Verification Gate

Run `dotnet run tools/verify.cs -- stage1` under `QEMU + OVMF` (`-cpu Haswell,+smep,+smap,+umip,+fsgsbase,+pcid,+invpcid,+x2apic,+tsc-deadline`) and verify the same `BOOTX64.EFI` via USB on bare metal. The Stage 1 self-test intentionally triggers a `#PF` write against a kernel `RX` page and an intentional `#GP` fault, confirms clean `TrapFrame` capture without triple-faulting, and emits `[PASS] STAGE1` on `COM1`.

## Stage 2: Physical Frame Allocator, Handle Table, Ring-3 Tasks, and VMOs (Calls `0` to `3`)

### Deliverables

- Physical `4 KiB` and `2 MiB` frame allocator built from the UEFI memory map with mandatory zero-on-allocate before any Ring-3 mapping.
- Per-task isolated Ring-3 `CR3` address space and fixed generational `HandleTable`.
- Capability calls `0` (`VmoCreate`), `1` (`VmoMap`), `2` (`VmoGrant`), and `3` (`VmoRevoke`).

### Invariants

- `VmoMap` rejects any request combining `MapProt.Write` and `MapProt.Execute` (`W^X`).
- `VmoGrant` enforces monotonic attenuation (`(restrictedRights & ~sourceRights) == 0`), rejecting any privilege escalation.
- `VmoRevoke` clears mapped PTEs across every task holding a derived grant, bumps handle slot generations, and completes synchronous cross-core `INVPCID` IPI TLB shootdowns before returning `KernelStatus.Ok`.

### Verification Gate

Run `dotnet run tools/verify.cs -- stage2`:

1. Ring-3 Task A creates a VMO, writes a known pattern, and grants a read-only handle to Ring-3 Task B.
2. Task B verifies zero-copy read parity, then attempts a write and traps via `#PF`.
3. Task A calls `VmoRevoke`, and Task B's next read immediately faults into `KillAndNotify`.
4. Sub-test B repeats the fault on a task created with `TaskFlags.FreezeOnFault`, confirming suspension at the exact faulting `RIP` until explicitly released.
5. Harness asserts `[PASS] STAGE2` on `COM1`.

## Stage 3: Multicore SMP, Preemptive Scheduling, Wait Sets, and IPC Rings (Calls `4` to `9`)

### Deliverables

- Static ACPI `MADT` parser (~120 lines `C#`), `X2APIC` setup, and `INIT-SIPI-SIPI` Application Processor bring-up across all cores.
- Per-CPU `CpuLocal` runqueues addressed via `GS` base (`SWAPGS`), 1 kHz `TSC-Deadline` timer preemption, and `XSAVEOPT` FPU/AVX2 context save/restore.
- Capability calls `4` (`ChannelCreate`), `5` (`RingSignal`), `6` (`HandleTransfer`), `7` (`ThreadSpawn`), `8` (`ThreadYield`), and `9` (`WaitSetWait` supporting `WaitMode.WaitAny` and `WaitMode.WaitAll` across channels, timers, IRQs, and fault channels).
- Initial Ring-3 `G#` NativeAOT `SIPs`: `Supervisor.gs` and `RingBench.gs`.

### Invariants

- Payload bytes placed in a `ChannelCreate` shared-memory ring never copy through Ring 0.
- `HandleTransfer` executes as an atomic linear move, revoking the sender handle slot at the exact moment it populates the receiver transfer slot.
- Killing a Ring-3 `SIP` reclaims all task-owned frames and capability slots in `O(1)` time without global GC stalls.

### Verification Gate

Run `dotnet run tools/verify.cs -- stage3` on 4+ `QEMU` SMP vCPUs (`-smp 4`). Sixteen concurrent Ring-3 `G#` threads exchange 10,000,000 zero-copy ring messages and linear handle moves under 1 kHz preemption with zero lost wakeups. A forced worker kill verifies `FaultRecord` delivery to `Supervisor.gs`, zero leaked physical frames, clean worker respawn, and `[PASS] STAGE3` on `COM1`.

## Stage 4: Zero-Syscall Pico-Processes and User-Space Trap Reflection (Calls `10` to `11`)

### Deliverables

- `STAR`, `LSTAR`, and `SFMASK` MSR syscall entry path (~150 lines) supporting both native capability trampoline dispatch and Pico-process reflection.
- Capability calls `10` (`PicoCreate`) and `11` (`PicoTrapRegister`).
- Per-thread Pico-process trap reflector writing guest `RAX`, `RDI` to `R15`, `RIP` (`RCX`), and `RFLAGS` (`R11`) to `trapFrameVaddr` and returning to `trapHandlerRip` in Ring 3.

### Security Invariants

- Native calls `0` to `14` are dispatched only when return `RIP` (`RCX`) originates inside the task's sealed read-only capability trampoline page.
- Any `syscall` instruction executed by foreign code outside the trampoline page reflects 100% to Ring 3 without indexing the kernel call table.
- Before executing `sysretq`, Ring 0 checks that both `RCX` and user `RSP` are canonical 48-bit user-space addresses (`< 0x0000_8000_0000_0000`) and sanitizes `RFLAGS`, preventing non-canonical `sysretq` Ring-0 `#GP` escalation.

### Verification Gate

Run `dotnet run tools/verify.cs -- stage4`. Unmodified minimal static `ELF` and `PE32+` guest test binaries run concurrently in separate Pico-processes with 100% of guest `syscall` invocations handled by an in-process `G#` trap handler. Adversarial sub-tests pass non-canonical `RIP`/`RSP` values and issue raw `syscall` numbers outside the trampoline page, confirming Ring 3 containment, zero Ring-0 faults, and `[PASS] STAGE4` on `COM1`.

## Stage 5: Mandatory `IOMMU` Default-Deny Jail and Ring-3 PCIe Driver Grants (Calls `12` to `14`)

### Deliverables

- Static ACPI `MCFG` (PCIe ECAM) and `DMAR` (`Intel VT-d`) / `IVRS` (`AMD-Vi`) parser (~300 lines `C#` `StructLayout`).
- Hardware `IOMMU` root/context table manager and Interrupt Remapping Table (`IRTE`) initialized in strict default-deny mode (zero mapped IOVA pages per PCIe `BDF`).
- Capability calls `12` (`IommuBindVmo`), `13` (`MmioMapBar`), and `14` (`IrqBindEvent`).
- Minimal Ring-3 `G#` `NVMe` driver `SIP` (`NvmeDriver.gs`) driving Admin and I/O submission/completion queues over bound VMOs and MSI-X `IrqEvent` handles.

### Security Invariants

- If neither `VT-d` (`DMAR`) nor `AMD-Vi` (`IVRS`) with DMA and interrupt remapping is active at boot, Ring 0 rejects `MmioMapBar` and `IommuBindVmo` with `KernelStatus.IommuRequired`.
- Raw PCIe MSI-X table pages are kernel-mediated so Ring-3 drivers can only signal kernel-allocated `IRTE` vectors obtained through `IrqBindEvent`.
- On VMO revoke, device release, or driver crash, Ring 0 clears PCIe Bus Master Enable, removes `IOMMU` context entries, and finishes a synchronous `IOTLB` invalidation **before** freeing any bound VMO physical pages, eliminating late-DMA use-after-free.

### Verification Gate

Run `dotnet run tools/verify.cs -- stage5` under `QEMU` (`-machine q35,kernel-irqchip=split -device intel-iommu,intremap=on,caching-mode=on -device nvme,drive=disk0,serial=deadbeef`) and bare metal:

1. `NvmeDriver.gs` identifies the NVMe namespace and completes verified sector read/write DMA into an `IommuBindVmo`-pinned VMO.
2. A negative security test programs the NVMe queue to DMA into an unbound physical RAM page containing a canary pattern.
3. Hardware `IOMMU` blocks the rogue DMA transfer, Ring 0 posts an `IommuFault` `FaultRecord` to `Supervisor.gs`, the canary page stays byte-identical, and `COM1` emits `[PASS] STAGE5`.

## Stage 6: Chaos Qualification, Adversarial Fuzzing, and Ring-0 ABI Freeze

### Deliverables

- Host `.NET 11` verification harness (`dotnet run tools/verify.cs -- stage6`) driving all four release gates in headless `QEMU`.
- In-guest `G#` adversarial ABI fuzzer and mid-DMA chaos supervisor test `SIPs`.

### Mandatory Ring-0 Freeze Qualification Gates

| Gate | Test Protocol | Pass Criteria |
|---|---|---|
| **1. Adversarial ABI Fuzzing** | 10,000,000 randomized invocations across Calls `0` to `14` (higher-half kernel addresses testing `SMAP`, stale generations, `W^X` mappings, overflowing byte lengths, unaligned IOVAs, non-canonical `PicoTrapRegister` addresses) | 0 Ring-0 panics, 100% deterministic `KernelStatus` errors or isolated task termination |
| **2. Mid-DMA Chaos Kill Loop** | Force-kill `NvmeDriver.gs` 1,000 times during continuous multi-queue NVMe DMA transfers while `Supervisor.gs` restarts it every cycle | Synchronous `IOTLB` teardown causes 0 memory corruptions, 1,000/1,000 clean driver restarts, and `FreeFrames_After == FreeFrames_Before` to the exact page |
| **3. `FreezeOnFault` Inspector Gate** | Fault a multithreaded task carrying `TaskFlags.FreezeOnFault` across 4+ cores, inspect registers and VMOs from a Ring-3 inspector `SIP`, then terminate | All task threads halt synchronously, register snapshot matches faulting `RIP`, and 100% of frames reclaim upon termination |
| **4. Footprint and Latency Budgets** | Measure stripped `BOOTX64.EFI`, Ring-0 LoC, cross-SIP ring ping-pong, and Pico-process reflection latency on bare-metal `x86_64` | Binary `<= 256 KiB`, Ring-0 source `<= 5,500 LoC`, `RingSignal` + `WaitSetWait` `<= 1,500` cycles, Pico `syscall` bounce `<= 400` cycles |

Passing all four Stage 6 gates emits `[PASS] STAGE6` and freezes the 15-call Ring-0 kernel ABI prior to desktop compositor, GPU capsule, and foreign Library-OS bring-up.
