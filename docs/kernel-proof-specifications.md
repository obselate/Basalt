# Basalt Six-Stage Kernel Proof Specifications (.NET 11 x86_64)

This specification defines the executable build, ABI, security invariant, verification infrastructure, and stage pass gates required to qualify and freeze the Ring-0 `x86_64` capability microkernel described in [architecture.md](architecture.md). Every implementation must also satisfy the paired `MUST` and `NEVER` rules in [engineering-invariants.md](engineering-invariants.md). Each stage closes with automated host tests, reproducible binary checks, 100% XML documentation audits, and headless `QEMU` / bare-metal pass gates before advancing. Ring 0 freezes permanently once all six Stage 6 qualification gates pass.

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

## 0. Toolchain, Verification Pillars, Hardware Floor, and ABI Contract

### Toolchain and Build Pipeline

| Component | Toolchain | Output and Role |
|---|---|---|
| **Ring-0 Microkernel** | `.NET 11.0.100` SDK (`net11.0`, `C# 15`, pinned in `global.json`), direct `ilc 11.0.0` (`--systemmodule:Basalt.ZeroCore --instruction-set:base,-optimistic --noscan --noinlinetls -O`), `[module: SkipLocalsInit]`, `<NoStdLib>true</NoStdLib>`, `Basalt.ZeroCore`, `clang -Werror`, `lld-link /Brepro /WX`, `boot_trap.S` | Deterministic standalone 64-bit `PE32+` `BOOTX64.EFI` (`/subsystem:efi_application /entry:EfiMain /nodefaultlib /base:0x100000`, `<= 512 KiB` budget) with zero GC heap in Ring 0 and audited zero `%ymm`/`%zmm`/`%xmm6..15` globally plus zero `%xmm` across the `BasaltSyscallFastDispatch` call graph |
| **Dual-Target Host Tests** | `.NET 11.0.100` (`tests/Basalt.Kernel.Tests`, zero external NuGet dependencies) compiling pure Ring-0 `.cs` sources over a 64 MiB aligned host RAM arena | Sub-second 17-suite unit test runner, 50,000-step deterministic seeded fuzzer, VT-d completion fault injection, and 100,000-step stateful differential ABI model checker executing before every `QEMU` boot |
| **Ring-3 Native `SIPs` and Foreign Guests** | `G#` (`Gsharp.NET.Sdk 0.6.85` + `gslint --strict` + `ilc 11.0.0` `--instruction-set:x86-64-v3` + `lld-link /Brepro /WX`) linked with `Basalt.Sip.Runtime` plus `clang -Werror` + `ld.lld --build-id=none` / `lld-link /Brepro /WX` | Standalone deterministic `W^X` `PE32+` `SIPs` (`<= 4 MiB` budget: `SUPERVISOR.EXE`, `RINGBENCH.EXE`, `PICOHOST.EXE`, `NVME.EXE`, `ABIFUZZ.EXE`, `CHAOS.EXE`, `WAVE3A.EXE`, `ABICLIENT.EXE`), immutable frozen snapshot `tests/AbiSnapshots/ABICLIENT_V1.EXE` (`\EFI\BASALT\ABIV1.EXE`), and unmodified foreign guest binaries (`GUESTELF.ELF`, `GUESTPE.EXE`) |
| **Host Build and CI Runners** | Modular `.NET 11` projects (`tools/Basalt.ImageBuilder`, `tools/Basalt.Verify`) with root `Directory.Build.props` warnings-as-errors | Packs `256 MiB` GPT/FAT32 UEFI disk images directly in C# (`Fat32PartitionWriter.cs`, zero `mtools`) with `\EFI\BASALT\BOOT.CFG`, `SIP`s, immutable `ABIV1.EXE`, and guest binaries, enforces `/Brepro` and `--build-id=none` determinism across all 11 outputs plus pinned `ABICLIENT_V1.sha256`, audits `Basalt.Kernel.obj` vector safety and `ELF64`/`PE32+` `W^X`, audits 100% XML doc coverage across all 15 assemblies, checks static engineering invariants (`HW-01`, `HW-02`, `ABI-03`), launches `QEMU` (`OVMF` + `KVM`/`TCG`, including split-irqchip `intel-iommu` + `nvme`), and parses `@EVENT` telemetry |

### Five Permanent Verification Pillars

1. **Dual-Target Host Unit, Concurrency, Fault-Injection, and Differential Model-Checker Suite:** Pure Ring-0 modules (`CapabilityTypes`, `CapabilityTableOps`, `BootOptions`, `AcpiMadt`, `TicklessPolicy`, `IrqSpinLock`, `PhysicalAllocator`, `PageTables`, `VmoStore`, `ChannelStore`, `PeImageLoader`, `PicoTrap`, `AcpiIommu`, `PciConfig`, `IommuDomainStore`, `SyscallContractCore`, `KernelAudit`) route hardware access exclusively through `KernelPlatform` so identical source files compile into both `BOOTX64.EFI` and `tests/Basalt.Kernel.Tests` with zero preprocessor conditionals across 17 test suites (including `AcpiMadt`, `TicklessPolicy`, `ChannelStore` IPC/wait-set/linear-move, 8-thread parallel spinlock stress, Pre-Stage-4 hardening tests, Stage 4 `PicoTrap` reflection/validation tests, Stage 5 `AcpiIommu`/`PciConfig`/`IommuDomainStore` VT-d/AMD-Vi fail-closed tests, Stage 6 `FrozenTaskSnapshot`/epoch-cache/ABI hardening tests, Suite 16 `AbiModelOracleTests` with VT-d timeout fault injection and a 100,000-step stateful differential model checker, Suite 17 Wave 3A platform scaling/GOP/PCIe tests, plus the 50,000-step seeded fuzzer).
2. **Double-Entry RAM, Reachability, and `PML4` Invariant Auditor (`KernelAudit.VerifyAll`):** Runs atomically under the strict lock hierarchy (`TaskLock -> VmoLock -> AllocLock`), verifying compiled storage layout sizes (`VerifyStorageLayouts`, including `SyscallFrame` = `256` bytes, `PicoTrapFrame` = `160` bytes, `BasaltBootInfoHeader` = `128` bytes, `BasaltBootDeviceEntry` = `128` bytes, `BasaltBootImageEntry` = `32` bytes, `DeviceTableStorage`, `DmaBindingStorage`, and `IrqEventStorage`), `CountBitmapFreeFramesLocked() == FreeFrameCount`, exact 1-to-1 physical frame uniqueness across all kernel/CPU/task/thread/VMO/IOMMU/quarantined/free sets, exact frame conservation (`Free + KernelTableFrames + CpuFrames + TaskFrames + ThreadFrames + VmoFrames + IommuFrames == TotalFrames`), exact VMO-to-PTE and IOMMU SLPT leaf mappings, `0` `W^X` violations across kernel and task tables, `0` supervisor or null-guard boundary violations (`PML4[0..255]` cleared in kernel root, `0x0..0xFFFF` unmapped in tasks, `U == 0` in `PML4[256..511]`), non-root child task reachability (every live non-root task has a live `Manage` handle), and `0` handle, `TargetGeneration`, channel endpoint, two-tier `DeviceCap`, `IrqEvent`, or VMO cross-reference integrity errors.
3. **Single-Binary Runtime Mode and Seed Control:** `UefiBootOptionsReader` parses `\EFI\BASALT\BOOT.CFG` (via `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL`) and UEFI `LoadOptions` (via `EFI_LOADED_IMAGE_PROTOCOL`, higher precedence) before `ExitBootServices`. Keys: `mode=boot|verify`, `stage=1|2|3|3a|3b|4|5|6`, non-zero `seed=0x...` (`--seed 0` rejected by CLI), and `boot_smoke=0|1`. One immutable `BOOTX64.EFI` binary runs production boot (including autonomous `BasaltBootInfo` v1 root supervisor handoff) and every verification stage.
4. **Structured `@EVENT` Serial Telemetry:** Every gate emits `@EVENT stage=<stage> gate=<gate> status=<pass|fail> [key=value ...]` over `COM1`. `tools/Basalt.Verify` (`TelemetryParser` and `QemuStageRunner`) parses these records into key-value dictionaries, rejects duplicate keys and duplicate `(stage, gate)` pairs, and asserts exact numeric invariants rather than fragile prose substring checks.
5. **Reproducible `/Brepro` SHA-256, Immutable ABI Snapshot, Vector Audit, Warnings-as-Errors, and 100% XML Documentation Gate:** `tools/Basalt.Verify` (`PeImageAudit`, `XmlDocCoverageAudit`, and `InvariantCodeAudit`) executes a clean non-incremental rebuild requiring matching SHA-256 digests across all 11 built binaries (`BOOTX64.EFI`, `SUPERVISOR.EXE`, `RINGBENCH.EXE`, `PICOHOST.EXE`, `NVME.EXE`, `ABIFUZZ.EXE`, `CHAOS.EXE`, `WAVE3A.EXE`, `ABICLIENT.EXE`, `GUESTELF.ELF`, `GUESTPE.EXE`), verifies immutable `tests/AbiSnapshots/ABICLIENT_V1.EXE` against `tests/AbiSnapshots/ABICLIENT_V1.sha256` and staged `\EFI\BASALT\ABIV1.EXE`, verifies `PE32+` (`BOOTX64.EFI <= 512 KiB`, each `SIP <= 4 MiB`) and `ELF64` (`VerifyElf64WxAndSize`) `W^X` and size budgets, audits `Basalt.Kernel.obj` via `llvm-objdump` for zero `%ymm`/`%zmm`/`%xmm6..15` instructions globally plus a BFS call-graph proof of zero `%xmm` instructions across all `67` symbols reachable from `BasaltSyscallFastDispatch`, enforces universal warnings-as-errors (`Directory.Build.props`, `-warnaserror`, `clang -Werror`, `lld-link /WX`, `gslint --strict` over all `user/**/*.gs*`) and static `engineering-invariants.md` rules including `HW-01`, `HW-02`, `ABI-03` 15-call freeze, the `~Cr0Wp` ban, and modular tool project boundaries (`VER-02`), and audits all 15 compiled assemblies (`Basalt.ZeroCore.dll`, `Basalt.Kernel.dll`, `Basalt.Sip.Heap.dll`, `Basalt.Sip.Runtime.dll`, `Basalt.Sip.Supervisor.dll`, `Basalt.Sip.RingBench.dll`, `Basalt.Sip.PicoHost.dll`, `Basalt.Sip.NvmeDriver.dll`, `Basalt.Sip.AbiFuzzer.dll`, `Basalt.Sip.ChaosInspector.dll`, `Basalt.Sip.AbiClient.dll`, `Basalt.Sip.Wave3Probe.dll`, `Basalt.Kernel.Tests.dll`, `Basalt.ImageBuilder.dll`, `Basalt.Verify.dll`) via `System.Reflection.Metadata` to enforce 100% XML documentation on every type, enum, enum member, field, constant, property, indexer, constructor, method, `<typeparam>`, `<param>`, and non-void `<returns>`.

### Mandatory 2020+ `x86_64` Hardware Floor

| Requirement | Hardware or Firmware Feature | Enforcement Behavior When Missing |
|---|---|---|
| **Firmware** | 64-bit UEFI 2.7+ (`>= 0x00020046`) with GOP and ACPI 2.0+ RSDP | Halts during `EfiMain` with diagnostic on GOP and `COM1` |
| **CPU ISA** | `x86-64-v3` (AVX2, BMI1, BMI2, FMA, LZCNT, POPCNT, MOVBE, XSAVE) | Aborts before `ExitBootServices` |
| **Protection and Paging** | Hard floor: `NX`, `SMEP`, `SMAP`, `UMIP`, `FSGSBASE`, 4-level paging. Opportunistic: `PCID`, `INVPCID` | Aborts on hard floor before `ExitBootServices`, falls back to `INVLPG` when `PCID`/`INVPCID` is absent |
| **Interrupts and Timers** | Hard floor: local `APIC`, static ACPI `MADT`. Opportunistic: `X2APIC`, `TSC-Deadline` | Aborts if local `APIC` or `MADT` is absent, falls back to MMIO `xAPIC` and calibrated APIC timer when `X2APIC` or `TSC-Deadline` is absent |
| **PCIe and Storage** | PCIe ECAM via static ACPI `MCFG`, `NVMe` block controller | Refuses legacy IDE/SATA bring-up |
| **DMA and IRQ Isolation** | Hardware `IOMMU` via static ACPI `DMAR` (`Intel VT-d`) or `IVRS` (`AMD-Vi`) with DMA and interrupt remapping | Refuses `MmioMapBar` and `IommuBindVmo` with `KernelStatus.IommuRequired` and blocks untrusted driver bring-up |

### Virtual Address Space Layout

| Region | Virtual Range | Privilege | Role |
|---|---|---|---|
| **Null Guard Window** | `0x0000_0000_0000_0000..0x0000_0000_0000_FFFF` | Unmapped | Permanently unmapped 64 KiB null-dereference trap region audited on every task `PML4` |
| **Ring-3 User Address Space** | `0x0000_0000_0001_0000..0x0000_7FFE_FFFF_FFFF` (`PML4[0..255]`) | User (`U=1`, `W^X`) | Task `PE32+`/`ELF` image sections (including `0x1_4000_0000`), per-SIP VMO-backed local heap segments (`0x40_0000_0000` / `0x44_0000_0000`), and dynamic `VmoMap` regions |
| **Ring-3 Guard-Paged Thread Stacks** | `0x0000_7FFF_FE00_0000..0x0000_7FFF_FE3F_FFFF` (64 KiB slot stride) | User (`U=1`, `RW+NX`) | Per-thread `16 KiB` user stack VMO bracketed by unmapped lower and upper guard pages |
| **Sealed Syscall Trampoline** | `0x0000_7FFF_FFFF_0000` (return `RIP = 0x0000_7FFF_FFFF_0002`) | User (`U=1`, `RX`) | Kernel-mapped `syscall` + `ret` gate validated on every native capability call |
| **Higher-Half Kernel and Physical Map** | `PML4[256..511]` (`0xFFFF_8000_0000_0000+`) | Supervisor (`U=0`, `W^X`) | Direct physical RAM map and permanent higher-half Ring-0 kernel execution space (`PML4[0..255]` cleared) |

### 64-Bit Generational Handle Layout

| Bits | Field | Type | Semantics |
|---|---|---|---|
| `[63:32]` | `Generation` | `uint32` | Monotonic counter incremented on slot close or `VmoRevoke` to invalidate stale handles |
| `[31:24]` | `RightsMask` | `uint8` | Bitmask: `Read`, `Write`, `Execute`, `Map`, `Grant`, `Transfer`, `Manage` |
| `[23:20]` | `ObjectKind` | `uint4` | Tagged kind: `Vmo`, `Channel`, `Task`, `Thread`, `IrqEvent`, `DeviceCap` |
| `[19:0]` | `SlotIndex` | `uint20` | Direct `O(1)` index into the owning task's fixed capability table |

### Syscall Register Convention, Boot Handoff, and Frozen 15-Call Master Table

Native Ring-3 calls enter Ring 0 via `syscall` exclusively from the sealed capability trampoline page (`UserRip == 0x0000_7FFF_FFFF_0002`). Call ID (`0` to `14`) passes in `RAX`. Arguments pass in `RDI`, `RSI`, `RDX`, `R10`, `R8`, and `R9`. Ring 0 returns a sign-extended 64-bit `KernelStatus` (`0` to `-12`, where `-12` is `HardwareError`) in `RAX`, primary output in `RDX` (`OutValue0`), and secondary output in `R8` (`OutValue1` for `ChannelCreate` and `TaskCreate` with `BootstrapChannel`). Both `RDX` and `R8` are guaranteed `0` on every negative error return. On syscall exit, `RBX`, `RBP`, `RDI`, `RSI`, `R12..R15`, and `YMM0..YMM15` are preserved bit-exactly, while `R9` and `R10` are explicitly zeroed (`0`) so no higher-half kernel pointer ever leaks across `sysretq` or `iretq`. Unused trailing argument registers are ignored unless flag-gated (as on `Call 10`) or explicitly validated zero (as `Arg2..Arg5 == 0` on `Call 11`).

At `mode=boot`, Ring 0 launches one root Ring-3 `SUPERVISOR.EXE` task (`IsRootTask = 1`) with an 8 KiB read-only `BasaltBootInfo` v1 VMO mapped at `0x0000_0080_0000_0000` (`BasaltBootInfoHeader` = `128` bytes containing `Magic`, `AbiVersion=1`, calibrated `TscHz`, `OnlineCpuCount`, IOMMU status, UEFI GOP framebuffer Write-Combining physical MMIO VMO handle and geometry, and directory offsets, followed by `BasaltBootDeviceEntry` = `128` bytes per PCIe device exposing root `DeviceCap` handles, BAR sizes, `BarPrefetchableMask`, `Bar0PhysicalBase`, MSI-X vector counts, and Call 13 excluded MSI-X page ranges, plus `BasaltBootImageEntry` = `32` bytes for all dynamically discovered `\EFI\BASALT\` binaries including `SUPERVIS`, `RINGBNCH`, `PICOHOST`, `NVME`, `GUESTELF`, `GUESTPE`, `ABIFUZZ`, `CHAOS`, `ABIV1`, and `WAVE3A`). In production `mode=boot` (`boot_smoke=0`), `SUPERVISOR.EXE` remains resident in its tickless `WaitSetWait` service loop after passing live audit, whereas `boot_smoke=1` signals clean shutdown after live residency audit to verify zero post-teardown frame leaks. AMD-Vi hardware activation remains fail-closed at `KernelStatus.IommuRequired` (`-8`) until real hardware IVRS verification is completed.

| ID | Call | Arguments | Outputs | Stage | Status |
|---:|---|---|---|---|---|
| `0` | `VmoCreate` | `byteLength: uint64`, `flags: VmoFlags` | `status`, `vmoHandle` | Stage 2 | Frozen V1 |
| `1` | `VmoMap` | `task`, `vmo`, `vaddrHint`, `offset`, `length`, `prot: MapProt` (`None` unmap split across single or contiguous adjacent spans, `Replace` in-place `W^X` reprotect, adjacent compatible mappings coalesce) | `status`, `mappedVaddr` | Stage 2 / Frozen V1 | Frozen V1 |
| `2` | `CapGrant` | `sourceHandle` (`Vmo` or root `DeviceCap`), `restrictedRights: RightsMask` | `status`, `derivedHandle` | Stage 2 / Frozen V1 | Frozen V1 |
| `3` | `CapRevoke` | `handle`, `flags: uint64` (`0` = revoke derived VMO/DeviceCap lease or close channel/thread/task/IrqEvent, `1` = close VMO or root DeviceCap, every close consumes its handle, closing a `Task` synchronously completes or joins any overlapping freeze or teardown of that generation including descendants (transferring any consumed pending close to the caller's own teardown if the caller stops mid-close) before releasing the task slot and returns `HardwareError` `-12` if hardware IOMMU flush failed across the task or its descendants while quarantining unconfirmed frames (each owned device lease becomes reusable as soon as its owning task completes synchronous IOMMU cleanup), closing an already-completed `TaskState.Killed` fault tombstone releases it and returns `Ok`, self-revoke returns `InvalidArgument` preserving slot) | `status` | Stage 2 / Frozen V1 | Frozen V1 |
| `4` | `ChannelCreate` | `ringVmo`, `capacityPow2: uint32` | `status`, `endpointA`, `endpointB` | Stage 3B | Frozen V1 |
| `5` | `RingSignal` | `channelEndpoint` | `status` | Stage 3B | Frozen V1 |
| `6` | `HandleTransfer` | `channelEndpoint`, `handleToMove` (`!= 0` linear send, `0` FIFO dequeue returning `Ok` with handle, `Revoked` `-7` with zero outputs if the head entry was revoked before receipt, `TimedOut` `-9` when empty with live peer, or `PeerClosed` `-10` when empty with closed peer) | `status`, `slotTokenOrHandle` | Stage 3B / Frozen V1 | Frozen V1 |
| `7` | `ThreadSpawn` | `task`, `entryRip`, `stackRsp`, `arg0` | `status`, `threadHandle` | Stage 3B | Frozen V1 |
| `8` | `ThreadYield` | none (or `ThreadExitMagic` to exit thread cleanly) | `status` | Stage 2 / 3A / 3B | Frozen V1 |
| `9` | `WaitSetWait` | `waitVmoHandle`, `offsetOrInlineHandle`, `count: uint32`, `mode: WaitMode`, `timeoutTscDelta` (scaled via `BasaltBootInfo.TscHz`) | `status`, `signaledIndex` (`0` on any negative status including `TimedOut` `-9` and `PeerClosed` `-10`) | Stage 3B / Stage 5 | Frozen V1 |
| `10` | `TaskCreate` | `flags: TaskFlags` (`FreezeOnFault`, `PicoProcess`, `BootstrapChannel`, `FaultTag`), `faultEndpoint` (size-validated), `bootstrapEndpoint`, `faultTag` | `status`, `taskHandle`, `childBootstrapHandle` | Pre-Stage-4 / Frozen V1 | Frozen V1 |
| `11` | `PicoTrapRegister` | `trapHandlerRip`, `trapFrameVaddr` (8-byte aligned, 160-byte `PicoTrapFrame`, `Arg2..Arg5 == 0`) | `status` | Stage 4 | Frozen V1 |
| `12` | `IommuBindVmo` | `deviceCap`, `vmo`, `iova: uint64`, `rights: DmaRights` (`None` selectively unbinds one IOVA, `Read`/`Write`/`ReadWrite` binds, hardware timeout quarantines and returns `-12`) | `status` | Stage 5 / Frozen V1 | Frozen V1 |
| `13` | `MmioMapBar` | `deviceCap`, `barIndex: uint32`, `targetVaddr` | `status`, `mappedBarVaddr` | Stage 5 | Frozen V1 |
| `14` | `IrqBindEvent` | `deviceCap`, `vectorIndex: uint32` | `status`, `irqEventHandle` | Stage 5 | Frozen V1 |

### Fault Handling, Fault Ring Layout, and `FreezeOnFault` Policy

- **Validated Fault Ring Layout:** `TaskCreate` validates that the fault channel's backing VMO covers header (`0x00` `WriteSeq`, `0x04` `ReadSeq`, `0x08` `CapMask`, `0x0C` `DroppedCount`, `0x10` `SnapshotBaseOffset`), `capacityPow2` 48-byte `FaultRecord` slots at `0x40`, and non-overlapping 192-byte `FrozenTaskSnapshot` slots starting at `max(0x400, align64(0x40 + capacityPow2 * 48))`. Ring 0 and Ring 3 access the aligned 32-bit `WriteSeq`, `ReadSeq`, `CapMask`, and `DroppedCount` cursors atomically with acquire/release ordering so concurrent drain never observes torn byte carries across 255 to 256 or 32-bit wrap. Each child binds `(SupervisorFaultEndpointId, SupervisorFaultEndpointGen)` and `FaultCorrelationId` (from `TaskFlags.FaultTag` or `TaskId`) so endpoint reuse never misroutes faults and full rings increment `DroppedCount` instead of overwriting unread entries.
- **Default (`KillAndNotify`):** Any unhandled Ring-3 exception (`#PF`, `#GP`, `#UD`), capability violation, or `IOMMU` DMA fault sets `TaskState.Stopping`, synchronously halts task threads across cores, disables device Bus Master Enable and flushes `IOTLB` for owned devices, clears hardware bindings, reclaims the faulted task's VMO, page-table, thread frames, and descendant child tasks (quarantining any frames with unconfirmed IOMMU invalidation), transitions to `TaskState.Killed` (or `TaskState.Free` when an overlapping `Call 3` already consumed the `Manage` handle and joined the teardown to observe its `Ok` `0` or `HardwareError` `-12` completion status), and then delivers a `FaultRecord` (`FrozenStateHandle == 0`) to the supervisor fault channel. Once `TaskState.Killed` is reached with no active teardown, closing the parent's `Task` handle via `CapRevoke` releases the tombstone and returns `KernelStatus.Ok` on first close and `KernelStatus.InvalidHandle` on repeat close. Closing a channel endpoint containing arbitrarily nested unread channel inboxes and `Task` handles reaps every reachable non-root child task automatically so no orphan task can leak, and undelivered in-flight inbox slots are sealed against premature resolution until dequeued via `Call 6`.
- **Debug Mode (`TaskFlags.FreezeOnFault`):** On either a CPU exception or an asynchronous `IOMMU` DMA fault in a `FreezeOnFault` task, Ring 0 halts all threads across cores via IPI, revokes active hardware DMA bindings immediately, writes a `FrozenTaskSnapshot` at `SnapshotBaseOffset`, preserves VMO mappings, and delivers a `FaultRecord` carrying a non-zero `FrozenStateHandle` correlation token. V1 post-mortem inspection covers the `FrozenTaskSnapshot` register state in the fault ring plus diagnostic VMOs shared with the supervisor or inspector prior to the fault (V1 intentionally omits ambient private-memory read syscalls), and explicit termination uses the parent's existing `Task` capability handle via `Call 3` (`CapRevoke`).

## Stage 1: UEFI Boot, CPU Protection Tables, and `W^X` Paging (Verified)

### Deliverables

- `Basalt.ZeroCore`: minimal `Object`, `ValueType`, `Enum`, `Void`, primitive value types, `String`, `Span<T>`, `ReadOnlySpan<T>`, `Buffer`, `SpanHelpers`, `Unsafe`, `RuntimeHelpers`, `[RuntimeExport]`, and `[UnmanagedCallersOnly]`, compiled with `<NoStdLib>true</NoStdLib>` and 100% XML documentation.
- `EfiMain` UEFI loader and `UefiBootOptionsReader`: resolves `\EFI\BASALT\BOOT.CFG` and UEFI `LoadOptions`, validates every mandatory `2020+ x86_64` `CPUID` bit, records GOP framebuffer and ACPI 2.0+ RSDP pointers, emits `@EVENT` telemetry over `COM1` (`0x3F8`, 115200 8N1), reads the UEFI memory map, and invokes `ExitBootServices`.
- CPU descriptor tables and `boot_trap.S`: 64-bit `GDT` ordered for `syscall`/`sysretq` (`0x08` KernelCode, `0x10` KernelData, `0x18` UserData, `0x20` UserCode, `0x28..0x30` 64-bit `TSS`), `TSS` with dedicated `IST1` (`#DF`) and `IST2` (`#NMI`), 256-entry `IDT`, and 16-byte aligned `TrapFrame`.
- 4-level `PML4` virtual memory: higher-half direct physical map at `0xFFFF_8000_0000_0000`, `RX` kernel text (`RW=0`, `NX=0`), `RW+NX` kernel data and stacks, `CR0.WP=1`, `CR4` configured with `OSFXSR | OSXMMEXCPT | UMIP | FSGSBASE | OSXSAVE | SMEP | SMAP` (plus `PCIDE` when present), and `EFER` configured with `NXE | SCE`.

### Invariants and Verified Gate

- Zero page-table entries anywhere in `PML4` set `Write` and clear `NX` simultaneously (`W^X`), kernel root `PML4[0..255]` is completely cleared after higher-half entry, and zero entries in `PML4[256..511]` expose `U=1`.
- `KernelAudit.VerifyAll()` confirms `FreeBitmapPopcount == FreeFrameCount`, `Free + KernelTableFrames + CpuFrames == TotalFrames` (`delta=0`), `rwx=0`, `sup=0`, and `handles=0`.
- Verified via `dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage1` and `boot`: higher-half `RIP`/`RSP`/`GS_BASE` verified, live `#PF` write to higher-half kernel `RX` text (`vec=14`) and `#GP` (`vec=13`) recover cleanly, `13` Stage 1 `@EVENT` records and `15` boot-mode `@EVENT` records pass with `QEMU` exit `33`.

## Stage 2: Physical Frame Allocator, Handle Table, Ring-3 Tasks, and VMOs (Verified)

### Deliverables

- `PhysicalAllocator` (`512 KiB` static bitmap supporting up to 16 GiB RAM, `4 KiB`, contiguous multi-page, and `2 MiB` zero-on-allocate frames, roving `tzcnt` cursor, IRQ-safe locking, idempotent double-free protection, popcount audit).
- `TaskManager`, `ThreadManager`, `PeImageLoader`, and `CapabilityTypes`: isolated Ring-3 `CR3` address spaces in `PML4[0..255]` above the `64 KiB` null guard, preemptive `ThreadControlBlock` with `IF=1` (`RFLAGS = 0x202`), `XSAVEOPT`/`XRSTOR`, and guard-paged `16 KiB` stack VMOs, multi-section `PE32+` `W^X` VMO loading, fixed 64-slot generational `HandleTable`, sealed syscall trampoline at `0x0000_7FFF_FFFF_0000`, per-CPU `SWAPGS` `STAR`/`LSTAR`/`SFMASK` dispatch, and `KillAndNotify` plus `TaskFlags.FreezeOnFault`.
- `VmoStore`: capability calls `0` (`VmoCreate`), `1` (`VmoMap`), `2` (`VmoGrant`), and `3` (`VmoRevoke`), plus `Call 8` (`ThreadYield`).
- `Stage2Proof` and `tests/Basalt.Kernel.Tests`: deterministic Ring-3 proof payloads, 128-op in-kernel seeded fuzz workload, and 50,000-step host seeded fuzz suite.

### Invariants and Verified Gate

- `VmoMap` rejects `MapProt.Write | MapProt.Execute` with `KernelStatus.WxViolation` and enforces strict `UserVirtMin..0x0000_7FFF_0000_0000` alignment and bounds.
- `VmoGrant` enforces monotonic attenuation (`(restrictedRights & ~sourceRights) == 0`), rejecting escalation with `KernelStatus.AccessDenied`.
- `VmoRevoke` clears derived PTEs across every target task, invalidates derived handle slots with generation increment, and flushes TLB state before returning `KernelStatus.Ok`.
- Verified via `bash scripts/verify.sh` (`BOOTX64.EFI` = `111,104` bytes `<= 256 KiB`, `/Brepro` deterministic SHA-256, `1,728` metadata members 100% XML-documented across 5 assemblies, 10 host suites including `AcpiMadt`, `TicklessPolicy`, 8-thread parallel spinlock stress, and 50,000-step host fuzz passing in `< 1 s`, and 4-vCPU `QEMU` `stage2` passing `27` `@EVENT` records including `smp_online`, `pe_loader_pml4_zero`, and live/post-teardown `KernelAudit.VerifyAll()` with `leaked=0` and `delta=0`).

## Stage 3: Multicore SMP, Tickless Preemptive Scheduling, Wait Sets, and IPC Rings (Calls `4` to `9`)

### Pre-SMP Foundation Remediation (Stage 3 Step 0, Verified)

All five Stage 1/2 bring-up placeholders from [engineering-invariants.md](engineering-invariants.md) are resolved and verified:

- Higher-half-only Ring-0 transition (`RIP`, `RSP`, `GDTR`, `IDTR`, and `GS_BASE` under `PML4[256..511]`) via PE32+ `DIR64` fixups, clearing `PML4[0]` so `0x10000..0x0000_7FFF_FFFF_FFFF` is open to Ring 3 (`stage1/higher_half`).
- Per-core `CpuLocalData`, `IA32_GS_BASE`/`IA32_KERNEL_GS_BASE` + `swapgs`, remapped/masked 8259 PIC (`0x20..0x2F`), and per-core `GDT`/`TSS` (`RSP0`, `IST1`, `IST2`) plus private `16 KiB` syscall stacks (`stage1/cpu_local`).
- First-class `ThreadControlBlock` split from `TaskControlBlock`, entering Ring 3 with `RFLAGS = 0x202` (`IF=1`), full 22-qword `TrapFrame`, and `XSAVEOPT`/`XRSTOR` `XMM3` preservation (`stage2/pe_loader_pml4_zero`).
- Multi-section `PE32+` `W^X` VMO loader (`PeImageLoader`) and guard-paged `16 KiB` user thread stack VMOs verified live at `0x0000_0001_4000_0000` with null-guard and stack-guard `#PF` traps (`stage2/pe_loader_pml4_zero`).
- Ranked IRQ-safe ticket spinlocks (`IrqSpinLock`), roving `tzcnt` bitmap allocation cursor with `AllocZeroContiguous4K`, and per-task `ActiveCpuMask` TLB shootdown hooks verified by 8-thread parallel host stress tests.

### Stage 3A: Multicore SMP, Local `x2APIC`, Cross-Core IPI TLB Shootdowns, and Tickless Preemptive Scheduler (Verified)

#### Deliverables

- Dual-target static ACPI `MADT`/`FADT` parser (`AcpiMadt.cs`) verifying `RSDP`/`XSDT`/`MADT`/`FADT` checksums and enumerating all processor Local APIC IDs and the `FADT` PM Timer I/O port.
- `LocalApic` driver (`x2APIC` MSR mode with MMIO `xAPIC` fallback, `TSC-Deadline` with ACPI PM Timer calibrated one-shot APIC timer fallback, zero PIT/CMOS) and `SmpBoot` (`INIT-SIPI-SIPI` 16-to-32-to-64-bit trampoline, 5 per-AP `16 KiB` stacks = `20` frames per core, lower-half trampoline page restored and unmapped after bring-up).
- Deadlock-free synchronous cross-core IPI TLB shootdowns (`TlbShootdown.cs`) polling pending shootdown masks inside `IrqSpinLock` spin loops (`MEM-05`).
- Dual-target per-CPU work-stealing `TicklessPolicy` and multicore preemptive `Scheduler` (`SCHED-01` disarms slice timers whenever `totalRunnableOnCore <= 1` in `mode=boot`, enabling `1 kHz` preemption slices only inside `mode=verify` stress tests).

#### Verified Gate

Verified via `bash scripts/verify.sh` and `dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage3a` on 4 `QEMU` SMP vCPUs (`-smp 4`, `BOOTX64.EFI` = `111,104` bytes `<= 256 KiB`, `1,728` metadata members 100% XML-documented across 5 assemblies, `9,018` Ring-0 exec lines / `1,840` XML doc lines, 10 host suites + 50,000-step fuzz):

- `smp/acpi_madt`, `smp/lapic_timer`, and `smp/smp_online` bring all 4 cores online (`online=4`, `discovered=4`, `cpu_frames=80`, `x2apic=1`, `tsc_dl=1`).
- `boot/tickless_idle` (`19` `@EVENT` records, exit `33`) confirms `timer_irqs=0` across all 4 idle cores in `mode=boot`.
- `stage3a/tickless_policy` confirms `idle_irqs=0`, `sole_thread_irqs=0`, `oneshot_irqs=1`, and clean auto-disarm.
- `stage3a/preempt_avx2_smp` runs 16 concurrent Ring-3 `PE32+` AVX2 threads across 4 tasks and 4 cores under `1 kHz` preemption (`preemptions=26`, `ymm_corrupt=0`, live and post-teardown `KernelAudit.VerifyAll()` `delta=0`, `leaked=0`).
- `stage3a/ipi_tlb_shootdown` caches a shared `RO` VMO on 3 remote APs, executes `VmoStore.Revoke`, verifies `remote_acks=3` synchronous IPI completions, and confirms immediate post-revoke remote `#PF` (`vec=14`, `cr2=0x0000008000600000`, `leaked=0`, `22` `@EVENT` records, exit `33`).

### Stage 3B: IPC Rings, Wait Sets, and Initial Ring-3 `G#` `SIPs` (Calls `4` to `7` and `9`, Verified)

#### Deliverables

- Dual-target `Ipc/ChannelStore.cs` implementing capability calls `4` (`ChannelCreate`), `5` (`RingSignal`), `6` (`HandleTransfer` atomic linear move and inbox dequeue), and `9` (`WaitSetWait` supporting `WaitMode.WaitAny` and `WaitMode.WaitAll` across channels, threads, and tickless one-shot deadline timers without Ring-0 user-pointer dereference), plus `Call 7` (`ThreadSpawn`) and explicit `ThreadExitMagic` on `Call 8`.
- Standalone Ring-3 `G#` NativeAOT `SIPs` (`user/Basalt.Sip.Supervisor/Supervisor.gs` and `user/Basalt.Sip.RingBench/RingBench.gs`) compiled via `Gsharp.NET.Sdk 0.6.85`, `gslint --strict`, `ilc 11.0.0`, `clang -Werror`, and `lld-link /Brepro /WX` into `\EFI\BASALT\SUPERVISOR.EXE` and `\EFI\BASALT\RINGBENCH.EXE` and staged before `ExitBootServices` by `UefiSipImageReader`.

#### Invariants

- Payload bytes placed in a `ChannelCreate` shared-memory ring never copy through Ring 0.
- `HandleTransfer` executes as an atomic linear move, revoking the sender handle slot at the exact moment it populates the receiver transfer slot.
- `WaitSetWait` enforces `MEM-03` strictly (zero `stac`/`clac`), reading multi-handle arrays exclusively through `VmoStore.ReadBytesByIdLocked`.
- Killing a Ring-3 `SIP` reclaims all task-owned frames and capability slots in `O(1)` time without global GC stalls, preserving `KernelAudit.VerifyAll()` conservation.
- In `mode=boot`, idle or single-thread cores incur zero periodic quantum timer interrupts.

#### Verified Gate

Verified via `bash scripts/verify.sh` and `dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage3b` on 4 `QEMU` KVM SMP vCPUs (`-smp 4`, `BOOTX64.EFI` = `161,792` bytes `<= 256 KiB`, `SUPERVISOR.EXE` = `8,192` bytes `<= 64 KiB`, `RINGBENCH.EXE` = `14,336` bytes `<= 64 KiB`, all `/Brepro` + `/WX` deterministic `W^X`, `2,161` metadata members 100% XML-documented across 7 assemblies, `12,949` Ring-0 exec lines / `2,401` XML doc lines, `0 ymm / 0 zmm / 0 xmm6..15` in `Basalt.Kernel.obj`, 12 host suites + 50,000-step fuzz):

- `stage3b/sip_pe_load` stages and `W^X`-loads both `SUPERVISOR.EXE` (`8,192` bytes) and `RINGBENCH.EXE` (`14,336` bytes) at `0x0000_0001_4000_0000`.
- `stage3b/vector_tls_preserve` verifies 4 concurrent Ring-3 threads preserving `YMM0..15` and per-thread `FS_BASE`/`GS_BASE` (`FSGSBASE`) across native syscalls and SMP preemptions (`threads=4`, `passed=4`, `errors=0`, `leaked=0`).
- `stage3b/waitset_handle_move` proves `64` atomic linear `HandleTransfer` moves (root ownership transfer and cross-task derived subtree revocation), `WaitAny`, `WaitAll` across 3 channels, immediate poll timeout, and real 5 ms Ring-3 timed blocking wait (`moves=64`, `wait_any=1`, `wait_all=1`, `timeout_ok=1`, `timed_block_ok=1`, `leaked=0`).
- `stage3b/teardown_race` proves 4 concurrent multicore task-teardown race rounds and 80-thread `CapRevoke` reaping (`races=4`, `reaped_threads=80`, `leaked=0`).
- `stage3b/ringbench_10m_smp` runs 16 concurrent Ring-3 `G#` threads across 4 cores under `1 kHz` preemption exchanging `10,000,000` zero-copy ring messages with exact checksum verification (`cpus=4`, `threads=16`, `messages=10000000`, `checksum_ok=1`, `preemptions=25683`, `signals=10021203`, `waits=51567`, `status_errors=0`, `lost_wakeups=0`, `leaked=0`, live `audit_live` `delta=0`).
- `stage3b/supervisor_kill_respawn` executes 4 rounds of forced worker `#PF` (`vec=14`, `cr2=0x0`), reclaims the faulting worker, delivers `FaultRecord` to `Supervisor.gs`, linearly transfers the replacement `Task` capability, respawns via Ring-3 `ThreadSpawn`, and terminates cleanly via `CapRevoke` (`fault_vec=14`, `crashes=4`, `respawned=4`, `leaked=0`, post-teardown `stage3b/audit` `delta=0`, `26` `@EVENT` records, exit `33`).

## Stage 4: Zero-Syscall Pico-Processes and User-Space Trap Reflection (Call `10` `PicoProcess` and Call `11`, Verified)

### Deliverables

- Dual-target `Tasks/PicoTrap.cs` defining 256-byte `SyscallFrame`, 160-byte `PicoTrapFrame`, `PicoTrap.ValidateRegistration`, and `SMAP`-clean `PicoTrap.TryReflectSyscall` (live `RX`/`RW` PTE re-verification under `VmoLock`, `ActiveFlag` re-entrancy guard, `HandlerRsp` validation, full 15-GPR + `GuestRip`/`GuestRsp`/sanitized `GuestRflags` write via `PhysToVirt`, and redirect to `trapHandlerRip`/`HandlerRsp`/`0x202`).
- Extended `SyscallDispatcher` and `.Lsyscall_iret_return` (`boot_trap.S`) enforcing `TaskFlags.PicoProcess` non-trampoline reflection, `Call 11` (`PicoTrapRegister`), `UserRsp >= UserVirtMin` (`0x10000`) bounds, and non-canonical `RCX` clamping before `iretq`.
- Ring-3 `G#` Library-OS `SIP` (`user/Basalt.Sip.PicoHost/`: `PicoHost.gs`, `ElfPeGuestLoader.gs`, `pico_trap.S`, linked at `/base:0x7000000000`, `19,968` bytes `<= 64 KiB`) with full `YMM0..15` preservation across trap dispatch and strict `W^X` guest section loading via temporary `RW` `VmoGrant` revocation.
- Unmodified foreign guest binaries (`user/Guests/guest_elf.S` -> `GUESTELF.ELF`, `13,208` bytes, static `x86_64` `ELF64` at `0x400000`, 3 `W^X` `PT_LOAD` segments, and `user/Guests/guest_pe.S` -> `GUESTPE.EXE`, `2,560` bytes, Windows `PE32+` at `0x140000000`, 3 `W^X` sections) staged by `UefiSipImageReader` and verified by `Stage4Proof.cs` and host Suite 13.

### Security Invariants

- Native calls `0` to `14` are dispatched only when return `RIP` (`RCX`) originates inside the task's sealed read-only capability trampoline page (`0x0000_7FFF_FFFF_0002`).
- Any `syscall` instruction executed by foreign code outside the trampoline page reflects 100% to Ring 3 without indexing the kernel call table, and if the trap frame or handler page is later unmapped or revoked, Ring 0 returns `KernelStatus.Revoked` and terminates the task cleanly without faulting in Ring 0.
- Before executing `sysretq`, Ring 0 checks that both `RCX` and user `RSP` are canonical 48-bit user-space addresses (`< 0x0000_8000_0000_0000`) and sanitizes `RFLAGS`, and `.Lsyscall_iret_return` clamps non-canonical `RCX` before `iretq`, preventing any Ring-0 `#GP` escalation.

### Verified Gate

Verified via `bash scripts/verify.sh` and `dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage4` on 4 `QEMU` KVM SMP vCPUs (`-smp 4`, `BOOTX64.EFI` = `178,176` bytes `<= 256 KiB`, `SUPERVISOR.EXE` = `8,192` bytes, `RINGBENCH.EXE` = `14,336` bytes, `PICOHOST.EXE` = `19,968` bytes, `GUESTELF.ELF` = `13,208` bytes, `GUESTPE.EXE` = `2,560` bytes, all 6 deterministic `W^X`, `2,385` metadata members 100% XML-documented across 8 assemblies, `13,928` Ring-0 exec lines / `2,501` XML doc lines, `0 ymm / 0 zmm / 0 xmm6..15` in `Basalt.Kernel.obj`, 13 host suites + 50,000-step fuzz):

- `stage4/pico_image_stage` stages `PICOHOST.EXE` (`19,968` bytes at `0x70_0000_0000`), `GUESTELF.ELF` (`13,208` bytes), and `GUESTPE.EXE` (`2,560` bytes) with `leaked=0`.
- `stage4/concurrent_elf_pe` executes 4 concurrent Pico-processes (2 unmodified `ELF64` guests at `0x400000` and 2 unmodified `PE32+` guests at `0x140000000`) across 4 SMP cores (`cpus=4`, `pico_tasks=4`, `elf_traps=14`, `pe_traps=8`, `kernel_escapes=0`, `ymm_tls_ok=1`, `digest_ok=1`, `leaked=0`, live `stage4/audit_live` `rwx=0`, `sup=0`, `delta=0`).
- `stage4/adversarial_containment` rejects 10 invalid `PicoTrapRegister` calls, reflects 16 raw guest syscalls without kernel escape, and safely contains non-canonical Pico `RSP`, non-canonical `iretq` `RSP`, non-canonical `RIP`, and post-revoke trap-frame access (`bad_reg_rejected=10`, `raw_syscalls_reflected=16`, `noncanon_rsp_pico_contained=1`, `noncanon_rsp_iret_safe=1`, `noncanon_rip_fault_contained=1`, `revoked_trapframe_safe=1`, `ring0_faults=0`, `leaked=0`).
- `stage4/bounce_latency` measures `1,000` Pico `syscall` reflection round-trips (`bounces=1000`, `avg_cycles=801` in KVM `QEMU`, bare-metal Stage 6 budget `<= 400` cycles, `leaked=0`, post-teardown `stage4/audit` `delta=0`, `24` `@EVENT` records, exit `33`).

## Stage 5: Mandatory `IOMMU` Default-Deny Jail and Ring-3 PCIe Driver Grants (Calls `12` to `14`, Verified)

### Deliverables

- Dual-target static ACPI `MCFG`, `DMAR` (`Intel VT-d`, explicit scopes + `INCLUDE_PCI_ALL` + `INTR_REMAP`), and `IVRS` (`AMD-Vi` `IVHD` `0x10`/`0x11`/`0x40`) parser (`src/Basalt.Kernel/Io/AcpiIommu.cs`) and PCIe ECAM scanner with 32/64-bit BAR sizing and 48-hop cycle-guarded MSI/MSI-X capability parser (`src/Basalt.Kernel/Io/PciConfig.cs`).
- Dual-target `Io/IommuDomainStore.cs` and Ring-0 `Arch/x86_64/IommuHardware.cs` implementing default-deny VT-d Root/Context/IRTA/Queued Invalidation and AMD-Vi Device Table initialization, 3/4-level SLPTs, `IRTE` `SVT=01b` + EIM `DST` interrupt remapping (`0x40..0x7F`), `0xE3` Fault ISR + scheduler-context fault drain, and capability calls `12` (`IommuBindVmo`), `13` (`MmioMapBar`), and `14` (`IrqBindEvent`), plus `IrqEvent` `WaitSetWait`, `DeviceCap`/`IrqEvent` linear `HandleTransfer`, and `KernelAudit` `IommuFrames` 1-to-1 frame uniqueness accounting.
- Ring-3 `G#` `NVMe` driver `SIP` (`user/Basalt.Sip.NvmeDriver/NvmeDriver.gs` -> `\EFI\BASALT\NVME.EXE`, `12,288` bytes `<= 64 KiB`, `Gsharp.NET.Sdk 0.6.85`, `gslint --strict`) driving Admin and I/O queues at non-identity 4 GiB and 8 GiB IOVAs with MSI-X `WaitSetWait` completions, derived-VMO DMA revocation, Mode 2 rogue DMA, and Mode 3 post-respawn readback.

### Security Invariants

- If neither `VT-d` (`DMAR`) nor `AMD-Vi` (`IVRS`) with DMA and interrupt remapping is active at boot, Ring 0 rejects `IommuBindVmo`, `MmioMapBar`, and `IrqBindEvent` with `KernelStatus.IommuRequired` (`-8`).
- Raw PCIe MSI-X Table and PBA pages are excluded from Ring-3 `MmioMapBar` (`UC+NX`) and mapped exclusively in Ring 0 so drivers can only trigger kernel-allocated `IRTE` vectors obtained via `IrqBindEvent`.
- On VMO revoke, device release, IOMMU fault, or driver crash, Ring 0 clears PCIe Bus Master Enable (`BME=0`), removes `IOMMU` context entries, and finishes a synchronous `IOTLB` invalidation **before** freeing any bound VMO physical pages, eliminating late-DMA use-after-free.

### Verified Gate

Verified via `bash scripts/verify.sh` and `dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage5` across two 4-vCPU `QEMU` KVM boots (`BOOTX64.EFI` = `224,768` bytes `<= 256 KiB`, `SUPERVISOR.EXE` = `8,704` bytes, `RINGBENCH.EXE` = `14,336` bytes, `PICOHOST.EXE` = `19,968` bytes, `NVME.EXE` = `12,288` bytes `<= 64 KiB`, `GUESTELF.ELF` = `13,208` bytes, `GUESTPE.EXE` = `2,560` bytes, all 7 deterministic `W^X`, `3,098` metadata members 100% XML-documented across 9 assemblies, `17,866` Ring-0 exec lines / `3,178` XML doc lines, `0 ymm / 0 zmm / 0 xmm6..15` in `Basalt.Kernel.obj`, 14 host suites + 50,000-step IOMMU-extended fuzz):

1. **Boot 1 (`stage5-noiommu`, `q35` + `nvme` without `intel-iommu`, `21` `@EVENT` records, exit `33`):** `iommu/init` reports `active=0`, `devices=4`, and Ring-3 `stage5/iommu_required_enforced` proves Calls `12`, `13`, and `14` all fail closed with `KernelStatus.IommuRequired` (`nvme_found=1`, `bind_rejected=1`, `bar_rejected=1`, `irq_rejected=1`, `leaked=0`, `delta=0`).
2. **Boot 2 (`stage5-vtd`, `q35,kernel-irqchip=split -device intel-iommu,intremap=on,caching-mode=on,eim=on -device nvme,drive=nvmedisk,serial=deadbeef`, `25` `@EVENT` records, exit `33`):**
   - `iommu/init` brings Intel VT-d DMA + Interrupt Remapping online (`active=1`, `kind=vtd`, `intremap=1`, `devices=4`, `iommu_frames=5`).
   - `stage5/nvme_sip_stage` stages and loads `NVME.EXE` (`12,288` bytes, `bdf=0x18`, `msix_vectors=65`, `leaked=0`).
   - `stage5/msix_bar_mediation` confirms BAR0 page 0 mapped `UC+NX`, MSI-X Table page unmapped in Ring 3, and Ring-3 write to MSI-X Table traps `#PF` (`bar0_mapped=1`, `msix_excluded=1`, `pf_vec=14`, `cr2=0x0000008002202000`, `leaked=0`).
   - `stage5/nvme_identify_rw_dma` + `stage5/audit_live` verifies Ring-3 `G#` `NvmeDriver.gs` Identify (`serial_ok=1` `"deadbeef"`, `ns_blocks=32768`), 8-sector Write and Readback DMA at 4 GiB/8 GiB IOVAs, remapped MSI-X `WaitSetWait` completions (`admin_irqs=4`, `io_irqs=2`), derived-VMO `CapRevoke` IOTLB unbind (`derived_revoke_ok=1`), live `KernelAudit` (`iommu=13`, `rwx=0`, `sup=0`, `handles=0`, `delta=0`), and `leaked=0`.
   - `stage5/rogue_dma_canary_respawn` triggers a real hardware VT-d `0xE3` DMA translation fault on an unbound physical canary page (`hw_faults=1`, `fault_kind=0x100`, `fault_iova=0x0000000000440000`), confirms 512/512 canary qwords untouched (`canary_intact=1`), terminates the rogue driver (`rogue_killed=1`), notifies `Supervisor.gs`, and respawns Mode 3 `NvmeDriver.gs` verifying all 8 persisted sectors intact (`respawn_ok=1`, `respawn_sectors=8`, `leaked=0`, final `stage5/audit` `iommu=5`, `delta=0`).

## Stage 6: Chaos Qualification, Adversarial Fuzzing, and Ring-0 ABI Freeze (Verified, Ring-0 ABI Frozen)

### Deliverables

- Host `.NET 11` verification harness (`dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage6`) driving all six release gates in headless 4-vCPU `QEMU` KVM pinned via `taskset` to the least-loaded single host L3 cache domain with Intel `VT-d` (`intremap=on,caching-mode=on,eim=on`) and `NVMe` (`cache=unsafe`), enforcing `p99 < prior p50` and `p100 < prior p50` across all 26 ABI metrics under KVM, plus `InvariantCodeAudit.CheckAbi03FifteenCallFreeze` enforcing the frozen 15-call ABI (`Calls 0..14`).
- Ring-0 Stage 6 hardening, fast-path dispatch, and inspector snapshot support (`Arch/x86_64/TrapFrame.cs`, `ChannelStore` 192-byte `FrozenTaskSnapshot` at `+0x400`, `SuppressGCTransition` zero-GC P/Invokes in `Basalt.ZeroCore`/`CpuNative`/`SipAbi`, deferred `XMM0..5` save and trimmed `.Lsyscall_fast_return` `sysretq` in `boot_trap.S` calling statically verified zero-XMM `BasaltSyscallFastDispatch` across `PicoTrap.TryReflectSyscallFast` and `Calls 2, 4, 5, 6, 8, 9, 11, 12` under inlined `IrqSpinLock` `TaskLock`/`VmoLock`, iterative non-recursive child-task teardown worklist, tickless `HLT` `RootBootHandoff`, inline `<= 8`-page VMOs, `FirstFreeSlot` `O(1)` capability insertion, hot-frame `PhysicalAllocator` rewind, `TrampolineOnlyPt` fast PML4 teardown, `IommuDomainStore.RevokeTaskDmaOnFreezeLocked`, selective VT-d device-context, page/domain IOTLB, and index IEC Queued Invalidations with warm leased SLPTs, cached ECAM/MSI-X state, `IommuHardware.ClearVtdFaultRecordsForBdfLocked`, fault-ISR flush-timeout permanent quarantine, `PageTables.MutationEpoch`, `TaskManager`/`ThreadManager`/`Scheduler`/`SyscallDispatcher` lock-rank, ABA, orphan-cascade, and AP-isolated benchmark scheduling, plus `Stage6Proof.cs` and host Suites 15 and 16).
- Standalone Ring-3 `G#` Stage 6 `SIPs`: `user/Basalt.Sip.AbiFuzzer/` (`ABIFUZZ.EXE` = `37,888` bytes, Modes 1 to 5 covering 10,000,000-call ABI fuzzing, Ring-0-correlated blocking `Call 9`/`Call 10` proofs, nested inbox cleanup, 3-page split-and-refill `Call 1`, 4-thread `FreezeOnFault` victim, cross-SIP `RingSignal` + `WaitSetWait` latency ping-pong, and 100-window `p50`/`p99`/`p100` hardware cycle profiling across all 26 ABI metrics), `user/Basalt.Sip.ChaosInspector/` (`CHAOS.EXE` = `9,216` bytes, Modes 1 to 2 covering 1,000x mid-DMA kill orchestration and `FreezeOnFault` inspector), `Supervisor.gs` (`SUPERVISOR.EXE` = `25,600` bytes, Role 1 1,000x restart loop, Role 2 `FreezeOnFault` forwarder, and autonomous `BasaltBootInfo` v1 boot self-check with acknowledged service-loop residency, NVMe lifecycle + 31-tombstone retention/reuse, and `ABIV1` launcher), and `NvmeDriver.gs` (`NVME.EXE` = `16,384` bytes, Mode 4 continuous 2-queue `IO_Q1` + `IO_Q2` DMA saturation and Mode 5 autonomous Ring-3 lease mode).

### Mandatory Ring-0 Freeze Qualification Gates

| Gate | Test Protocol | Pass Criteria |
|---|---|---|
| **1. Adversarial ABI Fuzzing** | 10,000,000 randomized invocations across Calls `0` to `14` (higher-half kernel addresses testing `SMAP`, stale generations, `W^X` mappings, overflowing byte lengths, unaligned IOVAs, non-canonical `PicoTrapRegister` addresses) | 0 Ring-0 panics, 100% deterministic `KernelStatus` errors or isolated task termination, `KernelAudit.VerifyAll()` clean |
| **2. Mid-DMA Chaos Kill Loop** | Force-kill `NvmeDriver.gs` 1,000 times during continuous multi-queue NVMe DMA transfers while `Supervisor.gs` restarts it every cycle | Synchronous `IOTLB` teardown causes 0 memory corruptions, 1,000/1,000 clean driver restarts, and `FreeFrames_After == FreeFrames_Before` to the exact page |
| **3. `FreezeOnFault` Inspector Gate** | Fault a multithreaded task carrying `TaskFlags.FreezeOnFault` across 4+ cores, inspect registers and VMOs from a Ring-3 inspector `SIP`, then terminate | All task threads halt synchronously, register snapshot matches faulting `RIP`, and 100% of frames reclaim upon termination |
| **4. Footprint, Reproducibility, and Latency Budgets** | Measure `/Brepro` `BOOTX64.EFI`, Ring-0 footprint telemetry, 100% XML doc coverage, cross-SIP ring ping-pong, Pico-process reflection latency, and 100-window `p50`/`p99`/`p100` hardware cycle latency across all 26 ABI metrics | Binary `<= 512 KiB`, Ring-0 strictly scoped to the 15 capability calls, 100% XML docs, `RingSignal` + `WaitSetWait` `<= 1,500` cycles, Pico `syscall` bounce `<= 400` cycles, and `p99 < prior p50` plus `p100 < prior p50` across all 26 ABI metrics under KVM |

| **5. Autonomous Ring-3 Boot Handoff and Driver Replacement Gate** | Boot root `SUPERVISOR.EXE` from `BasaltBootInfo` v1 with zero Ring-0 proof grants, load `NVME.EXE` purely from Ring 3, lease `DeviceCap` via `Call 2`, recycle IOVAs via `Call 12` `DmaNone`, and replace the NVMe driver twice after crashes | `2` consecutive post-crash replacements complete with live DMA and MSI-X IRQs, `2` `FaultTag`-matched fault records, `proof_grants=0`, and `0` leaked frames |
| **6. Immutable ABI V1 Compatibility and 5-Layer Oracle Gate** | Run immutable SHA-256-pinned `tests/AbiSnapshots/ABICLIENT_V1.EXE` (`\EFI\BASALT\ABIV1.EXE`) purely from Ring 3 alongside 100,000-step host differential model checking and VT-d completion fault injection | All `15` calls verified, `>= 12` exact status checks, `0` preserved-GPR/`YMM`/`R9`/`R10` leaks, `HardwareError` (`-12`) quarantine verified, and `0` leaked frames |

### Verified Gate

Verified via `bash scripts/verify.sh` across all 9 4-vCPU `QEMU` KVM boots (`BOOTX64.EFI` = `276,480` bytes `<= 512 KiB`, `SUPERVISOR.EXE` = `25,600` bytes, `RINGBENCH.EXE` = `10,752` bytes, `PICOHOST.EXE` = `17,408` bytes, `NVME.EXE` = `16,384` bytes, `ABIFUZZ.EXE` = `37,888` bytes, `CHAOS.EXE` = `9,216` bytes, immutable `ABICLIENT_V1.EXE` = `11,776` bytes pinned SHA-256 `c66e2759f1ae09d5`, `GUESTELF.ELF` = `13,208` bytes, `GUESTPE.EXE` = `2,560` bytes, all 10 built binaries deterministic `W^X`, `4,017` metadata members 100% XML-documented across 12 assemblies, `23,854` Ring-0 exec lines / `3,917` XML doc lines, `0 ymm / 0 zmm / 0 xmm6..15` globally and `67` zero-`xmm` fast-path symbols in `Basalt.Kernel.obj`, 16 host suites including 50,000-step fuzz + 100,000-step stateful differential ABI model checker + 16 MiB VT-d timeout quarantine + 31-level deep iterative task-chain teardown + 8-thread concurrent `ChannelStore` revoke-race stress + fault-ISR flush-timeout quarantine + 3-level stopping-supervisor close transfer, Option A mid-teardown lease reuse, and 32/32 capacity slot release before fault delivery + concurrent atomic fault-ring wrap verification, `30` Stage 6 `@EVENT` records and `22` boot-mode `@EVENT` records, exit `33`):

1. **Gate 1 (`stage6/adversarial_abi_fuzz`):** Executes `10,000,000` randomized Ring-3 invocations (`valid_id_calls=9961234`, `unknown_id_calls=38766`, `calls_covered=15`, `min_per_call=663652`, including Ring-0-correlated blocked waits `blocked_waits=12` covering `WaitAll` success, second-peer closure, and `Call 10` bootstrap cancellation, nested unread inbox cleanup, and 3-page split-and-refill `Call 1` spans), verifies `SipTortureSyscall6` preserved `RBX`/`RBP`/`RDI`/`RSI`/`R12..R15`/`YMM0..15` and zeroed `R9`/`R10` (`reg_leaks=0`, `out_zero_errors=0`), and drains all 32 uniquely tagged sacrificial child launches with zero retry slack (`child_launches=32`, `child_faults=32`, `unexpected_ok=0`, `ring0_panics=0`, `leaked=0`).
2. **Gate 2 (`stage6/mid_dma_chaos_1000` + `stage6/audit_live`):** Force-kills `NVME.EXE` Mode 4 `1,000` times mid-flight across 2 active NVMe I/O queues (`io_queues=2`) while `SUPERVISOR.EXE` respawns it every cycle (`kills=1000`, `restarts=1000`, `corruptions=0`, `canary_intact=1`, `readback_ok=1`, `frame_delta=0`, `leaked=0`, live `stage6/audit_live` `rwx=0`, `sup=0`, `handles=0`, `delta=0`).
3. **Gate 3 (`stage6/freeze_on_fault_inspector`):** Verifies pre-fault DMA binding (`dma_bound_pre=1`), faults a 4-thread `TaskFlags.FreezeOnFault` task across 4 cores, synchronously halts all 4 threads (`threads_halted=4`), revokes active DMA bindings (`dma_revoked=1`), forwards the 192-byte `FrozenTaskSnapshot` via `SUPERVISOR.EXE` to `CHAOS.EXE`, verifies exact faulting `RIP`, GPRs, and shared VMO bytes (`rip_match=1`, `gpr_match=1`, `vmo_match=1`), and reclaims 100% of frames upon `CapRevoke` (`leaked=0`).
4. **Gate 4 (`stage6/abi_freeze_latency` + `stage6/abi_call_profile` + `stage6/abi_call_profile_p99` + `stage6/abi_call_profile_p100`):** Confirms the frozen 15-call ABI (`abi_calls=15`), isolates Gate 4 benchmark threads onto dedicated AP cores (`CPU 1..3`), measures `20,000` cross-SIP `RingSignal` + `WaitSetWait` hops (`p50=623` / `p99=672` / `p100=673` cycles/hop `<= 1,500`), measures `1,000` Pico `syscall` reflection bounces (`p50=191` / `p99=202` / `p100=202` cycles/bounce `<= 400`), and profiles 100 timed windows of `p50`/`p99`/`p100` hardware cycles across all 26 ABI metrics with every window verified positive (`min > 0`) and every `p99` and `p100` beating the prior `p50` baseline under KVM (`RingSignal` `157`/`196`/`199`, `WaitSetWait` empty `197`/`212`/`212` and ready `173`/`175`/`175`, `ThreadYield` `200`/`211`/`218`, `PicoTrapRegister` `199`/`245`/`251`, `HandleTransfer` recv `218`/`224`/`227` and send `394`/`400`/`400`, `CapGrant` `281`/`386`/`417`, `ChannelCreate` `328`/`495`/`556`, `VmoMap` `635`/`798`/`845`, `VmoCreate` `641`/`866`/`906`, `MmioMapBar` `855`/`864`/`864`, `TaskCreate` `2,058`/`2,252`/`2,253`, `IommuUnbindVmo` IOTLB `26,482`/`26,927`/`27,336` and teardown `26,671`/`29,034`/`29,115`, `IommuBindVmo` init `27,783`/`29,997`/`31,320` and reuse `28,178`/`28,688`/`29,204`, `IrqBindEvent` `188,760`/`248,312`/`281,016`, `leaked=0`).
5. **Gate 5 (`stage6/autonomous_supervisor_lifecycle` + `boot/root_handoff`):** Boots root `SUPERVISOR.EXE` solely from `BasaltBootInfo` v1 with zero proof-side grants (`proof_grants=0`), proves Ring-3 `PE32+` child loading, `Call 10` atomic bootstrap channel + `FaultTag`, `Call 2` `DeviceCap` leases, selective `Call 12` `DmaNone` IOVA recycle (`iova_recycle_ok=1`), 2 consecutive post-crash NVMe driver replacements (`replacements=2`, `total_irqs=16`, `faults_matched=2`, `leaked=0`), and live 31-tombstone retention/exhaustion (`OutOfMemory` `-5`), first/repeat `CapRevoke` (`0` then `-2`), and slot reuse, plus `boot/root_handoff` (`child_ipc=1`, `vmo_reply=1`, `selective_vmo=1`, `images_verified=9`, `live_sup_audit=1` gated on blocked service wait, live ping/re-park, and acknowledged smoke exit).
6. **Gate 6 (`stage6/abi_binary_compat_v1` + `stage6/audit`):** Launches immutable SHA-256-pinned `ABIV1.EXE` purely from Ring 3 via `SUPERVISOR.EXE`, confirming all 15 syscalls (`calls_verified=15`, `status_checks=12`, `layout_ok=1`, `reg_leaks=0`, `leaked=0`), followed by post-teardown `KernelAudit.VerifyAll()` (`tasks=0`, `threads=0`, `vmos=0`, `iommu=5`, `rwx=0`, `sup=0`, `handles=0`, `delta=0`).

All six Stage 6 and 5-Layer Ring-0 ABI qualification gates, Wave 3A platform/runtime unlock (`WAVE3A.EXE` relocated launch, VMO-backed per-SIP heap/type runtime, PAT Write-Combining, GOP WC MMIO handoff, `64 MiB` VMOs, `256` handles/task, pure-C# `256 MiB` FAT32 ESP), Wave 3B Ring-3 services/storage/shell stack (`ServiceBus.gs`, multi-client `NVME.EXE` block service, crash-consistent `FS.EXE` `BasaltFS v1` with live NVMe crash recovery and persisted remount, structured `SHELL.EXE` `G#` capability pipelines), and Wave 3C Ring-3 Vulkan GPU capsule + `G#` desktop compositor (`GPUDRV.EXE` `"GPU.VK"` over `virtio-gpu-pci` VT-d DMA + MSI-X + GOP WC mirror/fallback, `COMP.EXE` `"UI.COMP"` double-buffered `640x480` Z-order compositor with transparent GPU crash/respawn recovery, `boot/root_handoff` fields `images_verified=14`, `gpu_vk=1`, `vk_comp=1`, `frame_hash=0x237AEEA4B83F9673` verified against independent C# `Wave3CFrameOracle`, `19` assemblies / `5,721` XML-documented members, `15` built binaries + pinned `ABICLIENT_V1.EXE`) pass. The 15-call Ring-0 kernel ABI (`Calls 0..14`) remains frozen V1 for Wave 3D foreign Library-OS bring-up.
