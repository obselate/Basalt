# Basalt

Basalt is a capability-based hybrid microkernel operating system built in .NET 11 NativeAOT (`C# 15` in Ring 0, `G#` in Ring 3) with Vulkan as its sole graphics and compute ABI. Every hardware driver, filesystem, compositor, and foreign OS personality executes in Ring 3 over zero-copy shared-memory rings and hardware IOMMU isolation.

## Current Verified Status

- **Stage 1 (Verified):** Direct 64-bit UEFI `PE32+` boot (`BOOTX64.EFI`), mandatory `2020+ x86_64` `CPUID` floor, ACPI 2.0+ `RSDP`, `ExitBootServices`, 4-level `W^X` `PML4` with higher-half direct map (`0xFFFF_8000_0000_0000+`), permanent higher-half Ring-0 transition (`RIP`, `RSP`, `GDTR`, `IDTR`, and `GS_BASE` rebased via PE32+ `DIR64` fixups with `PML4[0]` cleared), remapped and masked 8259 PIC (`0x20..0x2F`), per-CPU `CpuLocal` + `SWAPGS` + per-core `GDT`/`TSS` (`IST1`/`IST2`), and live `#PF`/`#GP` recovery.
- **Stage 2 (Verified):** Physical `4 KiB`, contiguous multi-page, and `2 MiB` zero-on-allocate frame allocator with roving `tzcnt` cursor, isolated Ring-3 `CR3` tasks across `PML4[0..255]` above the `64 KiB` null guard, 64-bit generational capability handles, sealed syscall trampoline, `VmoCreate`/`VmoMap`/`VmoGrant`/`VmoRevoke`, `KillAndNotify` and `TaskFlags.FreezeOnFault`, and exact zero-leak reclamation.
- **Stage 3 Step 0 Pre-SMP Foundation (Verified):** Higher-half Ring-0 residency opening `0x10000..0x0000_7FFF_FFFF_FFFF` (`PML4[0..255]`) to Ring 3, per-CPU `CpuLocal` + `SWAPGS` + per-core `GDT`/`TSS`/stacks, preemptive `ThreadControlBlock` with `RFLAGS = 0x202` (`IF=1`), `XSAVEOPT`/`XRSTOR` SIMD preservation, and guard-paged `16 KiB` stack VMOs, multi-section `PE32+` `W^X` VMO loader (`PeImageLoader`) verified live at `0x0000_0001_4000_0000` with null-guard and stack-guard `#PF` traps, plus ranked IRQ-safe ticket spinlocks and per-task `ActiveCpuMask` TLB shootdown hooks.
- **Stage 3A Multicore SMP and Tickless Preemptive Scheduler (Verified):** Static ACPI `MADT`/`FADT` parser, Local `x2APIC` (with MMIO `xAPIC` fallback), `TSC-Deadline` and ACPI PM Timer calibrated one-shot APIC timer, 4-core `INIT-SIPI-SIPI` Application Processor bring-up (`-smp 4`, `cpu_frames=80`), synchronous cross-core IPI TLB shootdowns (`MEM-05`, 3 remote AP acks + immediate post-revoke remote `#PF`), `SCHED-01` tickless one-shot deadline scheduling (`boot/tickless_idle` = `0` timer IRQs across 4 cores, `stage3a/tickless_policy` idle = `0`, sole-thread = `0`, explicit one-shot = `1`), and 16-thread 4-core AVX2 preemption stress (`ymm_corrupt=0`, `leaked=0`, `delta=0`).
- **Stage 3B IPC Rings, Wait Sets, and Ring-3 `G#` `SIPs` (Verified):** Capability calls `3` (`CapRevoke`), `4` (`ChannelCreate`), `5` (`RingSignal`), `6` (`HandleTransfer` atomic linear move), `7` (`ThreadSpawn`), `8` (`ThreadYield` and explicit exit), `9` (`WaitSetWait` `WaitAny`/`WaitAll`, `MEM-03` `SMAP`-clean, tickless one-shot timeouts), and `10` (`TaskCreate`), plus standalone Ring-3 `G#` NativeAOT `SIPs` compiled with `Gsharp.NET.Sdk 0.6.85`, `gslint --strict`, `ilc 11.0.0`, and `lld-link /Brepro /WX` (`SUPERVISOR.EXE` = `8,192` bytes, `RINGBENCH.EXE` = `14,336` bytes), proving `10,000,000` zero-copy ring messages across 16 concurrent Ring-3 `G#` threads on 4 cores under `1 kHz` preemption (`status_errors=0`, `lost_wakeups=0`, `checksum_ok=1`, `leaked=0`), 64 linear handle moves + real 5 ms Ring-3 blocking wait, 4-thread `YMM0..15` + `FS`/`GS` TLS preservation, 4-round multicore teardown race + 80-thread `CapRevoke` reaping, and 4-round forced worker `#PF` kill with `FaultRecord` delivery to `Supervisor.gs` and Ring-3 respawn (`fault_vec=14`, `crashes=4`, `respawned=4`, `leaked=0`, `delta=0`).
- **Pre-Stage-4 Adversarial Audit Hardening (Verified):** Scaled static `.bss` budgets (`32` tasks, `128` threads/handles/waiters/runqueue slots, `256` VMOs up to `16 MiB`, `64` channels / `128` endpoints), continuous `CR0.WP=1` across boot `DIR64` relocations (`~Cr0Wp` banned), high-BAR GOP mapping, UEFI `>= 2.70` enforcement, `[module: SkipLocalsInit]` + `XMM0..5` trap/syscall preservation + `Basalt.Kernel.obj` `0 ymm / 0 zmm / 0 xmm6..15` audit, per-core cache-line-padded runqueue locks, two-phase deadlock-free `TaskState.Stopping` teardown, shootdown-before-free (`K03`), `ObjectGeneration`/`TargetGeneration` ABA guards (`K08`), and 1-to-1 physical frame uniqueness + VMO-to-PTE leaf checks in `KernelAudit`.
- **Stage 4 Zero-Syscall Pico-Processes and User-Space Trap Reflection (Verified):** `TaskFlags.PicoProcess` on Call `10` (`TaskCreate`), Call `11` (`PicoTrapRegister`), dual-target `Tasks/PicoTrap.cs` (`160`-byte `PicoTrapFrame`, `SMAP`-clean `PhysToVirt` reflection with live `RX`/`RW` PTE re-verification and `ActiveFlag` re-entrancy guard), non-canonical `sysretq`/`iretq` clamping, Ring-3 `G#` `Basalt.Sip.PicoHost` (`PICOHOST.EXE` = `19,968` bytes at `0x70_0000_0000`, `YMM0..15`-preserving trap stub, `W^X` `ElfPeGuestLoader.gs`), and unmodified foreign guests (`GUESTELF.ELF` = `13,208` bytes static `ELF64` at `0x400000`, `GUESTPE.EXE` = `2,560` bytes `PE32+` at `0x140000000`), proving 4 concurrent Pico-processes across 4 SMP cores (`elf_traps=14`, `pe_traps=8`, `kernel_escapes=0`, `ymm_tls_ok=1`, `digest_ok=1`), adversarial containment (`bad_reg_rejected=10`, `raw_syscalls_reflected=16`, non-canonical `RSP`/`RIP` and revoked trap-frame containment, `ring0_faults=0`), and `1,000` bounce round-trips (`avg_cycles=801` in KVM `QEMU`, `leaked=0`, `delta=0`).
- **Verification Infrastructure (Verified):** Dual-target host test suite (13 suites including `AcpiMadt`, `TicklessPolicy`, `PeImageLoader`, `ChannelStore`, `PicoTrap`, 8-thread parallel spinlock/allocator/VMO/audit stress, Pre-Stage-4 hardening tests, and a 50,000-step seeded fuzzer in `tests/Basalt.Kernel.Tests`), universal warnings-as-errors (`Directory.Build.props`, `-warnaserror`, `clang -Werror`, `lld-link /WX`, `gslint --strict`), atomic double-entry RAM and `PML4` invariant auditor (`KernelAudit.VerifyAll`), runtime `\EFI\BASALT\BOOT.CFG` and UEFI `LoadOptions` mode control (`--seed 0` rejected), structured `@EVENT` serial telemetry (duplicate key/event rejected), reproducible `/Brepro` and `--build-id=none` SHA-256 gate across all 6 binaries (`BOOTX64.EFI` = `178,176` bytes, `SUPERVISOR.EXE` = `8,192` bytes, `RINGBENCH.EXE` = `14,336` bytes, `PICOHOST.EXE` = `19,968` bytes, `GUESTELF.ELF` = `13,208` bytes, `GUESTPE.EXE` = `2,560` bytes), Ring-0 object vector audit, static `InvariantCodeAudit`, and 100% XML documentation coverage across all eight assemblies (`2,385` members).

## Prerequisites

- `.NET 11.0.100` SDK
- `clang`, `lld-link`, `ld.lld`, `mtools` (`mformat`, `mmd`, `mcopy`)
- `qemu-system-x86_64` and `OVMF` (`/usr/share/edk2/x64/OVMF_CODE.4m.fd`)

## Build and Verify

Run the full verification pipeline (docs lint, 13 host test suites and 50,000-step seeded fuzz, `/Brepro` and `--build-id=none` determinism checks across all 6 binaries `BOOTX64.EFI`, `SUPERVISOR.EXE`, `RINGBENCH.EXE`, `PICOHOST.EXE`, `GUESTELF.ELF`, and `GUESTPE.EXE`, `Basalt.Kernel.obj` vector audit, 100% XML-doc coverage audit across 8 assemblies, `PE32+`/`ELF64` `W^X` and engineering invariant audits including `gslint --strict`, plus 4-vCPU `QEMU` `stage1`, `stage2`, `stage3a`, `stage3b`, `stage4`, and `boot` runs using one identical `BOOTX64.EFI`):

```sh
bash scripts/verify.sh
```

Or run targeted modes or custom seeds with the modular `.NET 11` verifier:

```sh
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- all
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage1
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage2 --seed 0x123456789ABCDEF0
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage3a
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage3b
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage4
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- boot
dotnet run --project tests/Basalt.Kernel.Tests/Basalt.Kernel.Tests.csproj -c Release
```

## Links

- [Agent Directory](AGENTS.md)
- [Engineering Invariants (MUST and NEVER)](docs/engineering-invariants.md)
- [Architecture Specification](docs/architecture.md)
- [Six-Stage Kernel Proof Specifications](docs/kernel-proof-specifications.md)
