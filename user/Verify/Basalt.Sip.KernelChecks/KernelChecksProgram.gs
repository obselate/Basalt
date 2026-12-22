package Basalt.Sip.KernelChecks

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Root Ring-3 G# kernel verification SIP (KERNCHK.EXE) executing profile-selected hardware and ABI checks outside Ring 0.
public shared class KernelChecksProgram {
    /// Profile identifier running early-boot handoff and audit verification only.
    public const ProfileEarlyBoot uint32 = 1U

    /// Profile identifier running virtual memory, capability grant/revoke, and PML4[0] isolation checks.
    public const ProfileMemoryCaps uint32 = 2U

    /// Profile identifier running tickless policy, 16-thread AVX2 preemption, and IPI TLB shootdown checks.
    public const ProfileSmpPreempt uint32 = 3U

    /// Profile identifier running SIP PE load, vector/TLS, WaitSet, teardown race, 10M RingBench, and kill/respawn checks.
    public const ProfileIpcSupervisor uint32 = 4U

    /// Profile identifier running concurrent ELF64/PE32+ Pico-process isolation, adversarial containment, and bounce latency checks.
    public const ProfilePicoIsolation uint32 = 5U

    /// Profile identifier running fail-closed IOMMU, MSI-X BAR mediation, NVMe DMA, and rogue DMA canary respawn checks.
    public const ProfileIommuDma uint32 = 6U

    /// Profile identifier running 10M ABI fuzzing, 1,000x mid-DMA kills, FreezeOnFault inspector, latency profiling, and V1 compat checks.
    public const ProfileAbiChaos uint32 = 7U

    /// Profile identifier running hierarchical subtree resource quota and adversarial cycle-accounted wakeup fairness checks.
    public const ProfileQuotaFairness uint32 = 8U

    /// Profile identifier running Phase A live Ring-0 adversarial trap, exception, SMP race, and direct-handoff isolation checks.
    public const ProfileAdversarialR0 uint32 = 9U

    /// Profile identifier running the unified Ring-0 and Pico load-tier performance benchmark suite (idle, light, heavy).
    public const ProfilePerfSuite uint32 = 12U

    /// Profile identifier running all verification suites sequentially in one boot.
    public const ProfileAllChecks uint32 = 99U

    /// Entry point invoked by SipStart with BasaltBootInfo v1 and root system control VMO virtual addresses.
    /// @param bootInfoVaddr Virtual base address of the read-only 16 KB BasaltBootInfo VMO.
    /// @param resultVaddr Virtual base address of the 4 KB root control and telemetry VMO.
    @UnmanagedCallersOnly(EntryPoint = "SipMain")
    public func Main(bootInfoVaddr uint64, resultVaddr uint64) void {
        if SipAbi.ReadU64(bootInfoVaddr + 0x00UL) != SipAbi.BootInfoMagic {
            return
        }
        let serviceEp = SipAbi.ReadU64(resultVaddr + 0x50UL)
        KernelTelemetryClient.Init(serviceEp, resultVaddr)

        let abiVersion = SipAbi.ReadU32(bootInfoVaddr + 0x08UL)
        let headerBytes = SipAbi.ReadU32(bootInfoVaddr + 0x0CUL)
        let profile = SipAbi.ReadU32(bootInfoVaddr + 0x38UL)
        let seed = SipAbi.ReadU64(bootInfoVaddr + 0x48UL)
        if abiVersion != 1U || headerBytes != 128U || serviceEp == 0UL {
            KernelTelemetryClient.WriteLine("[FAIL] KERNCHK invalid BasaltBootInfo v1 header")
            KernelTelemetryClient.RequestHalt(1UL)
            return
        }

        let stageName = ResolveStageName(profile)
        if profile != ProfileEarlyBoot {
            PrewarmScratchPageTables()
        }
        if !KernelTelemetryClient.CaptureBaseline(stageName) {
            KernelTelemetryClient.WriteLine("[FAIL] KERNCHK baseline audit failed")
            KernelTelemetryClient.RequestHalt(1UL)
            return
        }

        var passed = false
        let isArm64 = CheckPayloadBindings.GetTargetArchId() == 0xAA64UL
        if profile == ProfileEarlyBoot {
            passed = true
        } else if profile == ProfileMemoryCaps {
            passed = VirtualMemoryCapabilityCheck.Run(seed)
        } else if profile == ProfileSmpPreempt {
            passed = MulticorePreemptionTlbCheck.Run(bootInfoVaddr)
        } else if profile == ProfileIpcSupervisor {
            passed = IpcWaitSetSupervisorCheck.Run(bootInfoVaddr)
        } else if profile == ProfilePicoIsolation {
            passed = RunPicoSuite(bootInfoVaddr, isArm64)
        } else if profile == ProfileIommuDma {
            passed = IommuDmaIsolationCheck.Run(bootInfoVaddr, seed)
        } else if profile == ProfileAbiChaos {
            passed = RunAbiChaosSuite(bootInfoVaddr, seed, isArm64)
        } else if profile == ProfileQuotaFairness {
            passed = QuotaAndFairnessCheck.Run(bootInfoVaddr)
        } else if profile == ProfileAdversarialR0 {
            passed = Ring0AdversarialCheck.Run(bootInfoVaddr, seed)
        } else if profile == ProfilePerfSuite {
            passed = LoadTierPerfBenchmark.Run(bootInfoVaddr)
        } else if profile == ProfileAllChecks {
            passed = VirtualMemoryCapabilityCheck.Run(seed) && MulticorePreemptionTlbCheck.Run(bootInfoVaddr) &&
                IpcWaitSetSupervisorCheck.Run(bootInfoVaddr) &&
                RunPicoSuite(bootInfoVaddr, isArm64) &&
                IommuDmaIsolationCheck.Run(bootInfoVaddr, seed) &&
                RunAbiChaosSuite(bootInfoVaddr, seed, isArm64) &&
                QuotaAndFairnessCheck.Run(bootInfoVaddr) && Ring0AdversarialCheck.Run(bootInfoVaddr, seed)
        } else {
            KernelTelemetryClient.FailAndHalt("kernel_checks", "dispatch", uint64(profile))
            return
        }

        if passed {
            KernelTelemetryClient.RequestHalt(0UL)
        } else {
            KernelTelemetryClient.RequestHalt(1UL)
        }
    }

    /// Executes the target architecture Pico-process isolation check suite.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @param isArm64 True when executing on ARM64 hardware.
    /// @returns True when the Pico-process isolation suite passed with zero leaks.
    private func RunPicoSuite(bootInfoVaddr uint64, isArm64 bool) bool -> if isArm64 {
        Arm64PicoAndAbiCheck.RunPicoIsolation(bootInfoVaddr)
    } else {
        PicoProcessContainmentCheck.Run(bootInfoVaddr)
    }

    /// Executes the target architecture ABI chaos and compatibility check suite.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @param seed Deterministic 64-bit run seed.
    /// @param isArm64 True when executing on ARM64 hardware.
    /// @returns True when the ABI chaos suite passed with zero leaks.
    private func RunAbiChaosSuite(bootInfoVaddr uint64, seed uint64, isArm64 bool) bool -> if isArm64 {
        Arm64PicoAndAbiCheck.RunAbiChaos(bootInfoVaddr, seed)
    } else {
        AbiFuzzChaosCheck.RunAll(bootInfoVaddr, seed)
    }

    /// Resolves the structured telemetry stage identifier corresponding to <paramref name="profile"/>.
    /// @param profile Numeric boot profile selector from BasaltBootInfoHeader.
    /// @returns Structured telemetry stage identifier string.
    private func ResolveStageName(profile uint32) string {
        if profile == ProfileEarlyBoot {
            return "early_boot"
        }
        if profile == ProfileMemoryCaps {
            return "memory_caps"
        }
        if profile == ProfileSmpPreempt {
            return "smp_preempt"
        }
        if profile == ProfileIpcSupervisor {
            return "ipc_supervisor"
        }
        if profile == ProfilePicoIsolation {
            return "pico_isolation"
        }
        if profile == ProfileIommuDma {
            return "iommu_dma"
        }
        if profile == ProfileAbiChaos {
            return "abi_chaos"
        }
        if profile == ProfileQuotaFairness {
            return "quota_fairness"
        }
        if profile == ProfileAdversarialR0 {
            return "adversarial_r0"
        }
        if profile == ProfilePerfSuite {
            return "perf_r0"
        }
        return "all_checks"
    }

    /// Pre-allocates intermediate user page-table frames for all fixed Ring-3 scratch windows before baseline audit capture.
    private func PrewarmScratchPageTables() void {
        var vmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L {
            return
        }
        TouchScratchWindow(vmo, 0x0000008000200000UL)
        TouchScratchWindow(vmo, 0x0000008000400000UL)
        TouchScratchWindow(vmo, 0x0000008000600000UL)
        TouchScratchWindow(vmo, 0x0000008001000000UL)
        TouchScratchWindow(vmo, 0x0000008002000000UL)
        TouchScratchWindow(vmo, 0x0000008003000000UL)
        TouchScratchWindow(vmo, 0x0000008004000000UL)
        TouchScratchWindow(vmo, 0x0000008005000000UL)
        TouchScratchWindow(vmo, 0x0000008006000000UL)
        TouchScratchWindow(vmo, 0x0000008006200000UL)
        TouchScratchWindow(vmo, 0x0000008007000000UL)
        TouchScratchWindow(vmo, 0x0000008007200000UL)
        TouchScratchWindow(vmo, 0x0000008010000000UL)
        TouchScratchWindow(vmo, 0x0000008010200000UL)
        TouchScratchWindow(vmo, 0x0000008012000000UL)
        TouchScratchWindow(vmo, 0x0000008012200000UL)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
    }

    /// Maps and unmaps one 4 KB page at <paramref name="vaddr"/> to materialize its 2 MB page-table frame.
    /// @param vmo Temporary 4 KB VMO handle.
    /// @param vaddr 2 MB-aligned Ring-3 virtual base address.
    private func TouchScratchWindow(vmo uint64, vaddr uint64) void {
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, vmo, vaddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L {
            let _ = SipAbi.VmoUnmap(0UL, vmo, vaddr, 0UL, 4096UL)
        }
    }
}
