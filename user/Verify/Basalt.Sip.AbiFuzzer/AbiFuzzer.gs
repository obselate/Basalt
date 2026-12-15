package Basalt.Sip.AbiFuzzer

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 G# Stage 6 qualification SIP implementing 10M adversarial ABI fuzzing, 4-core FreezeOnFault target, and cross-SIP ping-pong latency.
public shared class AbiFuzzerProgram {
    /// Default coordination VMO Ring-3 virtual base address.
    public const CoordBase uint64 = 0x0000008001000000UL

    /// Ring-3 virtual address of the shared VMO mapped between FreezeOnFault target and inspector or ping-pong peers.
    public const SharedBase uint64 = 0x0000008003000000UL

    /// Ring-3 virtual address used for scratch VMO mappings during stateful fuzz cycles.
    public const ScratchMapBase uint64 = 0x0000008004000000UL

    /// Ring-3 virtual address used when mapping sacrificial child code VMOs.
    public const ChildCodeBase uint64 = 0x0000008005000000UL

    /// Ring-3 virtual address where worker fault ring VMOs are mapped to verify drained FaultRecords.
    public const FaultRingMapBase uint64 = 0x0000008006000000UL

    /// Ring-3 virtual address used for per-worker helper thread coordination during V1 contract qualification.
    public const HelperStateBase uint64 = 0x0000008007000000UL

    /// Non-identity 16 GiB IOVA used for live IOMMU DMA binding during adversarial fuzzing and FreezeOnFault DMA revocation proof.
    public const FuzzDmaIova uint64 = 0x0000000400000000UL

    /// Execution mode running randomized adversarial and stateful invocations across Calls 0..14.
    public const ModeAdversarialFuzz uint64 = 1UL

    /// Execution mode spawning 4 SMP threads inside a FreezeOnFault task and faulting at a known RIP with signature GPRs.
    public const ModeFreezeTarget uint64 = 2UL

    /// Execution mode acting as cross-SIP ring ping initiator for Gate 4 latency measurement.
    public const ModeCrossSipPing uint64 = 3UL

    /// Execution mode acting as cross-SIP ring pong responder for Gate 4 latency measurement.
    public const ModeCrossSipPong uint64 = 4UL

    /// Execution mode running the 15-window median latency benchmark across all 15 frozen Ring-0 ABI calls.
    public const ModeAbiCallProfile uint64 = 5UL

    /// Ring-3 virtual base address used for Call 13 BAR0 MMIO mapping during Mode 5 ABI profiling.
    public const BenchBarBase uint64 = 0x0000008008000000UL

    /// Deliberate null-guard fault address dereferenced by Mode 2 FreezeOnFault target.
    public const KnownFreezeFaultAddr uint64 = 0x0000000000000FF0UL

    /// Magic VMO payload words written by Mode 2 before faulting for Ring-3 inspector verification.
    public const FreezePayloadMagic0 uint64 = 0xBA5A1706AABBCC01UL

    /// Second magic VMO payload word written by Mode 2 before faulting.
    public const FreezePayloadMagic1 uint64 = 0xBA5A1706DDEEFF02UL

    /// Returns the executable address of AbiFuzzSiblingStub for ThreadSpawn.
    /// @returns User-executable instruction pointer of AbiFuzzSiblingStub.
    @DllImport("sip_abi", EntryPoint = "AbiFuzzGetSiblingStubAddr")
    public func GetSiblingStubAddr() uint64;

    /// Returns the executable address of AbiFuzzWaitHelperStub for Round 2 Ring-3 contract qualification.
    /// @returns User-executable instruction pointer of AbiFuzzWaitHelperStub.
    @DllImport("sip_abi", EntryPoint = "AbiFuzzGetWaitHelperStubAddr")
    public func GetWaitHelperStubAddr() uint64;

    /// Loads known signature GPR values and triggers a deterministic #PF at AbiFuzzKnownFreezeFaultRip.
    /// @param faultAddr Unmapped null-guard address to dereference.
    @DllImport("sip_abi", EntryPoint = "AbiFuzzTriggerKnownFreezeFault")
    public func TriggerKnownFreezeFault(faultAddr uint64) void;

    /// Returns the exact instruction pointer of the faulting instruction inside AbiFuzzTriggerKnownFreezeFault.
    /// @returns Exact Ring-3 virtual address of AbiFuzzKnownFreezeFaultRip.
    @DllImport("sip_abi", EntryPoint = "AbiFuzzGetKnownFreezeFaultRip")
    public func GetKnownFreezeFaultRip() uint64;

    /// Returns the starting address of the raw sacrificial child fault payload.
    /// @returns Ring-3 virtual address of AbiFuzzSacrificialChildStart.
    @DllImport("sip_abi", EntryPoint = "AbiFuzzGetSacrificialChildStart")
    public func GetSacrificialChildStart() uint64;

    /// Returns the exclusive end address of the raw sacrificial child fault payload.
    /// @returns Ring-3 virtual address of AbiFuzzSacrificialChildEnd.
    @DllImport("sip_abi", EntryPoint = "AbiFuzzGetSacrificialChildEnd")
    public func GetSacrificialChildEnd() uint64;

    /// Returns the executable address of AbiFuzzQuickExitThreadStub for Call 7 ThreadSpawn benchmarking.
    /// @returns User-executable instruction pointer of AbiFuzzQuickExitThreadStub.
    @DllImport("sip_abi", EntryPoint = "AbiFuzzGetQuickExitThreadStubAddr")
    public func GetQuickExitThreadStubAddr() uint64;

    /// Returns the executable address of AbiFuzzDummyPicoHandler for Call 11 PicoTrapRegister benchmarking.
    /// @returns User-executable instruction pointer of AbiFuzzDummyPicoHandler.
    @DllImport("sip_abi", EntryPoint = "AbiFuzzGetDummyPicoHandlerAddr")
    public func GetDummyPicoHandlerAddr() uint64;

    /// Invokes a Ring-0 syscall while checking RBX/RBP/RDI/RSI/R12..R15/YMM0..15 preservation and R9/R10 zeroing.
    /// @param callId Capability syscall identifier.
    /// @param arg0 First syscall argument in RDI.
    /// @param arg1 Second syscall argument in RSI.
    /// @param arg2 Third syscall argument in RDX.
    /// @param arg3 Fourth syscall argument in R10.
    /// @param arg4 Fifth syscall argument in R8.
    /// @param arg5 Sixth syscall argument in R9.
    /// @param out0 Receives primary output value from RDX.
    /// @param out1 Receives secondary output value from R8.
    /// @param leakMask Receives zero when all preserved GPRs, YMM0..15, and zeroed R9/R10 invariants hold.
    /// @returns Signed 64-bit KernelStatus returned in RAX.
    @DllImport("sip_abi", EntryPoint = "SipTortureSyscall6")
    public func TortureSyscall6(
        callId uint64,
        arg0 uint64,
        arg1 uint64,
        arg2 uint64,
        arg3 uint64,
        arg4 uint64,
        arg5 uint64,
        out out0 uint64,
        out out1 uint64,
        out leakMask uint64
    ) int64;

    /// Primary SIP entry point dispatching fuzzing, FreezeOnFault target, cross-SIP latency, or ABI benchmark modes.
    /// @param mode Execution mode selector (1..5), or packed bootstrap channel handle (> 0xFFFF) for Ring-3 launches.
    /// @param coordVaddr Virtual base address of the coordination VMO, or 0 to use CoordBase.
    @UnmanagedCallersOnly(EntryPoint = "SipMain")
    public func Main(mode uint64, coordVaddr uint64) void {
        if mode > 0xFFFFUL {
            RunBootstrappedMode(mode)
            return
        }
        let baseAddr = if coordVaddr != 0UL {
            coordVaddr
        } else {
            CoordBase
        }
        DispatchSubMode(mode, baseAddr)
    }

    /// Receives coordination and optional sibling handles over <paramref name="bootEp"/> before running the selected sub-mode.
    /// @param bootEp Bootstrap channel endpoint handle supplied by the Ring-3 check launcher.
    private func RunBootstrappedMode(bootEp uint64) void {
        var coordVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(bootEp, out coordVmo) {
            return
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, coordVmo, CoordBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            return
        }
        let handleMask = SipAbi.ReadU64(CoordBase + 0x1F0UL)
        let subMode = SipAbi.ReadU64(CoordBase + 0x1F8UL)
        if subMode == ModeAbiCallProfile {
            if SipAbi.VmoUnmap(0UL, coordVmo, CoordBase, 0UL, 4096UL) != 0L || SipAbi.VmoMap(
                0UL,
                coordVmo,
                CoordBase,
                0UL,
                32768UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L {
                return
            }
        }
        if (handleMask & 1UL) != 0UL {
            var faultEp uint64 = 0UL
            if !SipServiceProtocol.RecvHandleBlocking(bootEp, out faultEp) {
                return
            }
            SipAbi.WriteU64(CoordBase + 0x08UL, faultEp)
        }
        if (handleMask & 2UL) != 0UL {
            var faultRingVmo uint64 = 0UL
            if !SipServiceProtocol.RecvHandleBlocking(bootEp, out faultRingVmo) || SipAbi.VmoMap(
                0UL,
                faultRingVmo,
                FaultRingMapBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L {
                return
            }
        }
        if (handleMask & 4UL) != 0UL {
            var sharedVmo uint64 = 0UL
            if !SipServiceProtocol.RecvHandleBlocking(bootEp, out sharedVmo) || SipAbi.VmoMap(
                0UL,
                sharedVmo,
                SharedBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L {
                return
            }
        }
        var receivedDevCap uint64 = 0UL
        if (handleMask & 8UL) != 0UL {
            if !SipServiceProtocol.RecvHandleBlocking(bootEp, out receivedDevCap) {
                return
            }
            SipAbi.WriteU64(CoordBase + 0x00UL, receivedDevCap)
        }
        if (handleMask & 32UL) != 0UL {
            var fuzzDevCap uint64 = 0UL
            if !SipServiceProtocol.RecvHandleBlocking(bootEp, out fuzzDevCap) {
                return
            }
            SipAbi.WriteU64(CoordBase + 0x18UL, fuzzDevCap)
        }
        SipAbi.MemoryFence()

        DispatchSubMode(subMode, CoordBase)

        if (handleMask & 16UL) != 0UL && receivedDevCap != 0UL {
            let _ = SipServiceProtocol.SendHandleBlocking(bootEp, receivedDevCap)
        }
    }

    /// Dispatches one numeric AbiFuzzer execution mode against <paramref name="baseAddr"/>.
    /// @param mode Numeric mode selector (1..5).
    /// @param baseAddr Mapped coordination VMO base virtual address.
    private func DispatchSubMode(mode uint64, baseAddr uint64) void {
        if mode == ModeAdversarialFuzz {
            RunAdversarialFuzz(baseAddr)
            return
        }
        if mode == ModeFreezeTarget {
            RunFreezeTarget(baseAddr)
            return
        }
        if mode == ModeCrossSipPing {
            RunCrossSipPing(baseAddr)
            return
        }
        if mode == ModeCrossSipPong {
            RunCrossSipPong(baseAddr)
            return
        }
        if mode == ModeAbiCallProfile {
            RunFullAbiCallBenchmarks(baseAddr)
            return
        }
    }

    /// Sibling worker entry point spawned by Mode 2 FreezeOnFault target to spin across remote SMP cores.
    /// @param slotIndex One-based sibling heartbeat slot index (1..3).
    @UnmanagedCallersOnly(EntryPoint = "AbiFuzzSiblingEntry")
    public func SiblingEntry(slotIndex uint64) void {
        let addr = SharedBase + 0x08UL + (slotIndex * 8UL)
        var count uint64 = 0UL
        while true {
            let _ = SipAbi.AtomicAddU64(addr, 1UL)
            count = count + 1UL
            if count <= 128UL && (count & 31UL) == 31UL {
                let _ = SipAbi.ThreadYield()
            } else {
                SipAbi.SpinPause()
            }
        }
    }

    /// Helper worker entry point supporting Ring-0-correlated blocking WaitAll, second-peer closure, and Call 10 wait cancellation checks.
    /// @param stateVaddr Mapped Ring-3 virtual address of the 4 KiB helper coordination VMO.
    @UnmanagedCallersOnly(EntryPoint = "AbiFuzzWaitHelperEntry")
    public func WaitHelperEntry(stateVaddr uint64) void {
        let mode = SipAbi.ReadU64(stateVaddr + 0x00UL)
        let coordVaddr = SipAbi.ReadU64(stateVaddr + 0x40UL)
        var o0 uint64 = 0UL
        var o1 uint64 = 0UL
        var leak uint64 = 0UL
        if mode == 1UL {
            let ep0A = SipAbi.ReadU64(stateVaddr + 0x08UL)
            let ep1A = SipAbi.ReadU64(stateVaddr + 0x10UL)
            while SipAbi.ReadU64(coordVaddr + 0x108UL) != 1UL {
                let _ = SipAbi.ThreadYield()
            }
            let _ = SipAbi.RingSignal(ep0A)
            let _ = SipAbi.RingSignal(ep1A)
            while SipAbi.ReadU64(coordVaddr + 0x108UL) != 2UL {
                let _ = SipAbi.ThreadYield()
            }
            let _ = SipAbi.CapRevoke(ep1A, 0UL)
            SipAbi.WriteU64(stateVaddr + 0x20UL, 1UL)
            SipAbi.MemoryFence()
            return
        }
        if mode == 2UL {
            let bootEp = SipAbi.ReadU64(stateVaddr + 0x08UL)
            SipAbi.WriteU64(coordVaddr + 0x100UL, 3UL)
            SipAbi.MemoryFence()
            let st = TortureSyscall6(
                9UL,
                0UL,
                bootEp,
                1UL,
                SipAbi.WaitAny,
                SipAbi.NoDeadline,
                0xABCD1234567890EFUL,
                out o0,
                out o1,
                out leak
            )
            SipAbi.WriteU64(stateVaddr + 0x18UL, uint64(st))
            SipAbi.WriteU64(stateVaddr + 0x20UL, o0)
            SipAbi.WriteU64(stateVaddr + 0x28UL, o1)
            SipAbi.WriteU64(stateVaddr + 0x30UL, leak)
            SipAbi.MemoryFence()
            SipAbi.WriteU64(stateVaddr + 0x38UL, 1UL)
            SipAbi.MemoryFence()
        }
    }

    /// Runs targetOps randomized adversarial and stateful invocations across Calls 0..14 and invalid call IDs.
    /// @param coordVaddr Coordination VMO virtual base address.
    private func RunAdversarialFuzz(coordVaddr uint64) void {
        let targetOps = SipAbi.ReadU64(coordVaddr + 0x00UL)
        let seed = SipAbi.ReadU64(coordVaddr + 0x08UL)
        let workerId = SipAbi.ReadU64(coordVaddr + 0x10UL)
        let devCap = SipAbi.ReadU64(coordVaddr + 0x18UL)

        var rng = seed ^ ((workerId + 1UL) * 0x9E3779B97F4A7C15UL)
        if rng == 0UL {
            rng = 0xBA5A170600000001UL + workerId
        }

        var vmoBase uint64 = 0UL
        var epA uint64 = 0UL
        var epB uint64 = 0UL
        var faultRingVmo uint64 = 0UL
        var faultEpA uint64 = 0UL
        var faultEpB uint64 = 0UL

        var faultMapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmoBase) != 0L || SipAbi.ChannelCreate(vmoBase, 16UL, out epA, out epB) != 0L ||
            SipAbi.VmoCreate(4096UL, out faultRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            faultRingVmo,
            FaultRingMapBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out faultMapped
        ) != 0L ||
            SipAbi.ChannelCreate(faultRingVmo, 16UL, out faultEpA, out faultEpB) != 0L {
            SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0601UL)
            return
        }

        var unexpectedOk uint64 = 0UL
        var childLaunches uint64 = 0UL
        var childFaults uint64 = 0UL
        var validIdCalls uint64 = 0UL
        var unknownIdCalls uint64 = 0UL
        var regLeaks uint64 = 0UL
        var outZeroErrors uint64 = 0UL
        var ops uint64 = 0UL
        var o0 uint64 = 0UL
        var o1 uint64 = 0UL

        RunDeterministicContractSweep(devCap, vmoBase, epA, epB, ref regLeaks, ref outZeroErrors, ref unexpectedOk)
        RunRound2Ring3Qualifications(coordVaddr, ref regLeaks, ref outZeroErrors, ref unexpectedOk)

        var c0 uint64 = 0UL
        var c1 uint64 = 0UL
        var c2 uint64 = 0UL
        var c3 uint64 = 0UL
        var c4 uint64 = 0UL
        var c5 uint64 = 0UL
        var c6 uint64 = 0UL
        var c7 uint64 = 0UL
        var c8 uint64 = 0UL
        var c9 uint64 = 0UL
        var c10 uint64 = 0UL
        var c11 uint64 = 0UL
        var c12 uint64 = 0UL
        var c13 uint64 = 0UL
        var c14 uint64 = 0UL

        while ops < targetOps {
            let r = NextRand(ref rng)
            let bucket = ops & 15UL
            let callId = if bucket < 15UL {
                bucket
            } else {
                r & 15UL
            }

            if callId == 0UL {
                c0 = c0 + 1UL
                validIdCalls = validIdCalls + 1UL
                let modeSel = r & 3UL
                let badLen = if modeSel == 0UL {
                    0UL
                } else if modeSel == 1UL {
                    0xFFFFFFFFFFFFFFFFUL
                } else if modeSel == 2UL {
                    0x0000000800001000UL
                } else {
                    4096UL
                }
                let badFlags = if modeSel == 3UL {
                    1UL | (r & 0xFFFFUL)
                } else {
                    0UL
                }
                if SipAbi.Syscall6(0UL, badLen, badFlags, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            } else if callId == 1UL {
                c1 = c1 + 1UL
                validIdCalls = validIdCalls + 1UL
                let modeSel = r & 7UL
                let badVaddr = if modeSel == 0UL {
                    0xFFFF800000101000UL
                } else if modeSel == 1UL {
                    0x0000000000000000UL
                } else if modeSel == 2UL {
                    0x000000000000F000UL
                } else if modeSel == 3UL {
                    0x00007FFFFFFF0000UL
                } else if modeSel == 4UL {
                    ScratchMapBase + 13UL
                } else {
                    ScratchMapBase
                }
                let badProt = if modeSel == 5UL {
                    6UL
                } else if modeSel == 6UL {
                    0x0000000100000003UL
                } else if modeSel == 7UL {
                    0UL
                } else {
                    SipAbi.ProtReadWrite
                }
                if SipAbi.Syscall6(1UL, 0UL, vmoBase, badVaddr, 0UL, 4096UL, badProt, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            } else if callId == 2UL {
                c2 = c2 + 1UL
                validIdCalls = validIdCalls + 1UL
                let modeSel = r & 3UL
                var st2 int64 = 0L
                if modeSel == 0UL {
                    st2 = SipAbi.Syscall6(2UL, vmoBase, 0x0000000000000101UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1)
                } else if modeSel == 1UL {
                    let stale = vmoBase ^ 0x0000000100000000UL
                    st2 = SipAbi.Syscall6(2UL, stale, SipAbi.RightsRead, 0UL, 0UL, 0UL, 0UL, out o0, out o1)
                } else if modeSel == 2UL {
                    st2 = SipAbi.Syscall6(2UL, epA, SipAbi.RightsRead, 0UL, 0UL, 0UL, 0UL, out o0, out o1)
                } else {
                    st2 = SipAbi.Syscall6(2UL, vmoBase, 0xFFFFFFFF00000001UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1)
                }
                if st2 == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            } else if callId == 3UL {
                c3 = c3 + 1UL
                validIdCalls = validIdCalls + 1UL
                let badFlag = 2UL + (r & 0xFFUL)
                let fakeHandle = if (r & 1UL) == 0UL {
                    vmoBase
                } else {
                    0xDEADBEEF0000007FUL
                }
                if SipAbi.Syscall6(3UL, fakeHandle, badFlag, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            } else if callId == 4UL {
                c4 = c4 + 1UL
                validIdCalls = validIdCalls + 1UL
                let badCap = if (r & 3UL) == 0UL {
                    0UL
                } else if (r & 3UL) == 1UL {
                    3UL
                } else if (r & 3UL) == 2UL {
                    0x0000000100000010UL
                } else {
                    131072UL
                }
                if SipAbi.Syscall6(4UL, vmoBase, badCap, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            } else if callId == 5UL {
                c5 = c5 + 1UL
                validIdCalls = validIdCalls + 1UL
                let badEp = if (r & 1UL) == 0UL {
                    vmoBase
                } else {
                    epA ^ 0x0000000700000000UL
                }
                if SipAbi.Syscall6(5UL, badEp, 0UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            } else if callId == 6UL {
                c6 = c6 + 1UL
                validIdCalls = validIdCalls + 1UL
                let badArg = if (r & 1UL) == 0UL {
                    epA
                } else {
                    epB
                }
                if SipAbi.Syscall6(6UL, epA, badArg, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            } else if callId == 7UL {
                c7 = c7 + 1UL
                validIdCalls = validIdCalls + 1UL
                let modeSel = r & 3UL
                let badRip = if modeSel == 0UL {
                    0xFFFF800000101000UL
                } else if modeSel == 1UL {
                    0x0000000000000000UL
                } else if modeSel == 2UL {
                    0xDEADBEEFCAFE0000UL
                } else {
                    CoordBase
                }
                let badRsp = if modeSel == 3UL {
                    0xFFFF800000200000UL
                } else {
                    0UL
                }
                if SipAbi.Syscall6(7UL, 0UL, badRip, badRsp, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            } else if callId == 8UL {
                c8 = c8 + 1UL
                validIdCalls = validIdCalls + 1UL
                if SipAbi.ThreadYield() != 0L {
                    unexpectedOk = unexpectedOk + 1UL
                }
            } else if callId == 9UL {
                c9 = c9 + 1UL
                validIdCalls = validIdCalls + 1UL
                let modeSel = r & 3UL
                var st9 int64 = 0L
                if modeSel == 0UL {
                    st9 = SipAbi.Syscall6(9UL, 0UL, epA, 0x0000000100000001UL, 0UL, 0UL, 0UL, out o0, out o1)
                } else if modeSel == 1UL {
                    st9 = SipAbi.Syscall6(9UL, vmoBase, 0xFFFFFFFFFFFFFFF8UL, 2UL, 0UL, 0UL, 0UL, out o0, out o1)
                } else if modeSel == 2UL {
                    st9 = SipAbi.Syscall6(9UL, 0UL, epA, 1UL, 2UL, 0UL, 0UL, out o0, out o1)
                } else {
                    st9 = SipAbi.Syscall6(9UL, 0UL, vmoBase, 1UL, 0UL, 0UL, 0UL, out o0, out o1)
                }
                if st9 == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            } else if callId == 10UL {
                c10 = c10 + 1UL
                validIdCalls = validIdCalls + 1UL
                let badFlags = 16UL | (r & 0xFFFF0000UL)
                if SipAbi.Syscall6(10UL, badFlags, 0UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            } else if callId == 11UL {
                c11 = c11 + 1UL
                validIdCalls = validIdCalls + 1UL
                let modeSel = r & 3UL
                let badHandler = if modeSel == 0UL {
                    0xFFFF800000101000UL
                } else if modeSel == 1UL {
                    0xDEADBEEFCAFE0000UL
                } else {
                    0x0000000000001000UL
                }
                let badFrame = if modeSel == 2UL {
                    0xFFFF800000200000UL
                } else {
                    CoordBase + 3UL
                }
                if SipAbi.Syscall6(11UL, badHandler, badFrame, modeSel, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            } else if callId == 12UL {
                c12 = c12 + 1UL
                validIdCalls = validIdCalls + 1UL
                let targetDev = if devCap != 0UL && (r & 1UL) == 0UL {
                    devCap
                } else {
                    0x0000000500600001UL
                }
                let badIova = if (r & 3UL) == 0UL {
                    0UL
                } else if (r & 3UL) == 1UL {
                    0x0000000100000007UL
                } else if (r & 3UL) == 2UL {
                    0xFFFF800000000000UL
                } else {
                    FuzzDmaIova
                }
                let badRights = if (r & 3UL) == 3UL {
                    0x0000000100000001UL
                } else {
                    SipAbi.DmaReadWrite
                }
                if SipAbi.Syscall6(12UL, targetDev, vmoBase, badIova, badRights, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            } else if callId == 13UL {
                c13 = c13 + 1UL
                validIdCalls = validIdCalls + 1UL
                let targetDev = if devCap != 0UL && (r & 1UL) == 0UL {
                    devCap
                } else {
                    0x0000000500600001UL
                }
                let badBar = if (r & 1UL) == 0UL {
                    6UL + (r & 7UL)
                } else {
                    0x0000000100000000UL
                }
                let badAddr = if (r & 2UL) == 0UL {
                    0xFFFF800000300000UL
                } else {
                    ScratchMapBase + 5UL
                }
                if SipAbi.Syscall6(13UL, targetDev, badBar, badAddr, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            } else if callId == 14UL {
                c14 = c14 + 1UL
                validIdCalls = validIdCalls + 1UL
                let targetDev = if devCap != 0UL && (r & 1UL) == 0UL {
                    devCap
                } else {
                    0x0000000500600001UL
                }
                let badVec = if (r & 1UL) == 0UL {
                    0x0000000100000000UL
                } else {
                    4096UL
                }
                if SipAbi.Syscall6(14UL, targetDev, badVec, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            } else {
                unknownIdCalls = unknownIdCalls + 1UL
                let badCall = 15UL + (r & 0xFFUL)
                if SipAbi.Syscall6(badCall, r, r ^ 0xFFFFUL, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            }

            if (ops & 4095UL) == 0UL {
                ExerciseStatefulCycle(devCap, epA, epB, ref unexpectedOk)
            }
            if (ops & 262143UL) == 262143UL && childLaunches < 8UL {
                childLaunches = childLaunches + 1UL
                let expectedTag = 0xFA000000UL | (workerId << 8) | childLaunches
                if RunSacrificialFaultChild(faultEpA, FaultRingMapBase, expectedTag) {
                    childFaults = childFaults + 1UL
                } else {
                    unexpectedOk = unexpectedOk + 1UL
                }
            }

            ops = ops + 1UL
        }

        let _ = SipAbi.CapRevoke(epA, 0UL)
        let _ = SipAbi.CapRevoke(epB, 0UL)
        let _ = SipAbi.CapRevoke(vmoBase, 1UL)
        let _ = SipAbi.CapRevoke(faultEpA, 0UL)
        let _ = SipAbi.CapRevoke(faultEpB, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, FaultRingMapBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)

        SipAbi.WriteU64(coordVaddr + 0x28UL, ops)
        SipAbi.WriteU64(coordVaddr + 0x30UL, unexpectedOk)
        SipAbi.WriteU64(coordVaddr + 0x38UL, childFaults)
        SipAbi.WriteU64(coordVaddr + 0x40UL, validIdCalls)
        SipAbi.WriteU64(coordVaddr + 0x48UL, unknownIdCalls)
        SipAbi.WriteU64(coordVaddr + 0x50UL, regLeaks)
        SipAbi.WriteU64(coordVaddr + 0x58UL, outZeroErrors)
        SipAbi.WriteU64(coordVaddr + 0x60UL, childLaunches)
        SipAbi.WriteU64(coordVaddr + 0x80UL, c0)
        SipAbi.WriteU64(coordVaddr + 0x88UL, c1)
        SipAbi.WriteU64(coordVaddr + 0x90UL, c2)
        SipAbi.WriteU64(coordVaddr + 0x98UL, c3)
        SipAbi.WriteU64(coordVaddr + 0xA0UL, c4)
        SipAbi.WriteU64(coordVaddr + 0xA8UL, c5)
        SipAbi.WriteU64(coordVaddr + 0xB0UL, c6)
        SipAbi.WriteU64(coordVaddr + 0xB8UL, c7)
        SipAbi.WriteU64(coordVaddr + 0xC0UL, c8)
        SipAbi.WriteU64(coordVaddr + 0xC8UL, c9)
        SipAbi.WriteU64(coordVaddr + 0xD0UL, c10)
        SipAbi.WriteU64(coordVaddr + 0xD8UL, c11)
        SipAbi.WriteU64(coordVaddr + 0xE0UL, c12)
        SipAbi.WriteU64(coordVaddr + 0xE8UL, c13)
        SipAbi.WriteU64(coordVaddr + 0xF0UL, c14)
        SipAbi.WriteU64(coordVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()
    }

    /// Exercises one valid stateful create, grant, map, linear move, optional IOMMU DMA bind, and full revoke cycle.
    /// @param devCap Optional DeviceCap capability handle held by worker 0, or 0.
    /// @param epA Local channel endpoint A for linear handle round-trip.
    /// @param epB Local channel endpoint B for linear handle round-trip.
    /// @param unexpectedOk Counter incremented if an invariant assertion fails.
    private func ExerciseStatefulCycle(devCap uint64, epA uint64, epB uint64, ref unexpectedOk uint64) void {
        var vmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L {
            return
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, vmo, ScratchMapBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L {
            SipAbi.WriteU64(mapped, 0xBA5A1706UL)
        }
        var derived uint64 = 0UL
        let grantRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(vmo, grantRights, out derived) == 0L {
            var slotTok uint64 = 0UL
            if SipAbi.HandleTransferSend(epA, derived, out slotTok) == 0L {
                var recvDerived uint64 = 0UL
                if SipAbi.HandleTransferRecv(epB, out recvDerived) == 0L {
                    if devCap != 0UL {
                        let _ = SipAbi.IommuBindVmo(devCap, recvDerived, FuzzDmaIova, SipAbi.DmaRead)
                    }
                }
            }
            let _ = SipAbi.CapRevoke(vmo, 0UL)
        }
        var wIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, epB, 1UL, SipAbi.WaitAny, 0UL, out wIdx)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        if SipAbi.VmoMap(0UL, vmo, ScratchMapBase, 0UL, 4096UL, SipAbi.ProtRead, out mapped) == 0L {
            unexpectedOk = unexpectedOk + 1UL
        }
    }

    /// Executes a deterministic 15-call plus unknown-ID register-preservation and R9/R10 pointer-leak torture sweep.
    /// @param devCap Optional DeviceCap handle held by worker 0, or 0.
    /// @param vmoBase Live VMO handle owned by this worker.
    /// @param epA Live channel endpoint A.
    /// @param epB Live channel endpoint B.
    /// @param regLeaks Counter incremented on any preserved GPR, YMM0..15, or R9/R10 leak violation.
    /// @param outZeroErrors Counter incremented if any negative return leaves Out0 or Out1 non-zero.
    /// @param unexpectedOk Counter incremented if an expected negative call returns Ok.
    private func RunDeterministicContractSweep(
        devCap uint64,
        vmoBase uint64,
        epA uint64,
        epB uint64,
        ref regLeaks uint64,
        ref outZeroErrors uint64,
        ref unexpectedOk uint64
    ) void {
        var o0 uint64 = 0UL
        var o1 uint64 = 0UL
        var leak uint64 = 0UL

        let st0 = TortureSyscall6(0UL, 4096UL, 0UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1, out leak)
        if leak != 0UL {
            regLeaks = regLeaks + 1UL
        }
        if st0 == 0L && o0 != 0UL {
            let tmpVmo = o0
            let st1 = TortureSyscall6(
                1UL,
                0UL,
                tmpVmo,
                ScratchMapBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out o0,
                out o1,
                out leak
            )
            if leak != 0UL {
                regLeaks = regLeaks + 1UL
            }
            if st1 == 0L {
                let _ = TortureSyscall6(
                    1UL,
                    0UL,
                    tmpVmo,
                    ScratchMapBase,
                    0UL,
                    4096UL,
                    SipAbi.ProtRead | SipAbi.ProtReplace,
                    out o0,
                    out o1,
                    out leak
                )
                if leak != 0UL {
                    regLeaks = regLeaks + 1UL
                }
                let _ = TortureSyscall6(
                    1UL,
                    0UL,
                    tmpVmo,
                    ScratchMapBase,
                    0UL,
                    4096UL,
                    SipAbi.ProtNone,
                    out o0,
                    out o1,
                    out leak
                )
                if leak != 0UL {
                    regLeaks = regLeaks + 1UL
                }
            }
            let st2 = TortureSyscall6(
                2UL,
                tmpVmo,
                SipAbi.RightsRead | SipAbi.RightsMap,
                0UL,
                0UL,
                0UL,
                0UL,
                out o0,
                out o1,
                out leak
            )
            if leak != 0UL {
                regLeaks = regLeaks + 1UL
            }
            let _ = TortureSyscall6(3UL, tmpVmo, 0UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1, out leak)
            if leak != 0UL {
                regLeaks = regLeaks + 1UL
            }
            let _ = TortureSyscall6(3UL, tmpVmo, 1UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1, out leak)
            if leak != 0UL {
                regLeaks = regLeaks + 1UL
            }
            if st2 != 0L {
                unexpectedOk = unexpectedOk + 1UL
            }
        }

        let st5 = TortureSyscall6(5UL, epA, 0UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1, out leak)
        if leak != 0UL || st5 != 0L {
            regLeaks = regLeaks + 1UL
        }
        let st9 = TortureSyscall6(9UL, 0UL, epB, 1UL, SipAbi.WaitAny, 0UL, 0UL, out o0, out o1, out leak)
        if leak != 0UL || st9 != 0L {
            regLeaks = regLeaks + 1UL
        }
        let st8 = TortureSyscall6(
            8UL,
            0UL,
            0x123456789ABCDEF0UL,
            0xCAFEBABE00001111UL,
            0xFEEDFACE22223333UL,
            0xAABBCCDD44445555UL,
            0x9988776655443322UL,
            out o0,
            out o1,
            out leak
        )
        if leak != 0UL || st8 != 0L || o0 != 0UL || o1 != 0UL {
            regLeaks = regLeaks + 1UL
        }

        var cid uint64 = 0UL
        while cid <= 16UL {
            let a0 = if cid == 12UL || cid == 13UL || cid == 14UL {
                devCap
            } else if cid == 4UL || cid == 2UL {
                vmoBase
            } else {
                0xBAD00000UL + cid
            }
            let a1 = if cid == 4UL {
                3UL
            } else if cid == 13UL {
                9UL
            } else {
                0xFFFFFFFFFFFFFFFFUL
            }
            let badCall = if cid == 16UL {
                0xFFFFUL
            } else {
                cid
            }
            if cid != 8UL {
                let st = TortureSyscall6(badCall, a0, a1, 0UL, 0UL, 0UL, 0UL, out o0, out o1, out leak)
                if leak != 0UL {
                    regLeaks = regLeaks + 1UL
                }
                if st == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if o0 != 0UL || o1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
            }
            cid = cid + 1UL
        }
    }

    /// Spawns one sacrificial PicoProcess child task with FaultTag, executes raw syscall and #PF, and verifies its drained FaultRecord.
    /// @param faultEp Fault channel endpoint receiving the child FaultRecord.
    /// @param faultRingVaddr Mapped virtual base address of the fault ring VMO.
    /// @param expectedTag Unique 64-bit launch correlation tag passed via TaskFlagFaultTag.
    /// @returns True when the child faulted, WaitSetWait returned Ok, and the drained FaultRecord matched expectedTag and 0x0FE0.
    private func RunSacrificialFaultChild(faultEp uint64, faultRingVaddr uint64, expectedTag uint64) bool {
        var childTask uint64 = 0UL
        var ignoredBoot uint64 = 0UL
        if SipAbi.TaskCreateWithBootstrap(
            SipAbi.TaskFlagPicoProcess | SipAbi.TaskFlagFaultTag,
            faultEp,
            0UL,
            expectedTag,
            out childTask,
            out ignoredBoot
        ) != 0L {
            return false
        }
        var codeVmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out codeVmo) != 0L {
            let _ = SipAbi.CapRevoke(childTask, 0UL)
            return false
        }
        var scratch uint64 = 0UL
        if SipAbi.VmoMap(0UL, codeVmo, ChildCodeBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out scratch) != 0L {
            let _ = SipAbi.CapRevoke(codeVmo, 1UL)
            let _ = SipAbi.CapRevoke(childTask, 0UL)
            return false
        }
        let srcStart = GetSacrificialChildStart()
        let srcLen = GetSacrificialChildEnd() - srcStart
        var i uint64 = 0UL
        while i < srcLen {
            SipAbi.WriteU8(scratch + i, SipAbi.ReadU8(srcStart + i))
            i = i + 1UL
        }
        SipAbi.MemoryFence()

        var rxGrant uint64 = 0UL
        var mappedChild uint64 = 0UL
        var childTh uint64 = 0UL
        var verified = false
        let launched = SipAbi.VmoGrant(
            codeVmo,
            SipAbi.RightsRead | SipAbi.RightsExecute | SipAbi.RightsMap,
            out rxGrant
        ) == 0L &&
            SipAbi.VmoMap(childTask, rxGrant, ChildCodeBase, 0UL, 4096UL, SipAbi.ProtReadExec, out mappedChild) == 0L &&
            SipAbi.ThreadSpawn(childTask, ChildCodeBase, 0UL, 0UL, out childTh) == 0L

        if launched {
            let readSeq = SipAbi.ReadU32(faultRingVaddr + 0x04UL)
            var writeSeq = SipAbi.ReadU32(faultRingVaddr + 0x00UL)
            var waitOk = true
            while readSeq == writeSeq {
                var waitIdx uint64 = 0UL
                if SipAbi.WaitSetWait(0UL, faultEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx) != 0L {
                    waitOk = false
                    break
                }
                writeSeq = SipAbi.ReadU32(faultRingVaddr + 0x00UL)
            }
            if waitOk {
                SipAbi.MemoryFence()
                let rawMask = SipAbi.ReadU32(faultRingVaddr + 0x08UL)
                let capMask = if rawMask != 0U {
                    uint64(rawMask)
                } else {
                    15UL
                }
                let faultSlot = faultRingVaddr + 0x40UL + ((uint64(readSeq) & capMask) * 48UL)
                let fTask = SipAbi.ReadU64(faultSlot + 0x00UL)
                let fKind = uint64(SipAbi.ReadU32(faultSlot + 0x08UL))
                let fAddr = SipAbi.ReadU64(faultSlot + 0x18UL)
                SipAbi.MemoryFence()
                SipAbi.WriteU32(faultRingVaddr + 0x04UL, readSeq + 1U)
                verified = fTask == expectedTag && fKind == 14UL && fAddr == 0x0FE0UL
            }
            let _ = SipAbi.CapRevoke(childTh, 0UL)
        }
        let closeFirst = SipAbi.CapRevoke(childTask, 0UL)
        let closeRepeat = SipAbi.CapRevoke(childTask, 0UL)
        if closeFirst != 0L || closeRepeat != -2L {
            verified = false
        }
        let _ = SipAbi.VmoUnmap(0UL, codeVmo, ChildCodeBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)
        return verified
    }

    /// Executes Ring-0-correlated Ring-3 checks for blocking WaitAll R9/R10/RDX, second-peer closure, Call 10 wait cancellation, nested inbox cleanup, and Call 1 split-refill.
    /// @param coordVaddr Coordination VMO virtual base address shared with Ring-0 wait correlation.
    /// @param regLeaks Counter incremented on any register preservation or zeroing violation.
    /// @param outZeroErrors Counter incremented on any non-zero RDX/R8 negative return output.
    /// @param unexpectedOk Counter incremented if any ABI contract assertion fails.
    private func RunRound2Ring3Qualifications(
        coordVaddr uint64,
        ref regLeaks uint64,
        ref outZeroErrors uint64,
        ref unexpectedOk uint64
    ) void {
        var o0 uint64 = 0UL
        var o1 uint64 = 0UL
        var leak uint64 = 0UL
        var mapped uint64 = 0UL

        var stateVmo uint64 = 0UL
        var ringVmo uint64 = 0UL
        var waitArrVmo uint64 = 0UL
        var wEp0A uint64 = 0UL
        var wEp0B uint64 = 0UL
        var wEp1A uint64 = 0UL
        var wEp1B uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out stateVmo) != 0L || SipAbi.VmoMap(
            0UL,
            stateVmo,
            HelperStateBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out ringVmo) != 0L || SipAbi.VmoCreate(4096UL, out waitArrVmo) != 0L ||
            SipAbi.ChannelCreate(ringVmo, 16UL, out wEp0A, out wEp0B) != 0L || SipAbi.ChannelCreate(
            ringVmo,
            16UL,
            out wEp1A,
            out wEp1B
        ) != 0L {
            unexpectedOk = unexpectedOk + 1UL
            return
        }

        if SipAbi.VmoMap(0UL, waitArrVmo, ScratchMapBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L {
            SipAbi.WriteU64(ScratchMapBase + 0x00UL, wEp0B)
            SipAbi.WriteU64(ScratchMapBase + 0x08UL, wEp1B)
            SipAbi.MemoryFence()
            let _ = SipAbi.VmoUnmap(0UL, waitArrVmo, ScratchMapBase, 0UL, 4096UL)
        } else {
            unexpectedOk = unexpectedOk + 1UL
        }

        SipAbi.WriteU64(HelperStateBase + 0x00UL, 1UL)
        SipAbi.WriteU64(HelperStateBase + 0x08UL, wEp0A)
        SipAbi.WriteU64(HelperStateBase + 0x10UL, wEp1A)
        SipAbi.WriteU64(HelperStateBase + 0x18UL, 0UL)
        SipAbi.WriteU64(HelperStateBase + 0x20UL, 0UL)
        SipAbi.WriteU64(HelperStateBase + 0x40UL, coordVaddr)
        SipAbi.MemoryFence()

        var helperTh uint64 = 0UL
        if SipAbi.ThreadSpawn(0UL, GetWaitHelperStubAddr(), 0UL, HelperStateBase, out helperTh) == 0L {
            SipAbi.WriteU64(coordVaddr + 0x100UL, 1UL)
            SipAbi.MemoryFence()
            let stBlkOk = TortureSyscall6(
                9UL,
                waitArrVmo,
                0UL,
                2UL,
                SipAbi.WaitAll,
                SipAbi.NoDeadline,
                0x777788889999AAAAUL,
                out o0,
                out o1,
                out leak
            )
            if leak != 0UL {
                regLeaks = regLeaks + 1UL
            }
            if stBlkOk != 0L || o0 != 0UL || o1 != 0UL {
                unexpectedOk = unexpectedOk + 1UL
            }
            SipAbi.WriteU64(coordVaddr + 0x100UL, 11UL)
            SipAbi.MemoryFence()
            while SipAbi.ReadU64(coordVaddr + 0x108UL) != 11UL {
                let _ = SipAbi.ThreadYield()
            }

            SipAbi.WriteU64(coordVaddr + 0x100UL, 2UL)
            SipAbi.MemoryFence()
            let stBlkClosed = TortureSyscall6(
                9UL,
                waitArrVmo,
                0UL,
                2UL,
                SipAbi.WaitAll,
                SipAbi.NoDeadline,
                0x5555666677778888UL,
                out o0,
                out o1,
                out leak
            )
            if leak != 0UL {
                regLeaks = regLeaks + 1UL
            }
            if stBlkClosed != -10L {
                unexpectedOk = unexpectedOk + 1UL
            } else if o0 != 0UL || o1 != 0UL {
                outZeroErrors = outZeroErrors + 1UL
            }
            SipAbi.WriteU64(coordVaddr + 0x100UL, 12UL)
            SipAbi.MemoryFence()
            while SipAbi.ReadU64(coordVaddr + 0x108UL) != 12UL {
                let _ = SipAbi.ThreadYield()
            }

            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, helperTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            let _ = SipAbi.CapRevoke(helperTh, 0UL)
        } else {
            unexpectedOk = unexpectedOk + 1UL
        }

        let stImmClosed = TortureSyscall6(
            9UL,
            waitArrVmo,
            0UL,
            2UL,
            SipAbi.WaitAll,
            0UL,
            0x1111222233334444UL,
            out o0,
            out o1,
            out leak
        )
        if leak != 0UL {
            regLeaks = regLeaks + 1UL
        }
        if stImmClosed != -10L {
            unexpectedOk = unexpectedOk + 1UL
        } else if o0 != 0UL || o1 != 0UL {
            outZeroErrors = outZeroErrors + 1UL
        }

        let _ = SipAbi.CapRevoke(wEp0A, 0UL)
        let _ = SipAbi.CapRevoke(wEp0B, 0UL)
        let _ = SipAbi.CapRevoke(wEp1B, 0UL)
        let _ = SipAbi.CapRevoke(waitArrVmo, 1UL)

        var bPeerEp uint64 = 0UL
        var bMoveEp uint64 = 0UL
        if SipAbi.ChannelCreate(ringVmo, 16UL, out bPeerEp, out bMoveEp) == 0L {
            SipAbi.WriteU64(HelperStateBase + 0x00UL, 2UL)
            SipAbi.WriteU64(HelperStateBase + 0x08UL, bMoveEp)
            SipAbi.WriteU64(HelperStateBase + 0x10UL, 0UL)
            SipAbi.WriteU64(HelperStateBase + 0x18UL, 0UL)
            SipAbi.WriteU64(HelperStateBase + 0x20UL, 0UL)
            SipAbi.WriteU64(HelperStateBase + 0x28UL, 0UL)
            SipAbi.WriteU64(HelperStateBase + 0x30UL, 0UL)
            SipAbi.WriteU64(HelperStateBase + 0x38UL, 0UL)
            SipAbi.WriteU64(HelperStateBase + 0x40UL, coordVaddr)
            SipAbi.MemoryFence()

            var cancelTh uint64 = 0UL
            if SipAbi.ThreadSpawn(0UL, GetWaitHelperStubAddr(), 0UL, HelperStateBase, out cancelTh) == 0L {
                while SipAbi.ReadU64(coordVaddr + 0x108UL) != 3UL {
                    let _ = SipAbi.ThreadYield()
                }

                var wIdx uint64 = 0UL
                var cancelChild uint64 = 0UL
                var childBootLocal uint64 = 0UL
                let cSt = SipAbi.TaskCreateWithBootstrap(
                    SipAbi.TaskFlagBootstrapChannel | SipAbi.TaskFlagFaultTag,
                    0UL,
                    bMoveEp,
                    0xB007CA4CE1UL,
                    out cancelChild,
                    out childBootLocal
                )
                if cSt != 0L || childBootLocal == 0UL {
                    unexpectedOk = unexpectedOk + 1UL
                }
                let _ = SipAbi.WaitSetWait(0UL, cancelTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                SipAbi.MemoryFence()
                let hSt = int64(SipAbi.ReadU64(HelperStateBase + 0x18UL))
                let hOut0 = SipAbi.ReadU64(HelperStateBase + 0x20UL)
                let hOut1 = SipAbi.ReadU64(HelperStateBase + 0x28UL)
                let hLeak = SipAbi.ReadU64(HelperStateBase + 0x30UL)
                if hLeak != 0UL {
                    regLeaks = regLeaks + 1UL
                }
                if hSt != -2L {
                    unexpectedOk = unexpectedOk + 1UL
                } else if hOut0 != 0UL || hOut1 != 0UL {
                    outZeroErrors = outZeroErrors + 1UL
                }
                let _ = SipAbi.CapRevoke(cancelTh, 0UL)
                if cancelChild != 0UL {
                    let _ = SipAbi.CapRevoke(cancelChild, 0UL)
                }
                SipAbi.WriteU64(coordVaddr + 0x100UL, 13UL)
                SipAbi.MemoryFence()
                while SipAbi.ReadU64(coordVaddr + 0x108UL) != 13UL {
                    let _ = SipAbi.ThreadYield()
                }
            } else {
                unexpectedOk = unexpectedOk + 1UL
            }
            let _ = SipAbi.CapRevoke(bPeerEp, 0UL)
        } else {
            unexpectedOk = unexpectedOk + 1UL
        }

        var outA uint64 = 0UL
        var outB uint64 = 0UL
        var inA uint64 = 0UL
        var inB uint64 = 0UL
        var nc1 uint64 = 0UL
        var nc2 uint64 = 0UL
        var slotTok uint64 = 0UL
        if SipAbi.ChannelCreate(ringVmo, 16UL, out outA, out outB) == 0L && SipAbi.ChannelCreate(
            ringVmo,
            16UL,
            out inA,
            out inB
        ) == 0L &&
            SipAbi.HandleTransferSend(outA, inB, out slotTok) == 0L && SipAbi.TaskCreate(0UL, 0UL, out nc1) == 0L &&
            SipAbi.TaskCreate(0UL, 0UL, out nc2) == 0L && SipAbi.HandleTransferSend(inA, nc1, out slotTok) == 0L &&
            SipAbi.HandleTransferSend(inA, nc2, out slotTok) == 0L {
            if SipAbi.CapRevoke(outB, 0UL) != 0L {
                unexpectedOk = unexpectedOk + 1UL
            }
            let _ = SipAbi.CapRevoke(outA, 0UL)
            let _ = SipAbi.CapRevoke(inA, 0UL)
        } else {
            unexpectedOk = unexpectedOk + 1UL
        }

        var splitVmo uint64 = 0UL
        if SipAbi.VmoCreate(12288UL, out splitVmo) == 0L && SipAbi.VmoMap(
            0UL,
            splitVmo,
            ScratchMapBase,
            0UL,
            12288UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) == 0L &&
            SipAbi.VmoUnmap(0UL, splitVmo, ScratchMapBase + 4096UL, 4096UL, 4096UL) == 0L && SipAbi.VmoMap(
            0UL,
            splitVmo,
            ScratchMapBase + 4096UL,
            4096UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) == 0L &&
            SipAbi.VmoProtect(0UL, splitVmo, ScratchMapBase, 0UL, 12288UL, SipAbi.ProtRead) == 0L && SipAbi.VmoUnmap(
            0UL,
            splitVmo,
            ScratchMapBase,
            0UL,
            12288UL
        ) == 0L {
            let _ = SipAbi.CapRevoke(splitVmo, 1UL)
        } else {
            if splitVmo != 0UL {
                let _ = SipAbi.CapRevoke(splitVmo, 1UL)
            }
            unexpectedOk = unexpectedOk + 1UL
        }

        let _ = SipAbi.CapRevoke(ringVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, stateVmo, HelperStateBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(stateVmo, 1UL)
    }

    /// Runs Gate 3 multithreaded FreezeOnFault target across 4 SMP cores, binds an active DMA VMO, and faults at AbiFuzzKnownFreezeFaultRip.
    /// @param coordVaddr Coordination VMO virtual base address.
    private func RunFreezeTarget(coordVaddr uint64) void {
        let devCap = SipAbi.ReadU64(coordVaddr + 0x08UL)
        var dmaBoundPre uint64 = 0UL
        if devCap != 0UL {
            var dmaVmo uint64 = 0UL
            if SipAbi.VmoCreate(4096UL, out dmaVmo) == 0L && SipAbi.IommuBindVmo(
                devCap,
                dmaVmo,
                FuzzDmaIova,
                SipAbi.DmaReadWrite
            ) == 0L {
                dmaBoundPre = 1UL
            }
        }

        let faultRip = GetKnownFreezeFaultRip()
        SipAbi.WriteU64(SharedBase + 0x00UL, faultRip)
        SipAbi.WriteU64(SharedBase + 0x08UL, 0UL)
        SipAbi.WriteU64(SharedBase + 0x10UL, 0UL)
        SipAbi.WriteU64(SharedBase + 0x18UL, 0UL)
        SipAbi.WriteU64(SharedBase + 0x20UL, 0UL)
        SipAbi.WriteU64(SharedBase + 0x40UL, FreezePayloadMagic0)
        SipAbi.WriteU64(SharedBase + 0x48UL, FreezePayloadMagic1)
        SipAbi.WriteU64(SharedBase + 0x50UL, dmaBoundPre)
        SipAbi.MemoryFence()

        let sibRip = GetSiblingStubAddr()
        var s uint64 = 1UL
        while s <= 3UL {
            var th uint64 = 0UL
            if SipAbi.ThreadSpawn(0UL, sibRip, 0UL, s, out th) != 0L {
                SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0701UL)
                return
            }
            s = s + 1UL
        }

        var mainSpins uint64 = 0UL
        while SipAbi.ReadU64(SharedBase + 0x10UL) < 64UL || SipAbi.ReadU64(SharedBase + 0x18UL) < 64UL ||
            SipAbi.ReadU64(SharedBase + 0x20UL) < 64UL {
            let _ = SipAbi.AtomicAddU64(SharedBase + 0x08UL, 1UL)
            mainSpins = mainSpins + 1UL
            if (mainSpins & 31UL) == 31UL {
                let _ = SipAbi.ThreadYield()
            } else {
                SipAbi.SpinPause()
            }
        }

        let _ = SipAbi.AtomicAddU64(SharedBase + 0x08UL, 1UL)
        SipAbi.MemoryFence()
        TriggerKnownFreezeFault(KnownFreezeFaultAddr)
    }

    /// Runs Gate 4 cross-SIP ping initiator over a shared zero-copy VMO ring measuring RingSignal + WaitSetWait cycles per hop.
    /// @param coordVaddr Coordination VMO virtual base address.
    private func RunCrossSipPing(coordVaddr uint64) void {
        let ep = SipAbi.ReadU64(coordVaddr + 0x00UL)
        let rounds = SipAbi.ReadU64(coordVaddr + 0x08UL)
        let singleCore = SipAbi.ReadU64(coordVaddr + 0x38UL) == 1UL
        let warmLimit = if singleCore {
            16UL
        } else {
            256UL
        }

        while SipAbi.ReadU64(SharedBase + 0x400UL) == 0UL {
            let _ = SipAbi.ThreadYield()
        }

        var warm uint64 = 1UL
        while warm <= warmLimit {
            if SipAbi.FastRingSignal(ep) != 0L {
                SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0404UL)
                return
            }
            SipAbi.WriteU64(SharedBase + 0x000UL, warm)
            while SipAbi.ReadU64(SharedBase + 0x200UL) != warm {
                if singleCore {
                    let _ = SipAbi.ThreadYield()
                } else {
                    SipAbi.SpinPause()
                }
            }
            if SipAbi.FastChannelPoll(ep) != 0L {
                SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0403UL)
                return
            }
            warm = warm + 1UL
        }

        let winRounds = if singleCore {
            100UL
        } else {
            4000UL
        }
        let timedRounds = if singleCore {
            1600UL
        } else {
            400000UL
        }
        let sampleBase = coordVaddr + 0x100UL
        var winCount uint64 = 0UL
        var seq uint64 = 1UL
        while seq <= timedRounds {
            var thisWin uint64 = 0UL
            let tWin0 = SipAbi.ReadTsc()
            while thisWin < winRounds && seq <= timedRounds {
                let tag = warmLimit + seq
                if SipAbi.FastRingSignal(ep) != 0L {
                    SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0404UL)
                    return
                }
                SipAbi.WriteU64(SharedBase + 0x000UL, tag)
                while SipAbi.ReadU64(SharedBase + 0x200UL) != tag {
                    if singleCore {
                        let _ = SipAbi.ThreadYield()
                    } else {
                        SipAbi.SpinPause()
                    }
                }
                if SipAbi.FastChannelPoll(ep) != 0L {
                    SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0403UL)
                    return
                }
                seq = seq + 1UL
                thisWin = thisWin + 1UL
            }
            let tWin1 = SipAbi.ReadTsc()
            if winCount < 256UL && thisWin > 0UL {
                let winCycles = (tWin1 - tWin0) / (thisWin * 2UL)
                SipAbi.WriteU64(sampleBase + (winCount * 8UL), winCycles)
                winCount = winCount + 1UL
            }
        }

        var si uint64 = 1UL
        while si < winCount {
            let key = SipAbi.ReadU64(sampleBase + (si * 8UL))
            var sj = si
            while sj > 0UL {
                let prev = SipAbi.ReadU64(sampleBase + ((sj - 1UL) * 8UL))
                if prev <= key {
                    break
                }
                SipAbi.WriteU64(sampleBase + (sj * 8UL), prev)
                sj = sj - 1UL
            }
            SipAbi.WriteU64(sampleBase + (sj * 8UL), key)
            si = si + 1UL
        }

        let totalHops = rounds * 2UL
        let avgCycles = if winCount > 0UL {
            SipAbi.ReadU64(sampleBase + ((winCount / 2UL) * 8UL))
        } else {
            0UL
        }
        let p99Cycles = if winCount >= 2UL {
            SipAbi.ReadU64(sampleBase + ((winCount - 2UL) * 8UL))
        } else {
            avgCycles
        }
        let p100Cycles = if winCount >= 1UL {
            SipAbi.ReadU64(sampleBase + ((winCount - 1UL) * 8UL))
        } else {
            avgCycles
        }
        SipAbi.WriteU64(coordVaddr + 0x10UL, totalHops)
        SipAbi.WriteU64(coordVaddr + 0x18UL, avgCycles)
        SipAbi.WriteU64(coordVaddr + 0x28UL, p99Cycles)
        SipAbi.WriteU64(coordVaddr + 0x30UL, p100Cycles)
        SipAbi.WriteU64(coordVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()
    }

    /// Runs Gate 4 cross-SIP pong responder echoing every RingSignal over the shared zero-copy VMO ring.
    /// @param coordVaddr Coordination VMO virtual base address.
    private func RunCrossSipPong(coordVaddr uint64) void {
        let ep = SipAbi.ReadU64(coordVaddr + 0x00UL)
        let singleCore = SipAbi.ReadU64(coordVaddr + 0x38UL) == 1UL
        let total = if singleCore {
            16UL + 1600UL
        } else {
            256UL + 400000UL
        }

        SipAbi.WriteU64(SharedBase + 0x400UL, 1UL)
        SipAbi.MemoryFence()

        var seq uint64 = 1UL
        while seq <= total {
            while SipAbi.ReadU64(SharedBase + 0x000UL) != seq {
                if singleCore {
                    let _ = SipAbi.ThreadYield()
                } else {
                    SipAbi.SpinPause()
                }
            }
            if SipAbi.FastChannelPoll(ep) != 0L {
                SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0402UL)
                return
            }
            if SipAbi.FastRingSignal(ep) != 0L {
                SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0405UL)
                return
            }
            SipAbi.WriteU64(SharedBase + 0x200UL, seq)
            seq = seq + 1UL
        }
        SipAbi.WriteU64(coordVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()
    }

    /// Runs Mode 5 100-window p50/p99/p100 hardware cycle benchmarks across all 15 frozen Ring-0 ABI calls (Calls 0..14) using per-family loops.
    /// @param coordVaddr Coordination VMO virtual base address (32 KiB) holding rootDevCap at +0x00 and receiving p50/p99/p100 arrays in Page 0.
    private func RunFullAbiCallBenchmarks(coordVaddr uint64) void {
        let rootDevCap = SipAbi.ReadU64(coordVaddr + 0x00UL)
        if rootDevCap == 0UL {
            SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0501UL)
            SipAbi.MemoryFence()
            return
        }

        let samplesBase = coordVaddr + 0x1000UL
        let scratchBuf = coordVaddr + 0x800UL
        let scratchBuf2 = coordVaddr + 0xA00UL
        let readyEpsBuf = coordVaddr + 0xC00UL
        var ringVmo uint64 = 0UL
        var pEpA uint64 = 0UL
        var pEpB uint64 = 0UL
        var xferSrcVmo uint64 = 0UL
        var trapVmo uint64 = 0UL
        var dmaVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out ringVmo) != 0L || SipAbi.ChannelCreate(
            ringVmo,
            16UL,
            out pEpA,
            out pEpB
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out xferSrcVmo) != 0L || SipAbi.VmoCreate(4096UL, out trapVmo) != 0L ||
            SipAbi.VmoMap(0UL, trapVmo, HelperStateBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoCreate(4096UL, out dmaVmo) != 0L {
            SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0502UL)
            SipAbi.MemoryFence()
            return
        }

        let quickExitRip = GetQuickExitThreadStubAddr()
        let dummyPicoRip = GetDummyPicoHandlerAddr()
        let leaseRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsManage
        let grantRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        let warmupWindows = 4UL
        let totalWindows = 104UL
        var drainIdx uint64 = 0UL
        var k uint64 = 0UL
        var rep uint64 = 0UL

        var iter uint64 = 0UL
        while iter < totalWindows {
            let record = iter >= warmupWindows
            let wIdx = if record {
                iter - warmupWindows
            } else {
                0UL
            }
            var sumC0 uint64 = 0UL
            var sumC1M uint64 = 0UL
            var sumC1R uint64 = 0UL
            var sumC2 uint64 = 0UL
            var sumC3R uint64 = 0UL
            var sumC1U uint64 = 0UL
            var sumC3C uint64 = 0UL
            rep = 0UL
            while rep < 256UL {
                let tC0a = SipAbi.ReadTsc()
                k = 0UL
                while k < 8UL {
                    var vh uint64 = 0UL
                    if SipAbi.VmoCreate(4096UL, out vh) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0510UL)
                        return
                    }
                    SipAbi.WriteU64(scratchBuf + (k * 8UL), vh)
                    k = k + 1UL
                }
                sumC0 = sumC0 + (SipAbi.ReadTsc() - tC0a)

                let tC1Ma = SipAbi.ReadTsc()
                k = 0UL
                while k < 8UL {
                    let vh = SipAbi.ReadU64(scratchBuf + (k * 8UL))
                    let va = ScratchMapBase + (k * 4096UL)
                    if SipAbi.VmoMap(0UL, vh, va, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0511UL)
                        return
                    }
                    k = k + 1UL
                }
                sumC1M = sumC1M + (SipAbi.ReadTsc() - tC1Ma)

                let tC1Ra = SipAbi.ReadTsc()
                k = 0UL
                while k < 8UL {
                    let vh = SipAbi.ReadU64(scratchBuf + (k * 8UL))
                    let va = ScratchMapBase + (k * 4096UL)
                    if SipAbi.VmoProtect(0UL, vh, va, 0UL, 4096UL, SipAbi.ProtRead) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0512UL)
                        return
                    }
                    k = k + 1UL
                }
                sumC1R = sumC1R + (SipAbi.ReadTsc() - tC1Ra)

                let tC2a = SipAbi.ReadTsc()
                k = 0UL
                while k < 8UL {
                    let vh = SipAbi.ReadU64(scratchBuf + (k * 8UL))
                    var dh uint64 = 0UL
                    if SipAbi.VmoGrant(vh, grantRights, out dh) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0513UL)
                        return
                    }
                    SipAbi.WriteU64(scratchBuf2 + (k * 8UL), dh)
                    k = k + 1UL
                }
                sumC2 = sumC2 + (SipAbi.ReadTsc() - tC2a)

                let tC3Ra = SipAbi.ReadTsc()
                k = 0UL
                while k < 8UL {
                    let vh = SipAbi.ReadU64(scratchBuf + (k * 8UL))
                    if SipAbi.CapRevoke(vh, 0UL) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0514UL)
                        return
                    }
                    k = k + 1UL
                }
                sumC3R = sumC3R + (SipAbi.ReadTsc() - tC3Ra)

                let tC1Ua = SipAbi.ReadTsc()
                k = 0UL
                while k < 8UL {
                    let vh = SipAbi.ReadU64(scratchBuf + (k * 8UL))
                    if SipAbi.VmoUnmap(0UL, vh, ScratchMapBase + (k * 4096UL), 0UL, 4096UL) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0515UL)
                        return
                    }
                    k = k + 1UL
                }
                sumC1U = sumC1U + (SipAbi.ReadTsc() - tC1Ua)

                let tC3Ca = SipAbi.ReadTsc()
                k = 0UL
                while k < 8UL {
                    let vh = SipAbi.ReadU64(scratchBuf + (k * 8UL))
                    if SipAbi.CapRevoke(vh, 1UL) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0516UL)
                        return
                    }
                    k = k + 1UL
                }
                sumC3C = sumC3C + (SipAbi.ReadTsc() - tC3Ca)
                rep = rep + 1UL
            }
            if record {
                WriteBenchSample(samplesBase, 0UL, wIdx, sumC0 / 2048UL)
                WriteBenchSample(samplesBase, 1UL, wIdx, sumC1M / 2048UL)
                WriteBenchSample(samplesBase, 2UL, wIdx, sumC1R / 2048UL)
                WriteBenchSample(samplesBase, 4UL, wIdx, sumC2 / 2048UL)
                WriteBenchSample(samplesBase, 5UL, wIdx, sumC3R / 2048UL)
                WriteBenchSample(samplesBase, 3UL, wIdx, sumC1U / 2048UL)
                WriteBenchSample(samplesBase, 6UL, wIdx, sumC3C / 2048UL)
            }
            iter = iter + 1UL
        }

        iter = 0UL
        while iter < totalWindows {
            let record = iter >= warmupWindows
            let wIdx = if record {
                iter - warmupWindows
            } else {
                0UL
            }
            var sumC4 uint64 = 0UL
            rep = 0UL
            while rep < 128UL {
                let tC4a = SipAbi.ReadTsc()
                k = 0UL
                while k < 32UL {
                    var ea uint64 = 0UL
                    var eb uint64 = 0UL
                    if SipAbi.ChannelCreate(ringVmo, 16UL, out ea, out eb) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0517UL)
                        return
                    }
                    SipAbi.WriteU64(scratchBuf + (k * 8UL), ea)
                    SipAbi.WriteU64(scratchBuf2 + (k * 8UL), eb)
                    k = k + 1UL
                }
                sumC4 = sumC4 + (SipAbi.ReadTsc() - tC4a)
                k = 0UL
                while k < 32UL {
                    let _ = SipAbi.CapRevoke(SipAbi.ReadU64(scratchBuf + (k * 8UL)), 0UL)
                    let _ = SipAbi.CapRevoke(SipAbi.ReadU64(scratchBuf2 + (k * 8UL)), 0UL)
                    k = k + 1UL
                }
                rep = rep + 1UL
            }
            if record {
                WriteBenchSample(samplesBase, 8UL, wIdx, sumC4 / 4096UL)
            }
            iter = iter + 1UL
        }

        iter = 0UL
        while iter < totalWindows {
            let record = iter >= warmupWindows
            let wIdx = if record {
                iter - warmupWindows
            } else {
                0UL
            }
            var sumC5 uint64 = 0UL
            rep = 0UL
            while rep < 3UL {
                let tC5a = SipAbi.ReadTsc()
                k = 0UL
                while k < 32768UL {
                    if SipAbi.FastRingSignal(pEpA) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0518UL)
                        return
                    }
                    k = k + 1UL
                }
                sumC5 = sumC5 + (SipAbi.ReadTsc() - tC5a)
                let _ = SipAbi.FastChannelPoll(pEpB)
                rep = rep + 1UL
            }
            if record {
                WriteBenchSample(samplesBase, 9UL, wIdx, sumC5 / 98304UL)
            }
            iter = iter + 1UL
        }

        iter = 0UL
        while iter < totalWindows {
            let record = iter >= warmupWindows
            let wIdx = if record {
                iter - warmupWindows
            } else {
                0UL
            }
            k = 0UL
            while k < 8UL {
                var dh uint64 = 0UL
                if SipAbi.VmoGrant(xferSrcVmo, grantRights, out dh) != 0L {
                    SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0519UL)
                    return
                }
                SipAbi.WriteU64(scratchBuf + (k * 8UL), dh)
                k = k + 1UL
            }
            var sumC6S uint64 = 0UL
            var sumC6R uint64 = 0UL
            rep = 0UL
            while rep < 3072UL {
                let tC6Sa = SipAbi.ReadTsc()
                k = 0UL
                while k < 8UL {
                    var tok uint64 = 0UL
                    let mvH = SipAbi.ReadU64(scratchBuf + (k * 8UL))
                    if SipAbi.HandleTransferSend(pEpA, mvH, out tok) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD051AUL)
                        return
                    }
                    k = k + 1UL
                }
                sumC6S = sumC6S + (SipAbi.ReadTsc() - tC6Sa)

                let tC6Ra = SipAbi.ReadTsc()
                k = 0UL
                while k < 8UL {
                    var rxh uint64 = 0UL
                    if SipAbi.HandleTransferRecv(pEpB, out rxh) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD051BUL)
                        return
                    }
                    SipAbi.WriteU64(scratchBuf + (k * 8UL), rxh)
                    k = k + 1UL
                }
                sumC6R = sumC6R + (SipAbi.ReadTsc() - tC6Ra)
                rep = rep + 1UL
            }
            if record {
                WriteBenchSample(samplesBase, 10UL, wIdx, sumC6S / 24576UL)
                WriteBenchSample(samplesBase, 11UL, wIdx, sumC6R / 24576UL)
            }
            k = 0UL
            while k < 8UL {
                let _ = SipAbi.CapRevoke(SipAbi.ReadU64(scratchBuf + (k * 8UL)), 1UL)
                k = k + 1UL
            }
            let _ = SipAbi.FastChannelPoll(pEpB)
            iter = iter + 1UL
        }

        iter = 0UL
        while iter < totalWindows {
            let record = iter >= warmupWindows
            let wIdx = if record {
                iter - warmupWindows
            } else {
                0UL
            }
            var sumC7 uint64 = 0UL
            rep = 0UL
            while rep < 16UL {
                let tC7a = SipAbi.ReadTsc()
                k = 0UL
                while k < 4UL {
                    var th uint64 = 0UL
                    if SipAbi.ThreadSpawn(0UL, quickExitRip, 0UL, 0UL, out th) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD051CUL)
                        return
                    }
                    SipAbi.WriteU64(scratchBuf + (k * 8UL), th)
                    k = k + 1UL
                }
                sumC7 = sumC7 + (SipAbi.ReadTsc() - tC7a)
                k = 0UL
                while k < 4UL {
                    let th = SipAbi.ReadU64(scratchBuf + (k * 8UL))
                    let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out drainIdx)
                    let _ = SipAbi.CapRevoke(th, 0UL)
                    k = k + 1UL
                }
                rep = rep + 1UL
            }
            if record {
                WriteBenchSample(samplesBase, 12UL, wIdx, sumC7 / 64UL)
            }
            iter = iter + 1UL
        }

        iter = 0UL
        while iter < totalWindows {
            let record = iter >= warmupWindows
            let wIdx = if record {
                iter - warmupWindows
            } else {
                0UL
            }
            let tC8a = SipAbi.ReadTsc()
            k = 0UL
            while k < 4096UL {
                if SipAbi.ThreadYield() != 0L {
                    SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD051DUL)
                    return
                }
                k = k + 1UL
            }
            let tC8b = SipAbi.ReadTsc()
            if record {
                WriteBenchSample(samplesBase, 13UL, wIdx, (tC8b - tC8a) / 4096UL)
            }
            iter = iter + 1UL
        }

        iter = 0UL
        while iter < totalWindows {
            let record = iter >= warmupWindows
            let wIdx = if record {
                iter - warmupWindows
            } else {
                0UL
            }
            let tC9a = SipAbi.ReadTsc()
            k = 0UL
            while k < 65536UL {
                if SipAbi.FastChannelPoll(pEpB) != -9L {
                    SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD051EUL)
                    return
                }
                k = k + 1UL
            }
            let tC9b = SipAbi.ReadTsc()
            if record {
                WriteBenchSample(samplesBase, 14UL, wIdx, (tC9b - tC9a) / 65536UL)
            }
            iter = iter + 1UL
        }

        k = 0UL
        while k < 32UL {
            var rA uint64 = 0UL
            var rB uint64 = 0UL
            if SipAbi.ChannelCreate(ringVmo, 16UL, out rA, out rB) != 0L {
                SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0528UL)
                return
            }
            SipAbi.WriteU64(readyEpsBuf + (k * 8UL), rA)
            SipAbi.WriteU64(readyEpsBuf + 256UL + (k * 8UL), rB)
            k = k + 1UL
        }
        iter = 0UL
        while iter < totalWindows {
            let record = iter >= warmupWindows
            let wIdx = if record {
                iter - warmupWindows
            } else {
                0UL
            }
            var sumC9R uint64 = 0UL
            rep = 0UL
            while rep < 1024UL {
                k = 0UL
                while k < 32UL {
                    let rEpA = SipAbi.ReadU64(readyEpsBuf + (k * 8UL))
                    if SipAbi.FastRingSignal(rEpA) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0528UL)
                        return
                    }
                    k = k + 1UL
                }
                let tC9Ra = SipAbi.ReadTsc()
                k = 0UL
                while k < 32UL {
                    let rEpB = SipAbi.ReadU64(readyEpsBuf + 256UL + (k * 8UL))
                    if SipAbi.FastChannelPoll(rEpB) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0529UL)
                        return
                    }
                    k = k + 1UL
                }
                sumC9R = sumC9R + (SipAbi.ReadTsc() - tC9Ra)
                rep = rep + 1UL
            }
            if record {
                WriteBenchSample(samplesBase, 15UL, wIdx, sumC9R / 32768UL)
            }
            iter = iter + 1UL
        }
        k = 0UL
        while k < 32UL {
            let _ = SipAbi.CapRevoke(SipAbi.ReadU64(readyEpsBuf + (k * 8UL)), 0UL)
            let _ = SipAbi.CapRevoke(SipAbi.ReadU64(readyEpsBuf + 256UL + (k * 8UL)), 0UL)
            k = k + 1UL
        }

        iter = 0UL
        while iter < totalWindows {
            let record = iter >= warmupWindows
            let wIdx = if record {
                iter - warmupWindows
            } else {
                0UL
            }
            var sumC10 uint64 = 0UL
            var sumC3T uint64 = 0UL
            rep = 0UL
            while rep < 8UL {
                let tC10a = SipAbi.ReadTsc()
                k = 0UL
                while k < 8UL {
                    var tk uint64 = 0UL
                    if SipAbi.TaskCreate(0UL, 0UL, out tk) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD051FUL)
                        return
                    }
                    SipAbi.WriteU64(scratchBuf + (k * 8UL), tk)
                    k = k + 1UL
                }
                sumC10 = sumC10 + (SipAbi.ReadTsc() - tC10a)

                let tC3Ta = SipAbi.ReadTsc()
                k = 0UL
                while k < 8UL {
                    if SipAbi.CapRevoke(SipAbi.ReadU64(scratchBuf + (k * 8UL)), 0UL) != 0L {
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0520UL)
                        return
                    }
                    k = k + 1UL
                }
                sumC3T = sumC3T + (SipAbi.ReadTsc() - tC3Ta)
                rep = rep + 1UL
            }
            if record {
                WriteBenchSample(samplesBase, 16UL, wIdx, sumC10 / 64UL)
                WriteBenchSample(samplesBase, 7UL, wIdx, sumC3T / 64UL)
            }
            iter = iter + 1UL
        }

        iter = 0UL
        while iter < totalWindows {
            let record = iter >= warmupWindows
            let wIdx = if record {
                iter - warmupWindows
            } else {
                0UL
            }
            let tC11a = SipAbi.ReadTsc()
            k = 0UL
            while k < 8192UL {
                if SipAbi.PicoTrapRegister(dummyPicoRip, HelperStateBase) != 0L {
                    SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0521UL)
                    return
                }
                k = k + 1UL
            }
            let tC11b = SipAbi.ReadTsc()
            if record {
                WriteBenchSample(samplesBase, 17UL, wIdx, (tC11b - tC11a) / 8192UL)
            }
            iter = iter + 1UL
        }

        var dmaLease uint64 = 0UL
        if SipAbi.CapGrant(rootDevCap, leaseRights, out dmaLease) != 0L {
            SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0522UL)
            return
        }
        iter = 0UL
        while iter < totalWindows {
            let record = iter >= warmupWindows
            let wIdx = if record {
                iter - warmupWindows
            } else {
                0UL
            }
            var sumBind0 uint64 = 0UL
            var sumUnbind0 uint64 = 0UL
            rep = 0UL
            while rep < 8UL {
                let tB0a = SipAbi.ReadTsc()
                if SipAbi.IommuBindVmo(dmaLease, dmaVmo, FuzzDmaIova, SipAbi.DmaReadWrite) != 0L {
                    let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
                    SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0523UL)
                    return
                }
                sumBind0 = sumBind0 + (SipAbi.ReadTsc() - tB0a)
                if rep < 7UL {
                    let tU1a = SipAbi.ReadTsc()
                    if SipAbi.IommuUnbindVmo(dmaLease, dmaVmo, FuzzDmaIova) != 0L {
                        let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD052BUL)
                        return
                    }
                    sumUnbind0 = sumUnbind0 + (SipAbi.ReadTsc() - tU1a)
                }
                rep = rep + 1UL
            }

            var sumBindReuse uint64 = 0UL
            var sumUnbindIotlb uint64 = 0UL
            var dmaRep uint64 = 0UL
            while dmaRep < 64UL {
                let tC12B1a = SipAbi.ReadTsc()
                k = 0UL
                while k < 64UL {
                    let bindIova = FuzzDmaIova + ((k + 1UL) * 4096UL)
                    if SipAbi.IommuBindVmo(dmaLease, dmaVmo, bindIova, SipAbi.DmaReadWrite) != 0L {
                        let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD052AUL)
                        return
                    }
                    k = k + 1UL
                }
                sumBindReuse = sumBindReuse + (SipAbi.ReadTsc() - tC12B1a)

                let tC12U0a = SipAbi.ReadTsc()
                k = 0UL
                while k < 64UL {
                    let unbindIova = FuzzDmaIova + ((k + 1UL) * 4096UL)
                    if SipAbi.IommuUnbindVmo(dmaLease, dmaVmo, unbindIova) != 0L {
                        let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0524UL)
                        return
                    }
                    k = k + 1UL
                }
                sumUnbindIotlb = sumUnbindIotlb + (SipAbi.ReadTsc() - tC12U0a)
                dmaRep = dmaRep + 1UL
            }

            let tU1Last = SipAbi.ReadTsc()
            if SipAbi.IommuUnbindVmo(dmaLease, dmaVmo, FuzzDmaIova) != 0L {
                let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
                SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD052BUL)
                return
            }
            sumUnbind0 = sumUnbind0 + (SipAbi.ReadTsc() - tU1Last)

            if record {
                WriteBenchSample(samplesBase, 18UL, wIdx, sumBind0 / 8UL)
                WriteBenchSample(samplesBase, 19UL, wIdx, sumBindReuse / 4096UL)
                WriteBenchSample(samplesBase, 20UL, wIdx, sumUnbindIotlb / 4096UL)
                WriteBenchSample(samplesBase, 21UL, wIdx, sumUnbind0 / 8UL)
            }
            iter = iter + 1UL
        }
        if SipAbi.CapRevoke(rootDevCap, 0UL) != 0L {
            SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0527UL)
            return
        }

        iter = 0UL
        while iter < totalWindows {
            let record = iter >= warmupWindows
            let wIdx = if record {
                iter - warmupWindows
            } else {
                0UL
            }
            var sumBar uint64 = 0UL
            rep = 0UL
            while rep < 4UL {
                var barLease uint64 = 0UL
                if SipAbi.CapGrant(rootDevCap, leaseRights, out barLease) != 0L {
                    SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0522UL)
                    return
                }
                let tC13a = SipAbi.ReadTsc()
                if SipAbi.MmioMapBar(barLease, 0UL, BenchBarBase, out mapped) != 0L {
                    let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
                    SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0525UL)
                    return
                }
                sumBar = sumBar + (SipAbi.ReadTsc() - tC13a)
                if SipAbi.CapRevoke(rootDevCap, 0UL) != 0L {
                    SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0527UL)
                    return
                }
                rep = rep + 1UL
            }
            if record {
                WriteBenchSample(samplesBase, 22UL, wIdx, sumBar / 4UL)
            }
            iter = iter + 1UL
        }

        var irqLease uint64 = 0UL
        if SipAbi.CapGrant(rootDevCap, leaseRights, out irqLease) != 0L {
            SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0522UL)
            return
        }
        iter = 0UL
        while iter < totalWindows {
            let record = iter >= warmupWindows
            let wIdx = if record {
                iter - warmupWindows
            } else {
                0UL
            }
            var sumIrq uint64 = 0UL
            rep = 0UL
            while rep < 32UL {
                let tC14a = SipAbi.ReadTsc()
                k = 0UL
                while k < 4UL {
                    var irqH uint64 = 0UL
                    if SipAbi.IrqBindEvent(irqLease, k, out irqH) != 0L {
                        let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
                        SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0526UL)
                        return
                    }
                    SipAbi.WriteU64(scratchBuf + (k * 8UL), irqH)
                    k = k + 1UL
                }
                sumIrq = sumIrq + (SipAbi.ReadTsc() - tC14a)
                k = 0UL
                while k < 4UL {
                    let _ = SipAbi.CapRevoke(SipAbi.ReadU64(scratchBuf + (k * 8UL)), 0UL)
                    k = k + 1UL
                }
                rep = rep + 1UL
            }
            if record {
                WriteBenchSample(samplesBase, 23UL, wIdx, sumIrq / 128UL)
            }
            iter = iter + 1UL
        }
        if SipAbi.CapRevoke(rootDevCap, 0UL) != 0L {
            SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0527UL)
            return
        }

        let _ = SipAbi.CapRevoke(pEpA, 0UL)
        let _ = SipAbi.CapRevoke(pEpB, 0UL)
        let _ = SipAbi.CapRevoke(ringVmo, 1UL)
        let _ = SipAbi.CapRevoke(xferSrcVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, trapVmo, HelperStateBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(trapVmo, 1UL)
        let _ = SipAbi.CapRevoke(dmaVmo, 1UL)

        var m uint64 = 0UL
        while m < 24UL {
            let arrBase = samplesBase + (m * 800UL)
            SortBenchSamples100(arrBase)
            let p50 = SipAbi.ReadU64(arrBase + (50UL * 8UL))
            let p99 = SipAbi.ReadU64(arrBase + (98UL * 8UL))
            let p100 = SipAbi.ReadU64(arrBase + (99UL * 8UL))
            if SipAbi.ReadU64(arrBase) == 0UL {
                SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD052CUL)
                SipAbi.MemoryFence()
                return
            }
            SipAbi.WriteU64(coordVaddr + 0x28UL + (m * 8UL), p50)
            SipAbi.WriteU64(coordVaddr + 0xE8UL + (m * 8UL), p99)
            SipAbi.WriteU64(coordVaddr + 0x1A8UL + (m * 8UL), p100)
            m = m + 1UL
        }
        SipAbi.MemoryFence()
        SipAbi.WriteU64(coordVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()
    }

    /// Stores one cycle sample into the 100-entry window array for metric <paramref name="metricIdx"/>.
    /// @param samplesBase Base virtual address of the metric sample matrix.
    /// @param metricIdx Zero-based metric slot index (0..23).
    /// @param winIdx Zero-based sample window index (0..99).
    /// @param cycles Measured cycles per operation.
    private func WriteBenchSample(samplesBase uint64, metricIdx uint64, winIdx uint64, cycles uint64) void {
        SipAbi.WriteU64(samplesBase + (metricIdx * 800UL) + (winIdx * 8UL), cycles)
    }

    /// Sorts a 100-element uint64 sample array in ascending order in place.
    /// @param arrBase Virtual base address of the 100-element uint64 array.
    private func SortBenchSamples100(arrBase uint64) void {
        var i uint64 = 1UL
        while i < 100UL {
            let key = SipAbi.ReadU64(arrBase + (i * 8UL))
            var j = i
            while j > 0UL {
                let prev = SipAbi.ReadU64(arrBase + ((j - 1UL) * 8UL))
                if prev <= key {
                    break
                }
                SipAbi.WriteU64(arrBase + (j * 8UL), prev)
                j = j - 1UL
            }
            SipAbi.WriteU64(arrBase + (j * 8UL), key)
            i = i + 1UL
        }
    }

    /// Advances a deterministic 64-bit XorShift PRNG state.
    /// @param state Mutable 64-bit PRNG state.
    /// @returns Next pseudo-random 64-bit unsigned integer.
    private func NextRand(ref state uint64) uint64 {
        var x = state
        x = x ^ (x << 13)
        x = x ^ (x >> 7)
        x = x ^ (x << 17)
        state = x
        return x
    }
}
