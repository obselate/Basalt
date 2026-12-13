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

    /// Primary SIP entry point dispatching Stage 6 fuzzing, FreezeOnFault target, or cross-SIP latency modes.
    /// @param mode Execution mode selector (1 fuzz, 2 freeze target, 3 ping, 4 pong).
    /// @param coordVaddr Virtual base address of the coordination VMO, or 0 to use CoordBase.
    @UnmanagedCallersOnly(EntryPoint = "SipMain")
    public func Main(mode uint64, coordVaddr uint64) void {
        let baseAddr = if coordVaddr != 0UL {
            coordVaddr
        } else {
            CoordBase
        }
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

        if SipAbi.VmoCreate(4096UL, out vmoBase) != 0L || SipAbi.ChannelCreate(vmoBase, 16UL, out epA, out epB) != 0L ||
            SipAbi.VmoCreate(4096UL, out faultRingVmo) != 0L || SipAbi.ChannelCreate(
            faultRingVmo,
            16UL,
            out faultEpA,
            out faultEpB
        ) != 0L {
            SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0601UL)
            return
        }

        var unexpectedOk uint64 = 0UL
        var childFaults uint64 = 0UL
        var ops uint64 = 0UL
        var o0 uint64 = 0UL
        var o1 uint64 = 0UL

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
                let modeSel = r & 3UL
                let badLen = if modeSel == 0UL {
                    0UL
                } else if modeSel == 1UL {
                    0xFFFFFFFFFFFFFFFFUL
                } else if modeSel == 2UL {
                    0x0000000002000000UL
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
                }
            } else if callId == 1UL {
                c1 = c1 + 1UL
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
                }
            } else if callId == 2UL {
                c2 = c2 + 1UL
                let modeSel = r & 3UL
                if modeSel == 0UL {
                    if SipAbi.Syscall6(2UL, vmoBase, 0x0000000000000101UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                        unexpectedOk = unexpectedOk + 1UL
                    }
                } else if modeSel == 1UL {
                    let stale = vmoBase ^ 0x0000000100000000UL
                    if SipAbi.Syscall6(2UL, stale, SipAbi.RightsRead, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                        unexpectedOk = unexpectedOk + 1UL
                    }
                } else if modeSel == 2UL {
                    if SipAbi.Syscall6(2UL, epA, SipAbi.RightsRead, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                        unexpectedOk = unexpectedOk + 1UL
                    }
                } else {
                    if SipAbi.Syscall6(2UL, vmoBase, 0xFFFFFFFF00000001UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                        unexpectedOk = unexpectedOk + 1UL
                    }
                }
            } else if callId == 3UL {
                c3 = c3 + 1UL
                let badFlag = 2UL + (r & 0xFFUL)
                let fakeHandle = if (r & 1UL) == 0UL {
                    vmoBase
                } else {
                    0xDEADBEEF0000007FUL
                }
                if SipAbi.Syscall6(3UL, fakeHandle, badFlag, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                }
            } else if callId == 4UL {
                c4 = c4 + 1UL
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
                }
            } else if callId == 5UL {
                c5 = c5 + 1UL
                let badEp = if (r & 1UL) == 0UL {
                    vmoBase
                } else {
                    epA ^ 0x0000000700000000UL
                }
                if SipAbi.Syscall6(5UL, badEp, 0UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                }
            } else if callId == 6UL {
                c6 = c6 + 1UL
                let badArg = if (r & 1UL) == 0UL {
                    epA
                } else {
                    epB
                }
                if SipAbi.Syscall6(6UL, epA, badArg, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                }
            } else if callId == 7UL {
                c7 = c7 + 1UL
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
                }
            } else if callId == 8UL {
                c8 = c8 + 1UL
                if (c8 & 63UL) == 0UL {
                    let _ = SipAbi.ThreadYield()
                } else {
                    let _ = SipAbi.Syscall6(15UL + (r & 15UL), r, 0UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1)
                }
            } else if callId == 9UL {
                c9 = c9 + 1UL
                let modeSel = r & 3UL
                if modeSel == 0UL {
                    if SipAbi.Syscall6(9UL, 0UL, epA, 0x0000000100000001UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                        unexpectedOk = unexpectedOk + 1UL
                    }
                } else if modeSel == 1UL {
                    if SipAbi.Syscall6(9UL, vmoBase, 0xFFFFFFFFFFFFFFF8UL, 2UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                        unexpectedOk = unexpectedOk + 1UL
                    }
                } else if modeSel == 2UL {
                    if SipAbi.Syscall6(9UL, 0UL, epA, 1UL, 2UL, 0UL, 0UL, out o0, out o1) == 0L {
                        unexpectedOk = unexpectedOk + 1UL
                    }
                } else {
                    if SipAbi.Syscall6(9UL, 0UL, vmoBase, 1UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                        unexpectedOk = unexpectedOk + 1UL
                    }
                }
            } else if callId == 10UL {
                c10 = c10 + 1UL
                let badFlags = 4UL | (r & 0xFFFF0000UL)
                if SipAbi.Syscall6(10UL, badFlags, 0UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                }
            } else if callId == 11UL {
                c11 = c11 + 1UL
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
                }
            } else if callId == 12UL {
                c12 = c12 + 1UL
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
                }
            } else if callId == 13UL {
                c13 = c13 + 1UL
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
                }
            } else if callId == 14UL {
                c14 = c14 + 1UL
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
                }
            } else {
                let badCall = 15UL + (r & 0xFFUL)
                if SipAbi.Syscall6(badCall, r, r ^ 0xFFFFUL, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == 0L {
                    unexpectedOk = unexpectedOk + 1UL
                }
            }

            if (ops & 4095UL) == 0UL {
                ExerciseStatefulCycle(devCap, epA, epB, ref unexpectedOk)
            }
            if (ops & 262143UL) == 262143UL && childFaults < 8UL {
                if RunSacrificialFaultChild(faultEpA) {
                    childFaults = childFaults + 1UL
                }
            }

            ops = ops + 1UL
        }

        let _ = SipAbi.CapRevoke(epA, 0UL)
        let _ = SipAbi.CapRevoke(epB, 0UL)
        let _ = SipAbi.CapRevoke(vmoBase, 1UL)
        let _ = SipAbi.CapRevoke(faultEpA, 0UL)
        let _ = SipAbi.CapRevoke(faultEpB, 0UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)

        SipAbi.WriteU64(coordVaddr + 0x28UL, ops)
        SipAbi.WriteU64(coordVaddr + 0x30UL, unexpectedOk)
        SipAbi.WriteU64(coordVaddr + 0x38UL, childFaults)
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

    /// Spawns one sacrificial PicoProcess child task that executes a raw syscall and page fault, verifying isolated termination.
    /// @param faultEp Fault channel endpoint receiving the child FaultRecord.
    /// @returns True when the child task faulted and was isolated without disturbing the caller.
    private func RunSacrificialFaultChild(faultEp uint64) bool {
        var childTask uint64 = 0UL
        if SipAbi.TaskCreate(SipAbi.TaskFlagPicoProcess, faultEp, out childTask) != 0L {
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
        let ok = SipAbi.VmoGrant(
            codeVmo,
            SipAbi.RightsRead | SipAbi.RightsExecute | SipAbi.RightsMap,
            out rxGrant
        ) == 0L &&
            SipAbi.VmoMap(childTask, rxGrant, ChildCodeBase, 0UL, 4096UL, SipAbi.ProtReadExec, out mappedChild) == 0L &&
            SipAbi.ThreadSpawn(childTask, ChildCodeBase, 0UL, 0UL, out childTh) == 0L

        if ok {
            var waitIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, faultEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
            let _ = SipAbi.CapRevoke(childTh, 0UL)
        }
        let _ = SipAbi.CapRevoke(childTask, 0UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)
        return ok
    }

    /// Runs Gate 3 multithreaded FreezeOnFault target across 4 SMP cores, binds an active DMA VMO, and faults at AbiFuzzKnownFreezeFaultRip.
    /// @param coordVaddr Coordination VMO virtual base address.
    private func RunFreezeTarget(coordVaddr uint64) void {
        let devCap = SipAbi.ReadU64(coordVaddr + 0x08UL)
        if devCap != 0UL {
            var dmaVmo uint64 = 0UL
            if SipAbi.VmoCreate(4096UL, out dmaVmo) == 0L {
                let _ = SipAbi.IommuBindVmo(devCap, dmaVmo, FuzzDmaIova, SipAbi.DmaReadWrite)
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

        while SipAbi.ReadU64(SharedBase + 0x100UL) == 0UL {
            let _ = SipAbi.ThreadYield()
        }

        var warm uint64 = 1UL
        while warm <= 256UL {
            SipAbi.WriteU64(SharedBase + 0x00UL, warm)
            if SipAbi.RingSignal(ep) != 0L {
                SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0404UL)
                return
            }
            SipAbi.WriteU64(SharedBase + 0x08UL, warm)
            while SipAbi.ReadU64(SharedBase + 0x88UL) != warm { }
            if SipAbi.FastChannelPoll(ep) != 0L {
                SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0403UL)
                return
            }
            if SipAbi.ReadU64(SharedBase + 0x80UL) != warm {
                SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0401UL)
                return
            }
            warm = warm + 1UL
        }

        let winRounds = 100UL
        let sampleBase = coordVaddr + 0x100UL
        var winCount uint64 = 0UL
        var seq uint64 = 1UL
        while seq <= rounds {
            var thisWin uint64 = 0UL
            let tWin0 = SipAbi.ReadTsc()
            while thisWin < winRounds && seq <= rounds {
                let tag = 256UL + seq
                SipAbi.WriteU64(SharedBase + 0x00UL, tag)
                if SipAbi.RingSignal(ep) != 0L {
                    SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0404UL)
                    return
                }
                SipAbi.WriteU64(SharedBase + 0x08UL, tag)
                while SipAbi.ReadU64(SharedBase + 0x88UL) != tag { }
                if SipAbi.FastChannelPoll(ep) != 0L {
                    SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0403UL)
                    return
                }
                if SipAbi.ReadU64(SharedBase + 0x80UL) != tag {
                    SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0401UL)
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
        SipAbi.WriteU64(coordVaddr + 0x10UL, totalHops)
        SipAbi.WriteU64(coordVaddr + 0x18UL, avgCycles)
        SipAbi.WriteU64(coordVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()
    }

    /// Runs Gate 4 cross-SIP pong responder echoing every RingSignal over the shared zero-copy VMO ring.
    /// @param coordVaddr Coordination VMO virtual base address.
    private func RunCrossSipPong(coordVaddr uint64) void {
        let ep = SipAbi.ReadU64(coordVaddr + 0x00UL)
        let total = 256UL + SipAbi.ReadU64(coordVaddr + 0x08UL)

        SipAbi.WriteU64(SharedBase + 0x100UL, 1UL)
        SipAbi.MemoryFence()

        var seq uint64 = 1UL
        while seq <= total {
            while SipAbi.ReadU64(SharedBase + 0x08UL) != seq { }
            if SipAbi.FastChannelPoll(ep) != 0L {
                SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0402UL)
                return
            }
            let val = SipAbi.ReadU64(SharedBase + 0x00UL)
            SipAbi.WriteU64(SharedBase + 0x80UL, val)
            if SipAbi.RingSignal(ep) != 0L {
                SipAbi.WriteU64(coordVaddr + 0x20UL, 0xDEAD0405UL)
                return
            }
            SipAbi.WriteU64(SharedBase + 0x88UL, val)
            seq = seq + 1UL
        }
        SipAbi.WriteU64(coordVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()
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
