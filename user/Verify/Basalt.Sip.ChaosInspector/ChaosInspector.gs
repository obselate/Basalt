package Basalt.Sip.ChaosInspector

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 G# Stage 6 chaos killer and FreezeOnFault inspector SIP verifying mid-DMA force-kills and frozen register snapshots.
public shared class ChaosInspectorProgram {
    /// Default Ring-3 virtual base address of the coordination VMO.
    public const CoordBase uint64 = 0x0000008001800000UL

    /// Fixed Ring-3 virtual address of the shared NVMe driver coordination VMO observed in Mode 1.
    public const NvmeCoordView uint64 = 0x0000008002000000UL

    /// Fixed Ring-3 virtual address used for post-kill recycled-frame canary VMOs in Mode 1.
    public const CanaryVaddr uint64 = 0x0000008005000000UL

    /// Fixed Ring-3 virtual address where the attenuated read-only fault-ring snapshot VMO is mapped in Mode 2.
    public const SnapshotRingView uint64 = 0x0000008003100000UL

    /// Fixed Ring-3 virtual address where the frozen task shared VMO is mapped in Mode 2.
    public const TargetSharedView uint64 = 0x0000008003000000UL

    /// Byte size of the freshly allocated post-kill recycled-frame canary VMO (16 KiB = 2,048 qwords).
    public const CanaryVmoBytes uint64 = 16384UL

    /// Execution mode performing 1,000 mid-DMA CapRevoke force-kills and recycled-frame canary checks.
    public const ModeChaosDmaKiller uint64 = 1UL

    /// Execution mode inspecting a 4-thread FreezeOnFault task, verifying registers and VMOs, and terminating via CapRevoke.
    public const ModeFrozenInspector uint64 = 2UL

    /// Expected faulting RBX signature value loaded by AbiFuzzTriggerKnownFreezeFault.
    public const ExpectedRbx uint64 = 0xBA5A1706B0000001UL

    /// Expected faulting R12 signature value loaded by AbiFuzzTriggerKnownFreezeFault.
    public const ExpectedR12 uint64 = 0xBA5A170612000002UL

    /// Expected faulting R13 signature value loaded by AbiFuzzTriggerKnownFreezeFault.
    public const ExpectedR13 uint64 = 0xBA5A170613000003UL

    /// Expected faulting R14 signature value loaded by AbiFuzzTriggerKnownFreezeFault.
    public const ExpectedR14 uint64 = 0xBA5A170614000004UL

    /// Expected faulting R15 signature value loaded by AbiFuzzTriggerKnownFreezeFault.
    public const ExpectedR15 uint64 = 0xBA5A170615000005UL

    /// Expected faulting null-guard linear address dereferenced by Mode 2 FreezeOnFault target.
    public const ExpectedFaultAddr uint64 = 0x0000000000000FF0UL

    /// Expected VMO payload magic word 0 preserved while target task is frozen.
    public const ExpectedPayload0 uint64 = 0xBA5A1706AABBCC01UL

    /// Expected VMO payload magic word 1 preserved while target task is frozen.
    public const ExpectedPayload1 uint64 = 0xBA5A1706DDEEFF02UL

    /// Primary entry point invoked by SipStart selecting chaos DMA killer or frozen task inspector mode.
    /// @param mode Execution mode selector (1..2), or packed bootstrap channel handle (> 0xFFFF) for Ring-3 launches.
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
        if mode == ModeChaosDmaKiller {
            RunMidDmaChaosKiller(baseAddr)
            return
        }
        if mode == ModeFrozenInspector {
            RunFrozenTaskInspector(baseAddr)
            return
        }
    }

    /// Receives coordination and peer handles over <paramref name="bootEp"/> before running the selected inspector mode.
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
        if (handleMask & 1UL) != 0UL {
            var peerEp uint64 = 0UL
            if !SipServiceProtocol.RecvHandleBlocking(bootEp, out peerEp) {
                return
            }
            SipAbi.WriteU64(CoordBase + 0x00UL, peerEp)
        }
        if (handleMask & 2UL) != 0UL {
            var nvmeCoordVmo uint64 = 0UL
            if !SipServiceProtocol.RecvHandleBlocking(bootEp, out nvmeCoordVmo) || SipAbi.VmoMap(
                0UL,
                nvmeCoordVmo,
                NvmeCoordView,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L {
                return
            }
        }
        if (handleMask & 4UL) != 0UL {
            var targetSharedVmo uint64 = 0UL
            if !SipServiceProtocol.RecvHandleBlocking(bootEp, out targetSharedVmo) || SipAbi.VmoMap(
                0UL,
                targetSharedVmo,
                TargetSharedView,
                0UL,
                4096UL,
                SipAbi.ProtRead,
                out mapped
            ) != 0L {
                return
            }
        }
        if (handleMask & 8UL) != 0UL {
            var snapshotRingVmo uint64 = 0UL
            if !SipServiceProtocol.RecvHandleBlocking(bootEp, out snapshotRingVmo) || SipAbi.VmoMap(
                0UL,
                snapshotRingVmo,
                SnapshotRingView,
                0UL,
                4096UL,
                SipAbi.ProtRead,
                out mapped
            ) != 0L {
                return
            }
        }
        SipAbi.MemoryFence()
        if subMode == ModeChaosDmaKiller {
            RunMidDmaChaosKiller(CoordBase)
            return
        }
        if subMode == ModeFrozenInspector {
            RunFrozenTaskInspector(CoordBase)
            return
        }
    }

    /// Force-kills NvmeDriver.gs mid-DMA targetKills times via CapRevoke and checks recycled physical frames for zero late-DMA corruption.
    /// @param coordVaddr Coordination VMO virtual base address.
    private func RunMidDmaChaosKiller(coordVaddr uint64) void {
        let supEp = SipAbi.ReadU64(coordVaddr + 0x00UL)
        let targetKills = SipAbi.ReadU64(coordVaddr + 0x08UL)
        let seed = SipAbi.ReadU64(coordVaddr + 0x10UL)

        var warmVmo uint64 = 0UL
        var warmMapped uint64 = 0UL
        if SipAbi.VmoCreate(CanaryVmoBytes, out warmVmo) != 0L || SipAbi.VmoMap(
            0UL,
            warmVmo,
            CanaryVaddr,
            0UL,
            CanaryVmoBytes,
            SipAbi.ProtReadWrite,
            out warmMapped
        ) != 0L ||
            SipAbi.CapRevoke(warmVmo, 1UL) != 0L {
            SipAbi.WriteU64(coordVaddr + 0x38UL, 0xDEAD0801UL)
            return
        }

        SipAbi.WriteU64(coordVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()

        var kills uint64 = 0UL
        var corruptions uint64 = 0UL
        while kills < targetKills {
            var waitIdx uint64 = 0UL
            var nvmeTaskCap uint64 = 0UL
            var recvSt = SipAbi.HandleTransferRecv(supEp, out nvmeTaskCap)
            while recvSt == -9L {
                if SipAbi.WaitSetWait(0UL, supEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx) != 0L {
                    SipAbi.WriteU64(coordVaddr + 0x38UL, 0xDEAD0802UL)
                    return
                }
                recvSt = SipAbi.HandleTransferRecv(supEp, out nvmeTaskCap)
            }
            if recvSt != 0L || nvmeTaskCap == 0UL {
                SipAbi.WriteU64(coordVaddr + 0x38UL, 0xDEAD0803UL)
                return
            }

            let expectedCycle = kills + 1UL
            var waitSpins uint64 = 0UL
            while SipAbi.ReadU64(NvmeCoordView + 0x58UL) != expectedCycle {
                let errCode = SipAbi.ReadU64(NvmeCoordView + 0x20UL)
                if errCode != 0UL && errCode != 1UL {
                    let _ = SipAbi.CapRevoke(nvmeTaskCap, 0UL)
                    SipAbi.WriteU64(coordVaddr + 0x38UL, errCode)
                    return
                }
                SipAbi.SpinPause()
                waitSpins = waitSpins + 1UL
                if (waitSpins & 31UL) == 31UL {
                    let _ = SipAbi.ThreadYield()
                }
            }

            let killSt = SipAbi.CapRevoke(nvmeTaskCap, 0UL)
            if killSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x38UL, 0xDEAD0804UL)
                return
            }

            var canaryVmo uint64 = 0UL
            var canaryAddr uint64 = 0UL
            if SipAbi.VmoCreate(CanaryVmoBytes, out canaryVmo) != 0L || SipAbi.VmoMap(
                0UL,
                canaryVmo,
                CanaryVaddr,
                0UL,
                CanaryVmoBytes,
                SipAbi.ProtReadWrite,
                out canaryAddr
            ) != 0L {
                SipAbi.WriteU64(coordVaddr + 0x38UL, 0xDEAD0805UL)
                return
            }

            let tag = seed ^ (expectedCycle * 0x9E3779B97F4A7C15UL)
            var i uint64 = 0UL
            while i < 2048UL {
                if SipAbi.ReadU64(canaryAddr + (i * 8UL)) != 0UL {
                    corruptions = corruptions + 1UL
                }
                SipAbi.WriteU64(canaryAddr + (i * 8UL), tag ^ i)
                i = i + 1UL
            }
            SipAbi.MemoryFence()
            i = 0UL
            while i < 2048UL {
                if SipAbi.ReadU64(canaryAddr + (i * 8UL)) != (tag ^ i) {
                    corruptions = corruptions + 1UL
                }
                i = i + 1UL
            }
            let _ = SipAbi.CapRevoke(canaryVmo, 1UL)

            kills = kills + 1UL
            SipAbi.WriteU64(coordVaddr + 0x28UL, kills)
            SipAbi.WriteU64(coordVaddr + 0x30UL, corruptions)
            SipAbi.MemoryFence()

            if SipAbi.RingSignal(supEp) != 0L {
                SipAbi.WriteU64(coordVaddr + 0x38UL, 0xDEAD0806UL)
                return
            }
        }

        SipAbi.WriteU64(coordVaddr + 0x38UL, 1UL)
        SipAbi.MemoryFence()
    }

    /// Inspects a frozen 4-thread task from Ring 3, verifies halted heartbeats, TrapFrame registers, and VMO data, then kills via CapRevoke.
    /// @param coordVaddr Coordination VMO virtual base address.
    private func RunFrozenTaskInspector(coordVaddr uint64) void {
        let supEp = SipAbi.ReadU64(coordVaddr + 0x00UL)
        let twoMsTicks = SipAbi.ReadU64(coordVaddr + 0x18UL)

        SipAbi.WriteU64(coordVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()

        var waitIdx uint64 = 0UL
        var frozenTaskCap uint64 = 0UL
        var recvSt = SipAbi.HandleTransferRecv(supEp, out frozenTaskCap)
        while recvSt == -9L {
            if SipAbi.WaitSetWait(0UL, supEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx) != 0L {
                SipAbi.WriteU64(coordVaddr + 0x60UL, 0xDEAD0901UL)
                return
            }
            recvSt = SipAbi.HandleTransferRecv(supEp, out frozenTaskCap)
        }
        if recvSt != 0L || frozenTaskCap == 0UL {
            SipAbi.WriteU64(coordVaddr + 0x60UL, 0xDEAD0902UL)
            return
        }

        let hb0Before = SipAbi.ReadU64(TargetSharedView + 0x08UL)
        let hb1Before = SipAbi.ReadU64(TargetSharedView + 0x10UL)
        let hb2Before = SipAbi.ReadU64(TargetSharedView + 0x18UL)
        let hb3Before = SipAbi.ReadU64(TargetSharedView + 0x20UL)

        let _ = SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, twoMsTicks, out waitIdx)

        let hb0After = SipAbi.ReadU64(TargetSharedView + 0x08UL)
        let hb1After = SipAbi.ReadU64(TargetSharedView + 0x10UL)
        let hb2After = SipAbi.ReadU64(TargetSharedView + 0x18UL)
        let hb3After = SipAbi.ReadU64(TargetSharedView + 0x20UL)

        let haltedOk = hb0Before > 0UL &&
            hb1Before >= 64UL &&
            hb2Before >= 64UL &&
            hb3Before >= 64UL &&
            hb0Before == hb0After &&
            hb1Before == hb1After &&
            hb2Before == hb2After &&
            hb3Before == hb3After

        let faultSlot = SnapshotRingView + 0x40UL
        let faultKind = uint64(SipAbi.ReadU32(faultSlot + 0x08UL))
        let faultRip = SipAbi.ReadU64(faultSlot + 0x10UL)
        let faultAddr = SipAbi.ReadU64(faultSlot + 0x18UL)
        let faultToken = SipAbi.ReadU64(faultSlot + 0x20UL)

        let snap = SnapshotRingView + 0x400UL
        let snapRbx = SipAbi.ReadU64(snap + 0x18UL)
        let snapR12 = SipAbi.ReadU64(snap + 0x58UL)
        let snapR13 = SipAbi.ReadU64(snap + 0x60UL)
        let snapR14 = SipAbi.ReadU64(snap + 0x68UL)
        let snapR15 = SipAbi.ReadU64(snap + 0x70UL)
        let snapVec = SipAbi.ReadU64(snap + 0x78UL)
        let snapRip = SipAbi.ReadU64(snap + 0x88UL)
        let snapToken = SipAbi.ReadU64(snap + 0xB0UL)
        let snapThreads = uint64(SipAbi.ReadU32(snap + 0xBCUL))

        let expectedRip = SipAbi.ReadU64(TargetSharedView + 0x00UL)
        let ripMatch = expectedRip != 0UL &&
            faultRip == expectedRip &&
            snapRip == expectedRip &&
            faultKind == 14UL &&
            snapVec == 14UL &&
            faultAddr == ExpectedFaultAddr &&
            faultToken != 0UL &&
            snapToken == faultToken

        let gprMatch = snapRbx == ExpectedRbx &&
            snapR12 == ExpectedR12 &&
            snapR13 == ExpectedR13 &&
            snapR14 == ExpectedR14 &&
            snapR15 == ExpectedR15

        let vmoMatch = SipAbi.ReadU64(TargetSharedView + 0x40UL) == ExpectedPayload0 && SipAbi.ReadU64(
            TargetSharedView + 0x48UL
        ) == ExpectedPayload1

        SipAbi.WriteU64(
            coordVaddr + 0x28UL,
            if haltedOk {
                snapThreads
            } else {
                0UL
            }
        )
        SipAbi.WriteU64(
            coordVaddr + 0x30UL,
            if ripMatch {
                1UL
            } else {
                0UL
            }
        )
        SipAbi.WriteU64(
            coordVaddr + 0x38UL,
            if gprMatch {
                1UL
            } else {
                0UL
            }
        )
        SipAbi.WriteU64(
            coordVaddr + 0x50UL,
            if vmoMatch {
                1UL
            } else {
                0UL
            }
        )
        SipAbi.WriteU64(coordVaddr + 0x58UL, faultToken)
        SipAbi.WriteU64(coordVaddr + 0x40UL, 1UL)
        SipAbi.MemoryFence()

        while SipAbi.ReadU64(coordVaddr + 0x48UL) == 0UL {
            let _ = SipAbi.ThreadYield()
        }

        let termSt = SipAbi.CapRevoke(frozenTaskCap, 0UL)
        if termSt != 0L {
            SipAbi.WriteU64(coordVaddr + 0x60UL, 0xDEAD0903UL)
            return
        }

        SipAbi.WriteU64(coordVaddr + 0x60UL, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(supEp)
    }
}
