package Basalt.Sip.Supervisor

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 G# Supervisor SIP monitoring fault channels and respawning crashed worker services across consecutive rounds.
public shared class SupervisorProgram {
    /// Worker mode selector passed to respawned healthy worker instances.
    public const RespawnHealthyMode uint64 = 3UL

    /// Number of consecutive crash, fault-notification, and Ring-3 respawn cycles verified per run.
    public const RoundCount uint64 = 4UL

    /// Entry point invoked by SipStart with coordination and fault-ring VMO virtual addresses.
    /// @param coordVaddr Virtual base address of the mapped supervisor coordination VMO.
    /// @param faultRingVaddr Virtual base address of the mapped fault channel ring VMO.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(coordVaddr uint64, faultRingVaddr uint64) void {
        let faultEp = SipAbi.ReadU64(coordVaddr + 0x00UL)
        let ctrlEp = SipAbi.ReadU64(coordVaddr + 0x08UL)
        let respawnEntry = SipAbi.ReadU64(coordVaddr + 0x10UL)
        let configuredRounds = SipAbi.ReadU64(coordVaddr + 0x18UL)
        let targetRounds = if configuredRounds != 0UL {
            configuredRounds
        } else {
            RoundCount
        }
        let configuredMode = SipAbi.ReadU64(coordVaddr + 0x60UL)
        let spawnMode = if configuredMode != 0UL {
            configuredMode
        } else {
            RespawnHealthyMode
        }

        SipAbi.WriteU64(coordVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()

        var round uint64 = 0UL
        while round < targetRounds {
            var waitIdx uint64 = 0UL
            let waitFaultSt = SipAbi.WaitSetWait(0UL, faultEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
            if waitFaultSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0001UL)
                return
            }

            let faultSlot = faultRingVaddr + 0x40UL + ((round & 15UL) * 48UL)
            let faultTask = SipAbi.ReadU64(faultSlot + 0x00UL)
            let faultKind = uint64(SipAbi.ReadU32(faultSlot + 0x08UL))
            let faultAddr = SipAbi.ReadU64(faultSlot + 0x18UL)
            let frozenToken = SipAbi.ReadU64(faultSlot + 0x20UL)

            SipAbi.WriteU64(coordVaddr + 0x28UL, faultTask)
            SipAbi.WriteU64(coordVaddr + 0x30UL, faultKind)
            SipAbi.WriteU64(coordVaddr + 0x38UL, faultAddr)
            SipAbi.WriteU64(coordVaddr + 0x40UL, frozenToken)
            SipAbi.WriteU64(coordVaddr + 0x48UL, round + 1UL)
            SipAbi.MemoryFence()

            let sigSt = SipAbi.RingSignal(ctrlEp)
            if sigSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0002UL)
                return
            }

            let waitCtrlSt = SipAbi.WaitSetWait(0UL, ctrlEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
            if waitCtrlSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0003UL)
                return
            }

            var respawnTaskCap uint64 = 0UL
            let recvSt = SipAbi.HandleTransferRecv(ctrlEp, out respawnTaskCap)
            if recvSt != 0L || respawnTaskCap == 0UL {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0004UL)
                return
            }

            let respawnDoneEp = SipAbi.ReadU64(coordVaddr + 0x80UL + (round * 8UL))
            var respawnThreadCap uint64 = 0UL
            let spawnSt = SipAbi.ThreadSpawn(respawnTaskCap, respawnEntry, 0UL, spawnMode, out respawnThreadCap)
            if spawnSt != 0L || respawnThreadCap == 0UL {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0005UL)
                return
            }

            let waitDoneSt = SipAbi.WaitSetWait(0UL, respawnDoneEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
            if waitDoneSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0006UL)
                return
            }

            let waitExitSt = SipAbi.WaitSetWait(
                0UL,
                respawnThreadCap,
                1UL,
                SipAbi.WaitAny,
                SipAbi.NoDeadline,
                out waitIdx
            )
            if waitExitSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0007UL)
                return
            }

            let closeThSt = SipAbi.CapRevoke(respawnThreadCap, 0UL)
            if closeThSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0008UL)
                return
            }

            let closeTaskSt = SipAbi.CapRevoke(respawnTaskCap, 0UL)
            if closeTaskSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0009UL)
                return
            }

            round = round + 1UL
            SipAbi.WriteU64(coordVaddr + 0x58UL, round)
            SipAbi.MemoryFence()
        }

        SipAbi.WriteU64(coordVaddr + 0x50UL, 1UL)
        SipAbi.MemoryFence()
    }
}
