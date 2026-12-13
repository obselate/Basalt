package Basalt.Sip.Supervisor

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 G# Supervisor SIP monitoring fault channels and respawning crashed worker services across consecutive rounds.
public shared class SupervisorProgram {
    /// Worker mode selector passed to respawned healthy worker instances.
    public const RespawnHealthyMode uint64 = 3UL

    /// Number of consecutive crash, fault-notification, and Ring-3 respawn cycles verified per run.
    public const RoundCount uint64 = 4UL

    /// Root supervisor role executing boot self-check (child creation, bootstrap channel, VMO transfer, and selective VMO ops).
    public const RoleBootSelfCheck uint64 = 10UL

    /// Root supervisor role executing autonomous Ring-3 NVMe launch and two consecutive post-crash driver replacements.
    public const RoleAutonomousNvmeLifecycle uint64 = 11UL

    /// Root supervisor role launching the immutable frozen-ABI compatibility client ABIV1.EXE purely from Ring 3.
    public const RoleAbiBinaryCompatV1 uint64 = 12UL

    /// 8-byte ASCII image tag identifying NVME.EXE in BasaltBootInfo.
    public const ImageTagNvme uint64 = 0x00000000454D564EUL

    /// 8-byte ASCII image tag identifying ABIV1.EXE in BasaltBootInfo.
    public const ImageTagAbiV1 uint64 = 0x0000003156494241UL

    /// Returns the starting Ring-3 virtual address of SupSelfTestChildStart.
    /// @returns Starting address of the raw self-test child payload.
    @DllImport("sip_abi", EntryPoint: "SupGetSelfTestChildStart")
    public func GetSelfTestChildStart() uint64;

    /// Returns the exclusive ending Ring-3 virtual address of SupSelfTestChildEnd.
    /// @returns Exclusive end address of the raw self-test child payload.
    @DllImport("sip_abi", EntryPoint: "SupGetSelfTestChildEnd")
    public func GetSelfTestChildEnd() uint64;

    /// Entry point invoked by SipStart with coordination or BasaltBootInfo and fault-ring or result VMO virtual addresses.
    /// @param coordVaddr Virtual base address of the coordination VMO or read-only BasaltBootInfo VMO.
    /// @param faultRingVaddr Virtual base address of the fault channel ring VMO or root supervisor result VMO.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(coordVaddr uint64, faultRingVaddr uint64) void {
        if SipAbi.ReadU64(coordVaddr + 0x00UL) == SipAbi.BootInfoMagic {
            RunRootBootSupervisor(coordVaddr, faultRingVaddr)
            return
        }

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
        let role = SipAbi.ReadU64(coordVaddr + 0x68UL)
        if role == 1UL {
            RunChaosDmaRestartLoop(coordVaddr, ctrlEp, respawnEntry, targetRounds, spawnMode)
            return
        }
        if role == 2UL {
            RunFreezeOnFaultForwarder(coordVaddr, faultRingVaddr, faultEp, ctrlEp)
            return
        }

        SipAbi.WriteU64(coordVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()

        var round uint64 = 0UL
        while round < targetRounds {
            var faultTask uint64 = 0UL
            var faultKind uint64 = 0UL
            var faultAddr uint64 = 0UL
            var frozenToken uint64 = 0UL
            if !DrainNextFaultRecord(
                faultEp,
                faultRingVaddr,
                out faultTask,
                out faultKind,
                out faultAddr,
                out frozenToken
            ) {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0001UL)
                return
            }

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

            var waitIdx uint64 = 0UL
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

    /// Runs Stage 6 Gate 2 continuous chaos restart supervision over targetRounds mid-DMA NVMe driver cycles.
    /// @param coordVaddr Virtual base address of the supervisor coordination VMO.
    /// @param ctrlEp Control channel endpoint exchanging replacement Task handles with the host harness.
    /// @param respawnEntry Entry instruction pointer of NvmeDriver.gs.
    /// @param targetRounds Total restart cycles to complete (1,000 in Stage 6).
    /// @param spawnMode Execution mode selector passed to NvmeDriver.gs (Mode 4).
    private func RunChaosDmaRestartLoop(
        coordVaddr uint64,
        ctrlEp uint64,
        respawnEntry uint64,
        targetRounds uint64,
        spawnMode uint64
    ) void {
        let inspectorEp = SipAbi.ReadU64(coordVaddr + 0x70UL)
        SipAbi.WriteU64(coordVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()

        var round uint64 = 0UL
        while round < targetRounds {
            var waitIdx uint64 = 0UL
            var taskCap uint64 = 0UL
            var recvSt = SipAbi.HandleTransferRecv(ctrlEp, out taskCap)
            while recvSt == -9L {
                let wSt = SipAbi.WaitSetWait(0UL, ctrlEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
                if wSt != 0L {
                    SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0101UL)
                    return
                }
                recvSt = SipAbi.HandleTransferRecv(ctrlEp, out taskCap)
            }
            if recvSt != 0L || taskCap == 0UL {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0102UL)
                return
            }

            var thCap uint64 = 0UL
            let spSt = SipAbi.ThreadSpawn(taskCap, respawnEntry, 0UL, spawnMode, out thCap)
            if spSt != 0L || thCap == 0UL {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0103UL)
                return
            }
            let _ = SipAbi.CapRevoke(thCap, 0UL)

            var slotTok uint64 = 0UL
            let sendSt = SipAbi.HandleTransferSend(inspectorEp, taskCap, out slotTok)
            if sendSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0104UL)
                return
            }

            let ackSt = SipAbi.WaitSetWait(0UL, inspectorEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
            if ackSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0105UL)
                return
            }

            round = round + 1UL
            SipAbi.WriteU64(coordVaddr + 0x58UL, round)
            SipAbi.MemoryFence()

            let sigSt = SipAbi.RingSignal(ctrlEp)
            if sigSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0106UL)
                return
            }
        }

        SipAbi.WriteU64(coordVaddr + 0x50UL, 1UL)
        SipAbi.MemoryFence()
    }

    /// Runs Stage 6 Gate 3 FreezeOnFault supervision, forwarding frozen task capabilities to the Ring-3 inspector SIP.
    /// @param coordVaddr Virtual base address of the supervisor coordination VMO.
    /// @param faultRingVaddr Virtual base address of the fault channel ring VMO.
    /// @param faultEp Fault channel endpoint receiving FaultRecords from Ring 0.
    /// @param ctrlEp Control channel endpoint supplying the frozen target Task capability.
    private func RunFreezeOnFaultForwarder(
        coordVaddr uint64,
        faultRingVaddr uint64,
        faultEp uint64,
        ctrlEp uint64
    ) void {
        let inspectorEp = SipAbi.ReadU64(coordVaddr + 0x70UL)
        SipAbi.WriteU64(coordVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()

        var waitIdx uint64 = 0UL
        var faultTask uint64 = 0UL
        var faultKind uint64 = 0UL
        var faultAddr uint64 = 0UL
        var frozenToken uint64 = 0UL
        if !DrainNextFaultRecord(
            faultEp,
            faultRingVaddr,
            out faultTask,
            out faultKind,
            out faultAddr,
            out frozenToken
        ) {
            SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0201UL)
            return
        }
        if frozenToken == 0UL {
            SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0202UL)
            return
        }

        SipAbi.WriteU64(coordVaddr + 0x28UL, faultTask)
        SipAbi.WriteU64(coordVaddr + 0x30UL, faultKind)
        SipAbi.WriteU64(coordVaddr + 0x38UL, faultAddr)
        SipAbi.WriteU64(coordVaddr + 0x40UL, frozenToken)
        SipAbi.WriteU64(coordVaddr + 0x48UL, 1UL)
        SipAbi.MemoryFence()

        if SipAbi.RingSignal(ctrlEp) != 0L {
            SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0203UL)
            return
        }

        var frozenTaskCap uint64 = 0UL
        var recvSt = SipAbi.HandleTransferRecv(ctrlEp, out frozenTaskCap)
        while recvSt == -9L {
            if SipAbi.WaitSetWait(0UL, ctrlEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx) != 0L {
                SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0204UL)
                return
            }
            recvSt = SipAbi.HandleTransferRecv(ctrlEp, out frozenTaskCap)
        }
        if recvSt != 0L || frozenTaskCap == 0UL {
            SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0205UL)
            return
        }

        var slotTok uint64 = 0UL
        if SipAbi.HandleTransferSend(inspectorEp, frozenTaskCap, out slotTok) != 0L {
            SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0206UL)
            return
        }

        if SipAbi.WaitSetWait(0UL, inspectorEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx) != 0L {
            SipAbi.WriteU64(coordVaddr + 0x50UL, 0xDEAD0207UL)
            return
        }

        SipAbi.WriteU64(coordVaddr + 0x58UL, 1UL)
        SipAbi.WriteU64(coordVaddr + 0x50UL, 1UL)
        SipAbi.MemoryFence()
    }

    /// Waits for and drains the next unread FaultRecord from <paramref name="faultRingVaddr"/> by advancing ReadSeq.
    /// @param faultEp Fault channel endpoint handle.
    /// @param faultRingVaddr Mapped fault channel ring VMO virtual base address.
    /// @param outTask Receives FaultRecord.FaultingTask.
    /// @param outKind Receives FaultRecord.FaultKind.
    /// @param outAddr Receives FaultRecord.FaultAddress.
    /// @param outFrozenToken Receives FaultRecord.FrozenStateHandle.
    /// @returns True when one record was drained and ReadSeq advanced.
    private func DrainNextFaultRecord(
        faultEp uint64,
        faultRingVaddr uint64,
        out outTask uint64,
        out outKind uint64,
        out outAddr uint64,
        out outFrozenToken uint64
    ) bool {
        outTask = 0UL
        outKind = 0UL
        outAddr = 0UL
        outFrozenToken = 0UL

        let readSeq = SipAbi.ReadU32(faultRingVaddr + 0x04UL)
        var writeSeq = SipAbi.ReadU32(faultRingVaddr + 0x00UL)
        while readSeq == writeSeq {
            var waitIdx uint64 = 0UL
            if SipAbi.WaitSetWait(0UL, faultEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx) != 0L {
                return false
            }
            SipAbi.MemoryFence()
            writeSeq = SipAbi.ReadU32(faultRingVaddr + 0x00UL)
        }

        let rawMask = SipAbi.ReadU32(faultRingVaddr + 0x08UL)
        let capMask = if rawMask != 0U {
            uint64(rawMask)
        } else {
            15UL
        }
        let faultSlot = faultRingVaddr + 0x40UL + ((uint64(readSeq) & capMask) * 48UL)
        outTask = SipAbi.ReadU64(faultSlot + 0x00UL)
        outKind = uint64(SipAbi.ReadU32(faultSlot + 0x08UL))
        outAddr = SipAbi.ReadU64(faultSlot + 0x18UL)
        outFrozenToken = SipAbi.ReadU64(faultSlot + 0x20UL)
        SipAbi.WriteU32(faultRingVaddr + 0x04UL, readSeq + 1U)
        SipAbi.MemoryFence()
        return true
    }

    /// Dispatches autonomous root Ring-3 supervisor roles bootstrapped solely from BasaltBootInfo v1.
    /// @param bootInfoVaddr Virtual base address of the read-only BasaltBootInfo VMO.
    /// @param resultVaddr Virtual base address of the 4 KiB result telemetry VMO.
    private func RunRootBootSupervisor(bootInfoVaddr uint64, resultVaddr uint64) void {
        let abiVersion = SipAbi.ReadU32(bootInfoVaddr + 0x08UL)
        let headerBytes = SipAbi.ReadU32(bootInfoVaddr + 0x0CUL)
        let tscHz = SipAbi.ReadU64(bootInfoVaddr + 0x10UL)
        let cpuCount = SipAbi.ReadU32(bootInfoVaddr + 0x18UL)
        let role = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x38UL))
        let seed = SipAbi.ReadU64(bootInfoVaddr + 0x48UL)
        if abiVersion != 1U || headerBytes != 128U || tscHz == 0UL || cpuCount == 0U {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1001UL)
            SipAbi.MemoryFence()
            return
        }

        if role == RoleBootSelfCheck {
            RunBootSelfCheck(tscHz, seed, resultVaddr)
            return
        }
        if role == RoleAutonomousNvmeLifecycle {
            RunAutonomousNvmeLifecycle(bootInfoVaddr, seed, resultVaddr)
            return
        }
        if role == RoleAbiBinaryCompatV1 {
            RunAbiBinaryCompatV1(bootInfoVaddr, seed, resultVaddr)
            return
        }

        SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1002UL)
        SipAbi.MemoryFence()
    }

    /// Verifies selective VmoProtect/VmoUnmap and autonomous Ring-3 child launch with atomic bootstrap channel handoff.
    /// @param tscHz Calibrated TSC frequency from BasaltBootInfoHeader.
    /// @param seed Deterministic boot seed.
    /// @param resultVaddr Result VMO virtual base address.
    private func RunBootSelfCheck(tscHz uint64, seed uint64, resultVaddr uint64) void {
        let scratchBase uint64 = 0x0000008005000000UL
        var scratchVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(8192UL, out scratchVmo) != 0L || SipAbi.VmoMap(
            0UL,
            scratchVmo,
            scratchBase,
            0UL,
            8192UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1101UL)
            SipAbi.MemoryFence()
            return
        }

        SipAbi.WriteU64(scratchBase + 0x0000UL, 0x1122334455667788UL)
        SipAbi.WriteU64(scratchBase + 0x1000UL, 0x99AABBCCDDEEFF00UL)
        if SipAbi.VmoProtect(0UL, scratchVmo, scratchBase, 0UL, 8192UL, SipAbi.ProtRead) != 0L || SipAbi.ReadU64(
            scratchBase + 0x0000UL
        ) != 0x1122334455667788UL ||
            SipAbi.ReadU64(scratchBase + 0x1000UL) != 0x99AABBCCDDEEFF00UL || SipAbi.VmoProtect(
            0UL,
            scratchVmo,
            scratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite
        ) != 0L {
            let _ = SipAbi.CapRevoke(scratchVmo, 1UL)
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1102UL)
            SipAbi.MemoryFence()
            return
        }
        SipAbi.WriteU64(scratchBase + 0x0000UL, 0xAA55AA5512345678UL)
        if SipAbi.VmoUnmap(0UL, scratchVmo, scratchBase, 0UL, 4096UL) != 0L || SipAbi.ReadU64(
            scratchBase + 0x1000UL
        ) != 0x99AABBCCDDEEFF00UL ||
            SipAbi.VmoUnmap(0UL, scratchVmo, scratchBase + 0x1000UL, 4096UL, 4096UL) != 0L || SipAbi.CapRevoke(
            scratchVmo,
            1UL
        ) != 0L {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1103UL)
            SipAbi.MemoryFence()
            return
        }

        var bootRing uint64 = 0UL
        var supEp uint64 = 0UL
        var childEp uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out bootRing) != 0L || SipAbi.ChannelCreate(
            bootRing,
            16UL,
            out supEp,
            out childEp
        ) != 0L {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1104UL)
            SipAbi.MemoryFence()
            return
        }

        var childTask uint64 = 0UL
        var childLocalEp uint64 = 0UL
        let flags = SipAbi.TaskFlagBootstrapChannel | SipAbi.TaskFlagFaultTag
        if SipAbi.TaskCreateWithBootstrap(flags, 0UL, childEp, 0xB0070001UL, out childTask, out childLocalEp) != 0L ||
            childLocalEp == 0UL {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1105UL)
            SipAbi.MemoryFence()
            return
        }

        let codeStart = GetSelfTestChildStart()
        let codeLen = GetSelfTestChildEnd() - codeStart
        let codeScratch uint64 = 0x0000008006000000UL
        let childCodeBase uint64 = 0x0000000000400000UL
        var codeVmo uint64 = 0UL
        if codeLen == 0UL || codeLen > 4096UL || SipAbi.VmoCreate(4096UL, out codeVmo) != 0L || SipAbi.VmoMap(
            0UL,
            codeVmo,
            codeScratch,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1106UL)
            SipAbi.MemoryFence()
            return
        }
        var b uint64 = 0UL
        while b < codeLen {
            SipAbi.WriteU8(codeScratch + b, SipAbi.ReadU8(codeStart + b))
            b = b + 1UL
        }
        SipAbi.MemoryFence()
        if SipAbi.VmoUnmap(0UL, codeVmo, codeScratch, 0UL, 4096UL) != 0L || SipAbi.VmoMap(
            childTask,
            codeVmo,
            childCodeBase,
            0UL,
            4096UL,
            SipAbi.ProtReadExec,
            out mapped
        ) != 0L {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1107UL)
            SipAbi.MemoryFence()
            return
        }

        let sharedBase uint64 = 0x0000008007000000UL
        var sharedVmo uint64 = 0UL
        var sharedGrant uint64 = 0UL
        let magic = seed ^ 0xCAFEBABE12345678UL
        if SipAbi.VmoCreate(4096UL, out sharedVmo) != 0L || SipAbi.VmoMap(
            0UL,
            sharedVmo,
            sharedBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(
            sharedVmo,
            SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out sharedGrant
        ) != 0L {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1108UL)
            SipAbi.MemoryFence()
            return
        }
        SipAbi.WriteU64(sharedBase + 0x00UL, magic)
        SipAbi.WriteU64(sharedBase + 0x08UL, 0UL)
        SipAbi.MemoryFence()

        var childThread uint64 = 0UL
        var slotTok uint64 = 0UL
        var waitIdx uint64 = 0UL
        if SipAbi.ThreadSpawn(childTask, childCodeBase, 0UL, childLocalEp, out childThread) != 0L ||
            SipAbi.HandleTransferSend(supEp, sharedGrant, out slotTok) != 0L || SipAbi.WaitSetWait(
            0UL,
            supEp,
            1UL,
            SipAbi.WaitAny,
            SipAbi.NoDeadline,
            out waitIdx
        ) != 0L {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1109UL)
            SipAbi.MemoryFence()
            return
        }

        SipAbi.MemoryFence()
        let replyOk = SipAbi.ReadU64(sharedBase + 0x08UL) == (magic ^ 0xBA5A170000000001UL)
        let _ = SipAbi.WaitSetWait(0UL, childThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
        let _ = SipAbi.CapRevoke(childThread, 0UL)
        let _ = SipAbi.CapRevoke(childTask, 0UL)
        let _ = SipAbi.CapRevoke(supEp, 0UL)
        let _ = SipAbi.CapRevoke(bootRing, 1UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, sharedVmo, sharedBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)

        if !replyOk {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD110AUL)
            SipAbi.MemoryFence()
            return
        }

        SipAbi.WriteU64(resultVaddr + 0x08UL, tscHz)
        SipAbi.WriteU64(resultVaddr + 0x10UL, 1UL)
        SipAbi.WriteU64(resultVaddr + 0x18UL, 1UL)
        SipAbi.WriteU64(resultVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()
        SipAbi.WriteU64(resultVaddr + 0x00UL, 1UL)
        SipAbi.MemoryFence()
    }

    /// Locates the NVMe root DeviceCap and NVME.EXE image in BasaltBootInfo, then executes 3 autonomous Ring-3 launches (2 crash replacements).
    /// @param bootInfoVaddr Virtual base address of the read-only BasaltBootInfo VMO.
    /// @param seed Deterministic run seed.
    /// @param resultVaddr Virtual base address of the 4 KiB result telemetry VMO.
    private func RunAutonomousNvmeLifecycle(bootInfoVaddr uint64, seed uint64, resultVaddr uint64) void {
        var rootDevCap uint64 = 0UL
        var bar0Size uint64 = 0UL
        var msixVectors uint64 = 0UL
        if !FindNvmeBootDevice(bootInfoVaddr, out rootDevCap, out bar0Size, out msixVectors) {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1201UL)
            SipAbi.MemoryFence()
            return
        }

        var nvmeImgVmo uint64 = 0UL
        var nvmeImgBytes uint64 = 0UL
        if !FindBootImage(bootInfoVaddr, ImageTagNvme, out nvmeImgVmo, out nvmeImgBytes) {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1202UL)
            SipAbi.MemoryFence()
            return
        }

        let faultRingBase uint64 = 0x0000008008000000UL
        let coordBase uint64 = 0x0000008009000000UL
        let trackedBuf = resultVaddr + 0x200UL
        var faultRingVmo uint64 = 0UL
        var faultEp uint64 = 0UL
        var faultPeerEp uint64 = 0UL
        var coordVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out faultRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            faultRingVmo,
            faultRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(faultRingVmo, 16UL, out faultEp, out faultPeerEp) != 0L || SipAbi.VmoCreate(
            4096UL,
            out coordVmo
        ) != 0L ||
            SipAbi.VmoMap(0UL, coordVmo, coordBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1203UL)
            SipAbi.MemoryFence()
            return
        }

        let leaseRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer |
        SipAbi.RightsManage
        var totalIrqs uint64 = 0UL
        var faultsMatched uint64 = 0UL
        var iovaRecycleAll uint64 = 1UL
        var inst uint64 = 1UL
        while inst <= 3UL {
            var z uint64 = 0UL
            while z < 128UL {
                SipAbi.WriteU64(coordBase + z, 0UL)
                z = z + 8UL
            }
            SipAbi.WriteU64(coordBase + 0x00UL, inst)
            SipAbi.WriteU64(coordBase + 0x08UL, seed)
            SipAbi.WriteU64(coordBase + 0x10UL, bar0Size)
            SipAbi.WriteU64(coordBase + 0x18UL, msixVectors)
            SipAbi.MemoryFence()

            let launchTag = 0x5000UL + inst
            var trackedCount uint64 = 0UL
            var childTask uint64 = 0UL
            var childThread uint64 = 0UL
            var supBootEp uint64 = 0UL
            var bootRingVmo uint64 = 0UL
            if !Ring3PeChildLauncher.LaunchPeChild(
                nvmeImgVmo,
                nvmeImgBytes,
                0UL,
                faultEp,
                launchTag,
                trackedBuf,
                out trackedCount,
                out childTask,
                out childThread,
                out supBootEp,
                out bootRingVmo
            ) {
                SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1210UL + inst)
                SipAbi.MemoryFence()
                return
            }

            var derivedDevCap uint64 = 0UL
            var coordGrant uint64 = 0UL
            var slotTok uint64 = 0UL
            if SipAbi.CapGrant(rootDevCap, leaseRights, out derivedDevCap) != 0L || SipAbi.VmoGrant(
                coordVmo,
                SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
                out coordGrant
            ) != 0L ||
                SipAbi.HandleTransferSend(supBootEp, derivedDevCap, out slotTok) != 0L || SipAbi.HandleTransferSend(
                supBootEp,
                coordGrant,
                out slotTok
            ) != 0L {
                Ring3PeChildLauncher.CleanupTrackedVmos(trackedBuf, trackedCount)
                let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
                let _ = SipAbi.CapRevoke(childThread, 0UL)
                let _ = SipAbi.CapRevoke(childTask, 0UL)
                let _ = SipAbi.CapRevoke(supBootEp, 0UL)
                let _ = SipAbi.CapRevoke(bootRingVmo, 1UL)
                SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1220UL + inst)
                SipAbi.MemoryFence()
                return
            }

            var waitIdx uint64 = 0UL
            if SipAbi.WaitSetWait(0UL, supBootEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx) != 0L {
                SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1230UL + inst)
                SipAbi.MemoryFence()
                return
            }
            SipAbi.MemoryFence()
            if SipAbi.ReadU64(coordBase + 0x20UL) != 1UL {
                SipAbi.WriteU64(resultVaddr + 0x08UL, SipAbi.ReadU64(coordBase + 0x20UL))
                SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1240UL + inst)
                SipAbi.MemoryFence()
                return
            }
            totalIrqs = totalIrqs + SipAbi.ReadU64(coordBase + 0x40UL) + SipAbi.ReadU64(coordBase + 0x48UL)
            if SipAbi.ReadU64(coordBase + 0x50UL) != 1UL {
                iovaRecycleAll = 0UL
            }

            if inst < 3UL {
                var faultTask uint64 = 0UL
                var faultKind uint64 = 0UL
                var faultAddr uint64 = 0UL
                var frozenToken uint64 = 0UL
                if !DrainNextFaultRecord(
                    faultEp,
                    faultRingBase,
                    out faultTask,
                    out faultKind,
                    out faultAddr,
                    out frozenToken
                ) ||
                    faultTask != launchTag ||
                    faultKind != 14UL ||
                    faultAddr != 0x0FE0UL {
                    SipAbi.WriteU64(resultVaddr + 0x08UL, faultTask)
                    SipAbi.WriteU64(resultVaddr + 0x10UL, faultKind)
                    SipAbi.WriteU64(resultVaddr + 0x18UL, faultAddr)
                    SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1250UL + inst)
                    SipAbi.MemoryFence()
                    return
                }
                faultsMatched = faultsMatched + 1UL
            }

            let _ = SipAbi.WaitSetWait(0UL, childThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
            if SipAbi.CapRevoke(rootDevCap, 0UL) != 0L {
                SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1260UL + inst)
                SipAbi.MemoryFence()
                return
            }
            let _ = SipAbi.CapRevoke(childThread, 0UL)
            let _ = SipAbi.CapRevoke(childTask, 0UL)
            let _ = SipAbi.CapRevoke(supBootEp, 0UL)
            let _ = SipAbi.CapRevoke(bootRingVmo, 1UL)
            Ring3PeChildLauncher.CleanupTrackedVmos(trackedBuf, trackedCount)
            inst = inst + 1UL
        }

        let _ = SipAbi.CapRevoke(faultEp, 0UL)
        let _ = SipAbi.CapRevoke(faultPeerEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, faultRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, coordVmo, coordBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(coordVmo, 1UL)

        SipAbi.WriteU64(resultVaddr + 0x08UL, 2UL)
        SipAbi.WriteU64(resultVaddr + 0x10UL, totalIrqs)
        SipAbi.WriteU64(resultVaddr + 0x18UL, iovaRecycleAll)
        SipAbi.WriteU64(resultVaddr + 0x20UL, faultsMatched)
        SipAbi.WriteU64(resultVaddr + 0x28UL, 0UL)
        SipAbi.MemoryFence()
        SipAbi.WriteU64(resultVaddr + 0x00UL, 1UL)
        SipAbi.MemoryFence()
    }

    /// Launches the immutable frozen-ABI compatibility binary ABIV1.EXE from Ring 3 with a derived DeviceCap lease.
    /// @param bootInfoVaddr Virtual base address of the read-only BasaltBootInfo VMO.
    /// @param seed Deterministic run seed.
    /// @param resultVaddr Virtual base address of the 4 KiB result telemetry VMO.
    private func RunAbiBinaryCompatV1(bootInfoVaddr uint64, seed uint64, resultVaddr uint64) void {
        var rootDevCap uint64 = 0UL
        var bar0Size uint64 = 0UL
        var msixVectors uint64 = 0UL
        if !FindNvmeBootDevice(bootInfoVaddr, out rootDevCap, out bar0Size, out msixVectors) {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1301UL)
            SipAbi.MemoryFence()
            return
        }

        var abiImgVmo uint64 = 0UL
        var abiImgBytes uint64 = 0UL
        if !FindBootImage(bootInfoVaddr, ImageTagAbiV1, out abiImgVmo, out abiImgBytes) {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1302UL)
            SipAbi.MemoryFence()
            return
        }

        let bootInfoVmoHandle = SipAbi.ReadU64(bootInfoVaddr + 0x20UL)
        let clientResBase uint64 = 0x0000008009000000UL
        let trackedBuf = resultVaddr + 0x200UL
        var clientResVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out clientResVmo) != 0L || SipAbi.VmoMap(
            0UL,
            clientResVmo,
            clientResBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1303UL)
            SipAbi.MemoryFence()
            return
        }
        var z uint64 = 0UL
        while z < 128UL {
            SipAbi.WriteU64(clientResBase + z, 0UL)
            z = z + 8UL
        }
        SipAbi.WriteU64(clientResBase + 0x60UL, seed)
        SipAbi.WriteU64(clientResBase + 0x68UL, bar0Size)
        SipAbi.WriteU64(clientResBase + 0x70UL, msixVectors)
        SipAbi.MemoryFence()

        var trackedCount uint64 = 0UL
        var childTask uint64 = 0UL
        var childThread uint64 = 0UL
        var supBootEp uint64 = 0UL
        var bootRingVmo uint64 = 0UL
        if !Ring3PeChildLauncher.LaunchPeChild(
            abiImgVmo,
            abiImgBytes,
            SipAbi.TaskFlagPicoProcess,
            0UL,
            0xAB100001UL,
            trackedBuf,
            out trackedCount,
            out childTask,
            out childThread,
            out supBootEp,
            out bootRingVmo
        ) {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1304UL)
            SipAbi.MemoryFence()
            return
        }

        let leaseRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer |
        SipAbi.RightsManage
        var derivedDevCap uint64 = 0UL
        var resGrant uint64 = 0UL
        var bootGrant uint64 = 0UL
        var slotTok uint64 = 0UL
        if SipAbi.CapGrant(rootDevCap, leaseRights, out derivedDevCap) != 0L || SipAbi.VmoGrant(
            clientResVmo,
            SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out resGrant
        ) != 0L ||
            SipAbi.VmoGrant(
            bootInfoVmoHandle,
            SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out bootGrant
        ) != 0L ||
            SipAbi.HandleTransferSend(supBootEp, resGrant, out slotTok) != 0L || SipAbi.HandleTransferSend(
            supBootEp,
            bootGrant,
            out slotTok
        ) != 0L ||
            SipAbi.HandleTransferSend(supBootEp, derivedDevCap, out slotTok) != 0L {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1305UL)
            SipAbi.MemoryFence()
            return
        }

        var waitIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, supBootEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
        let _ = SipAbi.WaitSetWait(0UL, childThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
        SipAbi.MemoryFence()

        let statusWord = SipAbi.ReadU64(clientResBase + 0x00UL)
        let callsVerified = SipAbi.ReadU64(clientResBase + 0x08UL)
        let statusChecks = SipAbi.ReadU64(clientResBase + 0x10UL)
        let layoutOk = SipAbi.ReadU64(clientResBase + 0x18UL)
        let regLeaks = SipAbi.ReadU64(clientResBase + 0x20UL)

        let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
        let _ = SipAbi.CapRevoke(childThread, 0UL)
        let _ = SipAbi.CapRevoke(childTask, 0UL)
        let _ = SipAbi.CapRevoke(supBootEp, 0UL)
        let _ = SipAbi.CapRevoke(bootRingVmo, 1UL)
        Ring3PeChildLauncher.CleanupTrackedVmos(trackedBuf, trackedCount)
        let _ = SipAbi.VmoUnmap(0UL, clientResVmo, clientResBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(clientResVmo, 1UL)

        SipAbi.WriteU64(resultVaddr + 0x08UL, callsVerified)
        SipAbi.WriteU64(resultVaddr + 0x10UL, statusChecks)
        SipAbi.WriteU64(resultVaddr + 0x18UL, layoutOk)
        SipAbi.WriteU64(resultVaddr + 0x20UL, regLeaks)
        SipAbi.MemoryFence()
        SipAbi.WriteU64(resultVaddr + 0x00UL, statusWord)
        SipAbi.MemoryFence()
    }

    /// Searches the BasaltBootInfo device directory for the PCIe NVMe controller entry and validates its BAR0 and MSI-X metadata.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @param outRootDevCap Receives the root DeviceCap handle for Call 2 lease delegation.
    /// @param outBar0Size Receives the page-rounded byte length of BAR0.
    /// @param outMsixVectors Receives the hardware MSI-X vector count.
    /// @returns True when a valid NVMe controller descriptor was found.
    private func FindNvmeBootDevice(
        bootInfoVaddr uint64,
        out outRootDevCap uint64,
        out outBar0Size uint64,
        out outMsixVectors uint64
    ) bool {
        outRootDevCap = 0UL
        outBar0Size = 0UL
        outMsixVectors = 0UL

        let devCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x28UL))
        let devTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x2CUL))
        var i uint64 = 0UL
        while i < devCount {
            let entry = bootInfoVaddr + devTableOff + (i * 128UL)
            let classRev = SipAbi.ReadU32(entry + 0x10UL)
            if (classRev >> 8) == 0x010802U {
                let rootCap = SipAbi.ReadU64(entry + 0x00UL)
                let vendorId = SipAbi.ReadU16(entry + 0x0CUL)
                let msixCount = uint64(SipAbi.ReadU16(entry + 0x14UL))
                let bar0 = SipAbi.ReadU64(entry + 0x28UL)
                let msixExclPages = uint64(SipAbi.ReadU32(entry + 0x5CUL))
                if rootCap != 0UL && vendorId != 0U && bar0 >= 0x4000UL && msixCount >= 2UL && msixExclPages >= 1UL {
                    outRootDevCap = rootCap
                    outBar0Size = bar0
                    outMsixVectors = msixCount
                    return true
                }
            }
            i = i + 1UL
        }
        return false
    }

    /// Searches the BasaltBootInfo staged image directory for <paramref name="nameTag"/>.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @param nameTag 8-byte ASCII image identifier tag.
    /// @param outImageVmo Receives the read-only image VMO handle.
    /// @param outByteLen Receives the exact byte length of the staged binary.
    /// @returns True when a matching image descriptor was found.
    private func FindBootImage(
        bootInfoVaddr uint64,
        nameTag uint64,
        out outImageVmo uint64,
        out outByteLen uint64
    ) bool {
        outImageVmo = 0UL
        outByteLen = 0UL

        let imgCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x30UL))
        let imgTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x34UL))
        var i uint64 = 0UL
        while i < imgCount {
            let entry = bootInfoVaddr + imgTableOff + (i * 32UL)
            if SipAbi.ReadU64(entry + 0x00UL) == nameTag {
                let vmo = SipAbi.ReadU64(entry + 0x08UL)
                let len = SipAbi.ReadU64(entry + 0x10UL)
                if vmo != 0UL && len > 0UL {
                    outImageVmo = vmo
                    outByteLen = len
                    return true
                }
            }
            i = i + 1UL
        }
        return false
    }
}
