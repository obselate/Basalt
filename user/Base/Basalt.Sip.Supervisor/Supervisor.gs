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

    /// 8-byte ASCII image tag identifying DIAG.EXE in BasaltBootInfo.
    public const ImageTagDiag uint64 = 0x0000000047414944UL

    /// Explicit relocated virtual base address used to prove Ring-3 PE32+ DIR64 relocation on DIAG.EXE.
    public const DiagRelocatedBase uint64 = 0x0000000240000000UL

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
            writeSeq = SipAbi.ReadU32(faultRingVaddr + 0x00UL)
        }
        SipAbi.MemoryFence()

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
        SipAbi.MemoryFence()
        SipAbi.WriteU32(faultRingVaddr + 0x04UL, readSeq + 1U)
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
            RunBootSelfCheck(bootInfoVaddr, tscHz, seed, resultVaddr)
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

    /// Verifies BasaltBootInfo inventory, Call 1 split-and-refill coalescing, child bootstrap IPC, and persistent service wait.
    /// @param bootInfoVaddr Virtual base address of the read-only BasaltBootInfo VMO.
    /// @param tscHz Calibrated TSC frequency from BasaltBootInfoHeader.
    /// @param seed Deterministic boot seed.
    /// @param resultVaddr Result VMO virtual base address.
    private func RunBootSelfCheck(bootInfoVaddr uint64, tscHz uint64, seed uint64, resultVaddr uint64) void {
        SipAbi.WriteU64(resultVaddr + 0x68UL, 0xB0070100UL)
        SipAbi.MemoryFence()
        let verifiedImages = VerifyBootImageInventory(bootInfoVaddr)
        let bootSmoke = SipAbi.ReadU8(bootInfoVaddr + 0x1FUL)
        let minImages = if bootSmoke == 0U {
            5UL
        } else {
            16UL
        }
        if verifiedImages < minImages {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1100UL)
            SipAbi.MemoryFence()
            return
        }
        if bootSmoke == 0U {
            if !ServiceBus.StartInteractiveDesktopServices(bootInfoVaddr, seed, resultVaddr) {
                SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD110DUL)
                SipAbi.MemoryFence()
                return
            }
            let liveServiceEp = SipAbi.ReadU64(resultVaddr + 0x50UL)
            if liveServiceEp == 0UL {
                ServiceBus.ShutdownAllServices()
                SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD110BUL)
                SipAbi.MemoryFence()
                return
            }
            SipAbi.WriteU64(resultVaddr + 0x08UL, tscHz)
            SipAbi.WriteU64(resultVaddr + 0x10UL, 1UL)
            SipAbi.WriteU64(resultVaddr + 0x18UL, 1UL)
            SipAbi.WriteU64(resultVaddr + 0x20UL, 1UL)
            SipAbi.WriteU64(resultVaddr + 0x28UL, verifiedImages)
            SipAbi.WriteU64(resultVaddr + 0x38UL, 0UL)
            SipAbi.MemoryFence()
            SipAbi.WriteU64(resultVaddr + 0x00UL, 1UL)
            SipAbi.MemoryFence()

            var liveWakes uint64 = 0UL
            while SipAbi.ReadU64(resultVaddr + 0x58UL) == 0UL {
                var liveIdx uint64 = 0UL
                let wSt = SipAbi.WaitSetWait(0UL, liveServiceEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out liveIdx)
                if wSt != 0L {
                    ServiceBus.ShutdownAllServices()
                    SipAbi.WriteU64(resultVaddr + 0x38UL, 0xDEAD57C1UL)
                    SipAbi.MemoryFence()
                    return
                }
                liveWakes = liveWakes + 1UL
                SipAbi.WriteU64(resultVaddr + 0x38UL, 0x53564341434B0000UL + liveWakes)
                SipAbi.MemoryFence()
            }
            if SipAbi.ReadU64(resultVaddr + 0x58UL) == 2UL {
                ServiceBus.RunInteractiveSupervisorLoop(liveServiceEp, resultVaddr)
                return
            }
            ServiceBus.ShutdownAllServices()
            return
        }

        let scratchBase uint64 = 0x0000008005000000UL
        var scratchVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(12288UL, out scratchVmo) != 0L || SipAbi.VmoMap(
            0UL,
            scratchVmo,
            scratchBase,
            0UL,
            12288UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1101UL)
            SipAbi.MemoryFence()
            return
        }

        SipAbi.WriteU64(scratchBase + 0x0000UL, 0x1122334455667788UL)
        SipAbi.WriteU64(scratchBase + 0x1000UL, 0x99AABBCCDDEEFF00UL)
        SipAbi.WriteU64(scratchBase + 0x2000UL, 0xCAFEBABE00112233UL)
        if SipAbi.VmoUnmap(0UL, scratchVmo, scratchBase + 0x1000UL, 4096UL, 4096UL) != 0L || SipAbi.VmoMap(
            0UL,
            scratchVmo,
            scratchBase + 0x1000UL,
            4096UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoProtect(0UL, scratchVmo, scratchBase, 0UL, 12288UL, SipAbi.ProtRead) != 0L || SipAbi.ReadU64(
            scratchBase + 0x0000UL
        ) != 0x1122334455667788UL ||
            SipAbi.ReadU64(scratchBase + 0x1000UL) != 0x99AABBCCDDEEFF00UL || SipAbi.ReadU64(
            scratchBase + 0x2000UL
        ) != 0xCAFEBABE00112233UL ||
            SipAbi.VmoProtect(0UL, scratchVmo, scratchBase, 0UL, 4096UL, SipAbi.ProtReadWrite) != 0L {
            let _ = SipAbi.CapRevoke(scratchVmo, 1UL)
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1102UL)
            SipAbi.MemoryFence()
            return
        }
        SipAbi.WriteU64(scratchBase + 0x0000UL, 0xAA55AA5512345678UL)
        if SipAbi.VmoUnmap(0UL, scratchVmo, scratchBase, 0UL, 12288UL) != 0L || SipAbi.CapRevoke(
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
        let closeTaskFirst = SipAbi.CapRevoke(childTask, 0UL)
        let closeTaskRepeat = SipAbi.CapRevoke(childTask, 0UL)
        let _ = SipAbi.CapRevoke(supEp, 0UL)
        let _ = SipAbi.CapRevoke(bootRing, 1UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, sharedVmo, sharedBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)

        if !replyOk || closeTaskFirst != 0L || closeTaskRepeat != -2L {
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD110AUL)
            SipAbi.MemoryFence()
            return
        }

        SipAbi.WriteU64(resultVaddr + 0x68UL, 0xB0070200UL)
        SipAbi.MemoryFence()
        var gopOk uint64 = 0UL
        var gpuOk uint64 = 0UL
        var diagOk uint64 = 0UL
        if !RunBootDiagnostics(bootInfoVaddr, resultVaddr, out gopOk, out gpuOk, out diagOk) {
            SipAbi.WriteU64(resultVaddr + 0x40UL, gopOk)
            SipAbi.WriteU64(resultVaddr + 0x48UL, gpuOk)
            SipAbi.WriteU64(resultVaddr + 0x60UL, diagOk)
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD110CUL)
            SipAbi.MemoryFence()
            return
        }

        var svcBusOk uint64 = 0UL
        var fsPersistedOk uint64 = 0UL
        var shellPipesOk uint64 = 0UL
        var gpuVkOk uint64 = 0UL
        var vkCompOk uint64 = 0UL
        var frameHash uint64 = 0UL
        var picoElfOk uint64 = 0UL
        var picoPeOk uint64 = 0UL
        var picoFrameHash uint64 = 0UL
        var cRustElfOk uint64 = 0UL
        var cWin64PeOk uint64 = 0UL
        var cRustFsOk uint64 = 0UL
        var cRustFrameHash uint64 = 0UL
        var consoleCOk uint64 = 0UL
        var consoleRustOk uint64 = 0UL
        var consoleHash uint64 = 0UL
        var usbXhciOk uint64 = 0UL
        var netIpv4Ok uint64 = 0UL
        var ioDigest uint64 = 0UL
        var dynElfCppOk uint64 = 0UL
        var win64Dx12Ok uint64 = 0UL
        var vendorGpuOk uint64 = 0UL
        var dx12FrameHash uint64 = 0UL
        var scalePacingOk uint64 = 0UL
        var frameP50Us uint64 = 0UL
        var frameP99Us uint64 = 0UL
        var frameP100Us uint64 = 0UL
        if !ServiceBus.BootAndVerifyServices(
            bootInfoVaddr,
            seed,
            resultVaddr,
            out svcBusOk,
            out fsPersistedOk,
            out shellPipesOk,
            out gpuVkOk,
            out vkCompOk,
            out frameHash,
            out picoElfOk,
            out picoPeOk,
            out picoFrameHash,
            out cRustElfOk,
            out cWin64PeOk,
            out cRustFsOk,
            out cRustFrameHash,
            out consoleCOk,
            out consoleRustOk,
            out consoleHash,
            out usbXhciOk,
            out netIpv4Ok,
            out ioDigest,
            out dynElfCppOk,
            out win64Dx12Ok,
            out vendorGpuOk,
            out dx12FrameHash,
            out scalePacingOk,
            out frameP50Us,
            out frameP99Us,
            out frameP100Us
        ) {
            SipAbi.WriteU64(resultVaddr + 0x40UL, gopOk)
            SipAbi.WriteU64(resultVaddr + 0x48UL, gpuOk)
            SipAbi.WriteU64(resultVaddr + 0x60UL, diagOk)
            SipAbi.WriteU64(resultVaddr + 0x68UL, svcBusOk)
            SipAbi.WriteU64(resultVaddr + 0x70UL, fsPersistedOk)
            SipAbi.WriteU64(resultVaddr + 0x78UL, shellPipesOk)
            SipAbi.WriteU64(resultVaddr + 0x80UL, gpuVkOk)
            SipAbi.WriteU64(resultVaddr + 0x88UL, vkCompOk)
            SipAbi.WriteU64(resultVaddr + 0x90UL, frameHash)
            SipAbi.WriteU64(resultVaddr + 0x98UL, picoElfOk)
            SipAbi.WriteU64(resultVaddr + 0xA0UL, picoPeOk)
            SipAbi.WriteU64(resultVaddr + 0xA8UL, picoFrameHash)
            SipAbi.WriteU64(resultVaddr + 0xB0UL, cRustElfOk)
            SipAbi.WriteU64(resultVaddr + 0xB8UL, cWin64PeOk)
            SipAbi.WriteU64(resultVaddr + 0xC0UL, cRustFsOk)
            SipAbi.WriteU64(resultVaddr + 0xC8UL, cRustFrameHash)
            SipAbi.WriteU64(resultVaddr + 0xD0UL, consoleCOk)
            SipAbi.WriteU64(resultVaddr + 0xD8UL, consoleRustOk)
            SipAbi.WriteU64(resultVaddr + 0xE0UL, consoleHash)
            SipAbi.WriteU64(resultVaddr + 0xE8UL, usbXhciOk)
            SipAbi.WriteU64(resultVaddr + 0xF0UL, netIpv4Ok)
            SipAbi.WriteU64(resultVaddr + 0xF8UL, ioDigest)
            SipAbi.WriteU64(resultVaddr + 0x100UL, dynElfCppOk)
            SipAbi.WriteU64(resultVaddr + 0x108UL, win64Dx12Ok)
            SipAbi.WriteU64(resultVaddr + 0x110UL, vendorGpuOk)
            SipAbi.WriteU64(resultVaddr + 0x118UL, dx12FrameHash)
            SipAbi.WriteU64(resultVaddr + 0x120UL, scalePacingOk)
            SipAbi.WriteU64(resultVaddr + 0x128UL, frameP50Us)
            SipAbi.WriteU64(resultVaddr + 0x130UL, frameP99Us)
            SipAbi.WriteU64(resultVaddr + 0x138UL, frameP100Us)
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD110DUL)
            SipAbi.MemoryFence()
            return
        }

        let serviceEp = SipAbi.ReadU64(resultVaddr + 0x50UL)
        if serviceEp == 0UL {
            ServiceBus.ShutdownAllServices()
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD110BUL)
            SipAbi.MemoryFence()
            return
        }

        SipAbi.WriteU64(resultVaddr + 0x08UL, tscHz)
        SipAbi.WriteU64(resultVaddr + 0x10UL, 1UL)
        SipAbi.WriteU64(resultVaddr + 0x18UL, 1UL)
        SipAbi.WriteU64(resultVaddr + 0x20UL, 1UL)
        SipAbi.WriteU64(resultVaddr + 0x28UL, verifiedImages)
        SipAbi.WriteU64(resultVaddr + 0x38UL, 0UL)
        SipAbi.WriteU64(resultVaddr + 0x40UL, gopOk)
        SipAbi.WriteU64(resultVaddr + 0x48UL, gpuOk)
        SipAbi.WriteU64(resultVaddr + 0x60UL, diagOk)
        SipAbi.WriteU64(resultVaddr + 0x68UL, svcBusOk)
        SipAbi.WriteU64(resultVaddr + 0x70UL, fsPersistedOk)
        SipAbi.WriteU64(resultVaddr + 0x78UL, shellPipesOk)
        SipAbi.WriteU64(resultVaddr + 0x80UL, gpuVkOk)
        SipAbi.WriteU64(resultVaddr + 0x88UL, vkCompOk)
        SipAbi.WriteU64(resultVaddr + 0x90UL, frameHash)
        SipAbi.WriteU64(resultVaddr + 0x98UL, picoElfOk)
        SipAbi.WriteU64(resultVaddr + 0xA0UL, picoPeOk)
        SipAbi.WriteU64(resultVaddr + 0xA8UL, picoFrameHash)
        SipAbi.WriteU64(resultVaddr + 0xB0UL, cRustElfOk)
        SipAbi.WriteU64(resultVaddr + 0xB8UL, cWin64PeOk)
        SipAbi.WriteU64(resultVaddr + 0xC0UL, cRustFsOk)
        SipAbi.WriteU64(resultVaddr + 0xC8UL, cRustFrameHash)
        SipAbi.WriteU64(resultVaddr + 0xD0UL, consoleCOk)
        SipAbi.WriteU64(resultVaddr + 0xD8UL, consoleRustOk)
        SipAbi.WriteU64(resultVaddr + 0xE0UL, consoleHash)
        SipAbi.WriteU64(resultVaddr + 0xE8UL, usbXhciOk)
        SipAbi.WriteU64(resultVaddr + 0xF0UL, netIpv4Ok)
        SipAbi.WriteU64(resultVaddr + 0xF8UL, ioDigest)
        SipAbi.WriteU64(resultVaddr + 0x100UL, dynElfCppOk)
        SipAbi.WriteU64(resultVaddr + 0x108UL, win64Dx12Ok)
        SipAbi.WriteU64(resultVaddr + 0x110UL, vendorGpuOk)
        SipAbi.WriteU64(resultVaddr + 0x118UL, dx12FrameHash)
        SipAbi.WriteU64(resultVaddr + 0x120UL, scalePacingOk)
        SipAbi.WriteU64(resultVaddr + 0x128UL, frameP50Us)
        SipAbi.WriteU64(resultVaddr + 0x130UL, frameP99Us)
        SipAbi.WriteU64(resultVaddr + 0x138UL, frameP100Us)
        SipAbi.MemoryFence()
        SipAbi.WriteU64(resultVaddr + 0x00UL, 1UL)
        SipAbi.MemoryFence()

        var wakeLoops uint64 = 0UL
        while SipAbi.ReadU64(resultVaddr + 0x58UL) == 0UL {
            var svcIdx uint64 = 0UL
            let wSt = SipAbi.WaitSetWait(0UL, serviceEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out svcIdx)
            if wSt != 0L {
                ServiceBus.ShutdownAllServices()
                SipAbi.WriteU64(resultVaddr + 0x38UL, 0xDEAD57C1UL)
                SipAbi.MemoryFence()
                return
            }
            wakeLoops = wakeLoops + 1UL
            SipAbi.WriteU64(resultVaddr + 0x38UL, 0x53564341434B0000UL + wakeLoops)
            SipAbi.MemoryFence()
        }
        ServiceBus.ShutdownAllServices()
    }

    /// Launches DIAG.EXE relocated at 0x0000_0002_4000_0000, transfers result, BootInfo, and GOP handles, waits for completion, and reclaims all child resources.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @param resultVaddr Root supervisor result telemetry VMO virtual base address.
    /// @param outGopOk Receives 1 when GOP WC framebuffer handoff and readback succeeded.
    /// @param outGpuOk Receives 1 when PCI Class 0x03 display discovery succeeded.
    /// @param outDiagOk Receives 1 when all Ring-3 managed runtime and large-VMO checks succeeded.
    /// @returns True when DIAG.EXE passed and all handles and section VMOs were reclaimed cleanly.
    private func RunBootDiagnostics(
        bootInfoVaddr uint64,
        resultVaddr uint64,
        out outGopOk uint64,
        out outGpuOk uint64,
        out outDiagOk uint64
    ) bool {
        outGopOk = 0UL
        outGpuOk = 0UL
        outDiagOk = 0UL

        var diagImgVmo uint64 = 0UL
        var diagImgBytes uint64 = 0UL
        if !FindBootImage(bootInfoVaddr, ImageTagDiag, out diagImgVmo, out diagImgBytes) {
            outDiagOk = 0xDEAD2001UL
            return false
        }

        let bootInfoVmoHandle = SipAbi.ReadU64(bootInfoVaddr + 0x20UL)
        let gopVmoHandle = SipAbi.ReadU64(bootInfoVaddr + 0x50UL)
        let gopByteLen = SipAbi.ReadU64(bootInfoVaddr + 0x60UL)
        let diagResBase uint64 = 0x0000008008800000UL
        let trackedBuf = resultVaddr + 0x200UL
        var diagResVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out diagResVmo) != 0L || SipAbi.VmoMap(
            0UL,
            diagResVmo,
            diagResBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if diagResVmo != 0UL {
                let _ = SipAbi.CapRevoke(diagResVmo, 1UL)
            }
            return false
        }

        SipAbi.MemZero(diagResBase, 64UL)
        SipAbi.MemoryFence()

        var trackedCount uint64 = 0UL
        var childTask uint64 = 0UL
        var childThread uint64 = 0UL
        var supBootEp uint64 = 0UL
        var bootRingVmo uint64 = 0UL
        if !Ring3PeChildLauncher.LaunchPeChildAtBase(
            diagImgVmo,
            diagImgBytes,
            0UL,
            0UL,
            0x3A000001UL,
            DiagRelocatedBase,
            trackedBuf,
            out trackedCount,
            out childTask,
            out childThread,
            out supBootEp,
            out bootRingVmo
        ) {
            let _ = SipAbi.VmoUnmap(0UL, diagResVmo, diagResBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(diagResVmo, 1UL)
            outDiagOk = 0xDEAD2002UL
            return false
        }

        var resGrant uint64 = 0UL
        var bootGrant uint64 = 0UL
        var gopGrant uint64 = 0UL
        var slotTok uint64 = 0UL
        var grantsOk = SipAbi.VmoGrant(
            diagResVmo,
            SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out resGrant
        ) == 0L &&
            SipAbi.VmoGrant(
            bootInfoVmoHandle,
            SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out bootGrant
        ) == 0L &&
            SipAbi.HandleTransferSend(supBootEp, resGrant, out slotTok) == 0L && SipAbi.HandleTransferSend(
            supBootEp,
            bootGrant,
            out slotTok
        ) == 0L

        if grantsOk && gopByteLen > 0UL && gopVmoHandle != 0UL {
            grantsOk = SipAbi.VmoGrant(
                gopVmoHandle,
                SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
                out gopGrant
            ) == 0L &&
                SipAbi.HandleTransferSend(supBootEp, gopGrant, out slotTok) == 0L
        }

        var waitIdx uint64 = 0UL
        if grantsOk {
            let _ = SipAbi.WaitSetWait(0UL, childThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
        }
        SipAbi.MemoryFence()

        let statusWord = SipAbi.ReadU64(diagResBase + 0x00UL)
        outGopOk = SipAbi.ReadU64(diagResBase + 0x08UL)
        outGpuOk = SipAbi.ReadU64(diagResBase + 0x10UL)
        outDiagOk = if statusWord == 1UL {
            1UL
        } else if !grantsOk {
            0xDEAD2003UL
        } else {
            statusWord
        }

        let _ = SipAbi.CapRevoke(childThread, 0UL)
        let _ = SipAbi.CapRevoke(childTask, 0UL)
        let _ = SipAbi.CapRevoke(supBootEp, 0UL)
        let _ = SipAbi.CapRevoke(bootRingVmo, 1UL)
        Ring3PeChildLauncher.CleanupTrackedVmos(trackedBuf, trackedCount)
        let _ = SipAbi.VmoUnmap(0UL, diagResVmo, diagResBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(diagResVmo, 1UL)

        return grantsOk && statusWord == 1UL && outGopOk == 1UL && outGpuOk == 1UL
    }

    /// Validates all staged BasaltBootImageEntry tags, lengths, read-only mapping rights, and PE/ELF magic headers.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @returns Count of valid staged boot images, or 0 if any entry failed validation.
    private func VerifyBootImageInventory(bootInfoVaddr uint64) uint64 {
        let imgCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x30UL))
        let imgTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x34UL))
        if imgCount == 0UL || imgCount > 64UL || imgTableOff < 128UL {
            return 0UL
        }

        let probeBase uint64 = 0x0000008005800000UL
        var i uint64 = 0UL
        while i < imgCount {
            let entry = bootInfoVaddr + imgTableOff + (i * 32UL)
            let tag = SipAbi.ReadU64(entry + 0x00UL)
            let vmo = SipAbi.ReadU64(entry + 0x08UL)
            let len = SipAbi.ReadU64(entry + 0x10UL)
            let resv = SipAbi.ReadU64(entry + 0x18UL)
            if tag == 0UL || vmo == 0UL || len < 64UL || resv != 0UL {
                return 0UL
            }
            var j uint64 = 0UL
            while j < i {
                let prevEntry = bootInfoVaddr + imgTableOff + (j * 32UL)
                if SipAbi.ReadU64(prevEntry + 0x00UL) == tag {
                    return 0UL
                }
                j = j + 1UL
            }
            var mapped uint64 = 0UL
            if SipAbi.VmoMap(0UL, vmo, probeBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != -3L {
                return 0UL
            }
            if SipAbi.VmoMap(0UL, vmo, probeBase, 0UL, 4096UL, SipAbi.ProtRead, out mapped) != 0L {
                return 0UL
            }
            let magic16 = SipAbi.ReadU16(probeBase)
            let magic32 = SipAbi.ReadU32(probeBase)
            let unmapSt = SipAbi.VmoUnmap(0UL, vmo, probeBase, 0UL, 4096UL)
            if unmapSt != 0L || (magic16 != 0x5A4DU && magic32 != 0x464C457FU) {
                return 0UL
            }
            i = i + 1UL
        }
        return imgCount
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
            if SipAbi.CapRevoke(childTask, 0UL) != 0L || SipAbi.CapRevoke(childTask, 0UL) != -2L {
                SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1270UL + inst)
                SipAbi.MemoryFence()
                return
            }
            let _ = SipAbi.CapRevoke(supBootEp, 0UL)
            let _ = SipAbi.CapRevoke(bootRingVmo, 1UL)
            Ring3PeChildLauncher.CleanupTrackedVmos(trackedBuf, trackedCount)
            inst = inst + 1UL
        }

        if !VerifyTombstoneRetentionAndSlotReuse(faultEp, faultRingBase, coordBase) {
            let _ = SipAbi.CapRevoke(faultEp, 0UL)
            let _ = SipAbi.CapRevoke(faultPeerEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, faultRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, coordVmo, coordBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(coordVmo, 1UL)
            SipAbi.WriteU64(resultVaddr + 0x00UL, 0xDEAD1280UL)
            SipAbi.MemoryFence()
            return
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
    public func FindNvmeBootDevice(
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
                let tableBir = SipAbi.ReadU8(entry + 0x16UL)
                let pbaBir = SipAbi.ReadU8(entry + 0x17UL)
                let bar0 = SipAbi.ReadU64(entry + 0x28UL)
                let tableExclOff = uint64(SipAbi.ReadU32(entry + 0x58UL))
                let msixExclPages = uint64(SipAbi.ReadU32(entry + 0x5CUL))
                let pbaExclOff = uint64(SipAbi.ReadU32(entry + 0x60UL))
                let pbaExclPages = uint64(SipAbi.ReadU32(entry + 0x64UL))
                let bar0RegOverlap = (
                    msixCount > 0UL && tableBir == 0U && msixExclPages > 0UL && tableExclOff < 0x2000UL
                ) ||
                    (msixCount > 0UL && pbaBir == 0U && pbaExclPages > 0UL && pbaExclOff < 0x2000UL)
                let msixOk = ((msixCount >= 1UL && msixExclPages >= 1UL) || msixCount == 0UL) && !bar0RegOverlap
                if rootCap != 0UL && vendorId != 0U && bar0 >= 0x2000UL && msixOk {
                    outRootDevCap = rootCap
                    outBar0Size = bar0
                    outMsixVectors = if msixCount == 0UL {
                        1UL
                    } else {
                        msixCount
                    }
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
    public func FindBootImage(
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

    /// Verifies live Ring-3 faulted tombstone retention until parent CapRevoke, OutOfMemory at 63 retained tombstones, and task slot reuse after close.
    /// @param faultEp Supervisor fault channel endpoint handle.
    /// @param faultRingBase Mapped virtual base address of the fault ring VMO.
    /// @param scratchVaddr Mapped 4 KiB read-write scratch buffer for retaining child task handles.
    /// @returns True when tombstone retention, table exhaustion, close status transitions, and slot reuse all match the V1 contract.
    private func VerifyTombstoneRetentionAndSlotReuse(faultEp uint64, faultRingBase uint64, scratchVaddr uint64) bool {
        let codeScratch uint64 = 0x000000800A000000UL
        let childCodeBase uint64 = 0x0000002000000000UL
        var codeVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out codeVmo) != 0L {
            return false
        }
        if SipAbi.VmoMap(0UL, codeVmo, codeScratch, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(codeVmo, 1UL)
            return false
        }
        SipAbi.WriteU8(codeScratch + 0UL, 0x0F)
        SipAbi.WriteU8(codeScratch + 1UL, 0x0B)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, codeVmo, codeScratch, 0UL, 4096UL)

        var rxGrant uint64 = 0UL
        if SipAbi.VmoGrant(codeVmo, SipAbi.RightsRead | SipAbi.RightsExecute | SipAbi.RightsMap, out rxGrant) != 0L {
            let _ = SipAbi.CapRevoke(codeVmo, 1UL)
            return false
        }

        var ok = true
        var heldCount uint64 = 0UL
        while heldCount < 63UL {
            let tag = 0x5200UL + heldCount
            var childTask uint64 = 0UL
            var ignoredBoot uint64 = 0UL
            var childTh uint64 = 0UL
            var waitIdx uint64 = 0UL
            if SipAbi.TaskCreateWithBootstrap(
                SipAbi.TaskFlagFaultTag,
                faultEp,
                0UL,
                tag,
                out childTask,
                out ignoredBoot
            ) != 0L {
                ok = false
                break
            }
            if SipAbi.VmoMap(childTask, rxGrant, childCodeBase, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) != 0L ||
                SipAbi.ThreadSpawn(childTask, childCodeBase, 0UL, 0UL, out childTh) != 0L {
                let _ = SipAbi.CapRevoke(childTask, 0UL)
                ok = false
                break
            }
            let _ = SipAbi.WaitSetWait(0UL, childTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
            let thCloseSt = SipAbi.CapRevoke(childTh, 0UL)
            var fTask uint64 = 0UL
            var fKind uint64 = 0UL
            var fAddr uint64 = 0UL
            var fFrozen uint64 = 0UL
            let drained = DrainNextFaultRecord(faultEp, faultRingBase, out fTask, out fKind, out fAddr, out fFrozen)
            let deadMapSt = SipAbi.VmoMap(
                childTask,
                rxGrant,
                childCodeBase + 0x1000UL,
                0UL,
                4096UL,
                SipAbi.ProtRead,
                out mapped
            )
            SipAbi.WriteU64(scratchVaddr + (heldCount * 8UL), childTask)
            heldCount = heldCount + 1UL
            if thCloseSt != 0L || !drained || fTask != tag || fKind != 6UL || fFrozen != 0UL || deadMapSt != -2L {
                ok = false
                break
            }
        }

        if ok {
            var overflowTask uint64 = 0UL
            var overflowBoot uint64 = 0UL
            if SipAbi.TaskCreateWithBootstrap(
                SipAbi.TaskFlagFaultTag,
                faultEp,
                0UL,
                0x5299UL,
                out overflowTask,
                out overflowBoot
            ) != -5L {
                if overflowTask != 0UL {
                    let _ = SipAbi.CapRevoke(overflowTask, 0UL)
                }
                ok = false
            }
        }

        var idx uint64 = 0UL
        while idx < heldCount {
            let held = SipAbi.ReadU64(scratchVaddr + (idx * 8UL))
            if SipAbi.CapRevoke(held, 0UL) != 0L || SipAbi.CapRevoke(held, 0UL) != -2L {
                ok = false
            }
            idx = idx + 1UL
        }

        if ok {
            var reusedTask uint64 = 0UL
            var reusedBoot uint64 = 0UL
            var reusedTh uint64 = 0UL
            var waitIdx uint64 = 0UL
            if SipAbi.TaskCreateWithBootstrap(
                SipAbi.TaskFlagFaultTag,
                faultEp,
                0UL,
                0x52FFUL,
                out reusedTask,
                out reusedBoot
            ) != 0L {
                ok = false
            } else {
                if SipAbi.VmoMap(
                    reusedTask,
                    rxGrant,
                    childCodeBase,
                    0UL,
                    4096UL,
                    SipAbi.ProtReadExec,
                    out mapped
                ) != 0L ||
                    SipAbi.ThreadSpawn(reusedTask, childCodeBase, 0UL, 0UL, out reusedTh) != 0L {
                    ok = false
                } else {
                    let _ = SipAbi.WaitSetWait(0UL, reusedTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
                    let thCloseSt = SipAbi.CapRevoke(reusedTh, 0UL)
                    var fTask uint64 = 0UL
                    var fKind uint64 = 0UL
                    var fAddr uint64 = 0UL
                    var fFrozen uint64 = 0UL
                    if thCloseSt != 0L ||
                        !DrainNextFaultRecord(faultEp, faultRingBase, out fTask, out fKind, out fAddr, out fFrozen) ||
                        fTask != 0x52FFUL ||
                        fKind != 6UL ||
                        fFrozen != 0UL {
                        ok = false
                    }
                }
                if SipAbi.CapRevoke(reusedTask, 0UL) != 0L || SipAbi.CapRevoke(reusedTask, 0UL) != -2L {
                    ok = false
                }
            }
        }

        let _ = SipAbi.CapRevoke(rxGrant, 0UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)
        return ok
    }
}
