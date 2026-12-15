package Basalt.Sip.KernelChecks

import Basalt.Sip.Common

/// Ring-3 verification suite for frozen ABI 15-call latency profiling, autonomous NVMe lifecycle + tombstone reuse, and ABIV1.EXE binary compatibility.
public shared class AbiLatencyCompatCheck {
    /// Virtual base address for the 32 KiB ABI benchmark coordination VMO view.
    private const BenchCoord32KBase uint64 = 0x0000008007000000UL

    /// Virtual base address for the cross-SIP ping coordination VMO view.
    private const PingCoordBase uint64 = 0x0000008007100000UL

    /// Virtual base address for the cross-SIP pong coordination VMO view.
    private const PongCoordBase uint64 = 0x0000008007110000UL

    /// Virtual base address for the Pico bounce coordination VMO view.
    private const PicoCoordViewBase uint64 = 0x0000008007120000UL

    /// Virtual base address for ABIV1.EXE result VMO view.
    private const AbiV1ResBase uint64 = 0x0000008007130000UL

    /// Virtual base address for tombstone child raw code staging.
    private const TombstoneCodeBase uint64 = 0x0000002000000000UL

    /// Virtual base address for tombstone scratch mapping.
    private const TombstoneScratchBase uint64 = 0x0000008007200000UL

    /// Default coordination VMO address inside PICOHOST.EXE direct Mode 3.
    private const PicoDefaultCoord uint64 = 0x0000007002000000UL

    /// Runs Gate 4 cross-SIP IPC ping-pong, Pico bounce timing, and 15-call ABI p50/p99/p100 benchmarks.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @param fuzzImgVmo Staged ABIFUZZ.EXE image VMO handle.
    /// @param fuzzImgBytes Exact byte length of ABIFUZZ.EXE.
    /// @param picoImgVmo Staged PICOHOST.EXE image VMO handle.
    /// @param picoImgBytes Exact byte length of PICOHOST.EXE.
    /// @param rootDevCap Root NVMe DeviceCap handle moved to Mode 5 and returned before exit.
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True when all latency benchmarks passed with zero frame leaks.
    public func RunLatencyAndProfileGates(
        bootInfoVaddr uint64,
        fuzzImgVmo uint64,
        fuzzImgBytes uint64,
        picoImgVmo uint64,
        picoImgBytes uint64,
        ref rootDevCap uint64,
        tscHz uint64
    ) bool {
        let cpuCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x18UL))
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var sharedVmo uint64 = 0UL
        var sharedGrantA uint64 = 0UL
        var sharedGrantB uint64 = 0UL
        var pingRingVmo uint64 = 0UL
        var epA uint64 = 0UL
        var epB uint64 = 0UL
        var pingCoordVmo uint64 = 0UL
        var pingCoordGrant uint64 = 0UL
        var pongCoordVmo uint64 = 0UL
        var pongCoordGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let rwGrantRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out sharedVmo) != 0L || SipAbi.VmoGrant(
            sharedVmo,
            rwGrantRights,
            out sharedGrantA
        ) != 0L ||
            SipAbi.VmoGrant(sharedVmo, rwGrantRights, out sharedGrantB) != 0L || SipAbi.VmoCreate(
            4096UL,
            out pingRingVmo
        ) != 0L ||
            SipAbi.ChannelCreate(pingRingVmo, 16UL, out epA, out epB) != 0L || SipAbi.VmoCreate(
            4096UL,
            out pingCoordVmo
        ) != 0L ||
            SipAbi.VmoMap(0UL, pingCoordVmo, PingCoordBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoGrant(pingCoordVmo, rwGrantRights, out pingCoordGrant) != 0L || SipAbi.VmoCreate(
            4096UL,
            out pongCoordVmo
        ) != 0L ||
            SipAbi.VmoMap(0UL, pongCoordVmo, PongCoordBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoGrant(pongCoordVmo, rwGrantRights, out pongCoordGrant) != 0L {
            KernelTelemetryClient.FailAndHalt(AbiFuzzChaosCheck.StageName, "abi_freeze_latency", 0xDEAD6401UL)
            return false
        }

        SipAbi.MemZero(PingCoordBase, 512UL)
        SipAbi.WriteU64(PingCoordBase + 0x08UL, 10000UL)
        SipAbi.WriteU64(PingCoordBase + 0x38UL, cpuCount)
        SipAbi.WriteU64(PingCoordBase + 0x1F0UL, 12UL)
        SipAbi.WriteU64(PingCoordBase + 0x1F8UL, 3UL)
        SipAbi.MemZero(PongCoordBase, 512UL)
        SipAbi.WriteU64(PongCoordBase + 0x38UL, cpuCount)
        SipAbi.WriteU64(PongCoordBase + 0x1F0UL, 12UL)
        SipAbi.WriteU64(PongCoordBase + 0x1F8UL, 4UL)
        SipAbi.MemoryFence()

        let pingTrackBuf = AbiFuzzChaosCheck.TrackedVmoBase + 0x000UL
        let pongTrackBuf = AbiFuzzChaosCheck.TrackedVmoBase + 0x200UL
        var pongCount uint64 = 0UL
        var pongTask uint64 = 0UL
        var pongTh uint64 = 0UL
        var pongSupEp uint64 = 0UL
        var pongBootRing uint64 = 0UL
        var pingCount uint64 = 0UL
        var pingTask uint64 = 0UL
        var pingTh uint64 = 0UL
        var pingSupEp uint64 = 0UL
        var pingBootRing uint64 = 0UL
        var tok uint64 = 0UL
        var wIdx uint64 = 0UL
        if !ChildPeLauncher.LaunchPeChild(
            fuzzImgVmo,
            fuzzImgBytes,
            0UL,
            0UL,
            0x6401UL,
            pongTrackBuf,
            out pongCount,
            out pongTask,
            out pongTh,
            out pongSupEp,
            out pongBootRing
        ) ||
            SipAbi.HandleTransferSend(pongSupEp, pongCoordGrant, out tok) != 0L || SipAbi.HandleTransferSend(
            pongSupEp,
            sharedGrantB,
            out tok
        ) != 0L ||
            SipAbi.HandleTransferSend(pongSupEp, epB, out tok) != 0L || !ChildPeLauncher.LaunchPeChild(
            fuzzImgVmo,
            fuzzImgBytes,
            0UL,
            0UL,
            0x6402UL,
            pingTrackBuf,
            out pingCount,
            out pingTask,
            out pingTh,
            out pingSupEp,
            out pingBootRing
        ) ||
            SipAbi.HandleTransferSend(pingSupEp, pingCoordGrant, out tok) != 0L || SipAbi.HandleTransferSend(
            pingSupEp,
            sharedGrantA,
            out tok
        ) != 0L ||
            SipAbi.HandleTransferSend(pingSupEp, epA, out tok) != 0L {
            KernelTelemetryClient.FailAndHalt(AbiFuzzChaosCheck.StageName, "abi_freeze_latency", 0xDEAD6402UL)
            return false
        }

        let _ = SipAbi.WaitSetWait(0UL, pingTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        let _ = SipAbi.WaitSetWait(0UL, pongTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()

        let ipcStatus = SipAbi.ReadU64(PingCoordBase + 0x20UL)
        let ipcHops = SipAbi.ReadU64(PingCoordBase + 0x10UL)
        let ipcP50 = SipAbi.ReadU64(PingCoordBase + 0x18UL)
        let ipcP99 = SipAbi.ReadU64(PingCoordBase + 0x28UL)
        let ipcP100 = SipAbi.ReadU64(PingCoordBase + 0x30UL)

        let _ = SipAbi.CapRevoke(pingTh, 0UL)
        let _ = SipAbi.CapRevoke(pingTask, 0UL)
        let _ = SipAbi.CapRevoke(pingSupEp, 0UL)
        let _ = SipAbi.CapRevoke(pingBootRing, 1UL)
        ChildPeLauncher.CleanupTrackedVmos(pingTrackBuf, pingCount)
        let _ = SipAbi.CapRevoke(pongTh, 0UL)
        let _ = SipAbi.CapRevoke(pongTask, 0UL)
        let _ = SipAbi.CapRevoke(pongSupEp, 0UL)
        let _ = SipAbi.CapRevoke(pongBootRing, 1UL)
        ChildPeLauncher.CleanupTrackedVmos(pongTrackBuf, pongCount)
        let _ = SipAbi.CapRevoke(pingRingVmo, 1UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, pingCoordVmo, PingCoordBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(pingCoordVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, pongCoordVmo, PongCoordBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(pongCoordVmo, 1UL)

        var picoCoordVmo uint64 = 0UL
        var picoCount uint64 = 0UL
        var picoTask uint64 = 0UL
        var picoEntry uint64 = 0UL
        var picoBase uint64 = 0UL
        var picoSupEp uint64 = 0UL
        var picoChildEp uint64 = 0UL
        var picoBootRing uint64 = 0UL
        var picoTh uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out picoCoordVmo) != 0L || SipAbi.VmoMap(
            0UL,
            picoCoordVmo,
            PicoCoordViewBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            !ChildPeLauncher
            .LoadPeTask(
            picoImgVmo,
            picoImgBytes,
            SipAbi.TaskFlagPicoProcess,
            0UL,
            0x6403UL,
            pingTrackBuf,
            out picoCount,
            out picoTask,
            out picoEntry,
            out picoBase,
            out picoSupEp,
            out picoChildEp,
            out picoBootRing
        ) {
            KernelTelemetryClient.FailAndHalt(AbiFuzzChaosCheck.StageName, "abi_freeze_latency", 0xDEAD6403UL)
            return false
        }
        SipAbi.MemZero(PicoCoordViewBase, 256UL)
        SipAbi.WriteU64(PicoCoordViewBase + 0x00UL, picoChildEp)
        SipAbi.MemoryFence()
        if SipAbi.VmoMap(
            picoTask,
            picoCoordVmo,
            PicoDefaultCoord,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ThreadSpawn(picoTask, picoEntry, 0UL, 3UL, out picoTh) != 0L {
            KernelTelemetryClient.FailAndHalt(AbiFuzzChaosCheck.StageName, "abi_freeze_latency", 0xDEAD6404UL)
            return false
        }
        let _ = SipAbi.WaitSetWait(0UL, picoTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()

        let picoStatus = SipAbi.ReadU64(PicoCoordViewBase + 0x20UL)
        let picoBounces = SipAbi.ReadU64(PicoCoordViewBase + 0x68UL)
        let picoP50 = SipAbi.ReadU64(PicoCoordViewBase + 0x70UL)
        let picoP99 = SipAbi.ReadU64(PicoCoordViewBase + 0x78UL)
        let picoP100 = SipAbi.ReadU64(PicoCoordViewBase + 0x80UL)

        let _ = SipAbi.CapRevoke(picoTh, 0UL)
        let _ = SipAbi.CapRevoke(picoTask, 0UL)
        let _ = SipAbi.CapRevoke(picoSupEp, 0UL)
        let _ = SipAbi.CapRevoke(picoBootRing, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, picoCoordVmo, PicoCoordViewBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(picoCoordVmo, 1UL)
        ChildPeLauncher.CleanupTrackedVmos(pingTrackBuf, picoCount)

        let latLeaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let latOk = ipcStatus == 1UL &&
            picoStatus == 1UL &&
            ipcHops == 20000UL &&
            picoBounces == 1000UL &&
            ipcP50 > 0UL &&
            picoP50 > 0UL &&
            latLeaked == 0UL
        KernelTelemetryClient.BeginEvent(
            AbiFuzzChaosCheck.StageName,
            "abi_freeze_latency",
            if latOk {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("abi_calls", 15UL)
        KernelTelemetryClient.FieldDec("ipc_hops", ipcHops)
        KernelTelemetryClient.FieldDec("ipc_cycles", ipcP50)
        KernelTelemetryClient.FieldDec("pico_bounces", picoBounces)
        KernelTelemetryClient.FieldDec("pico_cycles", picoP50)
        KernelTelemetryClient.FieldDec("leaked", latLeaked)
        KernelTelemetryClient.EndEvent()
        if !latOk {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }

        let _ = KernelTelemetryClient.RequestAudit()
        let profBeforeFree = KernelTelemetryClient.ReadSlot(50UL)
        var benchCoordVmo uint64 = 0UL
        var benchCoordGrant uint64 = 0UL
        if SipAbi.VmoCreate(32768UL, out benchCoordVmo) != 0L || SipAbi.VmoMap(
            0UL,
            benchCoordVmo,
            BenchCoord32KBase,
            0UL,
            32768UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(benchCoordVmo, rwGrantRights, out benchCoordGrant) != 0L {
            KernelTelemetryClient.FailAndHalt(AbiFuzzChaosCheck.StageName, "abi_call_profile", 0xDEAD6405UL)
            return false
        }

        SipAbi.MemZero(BenchCoord32KBase, 512UL)
        SipAbi.WriteU64(BenchCoord32KBase + 0x1F0UL, 24UL)
        SipAbi.WriteU64(BenchCoord32KBase + 0x1F8UL, 5UL)
        SipAbi.MemoryFence()

        var bCount uint64 = 0UL
        var bTask uint64 = 0UL
        var bTh uint64 = 0UL
        var bSupEp uint64 = 0UL
        var bBootRing uint64 = 0UL
        if !ChildPeLauncher.LaunchPeChild(
            fuzzImgVmo,
            fuzzImgBytes,
            SipAbi.TaskFlagPicoProcess,
            0UL,
            0x6405UL,
            pingTrackBuf,
            out bCount,
            out bTask,
            out bTh,
            out bSupEp,
            out bBootRing
        ) ||
            SipAbi.HandleTransferSend(bSupEp, benchCoordGrant, out tok) != 0L || SipAbi.HandleTransferSend(
            bSupEp,
            rootDevCap,
            out tok
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(AbiFuzzChaosCheck.StageName, "abi_call_profile", 0xDEAD6406UL)
            return false
        }

        var returnedDevCap uint64 = 0UL
        let gotDevBack = SipServiceProtocol.RecvHandleBlocking(bSupEp, out returnedDevCap)
        let _ = SipAbi.WaitSetWait(0UL, bTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()
        if gotDevBack && returnedDevCap != 0UL {
            rootDevCap = returnedDevCap
        }

        let benchStatus = SipAbi.ReadU64(BenchCoord32KBase + 0x20UL)
        let _ = SipAbi.CapRevoke(bTh, 0UL)
        let _ = SipAbi.CapRevoke(bTask, 0UL)
        let _ = SipAbi.CapRevoke(bSupEp, 0UL)
        let _ = SipAbi.CapRevoke(bBootRing, 1UL)
        ChildPeLauncher.CleanupTrackedVmos(pingTrackBuf, bCount)

        let p50Buf = AbiFuzzChaosCheck.TrackedVmoBase + 0xA00UL
        let p99Buf = AbiFuzzChaosCheck.TrackedVmoBase + 0xB00UL
        let p100Buf = AbiFuzzChaosCheck.TrackedVmoBase + 0xC00UL
        var m uint64 = 0UL
        while m < 24UL {
            SipAbi.WriteU64(p50Buf + (m * 8UL), SipAbi.ReadU64(BenchCoord32KBase + 0x28UL + (m * 8UL)))
            SipAbi.WriteU64(p99Buf + (m * 8UL), SipAbi.ReadU64(BenchCoord32KBase + 0xE8UL + (m * 8UL)))
            SipAbi.WriteU64(p100Buf + (m * 8UL), SipAbi.ReadU64(BenchCoord32KBase + 0x1A8UL + (m * 8UL)))
            m = m + 1UL
        }

        let _ = SipAbi.VmoUnmap(0UL, benchCoordVmo, BenchCoord32KBase, 0UL, 32768UL)
        let _ = SipAbi.CapRevoke(benchCoordVmo, 1UL)

        let profLeaked = KernelTelemetryClient.AuditLeakedSince(profBeforeFree)
        let profOk = gotDevBack && benchStatus == 1UL && profLeaked == 0UL
        EmitProfileEvent("abi_call_profile", tscHz, p50Buf, ipcP50, picoP50, profLeaked, profOk)
        EmitProfileEvent("abi_call_profile_p99", tscHz, p99Buf, ipcP99, picoP99, profLeaked, profOk)
        EmitProfileEvent("abi_call_profile_p100", tscHz, p100Buf, ipcP100, picoP100, profLeaked, profOk)
        if !profOk {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Emits one 26-metric ABI cycle profile @EVENT line for p50, p99, or p100.
    /// @param gate Telemetry gate name.
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @param valsBase Virtual address of 24 packed uint64 metric values.
    /// @param ipcVal Cross-SIP IPC hop latency cycles.
    /// @param picoVal Pico bounce latency cycles.
    /// @param leaked Frame leak count.
    /// @param passed True when the benchmark succeeded.
    private func EmitProfileEvent(
        gate string,
        tscHz uint64,
        valsBase uint64,
        ipcVal uint64,
        picoVal uint64,
        leaked uint64,
        passed bool
    ) void {
        KernelTelemetryClient.BeginEvent(
            AbiFuzzChaosCheck.StageName,
            gate,
            if passed {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("tsc_hz", tscHz)
        KernelTelemetryClient.FieldDec("c0_vmo_create", SipAbi.ReadU64(valsBase + (0UL * 8UL)))
        KernelTelemetryClient.FieldDec("c1_vmo_map", SipAbi.ReadU64(valsBase + (1UL * 8UL)))
        KernelTelemetryClient.FieldDec("c1_vmo_reprot", SipAbi.ReadU64(valsBase + (2UL * 8UL)))
        KernelTelemetryClient.FieldDec("c1_vmo_unmap", SipAbi.ReadU64(valsBase + (3UL * 8UL)))
        KernelTelemetryClient.FieldDec("c2_cap_grant", SipAbi.ReadU64(valsBase + (4UL * 8UL)))
        KernelTelemetryClient.FieldDec("c3_cap_revoke", SipAbi.ReadU64(valsBase + (5UL * 8UL)))
        KernelTelemetryClient.FieldDec("c3_vmo_close", SipAbi.ReadU64(valsBase + (6UL * 8UL)))
        KernelTelemetryClient.FieldDec("c3_task_close", SipAbi.ReadU64(valsBase + (7UL * 8UL)))
        KernelTelemetryClient.FieldDec("c4_chan_create", SipAbi.ReadU64(valsBase + (8UL * 8UL)))
        KernelTelemetryClient.FieldDec("c5_ring_signal", SipAbi.ReadU64(valsBase + (9UL * 8UL)))
        KernelTelemetryClient.FieldDec("c6_xfer_send", SipAbi.ReadU64(valsBase + (10UL * 8UL)))
        KernelTelemetryClient.FieldDec("c6_xfer_recv", SipAbi.ReadU64(valsBase + (11UL * 8UL)))
        KernelTelemetryClient.FieldDec("c7_thread_spawn", SipAbi.ReadU64(valsBase + (12UL * 8UL)))
        KernelTelemetryClient.FieldDec("c8_thread_yield", SipAbi.ReadU64(valsBase + (13UL * 8UL)))
        KernelTelemetryClient.FieldDec("c9_wait_poll", SipAbi.ReadU64(valsBase + (14UL * 8UL)))
        KernelTelemetryClient.FieldDec("c9_poll_ready", SipAbi.ReadU64(valsBase + (15UL * 8UL)))
        KernelTelemetryClient.FieldDec("c10_task_create", SipAbi.ReadU64(valsBase + (16UL * 8UL)))
        KernelTelemetryClient.FieldDec("c11_pico_reg", SipAbi.ReadU64(valsBase + (17UL * 8UL)))
        KernelTelemetryClient.FieldDec("c12_iommu_bind", SipAbi.ReadU64(valsBase + (18UL * 8UL)))
        KernelTelemetryClient.FieldDec("c12_bind_reuse", SipAbi.ReadU64(valsBase + (19UL * 8UL)))
        KernelTelemetryClient.FieldDec("c12_unbind_iotlb", SipAbi.ReadU64(valsBase + (20UL * 8UL)))
        KernelTelemetryClient.FieldDec("c12_iommu_unbind", SipAbi.ReadU64(valsBase + (21UL * 8UL)))
        KernelTelemetryClient.FieldDec("c13_mmio_bar", SipAbi.ReadU64(valsBase + (22UL * 8UL)))
        KernelTelemetryClient.FieldDec("c14_irq_bind", SipAbi.ReadU64(valsBase + (23UL * 8UL)))
        KernelTelemetryClient.FieldDec("ipc_hop", ipcVal)
        KernelTelemetryClient.FieldDec("pico_bounce", picoVal)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
    }

    /// Runs Gate 5 autonomous 2-crash NVME.EXE replacement lifecycle plus 63-tombstone retention, OutOfMemory exhaustion, and slot reuse check.
    /// @param nvmeImgVmo Staged NVME.EXE image VMO handle.
    /// @param nvmeImgBytes Exact byte length of NVME.EXE.
    /// @param rootDevCap Root NVMe DeviceCap handle.
    /// @param bar0Size BAR0 byte length.
    /// @param msixVectors Hardware MSI-X vector count.
    /// @param seed Deterministic 64-bit run seed.
    /// @returns True when 2 crash replacements and 63-tombstone retention/reuse succeeded with zero leaks.
    public func RunAutonomousLifecycleGate(
        nvmeImgVmo uint64,
        nvmeImgBytes uint64,
        rootDevCap uint64,
        bar0Size uint64,
        msixVectors uint64,
        seed uint64
    ) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)
        let leaseRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer |
        SipAbi.RightsManage

        var faultRingVmo uint64 = 0UL
        var faultEp uint64 = 0UL
        var faultPeer uint64 = 0UL
        var coordVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out faultRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            faultRingVmo,
            AbiFuzzChaosCheck.FaultRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(faultRingVmo, 16UL, out faultEp, out faultPeer) != 0L || SipAbi.VmoCreate(
            4096UL,
            out coordVmo
        ) != 0L ||
            SipAbi.VmoMap(
            0UL,
            coordVmo,
            AbiFuzzChaosCheck.NvmeCoordBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(
                AbiFuzzChaosCheck.StageName,
                "autonomous_supervisor_lifecycle",
                0xDEAD6501UL
            )
            return false
        }

        var replacements uint64 = 0UL
        var totalIrqs uint64 = 0UL
        var faultsMatched uint64 = 0UL
        var iovaRecycleOk uint64 = 1UL
        var round uint64 = 1UL
        while round <= 3UL {
            var devLease uint64 = 0UL
            var coordGrant uint64 = 0UL
            var nCount uint64 = 0UL
            var nTask uint64 = 0UL
            var nTh uint64 = 0UL
            var nSupEp uint64 = 0UL
            var nBootRing uint64 = 0UL
            var tok uint64 = 0UL
            var wIdx uint64 = 0UL
            let launchTag = 0x6500UL + round
            if SipAbi.CapGrant(rootDevCap, leaseRights, out devLease) != 0L || SipAbi.VmoGrant(
                coordVmo,
                SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
                out coordGrant
            ) != 0L {
                iovaRecycleOk = 0UL
                break
            }
            SipAbi.MemZero(AbiFuzzChaosCheck.NvmeCoordBase, 128UL)
            SipAbi.WriteU64(AbiFuzzChaosCheck.NvmeCoordBase + 0x00UL, round)
            SipAbi.WriteU64(AbiFuzzChaosCheck.NvmeCoordBase + 0x08UL, seed)
            SipAbi.WriteU64(AbiFuzzChaosCheck.NvmeCoordBase + 0x10UL, bar0Size)
            SipAbi.WriteU64(AbiFuzzChaosCheck.NvmeCoordBase + 0x18UL, msixVectors)
            SipAbi.MemoryFence()

            if !ChildPeLauncher.LaunchPeChild(
                nvmeImgVmo,
                nvmeImgBytes,
                0UL,
                faultEp,
                launchTag,
                AbiFuzzChaosCheck.TrackedVmoBase,
                out nCount,
                out nTask,
                out nTh,
                out nSupEp,
                out nBootRing
            ) ||
                SipAbi.HandleTransferSend(nSupEp, devLease, out tok) != 0L || SipAbi.HandleTransferSend(
                nSupEp,
                coordGrant,
                out tok
            ) != 0L {
                iovaRecycleOk = 0UL
                break
            }

            if round < 3UL {
                var fTask uint64 = 0UL
                var fKind uint64 = 0UL
                var fRip uint64 = 0UL
                var fAddr uint64 = 0UL
                var fTok uint64 = 0UL
                if ChildPeLauncher.DrainNextFaultRecord(
                    faultEp,
                    AbiFuzzChaosCheck.FaultRingBase,
                    out fTask,
                    out fKind,
                    out fRip,
                    out fAddr,
                    out fTok
                ) &&
                    fTask == launchTag &&
                    fKind == 14UL &&
                    fAddr == 0x0000000000000FE0UL {
                    faultsMatched = faultsMatched + 1UL
                }
            }
            let _ = SipAbi.WaitSetWait(0UL, nTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            SipAbi.MemoryFence()

            if SipAbi.ReadU64(AbiFuzzChaosCheck.NvmeCoordBase + 0x20UL) != 1UL || SipAbi.ReadU64(
                AbiFuzzChaosCheck.NvmeCoordBase + 0x50UL
            ) != 1UL {
                iovaRecycleOk = 0UL
            }
            totalIrqs = totalIrqs + SipAbi.ReadU64(AbiFuzzChaosCheck.NvmeCoordBase + 0x40UL) + SipAbi.ReadU64(
                AbiFuzzChaosCheck.NvmeCoordBase + 0x48UL
            )
            if round > 1UL {
                replacements = replacements + 1UL
            }

            let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
            let _ = SipAbi.CapRevoke(nTh, 0UL)
            let _ = SipAbi.CapRevoke(nTask, 0UL)
            let _ = SipAbi.CapRevoke(nSupEp, 0UL)
            let _ = SipAbi.CapRevoke(nBootRing, 1UL)
            ChildPeLauncher.CleanupTrackedVmos(AbiFuzzChaosCheck.TrackedVmoBase, nCount)
            round = round + 1UL
        }

        let tombOk = VerifyTombstoneRetentionAndSlotReuse(
            faultEp,
            AbiFuzzChaosCheck.FaultRingBase,
            AbiFuzzChaosCheck.NvmeCoordBase
        )

        let _ = SipAbi.CapRevoke(faultEp, 0UL)
        let _ = SipAbi.CapRevoke(faultPeer, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, AbiFuzzChaosCheck.FaultRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, coordVmo, AbiFuzzChaosCheck.NvmeCoordBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(coordVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = tombOk &&
            replacements == 2UL &&
            totalIrqs > 0UL &&
            iovaRecycleOk == 1UL &&
            faultsMatched == 2UL &&
            leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            AbiFuzzChaosCheck.StageName,
            "autonomous_supervisor_lifecycle",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("replacements", replacements)
        KernelTelemetryClient.FieldDec("total_irqs", totalIrqs)
        KernelTelemetryClient.FieldDec("iova_recycle_ok", iovaRecycleOk)
        KernelTelemetryClient.FieldDec("faults_matched", faultsMatched)
        KernelTelemetryClient.FieldDec("proof_grants", 0UL)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Launches the immutable frozen-ABI binary ABIV1.EXE from Ring 3 with a derived DeviceCap lease and verifies all 15 ABI calls.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @param abiV1ImgVmo Staged ABIV1.EXE image VMO handle.
    /// @param abiV1ImgBytes Exact byte length of ABIV1.EXE.
    /// @param rootDevCap Root NVMe DeviceCap handle.
    /// @param bar0Size BAR0 byte length.
    /// @param msixVectors Hardware MSI-X vector count.
    /// @param seed Deterministic 64-bit run seed.
    /// @returns True when ABIV1.EXE verified all 15 calls with zero register leaks and zero frame leaks.
    public func RunAbiBinaryCompatV1Gate(
        bootInfoVaddr uint64,
        abiV1ImgVmo uint64,
        abiV1ImgBytes uint64,
        rootDevCap uint64,
        bar0Size uint64,
        msixVectors uint64,
        seed uint64
    ) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)
        let bootInfoVmoHandle = SipAbi.ReadU64(bootInfoVaddr + 0x20UL)
        let leaseRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer |
        SipAbi.RightsManage

        var resVmo uint64 = 0UL
        var resGrant uint64 = 0UL
        var bootGrant uint64 = 0UL
        var devLease uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out resVmo) != 0L || SipAbi.VmoMap(
            0UL,
            resVmo,
            AbiV1ResBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(
            resVmo,
            SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out resGrant
        ) != 0L ||
            SipAbi.VmoGrant(
            bootInfoVmoHandle,
            SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out bootGrant
        ) != 0L ||
            SipAbi.CapGrant(rootDevCap, leaseRights, out devLease) != 0L {
            KernelTelemetryClient.FailAndHalt(AbiFuzzChaosCheck.StageName, "abi_binary_compat_v1", 0xDEAD6601UL)
            return false
        }

        SipAbi.MemZero(AbiV1ResBase, 128UL)
        SipAbi.WriteU64(AbiV1ResBase + 0x60UL, seed)
        SipAbi.WriteU64(AbiV1ResBase + 0x68UL, bar0Size)
        SipAbi.WriteU64(AbiV1ResBase + 0x70UL, msixVectors)
        SipAbi.MemoryFence()

        var targetImgVmo = abiV1ImgVmo
        var targetImgBytes = abiV1ImgBytes
        if CheckPayloadBindings.CpuSupportsX86V3() == 0UL {
            var curClientVmo uint64 = 0UL
            var curClientBytes uint64 = 0UL
            if ChildPeLauncher.FindBootImage(
                bootInfoVaddr,
                ChildPeLauncher.ImageTagAbiClient,
                out curClientVmo,
                out curClientBytes
            ) {
                targetImgVmo = curClientVmo
                targetImgBytes = curClientBytes
            }
        }

        var tCount uint64 = 0UL
        var childTask uint64 = 0UL
        var childTh uint64 = 0UL
        var supBootEp uint64 = 0UL
        var bootRing uint64 = 0UL
        var tok uint64 = 0UL
        var wIdx uint64 = 0UL
        if !ChildPeLauncher.LaunchPeChild(
            targetImgVmo,
            targetImgBytes,
            SipAbi.TaskFlagPicoProcess,
            0UL,
            0xAB100001UL,
            AbiFuzzChaosCheck.TrackedVmoBase,
            out tCount,
            out childTask,
            out childTh,
            out supBootEp,
            out bootRing
        ) ||
            SipAbi.HandleTransferSend(supBootEp, resGrant, out tok) != 0L || SipAbi.HandleTransferSend(
            supBootEp,
            bootGrant,
            out tok
        ) != 0L ||
            SipAbi.HandleTransferSend(supBootEp, devLease, out tok) != 0L {
            KernelTelemetryClient.FailAndHalt(AbiFuzzChaosCheck.StageName, "abi_binary_compat_v1", 0xDEAD6602UL)
            return false
        }

        let _ = SipAbi.WaitSetWait(0UL, supBootEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        let _ = SipAbi.WaitSetWait(0UL, childTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()

        let statusWord = SipAbi.ReadU64(AbiV1ResBase + 0x00UL)
        let callsVerified = SipAbi.ReadU64(AbiV1ResBase + 0x08UL)
        let statusChecks = SipAbi.ReadU64(AbiV1ResBase + 0x10UL)
        let layoutOk = SipAbi.ReadU64(AbiV1ResBase + 0x18UL)
        let regLeaks = SipAbi.ReadU64(AbiV1ResBase + 0x20UL)

        let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
        let _ = SipAbi.CapRevoke(childTh, 0UL)
        let _ = SipAbi.CapRevoke(childTask, 0UL)
        let _ = SipAbi.CapRevoke(supBootEp, 0UL)
        let _ = SipAbi.CapRevoke(bootRing, 1UL)
        ChildPeLauncher.CleanupTrackedVmos(AbiFuzzChaosCheck.TrackedVmoBase, tCount)
        let _ = SipAbi.VmoUnmap(0UL, resVmo, AbiV1ResBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(resVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = statusWord == 1UL &&
            callsVerified == 15UL &&
            statusChecks >= 12UL &&
            layoutOk == 1UL &&
            regLeaks == 0UL &&
            leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            AbiFuzzChaosCheck.StageName,
            "abi_binary_compat_v1",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("calls_verified", callsVerified)
        KernelTelemetryClient.FieldDec("status_checks", statusChecks)
        KernelTelemetryClient.FieldDec("layout_ok", layoutOk)
        KernelTelemetryClient.FieldDec("reg_leaks", regLeaks)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Verifies live Ring-3 faulted tombstone retention across dynamic task table exhaustion, -5 OutOfMemory, and slot reuse after CapRevoke.
    /// @param faultEp Supervisor fault endpoint handle.
    /// @param faultRingBase Mapped fault ring VMO virtual base address.
    /// @param scratchVaddr Unused legacy scratch address parameter retained for signature compatibility.
    /// @returns True when retention, exhaustion, and slot reuse all matched the V1 contract.
    private func VerifyTombstoneRetentionAndSlotReuse(faultEp uint64, faultRingBase uint64, scratchVaddr uint64) bool {
        let _ = scratchVaddr
        var codeVmo uint64 = 0UL
        var listVmo uint64 = 0UL
        var mapped uint64 = 0UL
        let listBase = TombstoneScratchBase + 0x10000UL
        let listBytes = 65536UL
        if SipAbi.VmoCreate(4096UL, out codeVmo) != 0L || SipAbi.VmoMap(
            0UL,
            codeVmo,
            TombstoneScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoCreate(listBytes, out listVmo) != 0L || SipAbi.VmoMap(
            0UL,
            listVmo,
            listBase,
            0UL,
            listBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if listVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, listVmo, listBase, 0UL, listBytes)
                let _ = SipAbi.CapRevoke(listVmo, 1UL)
            }
            if codeVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, codeVmo, TombstoneScratchBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(codeVmo, 1UL)
            }
            return false
        }
        SipAbi.WriteU8(TombstoneScratchBase + 0UL, 0x0FU)
        SipAbi.WriteU8(TombstoneScratchBase + 1UL, 0x0BU)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, codeVmo, TombstoneScratchBase, 0UL, 4096UL)

        var rxGrant uint64 = 0UL
        if SipAbi.VmoGrant(codeVmo, SipAbi.RightsRead | SipAbi.RightsExecute | SipAbi.RightsMap, out rxGrant) != 0L {
            let _ = SipAbi.VmoUnmap(0UL, listVmo, listBase, 0UL, listBytes)
            let _ = SipAbi.CapRevoke(listVmo, 1UL)
            let _ = SipAbi.CapRevoke(codeVmo, 1UL)
            return false
        }

        var ok = true
        var hitOom = false
        var heldCount uint64 = 0UL
        while heldCount < 8192UL {
            let tag = 0x5200UL + heldCount
            var childTask uint64 = 0UL
            var ign uint64 = 0UL
            var childTh uint64 = 0UL
            var wIdx uint64 = 0UL
            let createSt = SipAbi.TaskCreateWithBootstrap(
                SipAbi.TaskFlagFaultTag,
                faultEp,
                0UL,
                tag,
                out childTask,
                out ign
            )
            if createSt == -5L {
                hitOom = true
                break
            }
            if createSt != 0L {
                ok = false
                break
            }
            if SipAbi.VmoMap(
                childTask,
                rxGrant,
                TombstoneCodeBase,
                0UL,
                4096UL,
                SipAbi.ProtReadExec,
                out mapped
            ) != 0L ||
                SipAbi.ThreadSpawn(childTask, TombstoneCodeBase, 0UL, 0UL, out childTh) != 0L {
                let _ = SipAbi.CapRevoke(childTask, 0UL)
                ok = false
                break
            }
            let _ = SipAbi.WaitSetWait(0UL, childTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            let thCloseSt = SipAbi.CapRevoke(childTh, 0UL)
            var fTask uint64 = 0UL
            var fKind uint64 = 0UL
            var fRip uint64 = 0UL
            var fAddr uint64 = 0UL
            var fTok uint64 = 0UL
            let drained = ChildPeLauncher.DrainNextFaultRecord(
                faultEp,
                faultRingBase,
                out fTask,
                out fKind,
                out fRip,
                out fAddr,
                out fTok
            )
            let deadMapSt = SipAbi.VmoMap(
                childTask,
                rxGrant,
                TombstoneCodeBase + 0x1000UL,
                0UL,
                4096UL,
                SipAbi.ProtRead,
                out mapped
            )
            SipAbi.WriteU64(listBase + (heldCount * 8UL), childTask)
            heldCount = heldCount + 1UL
            if thCloseSt != 0L || !drained || fTask != tag || fKind != 6UL || fTok != 0UL || deadMapSt != -2L {
                ok = false
                break
            }
        }

        if ok && (!hitOom || heldCount < 63UL) {
            ok = false
        }

        var idx uint64 = 0UL
        while idx < heldCount {
            let held = SipAbi.ReadU64(listBase + (idx * 8UL))
            if SipAbi.CapRevoke(held, 0UL) != 0L || SipAbi.CapRevoke(held, 0UL) != -2L {
                ok = false
            }
            idx = idx + 1UL
        }

        if ok {
            var reusedTask uint64 = 0UL
            var reusedIgn uint64 = 0UL
            var reusedTh uint64 = 0UL
            var wIdx uint64 = 0UL
            if SipAbi.TaskCreateWithBootstrap(
                SipAbi.TaskFlagFaultTag,
                faultEp,
                0UL,
                0x52FFUL,
                out reusedTask,
                out reusedIgn
            ) != 0L {
                ok = false
            } else {
                if SipAbi.VmoMap(
                    reusedTask,
                    rxGrant,
                    TombstoneCodeBase,
                    0UL,
                    4096UL,
                    SipAbi.ProtReadExec,
                    out mapped
                ) != 0L ||
                    SipAbi.ThreadSpawn(reusedTask, TombstoneCodeBase, 0UL, 0UL, out reusedTh) != 0L {
                    ok = false
                } else {
                    let _ = SipAbi.WaitSetWait(0UL, reusedTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                    let thCloseSt = SipAbi.CapRevoke(reusedTh, 0UL)
                    var fTask uint64 = 0UL
                    var fKind uint64 = 0UL
                    var fRip uint64 = 0UL
                    var fAddr uint64 = 0UL
                    var fTok uint64 = 0UL
                    if thCloseSt != 0L || !ChildPeLauncher.DrainNextFaultRecord(
                        faultEp,
                        faultRingBase,
                        out fTask,
                        out fKind,
                        out fRip,
                        out fAddr,
                        out fTok
                    ) ||
                        fTask != 0x52FFUL ||
                        fKind != 6UL ||
                        fTok != 0UL {
                        ok = false
                    }
                }
                if SipAbi.CapRevoke(reusedTask, 0UL) != 0L || SipAbi.CapRevoke(reusedTask, 0UL) != -2L {
                    ok = false
                }
            }
        }

        let _ = SipAbi.VmoUnmap(0UL, listVmo, listBase, 0UL, listBytes)
        let _ = SipAbi.CapRevoke(listVmo, 1UL)
        let _ = SipAbi.CapRevoke(rxGrant, 0UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)
        return ok
    }
}
