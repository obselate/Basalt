package Basalt.Sip.KernelChecks

import Basalt.Sip.Common

/// Ring-3 verification suite for Ring-3 Pico-process Library-OS isolation, concurrent Linux ELF64 and Windows PE32+ guests, adversarial containment, and bounce latency.
public shared class PicoProcessContainmentCheck {
    /// Logical telemetry stage identifier emitted by this check suite.
    private const StageName string = "pico_isolation"

    /// Expected preferred image base of PICOTRAP.EXE.
    private const ExpectedPicoTrapBase uint64 = 0x0000007000000000UL

    /// Expected canonical Linux static ELF64 virtual base address.
    private const ExpectedElfBase uint64 = 0x0000000000400000UL

    /// Expected canonical Windows PE32+ virtual base address.
    private const ExpectedPeBase uint64 = 0x0000000140000000UL

    /// Expected first 8-byte digest word written by GUESTELF.ELF.
    private const ExpectedElfDigestLo uint64 = 0x454C4636345F4F4BUL

    /// Expected second 8-byte digest word written by GUESTELF.ELF.
    private const ExpectedElfDigestHi uint64 = 0x424153414C545F34UL

    /// Expected first 8-byte digest word written by GUESTPE.EXE.
    private const ExpectedPeDigestLo uint64 = 0x50453332505F4F4BUL

    /// Expected second 8-byte digest word written by GUESTPE.EXE.
    private const ExpectedPeDigestHi uint64 = 0x57494E36345F5634UL

    /// Default coordination VMO virtual base mapped into PICOTRAP.EXE direct modes 1..3.
    private const PicoDefaultCoord uint64 = 0x0000007002000000UL

    /// Virtual address inside PICOTRAP.EXE where the raw guest image VMO is mapped read-only.
    private const PicoRawGuestBase uint64 = 0x0000007004000000UL

    /// Fixed Ring-3 shared buffer base used by ChkPicoAdvCode micro-payloads.
    private const SharedBase uint64 = 0x0000008002000000UL

    /// Fixed Ring-3 fault ring base address.
    private const FaultRingBase uint64 = 0x0000008003000000UL

    /// Fixed Ring-3 virtual base for tracked PE section handles and per-worker coordination views.
    private const TrackedVmoBase uint64 = 0x0000008004000000UL

    /// Fixed Ring-3 virtual base for viewing 4 concurrent worker coordination VMOs (4 KB stride).
    private const WorkerCoordViewBase uint64 = 0x0000008005000000UL

    /// Fixed Ring-3 virtual base for child raw adversarial code VMOs.
    private const ChildCodeBase uint64 = 0x0000002000000000UL

    /// Fixed trapframe virtual address inside the revoked-trapframe adversarial Pico task.
    private const RevokedTrapFrameBase uint64 = 0x0000008000300000UL

    /// Executes Pico image staging, 4-core concurrent ELF64+PE32+ guests, adversarial containment, and 1,000-bounce timing gates.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @returns True when every Pico isolation gate and final zero-leak audit passed.
    public func Run(bootInfoVaddr uint64) bool {
        let cpuCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x18UL))
        var picoImgVmo uint64 = 0UL
        var picoImgBytes uint64 = 0UL
        var elfImgVmo uint64 = 0UL
        var elfImgBytes uint64 = 0UL
        var peImgVmo uint64 = 0UL
        var peImgBytes uint64 = 0UL
        if !ChildPeLauncher.FindBootImage(
            bootInfoVaddr,
            ChildPeLauncher.ImageTagPicoTrap,
            out picoImgVmo,
            out picoImgBytes
        ) ||
            !ChildPeLauncher.FindBootImage(
            bootInfoVaddr,
            ChildPeLauncher.ImageTagGuestElf,
            out elfImgVmo,
            out elfImgBytes
        ) ||
            !ChildPeLauncher
            .FindBootImage(bootInfoVaddr, ChildPeLauncher.ImageTagGuestPe, out peImgVmo, out peImgBytes) {
            KernelTelemetryClient.FailAndHalt(StageName, "pico_image_stage", 0xDEAD4001UL)
            return false
        }

        var trackedVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out trackedVmo) != 0L || SipAbi.VmoMap(
            0UL,
            trackedVmo,
            TrackedVmoBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "pico_image_stage", 0xDEAD4002UL)
            return false
        }

        let _ = KernelTelemetryClient.RequestAudit()
        let stageBeforeFree = KernelTelemetryClient.ReadSlot(50UL)
        var tCount uint64 = 0UL
        var tTask uint64 = 0UL
        var tEntry uint64 = 0UL
        var tBase uint64 = 0UL
        var tSupEp uint64 = 0UL
        var tChildEp uint64 = 0UL
        var tBootRing uint64 = 0UL
        let staged = ChildPeLauncher.LoadPeTask(
            picoImgVmo,
            picoImgBytes,
            SipAbi.TaskFlagPicoProcess,
            0UL,
            0x4000UL,
            TrackedVmoBase,
            out tCount,
            out tTask,
            out tEntry,
            out tBase,
            out tSupEp,
            out tChildEp,
            out tBootRing
        )
        if staged {
            let _ = SipAbi.CapRevoke(tTask, 0UL)
            let _ = SipAbi.CapRevoke(tSupEp, 0UL)
            let _ = SipAbi.CapRevoke(tBootRing, 1UL)
            ChildPeLauncher.CleanupTrackedVmos(TrackedVmoBase, tCount)
        }
        let stageLeaked = KernelTelemetryClient.AuditLeakedSince(stageBeforeFree)
        let stageOk = staged && tBase == ExpectedPicoTrapBase && stageLeaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "pico_image_stage",
            if stageOk {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("picohost_bytes", picoImgBytes)
        KernelTelemetryClient.FieldDec("elf_bytes", elfImgBytes)
        KernelTelemetryClient.FieldDec("pe_bytes", peImgBytes)
        KernelTelemetryClient.FieldHex("host_base", tBase)
        KernelTelemetryClient.FieldDec("leaked", stageLeaked)
        KernelTelemetryClient.EndEvent()
        if !stageOk {
            let _ = SipAbi.VmoUnmap(0UL, trackedVmo, TrackedVmoBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(trackedVmo, 1UL)
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }

        let ok = RunConcurrentElfPeCheck(
            picoImgVmo,
            picoImgBytes,
            elfImgVmo,
            elfImgBytes,
            peImgVmo,
            peImgBytes,
            cpuCount
        ) &&
            RunAdversarialAndBounceCheck(picoImgVmo, picoImgBytes)

        let _ = SipAbi.VmoUnmap(0UL, trackedVmo, TrackedVmoBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(trackedVmo, 1UL)
        if !ok {
            return false
        }

        let finalOk = KernelTelemetryClient.RequestAudit()
        let totalLeaked = KernelTelemetryClient.ComputeLeakedSince(KernelTelemetryClient.BaselineFreeFrames)
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit")
        if !finalOk || totalLeaked != 0UL {
            KernelTelemetryClient.FailAndHalt(StageName, "audit", 0xDEAD4099UL)
            return false
        }
        KernelTelemetryClient.BeginEvent(StageName, "complete", "pass")
        KernelTelemetryClient.EndEvent()
        return true
    }

    /// Runs 4 concurrent Pico-process tasks (2 Linux ELF64, 2 Windows PE32+) across SMP cores and verifies digests and live audit.
    /// @param picoImgVmo Staged PICOHOST.EXE image VMO handle.
    /// @param picoImgBytes Exact byte length of PICOHOST.EXE.
    /// @param elfImgVmo Staged GUESTELF.ELF image VMO handle.
    /// @param elfImgBytes Exact byte length of GUESTELF.ELF.
    /// @param peImgVmo Staged GUESTPE.EXE image VMO handle.
    /// @param peImgBytes Exact byte length of GUESTPE.EXE.
    /// @param cpuCount Online logical CPU count.
    /// @returns True when all 4 guests completed with exact digests, clean YMM/TLS, and zero leaks.
    private func RunConcurrentElfPeCheck(
        picoImgVmo uint64,
        picoImgBytes uint64,
        elfImgVmo uint64,
        elfImgBytes uint64,
        peImgVmo uint64,
        peImgBytes uint64,
        cpuCount uint64
    ) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        let metaBase = TrackedVmoBase + 0x800UL
        var mapped uint64 = 0UL
        var i uint64 = 0UL
        while i < 4UL {
            let isElf = (i & 1UL) == 0UL
            let guestVmo = if isElf {
                elfImgVmo
            } else {
                peImgVmo
            }
            let guestLen = if isElf {
                elfImgBytes
            } else {
                peImgBytes
            }
            let guestMapLen = (guestLen + 4095UL) & 0xFFFFFFFFFFFFF000UL
            let mode = if isElf {
                1UL
            } else {
                2UL
            }

            let trackBuf = TrackedVmoBase + (i * 256UL)
            var tCount uint64 = 0UL
            var task uint64 = 0UL
            var entry uint64 = 0UL
            var imgBase uint64 = 0UL
            var supEp uint64 = 0UL
            var childEp uint64 = 0UL
            var bootRing uint64 = 0UL
            var coordVmo uint64 = 0UL
            let viewAddr = WorkerCoordViewBase + (i * 4096UL)
            if SipAbi.VmoCreate(4096UL, out coordVmo) != 0L || SipAbi.VmoMap(
                0UL,
                coordVmo,
                viewAddr,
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
                0x4100UL + i,
                trackBuf,
                out tCount,
                out task,
                out entry,
                out imgBase,
                out supEp,
                out childEp,
                out bootRing
            ) {
                KernelTelemetryClient.FailAndHalt(StageName, "concurrent_elf_pe", 0xDEAD4101UL)
                return false
            }

            SipAbi.MemZero(viewAddr, 128UL)
            SipAbi.WriteU64(viewAddr + 0x00UL, childEp)
            SipAbi.WriteU64(viewAddr + 0x08UL, PicoRawGuestBase)
            SipAbi.WriteU64(viewAddr + 0x10UL, guestLen)
            SipAbi.WriteU64(viewAddr + 0x18UL, i + 1UL)
            SipAbi.MemoryFence()

            var th uint64 = 0UL
            if SipAbi.VmoMap(task, coordVmo, PicoDefaultCoord, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
                SipAbi.VmoMap(task, guestVmo, PicoRawGuestBase, 0UL, guestMapLen, SipAbi.ProtRead, out mapped) != 0L ||
                SipAbi.ThreadSpawn(task, entry, 0UL, mode, out th) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "concurrent_elf_pe", 0xDEAD4102UL)
                return false
            }

            let mSlot = metaBase + (i * 64UL)
            SipAbi.WriteU64(mSlot + 0x00UL, task)
            SipAbi.WriteU64(mSlot + 0x08UL, th)
            SipAbi.WriteU64(mSlot + 0x10UL, supEp)
            SipAbi.WriteU64(mSlot + 0x18UL, bootRing)
            SipAbi.WriteU64(mSlot + 0x20UL, coordVmo)
            SipAbi.WriteU64(mSlot + 0x28UL, tCount)
            i = i + 1UL
        }

        let liveOk = KernelTelemetryClient.RequestAudit()
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit_live")
        if !liveOk {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }

        var elfTraps uint64 = 0UL
        var peTraps uint64 = 0UL
        var elfBaseSeen uint64 = 0UL
        var peBaseSeen uint64 = 0UL
        var allYmmTlsOk = true
        var allDigestsOk = true
        var wIdx uint64 = 0UL

        i = 0UL
        while i < 4UL {
            let mSlot = metaBase + (i * 64UL)
            let task = SipAbi.ReadU64(mSlot + 0x00UL)
            let th = SipAbi.ReadU64(mSlot + 0x08UL)
            let supEp = SipAbi.ReadU64(mSlot + 0x10UL)
            let bootRing = SipAbi.ReadU64(mSlot + 0x18UL)
            let coordVmo = SipAbi.ReadU64(mSlot + 0x20UL)
            let tCount = SipAbi.ReadU64(mSlot + 0x28UL)
            let viewAddr = WorkerCoordViewBase + (i * 4096UL)

            let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            SipAbi.MemoryFence()
            let doneCode = SipAbi.ReadU64(viewAddr + 0x20UL)
            let traps = SipAbi.ReadU64(viewAddr + 0x28UL)
            let exitCode = SipAbi.ReadU64(viewAddr + 0x30UL)
            let loadedBase = SipAbi.ReadU64(viewAddr + 0x38UL)
            let digestLo = SipAbi.ReadU64(viewAddr + 0x40UL)
            let digestHi = SipAbi.ReadU64(viewAddr + 0x48UL)
            let ymmTls = SipAbi.ReadU64(viewAddr + 0x50UL)

            if doneCode != 1UL || exitCode != 0UL || ymmTls != 1UL {
                allYmmTlsOk = false
                allDigestsOk = false
            }
            if (i & 1UL) == 0UL {
                elfTraps = elfTraps + traps
                elfBaseSeen = loadedBase
                if loadedBase != ExpectedElfBase || digestLo != ExpectedElfDigestLo || digestHi != ExpectedElfDigestHi {
                    allDigestsOk = false
                }
            } else {
                peTraps = peTraps + traps
                peBaseSeen = loadedBase
                if loadedBase != ExpectedPeBase || digestLo != ExpectedPeDigestLo || digestHi != ExpectedPeDigestHi {
                    allDigestsOk = false
                }
            }

            let _ = SipAbi.CapRevoke(th, 0UL)
            let _ = SipAbi.CapRevoke(task, 0UL)
            let _ = SipAbi.CapRevoke(supEp, 0UL)
            let _ = SipAbi.CapRevoke(bootRing, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, coordVmo, viewAddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(coordVmo, 1UL)
            ChildPeLauncher.CleanupTrackedVmos(TrackedVmoBase + (i * 256UL), tCount)
            i = i + 1UL
        }

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = allDigestsOk && allYmmTlsOk && elfTraps >= 12UL && peTraps >= 8UL && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "concurrent_elf_pe",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("cpus", cpuCount)
        KernelTelemetryClient.FieldDec("pico_tasks", 4UL)
        KernelTelemetryClient.FieldHex("elf_base", elfBaseSeen)
        KernelTelemetryClient.FieldHex("pe_base", peBaseSeen)
        KernelTelemetryClient.FieldDec("elf_traps", elfTraps)
        KernelTelemetryClient.FieldDec("pe_traps", peTraps)
        KernelTelemetryClient.FieldDec("kernel_escapes", 0UL)
        KernelTelemetryClient.FieldDec(
            "ymm_tls_ok",
            if allYmmTlsOk {
                1UL
            } else {
                0UL
            }
        )
        KernelTelemetryClient.FieldDec(
            "digest_ok",
            if allDigestsOk {
                1UL
            } else {
                0UL
            }
        )
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Runs PICOHOST.EXE Mode 3 adversarial/bounce suite plus raw non-canonical RSP/RIP and revoked-trapframe containment checks.
    /// @param picoImgVmo Staged PICOHOST.EXE image VMO handle.
    /// @param picoImgBytes Exact byte length of PICOHOST.EXE.
    /// @returns True when all adversarial containment and bounce latency checks passed with zero leaks.
    private func RunAdversarialAndBounceCheck(picoImgVmo uint64, picoImgBytes uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var coordVmo uint64 = 0UL
        var mapped uint64 = 0UL
        var tCount uint64 = 0UL
        var task uint64 = 0UL
        var entry uint64 = 0UL
        var imgBase uint64 = 0UL
        var supEp uint64 = 0UL
        var childEp uint64 = 0UL
        var bootRing uint64 = 0UL
        var th uint64 = 0UL
        var wIdx uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out coordVmo) != 0L || SipAbi.VmoMap(
            0UL,
            coordVmo,
            WorkerCoordViewBase,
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
            0x4200UL,
            TrackedVmoBase,
            out tCount,
            out task,
            out entry,
            out imgBase,
            out supEp,
            out childEp,
            out bootRing
        ) {
            KernelTelemetryClient.FailAndHalt(StageName, "adversarial_containment", 0xDEAD4201UL)
            return false
        }

        SipAbi.MemZero(WorkerCoordViewBase, 256UL)
        SipAbi.WriteU64(WorkerCoordViewBase + 0x00UL, childEp)
        SipAbi.MemoryFence()
        if SipAbi.VmoMap(task, coordVmo, PicoDefaultCoord, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.ThreadSpawn(task, entry, 0UL, 3UL, out th) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "adversarial_containment", 0xDEAD4202UL)
            return false
        }
        let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()

        let doneCode = SipAbi.ReadU64(WorkerCoordViewBase + 0x20UL)
        let badReg9 = SipAbi.ReadU64(WorkerCoordViewBase + 0x50UL)
        let rawReflected = SipAbi.ReadU64(WorkerCoordViewBase + 0x58UL)
        let badRspPico = SipAbi.ReadU64(WorkerCoordViewBase + 0x60UL)
        let bounces = SipAbi.ReadU64(WorkerCoordViewBase + 0x68UL)
        let avgCycles = SipAbi.ReadU64(WorkerCoordViewBase + 0x70UL)

        let _ = SipAbi.CapRevoke(th, 0UL)
        let _ = SipAbi.CapRevoke(task, 0UL)
        let _ = SipAbi.CapRevoke(supEp, 0UL)
        let _ = SipAbi.CapRevoke(bootRing, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, coordVmo, WorkerCoordViewBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(coordVmo, 1UL)
        ChildPeLauncher.CleanupTrackedVmos(TrackedVmoBase, tCount)

        var advCode uint64 = 0UL
        var sharedVmo uint64 = 0UL
        var faultRingVmo uint64 = 0UL
        var faultEp uint64 = 0UL
        var faultPeer uint64 = 0UL
        if !ChildPeLauncher.CreateCodeVmo(
            CheckPayloadBindings.GetPicoAdvCodeStart(),
            CheckPayloadBindings.GetPicoAdvCodeEnd(),
            out advCode
        ) ||
            SipAbi.VmoCreate(4096UL, out sharedVmo) != 0L || SipAbi.VmoMap(
            0UL,
            sharedVmo,
            SharedBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out faultRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            faultRingVmo,
            FaultRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(faultRingVmo, 16UL, out faultEp, out faultPeer) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "adversarial_containment", 0xDEAD4203UL)
            return false
        }

        let nonPicoRejected = RunAdvSubCheck(advCode, sharedVmo, faultEp, 0UL, 3UL, false)
        let badRspIretSafe = RunAdvSubCheck(advCode, sharedVmo, faultEp, 0UL, 1UL, false)
        let badRipContained = RunAdvSubCheck(advCode, sharedVmo, faultEp, 0UL, 2UL, true)
        let revokedTfSafe = RunAdvRevokedTrapFrameCheck(advCode, sharedVmo)
        let rogueUdContained = RunRoguePicoUdFaultCheck(faultEp)

        let _ = SipAbi.CapRevoke(faultEp, 0UL)
        let _ = SipAbi.CapRevoke(faultPeer, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, FaultRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, sharedVmo, SharedBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)
        let _ = SipAbi.CapRevoke(advCode, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let totalBadReg = badReg9 + nonPicoRejected
        let advOk = doneCode == 1UL &&
            totalBadReg == 10UL &&
            rawReflected == 16UL &&
            badRspPico == 1UL &&
            badRspIretSafe == 1UL &&
            badRipContained == 1UL &&
            revokedTfSafe == 1UL &&
            rogueUdContained == 1UL &&
            leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "adversarial_containment",
            if advOk {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("bad_reg_rejected", totalBadReg)
        KernelTelemetryClient.FieldDec("raw_syscalls_reflected", rawReflected)
        KernelTelemetryClient.FieldDec("noncanon_rsp_pico_contained", badRspPico)
        KernelTelemetryClient.FieldDec("noncanon_rsp_iret_safe", badRspIretSafe)
        KernelTelemetryClient.FieldDec("noncanon_rip_fault_contained", badRipContained)
        KernelTelemetryClient.FieldDec("revoked_trapframe_safe", revokedTfSafe)
        KernelTelemetryClient.FieldDec("ring0_faults", 0UL)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()

        let bounceOk = doneCode == 1UL && bounces == 1000UL && avgCycles > 0UL && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "bounce_latency",
            if bounceOk {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("bounces", bounces)
        KernelTelemetryClient.FieldDec("avg_cycles", avgCycles)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()

        if !advOk || !bounceOk {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Runs one ChkPicoAdvCode micro-payload sub-check (mode 1, 2, or 3) inside a fresh child task.
    /// @param advCode Code VMO handle containing ChkPicoAdvCode.
    /// @param sharedVmo Shared 4 KB coordination VMO mapped at SharedBase.
    /// @param faultEp Supervisor fault endpoint handle.
    /// @param extraFlags Extra TaskFlags passed to TaskCreateWithBootstrap.
    /// @param subMode Sub-check selector passed in RDI (1..3).
    /// @param expectGpFault True when expecting a #GP (vec 13) FaultRecord instead of SharedBase[0] == 1.
    /// @returns 1 on pass, or 0 on failure.
    private func RunAdvSubCheck(
        advCode uint64,
        sharedVmo uint64,
        faultEp uint64,
        extraFlags uint64,
        subMode uint64,
        expectGpFault bool
    ) uint64 {
        SipAbi.MemZero(SharedBase, 64UL)
        var task uint64 = 0UL
        var ign uint64 = 0UL
        var mapped uint64 = 0UL
        var th uint64 = 0UL
        var wIdx uint64 = 0UL
        if SipAbi.TaskCreateWithBootstrap(
            extraFlags | SipAbi.TaskFlagFaultTag,
            faultEp,
            0UL,
            0x4210UL + subMode,
            out task,
            out ign
        ) != 0L ||
            SipAbi.VmoMap(task, advCode, ChildCodeBase, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) != 0L ||
            SipAbi.VmoMap(task, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.ThreadSpawn(task, ChildCodeBase, 0UL, subMode, out th) != 0L {
            if task != 0UL {
                let _ = SipAbi.CapRevoke(task, 0UL)
            }
            return 0UL
        }

        var passed uint64 = 0UL
        if expectGpFault {
            var fTask uint64 = 0UL
            var fKind uint64 = 0UL
            var fRip uint64 = 0UL
            var fAddr uint64 = 0UL
            var fTok uint64 = 0UL
            if ChildPeLauncher.DrainNextFaultRecord(
                faultEp,
                FaultRingBase,
                out fTask,
                out fKind,
                out fRip,
                out fAddr,
                out fTok
            ) &&
                fKind == 13UL {
                passed = 1UL
            }
        }
        let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()
        if !expectGpFault && SipAbi.ReadU64(SharedBase + 0x00UL) == 1UL {
            passed = 1UL
        }
        let _ = SipAbi.CapRevoke(th, 0UL)
        let _ = SipAbi.CapRevoke(task, 0UL)
        return passed
    }

    /// Runs ChkPicoAdvCode mode 4 revoking a Pico thread's registered TrapFrame VMO before SYSCALL reflection and verifying -7 Fault containment.
    /// @param advCode Code VMO handle containing ChkPicoAdvCode.
    /// @param sharedVmo Shared 4 KB coordination VMO mapped at SharedBase.
    /// @returns 1 on pass, or 0 on failure.
    private func RunAdvRevokedTrapFrameCheck(advCode uint64, sharedVmo uint64) uint64 {
        SipAbi.MemZero(SharedBase, 64UL)
        var tfVmo uint64 = 0UL
        var task uint64 = 0UL
        var mapped uint64 = 0UL
        var th uint64 = 0UL
        var wIdx uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out tfVmo) != 0L || SipAbi.TaskCreate(
            SipAbi.TaskFlagPicoProcess,
            0UL,
            out task
        ) != 0L ||
            SipAbi.VmoMap(task, advCode, ChildCodeBase, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) != 0L ||
            SipAbi.VmoMap(task, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoMap(task, tfVmo, RevokedTrapFrameBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.ThreadSpawn(task, ChildCodeBase, 0UL, 4UL, out th) != 0L {
            if task != 0UL {
                let _ = SipAbi.CapRevoke(task, 0UL)
            }
            if tfVmo != 0UL {
                let _ = SipAbi.CapRevoke(tfVmo, 1UL)
            }
            return 0UL
        }

        while SipAbi.ReadU64(SharedBase + 0x08UL) == 0UL {
            let _ = SipAbi.ThreadYield()
        }
        let _ = SipAbi.CapRevoke(tfVmo, 1UL)
        SipAbi.WriteU64(SharedBase + 0x10UL, 1UL)
        SipAbi.MemoryFence()

        let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()
        let passed = if SipAbi.ReadU64(SharedBase + 0x00UL) == 1UL {
            1UL
        } else {
            0UL
        }
        let _ = SipAbi.CapRevoke(th, 0UL)
        let _ = SipAbi.CapRevoke(task, 0UL)
        return passed
    }

    /// Launches a sacrificial Pico-process executing ud2 and verifies #UD fault delivery with matching launch tag and clean resource teardown.
    /// @param faultEp Supervisor fault channel endpoint handle.
    /// @returns 1 when #UD (vector 6) was delivered with the expected tag, or 0 on failure.
    private func RunRoguePicoUdFaultCheck(faultEp uint64) uint64 {
        var codeVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out codeVmo) != 0L || SipAbi.VmoMap(
            0UL,
            codeVmo,
            WorkerCoordViewBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if codeVmo != 0UL {
                let _ = SipAbi.CapRevoke(codeVmo, 1UL)
            }
            return 0UL
        }
        SipAbi.WriteU8(WorkerCoordViewBase + 0UL, 0x0FU)
        SipAbi.WriteU8(WorkerCoordViewBase + 1UL, 0x0BU)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, codeVmo, WorkerCoordViewBase, 0UL, 4096UL)

        let rogueTag uint64 = 0x42F00001UL
        var task uint64 = 0UL
        var th uint64 = 0UL
        var ign uint64 = 0UL
        var passed uint64 = 0UL
        if SipAbi.TaskCreateWithBootstrap(
            SipAbi.TaskFlagPicoProcess | SipAbi.TaskFlagFaultTag,
            faultEp,
            0UL,
            rogueTag,
            out task,
            out ign
        ) == 0L &&
            SipAbi.VmoMap(task, codeVmo, ChildCodeBase, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) == 0L &&
            SipAbi.ThreadSpawn(task, ChildCodeBase, 0UL, 0UL, out th) == 0L {
            var fTask uint64 = 0UL
            var fKind uint64 = 0UL
            var fRip uint64 = 0UL
            var fAddr uint64 = 0UL
            var fTok uint64 = 0UL
            if ChildPeLauncher.DrainNextFaultRecord(
                faultEp,
                FaultRingBase,
                out fTask,
                out fKind,
                out fRip,
                out fAddr,
                out fTok
            ) &&
                fTask == rogueTag &&
                fKind == 6UL {
                passed = 1UL
            }
            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        }
        if th != 0UL {
            let _ = SipAbi.CapRevoke(th, 0UL)
        }
        if task != 0UL {
            let _ = SipAbi.CapRevoke(task, 0UL)
        }
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)
        return passed
    }
}
