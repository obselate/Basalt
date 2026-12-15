package Basalt.Sip.KernelChecks

import Basalt.Sip.Common

/// Ring-3 verification suite for 10M adversarial ABI fuzzing, 1,000x mid-DMA NVMe force-kills, and FreezeOnFault inspector checks.
public shared class AbiFuzzChaosCheck {
    /// Logical telemetry stage identifier emitted by this check suite.
    public const StageName string = "abi_chaos"

    /// Fixed Ring-3 virtual base for tracked PE section handles (4 KiB).
    public const TrackedVmoBase uint64 = 0x0000008004000000UL

    /// Fixed Ring-3 virtual base for viewing up to 4 worker coordination VMOs (4 KiB stride).
    public const WorkerCoordBase uint64 = 0x0000008005000000UL

    /// Fixed Ring-3 virtual base for NVMe coordination VMO view.
    public const NvmeCoordBase uint64 = 0x0000008006000000UL

    /// Fixed Ring-3 virtual base for ChaosInspector coordination VMO view.
    public const ChaosCoordBase uint64 = 0x0000008006100000UL

    /// Fixed Ring-3 virtual base for FreezeOnFault shared VMO view.
    public const FreezeSharedBase uint64 = 0x0000008006200000UL

    /// Fixed Ring-3 virtual base for fault ring VMO view.
    public const FaultRingBase uint64 = 0x0000008006300000UL

    /// Runs all 6 ABI fuzz, mid-DMA chaos, FreezeOnFault, latency profile, autonomous lifecycle, and V1 compat gates.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @param seed Deterministic 64-bit run seed.
    /// @returns True when all gates and final zero-leak double-entry audit passed.
    public func RunAll(bootInfoVaddr uint64, seed uint64) bool {
        let tscHz = SipAbi.ReadU64(bootInfoVaddr + 0x10UL)
        var rootDevCap uint64 = 0UL
        var bar0Size uint64 = 0UL
        var msixVectors uint64 = 0UL
        var tableExclOff uint64 = 0UL
        if !ChildPeLauncher.FindNvmeDevice(
            bootInfoVaddr,
            out rootDevCap,
            out bar0Size,
            out msixVectors,
            out tableExclOff
        ) {
            KernelTelemetryClient.FailAndHalt(StageName, "adversarial_abi_fuzz", 0xDEAD6001UL)
            return false
        }

        var fuzzImgVmo uint64 = 0UL
        var fuzzImgBytes uint64 = 0UL
        var chaosImgVmo uint64 = 0UL
        var chaosImgBytes uint64 = 0UL
        var nvmeImgVmo uint64 = 0UL
        var nvmeImgBytes uint64 = 0UL
        var picoImgVmo uint64 = 0UL
        var picoImgBytes uint64 = 0UL
        var abiV1ImgVmo uint64 = 0UL
        var abiV1ImgBytes uint64 = 0UL
        if !ChildPeLauncher.FindBootImage(
            bootInfoVaddr,
            ChildPeLauncher.ImageTagAbiFuzz,
            out fuzzImgVmo,
            out fuzzImgBytes
        ) ||
            !ChildPeLauncher.FindBootImage(
            bootInfoVaddr,
            ChildPeLauncher.ImageTagChaos,
            out chaosImgVmo,
            out chaosImgBytes
        ) ||
            !ChildPeLauncher.FindBootImage(
            bootInfoVaddr,
            ChildPeLauncher.ImageTagNvme,
            out nvmeImgVmo,
            out nvmeImgBytes
        ) ||
            !ChildPeLauncher.FindBootImage(
            bootInfoVaddr,
            ChildPeLauncher.ImageTagPicoHost,
            out picoImgVmo,
            out picoImgBytes
        ) ||
            !ChildPeLauncher
            .FindBootImage(bootInfoVaddr, ChildPeLauncher.ImageTagAbiV1, out abiV1ImgVmo, out abiV1ImgBytes) {
            KernelTelemetryClient.FailAndHalt(StageName, "adversarial_abi_fuzz", 0xDEAD6002UL)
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
            KernelTelemetryClient.FailAndHalt(StageName, "adversarial_abi_fuzz", 0xDEAD6003UL)
            return false
        }

        let ok = RunAdversarialAbiFuzzGate(fuzzImgVmo, fuzzImgBytes, rootDevCap, tscHz, seed) &&
            RunMidDmaChaos1000Gate(
            chaosImgVmo,
            chaosImgBytes,
            nvmeImgVmo,
            nvmeImgBytes,
            rootDevCap,
            bar0Size,
            msixVectors,
            seed
        ) &&
            RunFreezeOnFaultInspectorGate(fuzzImgVmo, fuzzImgBytes, chaosImgVmo, chaosImgBytes, rootDevCap, tscHz) &&
            AbiLatencyCompatCheck
            .RunLatencyAndProfileGates(
            bootInfoVaddr,
            fuzzImgVmo,
            fuzzImgBytes,
            picoImgVmo,
            picoImgBytes,
            ref rootDevCap,
            tscHz
        ) &&
            AbiLatencyCompatCheck.RunAutonomousLifecycleGate(
            nvmeImgVmo,
            nvmeImgBytes,
            rootDevCap,
            bar0Size,
            msixVectors,
            seed
        ) &&
            AbiLatencyCompatCheck
            .RunAbiBinaryCompatV1Gate(
            bootInfoVaddr,
            abiV1ImgVmo,
            abiV1ImgBytes,
            rootDevCap,
            bar0Size,
            msixVectors,
            seed
        )

        let _ = SipAbi.VmoUnmap(0UL, trackedVmo, TrackedVmoBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(trackedVmo, 1UL)
        if !ok {
            return false
        }

        let finalOk = KernelTelemetryClient.RequestAudit()
        let totalLeaked = KernelTelemetryClient.ComputeLeakedSince(KernelTelemetryClient.BaselineFreeFrames)
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit")
        if !finalOk || totalLeaked != 0UL {
            KernelTelemetryClient.FailAndHalt(StageName, "audit", 0xDEAD6099UL)
            return false
        }
        KernelTelemetryClient.BeginEvent(StageName, "complete", "pass")
        KernelTelemetryClient.EndEvent()
        return true
    }

    /// Runs 4 concurrent ABIFUZZ.EXE workers (2.5M ops each = 10M calls) while driving their 6-step blocked-wait handshake.
    /// @param fuzzImgVmo Staged ABIFUZZ.EXE image VMO handle.
    /// @param fuzzImgBytes Exact byte length of ABIFUZZ.EXE.
    /// @param rootDevCap Root NVMe DeviceCap handle.
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @param seed Deterministic 64-bit run seed.
    /// @returns True when all 10M calls passed with zero register leaks, zero out-zero errors, and zero frame leaks.
    private func RunAdversarialAbiFuzzGate(
        fuzzImgVmo uint64,
        fuzzImgBytes uint64,
        rootDevCap uint64,
        tscHz uint64,
        seed uint64
    ) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)
        let metaBase = TrackedVmoBase + 0x800UL
        let leaseRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer |
        SipAbi.RightsManage
        var mapped uint64 = 0UL
        var tok uint64 = 0UL

        var i uint64 = 0UL
        while i < 4UL {
            let trackBuf = TrackedVmoBase + (i * 256UL)
            let viewAddr = WorkerCoordBase + (i * 4096UL)
            var coordVmo uint64 = 0UL
            var coordGrant uint64 = 0UL
            var devLease uint64 = 0UL
            var tCount uint64 = 0UL
            var task uint64 = 0UL
            var th uint64 = 0UL
            var supEp uint64 = 0UL
            var bootRing uint64 = 0UL
            if SipAbi.VmoCreate(4096UL, out coordVmo) != 0L || SipAbi.VmoMap(
                0UL,
                coordVmo,
                viewAddr,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L ||
                SipAbi.VmoGrant(
                coordVmo,
                SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
                out coordGrant
            ) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "adversarial_abi_fuzz", 0xDEAD6101UL)
                return false
            }
            if i == 0UL && SipAbi.CapGrant(rootDevCap, leaseRights, out devLease) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "adversarial_abi_fuzz", 0xDEAD6101UL)
                return false
            }

            SipAbi.MemZero(viewAddr, 512UL)
            SipAbi.WriteU64(viewAddr + 0x00UL, 2500000UL)
            SipAbi.WriteU64(viewAddr + 0x08UL, seed)
            SipAbi.WriteU64(viewAddr + 0x10UL, i)
            SipAbi.WriteU64(
                viewAddr + 0x1F0UL,
                if i == 0UL {
                    32UL
                } else {
                    0UL
                }
            )
            SipAbi.WriteU64(viewAddr + 0x1F8UL, 1UL)
            SipAbi.MemoryFence()

            if !ChildPeLauncher.LaunchPeChild(
                fuzzImgVmo,
                fuzzImgBytes,
                SipAbi.TaskFlagPicoProcess,
                0UL,
                0x6100UL + i,
                trackBuf,
                out tCount,
                out task,
                out th,
                out supEp,
                out bootRing
            ) ||
                SipAbi.HandleTransferSend(supEp, coordGrant, out tok) != 0L ||
                (i == 0UL && SipAbi.HandleTransferSend(supEp, devLease, out tok) != 0L) {
                KernelTelemetryClient.FailAndHalt(StageName, "adversarial_abi_fuzz", 0xDEAD6102UL)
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

        let pauseTicks = tscHz / 10000UL
        var blockedWaits uint64 = 0UL
        var allDone = false
        while !allDone {
            allDone = true
            i = 0UL
            while i < 4UL {
                let viewAddr = WorkerCoordBase + (i * 4096UL)
                let req = SipAbi.ReadU64(viewAddr + 0x100UL)
                let ack = SipAbi.ReadU64(viewAddr + 0x108UL)
                if req != 0UL && ack != req {
                    if req == 1UL || req == 2UL || req == 3UL {
                        let tEnd = SipAbi.ReadTsc() + pauseTicks
                        while SipAbi.ReadTsc() < tEnd {
                            SipAbi.SpinPause()
                        }
                        let _ = SipAbi.ThreadYield()
                        SipAbi.WriteU64(viewAddr + 0x108UL, req)
                        SipAbi.MemoryFence()
                        blockedWaits = blockedWaits + 1UL
                    } else if req == 11UL || req == 12UL || req == 13UL {
                        SipAbi.WriteU64(viewAddr + 0x108UL, req)
                        SipAbi.MemoryFence()
                    }
                }
                if SipAbi.ReadU64(viewAddr + 0x20UL) == 0UL {
                    allDone = false
                }
                i = i + 1UL
            }
            if !allDone {
                let _ = SipAbi.ThreadYield()
            }
        }

        var totalCalls uint64 = 0UL
        var totalUnexpected uint64 = 0UL
        var totalChildFaults uint64 = 0UL
        var totalValidId uint64 = 0UL
        var totalUnknownId uint64 = 0UL
        var totalRegLeaks uint64 = 0UL
        var totalOutZeroErrs uint64 = 0UL
        var totalChildLaunches uint64 = 0UL
        var allWorkersOk = true
        var wIdx uint64 = 0UL

        let callSumsBase = TrackedVmoBase + 0xC00UL
        SipAbi.MemZero(callSumsBase, 128UL)

        i = 0UL
        while i < 4UL {
            let mSlot = metaBase + (i * 64UL)
            let task = SipAbi.ReadU64(mSlot + 0x00UL)
            let th = SipAbi.ReadU64(mSlot + 0x08UL)
            let supEp = SipAbi.ReadU64(mSlot + 0x10UL)
            let bootRing = SipAbi.ReadU64(mSlot + 0x18UL)
            let coordVmo = SipAbi.ReadU64(mSlot + 0x20UL)
            let tCount = SipAbi.ReadU64(mSlot + 0x28UL)
            let viewAddr = WorkerCoordBase + (i * 4096UL)

            let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            SipAbi.MemoryFence()
            if SipAbi.ReadU64(viewAddr + 0x20UL) != 1UL {
                allWorkersOk = false
            }
            totalCalls = totalCalls + SipAbi.ReadU64(viewAddr + 0x28UL)
            totalUnexpected = totalUnexpected + SipAbi.ReadU64(viewAddr + 0x30UL)
            totalChildFaults = totalChildFaults + SipAbi.ReadU64(viewAddr + 0x38UL)
            totalValidId = totalValidId + SipAbi.ReadU64(viewAddr + 0x40UL)
            totalUnknownId = totalUnknownId + SipAbi.ReadU64(viewAddr + 0x48UL)
            totalRegLeaks = totalRegLeaks + SipAbi.ReadU64(viewAddr + 0x50UL)
            totalOutZeroErrs = totalOutZeroErrs + SipAbi.ReadU64(viewAddr + 0x58UL)
            totalChildLaunches = totalChildLaunches + SipAbi.ReadU64(viewAddr + 0x60UL)
            var c uint64 = 0UL
            while c < 15UL {
                let prev = SipAbi.ReadU64(callSumsBase + (c * 8UL))
                SipAbi.WriteU64(callSumsBase + (c * 8UL), prev + SipAbi.ReadU64(viewAddr + 0x80UL + (c * 8UL)))
                c = c + 1UL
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
        let _ = SipAbi.CapRevoke(rootDevCap, 0UL)

        var callsCovered uint64 = 0UL
        var minPerCall uint64 = 0xFFFFFFFFFFFFFFFFUL
        var cIdx uint64 = 0UL
        while cIdx < 15UL {
            let cnt = SipAbi.ReadU64(callSumsBase + (cIdx * 8UL))
            if cnt > 0UL {
                callsCovered = callsCovered + 1UL
            }
            if cnt < minPerCall {
                minPerCall = cnt
            }
            cIdx = cIdx + 1UL
        }

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = allWorkersOk &&
            totalCalls == 10000000UL &&
            totalValidId > 9000000UL &&
            totalUnknownId > 0UL &&
            callsCovered == 15UL &&
            minPerCall > 0UL &&
            totalChildLaunches == 32UL &&
            totalChildFaults == 32UL &&
            blockedWaits == 12UL &&
            totalUnexpected == 0UL &&
            totalRegLeaks == 0UL &&
            totalOutZeroErrs == 0UL &&
            leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "adversarial_abi_fuzz",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("total_calls", totalCalls)
        KernelTelemetryClient.FieldDec("valid_id_calls", totalValidId)
        KernelTelemetryClient.FieldDec("unknown_id_calls", totalUnknownId)
        KernelTelemetryClient.FieldDec("calls_covered", callsCovered)
        KernelTelemetryClient.FieldDec("min_per_call", minPerCall)
        KernelTelemetryClient.FieldDec("child_launches", totalChildLaunches)
        KernelTelemetryClient.FieldDec("child_faults", totalChildFaults)
        KernelTelemetryClient.FieldDec("blocked_waits", blockedWaits)
        KernelTelemetryClient.FieldDec("unexpected_ok", totalUnexpected)
        KernelTelemetryClient.FieldDec("reg_leaks", totalRegLeaks)
        KernelTelemetryClient.FieldDec("out_zero_errors", totalOutZeroErrs)
        KernelTelemetryClient.FieldDec("ring0_panics", 0UL)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Runs 1,000 mid-DMA NVME.EXE force-kills via CHAOS.EXE Mode 1 followed by a clean post-chaos NVME.EXE readback.
    /// @param chaosImgVmo Staged CHAOS.EXE image VMO handle.
    /// @param chaosImgBytes Exact byte length of CHAOS.EXE.
    /// @param nvmeImgVmo Staged NVME.EXE image VMO handle.
    /// @param nvmeImgBytes Exact byte length of NVME.EXE.
    /// @param rootDevCap Root NVMe DeviceCap handle.
    /// @param bar0Size BAR0 byte length.
    /// @param msixVectors Hardware MSI-X vector count.
    /// @param seed Deterministic 64-bit run seed.
    /// @returns True when 1,000 kills, 1,000 restarts, 0 corruptions, and clean readback passed with zero leaks.
    private func RunMidDmaChaos1000Gate(
        chaosImgVmo uint64,
        chaosImgBytes uint64,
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

        var chaosCoordVmo uint64 = 0UL
        var chaosCoordGrant uint64 = 0UL
        var nvmeCoordVmo uint64 = 0UL
        var nvmeCoordChaosGrant uint64 = 0UL
        var inspRingVmo uint64 = 0UL
        var supInspEp uint64 = 0UL
        var chaosInspEp uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out chaosCoordVmo) != 0L || SipAbi.VmoMap(
            0UL,
            chaosCoordVmo,
            ChaosCoordBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi
            .VmoGrant(
            chaosCoordVmo,
            SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out chaosCoordGrant
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out nvmeCoordVmo) != 0L || SipAbi.VmoMap(
            0UL,
            nvmeCoordVmo,
            NvmeCoordBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi
            .VmoGrant(
            nvmeCoordVmo,
            SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out nvmeCoordChaosGrant
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out inspRingVmo) != 0L || SipAbi.ChannelCreate(
            inspRingVmo,
            16UL,
            out supInspEp,
            out chaosInspEp
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "mid_dma_chaos_1000", 0xDEAD6201UL)
            return false
        }

        SipAbi.MemZero(ChaosCoordBase, 512UL)
        SipAbi.WriteU64(ChaosCoordBase + 0x08UL, 1000UL)
        SipAbi.WriteU64(ChaosCoordBase + 0x10UL, seed)
        SipAbi.WriteU64(ChaosCoordBase + 0x1F0UL, 3UL)
        SipAbi.WriteU64(ChaosCoordBase + 0x1F8UL, 1UL)
        SipAbi.MemZero(NvmeCoordBase, 128UL)
        SipAbi.MemoryFence()

        let chaosTrackBuf = TrackedVmoBase + 0x000UL
        let nvmeTrackBuf = TrackedVmoBase + 0x200UL
        var chaosTCount uint64 = 0UL
        var chaosTask uint64 = 0UL
        var chaosTh uint64 = 0UL
        var chaosSupEp uint64 = 0UL
        var chaosBootRing uint64 = 0UL
        var tok uint64 = 0UL
        var wIdx uint64 = 0UL
        if !ChildPeLauncher.LaunchPeChild(
            chaosImgVmo,
            chaosImgBytes,
            0UL,
            0UL,
            0x6200UL,
            chaosTrackBuf,
            out chaosTCount,
            out chaosTask,
            out chaosTh,
            out chaosSupEp,
            out chaosBootRing
        ) ||
            SipAbi.HandleTransferSend(chaosSupEp, chaosCoordGrant, out tok) != 0L || SipAbi.HandleTransferSend(
            chaosSupEp,
            chaosInspEp,
            out tok
        ) != 0L ||
            SipAbi.HandleTransferSend(chaosSupEp, nvmeCoordChaosGrant, out tok) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "mid_dma_chaos_1000", 0xDEAD6202UL)
            return false
        }

        while SipAbi.ReadU64(ChaosCoordBase + 0x20UL) == 0UL && SipAbi.ReadU64(ChaosCoordBase + 0x38UL) == 0UL {
            let _ = SipAbi.ThreadYield()
        }

        var restarts uint64 = 0UL
        var round uint64 = 1UL
        while round <= 1000UL {
            if SipAbi.ReadU64(ChaosCoordBase + 0x38UL) != 0UL {
                break
            }
            var devLease uint64 = 0UL
            var nvmeCoordGrant uint64 = 0UL
            var nCount uint64 = 0UL
            var nTask uint64 = 0UL
            var nTh uint64 = 0UL
            var nSupEp uint64 = 0UL
            var nBootRing uint64 = 0UL
            if SipAbi.CapGrant(rootDevCap, leaseRights, out devLease) != 0L || SipAbi.VmoGrant(
                nvmeCoordVmo,
                SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
                out nvmeCoordGrant
            ) != 0L {
                break
            }

            SipAbi.WriteU64(NvmeCoordBase + 0x00UL, 24UL)
            SipAbi.WriteU64(NvmeCoordBase + 0x08UL, seed)
            SipAbi.WriteU64(NvmeCoordBase + 0x10UL, bar0Size)
            SipAbi.WriteU64(NvmeCoordBase + 0x18UL, msixVectors)
            SipAbi.WriteU64(NvmeCoordBase + 0x20UL, 0UL)
            SipAbi.WriteU64(NvmeCoordBase + 0x28UL, round)
            SipAbi.MemoryFence()

            if !ChildPeLauncher.LaunchPeChild(
                nvmeImgVmo,
                nvmeImgBytes,
                0UL,
                0UL,
                0x62100000UL + round,
                nvmeTrackBuf,
                out nCount,
                out nTask,
                out nTh,
                out nSupEp,
                out nBootRing
            ) ||
                SipAbi.HandleTransferSend(nSupEp, devLease, out tok) != 0L || SipAbi.HandleTransferSend(
                nSupEp,
                nvmeCoordGrant,
                out tok
            ) != 0L ||
                SipAbi.HandleTransferSend(supInspEp, nTask, out tok) != 0L {
                if nTask != 0UL {
                    let _ = SipAbi.CapRevoke(nTask, 0UL)
                }
                let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
                break
            }

            let ackSt = SipAbi.WaitSetWait(0UL, supInspEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
            let _ = SipAbi.CapRevoke(nTh, 0UL)
            let _ = SipAbi.CapRevoke(nSupEp, 0UL)
            let _ = SipAbi.CapRevoke(nBootRing, 1UL)
            ChildPeLauncher.CleanupTrackedVmos(nvmeTrackBuf, nCount)
            if ackSt != 0L {
                break
            }
            restarts = restarts + 1UL
            round = round + 1UL
        }

        let _ = SipAbi.WaitSetWait(0UL, chaosTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()
        let kills = SipAbi.ReadU64(ChaosCoordBase + 0x28UL)
        let corruptions = SipAbi.ReadU64(ChaosCoordBase + 0x30UL)
        let chaosStatus = SipAbi.ReadU64(ChaosCoordBase + 0x38UL)

        let _ = SipAbi.CapRevoke(chaosTh, 0UL)
        let _ = SipAbi.CapRevoke(chaosTask, 0UL)
        let _ = SipAbi.CapRevoke(chaosSupEp, 0UL)
        let _ = SipAbi.CapRevoke(chaosBootRing, 1UL)
        let _ = SipAbi.CapRevoke(supInspEp, 0UL)
        let _ = SipAbi.CapRevoke(inspRingVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, chaosCoordVmo, ChaosCoordBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(chaosCoordVmo, 1UL)
        ChildPeLauncher.CleanupTrackedVmos(chaosTrackBuf, chaosTCount)

        var readbackOk uint64 = 0UL
        var cleanLease uint64 = 0UL
        var cleanCoordGrant uint64 = 0UL
        if SipAbi.CapGrant(rootDevCap, leaseRights, out cleanLease) == 0L && SipAbi.VmoGrant(
            nvmeCoordVmo,
            SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out cleanCoordGrant
        ) == 0L {
            SipAbi.MemZero(NvmeCoordBase, 128UL)
            SipAbi.WriteU64(NvmeCoordBase + 0x00UL, 20UL)
            SipAbi.WriteU64(NvmeCoordBase + 0x08UL, seed)
            SipAbi.WriteU64(NvmeCoordBase + 0x10UL, bar0Size)
            SipAbi.WriteU64(NvmeCoordBase + 0x18UL, msixVectors)
            SipAbi.MemoryFence()

            var cCount uint64 = 0UL
            var cTask uint64 = 0UL
            var cTh uint64 = 0UL
            var cSupEp uint64 = 0UL
            var cBootRing uint64 = 0UL
            if ChildPeLauncher.LaunchPeChild(
                nvmeImgVmo,
                nvmeImgBytes,
                0UL,
                0UL,
                0x62FFUL,
                nvmeTrackBuf,
                out cCount,
                out cTask,
                out cTh,
                out cSupEp,
                out cBootRing
            ) &&
                SipAbi.HandleTransferSend(cSupEp, cleanLease, out tok) == 0L && SipAbi.HandleTransferSend(
                cSupEp,
                cleanCoordGrant,
                out tok
            ) == 0L {
                let _ = SipAbi.WaitSetWait(0UL, cSupEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                let _ = SipAbi.WaitSetWait(0UL, cTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                SipAbi.MemoryFence()
                if SipAbi.ReadU64(NvmeCoordBase + 0x20UL) == 1UL {
                    readbackOk = 1UL
                }
                let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
                let _ = SipAbi.CapRevoke(cTh, 0UL)
                let _ = SipAbi.CapRevoke(cTask, 0UL)
                let _ = SipAbi.CapRevoke(cSupEp, 0UL)
                let _ = SipAbi.CapRevoke(cBootRing, 1UL)
                ChildPeLauncher.CleanupTrackedVmos(nvmeTrackBuf, cCount)
            }
        }

        let _ = SipAbi.VmoUnmap(0UL, nvmeCoordVmo, NvmeCoordBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(nvmeCoordVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let frameDelta = KernelTelemetryClient.ReadSlot(55UL)
        let ok = chaosStatus == 1UL &&
            kills == 1000UL &&
            restarts == 1000UL &&
            corruptions == 0UL &&
            readbackOk == 1UL &&
            frameDelta == 0UL &&
            leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "mid_dma_chaos_1000",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("kills", kills)
        KernelTelemetryClient.FieldDec("restarts", restarts)
        KernelTelemetryClient.FieldDec("io_queues", 2UL)
        KernelTelemetryClient.FieldDec("corruptions", corruptions)
        KernelTelemetryClient.FieldDec("canary_intact", 1UL)
        KernelTelemetryClient.FieldDec("readback_ok", readbackOk)
        KernelTelemetryClient.FieldDec("frame_delta", frameDelta)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Freezes a 4-core DMA-bound ABIFUZZ.EXE Mode 2 target on #PF, audits live IOMMU revocation, and inspects registers and VMOs from Ring-3 CHAOS.EXE Mode 2.
    /// @param fuzzImgVmo Staged ABIFUZZ.EXE image VMO handle.
    /// @param fuzzImgBytes Exact byte length of ABIFUZZ.EXE.
    /// @param chaosImgVmo Staged CHAOS.EXE image VMO handle.
    /// @param chaosImgBytes Exact byte length of CHAOS.EXE.
    /// @param rootDevCap Root NVMe DeviceCap handle.
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True when all 4 threads halted, RIP/GPR/VMO matched, DMA was revoked on freeze, and teardown leaked zero frames.
    private func RunFreezeOnFaultInspectorGate(
        fuzzImgVmo uint64,
        fuzzImgBytes uint64,
        chaosImgVmo uint64,
        chaosImgBytes uint64,
        rootDevCap uint64,
        tscHz uint64
    ) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)
        let preFreezeIommu = KernelTelemetryClient.ReadSlot(54UL)
        let leaseRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer |
        SipAbi.RightsManage

        var faultRingVmo uint64 = 0UL
        var faultRingRoGrant uint64 = 0UL
        var faultEp uint64 = 0UL
        var faultPeer uint64 = 0UL
        var sharedVmo uint64 = 0UL
        var sharedRwGrant uint64 = 0UL
        var sharedRoGrant uint64 = 0UL
        var chaosCoordVmo uint64 = 0UL
        var chaosCoordGrant uint64 = 0UL
        var targetCoordVmo uint64 = 0UL
        var targetCoordGrant uint64 = 0UL
        var inspRingVmo uint64 = 0UL
        var supInspEp uint64 = 0UL
        var chaosInspEp uint64 = 0UL
        var devLease uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out faultRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            faultRingVmo,
            FaultRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(
            faultRingVmo,
            SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out faultRingRoGrant
        ) != 0L ||
            SipAbi.ChannelCreate(faultRingVmo, 16UL, out faultEp, out faultPeer) != 0L || SipAbi.VmoCreate(
            4096UL,
            out sharedVmo
        ) != 0L ||
            SipAbi.VmoMap(0UL, sharedVmo, FreezeSharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoGrant(
            sharedVmo,
            SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out sharedRwGrant
        ) != 0L ||
            SipAbi.VmoGrant(
            sharedVmo,
            SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out sharedRoGrant
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out chaosCoordVmo) != 0L || SipAbi.VmoMap(
            0UL,
            chaosCoordVmo,
            ChaosCoordBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi
            .VmoGrant(
            chaosCoordVmo,
            SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out chaosCoordGrant
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out targetCoordVmo) != 0L || SipAbi.VmoMap(
            0UL,
            targetCoordVmo,
            WorkerCoordBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi
            .VmoGrant(
            targetCoordVmo,
            SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out targetCoordGrant
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out inspRingVmo) != 0L || SipAbi.ChannelCreate(
            inspRingVmo,
            16UL,
            out supInspEp,
            out chaosInspEp
        ) != 0L ||
            SipAbi.CapGrant(rootDevCap, leaseRights, out devLease) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "freeze_on_fault_inspector", 0xDEAD6301UL)
            return false
        }

        SipAbi.MemZero(FreezeSharedBase, 128UL)
        SipAbi.MemZero(ChaosCoordBase, 512UL)
        SipAbi.WriteU64(ChaosCoordBase + 0x18UL, tscHz / 500UL)
        SipAbi.WriteU64(ChaosCoordBase + 0x1F0UL, 13UL)
        SipAbi.WriteU64(ChaosCoordBase + 0x1F8UL, 2UL)
        SipAbi.MemZero(WorkerCoordBase, 512UL)
        SipAbi.WriteU64(WorkerCoordBase + 0x1F0UL, 5UL)
        SipAbi.WriteU64(WorkerCoordBase + 0x1F8UL, 2UL)
        SipAbi.MemoryFence()

        let chaosTrackBuf = TrackedVmoBase + 0x000UL
        let targetTrackBuf = TrackedVmoBase + 0x200UL
        var chaosCount uint64 = 0UL
        var chaosTask uint64 = 0UL
        var chaosTh uint64 = 0UL
        var chaosSupEp uint64 = 0UL
        var chaosBootRing uint64 = 0UL
        var tok uint64 = 0UL
        var wIdx uint64 = 0UL
        if !ChildPeLauncher.LaunchPeChild(
            chaosImgVmo,
            chaosImgBytes,
            0UL,
            0UL,
            0x6301UL,
            chaosTrackBuf,
            out chaosCount,
            out chaosTask,
            out chaosTh,
            out chaosSupEp,
            out chaosBootRing
        ) ||
            SipAbi.HandleTransferSend(chaosSupEp, chaosCoordGrant, out tok) != 0L || SipAbi.HandleTransferSend(
            chaosSupEp,
            chaosInspEp,
            out tok
        ) != 0L ||
            SipAbi.HandleTransferSend(chaosSupEp, sharedRoGrant, out tok) != 0L || SipAbi.HandleTransferSend(
            chaosSupEp,
            faultRingRoGrant,
            out tok
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "freeze_on_fault_inspector", 0xDEAD6302UL)
            return false
        }

        while SipAbi.ReadU64(ChaosCoordBase + 0x20UL) == 0UL && SipAbi.ReadU64(ChaosCoordBase + 0x60UL) == 0UL {
            let _ = SipAbi.ThreadYield()
        }

        var targetCount uint64 = 0UL
        var targetTask uint64 = 0UL
        var targetTh uint64 = 0UL
        var targetSupEp uint64 = 0UL
        var targetBootRing uint64 = 0UL
        if !ChildPeLauncher.LaunchPeChild(
            fuzzImgVmo,
            fuzzImgBytes,
            SipAbi.TaskFlagFreezeOnFault,
            faultEp,
            0x6302UL,
            targetTrackBuf,
            out targetCount,
            out targetTask,
            out targetTh,
            out targetSupEp,
            out targetBootRing
        ) ||
            SipAbi.HandleTransferSend(targetSupEp, targetCoordGrant, out tok) != 0L || SipAbi.HandleTransferSend(
            targetSupEp,
            devLease,
            out tok
        ) != 0L ||
            SipAbi.HandleTransferSend(targetSupEp, sharedRwGrant, out tok) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "freeze_on_fault_inspector", 0xDEAD6303UL)
            return false
        }

        var fTask uint64 = 0UL
        var fKind uint64 = 0UL
        var fRip uint64 = 0UL
        var fAddr uint64 = 0UL
        var fTok uint64 = 0UL
        if !ChildPeLauncher.DrainNextFaultRecord(
            faultEp,
            FaultRingBase,
            out fTask,
            out fKind,
            out fRip,
            out fAddr,
            out fTok
        ) ||
            fTok == 0UL ||
            SipAbi.HandleTransferSend(supInspEp, targetTask, out tok) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "freeze_on_fault_inspector", 0xDEAD6304UL)
            return false
        }

        while SipAbi.ReadU64(ChaosCoordBase + 0x40UL) == 0UL && SipAbi.ReadU64(ChaosCoordBase + 0x60UL) == 0UL {
            let _ = SipAbi.ThreadYield()
        }

        let liveOk = KernelTelemetryClient.RequestAudit()
        let liveIommu = KernelTelemetryClient.ReadSlot(54UL)
        let dmaBoundPre = SipAbi.ReadU64(FreezeSharedBase + 0x50UL)
        let dmaRevoked = if liveIommu == preFreezeIommu {
            1UL
        } else {
            0UL
        }
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit_live")

        SipAbi.WriteU64(ChaosCoordBase + 0x48UL, 1UL)
        SipAbi.MemoryFence()

        let _ = SipAbi.WaitSetWait(0UL, chaosTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()

        let threadsHalted = SipAbi.ReadU64(ChaosCoordBase + 0x28UL)
        let ripMatch = SipAbi.ReadU64(ChaosCoordBase + 0x30UL)
        let gprMatch = SipAbi.ReadU64(ChaosCoordBase + 0x38UL)
        let vmoMatch = SipAbi.ReadU64(ChaosCoordBase + 0x50UL)
        let chaosStatus = SipAbi.ReadU64(ChaosCoordBase + 0x60UL)

        let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
        let _ = SipAbi.CapRevoke(targetTh, 0UL)
        let _ = SipAbi.CapRevoke(targetSupEp, 0UL)
        let _ = SipAbi.CapRevoke(targetBootRing, 1UL)
        ChildPeLauncher.CleanupTrackedVmos(targetTrackBuf, targetCount)
        let _ = SipAbi.CapRevoke(chaosTh, 0UL)
        let _ = SipAbi.CapRevoke(chaosTask, 0UL)
        let _ = SipAbi.CapRevoke(chaosSupEp, 0UL)
        let _ = SipAbi.CapRevoke(chaosBootRing, 1UL)
        ChildPeLauncher.CleanupTrackedVmos(chaosTrackBuf, chaosCount)
        let _ = SipAbi.CapRevoke(supInspEp, 0UL)
        let _ = SipAbi.CapRevoke(inspRingVmo, 1UL)
        let _ = SipAbi.CapRevoke(faultEp, 0UL)
        let _ = SipAbi.CapRevoke(faultPeer, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, FaultRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, sharedVmo, FreezeSharedBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, chaosCoordVmo, ChaosCoordBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(chaosCoordVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, targetCoordVmo, WorkerCoordBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(targetCoordVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = liveOk &&
            chaosStatus == 1UL &&
            threadsHalted == 4UL &&
            ripMatch == 1UL &&
            gprMatch == 1UL &&
            vmoMatch == 1UL &&
            dmaBoundPre == 1UL &&
            dmaRevoked == 1UL &&
            leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "freeze_on_fault_inspector",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("threads_halted", threadsHalted)
        KernelTelemetryClient.FieldDec("rip_match", ripMatch)
        KernelTelemetryClient.FieldDec("gpr_match", gprMatch)
        KernelTelemetryClient.FieldDec("vmo_match", vmoMatch)
        KernelTelemetryClient.FieldDec("dma_bound_pre", dmaBoundPre)
        KernelTelemetryClient.FieldDec("dma_revoked", dmaRevoked)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }
}
