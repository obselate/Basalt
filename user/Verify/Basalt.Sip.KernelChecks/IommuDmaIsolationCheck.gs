package Basalt.Sip.KernelChecks

import Basalt.Sip.Common

/// Ring-3 verification suite for mandatory fail-closed IOMMU enforcement, MSI-X BAR0 mediation, NVMe VT-d/AMD-Vi DMA, and rogue DMA canary containment.
public shared class IommuDmaIsolationCheck {
    /// Logical telemetry stage identifier emitted by this check suite.
    private const StageName string = "iommu_dma"

    /// Fixed Ring-3 shared buffer virtual base used by ChkIommuAccessCode.
    private const SharedBase uint64 = 0x0000008002000000UL

    /// Fixed Ring-3 fault ring virtual base address.
    private const FaultRingBase uint64 = 0x0000008003000000UL

    /// Fixed Ring-3 virtual base for tracked PE section handles.
    private const TrackedVmoBase uint64 = 0x0000008004000000UL

    /// Fixed Ring-3 virtual base where NVMe BAR0 is mapped during MSI-X exclusion checks.
    private const MsixCheckBarBase uint64 = 0x0000008005000000UL

    /// Fixed Ring-3 virtual base for viewing NVME.EXE coordination VMOs.
    private const NvmeCoordViewBase uint64 = 0x0000008006000000UL

    /// Fixed Ring-3 virtual base where the unmapped GOP canary page is mapped for rogue DMA verification.
    private const CanaryMapBase uint64 = 0x0000008007000000UL

    /// Fixed Ring-3 virtual base for child raw code VMOs.
    private const ChildCodeBase uint64 = 0x0000002000000000UL

    /// 64-bit ASCII serial magic identifying QEMU qualification NVMe namespace ("deadbeef").
    private const QualificationDiskSerial uint64 = 0x6665656264616564UL

    /// 64-bit rogue DMA canary pattern written to the unmapped physical canary page.
    private const CanaryMagic uint64 = 0xBA5A1705CA4A2701UL

    /// Executes either fail-closed no-IOMMU checks or full Intel VT-d / AMD-Vi NVMe DMA isolation and rogue DMA respawn checks.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @param seed Deterministic 64-bit run seed.
    /// @returns True when every IOMMU gate and final zero-leak audit passed.
    public func Run(bootInfoVaddr uint64, seed uint64) bool {
        let iommuActive = SipAbi.ReadU8(bootInfoVaddr + 0x1CUL)
        var rootDevCap uint64 = 0UL
        var bar0Size uint64 = 0UL
        var msixVectors uint64 = 0UL
        var tableExclOff uint64 = 0UL
        let nvmeFound = ChildPeLauncher.FindNvmeDevice(
            bootInfoVaddr,
            out rootDevCap,
            out bar0Size,
            out msixVectors,
            out tableExclOff
        )

        if iommuActive == 0U {
            return RunNoIommuEnforcementCheck(nvmeFound, rootDevCap)
        }

        if !nvmeFound {
            KernelTelemetryClient.FailAndHalt(StageName, "nvme_sip_stage", 0xDEAD5001UL)
            return false
        }

        var nvmeImgVmo uint64 = 0UL
        var nvmeImgBytes uint64 = 0UL
        if !ChildPeLauncher.FindBootImage(
            bootInfoVaddr,
            ChildPeLauncher.ImageTagNvme,
            out nvmeImgVmo,
            out nvmeImgBytes
        ) {
            KernelTelemetryClient.FailAndHalt(StageName, "nvme_sip_stage", 0xDEAD5002UL)
            return false
        }

        KernelTelemetryClient.BeginEvent(
            StageName,
            "nvme_sip_stage",
            if msixVectors >= 2UL {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("nvme_bytes", nvmeImgBytes)
        KernelTelemetryClient.FieldDec("msix_vectors", msixVectors)
        KernelTelemetryClient.FieldDec("leaked", 0UL)
        KernelTelemetryClient.EndEvent()
        if msixVectors < 2UL {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }

        if !RunMsixBarMediationCheck(rootDevCap, tableExclOff) ||
            !RunSuperpage2MAndBatchCheck(rootDevCap) ||
            !RunNvmeIdentifyRwDmaCheck(nvmeImgVmo, nvmeImgBytes, rootDevCap, bar0Size, msixVectors, seed) ||
            !RunRogueDmaCanaryRespawnCheck(
            bootInfoVaddr,
            nvmeImgVmo,
            nvmeImgBytes,
            rootDevCap,
            bar0Size,
            msixVectors,
            seed
        ) {
            return false
        }

        let finalOk = KernelTelemetryClient.RequestAudit()
        let totalLeaked = KernelTelemetryClient.ComputeLeakedSince(KernelTelemetryClient.BaselineFreeFrames)
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit")
        if !finalOk || totalLeaked != 0UL {
            KernelTelemetryClient.FailAndHalt(StageName, "audit", 0xDEAD5099UL)
            return false
        }
        KernelTelemetryClient.BeginEvent(StageName, "complete", "pass")
        KernelTelemetryClient.EndEvent()
        return true
    }

    /// Verifies Calls 12, 13, and 14 all fail closed with KernelStatus.IommuRequired (-8) when no hardware IOMMU is active.
    /// @param nvmeFound True when an NVMe PCIe controller was discovered.
    /// @param rootDevCap Root DeviceCap handle for the NVMe controller.
    /// @returns True when all three calls returned -8 with zero frame leaks.
    private func RunNoIommuEnforcementCheck(nvmeFound bool, rootDevCap uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var bindRej uint64 = 0UL
        var barRej uint64 = 0UL
        var irqRej uint64 = 0UL
        if nvmeFound && rootDevCap != 0UL {
            var dmaVmo uint64 = 0UL
            var mapped uint64 = 0UL
            var irqH uint64 = 0UL
            if SipAbi.VmoCreate(4096UL, out dmaVmo) == 0L {
                if SipAbi.IommuBindVmo(rootDevCap, dmaVmo, 0x10000000UL, SipAbi.DmaReadWrite) == -8L {
                    bindRej = 1UL
                }
                if SipAbi.MmioMapBar(rootDevCap, 0UL, MsixCheckBarBase, out mapped) == -8L {
                    barRej = 1UL
                }
                if SipAbi.IrqBindEvent(rootDevCap, 0UL, out irqH) == -8L {
                    irqRej = 1UL
                }
                let _ = SipAbi.CapRevoke(dmaVmo, 1UL)
            }
        }

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = nvmeFound && bindRej == 1UL && barRej == 1UL && irqRej == 1UL && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "iommu_required_enforced",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec(
            "nvme_found",
            if nvmeFound {
                1UL
            } else {
                0UL
            }
        )
        KernelTelemetryClient.FieldDec("bind_rejected", bindRej)
        KernelTelemetryClient.FieldDec("bar_rejected", barRej)
        KernelTelemetryClient.FieldDec("irq_rejected", irqRej)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }

        let finalOk = KernelTelemetryClient.RequestAudit()
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit")
        if !finalOk {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        KernelTelemetryClient.BeginEvent(StageName, "complete", "pass")
        KernelTelemetryClient.EndEvent()
        return true
    }

    /// Maps NVMe BAR0 into a child task and verifies touching the excluded MSI-X Table page triggers #PF (vec 14).
    /// @param rootDevCap Root NVMe DeviceCap handle.
    /// @param tableExclOff Page-aligned byte offset of the MSI-X table within BAR0.
    /// @returns True when BAR0 mapped cleanly and MSI-X table writes triggered #PF with zero leaks.
    private func RunMsixBarMediationCheck(rootDevCap uint64, tableExclOff uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var faultRingVmo uint64 = 0UL
        var faultEp uint64 = 0UL
        var faultPeer uint64 = 0UL
        var bootRingVmo uint64 = 0UL
        var supBootEp uint64 = 0UL
        var childBootEp uint64 = 0UL
        var sharedVmo uint64 = 0UL
        var codeVmo uint64 = 0UL
        var mapped uint64 = 0UL
        var devLease uint64 = 0UL
        let leaseRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer |
        SipAbi.RightsManage
        if SipAbi.VmoCreate(4096UL, out faultRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            faultRingVmo,
            FaultRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(faultRingVmo, 16UL, out faultEp, out faultPeer) != 0L || SipAbi.VmoCreate(
            4096UL,
            out bootRingVmo
        ) != 0L ||
            SipAbi.ChannelCreate(bootRingVmo, 16UL, out supBootEp, out childBootEp) != 0L || SipAbi.VmoCreate(
            4096UL,
            out sharedVmo
        ) != 0L ||
            SipAbi.VmoMap(0UL, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            !ChildPeLauncher
            .CreateCodeVmo(
            CheckPayloadBindings.GetIommuAccessCodeStart(),
            CheckPayloadBindings.GetIommuAccessCodeEnd(),
            out codeVmo
        ) ||
            SipAbi.CapGrant(rootDevCap, leaseRights, out devLease) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "msix_bar_mediation", 0xDEAD5101UL)
            return false
        }

        SipAbi.MemZero(SharedBase, 64UL)
        SipAbi.WriteU64(SharedBase + 0x00UL, MsixCheckBarBase + tableExclOff)
        SipAbi.MemoryFence()

        var pfVec uint64 = 0UL
        var capLow uint32 = 0U
        var task uint64 = 0UL
        var childLocalEp uint64 = 0UL
        var th uint64 = 0UL
        var tok uint64 = 0UL
        var wIdx uint64 = 0UL
        if tableExclOff >= 0x1000UL && SipAbi.TaskCreateWithBootstrap(
            SipAbi.TaskFlagBootstrapChannel | SipAbi.TaskFlagFaultTag,
            faultEp,
            childBootEp,
            0x5101UL,
            out task,
            out childLocalEp
        ) == 0L &&
            SipAbi.VmoMap(task, codeVmo, ChildCodeBase, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) == 0L &&
            SipAbi.VmoMap(task, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L &&
            SipAbi.HandleTransferSend(supBootEp, devLease, out tok) == 0L && SipAbi.ThreadSpawn(
            task,
            ChildCodeBase,
            0UL,
            childLocalEp,
            out th
        ) == 0L {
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
            ) {
                pfVec = fKind
            }
            let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            SipAbi.MemoryFence()
            capLow = SipAbi.ReadU32(SharedBase + 0x08UL)
            let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
            let _ = SipAbi.CapRevoke(th, 0UL)
            let _ = SipAbi.CapRevoke(task, 0UL)
        } else {
            let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
        }

        let _ = SipAbi.CapRevoke(supBootEp, 0UL)
        let _ = SipAbi.CapRevoke(bootRingVmo, 1UL)
        let _ = SipAbi.CapRevoke(faultEp, 0UL)
        let _ = SipAbi.CapRevoke(faultPeer, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, FaultRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, sharedVmo, SharedBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let bar0Mapped = capLow != 0U
        let ok = bar0Mapped && pfVec == 14UL && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "msix_bar_mediation",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec(
            "bar0_mapped",
            if bar0Mapped {
                1UL
            } else {
                0UL
            }
        )
        KernelTelemetryClient.FieldDec(
            "msix_excluded",
            if pfVec == 14UL {
                1UL
            } else {
                0UL
            }
        )
        KernelTelemetryClient.FieldDec("pf_vec", pfVec)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Launches NVME.EXE (subMode 20) via derived DeviceCap lease, audits live IOMMU frames, verifies 8-sector DMA + MSI-X IRQs, and revokes the lease.
    /// @param nvmeImgVmo Staged NVME.EXE image VMO handle.
    /// @param nvmeImgBytes Exact byte length of NVME.EXE.
    /// @param rootDevCap Root NVMe DeviceCap handle.
    /// @param bar0Size BAR0 byte length.
    /// @param msixVectors Hardware MSI-X vector count.
    /// @param seed Deterministic run seed.
    /// @returns True when NVMe identify, 8-sector DMA, MSI-X IRQs, and derived lease revocation passed.
    private func RunNvmeIdentifyRwDmaCheck(
        nvmeImgVmo uint64,
        nvmeImgBytes uint64,
        rootDevCap uint64,
        bar0Size uint64,
        msixVectors uint64,
        seed uint64
    ) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var trackedVmo uint64 = 0UL
        var coordVmo uint64 = 0UL
        var coordGrant uint64 = 0UL
        var devLease uint64 = 0UL
        var mapped uint64 = 0UL
        let leaseRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer |
        SipAbi.RightsManage
        if SipAbi.VmoCreate(4096UL, out trackedVmo) != 0L || SipAbi.VmoMap(
            0UL,
            trackedVmo,
            TrackedVmoBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out coordVmo) != 0L || SipAbi.VmoMap(
            0UL,
            coordVmo,
            NvmeCoordViewBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(
            coordVmo,
            SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out coordGrant
        ) != 0L ||
            SipAbi.CapGrant(rootDevCap, leaseRights, out devLease) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "nvme_identify_rw_dma", 0xDEAD5201UL)
            return false
        }

        SipAbi.MemZero(NvmeCoordViewBase, 128UL)
        SipAbi.WriteU64(NvmeCoordViewBase + 0x00UL, 20UL)
        SipAbi.WriteU64(NvmeCoordViewBase + 0x08UL, seed)
        SipAbi.WriteU64(NvmeCoordViewBase + 0x10UL, bar0Size)
        SipAbi.WriteU64(NvmeCoordViewBase + 0x18UL, msixVectors)
        SipAbi.MemoryFence()

        var tCount uint64 = 0UL
        var childTask uint64 = 0UL
        var childTh uint64 = 0UL
        var supBootEp uint64 = 0UL
        var bootRing uint64 = 0UL
        var tok uint64 = 0UL
        var wIdx uint64 = 0UL
        if !ChildPeLauncher.LaunchPeChild(
            nvmeImgVmo,
            nvmeImgBytes,
            0UL,
            0UL,
            0x5201UL,
            TrackedVmoBase,
            out tCount,
            out childTask,
            out childTh,
            out supBootEp,
            out bootRing
        ) ||
            SipAbi.HandleTransferSend(supBootEp, devLease, out tok) != 0L || SipAbi.HandleTransferSend(
            supBootEp,
            coordGrant,
            out tok
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "nvme_identify_rw_dma", 0xDEAD5202UL)
            return false
        }

        let _ = SipAbi.WaitSetWait(0UL, supBootEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        let _ = SipAbi.WaitSetWait(0UL, childTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()

        let liveOk = KernelTelemetryClient.RequestAudit()
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit_live")
        if !liveOk {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }

        let statusWord = SipAbi.ReadU64(NvmeCoordViewBase + 0x20UL)
        let serial0 = SipAbi.ReadU64(NvmeCoordViewBase + 0x28UL)
        let nsBlocks = SipAbi.ReadU64(NvmeCoordViewBase + 0x30UL)
        let sectors = SipAbi.ReadU64(NvmeCoordViewBase + 0x38UL)
        let adminIrqs = SipAbi.ReadU64(NvmeCoordViewBase + 0x40UL)
        let ioIrqs = SipAbi.ReadU64(NvmeCoordViewBase + 0x48UL)

        let derivedRevokeOk = if SipAbi.CapRevoke(rootDevCap, 0UL) == 0L {
            1UL
        } else {
            0UL
        }
        let _ = SipAbi.CapRevoke(childTh, 0UL)
        let _ = SipAbi.CapRevoke(childTask, 0UL)
        let _ = SipAbi.CapRevoke(supBootEp, 0UL)
        let _ = SipAbi.CapRevoke(bootRing, 1UL)
        ChildPeLauncher.CleanupTrackedVmos(TrackedVmoBase, tCount)
        let _ = SipAbi.VmoUnmap(0UL, coordVmo, NvmeCoordViewBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(coordVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, trackedVmo, TrackedVmoBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(trackedVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let serialOk = if serial0 == QualificationDiskSerial {
            1UL
        } else {
            0UL
        }
        let ok = statusWord == 1UL &&
            serialOk == 1UL &&
            nsBlocks > 0UL &&
            sectors == 8UL &&
            adminIrqs > 0UL &&
            ioIrqs > 0UL &&
            derivedRevokeOk == 1UL &&
            leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "nvme_identify_rw_dma",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("serial_ok", serialOk)
        KernelTelemetryClient.FieldDec("ns_blocks", nsBlocks)
        KernelTelemetryClient.FieldDec("sectors", sectors)
        KernelTelemetryClient.FieldDec("admin_irqs", adminIrqs)
        KernelTelemetryClient.FieldDec("io_irqs", ioIrqs)
        KernelTelemetryClient.FieldDec("derived_revoke_ok", derivedRevokeOk)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Directs NVME.EXE (subMode 22) to DMA-write an unmapped GOP canary physical address, verifies IOMMU fault + canary intact, kills rogue task, and respawns clean NVME.EXE (subMode 23).
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @param nvmeImgVmo Staged NVME.EXE image VMO handle.
    /// @param nvmeImgBytes Exact byte length of NVME.EXE.
    /// @param rootDevCap Root NVMe DeviceCap handle.
    /// @param bar0Size BAR0 byte length.
    /// @param msixVectors Hardware MSI-X vector count.
    /// @param seed Deterministic run seed.
    /// @returns True when rogue DMA was blocked by hardware IOMMU and clean respawn verified all 8 sectors.
    private func RunRogueDmaCanaryRespawnCheck(
        bootInfoVaddr uint64,
        nvmeImgVmo uint64,
        nvmeImgBytes uint64,
        rootDevCap uint64,
        bar0Size uint64,
        msixVectors uint64,
        seed uint64
    ) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)
        let hwFaults0 = KernelTelemetryClient.ReadHardwareFaults()

        let gopVmo = SipAbi.ReadU64(bootInfoVaddr + 0x50UL)
        let gopPhys = SipAbi.ReadU64(bootInfoVaddr + 0x58UL)
        let gopLen = SipAbi.ReadU64(bootInfoVaddr + 0x60UL)
        let hasGopCanary = gopVmo != 0UL && gopPhys != 0UL && gopLen >= 4096UL
        let canaryOff = if hasGopCanary {
            gopLen - 4096UL
        } else {
            0UL
        }
        let rogueIova = if hasGopCanary {
            gopPhys + canaryOff
        } else {
            0x0000000004000000UL
        }

        var mapped uint64 = 0UL
        if hasGopCanary {
            if SipAbi.VmoMap(0UL, gopVmo, CanaryMapBase, canaryOff, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "rogue_dma_canary_respawn", 0xDEAD5301UL)
                return false
            }
            var q uint64 = 0UL
            while q < 512UL {
                SipAbi.WriteU64(CanaryMapBase + (q * 8UL), CanaryMagic ^ q)
                q = q + 1UL
            }
            SipAbi.MemoryFence()
        }

        var faultRingVmo uint64 = 0UL
        var faultEp uint64 = 0UL
        var faultPeer uint64 = 0UL
        var trackedVmo uint64 = 0UL
        var coordVmo uint64 = 0UL
        var coordGrant uint64 = 0UL
        var devLease uint64 = 0UL
        let leaseRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer |
        SipAbi.RightsManage
        if SipAbi.VmoCreate(4096UL, out faultRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            faultRingVmo,
            FaultRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(faultRingVmo, 16UL, out faultEp, out faultPeer) != 0L || SipAbi.VmoCreate(
            4096UL,
            out trackedVmo
        ) != 0L ||
            SipAbi.VmoMap(0UL, trackedVmo, TrackedVmoBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoCreate(4096UL, out coordVmo) != 0L || SipAbi.VmoMap(
            0UL,
            coordVmo,
            NvmeCoordViewBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(
            coordVmo,
            SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out coordGrant
        ) != 0L ||
            SipAbi.CapGrant(rootDevCap, leaseRights, out devLease) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "rogue_dma_canary_respawn", 0xDEAD5302UL)
            return false
        }

        SipAbi.MemZero(NvmeCoordViewBase, 128UL)
        SipAbi.WriteU64(NvmeCoordViewBase + 0x00UL, 22UL)
        SipAbi.WriteU64(NvmeCoordViewBase + 0x08UL, seed)
        SipAbi.WriteU64(NvmeCoordViewBase + 0x10UL, bar0Size)
        SipAbi.WriteU64(NvmeCoordViewBase + 0x18UL, msixVectors)
        SipAbi.WriteU64(NvmeCoordViewBase + 0x28UL, rogueIova)
        SipAbi.MemoryFence()

        var tCount uint64 = 0UL
        var rogueTask uint64 = 0UL
        var rogueTh uint64 = 0UL
        var supBootEp uint64 = 0UL
        var bootRing uint64 = 0UL
        var tok uint64 = 0UL
        var wIdx uint64 = 0UL
        if !ChildPeLauncher.LaunchPeChild(
            nvmeImgVmo,
            nvmeImgBytes,
            0UL,
            faultEp,
            0x5301UL,
            TrackedVmoBase,
            out tCount,
            out rogueTask,
            out rogueTh,
            out supBootEp,
            out bootRing
        ) ||
            SipAbi.HandleTransferSend(supBootEp, devLease, out tok) != 0L || SipAbi.HandleTransferSend(
            supBootEp,
            coordGrant,
            out tok
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "rogue_dma_canary_respawn", 0xDEAD5303UL)
            return false
        }

        var fTask uint64 = 0UL
        var fKind uint64 = 0UL
        var fRip uint64 = 0UL
        var fAddr uint64 = 0UL
        var fTok uint64 = 0UL
        let gotFault = ChildPeLauncher.DrainNextFaultRecord(
            faultEp,
            FaultRingBase,
            out fTask,
            out fKind,
            out fRip,
            out fAddr,
            out fTok
        )
        let _ = KernelTelemetryClient.RequestAudit()
        let hwFaults1 = KernelTelemetryClient.ReadHardwareFaults()
        let hwFaultDelta = if hwFaults1 >= hwFaults0 {
            hwFaults1 - hwFaults0
        } else {
            0UL
        }

        let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
        let rogueKilled = if SipAbi.CapRevoke(rogueTask, 0UL) == 0L {
            1UL
        } else {
            0UL
        }
        let _ = SipAbi.CapRevoke(rogueTh, 0UL)
        let _ = SipAbi.CapRevoke(supBootEp, 0UL)
        let _ = SipAbi.CapRevoke(bootRing, 1UL)
        ChildPeLauncher.CleanupTrackedVmos(TrackedVmoBase, tCount)

        var canaryIntact uint64 = 1UL
        if hasGopCanary {
            SipAbi.MemoryFence()
            var q uint64 = 0UL
            while q < 512UL {
                if SipAbi.ReadU64(CanaryMapBase + (q * 8UL)) != (CanaryMagic ^ q) {
                    canaryIntact = 0UL
                }
                SipAbi.WriteU64(CanaryMapBase + (q * 8UL), 0UL)
                q = q + 1UL
            }
            let _ = SipAbi.VmoUnmap(0UL, gopVmo, CanaryMapBase, canaryOff, 4096UL)
        }

        var respawnOk uint64 = 0UL
        var respawnSectors uint64 = 0UL
        var respLease uint64 = 0UL
        var respCoordGrant uint64 = 0UL
        if SipAbi.CapGrant(rootDevCap, leaseRights, out respLease) == 0L && SipAbi.VmoGrant(
            coordVmo,
            SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out respCoordGrant
        ) == 0L {
            SipAbi.MemZero(NvmeCoordViewBase, 128UL)
            SipAbi.WriteU64(NvmeCoordViewBase + 0x00UL, 23UL)
            SipAbi.WriteU64(NvmeCoordViewBase + 0x08UL, seed)
            SipAbi.WriteU64(NvmeCoordViewBase + 0x10UL, bar0Size)
            SipAbi.WriteU64(NvmeCoordViewBase + 0x18UL, msixVectors)
            SipAbi.MemoryFence()

            var rTask uint64 = 0UL
            var rTh uint64 = 0UL
            var rSupEp uint64 = 0UL
            var rBootRing uint64 = 0UL
            var rCount uint64 = 0UL
            if ChildPeLauncher.LaunchPeChild(
                nvmeImgVmo,
                nvmeImgBytes,
                0UL,
                faultEp,
                0x5302UL,
                TrackedVmoBase,
                out rCount,
                out rTask,
                out rTh,
                out rSupEp,
                out rBootRing
            ) &&
                SipAbi.HandleTransferSend(rSupEp, respLease, out tok) == 0L && SipAbi.HandleTransferSend(
                rSupEp,
                respCoordGrant,
                out tok
            ) == 0L {
                let _ = SipAbi.WaitSetWait(0UL, rSupEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                let _ = SipAbi.WaitSetWait(0UL, rTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                SipAbi.MemoryFence()
                if SipAbi.ReadU64(NvmeCoordViewBase + 0x20UL) == 1UL {
                    respawnOk = 1UL
                    respawnSectors = SipAbi.ReadU64(NvmeCoordViewBase + 0x38UL)
                }
                let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
                let _ = SipAbi.CapRevoke(rTh, 0UL)
                let _ = SipAbi.CapRevoke(rTask, 0UL)
                let _ = SipAbi.CapRevoke(rSupEp, 0UL)
                let _ = SipAbi.CapRevoke(rBootRing, 1UL)
                ChildPeLauncher.CleanupTrackedVmos(TrackedVmoBase, rCount)
            }
        }

        let _ = SipAbi.CapRevoke(faultEp, 0UL)
        let _ = SipAbi.CapRevoke(faultPeer, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, FaultRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, coordVmo, NvmeCoordViewBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(coordVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, trackedVmo, TrackedVmoBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(trackedVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = gotFault &&
            hwFaultDelta > 0UL &&
            fKind == 0x100UL &&
            canaryIntact == 1UL &&
            rogueKilled == 1UL &&
            respawnOk == 1UL &&
            respawnSectors == 8UL &&
            leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "rogue_dma_canary_respawn",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("hw_faults", hwFaultDelta)
        KernelTelemetryClient.FieldHex("fault_kind", fKind)
        KernelTelemetryClient.FieldDec("canary_intact", canaryIntact)
        KernelTelemetryClient.FieldDec("rogue_killed", rogueKilled)
        KernelTelemetryClient.FieldDec("respawn_ok", respawnOk)
        KernelTelemetryClient.FieldDec("respawn_sectors", respawnSectors)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Exercises 2 MB aligned IOMMU superpage bind/unbind, sub-2 MB boundary binding, synchronous derived CapRevoke, and 256-frame destroyed-VMO holding-pen drain on live IOMMU hardware.
    /// @param rootDevCap Root NVMe DeviceCap handle.
    /// @returns True when every live superpage, revoke, and holding-pen drain step succeeded with zero frame leaks.
    private func RunSuperpage2MAndBatchCheck(rootDevCap uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var devLease uint64 = 0UL
        var anchorVmo uint64 = 0UL
        var vmo2M uint64 = 0UL
        var vmoSub uint64 = 0UL
        var revVmo uint64 = 0UL
        var revGrant uint64 = 0UL
        let leaseRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var ok = SipAbi.CapGrant(rootDevCap, leaseRights, out devLease) == 0L
        ok = ok && SipAbi.VmoCreate(4096UL, out anchorVmo) == 0L
        ok = ok && SipAbi.VmoCreate(2097152UL, out vmo2M) == 0L
        ok = ok && SipAbi.VmoCreate(65536UL, out vmoSub) == 0L
        ok = ok && SipAbi.VmoCreate(65536UL, out revVmo) == 0L
        ok = ok && SipAbi.VmoGrant(
            revVmo,
            SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap,
            out revGrant
        ) == 0L

        let iovaAnchor = 0x0000000020000000UL
        let iova2M = 0x0000000020200000UL
        let iovaSub = 0x0000000020400000UL
        let iovaRev = 0x0000000020600000UL
        ok = ok && SipAbi.IommuBindVmo(devLease, anchorVmo, iovaAnchor, SipAbi.DmaReadWrite) == 0L
        ok = ok && SipAbi.IommuBindVmo(devLease, vmo2M, iova2M, SipAbi.DmaReadWrite) == 0L
        ok = ok && SipAbi.IommuBindVmo(devLease, vmoSub, iovaSub, SipAbi.DmaRead) == 0L
        ok = ok && SipAbi.IommuBindVmo(devLease, revGrant, iovaRev, SipAbi.DmaReadWrite) == 0L
        ok = ok && SipAbi.CapRevoke(revVmo, 0UL) == 0L

        var batchCount uint64 = 0UL
        while ok && batchCount < 18UL {
            var bv uint64 = 0UL
            let biova = 0x0000000020800000UL + (batchCount * 0x20000UL)
            ok = SipAbi.VmoCreate(65536UL, out bv) == 0L
            ok = ok && SipAbi.IommuBindVmo(devLease, bv, biova, SipAbi.DmaReadWrite) == 0L
            ok = ok && SipAbi.CapRevoke(bv, 1UL) == 0L
            batchCount = batchCount + 1UL
        }

        if vmo2M != 0UL {
            let _ = SipAbi.IommuUnbindVmo(devLease, vmo2M, iova2M)
            let _ = SipAbi.CapRevoke(vmo2M, 1UL)
        }
        if vmoSub != 0UL {
            let _ = SipAbi.IommuUnbindVmo(devLease, vmoSub, iovaSub)
            let _ = SipAbi.CapRevoke(vmoSub, 1UL)
        }
        if revVmo != 0UL {
            let _ = SipAbi.CapRevoke(revVmo, 1UL)
        }
        if anchorVmo != 0UL {
            let _ = SipAbi.IommuUnbindVmo(devLease, anchorVmo, iovaAnchor)
            let _ = SipAbi.CapRevoke(anchorVmo, 1UL)
        }
        if devLease != 0UL {
            let _ = SipAbi.CapRevoke(rootDevCap, 0UL)
        }

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        ok = ok && batchCount == 18UL && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "superpage_2m_batch",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("batches", batchCount)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }
}
