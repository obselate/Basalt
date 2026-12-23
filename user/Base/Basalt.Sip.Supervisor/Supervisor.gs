package Basalt.Sip.Supervisor

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 G# production root Supervisor SIP bootstrapping Basalt OS services from BasaltBootInfo v1.
public shared class SupervisorProgram {
    /// Entry point invoked by SipStart with BasaltBootInfo and root system control VMO virtual addresses.
    /// @param bootInfoVaddr Virtual base address of the read-only BasaltBootInfo VMO.
    /// @param resultVaddr Virtual base address of the 4 KB root control and telemetry VMO.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(bootInfoVaddr uint64, resultVaddr uint64) void {
        if SipAbi.ReadU64(bootInfoVaddr + 0x00UL) != SipAbi.BootInfoMagic {
            return
        }
        RunRootBootSupervisor(bootInfoVaddr, resultVaddr)
    }

    /// Validates BasaltBootInfo v1 and boots the Base OS services and console.
    /// @param bootInfoVaddr Virtual base address of the read-only BasaltBootInfo VMO.
    /// @param resultVaddr Virtual base address of the 4 KB root control VMO.
    private func RunRootBootSupervisor(bootInfoVaddr uint64, resultVaddr uint64) void {
        let serviceEp = SipAbi.ReadU64(resultVaddr + 0x50UL)
        RootSystemConsole.Init(serviceEp, resultVaddr)

        let abiVersion = SipAbi.ReadU32(bootInfoVaddr + 0x08UL)
        let headerBytes = SipAbi.ReadU32(bootInfoVaddr + 0x0CUL)
        let tscHz = SipAbi.ReadU64(bootInfoVaddr + 0x10UL)
        let cpuCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x18UL))
        let seed = SipAbi.ReadU64(bootInfoVaddr + 0x48UL)
        if abiVersion != 1U || headerBytes != 128U || tscHz == 0UL || cpuCount == 0UL || serviceEp == 0UL {
            RootSystemConsole.WriteLine("[FAIL] Invalid BasaltBootInfo v1 header")
            RootSystemConsole.RequestHalt(1UL)
            return
        }

        RunBootSelfCheck(bootInfoVaddr, tscHz, cpuCount, seed, serviceEp, resultVaddr)
    }

    /// Verifies BasaltBootInfo inventory, boots Base OS services and console, emits telemetry, and enters the supervisor service loop or halts in hwcheck mode.
    /// @param bootInfoVaddr Virtual base address of the read-only BasaltBootInfo VMO.
    /// @param tscHz Calibrated TSC frequency from BasaltBootInfoHeader.
    /// @param cpuCount Online logical CPU count from BasaltBootInfoHeader.
    /// @param seed Deterministic boot seed.
    /// @param serviceEp Root task kernel service endpoint handle.
    /// @param resultVaddr Result VMO virtual base address.
    private func RunBootSelfCheck(
        bootInfoVaddr uint64,
        tscHz uint64,
        cpuCount uint64,
        seed uint64,
        serviceEp uint64,
        resultVaddr uint64
    ) void {
        let verifiedImages = VerifyBootImageInventory(bootInfoVaddr)
        let bootFlags = SipAbi.ReadU8(bootInfoVaddr + 0x1FUL)
        let autoHalt = bootFlags & 1U
        let hwCompat = (bootFlags >> 5) & 1U
        let minImages uint64 = 5UL
        if verifiedImages < minImages {
            RootSystemConsole.WriteLine("[FAIL] Boot image inventory verification failed")
            RootSystemConsole.RequestHalt(1UL)
            return
        }

        if !ServiceBus.StartInteractiveDesktopServices(bootInfoVaddr, serviceEp, seed, resultVaddr) {
            RootSystemConsole.BeginEvent("boot", "interactive_start", "fail")
            RootSystemConsole.FieldHex("stage", SipAbi.ReadU64(resultVaddr + 0x68UL))
            RootSystemConsole.EndEvent()
            RootSystemConsole.WriteLine("[FAIL] Interactive Base OS service startup failed")
            RootSystemConsole.RequestHalt(1UL)
            return
        }

        let liveAuditOk = RootSystemConsole.RequestAudit()
        RootSystemConsole.BeginEvent("boot", "root_handoff", "pass")
        RootSystemConsole.FieldDec("tsc_hz", tscHz)
        RootSystemConsole.FieldDec("images_verified", verifiedImages)
        RootSystemConsole.EndEvent()
        RootSystemConsole.EmitCurrentAuditEvent("boot", "audit")
        if !liveAuditOk {
            ServiceBus.ShutdownAllServices()
            RootSystemConsole.WriteLine("[FAIL] Live Base OS kernel audit failed")
            RootSystemConsole.RequestHalt(1UL)
            return
        }

        if hwCompat != 0U {
            let compatMask = ServiceBus.GetHardwareCompatMask()
            let pcieDevs = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x28UL))
            let iommuActive = uint64(SipAbi.ReadU8(bootInfoVaddr + 0x1CUL))
            let iommuKind = uint64(SipAbi.ReadU8(bootInfoVaddr + 0x1DUL))
            RootSystemConsole.BeginEvent("boot", "hwcompat", "pass")
            RootSystemConsole.FieldDec("cpus", cpuCount)
            RootSystemConsole.FieldDec("iommu", iommuActive)
            RootSystemConsole.FieldDec("iommu_kind", iommuKind)
            RootSystemConsole.FieldDec("pcie_devs", pcieDevs)
            RootSystemConsole.FieldDec("nvme", compatMask & 1UL)
            RootSystemConsole.FieldDec("ahci", (compatMask >> 1) & 1UL)
            RootSystemConsole.FieldDec("xhci", (compatMask >> 2) & 1UL)
            RootSystemConsole.FieldDec("net", (compatMask >> 3) & 1UL)
            RootSystemConsole.FieldDec("gop", (compatMask >> 4) & 1UL)
            RootSystemConsole.FieldDec("secboot", (compatMask >> 5) & 1UL)
            RootSystemConsole.FieldDec("readonly", 1UL)
            RootSystemConsole.FieldDec("images", verifiedImages)
            RootSystemConsole.EndEvent()

            if (compatMask & 16UL) != 0UL {
                RootSystemConsole.RenderHardwareCompatQrCard(compatMask, verifiedImages)
            }

            if autoHalt != 0U {
                ServiceBus.ShutdownAllServices()
                let finalAuditOk = RootSystemConsole.RequestAudit()
                RootSystemConsole.EmitCurrentAuditEvent("boot", "audit_hwcompat_final")
                RootSystemConsole.BeginEvent(
                    "boot",
                    "hwcompat_shutdown",
                    if finalAuditOk {
                        "pass"
                    } else {
                        "fail"
                    }
                )
                RootSystemConsole.FieldDec("readonly", 1UL)
                RootSystemConsole.EndEvent()
                if !finalAuditOk {
                    RootSystemConsole.WriteLine("[FAIL] Hardware compatibility final audit failed")
                    RootSystemConsole.RequestHalt(1UL)
                    return
                }
                RootSystemConsole.WriteLine("[PASS] Basalt OS hardware qualification complete")
                RootSystemConsole.RequestHalt(0UL)
                return
            }
        }

        RootSystemConsole.BeginEvent("boot", "ready", "pass")
        RootSystemConsole.FieldDec("auto_halt", 0UL)
        RootSystemConsole.EndEvent()
        RootSystemConsole.WriteLine("[PASS] BOOT_READY")

        ServiceBus.RunInteractiveSupervisorLoop(serviceEp, resultVaddr)
    }

    /// Validates all staged BasaltBootImageEntry tags, lengths, read-only mapping rights, and PE/ELF magic headers.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @returns Count of valid staged boot images, or 0 if any entry failed validation.
    private func VerifyBootImageInventory(bootInfoVaddr uint64) uint64 {
        let imgCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x30UL))
        let imgTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x34UL))
        if imgCount == 0UL || imgCount > 240UL || imgTableOff < 128UL {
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
}
