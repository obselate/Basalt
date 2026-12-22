package Basalt.Sip.Supervisor

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 G# production root Supervisor SIP bootstrapping Basalt OS services from BasaltBootInfo v1.
public shared class SupervisorProgram {
    /// 8-byte ASCII image tag identifying DIAG.EXE in BasaltBootInfo.
    public const ImageTagDiag uint64 = 0x0000000047414944UL

    /// Explicit relocated virtual base address used to prove Ring-3 PE32+ DIR64 relocation on DIAG.EXE.
    public const DiagRelocatedBase uint64 = 0x0000000240000000UL

    /// Returns the starting Ring-3 virtual address of SupSelfTestChildStart.
    /// @returns Starting address of the raw self-test child payload.
    @DllImport("sip_abi", EntryPoint = "SupGetSelfTestChildStart")
    public func GetSelfTestChildStart() uint64;

    /// Returns the exclusive ending Ring-3 virtual address of SupSelfTestChildEnd.
    /// @returns Exclusive end address of the raw self-test child payload.
    @DllImport("sip_abi", EntryPoint = "SupGetSelfTestChildEnd")
    public func GetSelfTestChildEnd() uint64;

    /// Entry point invoked by SipStart with BasaltBootInfo and root system control VMO virtual addresses.
    /// @param bootInfoVaddr Virtual base address of the read-only BasaltBootInfo VMO.
    /// @param resultVaddr Virtual base address of the 4 KB root control and telemetry VMO.
    @UnmanagedCallersOnly(EntryPoint = "SipMain")
    public func Main(bootInfoVaddr uint64, resultVaddr uint64) void {
        if SipAbi.ReadU64(bootInfoVaddr + 0x00UL) != SipAbi.BootInfoMagic {
            return
        }
        RunRootBootSupervisor(bootInfoVaddr, resultVaddr)
    }

    /// Validates BasaltBootInfo v1 and runs either live interactive Base OS boot or automated system qualification.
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

    /// Verifies BasaltBootInfo inventory, boots interactive Base OS or runs automated qualification, emits telemetry, and enters service loop or halts.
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
        let minImages = if autoHalt == 0U || hwCompat != 0U {
            5UL
        } else {
            16UL
        }
        if verifiedImages < minImages {
            RootSystemConsole.WriteLine("[FAIL] Boot image inventory verification failed")
            RootSystemConsole.RequestHalt(1UL)
            return
        }

        if autoHalt == 0U || hwCompat != 0U {
            if !ServiceBus.StartInteractiveDesktopServices(bootInfoVaddr, seed, resultVaddr) {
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
            return
        }

        PrewarmSysqualScratchPageTables()
        if !RootSystemConsole.RequestAudit() {
            RootSystemConsole.WriteLine("[FAIL] Baseline kernel audit failed")
            RootSystemConsole.RequestHalt(1UL)
            return
        }
        RootSystemConsole.EmitCurrentAuditEvent("boot", "audit_baseline")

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
            RootSystemConsole.WriteLine("[FAIL] Selective VMO setup failed")
            RootSystemConsole.RequestHalt(1UL)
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
            RootSystemConsole.WriteLine("[FAIL] Selective VMO reprotect check failed")
            RootSystemConsole.RequestHalt(1UL)
            return
        }
        SipAbi.WriteU64(scratchBase + 0x0000UL, 0xAA55AA5512345678UL)
        if SipAbi.VmoUnmap(0UL, scratchVmo, scratchBase, 0UL, 12288UL) != 0L || SipAbi.CapRevoke(
            scratchVmo,
            1UL
        ) != 0L {
            RootSystemConsole.WriteLine("[FAIL] Selective VMO cleanup failed")
            RootSystemConsole.RequestHalt(1UL)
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
            RootSystemConsole.WriteLine("[FAIL] Bootstrap channel create failed")
            RootSystemConsole.RequestHalt(1UL)
            return
        }

        var childTask uint64 = 0UL
        var childLocalEp uint64 = 0UL
        let flags = SipAbi.TaskFlagBootstrapChannel | SipAbi.TaskFlagFaultTag
        if SipAbi.TaskCreateWithBootstrap(flags, 0UL, childEp, 0xB0070001UL, out childTask, out childLocalEp) != 0L ||
            childLocalEp == 0UL {
            RootSystemConsole.WriteLine("[FAIL] Bootstrap child task create failed")
            RootSystemConsole.RequestHalt(1UL)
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
            RootSystemConsole.WriteLine("[FAIL] Bootstrap child code staging failed")
            RootSystemConsole.RequestHalt(1UL)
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
            RootSystemConsole.WriteLine("[FAIL] Bootstrap child code map failed")
            RootSystemConsole.RequestHalt(1UL)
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
            RootSystemConsole.WriteLine("[FAIL] Bootstrap shared VMO setup failed")
            RootSystemConsole.RequestHalt(1UL)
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
            RootSystemConsole.WriteLine("[FAIL] Bootstrap child IPC failed")
            RootSystemConsole.RequestHalt(1UL)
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
            RootSystemConsole.WriteLine("[FAIL] Bootstrap child reply or teardown failed")
            RootSystemConsole.RequestHalt(1UL)
            return
        }

        var gopOk uint64 = 0UL
        var gpuOk uint64 = 0UL
        var diagOk uint64 = 0UL
        if !RunBootDiagnostics(bootInfoVaddr, resultVaddr, out gopOk, out gpuOk, out diagOk) {
            RootSystemConsole.BeginEvent("boot", "root_handoff", "fail")
            RootSystemConsole.FieldHex("gop_handoff", gopOk)
            RootSystemConsole.FieldHex("gpu_pci", gpuOk)
            RootSystemConsole.FieldHex("runtime_diag", diagOk)
            RootSystemConsole.EndEvent()
            RootSystemConsole.RequestHalt(1UL)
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
            serviceEp,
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
            RootSystemConsole.BeginEvent("boot", "root_handoff", "fail")
            RootSystemConsole.FieldHex("svc_bus", svcBusOk)
            RootSystemConsole.FieldHex("gpu_vk", gpuVkOk)
            RootSystemConsole.FieldHex("usb_xhci", usbXhciOk)
            RootSystemConsole.FieldHex("net_ipv4", netIpv4Ok)
            RootSystemConsole.FieldHex("dyn_elf_cpp", dynElfCppOk)
            RootSystemConsole.FieldHex("win64_dx12", win64Dx12Ok)
            RootSystemConsole.FieldHex("vendor_gpu", vendorGpuOk)
            RootSystemConsole.FieldHex("scale_pacing", scalePacingOk)
            RootSystemConsole.EndEvent()
            RootSystemConsole.RequestHalt(1UL)
            return
        }

        let liveSupAudit = if RootSystemConsole.RequestAudit() {
            1UL
        } else {
            0UL
        }

        ServiceBus.ShutdownAllServices()

        let settleEnd = SipAbi.ReadTsc() + (tscHz / 1000UL)
        while SipAbi.ReadTsc() < settleEnd {
            SipAbi.SpinPause()
        }
        let _ = RootSystemConsole.RequestAudit()
        let irqsBefore = RootSystemConsole.ReadSnapshotSlot(65UL) & 0xFFFFFFFFUL
        let spinEnd = SipAbi.ReadTsc() + (tscHz / 50UL)
        while SipAbi.ReadTsc() < spinEnd {
            SipAbi.SpinPause()
        }
        let postAuditOk = RootSystemConsole.RequestAudit()
        let irqsAfter = RootSystemConsole.ReadSnapshotSlot(65UL) & 0xFFFFFFFFUL
        let idleIrqs = if irqsAfter >= irqsBefore {
            irqsAfter - irqsBefore
        } else {
            0xDEADUL
        }

        RootSystemConsole.BeginEvent(
            "boot",
            "tickless_idle",
            if idleIrqs == 0UL {
                "pass"
            } else {
                "fail"
            }
        )
        RootSystemConsole.FieldDec("cpus", cpuCount)
        RootSystemConsole.FieldDec("timer_irqs", idleIrqs)
        RootSystemConsole.EndEvent()

        RootSystemConsole.BeginEvent("boot", "root_handoff", "pass")
        RootSystemConsole.FieldDec("tsc_hz", tscHz)
        RootSystemConsole.FieldDec("child_ipc", 1UL)
        RootSystemConsole.FieldDec("vmo_reply", 1UL)
        RootSystemConsole.FieldDec("selective_vmo", 1UL)
        RootSystemConsole.FieldDec("images_verified", verifiedImages)
        RootSystemConsole.FieldDec("live_sup_audit", liveSupAudit)
        RootSystemConsole.FieldDec("gop_handoff", gopOk)
        RootSystemConsole.FieldDec("gpu_pci", gpuOk)
        RootSystemConsole.FieldDec("runtime_diag", diagOk)
        RootSystemConsole.FieldDec("svc_bus", svcBusOk)
        RootSystemConsole.FieldDec("fs_persisted", fsPersistedOk)
        RootSystemConsole.FieldDec("shell_pipes", shellPipesOk)
        RootSystemConsole.FieldDec("gpu_vk", gpuVkOk)
        RootSystemConsole.FieldDec("vk_comp", vkCompOk)
        RootSystemConsole.FieldHex("frame_hash", frameHash)
        RootSystemConsole.FieldDec("pico_elf", picoElfOk)
        RootSystemConsole.FieldDec("pico_pe", picoPeOk)
        RootSystemConsole.FieldHex("pico_frame_hash", picoFrameHash)
        RootSystemConsole.FieldDec("c_rust_elf", cRustElfOk)
        RootSystemConsole.FieldDec("c_win64_pe", cWin64PeOk)
        RootSystemConsole.FieldDec("c_rust_fs", cRustFsOk)
        RootSystemConsole.FieldHex("c_rust_frame_hash", cRustFrameHash)
        RootSystemConsole.FieldDec("console_c", consoleCOk)
        RootSystemConsole.FieldDec("console_rust", consoleRustOk)
        RootSystemConsole.FieldHex("console_hash", consoleHash)
        RootSystemConsole.FieldDec("usb_xhci", usbXhciOk)
        RootSystemConsole.FieldDec("net_ipv4", netIpv4Ok)
        RootSystemConsole.FieldHex("io_digest", ioDigest)
        RootSystemConsole.FieldDec("dyn_elf_cpp", dynElfCppOk)
        RootSystemConsole.FieldDec("win64_dx12", win64Dx12Ok)
        RootSystemConsole.FieldDec("vendor_gpu", vendorGpuOk)
        RootSystemConsole.FieldHex("dx12_frame_hash", dx12FrameHash)
        RootSystemConsole.FieldDec("scale_pacing", scalePacingOk)
        RootSystemConsole.FieldDec("frame_p50_us", frameP50Us)
        RootSystemConsole.FieldDec("frame_p99_us", frameP99Us)
        RootSystemConsole.FieldDec("frame_p100_us", frameP100Us)
        RootSystemConsole.EndEvent()

        RootSystemConsole.EmitCurrentAuditEvent("boot", "audit")
        if !postAuditOk || liveSupAudit != 1UL || idleIrqs != 0UL {
            RootSystemConsole.WriteLine("[FAIL] Post-shutdown audit or tickless idle check failed")
            RootSystemConsole.RequestHalt(1UL)
            return
        }

        RootSystemConsole.BeginEvent("boot", "ready", "pass")
        RootSystemConsole.FieldDec("auto_halt", 1UL)
        RootSystemConsole.EndEvent()
        RootSystemConsole.WriteLine("[PASS] BOOT_READY")
        RootSystemConsole.RequestHalt(0UL)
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
        let trackedBuf = resultVaddr + 0x240UL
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

    /// Pre-allocates intermediate user page-table frames for fixed Supervisor qualification scratch windows before baseline audit capture.
    private func PrewarmSysqualScratchPageTables() void {
        var vmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L {
            return
        }
        TouchSysqualWindow(vmo, 0x0000008005000000UL)
        TouchSysqualWindow(vmo, 0x0000008005800000UL)
        TouchSysqualWindow(vmo, 0x0000008006000000UL)
        TouchSysqualWindow(vmo, 0x0000008007000000UL)
        TouchSysqualWindow(vmo, 0x0000008008800000UL)
        TouchSysqualWindow(vmo, 0x0000008010000000UL)
        TouchSysqualWindow(vmo, 0x0000008012000000UL)
        TouchSysqualWindow(vmo, 0x0000008020000000UL)
        TouchSysqualWindow(vmo, 0x0000008024000000UL)
        TouchSysqualWindow(vmo, 0x0000008024200000UL)
        TouchSysqualWindow(vmo, 0x0000008030000000UL)
        TouchSysqualWindow(vmo, 0x0000008030200000UL)
        TouchSysqualWindow(vmo, 0x0000008034000000UL)
        TouchSysqualWindow(vmo, 0x0000008034200000UL)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        PackageServiceHost.Prewarm()
    }

    /// Maps and unmaps one 4 KB page at <paramref name="vaddr"/> to materialize its intermediate page-table frame.
    /// @param vmo Temporary 4 KB VMO handle.
    /// @param vaddr 4 KB-aligned Ring-3 scratch virtual address.
    private func TouchSysqualWindow(vmo uint64, vaddr uint64) void {
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, vmo, vaddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L {
            let _ = SipAbi.VmoUnmap(0UL, vmo, vaddr, 0UL, 4096UL)
        }
    }
}
