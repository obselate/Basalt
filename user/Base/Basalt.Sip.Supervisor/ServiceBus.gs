package Basalt.Sip.Supervisor

import Basalt.Sip.Common

/// Production Ring-3 capability service bus launching, brokering, supervising, respawning, and shutting down NVME.EXE, FS.EXE, and SHELL.EXE.
public shared class ServiceBus {
    /// Relocated virtual base address for supervised NVME.EXE.
    private const NvmeRelocatedBase uint64 = 0x0000000300000000UL

    /// Relocated virtual base address for supervised FS.EXE.
    private const FsRelocatedBase uint64 = 0x0000000340000000UL

    /// Relocated virtual base address for SHELL.EXE.
    private const ShellRelocatedBase uint64 = 0x0000000380000000UL

    /// Virtual base address for the 4 KB supervisor fault ring VMO.
    private const FaultRingBase uint64 = 0x0000008020000000UL

    /// Virtual base address for the 4 KB WaitSetWait handle-array VMO.
    private const WaitSetBase uint64 = 0x0000008020010000UL

    /// Virtual base address for the 8 KB Event Port ring VMO.
    private const PortRingBase uint64 = 0x0000008020014000UL

    /// Byte size of Supervisor's Event Port ring VMO (256 packets).
    private const PortRingBytes uint64 = 8192UL

    /// Power-of-two packet capacity of Supervisor's Event Port ring VMO.
    private const PortCapacity uint64 = 256UL

    /// Event Port correlation key for the Supervisor fault channel.
    private const KeyFault uint64 = 0x0001_0000_0000_0001UL

    /// Event Port correlation key for the FS.EXE directory endpoint.
    private const KeyFsDir uint64 = 0x0001_0000_0000_0002UL

    /// Event Port correlation key for the COMP.EXE directory endpoint.
    private const KeyCompDir uint64 = 0x0001_0000_0000_0003UL

    /// Event Port correlation key for the shell or console directory endpoint.
    private const KeyShellDir uint64 = 0x0001_0000_0000_0004UL

    /// Event Port correlation key for the shell bootstrap channel endpoint.
    private const KeyShellBoot uint64 = 0x0001_0000_0000_0005UL

    /// Event Port correlation key for the shell primary thread handle.
    private const KeyShellThread uint64 = 0x0001_0000_0000_0006UL

    /// Event Port correlation key for the GPUDRV.EXE directory endpoint.
    private const KeyGpuDir uint64 = 0x0001_0000_0000_0008UL

    /// Virtual base address for the 4 KB NVMe control session ring VMO.
    private const NvmeCtrlRingBase uint64 = 0x0000008020020000UL

    /// Virtual base address for the 4 KB FS control session ring VMO.
    private const FsCtrlRingBase uint64 = 0x0000008020030000UL

    /// Virtual base address for the 4 KB FS directory channel ring VMO.
    private const FsDirRingBase uint64 = 0x0000008020040000UL

    /// Virtual base address for the 4 KB Shell directory channel ring VMO.
    private const ShellDirRingBase uint64 = 0x0000008020050000UL

    /// Virtual base address for the 4 KB Shell result VMO.
    private const ShellResultBase uint64 = 0x0000008020060000UL

    /// Virtual scratch window for writing DirOpListServices output records.
    private const DirListScratchBase uint64 = 0x0000008020070000UL

    /// Virtual base address for the 4 KB tracked section-VMO handle table (NVMe +0x000, FS +0x100, Shell +0x200).
    private const TrackedHandlesBase uint64 = 0x0000008020080000UL

    /// Non-zero once ServiceBus infrastructure VMOs are initialized.
    private var _initialized uint64 = 0UL

    /// Root DeviceCap handle for the PCIe NVMe controller.
    private var _nvmeRootDevCap uint64 = 0UL

    /// NVMe PCIe BAR0 byte length from BasaltBootInfo.
    private var _nvmeBar0Size uint64 = 0UL

    /// NVMe PCIe MSI-X vector count from BasaltBootInfo.
    private var _nvmeMsixVectors uint64 = 0UL

    /// Staged read-only VMO handle for NVME.EXE.
    private var _nvmeImgVmo uint64 = 0UL

    /// Exact byte length of NVME.EXE.
    private var _nvmeImgBytes uint64 = 0UL

    /// Deterministic boot seed retained across driver respawns.
    private var _seed uint64 = 0UL

    /// Supervisor fault channel ring VMO handle.
    private var _faultRingVmo uint64 = 0UL

    /// Supervisor fault channel receiving endpoint handle.
    private var _faultEp uint64 = 0UL

    /// Supervisor fault channel peer endpoint handle.
    private var _faultPeerEp uint64 = 0UL

    /// 4 KB WaitSetWait handle-array VMO handle.
    private var _waitSetVmo uint64 = 0UL

    /// 8 KB Event Port ring VMO handle multiplexing Supervisor wait loops.
    private var _portRingVmo uint64 = 0UL

    /// Consumer-side Event Port endpoint handle.
    private var _portEp uint64 = 0UL

    /// Peer-side Event Port endpoint kept alive for port lifetime.
    private var _portWakeEp uint64 = 0UL

    /// Last fault endpoint bound to <see cref="_portEp"/>.
    private var _boundFaultEp uint64 = 0UL

    /// Last FS directory endpoint bound to <see cref="_portEp"/>.
    private var _boundFsDirEp uint64 = 0UL

    /// Last compositor directory endpoint bound to <see cref="_portEp"/>.
    private var _boundCompDirEp uint64 = 0UL

    /// Last GPU driver directory endpoint bound to <see cref="_portEp"/>.
    private var _boundGpuDirEp uint64 = 0UL

    /// Last shell/console directory endpoint bound to <see cref="_portEp"/>.
    private var _boundShellDirEp uint64 = 0UL

    /// Last shell bootstrap endpoint bound to <see cref="_portEp"/>.
    private var _boundShellBootEp uint64 = 0UL

    /// Last shell thread handle bound to <see cref="_portEp"/>.
    private var _boundShellThread uint64 = 0UL

    /// 4 KB tracked child section-VMO table VMO handle.
    private var _trackedVmo uint64 = 0UL

    /// Live task handle for NVME.EXE.
    private var _nvmeTask uint64 = 0UL

    /// Live thread handle for NVME.EXE.
    private var _nvmeThread uint64 = 0UL

    /// Supervisor control endpoint connected to NVME.EXE slot 0.
    private var _nvmeCtrlEp uint64 = 0UL

    /// Bootstrap channel backing ring VMO for NVME.EXE.
    private var _nvmeBootRingVmo uint64 = 0UL

    /// Supervisor-owned 4 KB control session ring VMO for NVME.EXE.
    private var _nvmeCtrlRingVmo uint64 = 0UL

    /// Number of tracked PE section VMOs for NVME.EXE.
    private var _nvmeTrackedCount uint64 = 0UL

    /// Current launch correlation tag for NVME.EXE.
    private var _nvmeLaunchTag uint64 = 0UL

    /// Cumulative supervisor restart count for NVME.EXE.
    private var _nvmeRestartCount uint32 = 0U

    /// Cumulative brokered session count accepted by NVME.EXE.
    private var _nvmeSessions uint32 = 0U

    /// Non-zero when NVME.EXE is online and healthy.
    private var _nvmeHealthy uint32 = 0U

    /// Supervisor-owned persistent 64 MB RAM-disk fallback VMO retained across NVME.EXE respawns when no dedicated Basalt NVMe partition exists.
    private var _nvmeRamDiskVmo uint64 = 0UL

    /// Non-zero when NVME.EXE is serving the persistent RAM-disk fallback rather than raw NVMe hardware.
    private var _nvmeRamDiskActive uint32 = 0U

    /// Non-zero when physical NVMe hardware has an authorized BasaltFS partition or QEMU whole-disk extent.
    private var _nvmeHasBasaltExtent uint32 = 0U

    /// Non-zero when profile=hwcheck read-only hardware compatibility mode forbids all physical storage writes.
    private var _hwCompatReadOnly uint32 = 0U

    /// Mapped virtual base address of BasaltBootInfo v1 retained for privileged boot-image handoff.
    private var _bootInfoVaddr uint64 = 0UL

    /// Active privileged console/shell directory endpoint authorized for admin block provisioning and boot-image handoff.
    private var _privilegedShellDirEp uint64 = 0UL

    /// 8-byte serial identifier retained for RAM-disk fallback restarts.
    private var _nvmeRamDiskSerial uint64 = 0UL

    /// Live task handle for FS.EXE.
    private var _fsTask uint64 = 0UL

    /// Live thread handle for FS.EXE.
    private var _fsThread uint64 = 0UL

    /// Supervisor control endpoint connected to FS.EXE slot 0.
    private var _fsCtrlEp uint64 = 0UL

    /// Bootstrap channel backing ring VMO for FS.EXE.
    private var _fsBootRingVmo uint64 = 0UL

    /// Supervisor-owned 4 KB control session ring VMO for FS.EXE.
    private var _fsCtrlRingVmo uint64 = 0UL

    /// Supervisor directory endpoint serving FS.EXE.
    private var _fsDirSupEp uint64 = 0UL

    /// Supervisor-owned 4 KB directory ring VMO serving FS.EXE.
    private var _fsDirRingVmo uint64 = 0UL

    /// Number of tracked PE section VMOs for FS.EXE.
    private var _fsTrackedCount uint64 = 0UL

    /// Launch correlation tag for FS.EXE.
    private var _fsLaunchTag uint64 = 0UL

    /// Staged read-only VMO handle for FS.EXE retained for interactive restarts.
    private var _fsImgVmo uint64 = 0UL

    /// Exact byte length of FS.EXE retained for interactive restarts.
    private var _fsImgBytes uint64 = 0UL

    /// Cumulative supervisor restart count for FS.EXE.
    private var _fsRestartCount uint32 = 0U

    /// Preferred block backend tag forwarded to FS.EXE (ServiceTagBlockAhci, ServiceTagBlockUsb, or 0 for BLK.NVME).
    private var _fsPreferredBackend uint64 = 0UL

    /// Cumulative brokered session count accepted by FS.EXE.
    private var _fsSessions uint32 = 0U

    /// Non-zero when FS.EXE is online and healthy.
    private var _fsHealthy uint32 = 0U

    /// Resident SHELL.EXE task capability handle in interactive desktop mode.
    private var _shellTask uint64 = 0UL

    /// Resident SHELL.EXE thread capability handle in interactive desktop mode.
    private var _shellThread uint64 = 0UL

    /// Resident SHELL.EXE bootstrap channel endpoint in interactive desktop mode.
    private var _shellBootEp uint64 = 0UL

    /// Resident SHELL.EXE bootstrap channel ring VMO in interactive desktop mode.
    private var _shellBootRingVmo uint64 = 0UL

    /// Tracked PE section VMO count for resident SHELL.EXE.
    private var _shellTrackedCount uint64 = 0UL

    /// Supervisor-side directory endpoint serving resident SHELL.EXE.
    private var _supShellDirEp uint64 = 0UL

    /// Supervisor-owned 4 KB directory ring VMO serving resident SHELL.EXE.
    private var _shellDirRingVmo uint64 = 0UL

    /// Supervisor-owned 4 KB result VMO shared with resident SHELL.EXE.
    private var _shellResVmo uint64 = 0UL

    /// Kernel host service endpoint used for live Ring-0 audit, reboot, and halt commands.
    private var _sysServiceEp uint64 = 0UL

    /// Root supervisor result telemetry VMO virtual base address used for Ring-0 system commands.
    private var _sysResultVaddr uint64 = 0UL

    /// Mapped readable virtual address of BasaltBootPlatformExt forwarded to FS.EXE and queried via system status.
    private var _platformExtVaddr uint64 = 0UL

    /// Calibrated hardware cycle frequency in Hertz captured from BasaltBootInfo.
    private var _tscHz uint64 = 2000000000UL

    /// Running monotonic control-RPC correlation counter.
    private var _nextCtrlReqId uint64 = 1UL

    /// Boots NVME.EXE, FS.EXE, GPUDRV.EXE, COMP.EXE, and SHELL.EXE via the production service bus, verifies all storage and graphics pipelines, and leaves core services resident.
    /// @param bootInfoVaddr Mapped virtual base address of BasaltBootInfo v1.
    /// @param serviceEp Supervisor root kernel service channel endpoint handle.
    /// @param seed Deterministic 64-bit boot seed.
    /// @param resultVaddr Root supervisor result telemetry VMO virtual base address for live progress breadcrumbs.
    /// @param outSvcBusOk Receives 1 when service bus brokering and driver respawns succeeded, or an error diagnostic.
    /// @param outFsPersistedOk Receives 1 when BasaltFS v2 persisted across NVMe driver respawn, or 0.
    /// @param outShellPipesOk Receives 1 when all structured G# shell capability pipelines passed, or 0.
    /// @param outGpuVkOk Receives 1 when GPU.VK virtio-gpu-pci VT-d DMA, timeline semaphores, and respawn succeeded, or an error diagnostic.
    /// @param outVkCompOk Receives 1 when UI.COMP multi-window composition and GPU crash recovery succeeded, or 0.
    /// @param outFrameHash Receives the verified 64-bit FNV-1a digest of the composited 640x480 desktop scanout frame.
    /// @param outPicoElfOk Receives 1 when Wave 3D Linux ELF64 foreign workload checks passed, or an error diagnostic.
    /// @param outPicoPeOk Receives 1 when Wave 3D Windows PE32+ foreign workload checks passed, or 0.
    /// @param outPicoFrameHash Receives the verified 64-bit FNV-1a digest of the Wave 3D two-window foreign desktop frame.
    /// @param outCRustElfOk Receives 1 when Wave 4A off-the-shelf C and Rust ELF64 workloads passed, or an error diagnostic.
    /// @param outCWin64PeOk Receives 1 when Wave 4A Win64 C + relocated DLL checks passed, or 0.
    /// @param outCRustFsOk Receives 1 when Wave 4A cold NVMe remount persistence checks passed, or 0.
    /// @param outCRustFrameHash Receives the verified 64-bit FNV-1a digest of the Wave 4A three-window desktop frame.
    /// @param outConsoleCOk Receives 1 when unmodified C qoiconv checks passed, or a diagnostic code.
    /// @param outConsoleRustOk Receives 1 when unmodified multi-threaded Rust brotli checks passed, or a diagnostic code.
    /// @param outConsoleHash Receives the combined XOR 64-bit FNV-1a digest of console codec outputs.
    /// @param outUsbXhciOk Receives 1 when Ring-3 USB xHCI HID input and compositor focus checks passed, or a diagnostic code.
    /// @param outNetIpv4Ok Receives 1 when Ring-3 VirtIO-Net IPv4/ARP/ICMP/UDP/TCP checks passed, or a diagnostic code.
    /// @param outIoDigest Receives the combined deterministic 64-bit interactive I/O verification digest.
    /// @param outDynElfCppOk Receives 1 when dynamically linked C++20 ELF64 checks passed, or a diagnostic code.
    /// @param outWin64Dx12Ok Receives 1 when Win64 multi-DLL and DirectX 12 checks passed, or a diagnostic code.
    /// @param outVendorGpuOk Receives 1 when bare-metal vendor PCIe GPU hardware VRAM blit scanout parity passed.
    /// @param outDx12FrameHash Receives the verified 64-bit FNV-1a two-window C++20 and DirectX 12 desktop frame digest.
    /// @param outScalePacingOk Receives 1 when scaled storage, multi-page NVMe PRP-list DMA, 16-window compositing, and 240-frame pacing passed.
    /// @param outFrameP50Us Receives median damage-tracked frame presentation latency in microseconds.
    /// @param outFrameP99Us Receives 99th-percentile damage-tracked frame presentation latency in microseconds.
    /// @param outFrameP100Us Receives worst-case damage-tracked frame presentation latency in microseconds.
    /// @returns True when all core services, graphics, guest apps, console tools, interactive I/O, dynamic linking, DirectX 12, vendor GPU, and scaling checks succeeded.
    public func BootAndVerifyServices(
        bootInfoVaddr uint64,
        serviceEp uint64,
        seed uint64,
        resultVaddr uint64,
        out outSvcBusOk uint64,
        out outFsPersistedOk uint64,
        out outShellPipesOk uint64,
        out outGpuVkOk uint64,
        out outVkCompOk uint64,
        out outFrameHash uint64,
        out outPicoElfOk uint64,
        out outPicoPeOk uint64,
        out outPicoFrameHash uint64,
        out outCRustElfOk uint64,
        out outCWin64PeOk uint64,
        out outCRustFsOk uint64,
        out outCRustFrameHash uint64,
        out outConsoleCOk uint64,
        out outConsoleRustOk uint64,
        out outConsoleHash uint64,
        out outUsbXhciOk uint64,
        out outNetIpv4Ok uint64,
        out outIoDigest uint64,
        out outDynElfCppOk uint64,
        out outWin64Dx12Ok uint64,
        out outVendorGpuOk uint64,
        out outDx12FrameHash uint64,
        out outScalePacingOk uint64,
        out outFrameP50Us uint64,
        out outFrameP99Us uint64,
        out outFrameP100Us uint64
    ) bool {
        outSvcBusOk = 0UL
        outFsPersistedOk = 0UL
        outShellPipesOk = 0UL
        outGpuVkOk = 0UL
        outVkCompOk = 0UL
        outFrameHash = 0UL
        outPicoElfOk = 0UL
        outPicoPeOk = 0UL
        outPicoFrameHash = 0UL
        outCRustElfOk = 0UL
        outCWin64PeOk = 0UL
        outCRustFsOk = 0UL
        outCRustFrameHash = 0UL
        outConsoleCOk = 0UL
        outConsoleRustOk = 0UL
        outConsoleHash = 0UL
        outUsbXhciOk = 0UL
        outNetIpv4Ok = 0UL
        outIoDigest = 0UL
        outDynElfCppOk = 0UL
        outWin64Dx12Ok = 0UL
        outVendorGpuOk = 0UL
        outDx12FrameHash = 0UL
        outScalePacingOk = 0UL
        outFrameP50Us = 0UL
        outFrameP99Us = 0UL
        outFrameP100Us = 0UL
        _seed = seed
        _nextCtrlReqId = 1UL
        _nvmeRestartCount = 0U
        _nvmeSessions = 0U
        _nvmeHealthy = 0U
        _nvmeRamDiskActive = 0U
        _nvmeHasBasaltExtent = 0U
        _hwCompatReadOnly = 0U
        _bootInfoVaddr = bootInfoVaddr
        _privilegedShellDirEp = 0UL
        _nvmeRamDiskSerial = SipServiceProtocol.RamDiskSerialMagic
        _fsRestartCount = 0U
        _fsPreferredBackend = 0UL
        _fsSessions = 0U
        _fsHealthy = 0U
        _sysServiceEp = serviceEp
        _sysResultVaddr = resultVaddr
        InitializePlatformEntropyAndClock(bootInfoVaddr)

        let iommuActive = SipAbi.ReadU8(bootInfoVaddr + 0x1CUL)
        if iommuActive == 0U {
            outSvcBusOk = 0xDEAD3B01UL
            return false
        }

        if !SupervisorProgram.FindNvmeBootDevice(
            bootInfoVaddr,
            out _nvmeRootDevCap,
            out _nvmeBar0Size,
            out _nvmeMsixVectors
        ) {
            _nvmeRootDevCap = 0UL
            _nvmeBar0Size = 0UL
            _nvmeMsixVectors = 0UL
            _nvmeRamDiskActive = 1U
        }

        var fsImgVmo uint64 = 0UL
        var fsImgBytes uint64 = 0UL
        var shellImgVmo uint64 = 0UL
        var shellImgBytes uint64 = 0UL
        var picoHostImgVmo uint64 = 0UL
        var picoHostImgBytes uint64 = 0UL
        var appElfImgVmo uint64 = 0UL
        var appElfImgBytes uint64 = 0UL
        var appPeImgVmo uint64 = 0UL
        var appPeImgBytes uint64 = 0UL
        var appRustImgVmo uint64 = 0UL
        var appRustImgBytes uint64 = 0UL
        var appCElfImgVmo uint64 = 0UL
        var appCElfImgBytes uint64 = 0UL
        var appCWinImgVmo uint64 = 0UL
        var appCWinImgBytes uint64 = 0UL
        var sceneDllImgVmo uint64 = 0UL
        var sceneDllImgBytes uint64 = 0UL
        var qoiconvImgVmo uint64 = 0UL
        var qoiconvImgBytes uint64 = 0UL
        var brotliImgVmo uint64 = 0UL
        var brotliImgBytes uint64 = 0UL
        var ldBasaltImgVmo uint64 = 0UL
        var ldBasaltImgBytes uint64 = 0UL
        var libCppImgVmo uint64 = 0UL
        var libCppImgBytes uint64 = 0UL
        var appCppImgVmo uint64 = 0UL
        var appCppImgBytes uint64 = 0UL
        var mathCpImgVmo uint64 = 0UL
        var mathCpImgBytes uint64 = 0UL
        var engineCpImgVmo uint64 = 0UL
        var engineCpImgBytes uint64 = 0UL
        var addonCpImgVmo uint64 = 0UL
        var addonCpImgBytes uint64 = 0UL
        var appDx12ImgVmo uint64 = 0UL
        var appDx12ImgBytes uint64 = 0UL
        var imgsOk bool = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            SipServiceProtocol.ImageTagNvme,
            out _nvmeImgVmo,
            out _nvmeImgBytes
        )
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                SipServiceProtocol.ImageTagFs,
                out fsImgVmo,
                out fsImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                SipServiceProtocol.ImageTagSysQual,
                out shellImgVmo,
                out shellImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagPicoHost,
                out picoHostImgVmo,
                out picoHostImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagAppElf,
                out appElfImgVmo,
                out appElfImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagAppPe,
                out appPeImgVmo,
                out appPeImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagAppRust,
                out appRustImgVmo,
                out appRustImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagAppCElf,
                out appCElfImgVmo,
                out appCElfImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagAppCWin,
                out appCWinImgVmo,
                out appCWinImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagSceneDll,
                out sceneDllImgVmo,
                out sceneDllImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagQoiconv,
                out qoiconvImgVmo,
                out qoiconvImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagBrotli,
                out brotliImgVmo,
                out brotliImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagLdBasalt,
                out ldBasaltImgVmo,
                out ldBasaltImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagLibCpp,
                out libCppImgVmo,
                out libCppImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagAppCpp,
                out appCppImgVmo,
                out appCppImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagMathCp,
                out mathCpImgVmo,
                out mathCpImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagEngineCp,
                out engineCpImgVmo,
                out engineCpImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagAddonCp,
                out addonCpImgVmo,
                out addonCpImgBytes
            )
        }
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                PicoLauncherProtocol.ImageTagAppDx12,
                out appDx12ImgVmo,
                out appDx12ImgBytes
            )
        }
        if !imgsOk {
            outSvcBusOk = 0xDEAD3B03UL
            return false
        }

        var mapped uint64 = 0UL
        var vmosOk bool = SipAbi.VmoCreate(4096UL, out _faultRingVmo) == 0L
        if vmosOk {
            vmosOk = SipAbi.VmoMap(
                0UL,
                _faultRingVmo,
                FaultRingBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) == 0L
        }
        if vmosOk {
            vmosOk = SipAbi.ChannelCreate(_faultRingVmo, 16UL, out _faultEp, out _faultPeerEp) == 0L
        }
        if vmosOk {
            vmosOk = SipAbi.VmoCreate(4096UL, out _waitSetVmo) == 0L
        }
        if vmosOk {
            vmosOk = SipAbi.VmoMap(0UL, _waitSetVmo, WaitSetBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L
        }
        if vmosOk {
            vmosOk = InitEventPort()
        }
        if vmosOk {
            vmosOk = SipAbi.VmoCreate(4096UL, out _trackedVmo) == 0L
        }
        if vmosOk {
            vmosOk = SipAbi.VmoMap(
                0UL,
                _trackedVmo,
                TrackedHandlesBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) == 0L
        }
        if !vmosOk {
            _initialized = 1UL
            ShutdownAllServices()
            outSvcBusOk = 0xDEAD3B04UL
            return false
        }
        _initialized = 1UL

        WriteProgressBreadcrumb(resultVaddr, 0xB0070301UL)
        if !StartNvmeService() {
            ShutdownAllServices()
            outSvcBusOk = 0xDEAD3B05UL
            return false
        }

        WriteProgressBreadcrumb(resultVaddr, 0xB0070302UL)
        if !StartFsService(fsImgVmo, fsImgBytes) {
            ShutdownAllServices()
            outSvcBusOk = 0xDEAD3B06UL
            return false
        }

        WriteProgressBreadcrumb(resultVaddr, 0xB0070303UL)
        if !GraphicsServiceHost.StartGraphicsStack(bootInfoVaddr, _faultEp, TrackedHandlesBase, false) {
            outGpuVkOk = GraphicsServiceHost.LastStartError
            ShutdownAllServices()
            outSvcBusOk = 0xDEAD3C01UL
            return false
        }

        WriteProgressBreadcrumb(resultVaddr, 0xB0070304UL)
        if !IoServiceHost.StartIoStack(bootInfoVaddr, _faultEp, TrackedHandlesBase) {
            outUsbXhciOk = IoServiceHost.LastStartError
            ShutdownAllServices()
            outSvcBusOk = 0xDEAD6200UL
            return false
        }
        let _ = AhciServiceHost.StartAhciStack(bootInfoVaddr, _faultEp, TrackedHandlesBase)

        WriteProgressBreadcrumb(resultVaddr, 0xB0070305UL)

        var shellDirRingVmo uint64 = 0UL
        var shellResVmo uint64 = 0UL
        var supShellDirEp uint64 = 0UL
        var childShellDirEp uint64 = 0UL
        var shellDirGrant uint64 = 0UL
        var shellResGrant uint64 = 0UL
        let rwGrantRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out shellDirRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            shellDirRingVmo,
            ShellDirRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(shellDirRingVmo, 16UL, out supShellDirEp, out childShellDirEp) != 0L ||
            SipAbi.VmoGrant(shellDirRingVmo, rwGrantRights, out shellDirGrant) != 0L || SipAbi.VmoCreate(
            4096UL,
            out shellResVmo
        ) != 0L ||
            SipAbi.VmoMap(0UL, shellResVmo, ShellResultBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoGrant(shellResVmo, rwGrantRights, out shellResGrant) != 0L {
            CleanupShellResources(0UL, 0UL, 0UL, 0UL, 0UL, supShellDirEp, childShellDirEp, shellDirRingVmo, shellResVmo)
            ShutdownAllServices()
            outSvcBusOk = 0xDEAD3B07UL
            return false
        }

        SipServiceProtocol.InitSessionRing(ShellDirRingBase, 1U)
        _privilegedShellDirEp = supShellDirEp
        SipAbi.MemZero(ShellResultBase, 1024UL)
        SipAbi.WriteU64(ShellResultBase + 0x08UL, _seed)
        let shellGopLen = if GraphicsServiceHost.GopVmoHandle != 0UL {
            GraphicsServiceHost.GopByteLen
        } else {
            0UL
        }
        SipAbi.WriteU64(ShellResultBase + 0x60UL, shellGopLen)
        SipAbi.WriteU64(
            ShellResultBase + 0x68UL,
            (uint64(GraphicsServiceHost.GopHeight) << 32) | uint64(GraphicsServiceHost.GopWidth)
        )
        SipAbi.WriteU64(
            ShellResultBase + 0x70UL,
            (uint64(GraphicsServiceHost.GopFormat) << 32) | uint64(GraphicsServiceHost.GopStride)
        )
        SipAbi.WriteU64(ShellResultBase + 0x78UL, SipAbi.ReadU64(bootInfoVaddr + 0x10UL))
        SipAbi.WriteU64(ShellResultBase + 0x80UL, picoHostImgBytes)
        SipAbi.WriteU64(ShellResultBase + 0x88UL, appElfImgBytes)
        SipAbi.WriteU64(ShellResultBase + 0x90UL, appPeImgBytes)
        SipAbi.WriteU64(ShellResultBase + 0x98UL, appRustImgBytes)
        SipAbi.WriteU64(ShellResultBase + 0xA0UL, appCElfImgBytes)
        SipAbi.WriteU64(ShellResultBase + 0xA8UL, appCWinImgBytes)
        SipAbi.WriteU64(ShellResultBase + 0xB0UL, sceneDllImgBytes)
        SipAbi.WriteU64(ShellResultBase + 0xD8UL, qoiconvImgBytes)
        SipAbi.WriteU64(ShellResultBase + 0xE0UL, brotliImgBytes)
        SipAbi.WriteU64(ShellResultBase + 0x120UL, ldBasaltImgBytes)
        SipAbi.WriteU64(ShellResultBase + 0x128UL, libCppImgBytes)
        SipAbi.WriteU64(ShellResultBase + 0x130UL, appCppImgBytes)
        SipAbi.WriteU64(ShellResultBase + 0x138UL, mathCpImgBytes)
        SipAbi.WriteU64(ShellResultBase + 0x140UL, engineCpImgBytes)
        SipAbi.WriteU64(ShellResultBase + 0x148UL, addonCpImgBytes)
        SipAbi.WriteU64(ShellResultBase + 0x150UL, appDx12ImgBytes)
        SipAbi.MemoryFence()

        var shellTracked uint64 = 0UL
        var shellTask uint64 = 0UL
        var shellThread uint64 = 0UL
        var shellBootEp uint64 = 0UL
        var shellBootRingVmo uint64 = 0UL
        if !Ring3PeChildLauncher.LaunchPeChildAtBase(
            shellImgVmo,
            shellImgBytes,
            0UL,
            _faultEp,
            0x3B030001UL,
            ShellRelocatedBase,
            TrackedHandlesBase + 0x200UL,
            out shellTracked,
            out shellTask,
            out shellThread,
            out shellBootEp,
            out shellBootRingVmo
        ) {
            CleanupShellResources(0UL, 0UL, 0UL, 0UL, 0UL, supShellDirEp, childShellDirEp, shellDirRingVmo, shellResVmo)
            ShutdownAllServices()
            outSvcBusOk = 0xDEAD3B08UL
            return false
        }

        var sentShellBoot bool = SipServiceProtocol.SendHandleBlocking(shellBootEp, childShellDirEp)
        if sentShellBoot {
            sentShellBoot = SipServiceProtocol.SendHandleBlocking(shellBootEp, shellDirGrant)
        }
        if sentShellBoot {
            sentShellBoot = SipServiceProtocol.SendHandleBlocking(shellBootEp, shellResGrant)
        }
        if sentShellBoot && shellGopLen > 0UL {
            var shellGopRoGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(
                GraphicsServiceHost.GopVmoHandle,
                SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer,
                out shellGopRoGrant
            ) == 0L
            if sentShellBoot {
                sentShellBoot = SipServiceProtocol.SendHandleBlocking(shellBootEp, shellGopRoGrant)
            }
        }
        let imgRoGrantRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsGrant | SipAbi.RightsTransfer
        if sentShellBoot {
            var picoGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(picoHostImgVmo, imgRoGrantRights, out picoGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, picoGrant)
        }
        if sentShellBoot {
            var appElfGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(appElfImgVmo, imgRoGrantRights, out appElfGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, appElfGrant)
        }
        if sentShellBoot {
            var appPeGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(appPeImgVmo, imgRoGrantRights, out appPeGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, appPeGrant)
        }
        if sentShellBoot {
            var ackIdx uint64 = 0UL
            sentShellBoot = SipAbi.WaitSetWait(
                0UL,
                shellBootEp,
                1UL,
                SipAbi.WaitAny,
                SipAbi.NoDeadline,
                out ackIdx
            ) == 0L
        }
        if sentShellBoot {
            var appRustGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(appRustImgVmo, imgRoGrantRights, out appRustGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, appRustGrant)
        }
        if sentShellBoot {
            var appCElfGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(appCElfImgVmo, imgRoGrantRights, out appCElfGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, appCElfGrant)
        }
        if sentShellBoot {
            var appCWinGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(appCWinImgVmo, imgRoGrantRights, out appCWinGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, appCWinGrant)
        }
        if sentShellBoot {
            var sceneDllGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(sceneDllImgVmo, imgRoGrantRights, out sceneDllGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, sceneDllGrant)
        }
        if sentShellBoot {
            var qoiconvGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(qoiconvImgVmo, imgRoGrantRights, out qoiconvGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, qoiconvGrant)
        }
        if sentShellBoot {
            var brotliGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(brotliImgVmo, imgRoGrantRights, out brotliGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, brotliGrant)
        }
        if sentShellBoot {
            var ackIdx2 uint64 = 0UL
            sentShellBoot = SipAbi.WaitSetWait(
                0UL,
                shellBootEp,
                1UL,
                SipAbi.WaitAny,
                SipAbi.NoDeadline,
                out ackIdx2
            ) == 0L
        }
        if sentShellBoot {
            var ldBasaltGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(ldBasaltImgVmo, imgRoGrantRights, out ldBasaltGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, ldBasaltGrant)
        }
        if sentShellBoot {
            var libCppGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(libCppImgVmo, imgRoGrantRights, out libCppGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, libCppGrant)
        }
        if sentShellBoot {
            var appCppGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(appCppImgVmo, imgRoGrantRights, out appCppGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, appCppGrant)
        }
        if sentShellBoot {
            var mathCpGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(mathCpImgVmo, imgRoGrantRights, out mathCpGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, mathCpGrant)
        }
        if sentShellBoot {
            var engineCpGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(engineCpImgVmo, imgRoGrantRights, out engineCpGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, engineCpGrant)
        }
        if sentShellBoot {
            var addonCpGrant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(addonCpImgVmo, imgRoGrantRights, out addonCpGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, addonCpGrant)
        }
        if sentShellBoot {
            var appDx12Grant uint64 = 0UL
            sentShellBoot = SipAbi.VmoGrant(appDx12ImgVmo, imgRoGrantRights, out appDx12Grant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(shellBootEp, appDx12Grant)
        }
        if !sentShellBoot {
            CleanupShellResources(
                shellTask,
                shellThread,
                shellBootEp,
                shellBootRingVmo,
                shellTracked,
                supShellDirEp,
                0UL,
                shellDirRingVmo,
                shellResVmo
            )
            ShutdownAllServices()
            outSvcBusOk = 0xDEAD3B09UL
            return false
        }

        var shellDone = false
        while !shellDone {
            let curProgress = SipAbi.ReadU64(ShellResultBase + 0x00UL)
            if (curProgress & 0xFFFF0000UL) == 0xB0070000UL {
                WriteProgressBreadcrumb(resultVaddr, curProgress)
            }
            var didWork = false

            if DrainFaultsAndRespawn() {
                didWork = true
            }
            if DrainDirectoryEndpoint(_fsDirSupEp, FsDirRingBase) {
                didWork = true
            }
            if GraphicsServiceHost.CompDirSupEp != 0UL {
                if DrainDirectoryEndpoint(GraphicsServiceHost.CompDirSupEp, GraphicsServiceHost.CompDirRingBase) {
                    didWork = true
                }
            }
            if GraphicsServiceHost.GpuDirSupEp != 0UL {
                if DrainDirectoryEndpoint(GraphicsServiceHost.GpuDirSupEp, GraphicsServiceHost.GpuDirRingBase) {
                    didWork = true
                }
            }
            if DrainDirectoryEndpoint(supShellDirEp, ShellDirRingBase) {
                didWork = true
            }
            if PackageServiceHost.DrainDynamicServiceDirectoryEndpoints() {
                didWork = true
            }

            var thIdx uint64 = 0UL
            if SipAbi.WaitSetWait(0UL, shellThread, 1UL, SipAbi.WaitAny, 0UL, out thIdx) == 0L {
                shellDone = true
                break
            }

            if !didWork {
                SyncEventPortBindings(supShellDirEp, 0UL, shellThread)
                var sawClosed = false
                let wSt = WaitOnEventPort(out sawClosed)
                if sawClosed {
                    PackageServiceHost.ReapClosedEndpoints()
                    let _ = DrainFaultsAndRespawn()
                    if SipAbi.WaitSetWait(0UL, shellThread, 1UL, SipAbi.WaitAny, 0UL, out thIdx) == 0L {
                        shellDone = true
                    } else if SipAbi.FastChannelPoll(supShellDirEp) == -10L {
                        let _ = SipAbi.WaitSetWait(0UL, shellThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out thIdx)
                        shellDone = true
                    }
                } else if wSt != 0L {
                    break
                }
            }
        }

        let _ = DrainFaultsAndRespawn()
        SipAbi.MemoryFence()
        let shellStatus = SipAbi.ReadU64(ShellResultBase + 0x00UL)
        let filesVerified = SipAbi.ReadU64(ShellResultBase + 0x18UL)
        let roDenials = SipAbi.ReadU64(ShellResultBase + 0x20UL)
        let gpuVkOk = SipAbi.ReadU64(ShellResultBase + 0x28UL)
        let vkCompOk = SipAbi.ReadU64(ShellResultBase + 0x30UL)
        let frameHash = SipAbi.ReadU64(ShellResultBase + 0x38UL)
        let picoElfOk = SipAbi.ReadU64(ShellResultBase + 0x40UL)
        let picoPeOk = SipAbi.ReadU64(ShellResultBase + 0x48UL)
        let picoFrameHash = SipAbi.ReadU64(ShellResultBase + 0x50UL)
        let cRustElfOk = SipAbi.ReadU64(ShellResultBase + 0xB8UL)
        let cWin64PeOk = SipAbi.ReadU64(ShellResultBase + 0xC0UL)
        let cRustFsOk = SipAbi.ReadU64(ShellResultBase + 0xC8UL)
        let cRustFrameHash = SipAbi.ReadU64(ShellResultBase + 0xD0UL)
        let consoleCOk = SipAbi.ReadU64(ShellResultBase + 0xE8UL)
        let consoleRustOk = SipAbi.ReadU64(ShellResultBase + 0xF0UL)
        let consoleHash = SipAbi.ReadU64(ShellResultBase + 0xF8UL)
        let usbXhciOk = SipAbi.ReadU64(ShellResultBase + 0x100UL)
        let netIpv4Ok = SipAbi.ReadU64(ShellResultBase + 0x108UL)
        let ioDigest = SipAbi.ReadU64(ShellResultBase + 0x110UL)
        let dynElfCppOk = SipAbi.ReadU64(ShellResultBase + 0x160UL)
        let win64Dx12Ok = SipAbi.ReadU64(ShellResultBase + 0x168UL)
        let vendorGpuOk = SipAbi.ReadU64(ShellResultBase + 0x170UL)
        let dx12FrameHash = SipAbi.ReadU64(ShellResultBase + 0x178UL)
        let scalePacingOk = SipAbi.ReadU64(ShellResultBase + 0x180UL)
        let frameP50Us = SipAbi.ReadU64(ShellResultBase + 0x188UL)
        let frameP99Us = SipAbi.ReadU64(ShellResultBase + 0x190UL)
        let frameP100Us = SipAbi.ReadU64(ShellResultBase + 0x198UL)

        CleanupShellResources(
            shellTask,
            shellThread,
            shellBootEp,
            shellBootRingVmo,
            shellTracked,
            supShellDirEp,
            0UL,
            shellDirRingVmo,
            shellResVmo
        )

        outGpuVkOk = gpuVkOk
        outVkCompOk = vkCompOk
        outFrameHash = frameHash
        outPicoElfOk = picoElfOk
        outPicoPeOk = picoPeOk
        outPicoFrameHash = picoFrameHash
        outCRustElfOk = cRustElfOk
        outCWin64PeOk = cWin64PeOk
        outCRustFsOk = cRustFsOk
        outCRustFrameHash = cRustFrameHash
        outConsoleCOk = consoleCOk
        outConsoleRustOk = consoleRustOk
        outConsoleHash = consoleHash
        outUsbXhciOk = usbXhciOk
        outNetIpv4Ok = netIpv4Ok
        outIoDigest = ioDigest
        outDynElfCppOk = dynElfCppOk
        outWin64Dx12Ok = win64Dx12Ok
        outVendorGpuOk = vendorGpuOk
        outDx12FrameHash = dx12FrameHash
        outScalePacingOk = scalePacingOk
        outFrameP50Us = frameP50Us
        outFrameP99Us = frameP99Us
        outFrameP100Us = frameP100Us

        if shellStatus != 1UL {
            ShutdownAllServices()
            outSvcBusOk = shellStatus
            return false
        }
        if _nvmeRestartCount != 1U || _nvmeHealthy == 0U || _fsHealthy == 0U {
            ShutdownAllServices()
            outSvcBusOk = 0xDEAD3B0AUL
            return false
        }
        if GraphicsServiceHost.GpuRestartCount != 1U ||
            GraphicsServiceHost.GpuHealthy == 0U ||
            GraphicsServiceHost.CompHealthy == 0U {
            let gRc = uint64(GraphicsServiceHost.GpuRestartCount & 0xFFU)
            let gH = uint64(GraphicsServiceHost.GpuHealthy & 0xFU)
            let cH = uint64(GraphicsServiceHost.CompHealthy & 0xFU)
            ShutdownAllServices()
            outSvcBusOk = 0xDEAD3C000000UL | (gRc << 16) | (gH << 8) | cH
            return false
        }
        if IoServiceHost.UsbHealthy == 0U || (IoServiceHost.NetPresent != 0U && IoServiceHost.NetHealthy == 0U) {
            ShutdownAllServices()
            outSvcBusOk = 0xDEAD6204UL
            return false
        }
        let ioDigestOk = if IoServiceHost.NetPresent != 0U {
            ioDigest == InputNetworkProtocol.ExpectedIoDigest
        } else {
            ioDigest != 0UL
        }
        if filesVerified != 3UL ||
            roDenials != 3UL ||
            gpuVkOk != 1UL ||
            vkCompOk != 1UL ||
            frameHash == 0UL ||
            picoElfOk != 1UL ||
            picoPeOk != 1UL ||
            picoFrameHash == 0UL ||
            cRustElfOk != 1UL ||
            cWin64PeOk != 1UL ||
            cRustFsOk != 1UL ||
            cRustFrameHash == 0UL ||
            consoleCOk != 1UL ||
            consoleRustOk != 1UL ||
            consoleHash != 0x1D32E76576FCFA22UL ||
            usbXhciOk != 1UL ||
            netIpv4Ok != 1UL ||
            !ioDigestOk ||
            dynElfCppOk != 1UL ||
            win64Dx12Ok != 1UL ||
            vendorGpuOk != 1UL ||
            dx12FrameHash == 0UL ||
            scalePacingOk != 1UL ||
            frameP50Us == 0UL {
            ShutdownAllServices()
            outSvcBusOk = 0xDEAD3B0BUL
            return false
        }

        outSvcBusOk = 1UL
        outFsPersistedOk = 1UL
        outShellPipesOk = 1UL
        return true
    }

    /// Boots all Ring-3 I/O, storage, filesystem, Vulkan graphics, compositor, and interactive desktop shell services without automated self-tests and leaves them resident.
    /// @param bootInfoVaddr Mapped virtual base address of BasaltBootInfo v1.
    /// @param seed Deterministic 64-bit boot seed.
    /// @param resultVaddr Root supervisor result telemetry VMO virtual base address.
    /// @returns True when the interactive desktop shell painted its initial frame and entered live operation.
    public func StartInteractiveDesktopServices(bootInfoVaddr uint64, seed uint64, resultVaddr uint64) bool {
        _seed = seed
        _nextCtrlReqId = 1UL
        _nvmeRestartCount = 0U
        _nvmeSessions = 0U
        _nvmeHealthy = 0U
        _nvmeRamDiskActive = 0U
        _nvmeHasBasaltExtent = 0U
        _hwCompatReadOnly = uint32((SipAbi.ReadU8(bootInfoVaddr + 0x1FUL) >> 5) & 1U)
        _bootInfoVaddr = bootInfoVaddr
        _privilegedShellDirEp = 0UL
        _nvmeRamDiskSerial = SipServiceProtocol.RamDiskSerialMagic
        _fsRestartCount = 0U
        _fsPreferredBackend = 0UL
        _fsSessions = 0U
        _fsHealthy = 0U
        _sysServiceEp = 0UL
        _sysResultVaddr = resultVaddr
        InitializePlatformEntropyAndClock(bootInfoVaddr)

        if SipAbi.ReadU8(bootInfoVaddr + 0x1CUL) == 0U {
            return false
        }

        if !SupervisorProgram.FindNvmeBootDevice(
            bootInfoVaddr,
            out _nvmeRootDevCap,
            out _nvmeBar0Size,
            out _nvmeMsixVectors
        ) {
            _nvmeRootDevCap = 0UL
            _nvmeBar0Size = 0UL
            _nvmeMsixVectors = 0UL
            _nvmeRamDiskActive = 1U
        }

        var fsImgVmo uint64 = 0UL
        var fsImgBytes uint64 = 0UL
        var consoleImgVmo uint64 = 0UL
        var consoleImgBytes uint64 = 0UL
        var shellImgVmo uint64 = 0UL
        var shellImgBytes uint64 = 0UL
        var gpuChkVmo uint64 = 0UL
        var gpuChkBytes uint64 = 0UL
        var compChkVmo uint64 = 0UL
        var compChkBytes uint64 = 0UL
        var picoHostImgVmo uint64 = 0UL
        var picoHostImgBytes uint64 = 0UL
        var appElfImgVmo uint64 = 0UL
        var appElfImgBytes uint64 = 0UL
        var appPeImgVmo uint64 = 0UL
        var appPeImgBytes uint64 = 0UL
        var appRustImgVmo uint64 = 0UL
        var appRustImgBytes uint64 = 0UL
        var appCElfImgVmo uint64 = 0UL
        var appCElfImgBytes uint64 = 0UL
        var appCWinImgVmo uint64 = 0UL
        var appCWinImgBytes uint64 = 0UL
        var sceneDllImgVmo uint64 = 0UL
        var sceneDllImgBytes uint64 = 0UL
        var qoiconvImgVmo uint64 = 0UL
        var qoiconvImgBytes uint64 = 0UL
        var brotliImgVmo uint64 = 0UL
        var brotliImgBytes uint64 = 0UL
        var ldBasaltImgVmo uint64 = 0UL
        var ldBasaltImgBytes uint64 = 0UL
        var libCppImgVmo uint64 = 0UL
        var libCppImgBytes uint64 = 0UL
        var appCppImgVmo uint64 = 0UL
        var appCppImgBytes uint64 = 0UL
        var mathCpImgVmo uint64 = 0UL
        var mathCpImgBytes uint64 = 0UL
        var engineCpImgVmo uint64 = 0UL
        var engineCpImgBytes uint64 = 0UL
        var addonCpImgVmo uint64 = 0UL
        var addonCpImgBytes uint64 = 0UL
        var appDx12ImgVmo uint64 = 0UL
        var appDx12ImgBytes uint64 = 0UL

        var imgsOk bool = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            SipServiceProtocol.ImageTagNvme,
            out _nvmeImgVmo,
            out _nvmeImgBytes
        )
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                SipServiceProtocol.ImageTagFs,
                out fsImgVmo,
                out fsImgBytes
            )
        }
        if !imgsOk {
            return false
        }

        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            SipServiceProtocol.ImageTagConsole,
            out consoleImgVmo,
            out consoleImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            SipServiceProtocol.ImageTagShell,
            out shellImgVmo,
            out shellImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            VulkanCapsuleProtocol.ImageTagGpuDrv,
            out gpuChkVmo,
            out gpuChkBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            VulkanCapsuleProtocol.ImageTagComp,
            out compChkVmo,
            out compChkBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagPicoHost,
            out picoHostImgVmo,
            out picoHostImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagAppElf,
            out appElfImgVmo,
            out appElfImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagAppPe,
            out appPeImgVmo,
            out appPeImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagAppRust,
            out appRustImgVmo,
            out appRustImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagAppCElf,
            out appCElfImgVmo,
            out appCElfImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagAppCWin,
            out appCWinImgVmo,
            out appCWinImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagSceneDll,
            out sceneDllImgVmo,
            out sceneDllImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagQoiconv,
            out qoiconvImgVmo,
            out qoiconvImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagBrotli,
            out brotliImgVmo,
            out brotliImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagLdBasalt,
            out ldBasaltImgVmo,
            out ldBasaltImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagLibCpp,
            out libCppImgVmo,
            out libCppImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagAppCpp,
            out appCppImgVmo,
            out appCppImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagMathCp,
            out mathCpImgVmo,
            out mathCpImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagEngineCp,
            out engineCpImgVmo,
            out engineCpImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagAddonCp,
            out addonCpImgVmo,
            out addonCpImgBytes
        )
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            PicoLauncherProtocol.ImageTagAppDx12,
            out appDx12ImgVmo,
            out appDx12ImgBytes
        )

        let hasDesktopPkg = shellImgVmo != 0UL &&
            shellImgBytes > 0UL &&
            gpuChkVmo != 0UL &&
            gpuChkBytes > 0UL &&
            compChkVmo != 0UL &&
            compChkBytes > 0UL
        if !hasDesktopPkg && (consoleImgVmo == 0UL || consoleImgBytes == 0UL) {
            return false
        }

        var mapped uint64 = 0UL
        var vmosOk bool = SipAbi.VmoCreate(4096UL, out _faultRingVmo) == 0L
        if vmosOk {
            vmosOk = SipAbi.VmoMap(
                0UL,
                _faultRingVmo,
                FaultRingBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) == 0L
        }
        if vmosOk {
            vmosOk = SipAbi.ChannelCreate(_faultRingVmo, 16UL, out _faultEp, out _faultPeerEp) == 0L
        }
        if vmosOk {
            vmosOk = SipAbi.VmoCreate(4096UL, out _waitSetVmo) == 0L
        }
        if vmosOk {
            vmosOk = SipAbi.VmoMap(0UL, _waitSetVmo, WaitSetBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L
        }
        if vmosOk {
            vmosOk = InitEventPort()
        }
        if vmosOk {
            vmosOk = SipAbi.VmoCreate(4096UL, out _trackedVmo) == 0L
        }
        if vmosOk {
            vmosOk = SipAbi.VmoMap(
                0UL,
                _trackedVmo,
                TrackedHandlesBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) == 0L
        }
        if !vmosOk {
            _initialized = 1UL
            ShutdownAllServices()
            return false
        }
        _initialized = 1UL

        WriteProgressBreadcrumb(resultVaddr, 0xB0070501UL)
        let _ = IoServiceHost.StartIoStack(bootInfoVaddr, _faultEp, TrackedHandlesBase)
        let _ = AhciServiceHost.StartAhciStack(bootInfoVaddr, _faultEp, TrackedHandlesBase)

        WriteProgressBreadcrumb(resultVaddr, 0xB0070502UL)
        if !StartNvmeService() {
            ShutdownAllServices()
            return false
        }

        _fsPreferredBackend = if _hwCompatReadOnly != 0U {
            0UL
        } else if (_nvmeRamDiskActive != 0U || _nvmeHasBasaltExtent == 0U) && AhciServiceHost.AhciDiskReady != 0U {
            SipServiceProtocol.ServiceTagBlockAhci
        } else if (_nvmeRamDiskActive != 0U || _nvmeHasBasaltExtent == 0U) && IoServiceHost.UsbMassStorageReady != 0U {
            SipServiceProtocol.ServiceTagBlockUsb
        } else {
            0UL
        }

        WriteProgressBreadcrumb(resultVaddr, 0xB0070503UL)
        if !StartFsService(fsImgVmo, fsImgBytes) {
            ShutdownAllServices()
            return false
        }

        WriteProgressBreadcrumb(resultVaddr, 0xB0070504UL)
        if hasDesktopPkg {
            if !GraphicsServiceHost.StartGraphicsStack(bootInfoVaddr, _faultEp, TrackedHandlesBase, true) {
                ShutdownAllServices()
                return false
            }
        }

        WriteProgressBreadcrumb(resultVaddr, 0xB0070505UL)
        var childShellDirEp uint64 = 0UL
        var shellDirGrant uint64 = 0UL
        var shellResGrant uint64 = 0UL
        let rwGrantRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out _shellDirRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _shellDirRingVmo,
            ShellDirRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(_shellDirRingVmo, 16UL, out _supShellDirEp, out childShellDirEp) != 0L ||
            SipAbi.VmoGrant(_shellDirRingVmo, rwGrantRights, out shellDirGrant) != 0L || SipAbi.VmoCreate(
            4096UL,
            out _shellResVmo
        ) != 0L ||
            SipAbi.VmoMap(0UL, _shellResVmo, ShellResultBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoGrant(_shellResVmo, rwGrantRights, out shellResGrant) != 0L {
            if childShellDirEp != 0UL {
                let _ = SipAbi.CapRevoke(childShellDirEp, 0UL)
            }
            ShutdownAllServices()
            return false
        }

        SipServiceProtocol.InitSessionRing(ShellDirRingBase, 1U)
        _privilegedShellDirEp = _supShellDirEp
        SipAbi.MemZero(ShellResultBase, 1024UL)
        SipAbi.WriteU64(ShellResultBase + 0x08UL, _seed)

        let bootInfoVmoHandle = SipAbi.ReadU64(bootInfoVaddr + 0x20UL)
        let imgTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x34UL))
        let imgTableCnt = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x30UL))
        let bootInfoRawBytes = imgTableOff + (imgTableCnt * 32UL)
        let bootInfoAlignedBytes = if bootInfoRawBytes > 16384UL {
            (bootInfoRawBytes + 4095UL) & ~4095UL
        } else {
            16384UL
        }
        let imgRoGrantRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsGrant | SipAbi.RightsTransfer
        let roLeafRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer

        if !hasDesktopPkg {
            let baseGopVmo = SipAbi.ReadU64(bootInfoVaddr + 0x50UL)
            let baseGopLen = if baseGopVmo != 0UL {
                SipAbi.ReadU64(bootInfoVaddr + 0x60UL)
            } else {
                0UL
            }
            let baseGopW = SipAbi.ReadU32(bootInfoVaddr + 0x68UL)
            let baseGopH = SipAbi.ReadU32(bootInfoVaddr + 0x6CUL)
            let baseGopStride = SipAbi.ReadU32(bootInfoVaddr + 0x70UL)
            let baseGopFmt = SipAbi.ReadU32(bootInfoVaddr + 0x74UL)
            SipAbi.WriteU64(ShellResultBase + 0x60UL, baseGopLen)
            SipAbi.WriteU64(ShellResultBase + 0x68UL, (uint64(baseGopH) << 32) | uint64(baseGopW))
            SipAbi.WriteU64(ShellResultBase + 0x70UL, (uint64(baseGopFmt) << 32) | uint64(baseGopStride))
            SipAbi.WriteU64(ShellResultBase + 0x78UL, SipAbi.ReadU64(bootInfoVaddr + 0x10UL))
            SipAbi.WriteU64(ShellResultBase + 0x1A0UL, 1UL)
            SipAbi.WriteU64(ShellResultBase + 0x1A8UL, bootInfoAlignedBytes)
            SipAbi.MemoryFence()

            if !Ring3PeChildLauncher.LaunchPeChildAtBase(
                consoleImgVmo,
                consoleImgBytes,
                0UL,
                _faultEp,
                0x3B030001UL,
                ShellRelocatedBase,
                TrackedHandlesBase + 0x200UL,
                out _shellTrackedCount,
                out _shellTask,
                out _shellThread,
                out _shellBootEp,
                out _shellBootRingVmo
            ) {
                let _ = SipAbi.CapRevoke(childShellDirEp, 0UL)
                ShutdownAllServices()
                return false
            }

            var sentConBoot bool = SipServiceProtocol.SendHandleBlocking(_shellBootEp, childShellDirEp)
            if sentConBoot {
                sentConBoot = SipServiceProtocol.SendHandleBlocking(_shellBootEp, shellDirGrant)
            }
            if sentConBoot {
                sentConBoot = SipServiceProtocol.SendHandleBlocking(_shellBootEp, shellResGrant)
            }
            if sentConBoot && baseGopVmo != 0UL && baseGopLen > 0UL {
                var gopRwGrant uint64 = 0UL
                sentConBoot = SipAbi.VmoGrant(baseGopVmo, rwGrantRights, out gopRwGrant) == 0L &&
                    SipServiceProtocol.SendHandleBlocking(_shellBootEp, gopRwGrant)
            }
            if sentConBoot && bootInfoVmoHandle != 0UL {
                var bootInfoRoGrant uint64 = 0UL
                sentConBoot = SipAbi.VmoGrant(bootInfoVmoHandle, roLeafRights, out bootInfoRoGrant) == 0L &&
                    SipServiceProtocol.SendHandleBlocking(_shellBootEp, bootInfoRoGrant)
            }
            if !sentConBoot {
                ShutdownAllServices()
                return false
            }
        } else {
            let shellGopLen = if GraphicsServiceHost.GopVmoHandle != 0UL {
                GraphicsServiceHost.GopByteLen
            } else {
                0UL
            }
            SipAbi.WriteU64(ShellResultBase + 0x60UL, shellGopLen)
            SipAbi.WriteU64(
                ShellResultBase + 0x68UL,
                (uint64(GraphicsServiceHost.GopHeight) << 32) | uint64(GraphicsServiceHost.GopWidth)
            )
            SipAbi.WriteU64(
                ShellResultBase + 0x70UL,
                (uint64(GraphicsServiceHost.GopFormat) << 32) | uint64(GraphicsServiceHost.GopStride)
            )
            SipAbi.WriteU64(ShellResultBase + 0x78UL, SipAbi.ReadU64(bootInfoVaddr + 0x10UL))
            SipAbi.WriteU64(ShellResultBase + 0x80UL, picoHostImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0x88UL, appElfImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0x90UL, appPeImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0x98UL, appRustImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0xA0UL, appCElfImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0xA8UL, appCWinImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0xB0UL, sceneDllImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0xD8UL, qoiconvImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0xE0UL, brotliImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0x120UL, ldBasaltImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0x128UL, libCppImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0x130UL, appCppImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0x138UL, mathCpImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0x140UL, engineCpImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0x148UL, addonCpImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0x150UL, appDx12ImgBytes)
            SipAbi.WriteU64(ShellResultBase + 0x1A0UL, 1UL)
            SipAbi.WriteU64(ShellResultBase + 0x1A8UL, bootInfoAlignedBytes)
            SipAbi.MemoryFence()

            if !Ring3PeChildLauncher.LaunchPeChildAtBase(
                shellImgVmo,
                shellImgBytes,
                0UL,
                _faultEp,
                0x3B030001UL,
                ShellRelocatedBase,
                TrackedHandlesBase + 0x200UL,
                out _shellTrackedCount,
                out _shellTask,
                out _shellThread,
                out _shellBootEp,
                out _shellBootRingVmo
            ) {
                let _ = SipAbi.CapRevoke(childShellDirEp, 0UL)
                ShutdownAllServices()
                return false
            }

            var sentShellBoot bool = SipServiceProtocol.SendHandleBlocking(_shellBootEp, childShellDirEp)
            if sentShellBoot {
                sentShellBoot = SipServiceProtocol.SendHandleBlocking(_shellBootEp, shellDirGrant)
            }
            if sentShellBoot {
                sentShellBoot = SipServiceProtocol.SendHandleBlocking(_shellBootEp, shellResGrant)
            }
            if sentShellBoot && shellGopLen > 0UL {
                var shellGopRoGrant uint64 = 0UL
                sentShellBoot = SipAbi.VmoGrant(
                    GraphicsServiceHost.GopVmoHandle,
                    roLeafRights,
                    out shellGopRoGrant
                ) == 0L &&
                    SipServiceProtocol.SendHandleBlocking(_shellBootEp, shellGopRoGrant)
            }
            if sentShellBoot && picoHostImgBytes > 0UL {
                var picoGrant uint64 = 0UL
                sentShellBoot = SipAbi.VmoGrant(picoHostImgVmo, imgRoGrantRights, out picoGrant) == 0L &&
                    SipServiceProtocol.SendHandleBlocking(_shellBootEp, picoGrant)
            }
            if sentShellBoot && appElfImgBytes > 0UL {
                var appElfGrant uint64 = 0UL
                sentShellBoot = SipAbi.VmoGrant(appElfImgVmo, imgRoGrantRights, out appElfGrant) == 0L &&
                    SipServiceProtocol.SendHandleBlocking(_shellBootEp, appElfGrant)
            }
            if sentShellBoot && appPeImgBytes > 0UL {
                var appPeGrant uint64 = 0UL
                sentShellBoot = SipAbi.VmoGrant(appPeImgVmo, imgRoGrantRights, out appPeGrant) == 0L &&
                    SipServiceProtocol.SendHandleBlocking(_shellBootEp, appPeGrant)
            }
            if sentShellBoot && appRustImgBytes > 0UL {
                var ackIdx uint64 = 0UL
                sentShellBoot = SipAbi.WaitSetWait(
                    0UL,
                    _shellBootEp,
                    1UL,
                    SipAbi.WaitAny,
                    SipAbi.NoDeadline,
                    out ackIdx
                ) == 0L
                if sentShellBoot {
                    var appRustGrant uint64 = 0UL
                    sentShellBoot = SipAbi.VmoGrant(appRustImgVmo, imgRoGrantRights, out appRustGrant) == 0L &&
                        SipServiceProtocol.SendHandleBlocking(_shellBootEp, appRustGrant)
                }
                if sentShellBoot && appCElfImgBytes > 0UL {
                    var appCElfGrant uint64 = 0UL
                    sentShellBoot = SipAbi.VmoGrant(appCElfImgVmo, imgRoGrantRights, out appCElfGrant) == 0L &&
                        SipServiceProtocol.SendHandleBlocking(_shellBootEp, appCElfGrant)
                }
                if sentShellBoot && appCWinImgBytes > 0UL {
                    var appCWinGrant uint64 = 0UL
                    sentShellBoot = SipAbi.VmoGrant(appCWinImgVmo, imgRoGrantRights, out appCWinGrant) == 0L &&
                        SipServiceProtocol.SendHandleBlocking(_shellBootEp, appCWinGrant)
                }
                if sentShellBoot && sceneDllImgBytes > 0UL {
                    var sceneDllGrant uint64 = 0UL
                    sentShellBoot = SipAbi.VmoGrant(sceneDllImgVmo, imgRoGrantRights, out sceneDllGrant) == 0L &&
                        SipServiceProtocol.SendHandleBlocking(_shellBootEp, sceneDllGrant)
                }
                if sentShellBoot && qoiconvImgBytes > 0UL {
                    var qoiconvGrant uint64 = 0UL
                    sentShellBoot = SipAbi.VmoGrant(qoiconvImgVmo, imgRoGrantRights, out qoiconvGrant) == 0L &&
                        SipServiceProtocol.SendHandleBlocking(_shellBootEp, qoiconvGrant)
                }
                if sentShellBoot && brotliImgBytes > 0UL {
                    var brotliGrant uint64 = 0UL
                    sentShellBoot = SipAbi.VmoGrant(brotliImgVmo, imgRoGrantRights, out brotliGrant) == 0L &&
                        SipServiceProtocol.SendHandleBlocking(_shellBootEp, brotliGrant)
                }
            }
            if sentShellBoot && ldBasaltImgBytes > 0UL {
                var ackIdx2 uint64 = 0UL
                sentShellBoot = SipAbi.WaitSetWait(
                    0UL,
                    _shellBootEp,
                    1UL,
                    SipAbi.WaitAny,
                    SipAbi.NoDeadline,
                    out ackIdx2
                ) == 0L
                if sentShellBoot {
                    var ldBasaltGrant uint64 = 0UL
                    sentShellBoot = SipAbi.VmoGrant(ldBasaltImgVmo, imgRoGrantRights, out ldBasaltGrant) == 0L &&
                        SipServiceProtocol.SendHandleBlocking(_shellBootEp, ldBasaltGrant)
                }
                if sentShellBoot && libCppImgBytes > 0UL {
                    var libCppGrant uint64 = 0UL
                    sentShellBoot = SipAbi.VmoGrant(libCppImgVmo, imgRoGrantRights, out libCppGrant) == 0L &&
                        SipServiceProtocol.SendHandleBlocking(_shellBootEp, libCppGrant)
                }
                if sentShellBoot && appCppImgBytes > 0UL {
                    var appCppGrant uint64 = 0UL
                    sentShellBoot = SipAbi.VmoGrant(appCppImgVmo, imgRoGrantRights, out appCppGrant) == 0L &&
                        SipServiceProtocol.SendHandleBlocking(_shellBootEp, appCppGrant)
                }
                if sentShellBoot && mathCpImgBytes > 0UL {
                    var mathCpGrant uint64 = 0UL
                    sentShellBoot = SipAbi.VmoGrant(mathCpImgVmo, imgRoGrantRights, out mathCpGrant) == 0L &&
                        SipServiceProtocol.SendHandleBlocking(_shellBootEp, mathCpGrant)
                }
                if sentShellBoot && engineCpImgBytes > 0UL {
                    var engineCpGrant uint64 = 0UL
                    sentShellBoot = SipAbi.VmoGrant(engineCpImgVmo, imgRoGrantRights, out engineCpGrant) == 0L &&
                        SipServiceProtocol.SendHandleBlocking(_shellBootEp, engineCpGrant)
                }
                if sentShellBoot && addonCpImgBytes > 0UL {
                    var addonCpGrant uint64 = 0UL
                    sentShellBoot = SipAbi.VmoGrant(addonCpImgVmo, imgRoGrantRights, out addonCpGrant) == 0L &&
                        SipServiceProtocol.SendHandleBlocking(_shellBootEp, addonCpGrant)
                }
                if sentShellBoot && appDx12ImgBytes > 0UL {
                    var appDx12Grant uint64 = 0UL
                    sentShellBoot = SipAbi.VmoGrant(appDx12ImgVmo, imgRoGrantRights, out appDx12Grant) == 0L &&
                        SipServiceProtocol.SendHandleBlocking(_shellBootEp, appDx12Grant)
                }
            }
            if sentShellBoot && bootInfoVmoHandle != 0UL {
                var bootInfoRoGrant uint64 = 0UL
                sentShellBoot = SipAbi.VmoGrant(bootInfoVmoHandle, roLeafRights, out bootInfoRoGrant) == 0L &&
                    SipServiceProtocol.SendHandleBlocking(_shellBootEp, bootInfoRoGrant)
            }
            if !sentShellBoot {
                ShutdownAllServices()
                return false
            }
        }

        while true {
            var didWork = false
            if DrainFaultsAndRespawn() {
                didWork = true
            }
            if _fsDirSupEp != 0UL && DrainDirectoryEndpoint(_fsDirSupEp, FsDirRingBase) {
                didWork = true
            }
            if GraphicsServiceHost.CompDirSupEp != 0UL &&
                DrainDirectoryEndpoint(GraphicsServiceHost.CompDirSupEp, GraphicsServiceHost.CompDirRingBase) {
                didWork = true
            }
            if GraphicsServiceHost.GpuDirSupEp != 0UL &&
                DrainDirectoryEndpoint(GraphicsServiceHost.GpuDirSupEp, GraphicsServiceHost.GpuDirRingBase) {
                didWork = true
            }
            if _supShellDirEp != 0UL && DrainDirectoryEndpoint(_supShellDirEp, ShellDirRingBase) {
                didWork = true
            }
            if PackageServiceHost.DrainDynamicServiceDirectoryEndpoints() {
                didWork = true
            }

            SipAbi.MemoryFence()
            let shellStatus = SipAbi.ReadU64(ShellResultBase + 0x00UL)
            if shellStatus == 1UL {
                return true
            }
            if shellStatus > 1UL && (shellStatus & 0xFFFF0000UL) != 0xB0070000UL {
                ShutdownAllServices()
                return false
            }

            var thIdx uint64 = 0UL
            if SipAbi.WaitSetWait(0UL, _shellThread, 1UL, SipAbi.WaitAny, 0UL, out thIdx) == 0L {
                ShutdownAllServices()
                return false
            }

            if !didWork {
                SyncEventPortBindings(_supShellDirEp, _shellBootEp, _shellThread)
                var sawClosed = false
                let wSt = WaitOnEventPort(out sawClosed)
                if sawClosed {
                    PackageServiceHost.ReapClosedEndpoints()
                } else if wSt != 0L {
                    ShutdownAllServices()
                    return false
                }
            }
        }
        return false
    }

    /// Runs the permanent tickless interactive supervisor service bus, brokering SUP.DIR connections, service lifecycle controls, Ring-0 system controls, and automatic fault respawns.
    /// @param serviceEp Supervisor-side kernel host service channel endpoint.
    /// @param resultVaddr Root supervisor result telemetry VMO virtual base address.
    public func RunInteractiveSupervisorLoop(serviceEp uint64, resultVaddr uint64) void {
        _sysServiceEp = serviceEp
        _sysResultVaddr = resultVaddr
        while true {
            var didWork = false
            if DrainFaultsAndRespawn() {
                didWork = true
            }
            if _fsDirSupEp != 0UL && DrainDirectoryEndpoint(_fsDirSupEp, FsDirRingBase) {
                didWork = true
            }
            if GraphicsServiceHost.CompDirSupEp != 0UL &&
                DrainDirectoryEndpoint(GraphicsServiceHost.CompDirSupEp, GraphicsServiceHost.CompDirRingBase) {
                didWork = true
            }
            if GraphicsServiceHost.GpuDirSupEp != 0UL &&
                DrainDirectoryEndpoint(GraphicsServiceHost.GpuDirSupEp, GraphicsServiceHost.GpuDirRingBase) {
                didWork = true
            }
            if _supShellDirEp != 0UL && DrainDirectoryEndpoint(_supShellDirEp, ShellDirRingBase) {
                didWork = true
            }
            if PackageServiceHost.DrainDynamicServiceDirectoryEndpoints() {
                didWork = true
            }
            if !didWork {
                SyncEventPortBindings(_supShellDirEp, 0UL, 0UL)
                var sawClosed = false
                let wSt = WaitOnEventPort(out sawClosed)
                if sawClosed || wSt == -10L {
                    PackageServiceHost.ReapClosedEndpoints()
                }
            }
        }
    }

    /// Initializes Supervisor's 8 KB O(1) Event Port channel pair and ring VMO.
    /// @returns True when the Event Port ring was mapped and bound to <see cref="PackageServiceHost"/>.
    private func InitEventPort() bool {
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(PortRingBytes, out _portRingVmo) != 0L {
            return false
        }
        if SipAbi.VmoMap(0UL, _portRingVmo, PortRingBase, 0UL, PortRingBytes, SipAbi.ProtReadWrite, out mapped) != 0L {
            return false
        }
        SipAbi.MemZero(PortRingBase, PortRingBytes)
        SipAbi.WriteU32(PortRingBase + 0x08UL, uint32(PortCapacity - 1UL))
        SipAbi.MemoryFence()
        if SipAbi.ChannelCreate(_portRingVmo, PortCapacity, out _portEp, out _portWakeEp) != 0L {
            return false
        }
        _boundFaultEp = 0UL
        _boundFsDirEp = 0UL
        _boundCompDirEp = 0UL
        _boundGpuDirEp = 0UL
        _boundShellDirEp = 0UL
        _boundShellBootEp = 0UL
        _boundShellThread = 0UL
        PackageServiceHost.SetEventPort(_portEp)
        return true
    }

    /// Binds active Supervisor core endpoints and optional shell handles to <see cref="_portEp"/> whenever a handle changed.
    /// @param shellDirEp Active shell/console directory endpoint or 0.
    /// @param shellBootEp Active shell bootstrap endpoint or 0.
    /// @param shellThread Active shell primary thread handle or 0.
    private func SyncEventPortBindings(shellDirEp uint64, shellBootEp uint64, shellThread uint64) void {
        if _portEp == 0UL {
            return
        }
        if _faultEp != _boundFaultEp {
            if _boundFaultEp != 0UL {
                let _ = SipAbi.PortUnbind(_portEp, _boundFaultEp)
            }
            if _faultEp != 0UL {
                let _ = SipAbi.PortBind(_portEp, _faultEp, 0UL, KeyFault)
            }
            _boundFaultEp = _faultEp
        }
        if _fsDirSupEp != _boundFsDirEp {
            if _boundFsDirEp != 0UL {
                let _ = SipAbi.PortUnbind(_portEp, _boundFsDirEp)
            }
            if _fsDirSupEp != 0UL {
                let _ = SipAbi.PortBind(_portEp, _fsDirSupEp, 0UL, KeyFsDir)
            }
            _boundFsDirEp = _fsDirSupEp
        }
        let compDirEp = GraphicsServiceHost.CompDirSupEp
        if compDirEp != _boundCompDirEp {
            if _boundCompDirEp != 0UL {
                let _ = SipAbi.PortUnbind(_portEp, _boundCompDirEp)
            }
            if compDirEp != 0UL {
                let _ = SipAbi.PortBind(_portEp, compDirEp, 0UL, KeyCompDir)
            }
            _boundCompDirEp = compDirEp
        }
        let gpuDirEp = GraphicsServiceHost.GpuDirSupEp
        if gpuDirEp != _boundGpuDirEp {
            if _boundGpuDirEp != 0UL {
                let _ = SipAbi.PortUnbind(_portEp, _boundGpuDirEp)
            }
            if gpuDirEp != 0UL {
                let _ = SipAbi.PortBind(_portEp, gpuDirEp, 0UL, KeyGpuDir)
            }
            _boundGpuDirEp = gpuDirEp
        }
        if shellDirEp != _boundShellDirEp {
            if _boundShellDirEp != 0UL {
                let _ = SipAbi.PortUnbind(_portEp, _boundShellDirEp)
            }
            if shellDirEp != 0UL {
                let _ = SipAbi.PortBind(_portEp, shellDirEp, 0UL, KeyShellDir)
            }
            _boundShellDirEp = shellDirEp
        }
        if shellBootEp != _boundShellBootEp {
            if _boundShellBootEp != 0UL {
                let _ = SipAbi.PortUnbind(_portEp, _boundShellBootEp)
            }
            if shellBootEp != 0UL {
                let _ = SipAbi.PortBind(_portEp, shellBootEp, 0UL, KeyShellBoot)
            }
            _boundShellBootEp = shellBootEp
        }
        if shellThread != _boundShellThread {
            if _boundShellThread != 0UL {
                let _ = SipAbi.PortUnbind(_portEp, _boundShellThread)
            }
            if shellThread != 0UL {
                let _ = SipAbi.PortBind(_portEp, shellThread, 0UL, KeyShellThread)
            }
            _boundShellThread = shellThread
        }
    }

    /// Drains ready Event Port packets or blocks ticklessly on <see cref="_portEp"/>, flagging peer closures and overflows for reaping.
    /// @param sawPeerClosed Receives true when any drained packet reported closure, revocation, move, or ring overflow.
    /// @returns Signed KernelStatus code returned by Call 9.
    private func WaitOnEventPort(out sawPeerClosed bool) int64 {
        sawPeerClosed = false
        if _portEp == 0UL {
            return -2L
        }
        if DrainEventPortPackets(out sawPeerClosed) {
            return 0L
        }
        var waitIdx uint64 = 0UL
        let wSt = SipAbi.WaitSetWait(0UL, _portEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
        if wSt == 0L {
            let _ = DrainEventPortPackets(out sawPeerClosed)
        }
        return wSt
    }

    /// Drains all queued packets from Supervisor's Event Port ring VMO and checks ring overflow.
    /// @param sawPeerClosed Receives true when any packet reported closure, revocation, move, or ring overflow.
    /// @returns True when at least one packet or overflow was consumed.
    private func DrainEventPortPackets(out sawPeerClosed bool) bool {
        sawPeerClosed = false
        var consumed = false
        if SipAbi.ReadU32(PortRingBase + 0x0CUL) != 0U {
            SipAbi.WriteU32(PortRingBase + 0x0CUL, 0U)
            SipAbi.MemoryFence()
            sawPeerClosed = true
            consumed = true
        }
        let closeMask = SipAbi.PortEventPeerClosed | SipAbi.PortEventRevoked | SipAbi.PortEventHandleMoved
        let writeSeq = SipAbi.ReadU32(PortRingBase + 0x00UL)
        var readSeq = SipAbi.ReadU32(PortRingBase + 0x04UL)
        while readSeq != writeSeq {
            let slotOff = SipAbi.PortRingHeaderBytes +
                (uint64(readSeq & uint32(PortCapacity - 1UL)) * SipAbi.PortPacketStride)
            let ev = SipAbi.ReadU32(PortRingBase + slotOff + 8UL)
            if (ev & closeMask) != 0U {
                sawPeerClosed = true
            }
            readSeq = readSeq + 1U
            consumed = true
        }
        if consumed {
            SipAbi.WriteU32(PortRingBase + 0x04UL, readSeq)
            SipAbi.MemoryFence()
        }
        return consumed
    }

    /// Writes a live boot-progress breadcrumb into the root supervisor result VMO detail slot for bare-metal timeout diagnosis.
    /// @param resultVaddr Root supervisor result telemetry VMO virtual base address.
    /// @param stageCode 64-bit progress stage tag written into resultVaddr + 0x68.
    private func WriteProgressBreadcrumb(resultVaddr uint64, stageCode uint64) void {
        if resultVaddr != 0UL {
            SipAbi.WriteU64(resultVaddr + 0x68UL, stageCode)
            SipAbi.MemoryFence()
        }
    }

    /// Cleanly shuts down resident COMP.EXE, GPUDRV.EXE, FS.EXE, and NVME.EXE services and releases all ServiceBus VMOs, handles, and DeviceCap leases.
    public func ShutdownAllServices() void {
        if _initialized == 0UL {
            return
        }

        if _shellTask != 0UL || _supShellDirEp != 0UL || _shellDirRingVmo != 0UL || _shellResVmo != 0UL {
            CleanupShellResources(
                _shellTask,
                _shellThread,
                _shellBootEp,
                _shellBootRingVmo,
                _shellTrackedCount,
                _supShellDirEp,
                0UL,
                _shellDirRingVmo,
                _shellResVmo
            )
            _shellTask = 0UL
            _shellThread = 0UL
            _shellBootEp = 0UL
            _shellBootRingVmo = 0UL
            _shellTrackedCount = 0UL
            _supShellDirEp = 0UL
            _shellDirRingVmo = 0UL
            _shellResVmo = 0UL
        }

        PackageServiceHost.ShutdownAll()
        IoServiceHost.ShutdownIoStack()
        GraphicsServiceHost.ShutdownGraphicsStack()

        if _fsTask != 0UL {
            if _fsHealthy != 0U && _fsCtrlEp != 0UL {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let _ = SipServiceProtocol.CallSessionBlocking(
                    _fsCtrlEp,
                    FsCtrlRingBase,
                    SipServiceProtocol.CtrlOpShutdown,
                    0U,
                    AllocCtrlReqId(),
                    0UL,
                    0UL,
                    0UL,
                    0UL,
                    0UL,
                    0UL,
                    out r0,
                    out r1,
                    out r2,
                    out r3
                )
                if _fsThread != 0UL {
                    var waitIdx uint64 = 0UL
                    let _ = SipAbi.WaitSetWait(0UL, _fsThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
                }
            }
            TeardownFsResources()
        }

        AhciServiceHost.ShutdownAhciStack()

        if _nvmeTask != 0UL {
            if _nvmeHealthy != 0U && _nvmeCtrlEp != 0UL {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let _ = SipServiceProtocol.CallSessionBlocking(
                    _nvmeCtrlEp,
                    NvmeCtrlRingBase,
                    SipServiceProtocol.CtrlOpShutdown,
                    0U,
                    AllocCtrlReqId(),
                    0UL,
                    0UL,
                    0UL,
                    0UL,
                    0UL,
                    0UL,
                    out r0,
                    out r1,
                    out r2,
                    out r3
                )
                if _nvmeThread != 0UL {
                    var waitIdx uint64 = 0UL
                    let _ = SipAbi.WaitSetWait(0UL, _nvmeThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
                }
            }
            TeardownNvmeResources()
        }

        if _nvmeRamDiskVmo != 0UL {
            let _ = SipAbi.CapRevoke(_nvmeRamDiskVmo, 1UL)
            _nvmeRamDiskVmo = 0UL
        }
        _nvmeRamDiskActive = 0U

        if _faultEp != 0UL {
            let _ = SipAbi.CapRevoke(_faultEp, 0UL)
            _faultEp = 0UL
        }
        if _faultPeerEp != 0UL {
            let _ = SipAbi.CapRevoke(_faultPeerEp, 0UL)
            _faultPeerEp = 0UL
        }
        if _faultRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _faultRingVmo, FaultRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_faultRingVmo, 1UL)
            _faultRingVmo = 0UL
        }
        if _waitSetVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _waitSetVmo, WaitSetBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_waitSetVmo, 1UL)
            _waitSetVmo = 0UL
        }
        PackageServiceHost.SetEventPort(0UL)
        if _portEp != 0UL {
            let _ = SipAbi.PortUnbind(_portEp, 0UL)
            let _ = SipAbi.CapRevoke(_portEp, 0UL)
            _portEp = 0UL
        }
        if _portWakeEp != 0UL {
            let _ = SipAbi.CapRevoke(_portWakeEp, 0UL)
            _portWakeEp = 0UL
        }
        if _portRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _portRingVmo, PortRingBase, 0UL, PortRingBytes)
            let _ = SipAbi.CapRevoke(_portRingVmo, 1UL)
            _portRingVmo = 0UL
        }
        _boundFaultEp = 0UL
        _boundFsDirEp = 0UL
        _boundCompDirEp = 0UL
        _boundGpuDirEp = 0UL
        _boundShellDirEp = 0UL
        _boundShellBootEp = 0UL
        _boundShellThread = 0UL
        if _trackedVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _trackedVmo, TrackedHandlesBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_trackedVmo, 1UL)
            _trackedVmo = 0UL
        }
        _initialized = 0UL
    }

    /// Ensures the persistent 64 MB supervisor-owned RAM-disk fallback VMO is allocated.
    /// @returns True when <see cref="_nvmeRamDiskVmo"/> holds a valid VMO capability handle.
    private func EnsureRamDiskVmo() bool {
        if _nvmeRamDiskVmo != 0UL {
            return true
        }
        return SipAbi.VmoCreate(SipServiceProtocol.RamDiskBytes, out _nvmeRamDiskVmo) == 0L && _nvmeRamDiskVmo != 0UL
    }

    /// Launches relocated NVME.EXE in ModeBlockService or ModeRamDiskBlockService and waits until ready.
    /// @returns True when NVME.EXE completed bring-up and opened its control ring.
    private func StartNvmeService() bool {
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out _nvmeCtrlRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _nvmeCtrlRingVmo,
            NvmeCtrlRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            TeardownNvmeResources()
            return false
        }

        let useRamDisk = _nvmeRamDiskActive != 0U || _nvmeRootDevCap == 0UL
        if useRamDisk && !EnsureRamDiskVmo() {
            TeardownNvmeResources()
            return false
        }

        SipAbi.MemZero(NvmeCtrlRingBase, 4096UL)
        if useRamDisk {
            SipAbi.WriteU64(NvmeCtrlRingBase + 0x00UL, 11UL)
            SipAbi.WriteU64(NvmeCtrlRingBase + 0x08UL, _seed)
            SipAbi.WriteU64(NvmeCtrlRingBase + 0x10UL, SipServiceProtocol.RamDiskBytes)
            SipAbi.WriteU64(NvmeCtrlRingBase + 0x18UL, _nvmeRamDiskSerial)
        } else {
            SipAbi.WriteU64(NvmeCtrlRingBase + 0x00UL, 10UL)
            SipAbi.WriteU64(NvmeCtrlRingBase + 0x08UL, _seed)
            SipAbi.WriteU64(NvmeCtrlRingBase + 0x10UL, _nvmeBar0Size)
            SipAbi.WriteU64(NvmeCtrlRingBase + 0x18UL, _nvmeMsixVectors)
            if _hwCompatReadOnly != 0U {
                SipAbi.WriteU64(NvmeCtrlRingBase + 0x20UL, 2UL)
            }
        }
        SipAbi.MemoryFence()

        _nvmeLaunchTag = 0x3B010001UL + uint64(_nvmeRestartCount)
        if !Ring3PeChildLauncher.LaunchPeChildAtBase(
            _nvmeImgVmo,
            _nvmeImgBytes,
            0UL,
            _faultEp,
            _nvmeLaunchTag,
            NvmeRelocatedBase,
            TrackedHandlesBase + 0x000UL,
            out _nvmeTrackedCount,
            out _nvmeTask,
            out _nvmeThread,
            out _nvmeCtrlEp,
            out _nvmeBootRingVmo
        ) {
            TeardownNvmeResources()
            return false
        }

        let leaseRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer |
        SipAbi.RightsManage
        let ringRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var firstCap uint64 = 0UL
        var ctrlRingGrant uint64 = 0UL
        let grantFirstOk = if useRamDisk {
            SipAbi.VmoGrant(_nvmeRamDiskVmo, ringRights, out firstCap) == 0L
        } else {
            SipAbi.CapGrant(_nvmeRootDevCap, leaseRights, out firstCap) == 0L
        }
        if !grantFirstOk || SipAbi.VmoGrant(_nvmeCtrlRingVmo, ringRights, out ctrlRingGrant) != 0L ||
            !SipServiceProtocol.SendHandleBlocking(_nvmeCtrlEp, firstCap) || !SipServiceProtocol.SendHandleBlocking(
            _nvmeCtrlEp,
            ctrlRingGrant
        ) {
            TeardownNvmeResources()
            return false
        }

        var waitIdx uint64 = 0UL
        if SipAbi.WaitSetWait(0UL, _nvmeCtrlEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx) != 0L {
            TeardownNvmeResources()
            return false
        }
        SipAbi.MemoryFence()

        var stWord = SipAbi.ReadU64(NvmeCtrlRingBase + 0x20UL)
        _nvmeHasBasaltExtent = 0U
        if !useRamDisk && stWord == 2UL {
            let hwSerial = SipAbi.ReadU64(NvmeCtrlRingBase + 0x38UL)
            if hwSerial != 0UL {
                _nvmeRamDiskSerial = hwSerial
            }
            if _nvmeRootDevCap != 0UL {
                let _ = SipAbi.CapRevoke(_nvmeRootDevCap, 0UL)
            }
            _nvmeRamDiskActive = 1U
            var ramGrant uint64 = 0UL
            if !EnsureRamDiskVmo() || SipAbi.VmoGrant(_nvmeRamDiskVmo, ringRights, out ramGrant) != 0L ||
                !SipServiceProtocol.SendHandleBlocking(_nvmeCtrlEp, ramGrant) || SipAbi.WaitSetWait(
                0UL,
                _nvmeCtrlEp,
                1UL,
                SipAbi.WaitAny,
                SipAbi.NoDeadline,
                out waitIdx
            ) != 0L {
                TeardownNvmeResources()
                return false
            }
            SipAbi.MemoryFence()
            stWord = SipAbi.ReadU64(NvmeCtrlRingBase + 0x20UL)
        } else if !useRamDisk && stWord == 3UL {
            let needRamOverlay = _hwCompatReadOnly != 0U ||
                (AhciServiceHost.AhciDiskReady == 0U && IoServiceHost.UsbMassStorageReady == 0U)
            if needRamOverlay {
                var ramGrant uint64 = 0UL
                if !EnsureRamDiskVmo() || SipAbi.VmoGrant(_nvmeRamDiskVmo, ringRights, out ramGrant) != 0L ||
                    !SipServiceProtocol.SendHandleBlocking(_nvmeCtrlEp, ramGrant) {
                    TeardownNvmeResources()
                    return false
                }
                SipAbi.WriteU64(NvmeCtrlRingBase + 0x20UL, 5UL)
                SipAbi.MemoryFence()
            } else {
                SipAbi.WriteU64(NvmeCtrlRingBase + 0x20UL, 4UL)
                SipAbi.MemoryFence()
            }
            let _ = SipAbi.RingSignal(_nvmeCtrlEp)
            while true {
                if SipAbi.WaitSetWait(0UL, _nvmeCtrlEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx) != 0L {
                    TeardownNvmeResources()
                    return false
                }
                SipAbi.MemoryFence()
                stWord = SipAbi.ReadU64(NvmeCtrlRingBase + 0x20UL)
                if stWord != 4UL && stWord != 5UL && stWord != 0UL {
                    break
                }
            }
        } else if !useRamDisk && stWord == 1UL {
            _nvmeHasBasaltExtent = 1U
        }

        if SipAbi.ReadU64(NvmeCtrlRingBase + 0x00UL) != SipServiceProtocol.SessionRingMagic || stWord != 1UL {
            TeardownNvmeResources()
            return false
        }

        _nvmeHealthy = 1U
        return true
    }

    /// Launches relocated FS.EXE, services its startup BLK.NVME directory connection, and waits until BasaltFS v2 mounts.
    /// @param fsImgVmo Staged read-only VMO handle for FS.EXE.
    /// @param fsImgBytes Exact byte length of FS.EXE.
    /// @returns True when FS.EXE mounted BasaltFS v2 and opened its control ring.
    private func StartFsService(fsImgVmo uint64, fsImgBytes uint64) bool {
        _fsImgVmo = fsImgVmo
        _fsImgBytes = fsImgBytes
        var mapped uint64 = 0UL
        var childFsDirEp uint64 = 0UL
        var fsCtrlGrant uint64 = 0UL
        var fsDirGrant uint64 = 0UL
        let ringRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out _fsCtrlRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _fsCtrlRingVmo,
            FsCtrlRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(_fsCtrlRingVmo, ringRights, out fsCtrlGrant) != 0L || SipAbi.VmoCreate(
            4096UL,
            out _fsDirRingVmo
        ) != 0L ||
            SipAbi.VmoMap(0UL, _fsDirRingVmo, FsDirRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.ChannelCreate(_fsDirRingVmo, 16UL, out _fsDirSupEp, out childFsDirEp) != 0L || SipAbi.VmoGrant(
            _fsDirRingVmo,
            ringRights,
            out fsDirGrant
        ) != 0L {
            if childFsDirEp != 0UL {
                let _ = SipAbi.CapRevoke(childFsDirEp, 0UL)
            }
            TeardownFsResources()
            return false
        }

        SipAbi.MemZero(FsCtrlRingBase, 4096UL)
        SipAbi.WriteU64(FsCtrlRingBase + 0x38UL, _fsPreferredBackend)
        SipAbi.WriteU64(FsCtrlRingBase + 0x40UL, _tscHz)
        HardwareCsprng.CopyPlatformExt(_platformExtVaddr, FsCtrlRingBase + SipServiceProtocol.PlatformExtCtrlRingOffset)
        SipServiceProtocol.InitSessionRing(FsDirRingBase, 1U)

        _fsLaunchTag = 0x3B020001UL + uint64(_fsRestartCount)
        if !Ring3PeChildLauncher.LaunchPeChildAtBase(
            fsImgVmo,
            fsImgBytes,
            0UL,
            _faultEp,
            _fsLaunchTag,
            FsRelocatedBase,
            TrackedHandlesBase + 0x100UL,
            out _fsTrackedCount,
            out _fsTask,
            out _fsThread,
            out _fsCtrlEp,
            out _fsBootRingVmo
        ) {
            let _ = SipAbi.CapRevoke(childFsDirEp, 0UL)
            TeardownFsResources()
            return false
        }

        if !SipServiceProtocol.SendHandleBlocking(_fsCtrlEp, fsCtrlGrant) || !SipServiceProtocol.SendHandleBlocking(
            _fsCtrlEp,
            childFsDirEp
        ) ||
            !SipServiceProtocol.SendHandleBlocking(_fsCtrlEp, fsDirGrant) {
            TeardownFsResources()
            return false
        }

        while true {
            let _ = DrainDirectoryEndpoint(_fsDirSupEp, FsDirRingBase)
            SipAbi.MemoryFence()
            if SipAbi.ReadU64(FsCtrlRingBase + 0x00UL) == SipServiceProtocol.SessionRingMagic && SipAbi.ReadU64(
                FsCtrlRingBase + 0x20UL
            ) == 1UL {
                _fsHealthy = 1U
                PackageServiceHost.OnFsServiceReady(_fsImgVmo, _fsCtrlEp, FsCtrlRingBase, _faultEp, _seed)
                return true
            }
            if SipAbi.ReadU64(FsCtrlRingBase + 0x20UL) > 1UL {
                TeardownFsResources()
                return false
            }

            SipAbi.WriteU64(WaitSetBase + 0x00UL, _faultEp)
            SipAbi.WriteU64(WaitSetBase + 0x08UL, _fsDirSupEp)
            SipAbi.WriteU64(WaitSetBase + 0x10UL, _fsCtrlEp)
            SipAbi.MemoryFence()
            var waitIdx uint64 = 0UL
            let wSt = SipAbi.WaitSetWait(_waitSetVmo, 0UL, 3UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
            if wSt == -10L {
                TeardownFsResources()
                return false
            }
            if wSt != 0L {
                TeardownFsResources()
                return false
            }
            let _ = DrainFaultsAndRespawn()
        }
    }

    /// Drains all unread FaultRecords from FaultRingBase and automatically respawns NVME.EXE if its launch tag faulted.
    /// @returns True when at least one fault record was processed.
    private func DrainFaultsAndRespawn() bool {
        var processed = false
        while true {
            let readSeq = SipAbi.ReadU32(FaultRingBase + 0x04UL)
            let writeSeq = SipAbi.ReadU32(FaultRingBase + 0x00UL)
            if readSeq == writeSeq {
                break
            }
            SipAbi.MemoryFence()
            let rawMask = SipAbi.ReadU32(FaultRingBase + 0x08UL)
            let capMask = if rawMask != 0U {
                uint64(rawMask)
            } else {
                15UL
            }
            let faultSlot = FaultRingBase + 0x40UL + ((uint64(readSeq) & capMask) * 48UL)
            let faultingTag = SipAbi.ReadU64(faultSlot + 0x00UL)
            let faultKind = uint64(SipAbi.ReadU32(faultSlot + 0x08UL))
            let faultRip = SipAbi.ReadU64(faultSlot + 0x10UL)
            let faultAddr = SipAbi.ReadU64(faultSlot + 0x18UL)
            SipAbi.MemoryFence()
            SipAbi.WriteU32(FaultRingBase + 0x04UL, readSeq + 1U)
            processed = true

            if faultingTag == _nvmeLaunchTag {
                _nvmeHealthy = 0U
                TeardownNvmeResources()
                _nvmeRestartCount = _nvmeRestartCount + 1U
                let _ = StartNvmeService()
            } else if faultingTag == _fsLaunchTag && _fsImgVmo != 0UL {
                _fsHealthy = 0U
                TeardownFsResources()
                _fsRestartCount = _fsRestartCount + 1U
                let _ = StartFsService(_fsImgVmo, _fsImgBytes)
            } else if faultingTag == GraphicsServiceHost.GpuLaunchTag {
                if GraphicsServiceHost.GpuRestartCount >= 1U {
                    RootSystemConsole.BeginEvent("boot", "gpu_fault", "info")
                    RootSystemConsole.FieldHex("tag", faultingTag)
                    RootSystemConsole.FieldDec("kind", faultKind)
                    RootSystemConsole.FieldHex("rip", faultRip)
                    RootSystemConsole.FieldHex("addr", faultAddr)
                    RootSystemConsole.EndEvent()
                }
                let _ = GraphicsServiceHost.RespawnGpuDriver()
            } else if faultingTag == GraphicsServiceHost.CompLaunchTag {
                let _ = GraphicsServiceHost.ControlCompService(3UL)
            } else if faultingTag == IoServiceHost.UsbLaunchTag {
                let _ = IoServiceHost.RespawnUsbDriver()
            } else if faultingTag == IoServiceHost.NetLaunchTag {
                let _ = IoServiceHost.RespawnNetDriver()
            } else if faultingTag == AhciServiceHost.AhciLaunchTag && AhciServiceHost.AhciDiskReady != 0U {
                let _ = AhciServiceHost.RespawnAhciDriver()
            } else {
                let _ = PackageServiceHost.TryHandleServiceFault(faultingTag)
            }
        }
        return processed
    }

    /// Checks whether an unread FaultRecord matching <paramref name="targetTag"/> is queued in FaultRingBase, captures its kind and address, and consumes it when at the head.
    /// @param targetTag 64-bit launch correlation tag of the child task being monitored.
    /// @param outFaultKind Receives the 32-bit kernel FaultKind code when a matching record is found.
    /// @param outFaultAddr Receives the 64-bit faulting virtual address when a matching record is found.
    /// @returns True when a pending fault record matches <paramref name="targetTag"/>.
    public func TryConsumeFaultForTag(targetTag uint64, out outFaultKind uint64, out outFaultAddr uint64) bool {
        outFaultKind = 0UL
        outFaultAddr = 0UL
        if targetTag == 0UL {
            return false
        }
        let readSeq = SipAbi.ReadU32(FaultRingBase + 0x04UL)
        let writeSeq = SipAbi.ReadU32(FaultRingBase + 0x00UL)
        if readSeq == writeSeq {
            return false
        }
        SipAbi.MemoryFence()
        let rawMask = SipAbi.ReadU32(FaultRingBase + 0x08UL)
        let capMask = if rawMask != 0U {
            uint64(rawMask)
        } else {
            15UL
        }
        var seq = readSeq
        while seq != writeSeq {
            let faultSlot = FaultRingBase + 0x40UL + ((uint64(seq) & capMask) * 48UL)
            let faultingTag = SipAbi.ReadU64(faultSlot + 0x00UL)
            if faultingTag == targetTag {
                outFaultKind = uint64(SipAbi.ReadU32(faultSlot + 0x08UL))
                outFaultAddr = SipAbi.ReadU64(faultSlot + 0x18UL)
                if seq == readSeq {
                    SipAbi.MemoryFence()
                    SipAbi.WriteU32(FaultRingBase + 0x04UL, readSeq + 1U)
                }
                return true
            }
            seq = seq + 1U
        }
        return false
    }

    /// Checks whether an unread FaultRecord matching <paramref name="targetTag"/> is queued in FaultRingBase and consumes it if at the head.
    /// @param targetTag 64-bit launch correlation tag of the child task being monitored.
    /// @returns True when a pending fault record matches <paramref name="targetTag"/>.
    public func HasPendingFaultForTag(targetTag uint64) bool {
        var ignoredKind uint64 = 0UL
        var ignoredAddr uint64 = 0UL
        return TryConsumeFaultForTag(targetTag, out ignoredKind, out ignoredAddr)
    }

    /// Drains all pending SUP.DIR requests from one client directory endpoint and brokers connections or lists services.
    /// @param dirEp Supervisor-side directory channel endpoint handle.
    /// @param dirRingVaddr Mapped 4 KB directory session ring virtual base address.
    /// @returns True when at least one request was processed.
    public func DrainDirectoryEndpoint(dirEp uint64, dirRingVaddr uint64) bool {
        var processed = false
        var opCode uint32 = 0U
        var flags uint32 = 0U
        var reqId uint64 = 0UL
        var arg0 uint64 = 0UL
        var arg1 uint64 = 0UL
        var arg2 uint64 = 0UL
        var arg3 uint64 = 0UL
        var name0 uint64 = 0UL
        var name1 uint64 = 0UL

        while SipServiceProtocol.TryPopRequest(
            dirRingVaddr,
            out opCode,
            out flags,
            out reqId,
            out arg0,
            out arg1,
            out arg2,
            out arg3,
            out name0,
            out name1
        ) {
            processed = true
            if opCode == SipServiceProtocol.DirOpConnect {
                let st = BrokerClientConnection(dirEp, arg0)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, 0UL, 0UL, 0UL, 0UL)
            } else if opCode == SipServiceProtocol.DirOpListServices {
                var count uint64 = 0UL
                let st = HandleListServices(dirEp, out count)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, count, 0UL, 0UL, 0UL)
            } else if opCode == SipServiceProtocol.DirOpServiceControl {
                let st = HandleServiceControl(arg0, arg1)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, 0UL, 0UL, 0UL, 0UL)
            } else if opCode == SipServiceProtocol.DirOpSystemControl {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let st = HandleSystemControl(dirEp, dirRingVaddr, reqId, arg0, arg1, out r0, out r1, out r2, out r3)
                if arg0 != 2UL && arg0 != 3UL {
                    let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, r0, r1, r2, r3)
                }
            } else if opCode == BpkgProtocol.DirOpPkgInstall {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let st = PackageServiceHost.HandlePkgInstall(dirEp, flags, arg0, out r0, out r1, out r2, out r3)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, r0, r1, r2, r3)
            } else if opCode == BpkgProtocol.DirOpPkgRemove {
                let st = PackageServiceHost.HandlePkgRemove(dirRingVaddr, name0, name1, flags)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, 0UL, 0UL, 0UL, 0UL)
            } else if opCode == BpkgProtocol.DirOpPkgList {
                var count uint64 = 0UL
                let st = PackageServiceHost.HandlePkgList(dirEp, arg0, out count)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, count, 0UL, 0UL, 0UL)
            } else if opCode == BpkgProtocol.DirOpPkgInfo {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                let st = PackageServiceHost.HandlePkgInfo(dirEp, dirRingVaddr, name0, name1, out r0, out r1)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, r0, r1, 0UL, 0UL)
            } else if opCode == BpkgProtocol.DirOpPkgPackLocal {
                var outLen uint64 = 0UL
                let st = PackageServiceHost.HandlePkgPackLocal(
                    dirEp,
                    dirRingVaddr,
                    arg0,
                    arg1,
                    arg2,
                    name0,
                    name1,
                    out outLen
                )
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, outLen, 0UL, 0UL, 0UL)
            } else if opCode == BpkgProtocol.DirOpPkgResolveHandler {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let st = PackageServiceHost.HandlePkgResolveHandler(
                    dirRingVaddr,
                    uint32(arg0),
                    out r0,
                    out r1,
                    out r2,
                    out r3
                )
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, r0, r1, r2, r3)
            } else if opCode == BpkgProtocol.DirOpPkgRunApp {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let st = PackageServiceHost.HandlePkgRunApp(
                    dirEp,
                    dirRingVaddr,
                    name0,
                    name1,
                    out r0,
                    out r1,
                    out r2,
                    out r3
                )
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, r0, r1, r2, r3)
            } else if opCode == SipServiceProtocol.DirOpConnectAdminBlock {
                let isPriv = dirEp != 0UL && dirEp == _privilegedShellDirEp
                let st = BrokerAdminBlockConnection(dirEp, arg0, isPriv)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, 0UL, 0UL, 0UL, 0UL)
            } else if opCode == SipServiceProtocol.DirOpGetBootImageVmo {
                let isPriv = dirEp != 0UL && dirEp == _privilegedShellDirEp
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                let st = HandleGetBootImageVmo(dirEp, arg0, isPriv, out r0, out r1, out r2)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, r0, r1, r2, 0UL)
            } else if opCode == SipServiceProtocol.DirOpConsoleSerialIo {
                let isPriv = dirEp != 0UL && dirEp == _privilegedShellDirEp
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let st = HandleConsoleSerialIo(dirRingVaddr, arg0, isPriv, out r0, out r1, out r2, out r3)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, r0, r1, r2, r3)
            } else if opCode == BpkgProtocol.DirOpAcquireGopFramebuffer {
                let isPriv = dirEp != 0UL && dirEp == _privilegedShellDirEp
                let isGpuDir = dirEp != 0UL && dirEp == GraphicsServiceHost.GpuDirSupEp
                let caps = if isPriv {
                    BpkgProtocol.CallerCapPrivileged
                } else if isGpuDir {
                    BpkgProtocol.CapPciDisplay
                } else {
                    0U
                }
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let st = PackageServiceHost.HandleAcquireGopFramebuffer(dirEp, caps, out r0, out r1, out r2, out r3)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, r0, r1, r2, r3)
            } else if opCode == BpkgProtocol.DirOpAcquirePciDevice {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let st = if dirEp != 0UL && dirEp == GraphicsServiceHost.GpuDirSupEp {
                    GraphicsServiceHost.HandleGpuAcquirePciDevice(
                        dirEp,
                        flags,
                        arg0,
                        arg1,
                        out r0,
                        out r1,
                        out r2,
                        out r3
                    )
                } else {
                    SipServiceProtocol.RpcErrDenied
                }
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, r0, r1, r2, r3)
            } else if opCode == BpkgProtocol.DirOpQueryPciDeviceBars {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let st = if dirEp != 0UL && dirEp == GraphicsServiceHost.GpuDirSupEp {
                    GraphicsServiceHost.HandleGpuQueryPciDeviceBars(dirRingVaddr, arg0, out r0, out r1, out r2, out r3)
                } else {
                    SipServiceProtocol.RpcErrDenied
                }
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, dirRingVaddr, st, reqId, r0, r1, r2, r3)
            } else {
                let _ = SipServiceProtocol.PushResponseAndSignal(
                    dirEp,
                    dirRingVaddr,
                    SipServiceProtocol.RpcErrInvalid,
                    reqId,
                    0UL,
                    0UL,
                    0UL,
                    0UL
                )
            }
        }
        return processed
    }

    /// Linearly forwards a client's newly created server endpoint and ring VMO grant to the requested registered service without retaining any handles in Supervisor.
    /// @param callerDirEp Calling client's directory endpoint handle.
    /// @param targetServiceTag 8-byte ASCII service tag (BLK.NVME or FS.ROOT).
    /// @returns RpcOk when the target service accepted the client session, or an explicit negative RPC error code.
    private func BrokerClientConnection(callerDirEp uint64, targetServiceTag uint64) int32 {
        var serverEp uint64 = 0UL
        var serverRingGrant uint64 = 0UL
        let gotEp = SipServiceProtocol.TryRecvHandleNonBlocking(callerDirEp, out serverEp)
        let gotRing = gotEp && SipServiceProtocol.TryRecvHandleNonBlocking(callerDirEp, out serverRingGrant)
        if !gotRing {
            if serverEp != 0UL {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
            }
            if serverRingGrant != 0UL {
                let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            }
            return SipServiceProtocol.RpcErrInvalid
        }

        return ForwardBrokeredClient(
            targetServiceTag,
            serverEp,
            serverRingGrant,
            uint64(BpkgProtocol.CallerCapPrivileged)
        )
    }

    /// Forwards an already-received client session endpoint and ring VMO grant to a static or dynamically loaded service.
    /// @param targetServiceTag 8-byte ASCII service tag.
    /// @param serverEp Server-side client channel endpoint handle.
    /// @param serverRingGrant Server-side 4 KB client session ring VMO grant.
    /// @param callerCapMask Supervisor-stamped caller capability mask forwarded in `CtrlOpAcceptClient` `arg0`.
    /// @returns RpcOk when accepted, or an explicit negative RPC error code.
    public func ForwardBrokeredClient(
        targetServiceTag uint64,
        serverEp uint64,
        serverRingGrant uint64,
        callerCapMask uint64
    ) int32 {
        if targetServiceTag == SipServiceProtocol.ServiceTagBlockNvme {
            if _nvmeHealthy == 0U || _nvmeCtrlEp == 0UL {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
                let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
                return SipServiceProtocol.RpcErrPeerClosed
            }
            if !SipServiceProtocol.SendHandleBlocking(_nvmeCtrlEp, serverEp) {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
                let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
                return SipServiceProtocol.RpcErrPeerClosed
            }
            if !SipServiceProtocol.SendHandleBlocking(_nvmeCtrlEp, serverRingGrant) {
                let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
                return SipServiceProtocol.RpcErrPeerClosed
            }
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let st = SipServiceProtocol.CallSessionBlocking(
                _nvmeCtrlEp,
                NvmeCtrlRingBase,
                SipServiceProtocol.CtrlOpAcceptClient,
                0U,
                AllocCtrlReqId(),
                callerCapMask,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if st == SipServiceProtocol.RpcOk {
                _nvmeSessions = _nvmeSessions + 1U
            }
            return st
        }

        if targetServiceTag == SipServiceProtocol.ServiceTagFsRoot {
            if _fsHealthy == 0U || _fsCtrlEp == 0UL {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
                let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
                return SipServiceProtocol.RpcErrPeerClosed
            }
            if !SipServiceProtocol.SendHandleBlocking(_fsCtrlEp, serverEp) {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
                let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
                return SipServiceProtocol.RpcErrPeerClosed
            }
            if !SipServiceProtocol.SendHandleBlocking(_fsCtrlEp, serverRingGrant) {
                let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
                return SipServiceProtocol.RpcErrPeerClosed
            }
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let st = SipServiceProtocol.CallSessionBlocking(
                _fsCtrlEp,
                FsCtrlRingBase,
                SipServiceProtocol.CtrlOpAcceptClient,
                0U,
                AllocCtrlReqId(),
                callerCapMask,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if st == SipServiceProtocol.RpcOk {
                _fsSessions = _fsSessions + 1U
            }
            return st
        }

        if targetServiceTag == VulkanCapsuleProtocol.ServiceTagGpuVk {
            return GraphicsServiceHost.AcceptGpuClient(serverEp, serverRingGrant, AllocCtrlReqId(), callerCapMask)
        }

        if targetServiceTag == VulkanCapsuleProtocol.ServiceTagUiComp {
            return GraphicsServiceHost.AcceptCompClient(serverEp, serverRingGrant, AllocCtrlReqId(), callerCapMask)
        }

        if targetServiceTag == InputNetworkProtocol.ServiceTagHidIn {
            return IoServiceHost.AcceptUsbClient(serverEp, serverRingGrant, AllocCtrlReqId(), callerCapMask)
        }

        if targetServiceTag == InputNetworkProtocol.ServiceTagNetIp {
            return IoServiceHost.AcceptNetClient(serverEp, serverRingGrant, AllocCtrlReqId(), callerCapMask)
        }

        if targetServiceTag == SipServiceProtocol.ServiceTagBlockUsb {
            return IoServiceHost.AcceptUsbBlockClient(serverEp, serverRingGrant, AllocCtrlReqId(), false, callerCapMask)
        }

        if targetServiceTag == SipServiceProtocol.ServiceTagBlockAhci {
            return AhciServiceHost.AcceptAhciClient(serverEp, serverRingGrant, AllocCtrlReqId(), false, callerCapMask)
        }

        return PackageServiceHost.TryAcceptDynamicClient(targetServiceTag, serverEp, serverRingGrant, callerCapMask)
    }

    /// Receives a client block session endpoint and ring VMO and forwards it with admin provisioning rights only when requested on the privileged console directory channel.
    /// @param callerDirEp Calling client's directory endpoint handle.
    /// @param targetServiceTag Target block service tag (BLK.NVME, BLK.AHCI, or BLK.USB).
    /// @param isPrivileged True only when the request arrived on the trusted Supervisor console/shell directory channel.
    /// @returns RpcOk when accepted, RpcErrDenied for unprivileged callers, or an explicit negative RPC error code.
    private func BrokerAdminBlockConnection(callerDirEp uint64, targetServiceTag uint64, isPrivileged bool) int32 {
        var serverEp uint64 = 0UL
        var serverRingGrant uint64 = 0UL
        let gotEp = SipServiceProtocol.TryRecvHandleNonBlocking(callerDirEp, out serverEp)
        let gotRing = gotEp && SipServiceProtocol.TryRecvHandleNonBlocking(callerDirEp, out serverRingGrant)
        if !gotRing {
            if serverEp != 0UL {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
            }
            if serverRingGrant != 0UL {
                let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            }
            return SipServiceProtocol.RpcErrInvalid
        }
        if !isPrivileged {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        if targetServiceTag == SipServiceProtocol.ServiceTagBlockNvme {
            if _nvmeHealthy == 0U || _nvmeCtrlEp == 0UL {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
                let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
                return SipServiceProtocol.RpcErrPeerClosed
            }
            if !SipServiceProtocol.SendHandleBlocking(_nvmeCtrlEp, serverEp) {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
                let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
                return SipServiceProtocol.RpcErrPeerClosed
            }
            if !SipServiceProtocol.SendHandleBlocking(_nvmeCtrlEp, serverRingGrant) {
                let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
                return SipServiceProtocol.RpcErrPeerClosed
            }
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let st = SipServiceProtocol.CallSessionBlocking(
                _nvmeCtrlEp,
                NvmeCtrlRingBase,
                SipServiceProtocol.CtrlOpAcceptClient,
                SipServiceProtocol.CtrlFlagAdminProvision,
                AllocCtrlReqId(),
                uint64(BpkgProtocol.CallerCapPrivileged),
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if st == SipServiceProtocol.RpcOk {
                _nvmeSessions = _nvmeSessions + 1U
            }
            return st
        }

        if targetServiceTag == SipServiceProtocol.ServiceTagBlockAhci {
            return AhciServiceHost.AcceptAhciClient(
                serverEp,
                serverRingGrant,
                AllocCtrlReqId(),
                true,
                uint64(BpkgProtocol.CallerCapPrivileged)
            )
        }

        if targetServiceTag == SipServiceProtocol.ServiceTagBlockUsb {
            return IoServiceHost.AcceptUsbBlockClient(
                serverEp,
                serverRingGrant,
                AllocCtrlReqId(),
                true,
                uint64(BpkgProtocol.CallerCapPrivileged)
            )
        }

        let _ = SipAbi.CapRevoke(serverEp, 0UL)
        let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
        return SipServiceProtocol.RpcErrNotFound
    }

    /// Grants an attenuated read-only VMO for the staged kernel EFI binary (imageTag=0) or one staged boot SIP image to the privileged console/shell.
    /// @param callerDirEp Calling client's directory endpoint handle.
    /// @param imageTag 0 for the running kernel EFI binary, or an 8-byte ASCII BasaltBootImageEntry tag.
    /// @param isPrivileged True only when requested on the trusted Supervisor console/shell directory channel.
    /// @param outByteLen Receives the exact byte length of the staged PE32+ image.
    /// @param outBootFlags Receives the BasaltBootInfo BootFlags byte (SecureBoot, SetupMode, ActiveSlot, NvramBoot).
    /// @param outArchKind Receives the BasaltBootInfo ArchKind byte (1=x64, 2=arm64).
    /// @returns RpcOk when the attenuated RO VMO grant was sent over <paramref name="callerDirEp"/>.
    private func HandleGetBootImageVmo(
        callerDirEp uint64,
        imageTag uint64,
        isPrivileged bool,
        out outByteLen uint64,
        out outBootFlags uint64,
        out outArchKind uint64
    ) int32 {
        outByteLen = 0UL
        outBootFlags = 0UL
        outArchKind = 0UL
        if !isPrivileged || _bootInfoVaddr == 0UL {
            return SipServiceProtocol.RpcErrDenied
        }
        outBootFlags = uint64(SipAbi.ReadU8(_bootInfoVaddr + 0x1FUL))
        outArchKind = 1UL

        var srcVmo uint64 = 0UL
        var imgBytes uint64 = 0UL
        if imageTag == 0UL {
            srcVmo = SipAbi.ReadU64(_bootInfoVaddr + 0x78UL)
            imgBytes = uint64(SipAbi.ReadU32(_bootInfoVaddr + 0x3CUL))
        } else {
            let _ = SupervisorProgram.FindBootImage(_bootInfoVaddr, imageTag, out srcVmo, out imgBytes)
        }
        if srcVmo == 0UL || imgBytes == 0UL {
            return SipServiceProtocol.RpcErrNotFound
        }

        var hdrMapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, srcVmo, DirListScratchBase, 0UL, 4096UL, SipAbi.ProtRead, out hdrMapped) == 0L {
            let peOff = uint64(SipAbi.ReadU32(DirListScratchBase + 0x3CUL))
            if peOff >= 0x40UL && peOff + 6UL <= 4096UL {
                let machine = SipAbi.ReadU16(DirListScratchBase + peOff + 4UL)
                if machine == 0xAA64U {
                    outArchKind = 2UL
                }
            }
            let _ = SipAbi.VmoUnmap(0UL, srcVmo, DirListScratchBase, 0UL, 4096UL)
        }

        var roGrant uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(srcVmo, roRights, out roGrant) != 0L {
            return SipServiceProtocol.RpcErrDenied
        }
        if !SipServiceProtocol.SendHandleBlocking(callerDirEp, roGrant) {
            let _ = SipAbi.CapRevoke(roGrant, 1UL)
            return SipServiceProtocol.RpcErrIo
        }
        outByteLen = imgBytes
        return SipServiceProtocol.RpcOk
    }

    /// Services a privileged console UART serial TX/RX exchange through Ring 0 (`cmd == 7`), strictly denying unprivileged directory channels.
    /// @param dirRingVaddr Calling console directory session ring virtual base address holding optional TX bytes at `RingPathOffset`.
    /// @param txLen Number of optional TX bytes to transmit before polling RX (clamped to 256).
    /// @param isPrivileged True only when requested on the trusted Supervisor console/shell directory channel.
    /// @param outRxCount Receives count of received UART bytes (`0..24`).
    /// @param outW0 Receives RX bytes `0..7` packed little-endian.
    /// @param outW1 Receives RX bytes `8..15` packed little-endian.
    /// @param outW2 Receives RX bytes `16..23` packed little-endian.
    /// @returns RpcOk when processed, or RpcErrDenied for unprivileged callers.
    private func HandleConsoleSerialIo(
        dirRingVaddr uint64,
        txLen uint64,
        isPrivileged bool,
        out outRxCount uint64,
        out outW0 uint64,
        out outW1 uint64,
        out outW2 uint64
    ) int32 {
        outRxCount = 0UL
        outW0 = 0UL
        outW1 = 0UL
        outW2 = 0UL
        if !isPrivileged {
            return SipServiceProtocol.RpcErrDenied
        }
        if _sysResultVaddr == 0UL || _sysServiceEp == 0UL {
            return SipServiceProtocol.RpcOk
        }

        var sendLen = txLen
        if sendLen > 256UL {
            sendLen = 256UL
        }
        var i uint64 = 0UL
        while i < sendLen {
            let b = SipAbi.ReadU8(dirRingVaddr + SipServiceProtocol.RingPathOffset + i)
            SipAbi.WriteU8(_sysResultVaddr + 0x400UL + i, b)
            i = i + 1UL
        }
        SipAbi.WriteU64(_sysResultVaddr + 0x178UL, sendLen)
        SipAbi.MemoryFence()
        SipAbi.WriteU64(_sysResultVaddr + 0x180UL, 7UL)
        SipAbi.MemoryFence()

        while SipAbi.ReadU64(_sysResultVaddr + 0x180UL) != 0UL {
            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, _sysServiceEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            SipAbi.MemoryFence()
        }

        var rxCount = SipAbi.ReadU64(_sysResultVaddr + 0x178UL)
        if rxCount > 24UL {
            rxCount = 24UL
        }
        outRxCount = rxCount
        var r uint64 = 0UL
        while r < rxCount {
            let v = uint64(SipAbi.ReadU8(_sysResultVaddr + 0x400UL + r))
            if r < 8UL {
                outW0 = outW0 | (v << int32(r * 8UL))
            } else if r < 16UL {
                outW1 = outW1 | (v << int32((r - 8UL) * 8UL))
            } else {
                outW2 = outW2 | (v << int32((r - 16UL) * 8UL))
            }
            r = r + 1UL
        }
        return SipServiceProtocol.RpcOk
    }

    /// Writes 32-byte registered service descriptors for BLK.NVME, FS.ROOT, GPU.VK, UI.COMP, SUP.DIR, HID.IN, and NET.IP into a caller-transferred output VMO grant.
    /// @param callerDirEp Calling client's directory endpoint handle.
    /// @param outCount Receives the number of 32-byte service records written.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    private func HandleListServices(callerDirEp uint64, out outCount uint64) int32 {
        outCount = 0UL
        var outVmoGrant uint64 = 0UL
        if !SipServiceProtocol.TryRecvHandleNonBlocking(callerDirEp, out outVmoGrant) {
            return SipServiceProtocol.RpcErrInvalid
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, outVmoGrant, DirListScratchBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        SipAbi.MemZero(DirListScratchBase, 512UL)
        SipAbi.WriteU64(DirListScratchBase + 0x00UL, SipServiceProtocol.ServiceTagBlockNvme)
        SipAbi.WriteU64(DirListScratchBase + 0x08UL, _nvmeLaunchTag)
        SipAbi.WriteU32(DirListScratchBase + 0x10UL, _nvmeRestartCount)
        SipAbi.WriteU32(DirListScratchBase + 0x14UL, _nvmeSessions)
        SipAbi.WriteU32(DirListScratchBase + 0x18UL, _nvmeHealthy)

        SipAbi.WriteU64(DirListScratchBase + 0x20UL, SipServiceProtocol.ServiceTagFsRoot)
        SipAbi.WriteU64(DirListScratchBase + 0x28UL, _fsLaunchTag)
        SipAbi.WriteU32(DirListScratchBase + 0x30UL, _fsRestartCount)
        SipAbi.WriteU32(DirListScratchBase + 0x34UL, _fsSessions)
        SipAbi.WriteU32(DirListScratchBase + 0x38UL, _fsHealthy)

        SipAbi.WriteU64(DirListScratchBase + 0x40UL, VulkanCapsuleProtocol.ServiceTagGpuVk)
        SipAbi.WriteU64(DirListScratchBase + 0x48UL, GraphicsServiceHost.GpuLaunchTag)
        SipAbi.WriteU32(DirListScratchBase + 0x50UL, GraphicsServiceHost.GpuRestartCount)
        SipAbi.WriteU32(DirListScratchBase + 0x54UL, GraphicsServiceHost.GpuSessions)
        SipAbi.WriteU32(DirListScratchBase + 0x58UL, GraphicsServiceHost.GpuHealthy)

        SipAbi.WriteU64(DirListScratchBase + 0x60UL, VulkanCapsuleProtocol.ServiceTagUiComp)
        SipAbi.WriteU64(DirListScratchBase + 0x68UL, GraphicsServiceHost.CompLaunchTag)
        SipAbi.WriteU32(DirListScratchBase + 0x70UL, GraphicsServiceHost.CompRestartCount)
        SipAbi.WriteU32(DirListScratchBase + 0x74UL, GraphicsServiceHost.CompSessions)
        SipAbi.WriteU32(DirListScratchBase + 0x78UL, GraphicsServiceHost.CompHealthy)

        SipAbi.WriteU64(DirListScratchBase + 0x80UL, SipServiceProtocol.ServiceTagSupDir)
        SipAbi.WriteU64(DirListScratchBase + 0x88UL, 0x3B000001UL)
        SipAbi.WriteU32(DirListScratchBase + 0x90UL, 0U)
        SipAbi.WriteU32(DirListScratchBase + 0x94UL, 3U)
        SipAbi.WriteU32(DirListScratchBase + 0x98UL, 1U)

        SipAbi.WriteU64(DirListScratchBase + 0xA0UL, InputNetworkProtocol.ServiceTagHidIn)
        SipAbi.WriteU64(DirListScratchBase + 0xA8UL, IoServiceHost.UsbLaunchTag)
        SipAbi.WriteU32(DirListScratchBase + 0xB0UL, IoServiceHost.UsbRestartCount)
        SipAbi.WriteU32(DirListScratchBase + 0xB4UL, IoServiceHost.UsbSessions)
        SipAbi.WriteU32(DirListScratchBase + 0xB8UL, IoServiceHost.UsbHealthy)

        var svcCount uint64 = 6UL
        if IoServiceHost.NetPresent != 0U {
            let off = svcCount * 0x20UL
            SipAbi.WriteU64(DirListScratchBase + off + 0x00UL, InputNetworkProtocol.ServiceTagNetIp)
            SipAbi.WriteU64(DirListScratchBase + off + 0x08UL, IoServiceHost.NetLaunchTag)
            SipAbi.WriteU32(DirListScratchBase + off + 0x10UL, IoServiceHost.NetRestartCount)
            SipAbi.WriteU32(DirListScratchBase + off + 0x14UL, IoServiceHost.NetSessions)
            SipAbi.WriteU32(DirListScratchBase + off + 0x18UL, IoServiceHost.NetHealthy)
            svcCount = svcCount + 1UL
        }
        if IoServiceHost.UsbMassStorageReady != 0U {
            let off = svcCount * 0x20UL
            SipAbi.WriteU64(DirListScratchBase + off + 0x00UL, SipServiceProtocol.ServiceTagBlockUsb)
            SipAbi.WriteU64(DirListScratchBase + off + 0x08UL, IoServiceHost.UsbLaunchTag)
            SipAbi.WriteU32(DirListScratchBase + off + 0x10UL, IoServiceHost.UsbRestartCount)
            SipAbi.WriteU32(DirListScratchBase + off + 0x14UL, IoServiceHost.UsbBlockSessions)
            SipAbi.WriteU32(DirListScratchBase + off + 0x18UL, IoServiceHost.UsbHealthy)
            svcCount = svcCount + 1UL
        }
        if AhciServiceHost.AhciHealthy != 0U || AhciServiceHost.AhciDiskReady != 0U {
            let off = svcCount * 0x20UL
            SipAbi.WriteU64(DirListScratchBase + off + 0x00UL, SipServiceProtocol.ServiceTagBlockAhci)
            SipAbi.WriteU64(DirListScratchBase + off + 0x08UL, AhciServiceHost.AhciLaunchTag)
            SipAbi.WriteU32(DirListScratchBase + off + 0x10UL, AhciServiceHost.AhciRestartCount)
            SipAbi.WriteU32(DirListScratchBase + off + 0x14UL, AhciServiceHost.AhciSessions)
            SipAbi.WriteU32(DirListScratchBase + off + 0x18UL, AhciServiceHost.AhciHealthy)
            svcCount = svcCount + 1UL
        }
        svcCount = PackageServiceHost.AppendServiceDescriptors(DirListScratchBase, svcCount)
        SipAbi.MemoryFence()

        let _ = SipAbi.VmoUnmap(0UL, outVmoGrant, DirListScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
        outCount = svcCount
        return SipServiceProtocol.RpcOk
    }

    /// Executes an interactive service lifecycle command (1=start, 2=stop, 3=restart) against a supervised Ring-3 service.
    /// @param serviceTag 8-byte ASCII service tag.
    /// @param action Lifecycle verb selector (1=start, 2=stop, 3=restart).
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    private func HandleServiceControl(serviceTag uint64, action uint64) int32 {
        if serviceTag == SipServiceProtocol.ServiceTagBlockNvme {
            if action == 1UL {
                if _nvmeHealthy != 0U {
                    return SipServiceProtocol.RpcOk
                }
                return if StartNvmeService() {
                    SipServiceProtocol.RpcOk
                } else {
                    SipServiceProtocol.RpcErrIo
                }
            }
            if action == 2UL || action == 3UL {
                if _nvmeTask != 0UL {
                    if _nvmeHealthy != 0U && _nvmeCtrlEp != 0UL {
                        var r0 uint64 = 0UL
                        var r1 uint64 = 0UL
                        var r2 uint64 = 0UL
                        var r3 uint64 = 0UL
                        let _ = SipServiceProtocol.CallSessionBlocking(
                            _nvmeCtrlEp,
                            NvmeCtrlRingBase,
                            SipServiceProtocol.CtrlOpShutdown,
                            0U,
                            AllocCtrlReqId(),
                            0UL,
                            0UL,
                            0UL,
                            0UL,
                            0UL,
                            0UL,
                            out r0,
                            out r1,
                            out r2,
                            out r3
                        )
                        if _nvmeThread != 0UL {
                            var waitIdx uint64 = 0UL
                            let _ = SipAbi.WaitSetWait(
                                0UL,
                                _nvmeThread,
                                1UL,
                                SipAbi.WaitAny,
                                SipAbi.NoDeadline,
                                out waitIdx
                            )
                        }
                    }
                    TeardownNvmeResources()
                }
                if action == 2UL {
                    return SipServiceProtocol.RpcOk
                }
                _nvmeRestartCount = _nvmeRestartCount + 1U
                return if StartNvmeService() {
                    SipServiceProtocol.RpcOk
                } else {
                    SipServiceProtocol.RpcErrIo
                }
            }
            return SipServiceProtocol.RpcErrInvalid
        }

        if serviceTag == SipServiceProtocol.ServiceTagFsRoot {
            if _fsImgVmo == 0UL {
                return SipServiceProtocol.RpcErrNotFound
            }
            if action == 1UL {
                if _fsHealthy != 0U {
                    return SipServiceProtocol.RpcOk
                }
                return if StartFsService(_fsImgVmo, _fsImgBytes) {
                    SipServiceProtocol.RpcOk
                } else {
                    SipServiceProtocol.RpcErrIo
                }
            }
            if action == 2UL || action == 3UL {
                if _fsTask != 0UL {
                    if _fsHealthy != 0U && _fsCtrlEp != 0UL {
                        var r0 uint64 = 0UL
                        var r1 uint64 = 0UL
                        var r2 uint64 = 0UL
                        var r3 uint64 = 0UL
                        let _ = SipServiceProtocol.CallSessionBlocking(
                            _fsCtrlEp,
                            FsCtrlRingBase,
                            SipServiceProtocol.CtrlOpShutdown,
                            0U,
                            AllocCtrlReqId(),
                            0UL,
                            0UL,
                            0UL,
                            0UL,
                            0UL,
                            0UL,
                            out r0,
                            out r1,
                            out r2,
                            out r3
                        )
                        if _fsThread != 0UL {
                            var waitIdx uint64 = 0UL
                            let _ = SipAbi.WaitSetWait(
                                0UL,
                                _fsThread,
                                1UL,
                                SipAbi.WaitAny,
                                SipAbi.NoDeadline,
                                out waitIdx
                            )
                        }
                    }
                    TeardownFsResources()
                }
                if action == 2UL {
                    return SipServiceProtocol.RpcOk
                }
                _fsRestartCount = _fsRestartCount + 1U
                return if StartFsService(_fsImgVmo, _fsImgBytes) {
                    SipServiceProtocol.RpcOk
                } else {
                    SipServiceProtocol.RpcErrIo
                }
            }
            return SipServiceProtocol.RpcErrInvalid
        }

        if serviceTag == VulkanCapsuleProtocol.ServiceTagGpuVk {
            return GraphicsServiceHost.ControlGpuService(action)
        }
        if serviceTag == VulkanCapsuleProtocol.ServiceTagUiComp {
            return GraphicsServiceHost.ControlCompService(action)
        }
        if serviceTag == InputNetworkProtocol.ServiceTagHidIn || serviceTag == SipServiceProtocol.ServiceTagBlockUsb {
            return IoServiceHost.ControlUsbService(action)
        }
        if serviceTag == InputNetworkProtocol.ServiceTagNetIp {
            return IoServiceHost.ControlNetService(action)
        }
        if serviceTag == SipServiceProtocol.ServiceTagBlockAhci {
            return AhciServiceHost.ControlAhciService(action)
        }
        return PackageServiceHost.ControlDynamicService(serviceTag, action)
    }

    /// Executes an authenticated Ring-0 system control command (1=live audit, 2=reboot, 3=halt) through the persistent root supervisor result VMO.
    /// @param callerDirEp Calling client's directory endpoint handle.
    /// @param dirRingVaddr Calling client's directory ring virtual base address.
    /// @param reqId RPC request correlation identifier.
    /// @param cmd Command selector (1=audit, 2=reboot, 3=halt).
    /// @param writeVmoFlag Non-zero to copy all 8 AuditReport qwords into a caller-transferred output VMO grant.
    /// @param outR0 Receives TotalFrames for audit.
    /// @param outR1 Receives FreeReported for audit.
    /// @param outR2 Receives packed VmoFrames (low 32) and IommuFrames (high 32).
    /// @param outR3 Receives packed FrameAccountingDelta (low 32) and PassedFlags (high 32).
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    private func HandleSystemControl(
        callerDirEp uint64,
        dirRingVaddr uint64,
        reqId uint64,
        cmd uint64,
        writeVmoFlag uint64,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL
        if _sysResultVaddr == 0UL {
            return SipServiceProtocol.RpcErrInvalid
        }

        if cmd == 1UL {
            var outVmoGrant uint64 = 0UL
            if writeVmoFlag != 0UL && !SipServiceProtocol.TryRecvHandleNonBlocking(callerDirEp, out outVmoGrant) {
                return SipServiceProtocol.RpcErrInvalid
            }
            if _sysServiceEp != 0UL {
                SipAbi.WriteU64(_sysResultVaddr + 0x180UL, 1UL)
                SipAbi.MemoryFence()
                while SipAbi.ReadU64(_sysResultVaddr + 0x180UL) != 0UL {
                    var wIdx uint64 = 0UL
                    let _ = SipAbi.WaitSetWait(0UL, _sysServiceEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                    SipAbi.MemoryFence()
                }
            }
            SipAbi.MemoryFence()
            let totalFrames = SipAbi.ReadU64(_sysResultVaddr + 0x188UL)
            let freeReported = SipAbi.ReadU64(_sysResultVaddr + 0x190UL)
            let freeWalked = SipAbi.ReadU64(_sysResultVaddr + 0x198UL)
            let kernelFrames = SipAbi.ReadU64(_sysResultVaddr + 0x1A0UL)
            let vmoFrames = SipAbi.ReadU64(_sysResultVaddr + 0x1A8UL)
            let iommuFrames = SipAbi.ReadU64(_sysResultVaddr + 0x1B0UL)
            let delta = SipAbi.ReadU64(_sysResultVaddr + 0x1B8UL)
            let passedFlags = SipAbi.ReadU64(_sysResultVaddr + 0x1C0UL)

            if outVmoGrant != 0UL {
                var mapped uint64 = 0UL
                if SipAbi.VmoMap(
                    0UL,
                    outVmoGrant,
                    DirListScratchBase,
                    0UL,
                    4096UL,
                    SipAbi.ProtReadWrite,
                    out mapped
                ) == 0L {
                    SipAbi.WriteU64(DirListScratchBase + 0x00UL, totalFrames)
                    SipAbi.WriteU64(DirListScratchBase + 0x08UL, freeReported)
                    SipAbi.WriteU64(DirListScratchBase + 0x10UL, freeWalked)
                    SipAbi.WriteU64(DirListScratchBase + 0x18UL, kernelFrames)
                    SipAbi.WriteU64(DirListScratchBase + 0x20UL, vmoFrames)
                    SipAbi.WriteU64(DirListScratchBase + 0x28UL, iommuFrames)
                    SipAbi.WriteU64(DirListScratchBase + 0x30UL, delta)
                    SipAbi.WriteU64(DirListScratchBase + 0x38UL, passedFlags)
                    SipAbi.MemoryFence()
                    let _ = SipAbi.VmoUnmap(0UL, outVmoGrant, DirListScratchBase, 0UL, 4096UL)
                }
                let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            }

            outR0 = totalFrames
            outR1 = freeReported
            outR2 = (vmoFrames & 0xFFFFFFFFUL) | (iommuFrames << 32)
            outR3 = (delta & 0xFFFFFFFFUL) | (passedFlags << 32)
            return SipServiceProtocol.RpcOk
        }

        if cmd == 2UL || cmd == 3UL {
            let _ = SipServiceProtocol.PushResponseAndSignal(
                callerDirEp,
                dirRingVaddr,
                SipServiceProtocol.RpcOk,
                reqId,
                0UL,
                0UL,
                0UL,
                0UL
            )
            if _sysServiceEp != 0UL {
                SipAbi.WriteU64(_sysResultVaddr + 0x178UL, 0UL)
                SipAbi.WriteU64(_sysResultVaddr + 0x180UL, cmd)
                SipAbi.MemoryFence()
                while true {
                    var wIdx uint64 = 0UL
                    let _ = SipAbi.WaitSetWait(0UL, _sysServiceEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                }
            }
            return SipServiceProtocol.RpcOk
        }

        if cmd == 5UL {
            var outVmoGrant uint64 = 0UL
            if writeVmoFlag != 0UL && !SipServiceProtocol.TryRecvHandleNonBlocking(callerDirEp, out outVmoGrant) {
                return SipServiceProtocol.RpcErrInvalid
            }
            var written uint64 = 0UL
            if _sysServiceEp != 0UL {
                SipAbi.WriteU64(_sysResultVaddr + 0x178UL, outVmoGrant)
                SipAbi.MemoryFence()
                SipAbi.WriteU64(_sysResultVaddr + 0x180UL, 5UL)
                SipAbi.MemoryFence()
                while SipAbi.ReadU64(_sysResultVaddr + 0x180UL) != 0UL {
                    var wIdx uint64 = 0UL
                    let _ = SipAbi.WaitSetWait(0UL, _sysServiceEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                    SipAbi.MemoryFence()
                }
                SipAbi.MemoryFence()
                written = SipAbi.ReadU64(_sysResultVaddr + 0x178UL)
            }
            if outVmoGrant != 0UL {
                let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            }
            outR0 = written
            outR1 = GetHardwareCompatMask()
            outR2 = if _bootInfoVaddr != 0UL {
                uint64(SipAbi.ReadU32(_bootInfoVaddr + 0x28UL))
            } else {
                0UL
            }
            outR3 = if _bootInfoVaddr != 0UL {
                uint64(SipAbi.ReadU8(_bootInfoVaddr + 0x1FUL))
            } else {
                0UL
            }
            return SipServiceProtocol.RpcOk
        }

        if cmd == 8UL {
            outR0 = UtcWallClock.NowUnixSeconds()
            outR1 = uint64(HardwareCsprng.EntropyFlags) | (uint64(UtcWallClock.SourceFlags) << 32)
            outR2 = UtcWallClock.BootUtcSeconds
            outR3 = _tscHz
            return SipServiceProtocol.RpcOk
        }

        if cmd == 9UL {
            if callerDirEp == 0UL || callerDirEp != _privilegedShellDirEp {
                return SipServiceProtocol.RpcErrDenied
            }
            if writeVmoFlag == 0UL {
                return SipServiceProtocol.RpcErrInvalid
            }
            UtcWallClock.UpdateFromSntp(writeVmoFlag, SipAbi.ReadTsc())
            outR0 = UtcWallClock.NowUnixSeconds()
            outR1 = uint64(UtcWallClock.SourceFlags)
            return SipServiceProtocol.RpcOk
        }

        return SipServiceProtocol.RpcErrInvalid
    }

    /// Initializes Supervisor's CSPRNG and monotonic UTC clock from the BasaltBootPlatformExt trailer.
    /// @param bootInfoVaddr Mapped readable virtual base address of BasaltBootInfo v1.
    private func InitializePlatformEntropyAndClock(bootInfoVaddr uint64) void {
        let rawTsc = SipAbi.ReadU64(bootInfoVaddr + 0x10UL)
        _tscHz = if rawTsc >= 1000000UL {
            rawTsc
        } else {
            2000000000UL
        }
        _platformExtVaddr = HardwareCsprng.FindPlatformExt(bootInfoVaddr)
        let _ = HardwareCsprng.SeedFromPlatformExt(_platformExtVaddr)
        UtcWallClock.InitializeFromPlatformExt(_platformExtVaddr, _tscHz)
    }

    /// Returns a bitmask of live hardware subsystem probes (bit 0=NVMe, 1=AHCI, 2=xHCI, 3=NET, 4=GOP, 5=SecBoot, 6=ReadOnlyCompat).
    /// @returns Packed hardware compatibility status bitmask.
    public func GetHardwareCompatMask() uint64 {
        var mask uint64 = 0UL
        if _nvmeHealthy != 0U && _nvmeRamDiskActive == 0U {
            mask = mask | 1UL
        }
        if AhciServiceHost.AhciHealthy != 0U {
            mask = mask | 2UL
        }
        if IoServiceHost.UsbHealthy != 0U {
            mask = mask | 4UL
        }
        if IoServiceHost.NetHealthy != 0U {
            mask = mask | 8UL
        }
        if _bootInfoVaddr != 0UL && SipAbi.ReadU64(_bootInfoVaddr + 0x50UL) != 0UL {
            mask = mask | 16UL
        }
        if _bootInfoVaddr != 0UL && ((SipAbi.ReadU8(_bootInfoVaddr + 0x1FUL) >> 1) & 1U) != 0U {
            mask = mask | 32UL
        }
        if _hwCompatReadOnly != 0U {
            mask = mask | 64UL
        }
        return mask
    }

    /// Revokes the active NVMe DeviceCap lease and closes all NVME.EXE task, thread, channel, and tracked section VMO handles.
    private func TeardownNvmeResources() void {
        _nvmeHealthy = 0U
        if _nvmeRootDevCap != 0UL && _nvmeRamDiskActive == 0U {
            let _ = SipAbi.CapRevoke(_nvmeRootDevCap, 0UL)
        }
        if _nvmeThread != 0UL {
            let _ = SipAbi.CapRevoke(_nvmeThread, 0UL)
            _nvmeThread = 0UL
        }
        if _nvmeTask != 0UL {
            let _ = SipAbi.CapRevoke(_nvmeTask, 0UL)
            _nvmeTask = 0UL
        }
        if _nvmeCtrlEp != 0UL {
            let _ = SipAbi.CapRevoke(_nvmeCtrlEp, 0UL)
            _nvmeCtrlEp = 0UL
        }
        if _nvmeBootRingVmo != 0UL {
            let _ = SipAbi.CapRevoke(_nvmeBootRingVmo, 1UL)
            _nvmeBootRingVmo = 0UL
        }
        if _nvmeCtrlRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _nvmeCtrlRingVmo, NvmeCtrlRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_nvmeCtrlRingVmo, 1UL)
            _nvmeCtrlRingVmo = 0UL
        }
        if _nvmeTrackedCount > 0UL {
            Ring3PeChildLauncher.CleanupTrackedVmos(TrackedHandlesBase + 0x000UL, _nvmeTrackedCount)
            _nvmeTrackedCount = 0UL
        }
    }

    /// Closes all FS.EXE task, thread, control/directory channel, and tracked section VMO handles.
    private func TeardownFsResources() void {
        _fsHealthy = 0U
        if _fsThread != 0UL {
            let _ = SipAbi.CapRevoke(_fsThread, 0UL)
            _fsThread = 0UL
        }
        if _fsTask != 0UL {
            let _ = SipAbi.CapRevoke(_fsTask, 0UL)
            _fsTask = 0UL
        }
        if _fsCtrlEp != 0UL {
            let _ = SipAbi.CapRevoke(_fsCtrlEp, 0UL)
            _fsCtrlEp = 0UL
        }
        if _fsBootRingVmo != 0UL {
            let _ = SipAbi.CapRevoke(_fsBootRingVmo, 1UL)
            _fsBootRingVmo = 0UL
        }
        if _fsCtrlRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _fsCtrlRingVmo, FsCtrlRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_fsCtrlRingVmo, 1UL)
            _fsCtrlRingVmo = 0UL
        }
        if _fsDirSupEp != 0UL {
            let _ = SipAbi.CapRevoke(_fsDirSupEp, 0UL)
            _fsDirSupEp = 0UL
        }
        if _fsDirRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _fsDirRingVmo, FsDirRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_fsDirRingVmo, 1UL)
            _fsDirRingVmo = 0UL
        }
        if _fsTrackedCount > 0UL {
            Ring3PeChildLauncher.CleanupTrackedVmos(TrackedHandlesBase + 0x100UL, _fsTrackedCount)
            _fsTrackedCount = 0UL
        }
    }

    /// Reaps SHELL.EXE task, thread, channel, result VMO, and tracked PE section VMOs cleanly.
    /// @param shellTask Shell task capability handle, or 0.
    /// @param shellThread Shell thread capability handle, or 0.
    /// @param shellBootEp Shell bootstrap channel endpoint, or 0.
    /// @param shellBootRingVmo Shell bootstrap ring VMO, or 0.
    /// @param shellTracked Count of tracked PE section VMOs at TrackedHandlesBase + 0x200.
    /// @param supDirEp Supervisor-side directory endpoint for Shell, or 0.
    /// @param childDirEp Unsent child-side directory endpoint for Shell, or 0.
    /// @param dirRingVmo Directory ring VMO for Shell, or 0.
    /// @param resVmo Shell result VMO, or 0.
    private func CleanupShellResources(
        shellTask uint64,
        shellThread uint64,
        shellBootEp uint64,
        shellBootRingVmo uint64,
        shellTracked uint64,
        supDirEp uint64,
        childDirEp uint64,
        dirRingVmo uint64,
        resVmo uint64
    ) void {
        if shellThread != 0UL {
            let _ = SipAbi.CapRevoke(shellThread, 0UL)
        }
        if shellTask != 0UL {
            let _ = SipAbi.CapRevoke(shellTask, 0UL)
        }
        if shellBootEp != 0UL {
            let _ = SipAbi.CapRevoke(shellBootEp, 0UL)
        }
        if shellBootRingVmo != 0UL {
            let _ = SipAbi.CapRevoke(shellBootRingVmo, 1UL)
        }
        if shellTracked > 0UL {
            Ring3PeChildLauncher.CleanupTrackedVmos(TrackedHandlesBase + 0x200UL, shellTracked)
        }
        if supDirEp != 0UL {
            let _ = SipAbi.CapRevoke(supDirEp, 0UL)
        }
        if childDirEp != 0UL {
            let _ = SipAbi.CapRevoke(childDirEp, 0UL)
        }
        if dirRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, dirRingVmo, ShellDirRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(dirRingVmo, 1UL)
        }
        if resVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, resVmo, ShellResultBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(resVmo, 1UL)
        }
    }

    /// Allocates the next monotonic control-RPC correlation identifier.
    /// @returns Non-zero 64-bit request identifier.
    public func AllocCtrlReqId() uint64 {
        let id = _nextCtrlReqId
        _nextCtrlReqId = _nextCtrlReqId + 1UL
        return id
    }

    /// Returns the mapped virtual base address of BasaltBootInfo v1 retained by Supervisor.
    /// @returns Mapped BasaltBootInfo virtual base address, or 0 if uninitialized.
    public func GetBootInfoVaddr() uint64 -> _bootInfoVaddr

    /// Returns true when a PCIe device in BasaltBootInfo is owned or reserved by Base OS or platform drivers and cannot be leased to packages.
    /// @param rootCap Root DeviceCap handle from BasaltBootInfo.
    /// @param cls24 24-bit PCI Class/SubClass/ProgIf value (`classRev >> 8`).
    /// @returns True when the device is claimed or reserved by core Base OS services.
    public func IsRootDeviceClaimedByBase(rootCap uint64, cls24 uint32) bool {
        if rootCap == 0UL {
            return true
        }
        if cls24 == 0x010802U || cls24 == 0x010601U || cls24 == 0x0C0330U {
            return true
        }
        if rootCap == _nvmeRootDevCap || rootCap == IoServiceHost.ClaimedPciNicRootDevCap() ||
            GraphicsServiceHost.IsRootDevCapClaimed(rootCap) {
            return true
        }
        return false
    }
}
