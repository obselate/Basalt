package Basalt.Sip.SystemQualification

import Basalt.Sip.Common
import Basalt.Sip.Shell

/// Runs concurrent dynamically linked C++20 ELF64 and Win64 DirectX 12 apps across shared PICOHOST.EXE sandboxes, checks bare-metal vendor GPU VRAM scanout parity, and verifies cold NVMe persistence.
public shared class DynamicAppRunner {
    /// Virtual mapping base for the C++20 dynamic ELF64 sandbox 4 KB launcher control VMO.
    private const CppCtrlBase uint64 = 0x0000008008500000UL

    /// Virtual mapping base for the Win64 DirectX 12 sandbox 4 KB launcher control VMO.
    private const Dx12CtrlBase uint64 = 0x0000008008510000UL

    /// Virtual mapping base for the temporary client-owned 4 KB GPU.VK query session ring.
    private const GpuQueryRingBase uint64 = 0x0000008008520000UL

    /// Virtual mapping base for verifying persisted output files read back after cold NVMe remount.
    private const FileVerifyBase uint64 = 0x0000008008530000UL

    /// Expected deterministic 64-bit digest produced by APPCPP.ELF via LDBASALT.SO and LIBCPP.SO.
    private const ExpectedCppDigest uint64 = 0xC20D202000000974UL

    /// Expected deterministic 64-bit digest produced by APPDX12.EXE via MATHCP.DLL, ENGINECP.DLL, ADDONCP.DLL, DXGI, and D3D12.
    private const ExpectedDx12Digest uint64 = 0xD312C20000005220UL

    /// Inline 8-byte ASCII name for directory "apps6".
    private const DirApps6 uint64 = 0x0000003673707061UL

    /// Inline 8-byte ASCII name for directory "cppdyn".
    private const DirCppDyn uint64 = 0x00006E7964707063UL

    /// Inline 8-byte ASCII name for directory "windx12".
    private const DirWinDx12 uint64 = 0x00323178646E6977UL

    /// Inline 8-byte ASCII chunk 0 for "ldbasalt.so".
    private const FileLdBasalt0 uint64 = 0x746C61736162646CUL

    /// Inline 8-byte ASCII chunk 1 for "ldbasalt.so".
    private const FileLdBasalt1 uint64 = 0x00000000006F732EUL

    /// Inline 8-byte ASCII chunk 0 for "libcpp.so".
    private const FileLibCpp0 uint64 = 0x732E70706362696CUL

    /// Inline 8-byte ASCII chunk 1 for "libcpp.so".
    private const FileLibCpp1 uint64 = 0x000000000000006FUL

    /// Inline 8-byte ASCII chunk 0 for "appcpp.elf".
    private const FileAppCpp0 uint64 = 0x652E707063707061UL

    /// Inline 8-byte ASCII chunk 1 for "appcpp.elf".
    private const FileAppCpp1 uint64 = 0x000000000000666CUL

    /// Inline 8-byte ASCII chunk 0 for "mathcp.dll".
    private const FileMathCp0 uint64 = 0x642E70636874616DUL

    /// Inline 8-byte ASCII chunk 1 for "mathcp.dll".
    private const FileMathCp1 uint64 = 0x0000000000006C6CUL

    /// Inline 8-byte ASCII chunk 0 for "enginecp.dll".
    private const FileEngineCp0 uint64 = 0x7063656E69676E65UL

    /// Inline 8-byte ASCII chunk 1 for "enginecp.dll".
    private const FileEngineCp1 uint64 = 0x000000006C6C642EUL

    /// Inline 8-byte ASCII chunk 0 for "addoncp.dll".
    private const FileAddonCp0 uint64 = 0x2E70636E6F646461UL

    /// Inline 8-byte ASCII chunk 1 for "addoncp.dll".
    private const FileAddonCp1 uint64 = 0x00000000006C6C64UL

    /// Inline 8-byte ASCII chunk 0 for "appdx12.exe".
    private const FileAppDx120 uint64 = 0x2E32317864707061UL

    /// Inline 8-byte ASCII chunk 1 for "appdx12.exe".
    private const FileAppDx121 uint64 = 0x0000000000657865UL

    /// Inline 8-byte ASCII chunk 0 for "cpp_elf.bin".
    private const FileCppOut0 uint64 = 0x2E666C655F707063UL

    /// Inline 8-byte ASCII chunk 1 for "cpp_elf.bin".
    private const FileCppOut1 uint64 = 0x00000000006E6962UL

    /// Inline 8-byte ASCII chunk 0 for "dx12_out.bin".
    private const FileDx12Out0 uint64 = 0x74756F5F32317864UL

    /// Inline 8-byte ASCII chunk 1 for "dx12_out.bin".
    private const FileDx12Out1 uint64 = 0x000000006E69622EUL

    /// Inline 8-byte ASCII chunk 0 for C++20 window title "CPP20.DYN.SO".
    private const TitleCpp0 uint64 = 0x59442E3032505043UL

    /// Inline 8-byte ASCII chunk 1 for C++20 window title "CPP20.DYN.SO".
    private const TitleCpp1 uint64 = 0x000000004F532E4EUL

    /// Inline 8-byte ASCII chunk 0 for Win64 DirectX 12 window title "WIN64.DX12".
    private const TitleDx120 uint64 = 0x58442E34364E4957UL

    /// Inline 8-byte ASCII chunk 1 for Win64 DirectX 12 window title "WIN64.DX12".
    private const TitleDx121 uint64 = 0x0000000000003231UL

    /// Per-sandbox private writable section VMOs for APPCPP.ELF.
    private var _cppPrivVmos[]uint64 = [16]uint64{}

    /// Per-sandbox private writable section VMOs for APPDX12.EXE.
    private var _dx12PrivVmos[]uint64 = [16]uint64{}

    /// Stages all 7 dynamic shared-library and DirectX 12 binaries into BasaltFS v2, runs APPCPP.ELF and APPDX12.EXE concurrently, verifies compositor and vendor GPU VRAM scanout parity, and verifies persisted outputs after cold NVMe remount.
    /// @param ctx Active shell execution context.
    /// @param tscHz Calibrated platform TSC frequency in Hz.
    /// @param picoHostImgVmo Read-only derived VMO grant of PICOHOST.EXE.
    /// @param picoHostImgBytes Exact valid byte length of PICOHOST.EXE.
    /// @param ldBasaltImgVmo Read-only derived VMO grant of LDBASALT.SO.
    /// @param ldBasaltImgBytes Exact valid byte length of LDBASALT.SO.
    /// @param libCppImgVmo Read-only derived VMO grant of LIBCPP.SO.
    /// @param libCppImgBytes Exact valid byte length of LIBCPP.SO.
    /// @param appCppImgVmo Read-only derived VMO grant of APPCPP.ELF.
    /// @param appCppImgBytes Exact valid byte length of APPCPP.ELF.
    /// @param mathCpImgVmo Read-only derived VMO grant of MATHCP.DLL.
    /// @param mathCpImgBytes Exact valid byte length of MATHCP.DLL.
    /// @param engineCpImgVmo Read-only derived VMO grant of ENGINECP.DLL.
    /// @param engineCpImgBytes Exact valid byte length of ENGINECP.DLL.
    /// @param addonCpImgVmo Read-only derived VMO grant of ADDONCP.DLL.
    /// @param addonCpImgBytes Exact valid byte length of ADDONCP.DLL.
    /// @param appDx12ImgVmo Read-only derived VMO grant of APPDX12.EXE.
    /// @param appDx12ImgBytes Exact valid byte length of APPDX12.EXE.
    /// @param outDynElfCppOk Receives 1UL on pass or a diagnostic 0xDEADAxxx code on failure.
    /// @param outWin64Dx12Ok Receives 1UL when Win64 multi-DLL and DirectX 12 checks pass.
    /// @param outVendorGpuOk Receives 1UL when bare-metal vendor PCIe GPU VRAM blit scanout parity passes.
    /// @param outDx12FrameHash Receives the verified 64-bit FNV-1a two-window desktop digest.
    /// @returns True when dynamic shared-library loading, DirectX 12 rendering, vendor GPU VRAM scanout, and cold persistence all succeeded.
    public func ExecuteAndVerify(
        ctx ShellContext,
        tscHz uint64,
        picoHostImgVmo uint64,
        picoHostImgBytes uint64,
        ldBasaltImgVmo uint64,
        ldBasaltImgBytes uint64,
        libCppImgVmo uint64,
        libCppImgBytes uint64,
        appCppImgVmo uint64,
        appCppImgBytes uint64,
        mathCpImgVmo uint64,
        mathCpImgBytes uint64,
        engineCpImgVmo uint64,
        engineCpImgBytes uint64,
        addonCpImgVmo uint64,
        addonCpImgBytes uint64,
        appDx12ImgVmo uint64,
        appDx12ImgBytes uint64,
        out outDynElfCppOk uint64,
        out outWin64Dx12Ok uint64,
        out outVendorGpuOk uint64,
        out outDx12FrameHash uint64
    ) bool {
        outDynElfCppOk = 0UL
        outWin64Dx12Ok = 0UL
        outVendorGpuOk = 0UL
        outDx12FrameHash = 0UL

        if picoHostImgVmo == 0UL ||
            ldBasaltImgVmo == 0UL ||
            libCppImgVmo == 0UL ||
            appCppImgVmo == 0UL ||
            mathCpImgVmo == 0UL ||
            engineCpImgVmo == 0UL ||
            addonCpImgVmo == 0UL ||
            appDx12ImgVmo == 0UL ||
            picoHostImgBytes < 512UL ||
            ldBasaltImgBytes < 512UL ||
            libCppImgBytes < 512UL ||
            appCppImgBytes < 512UL ||
            mathCpImgBytes < 512UL ||
            engineCpImgBytes < 512UL ||
            addonCpImgBytes < 512UL ||
            appDx12ImgBytes < 512UL {
            outDynElfCppOk = 0xDEADA001UL
            return false
        }

        var i int32 = 0
        while i < PicoProcessLauncher.MaxPicoSections {
            _cppPrivVmos[i] = 0UL
            _dx12PrivVmos[i] = 0UL
            i = i + 1
        }

        var appsDir uint32 = 0U
        var cppDir uint32 = 0U
        var dx12Dir uint32 = 0U
        if !PicoProcessLauncher.FsMkdir(ctx, 1U, DirApps6, 0UL, out appsDir) || !PicoProcessLauncher.FsMkdir(
            ctx,
            appsDir,
            DirCppDyn,
            0UL,
            out cppDir
        ) ||
            !PicoProcessLauncher.FsMkdir(ctx, appsDir, DirWinDx12, 0UL, out dx12Dir) {
            outDynElfCppOk = 0xDEADA002UL
            return false
        }

        var ldIno uint32 = 0U
        var libCppIno uint32 = 0U
        var appCppIno uint32 = 0U
        var mathIno uint32 = 0U
        var engineIno uint32 = 0U
        var addonIno uint32 = 0U
        var appDx12Ino uint32 = 0U
        if !PicoProcessLauncher.FsWriteFromExistingVmo(
            ctx,
            cppDir,
            FileLdBasalt0,
            FileLdBasalt1,
            ldBasaltImgVmo,
            ldBasaltImgBytes,
            out ldIno
        ) ||
            !PicoProcessLauncher.FsWriteFromExistingVmo(
            ctx,
            cppDir,
            FileLibCpp0,
            FileLibCpp1,
            libCppImgVmo,
            libCppImgBytes,
            out libCppIno
        ) ||
            !PicoProcessLauncher.FsWriteFromExistingVmo(
            ctx,
            cppDir,
            FileAppCpp0,
            FileAppCpp1,
            appCppImgVmo,
            appCppImgBytes,
            out appCppIno
        ) ||
            !PicoProcessLauncher.FsWriteFromExistingVmo(
            ctx,
            dx12Dir,
            FileMathCp0,
            FileMathCp1,
            mathCpImgVmo,
            mathCpImgBytes,
            out mathIno
        ) ||
            !PicoProcessLauncher
            .FsWriteFromExistingVmo(
            ctx,
            dx12Dir,
            FileEngineCp0,
            FileEngineCp1,
            engineCpImgVmo,
            engineCpImgBytes,
            out engineIno
        ) ||
            !PicoProcessLauncher
            .FsWriteFromExistingVmo(
            ctx,
            dx12Dir,
            FileAddonCp0,
            FileAddonCp1,
            addonCpImgVmo,
            addonCpImgBytes,
            out addonIno
        ) ||
            !PicoProcessLauncher
            .FsWriteFromExistingVmo(
            ctx,
            dx12Dir,
            FileAppDx120,
            FileAppDx121,
            appDx12ImgVmo,
            appDx12ImgBytes,
            out appDx12Ino
        ) {
            outDynElfCppOk = 0xDEADA003UL
            return false
        }

        var appCppFsVmo uint64 = 0UL
        var appDx12FsVmo uint64 = 0UL
        var appCppReadLen uint64 = 0UL
        var appDx12ReadLen uint64 = 0UL
        if !PicoProcessLauncher.FsReadRoVmo(ctx, appCppIno, out appCppFsVmo, out appCppReadLen) ||
            appCppReadLen != appCppImgBytes ||
            !PicoProcessLauncher.FsReadRoVmo(ctx, appDx12Ino, out appDx12FsVmo, out appDx12ReadLen) ||
            appDx12ReadLen != appDx12ImgBytes {
            RevokeOptionalVmo(appCppFsVmo)
            RevokeOptionalVmo(appDx12FsVmo)
            outDynElfCppOk = 0xDEADA004UL
            return false
        }

        if !PicoProcessLauncher.PrepareSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes) {
            RevokeOptionalVmo(appCppFsVmo)
            RevokeOptionalVmo(appDx12FsVmo)
            outDynElfCppOk = 0xDEADA005UL
            return false
        }

        var cppCtrlVmo uint64 = 0UL
        var dx12CtrlVmo uint64 = 0UL
        if !CreateAndMapCtrlVmo(CppCtrlBase, out cppCtrlVmo) || !CreateAndMapCtrlVmo(Dx12CtrlBase, out dx12CtrlVmo) {
            UnmapAndRevokeCtrlVmo(cppCtrlVmo, CppCtrlBase)
            UnmapAndRevokeCtrlVmo(dx12CtrlVmo, Dx12CtrlBase)
            RevokeOptionalVmo(appCppFsVmo)
            RevokeOptionalVmo(appDx12FsVmo)
            PicoProcessLauncher.ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)
            outDynElfCppOk = 0xDEADA006UL
            return false
        }

        PicoProcessLauncher.InitControlVmo(
            CppCtrlBase,
            PicoLauncherProtocol.GuestKindLinuxElf64,
            tscHz,
            appCppImgBytes,
            cppDir,
            (52UL << 32) | 28UL,
            (168UL << 32) | 220UL,
            1UL,
            TitleCpp0,
            TitleCpp1
        )
        PicoProcessLauncher.InitControlVmo(
            Dx12CtrlBase,
            PicoLauncherProtocol.GuestKindWin64Pe,
            tscHz,
            appDx12ImgBytes,
            dx12Dir,
            (148UL << 32) | 268UL,
            (172UL << 32) | 236UL,
            2UL,
            TitleDx120,
            TitleDx121
        )

        var cppTask uint64 = 0UL
        var cppThread uint64 = 0UL
        var cppBootEp uint64 = 0UL
        var cppBootRing uint64 = 0UL
        var dx12Task uint64 = 0UL
        var dx12Thread uint64 = 0UL
        var dx12BootEp uint64 = 0UL
        var dx12BootRing uint64 = 0UL

        let cppLaunchOk = PicoProcessLauncher.LaunchSharedPicoSandbox(
            ctx,
            0x4C010001UL,
            cppCtrlVmo,
            appCppFsVmo,
            _cppPrivVmos,
            out cppTask,
            out cppThread,
            out cppBootEp,
            out cppBootRing
        )
        let dx12LaunchOk = if cppLaunchOk {
            PicoProcessLauncher.LaunchSharedPicoSandbox(
                ctx,
                0x4C020001UL,
                dx12CtrlVmo,
                appDx12FsVmo,
                _dx12PrivVmos,
                out dx12Task,
                out dx12Thread,
                out dx12BootEp,
                out dx12BootRing
            )
        } else {
            false
        }

        if !cppLaunchOk || !dx12LaunchOk {
            if !cppLaunchOk {
                RevokeOptionalVmo(appCppFsVmo)
            }
            if !dx12LaunchOk {
                RevokeOptionalVmo(appDx12FsVmo)
            }
            PicoProcessLauncher.TeardownSandbox(cppTask, cppThread, cppBootEp, cppBootRing, _cppPrivVmos)
            PicoProcessLauncher.TeardownSandbox(dx12Task, dx12Thread, dx12BootEp, dx12BootRing, _dx12PrivVmos)
            UnmapAndRevokeCtrlVmo(cppCtrlVmo, CppCtrlBase)
            UnmapAndRevokeCtrlVmo(dx12CtrlVmo, Dx12CtrlBase)
            PicoProcessLauncher.ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)
            outDynElfCppOk = 0xDEADA007UL
            return false
        }

        let cppReady = PicoProcessLauncher.WaitForControlStatus(CppCtrlBase, cppBootEp, cppThread)
        let dx12Ready = PicoProcessLauncher.WaitForControlStatus(Dx12CtrlBase, dx12BootEp, dx12Thread)

        var errCode uint64 = 0UL
        var compFrameHash uint64 = 0UL
        var vendorGpuDiag uint64 = 0UL
        if !cppReady {
            errCode = BuildChildDiagCode(CppCtrlBase, 0xDEADA100UL)
        } else if !dx12Ready {
            errCode = BuildChildDiagCode(Dx12CtrlBase, 0xDEADA200UL)
        } else {
            if !VerifySandboxMetrics(CppCtrlBase, PicoLauncherProtocol.TagCppElf, ExpectedCppDigest) {
                errCode = 0xDEADA112UL
            } else if !VerifySandboxMetrics(Dx12CtrlBase, PicoLauncherProtocol.TagDx12Win, ExpectedDx12Digest) {
                errCode = 0xDEADA212UL
            } else if !PicoProcessLauncher.QueryCompositorForeignFrame(ctx, 2UL, out compFrameHash) {
                errCode = 0xDEADA301UL
            } else if !VerifyVendorGpuScanoutParity(ctx, compFrameHash, out vendorGpuDiag) {
                errCode = vendorGpuDiag
            }
        }

        SipAbi.WriteU64(CppCtrlBase + PicoLauncherProtocol.OffQuitGate, 1UL)
        SipAbi.WriteU64(Dx12CtrlBase + PicoLauncherProtocol.OffQuitGate, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(cppBootEp)
        let _ = SipAbi.RingSignal(dx12BootEp)

        var wIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, cppThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        let _ = SipAbi.WaitSetWait(0UL, dx12Thread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()

        let cppDiag = BuildChildDiagCode(CppCtrlBase, 0xDEADA100UL)
        let dx12Diag = BuildChildDiagCode(Dx12CtrlBase, 0xDEADA200UL)
        let cppFinalSt = SipAbi.ReadU64(CppCtrlBase + PicoLauncherProtocol.OffStatus)
        let cppExit = SipAbi.ReadU64(CppCtrlBase + PicoLauncherProtocol.OffGuestExitCode)
        let dx12FinalSt = SipAbi.ReadU64(Dx12CtrlBase + PicoLauncherProtocol.OffStatus)
        let dx12Exit = SipAbi.ReadU64(Dx12CtrlBase + PicoLauncherProtocol.OffGuestExitCode)

        PicoProcessLauncher.TeardownSandbox(cppTask, cppThread, cppBootEp, cppBootRing, _cppPrivVmos)
        PicoProcessLauncher.TeardownSandbox(dx12Task, dx12Thread, dx12BootEp, dx12BootRing, _dx12PrivVmos)
        UnmapAndRevokeCtrlVmo(cppCtrlVmo, CppCtrlBase)
        UnmapAndRevokeCtrlVmo(dx12CtrlVmo, Dx12CtrlBase)
        PicoProcessLauncher.ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)

        if errCode != 0UL {
            outDynElfCppOk = if !cppReady {
                cppDiag
            } else {
                errCode
            }
            outWin64Dx12Ok = dx12Diag
            outVendorGpuOk = vendorGpuDiag
            return false
        }
        if cppFinalSt != 2UL || cppExit != 0UL {
            outDynElfCppOk = 0xDEADA401UL
            return false
        }
        if dx12FinalSt != 2UL || dx12Exit != 0UL {
            outWin64Dx12Ok = 0xDEADA402UL
            return false
        }

        var remountErr uint64 = 0UL
        if !VerifyColdRemountPersistence(ctx, cppDir, dx12Dir, out remountErr) {
            outDynElfCppOk = remountErr
            return false
        }

        outDynElfCppOk = 1UL
        outWin64Dx12Ok = 1UL
        outVendorGpuOk = 1UL
        outDx12FrameHash = compFrameHash
        return true
    }

    /// Verifies sandbox completion digest, at least 1 presented frame, and at least 1 written output file.
    /// @param ctrlBase Mapped launcher control VMO virtual base.
    /// @param expectedTag Expected 8-byte ASCII completion tag in DigestLo.
    /// @param expectedDigest Expected deterministic 64-bit digest in DigestHi.
    /// @returns True when every runtime metric matches.
    private func VerifySandboxMetrics(ctrlBase uint64, expectedTag uint64, expectedDigest uint64) bool {
        let digLo = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffDigestLo)
        let digHi = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffDigestHi)
        let frames = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffPresentedFrames)
        let written = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffWrittenFiles)
        return digLo == expectedTag && digHi == expectedDigest && frames >= 1UL && written >= 1UL
    }

    /// Queries GPU.VK via VkOpQueryVendorGpu and verifies AMD Radeon hardware identity, mapped BAR sizes, hardware 2D blit count, and VRAM scanout hash parity against <paramref name="expectedFrameHash"/>.
    /// @param ctx Active shell execution context.
    /// @param expectedFrameHash Expected 64-bit FNV-1a desktop scanout digest reported by UI.COMP.
    /// @param outDiag Receives 1UL on success or a 0xDEADA3xx diagnostic code on failure.
    /// @returns True when bare-metal vendor GPU hardware VRAM readback matches the live compositor frame hash.
    private func VerifyVendorGpuScanoutParity(ctx ShellContext, expectedFrameHash uint64, out outDiag uint64) bool {
        outDiag = 0UL
        var gpuEp uint64 = 0UL
        var gpuRing uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            VulkanCapsuleProtocol.ServiceTagGpuVk,
            GpuQueryRingBase,
            ctx.AllocReqId(),
            out gpuEp,
            out gpuRing
        ) {
            outDiag = 0xDEADA310UL
            return false
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            gpuEp,
            GpuQueryRingBase,
            VulkanCapsuleProtocol.VkOpQueryVendorGpu,
            0U,
            ctx.AllocReqId(),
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
        let _ = SipAbi.CapRevoke(gpuEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, gpuRing, GpuQueryRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(gpuRing, 1UL)

        if st != SipServiceProtocol.RpcOk {
            outDiag = 0xDEADA311UL
            return false
        }
        let vendorId = r0 & 0xFFFFUL
        let supportedVendor = vendorId == uint64(VulkanCapsuleProtocol.PciVendorAmd) ||
            vendorId == uint64(VulkanCapsuleProtocol.PciVendorIntel) ||
            vendorId == uint64(VulkanCapsuleProtocol.PciVendorNvidia)
        if !supportedVendor {
            outDiag = 0xDEADA312UL
            return false
        }
        if (r1 >> 32) == 0UL || (r1 & 0xFFFFFFFFUL) == 0UL {
            outDiag = 0xDEADA313UL
            return false
        }
        if r2 == 0UL {
            outDiag = 0xDEADA314UL
            return false
        }
        if r3 != expectedFrameHash {
            outDiag = 0xDEADA315UL
            return false
        }
        outDiag = 1UL
        return true
    }

    /// Forces a cold BasaltFS v2 remount from NVMe and verifies persisted 16-byte outputs from APPCPP.ELF and APPDX12.EXE.
    /// @param ctx Active shell execution context.
    /// @param cppDir Capability-scoped directory inode for APPCPP.ELF.
    /// @param dx12Dir Capability-scoped directory inode for APPDX12.EXE.
    /// @param outErrCode Receives 0 on success or a 0xDEADA5xx diagnostic sub-code on failure.
    /// @returns True when both persisted output digests match exactly after cold remount.
    private func VerifyColdRemountPersistence(
        ctx ShellContext,
        cppDir uint32,
        dx12Dir uint32,
        out outErrCode uint64
    ) bool {
        outErrCode = 0UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let syncSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSyncVolume,
            0U,
            ctx.AllocReqId(),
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
        if syncSt != SipServiceProtocol.RpcOk {
            outErrCode = 0xDEADA500UL
            return false
        }
        let remountSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRemountFromDisk,
            0U,
            ctx.AllocReqId(),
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
        if remountSt != SipServiceProtocol.RpcOk {
            outErrCode = 0xDEADA501UL
            return false
        }
        var subErr uint64 = 0UL
        if !VerifyPersistedFile16(
            ctx,
            cppDir,
            FileCppOut0,
            FileCppOut1,
            PicoLauncherProtocol.TagCppElf,
            ExpectedCppDigest,
            0xDEADA502UL,
            out subErr
        ) {
            outErrCode = subErr
            return false
        }
        if !VerifyPersistedFile16(
            ctx,
            dx12Dir,
            FileDx12Out0,
            FileDx12Out1,
            PicoLauncherProtocol.TagDx12Win,
            ExpectedDx12Digest,
            0xDEADA505UL,
            out subErr
        ) {
            outErrCode = subErr
            return false
        }
        return true
    }

    /// Opens a persisted 16-byte file by name via FsOpReadFileRoVmo and verifies both 64-bit words.
    /// @param ctx Active shell execution context.
    /// @param dirInode Parent directory inode identifier.
    /// @param name0 First 8-byte ASCII filename chunk.
    /// @param name1 Second 8-byte ASCII filename chunk.
    /// @param expectedLo Expected first 64-bit word.
    /// @param expectedHi Expected second 64-bit word.
    /// @param errBase Base diagnostic code incremented by 0 (RPC), 1 (RecvHandle), or 2 (content/map).
    /// @param outErrCode Receives 0 on success or an exact diagnostic code on failure.
    /// @returns True when the file exists, has length 16, and matches both words.
    private func VerifyPersistedFile16(
        ctx ShellContext,
        dirInode uint32,
        name0 uint64,
        name1 uint64,
        expectedLo uint64,
        expectedHi uint64,
        errBase uint64,
        out outErrCode uint64
    ) bool {
        outErrCode = 0UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpReadFileRoVmo,
            0U,
            ctx.AllocReqId(),
            uint64(dirInode),
            0UL,
            0UL,
            0UL,
            name0,
            name1,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk {
            outErrCode = errBase
            return false
        }
        var roVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctx.FsEp, out roVmo) {
            outErrCode = errBase + 1UL
            return false
        }
        if r1 != 16UL {
            let _ = SipAbi.CapRevoke(roVmo, 1UL)
            outErrCode = errBase + 2UL
            return false
        }
        var mapped uint64 = 0UL
        var ok = false
        if SipAbi.VmoMap(0UL, roVmo, FileVerifyBase, 0UL, 4096UL, SipAbi.ProtRead, out mapped) == 0L {
            let lo = SipAbi.ReadU64(FileVerifyBase + 0UL)
            let hi = SipAbi.ReadU64(FileVerifyBase + 8UL)
            ok = lo == expectedLo && hi == expectedHi
            let _ = SipAbi.VmoUnmap(0UL, roVmo, FileVerifyBase, 0UL, 4096UL)
        }
        let _ = SipAbi.CapRevoke(roVmo, 1UL)
        if !ok {
            outErrCode = errBase + 2UL
        }
        return ok
    }

    /// Extracts a diagnostic status code from a failed sandbox control VMO, preserving guest exit codes when status is 2.
    /// @param ctrlBase Mapped launcher control VMO virtual base.
    /// @param fallbackCode Fallback diagnostic code if status is 0.
    /// @returns Non-zero diagnostic status word.
    private func BuildChildDiagCode(ctrlBase uint64, fallbackCode uint64) uint64 {
        let st = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffStatus)
        if st == 2UL {
            let exitCode = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffGuestExitCode)
            return (fallbackCode & 0xFFFFFF00UL) | (exitCode & 0xFFUL)
        }
        if st != 0UL {
            return st
        }
        return fallbackCode | 0xFFUL
    }

    /// Allocates and maps one 4 KB launcher control VMO at <paramref name="vaddr"/>.
    /// @param vaddr Target writable Ring-3 mapping address.
    /// @param outVmo Receives the created root VMO handle.
    /// @returns True on success.
    private func CreateAndMapCtrlVmo(vaddr uint64, out outVmo uint64) bool {
        outVmo = 0UL
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            vaddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return false
        }
        outVmo = vmo
        return true
    }

    /// Unmaps and revokes a launcher control VMO if non-zero.
    /// @param vmo Root VMO handle, or 0.
    /// @param vaddr Mapped virtual address.
    private func UnmapAndRevokeCtrlVmo(vmo uint64, vaddr uint64) void {
        if vmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, vmo, vaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(vmo, 1UL)
        }
    }

    /// Revokes an optional VMO handle if non-zero.
    /// @param vmo VMO handle, or 0.
    private func RevokeOptionalVmo(vmo uint64) void {
        if vmo != 0UL {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
        }
    }
}
