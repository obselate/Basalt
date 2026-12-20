package Basalt.Sip.SystemQualification

import Basalt.Sip.Common
import Basalt.Sip.Shell

/// Runs concurrent C and Rust windowed desktop applications across shared PICOHOST.EXE sandboxes and verifies cold NVMe persistence.
public shared class WindowedAppRunner {
    /// Virtual mapping base for the Rust std sandbox 4 KB launcher control VMO.
    private const RustCtrlBase uint64 = 0x0000008008100000UL

    /// Virtual mapping base for the Linux C sandbox 4 KB launcher control VMO.
    private const CElfCtrlBase uint64 = 0x0000008008110000UL

    /// Virtual mapping base for the Win64 C + DLL sandbox 4 KB launcher control VMO.
    private const CWinCtrlBase uint64 = 0x0000008008120000UL

    /// Virtual mapping base for verifying persisted output files read back after cold NVMe remount.
    private const FileVerifyBase uint64 = 0x0000008008130000UL

    /// Virtual mapping base for read-only UEFI GOP WC scanout pixel verification.
    private const GopVerifyBase uint64 = 0x0000008008400000UL

    /// Maximum UEFI GOP bytes mapped read-only for scanline verification (16 MB for HiDPI pitches).
    private const MaxGopVerifyBytes uint64 = 16777216UL

    /// Expected deterministic 64-bit digest produced by APPRUST.ELF across 2 std::thread workers.
    private const ExpectedRustDigest uint64 = 0xA4AA0000000009E3UL

    /// Expected deterministic 64-bit digest produced by APPCELF.ELF across 2 pthread workers.
    private const ExpectedCElfDigest uint64 = 0x86980000000022A6UL

    /// Expected deterministic 64-bit digest produced by APPCWIN.EXE + relocated SCENEDLL.DLL across 2 Win32 workers.
    private const ExpectedCWinDigest uint64 = 0x57494E362705E9CAUL

    /// Inline 8-byte ASCII name for directory "bin4".
    private const DirBin4 uint64 = 0x00000000346E6962UL

    /// Inline 8-byte ASCII name for directory "apps4".
    private const DirApps4 uint64 = 0x0000003473707061UL

    /// Inline 8-byte ASCII name for directory "rust".
    private const DirRust uint64 = 0x0000000074737572UL

    /// Inline 8-byte ASCII name for directory "linuxc".
    private const DirLinuxC uint64 = 0x00006378756E696CUL

    /// Inline 8-byte ASCII name for directory "winc".
    private const DirWinC uint64 = 0x00000000636E6977UL

    /// Inline 8-byte ASCII chunk 0 for "apprust.elf".
    private const FileAppRust0 uint64 = 0x2E74737572707061UL

    /// Inline 8-byte ASCII chunk 1 for "apprust.elf".
    private const FileAppRust1 uint64 = 0x0000000000666C65UL

    /// Inline 8-byte ASCII chunk 0 for "appcelf.elf".
    private const FileAppCElf0 uint64 = 0x2E666C6563707061UL

    /// Inline 8-byte ASCII chunk 1 for "appcelf.elf".
    private const FileAppCElf1 uint64 = 0x0000000000666C65UL

    /// Inline 8-byte ASCII chunk 0 for "appcwin.exe".
    private const FileAppCWin0 uint64 = 0x2E6E697763707061UL

    /// Inline 8-byte ASCII chunk 1 for "appcwin.exe".
    private const FileAppCWin1 uint64 = 0x0000000000657865UL

    /// Inline 8-byte ASCII chunk 0 for "scenedll.dll".
    private const FileSceneDll0 uint64 = 0x6C6C64656E656373UL

    /// Inline 8-byte ASCII chunk 1 for "scenedll.dll".
    private const FileSceneDll1 uint64 = 0x000000006C6C642EUL

    /// Inline 8-byte ASCII chunk 0 for "rust.cfg".
    private const FileRustCfg0 uint64 = 0x6766632E74737572UL

    /// Inline 8-byte ASCII chunk 0 for "linuxc.cfg".
    private const FileLinuxCCfg0 uint64 = 0x632E6378756E696CUL

    /// Inline 8-byte ASCII chunk 1 for "linuxc.cfg".
    private const FileLinuxCCfg1 uint64 = 0x0000000000006766UL

    /// Inline 8-byte ASCII chunk 0 for "winc.cfg".
    private const FileWinCCfg0 uint64 = 0x6766632E636E6977UL

    /// Inline 8-byte ASCII chunk 0 for "rust_out.bin".
    private const FileRustOut0 uint64 = 0x74756F5F74737572UL

    /// Inline 8-byte ASCII chunk 1 for "rust_out.bin".
    private const FileRustOut1 uint64 = 0x000000006E69622EUL

    /// Inline 8-byte ASCII chunk 0 for "rust_tmp.bin".
    private const FileRustTmp0 uint64 = 0x706D745F74737572UL

    /// Inline 8-byte ASCII chunk 1 for "rust_tmp.bin".
    private const FileRustTmp1 uint64 = 0x000000006E69622EUL

    /// Inline 8-byte ASCII chunk 0 for "c_linux.bin".
    private const FileCLinuxOut0 uint64 = 0x2E78756E696C5F63UL

    /// Inline 8-byte ASCII chunk 1 for "c_linux.bin".
    private const FileCLinuxOut1 uint64 = 0x00000000006E6962UL

    /// Inline 8-byte ASCII chunk 0 for "c_tmp.bin".
    private const FileCTmp0 uint64 = 0x69622E706D745F63UL

    /// Inline 8-byte ASCII chunk 1 for "c_tmp.bin".
    private const FileCTmp1 uint64 = 0x000000000000006EUL

    /// Inline 8-byte ASCII chunk 0 for "c_win64.bin".
    private const FileCWinOut0 uint64 = 0x2E34366E69775F63UL

    /// Inline 8-byte ASCII chunk 1 for "c_win64.bin".
    private const FileCWinOut1 uint64 = 0x00000000006E6962UL

    /// Inline 8-byte ASCII chunk 0 for "win_tmp.bin".
    private const FileWinTmp0 uint64 = 0x2E706D745F6E6977UL

    /// Inline 8-byte ASCII chunk 1 for "win_tmp.bin".
    private const FileWinTmp1 uint64 = 0x00000000006E6962UL

    /// Inline 8-byte ASCII chunk 0 for Rust window title "RUST.STD.VK".
    private const TitleRust0 uint64 = 0x4454532E54535552UL

    /// Inline 8-byte ASCII chunk 1 for Rust window title "RUST.STD.VK".
    private const TitleRust1 uint64 = 0x00000000004B562EUL

    /// Inline 8-byte ASCII chunk 0 for Linux C window title "CLANG.C.VK".
    private const TitleCElf0 uint64 = 0x2E432E474E414C43UL

    /// Inline 8-byte ASCII chunk 1 for Linux C window title "CLANG.C.VK".
    private const TitleCElf1 uint64 = 0x0000000000004B56UL

    /// Inline 8-byte ASCII chunk 0 for Win64 C window title "WIN64.C.DLL".
    private const TitleCWin0 uint64 = 0x2E432E34364E4957UL

    /// Inline 8-byte ASCII chunk 1 for Win64 C window title "WIN64.C.DLL".
    private const TitleCWin1 uint64 = 0x00000000004C4C44UL

    /// Per-sandbox private writable section VMOs for APPRUST.ELF.
    private var _rustPrivVmos[]uint64 = [16]uint64{}

    /// Per-sandbox private writable section VMOs for APPCELF.ELF.
    private var _cElfPrivVmos[]uint64 = [16]uint64{}

    /// Per-sandbox private writable section VMOs for APPCWIN.EXE.
    private var _cWinPrivVmos[]uint64 = [16]uint64{}

    /// Persists C and Rust binaries and DLL into BasaltFS v2, runs all three sandboxes concurrently on one shared PICOHOST.EXE template, verifies 3-window composition and cold NVMe remount persistence.
    /// @param ctx Active shell execution context.
    /// @param tscHz Calibrated platform TSC frequency in Hz.
    /// @param picoHostImgVmo Read-only derived VMO grant of PICOHOST.EXE.
    /// @param picoHostImgBytes Exact valid byte length of PICOHOST.EXE.
    /// @param appRustImgVmo Read-only derived VMO grant of APPRUST.ELF.
    /// @param appRustImgBytes Exact valid byte length of APPRUST.ELF.
    /// @param appCElfImgVmo Read-only derived VMO grant of APPCELF.ELF.
    /// @param appCElfImgBytes Exact valid byte length of APPCELF.ELF.
    /// @param appCWinImgVmo Read-only derived VMO grant of APPCWIN.EXE.
    /// @param appCWinImgBytes Exact valid byte length of APPCWIN.EXE.
    /// @param sceneDllImgVmo Read-only derived VMO grant of SCENEDLL.DLL.
    /// @param sceneDllImgBytes Exact valid byte length of SCENEDLL.DLL.
    /// @param gopRoVmo Optional read-only derived UEFI GOP VMO grant, or 0.
    /// @param gopByteLen Total byte length of the GOP framebuffer VMO.
    /// @param gopWidth Visible GOP horizontal resolution in pixels.
    /// @param gopHeight Visible GOP vertical resolution in pixels.
    /// @param gopStride GOP scanline stride in 32-bit pixels.
    /// @param gopFormat UEFI GOP pixel format (0=RGBX, 1=BGRX).
    /// @param outCRustElfOk Receives 1UL on pass or a diagnostic 0xDEAD6Axx code on failure.
    /// @param outCWin64PeOk Receives 1UL when Win64 C + relocated DLL checks pass.
    /// @param outCRustFsOk Receives 1UL when cold NVMe remount persistence and unlink durability checks pass.
    /// @param outCRustFrameHash Receives the verified 64-bit FNV-1a three-window desktop digest.
    /// @returns True when all Wave 4A assertions succeeded.
    public func ExecuteAndVerify(
        ctx ShellContext,
        tscHz uint64,
        picoHostImgVmo uint64,
        picoHostImgBytes uint64,
        appRustImgVmo uint64,
        appRustImgBytes uint64,
        appCElfImgVmo uint64,
        appCElfImgBytes uint64,
        appCWinImgVmo uint64,
        appCWinImgBytes uint64,
        sceneDllImgVmo uint64,
        sceneDllImgBytes uint64,
        gopRoVmo uint64,
        gopByteLen uint64,
        gopWidth uint32,
        gopHeight uint32,
        gopStride uint32,
        gopFormat uint32,
        out outCRustElfOk uint64,
        out outCWin64PeOk uint64,
        out outCRustFsOk uint64,
        out outCRustFrameHash uint64
    ) bool {
        outCRustElfOk = 0UL
        outCWin64PeOk = 0UL
        outCRustFsOk = 0UL
        outCRustFrameHash = 0UL

        if picoHostImgVmo == 0UL ||
            appRustImgVmo == 0UL ||
            appCElfImgVmo == 0UL ||
            appCWinImgVmo == 0UL ||
            sceneDllImgVmo == 0UL ||
            appRustImgBytes < 4096UL ||
            appCElfImgBytes < 4096UL ||
            appCWinImgBytes < 512UL ||
            sceneDllImgBytes < 512UL {
            outCRustElfOk = 0xDEAD6A01UL
            return false
        }

        var i int32 = 0
        while i < PicoProcessLauncher.MaxPicoSections {
            _rustPrivVmos[i] = 0UL
            _cElfPrivVmos[i] = 0UL
            _cWinPrivVmos[i] = 0UL
            i = i + 1
        }

        var binDir uint32 = 0U
        var appsDir uint32 = 0U
        var rustDir uint32 = 0U
        var linuxCDir uint32 = 0U
        var winCDir uint32 = 0U
        if !PicoProcessLauncher.FsMkdir(ctx, 1U, DirBin4, 0UL, out binDir) || !PicoProcessLauncher.FsMkdir(
            ctx,
            1U,
            DirApps4,
            0UL,
            out appsDir
        ) ||
            !PicoProcessLauncher.FsMkdir(ctx, appsDir, DirRust, 0UL, out rustDir) || !PicoProcessLauncher.FsMkdir(
            ctx,
            appsDir,
            DirLinuxC,
            0UL,
            out linuxCDir
        ) ||
            !PicoProcessLauncher.FsMkdir(ctx, appsDir, DirWinC, 0UL, out winCDir) {
            outCRustElfOk = 0xDEAD6A02UL
            return false
        }

        var rustBinIno uint32 = 0U
        var cElfBinIno uint32 = 0U
        var cWinBinIno uint32 = 0U
        var sceneDllIno uint32 = 0U
        if !PicoProcessLauncher.FsWriteFromExistingVmo(
            ctx,
            binDir,
            FileAppRust0,
            FileAppRust1,
            appRustImgVmo,
            appRustImgBytes,
            out rustBinIno
        ) ||
            !PicoProcessLauncher
            .FsWriteFromExistingVmo(
            ctx,
            binDir,
            FileAppCElf0,
            FileAppCElf1,
            appCElfImgVmo,
            appCElfImgBytes,
            out cElfBinIno
        ) ||
            !PicoProcessLauncher
            .FsWriteFromExistingVmo(
            ctx,
            binDir,
            FileAppCWin0,
            FileAppCWin1,
            appCWinImgVmo,
            appCWinImgBytes,
            out cWinBinIno
        ) ||
            !PicoProcessLauncher
            .FsWriteFromExistingVmo(
            ctx,
            winCDir,
            FileSceneDll0,
            FileSceneDll1,
            sceneDllImgVmo,
            sceneDllImgBytes,
            out sceneDllIno
        ) {
            outCRustElfOk = 0xDEAD6A03UL
            return false
        }

        var cfgIno uint32 = 0U
        if !PicoProcessLauncher.FsWriteConfig16(
            ctx,
            rustDir,
            FileRustCfg0,
            0UL,
            0x33U,
            0xFF122230U,
            200U,
            160U,
            out cfgIno
        ) ||
            !PicoProcessLauncher.FsWriteConfig16(
            ctx,
            linuxCDir,
            FileLinuxCCfg0,
            FileLinuxCCfg1,
            0x6CU,
            0xFF1E1B2EU,
            204U,
            164U,
            out cfgIno
        ) ||
            !PicoProcessLauncher
            .FsWriteConfig16(ctx, winCDir, FileWinCCfg0, 0UL, 0xFF17242AU, 0xFF233B45U, 208U, 168U, out cfgIno) {
            outCRustElfOk = 0xDEAD6A04UL
            return false
        }

        var rustFsVmo uint64 = 0UL
        var cElfFsVmo uint64 = 0UL
        var cWinFsVmo uint64 = 0UL
        var rustReadLen uint64 = 0UL
        var cElfReadLen uint64 = 0UL
        var cWinReadLen uint64 = 0UL
        if !PicoProcessLauncher.FsReadRoVmo(ctx, rustBinIno, out rustFsVmo, out rustReadLen) ||
            rustReadLen != appRustImgBytes ||
            !PicoProcessLauncher.FsReadRoVmo(ctx, cElfBinIno, out cElfFsVmo, out cElfReadLen) ||
            cElfReadLen != appCElfImgBytes ||
            !PicoProcessLauncher.FsReadRoVmo(ctx, cWinBinIno, out cWinFsVmo, out cWinReadLen) ||
            cWinReadLen != appCWinImgBytes {
            RevokeOptionalVmo(rustFsVmo)
            RevokeOptionalVmo(cElfFsVmo)
            RevokeOptionalVmo(cWinFsVmo)
            outCRustElfOk = 0xDEAD6A05UL
            return false
        }

        if !PicoProcessLauncher.PrepareSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes) {
            RevokeOptionalVmo(rustFsVmo)
            RevokeOptionalVmo(cElfFsVmo)
            RevokeOptionalVmo(cWinFsVmo)
            outCRustElfOk = 0xDEAD6A06UL
            return false
        }

        var rustCtrlVmo uint64 = 0UL
        var cElfCtrlVmo uint64 = 0UL
        var cWinCtrlVmo uint64 = 0UL
        if !CreateAndMapCtrlVmo(RustCtrlBase, out rustCtrlVmo) ||
            !CreateAndMapCtrlVmo(CElfCtrlBase, out cElfCtrlVmo) ||
            !CreateAndMapCtrlVmo(CWinCtrlBase, out cWinCtrlVmo) {
            UnmapAndRevokeCtrlVmo(rustCtrlVmo, RustCtrlBase)
            UnmapAndRevokeCtrlVmo(cElfCtrlVmo, CElfCtrlBase)
            UnmapAndRevokeCtrlVmo(cWinCtrlVmo, CWinCtrlBase)
            RevokeOptionalVmo(rustFsVmo)
            RevokeOptionalVmo(cElfFsVmo)
            RevokeOptionalVmo(cWinFsVmo)
            PicoProcessLauncher.ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)
            outCRustElfOk = 0xDEAD6A07UL
            return false
        }

        PicoProcessLauncher.InitControlVmo(
            RustCtrlBase,
            PicoLauncherProtocol.GuestKindLinuxElf64,
            tscHz,
            appRustImgBytes,
            rustDir,
            (48UL << 32) | 24UL,
            (160UL << 32) | 200UL,
            1UL,
            TitleRust0,
            TitleRust1
        )
        PicoProcessLauncher.InitControlVmo(
            CElfCtrlBase,
            PicoLauncherProtocol.GuestKindLinuxElf64,
            tscHz,
            appCElfImgBytes,
            linuxCDir,
            (112UL << 32) | 216UL,
            (164UL << 32) | 204UL,
            2UL,
            TitleCElf0,
            TitleCElf1
        )
        PicoProcessLauncher.InitControlVmo(
            CWinCtrlBase,
            PicoLauncherProtocol.GuestKindWin64Pe,
            tscHz,
            appCWinImgBytes,
            winCDir,
            (180UL << 32) | 404UL,
            (168UL << 32) | 208UL,
            3UL,
            TitleCWin0,
            TitleCWin1
        )

        var rustTask uint64 = 0UL
        var rustThread uint64 = 0UL
        var rustBootEp uint64 = 0UL
        var rustBootRing uint64 = 0UL
        var cElfTask uint64 = 0UL
        var cElfThread uint64 = 0UL
        var cElfBootEp uint64 = 0UL
        var cElfBootRing uint64 = 0UL
        var cWinTask uint64 = 0UL
        var cWinThread uint64 = 0UL
        var cWinBootEp uint64 = 0UL
        var cWinBootRing uint64 = 0UL

        let rustLaunchOk = PicoProcessLauncher.LaunchSharedPicoSandbox(
            ctx,
            0x4A010001UL,
            rustCtrlVmo,
            rustFsVmo,
            _rustPrivVmos,
            out rustTask,
            out rustThread,
            out rustBootEp,
            out rustBootRing
        )
        let cElfLaunchOk = if rustLaunchOk {
            PicoProcessLauncher.LaunchSharedPicoSandbox(
                ctx,
                0x4A020001UL,
                cElfCtrlVmo,
                cElfFsVmo,
                _cElfPrivVmos,
                out cElfTask,
                out cElfThread,
                out cElfBootEp,
                out cElfBootRing
            )
        } else {
            false
        }
        let cWinLaunchOk = if cElfLaunchOk {
            PicoProcessLauncher.LaunchSharedPicoSandbox(
                ctx,
                0x4A030001UL,
                cWinCtrlVmo,
                cWinFsVmo,
                _cWinPrivVmos,
                out cWinTask,
                out cWinThread,
                out cWinBootEp,
                out cWinBootRing
            )
        } else {
            false
        }

        if !rustLaunchOk || !cElfLaunchOk || !cWinLaunchOk {
            if !rustLaunchOk {
                RevokeOptionalVmo(rustFsVmo)
            }
            if !cElfLaunchOk {
                RevokeOptionalVmo(cElfFsVmo)
            }
            if !cWinLaunchOk {
                RevokeOptionalVmo(cWinFsVmo)
            }
            PicoProcessLauncher.TeardownSandbox(rustTask, rustThread, rustBootEp, rustBootRing, _rustPrivVmos)
            PicoProcessLauncher.TeardownSandbox(cElfTask, cElfThread, cElfBootEp, cElfBootRing, _cElfPrivVmos)
            PicoProcessLauncher.TeardownSandbox(cWinTask, cWinThread, cWinBootEp, cWinBootRing, _cWinPrivVmos)
            UnmapAndRevokeCtrlVmo(rustCtrlVmo, RustCtrlBase)
            UnmapAndRevokeCtrlVmo(cElfCtrlVmo, CElfCtrlBase)
            UnmapAndRevokeCtrlVmo(cWinCtrlVmo, CWinCtrlBase)
            PicoProcessLauncher.ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)
            outCRustElfOk = 0xDEAD6A08UL
            return false
        }

        let rustReady = PicoProcessLauncher.WaitForControlStatus(RustCtrlBase, rustBootEp, rustThread)
        let cElfReady = PicoProcessLauncher.WaitForControlStatus(CElfCtrlBase, cElfBootEp, cElfThread)
        let cWinReady = PicoProcessLauncher.WaitForControlStatus(CWinCtrlBase, cWinBootEp, cWinThread)

        var errCode uint64 = 0UL
        var compFrameHash uint64 = 0UL
        if !rustReady {
            errCode = BuildChildDiagCode(RustCtrlBase, 0xDEAD6100UL)
        } else if !cElfReady {
            errCode = BuildChildDiagCode(CElfCtrlBase, 0xDEAD6200UL)
        } else if !cWinReady {
            errCode = BuildChildDiagCode(CWinCtrlBase, 0xDEAD6300UL)
        } else {
            if !VerifySandboxMetrics(RustCtrlBase, PicoLauncherProtocol.TagRustStd, ExpectedRustDigest) {
                errCode = 0xDEAD6A12UL
            } else if !VerifySandboxMetrics(CElfCtrlBase, PicoLauncherProtocol.TagClangC, ExpectedCElfDigest) {
                errCode = 0xDEAD6A22UL
            } else if !VerifySandboxMetrics(CWinCtrlBase, PicoLauncherProtocol.TagWin64C, ExpectedCWinDigest) {
                errCode = 0xDEAD6A32UL
            } else if !PicoProcessLauncher.QueryCompositorForeignFrame(ctx, 3UL, out compFrameHash) {
                errCode = 0xDEAD6A40UL
            } else if !VerifyThreeWindowGopReadback(gopRoVmo, gopByteLen, gopWidth, gopHeight, gopStride, gopFormat) {
                errCode = 0xDEAD6A41UL
            }
        }

        SipAbi.WriteU64(RustCtrlBase + PicoLauncherProtocol.OffQuitGate, 1UL)
        SipAbi.WriteU64(CElfCtrlBase + PicoLauncherProtocol.OffQuitGate, 1UL)
        SipAbi.WriteU64(CWinCtrlBase + PicoLauncherProtocol.OffQuitGate, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(rustBootEp)
        let _ = SipAbi.RingSignal(cElfBootEp)
        let _ = SipAbi.RingSignal(cWinBootEp)

        var wIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, rustThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        let _ = SipAbi.WaitSetWait(0UL, cElfThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        let _ = SipAbi.WaitSetWait(0UL, cWinThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()

        let rustDiag = BuildChildDiagCode(RustCtrlBase, 0xDEAD6100UL)
        let cElfDiag = BuildChildDiagCode(CElfCtrlBase, 0xDEAD6200UL)
        let cWinDiag = BuildChildDiagCode(CWinCtrlBase, 0xDEAD6300UL)
        let rustFinalSt = SipAbi.ReadU64(RustCtrlBase + PicoLauncherProtocol.OffStatus)
        let rustExit = SipAbi.ReadU64(RustCtrlBase + PicoLauncherProtocol.OffGuestExitCode)
        let cElfFinalSt = SipAbi.ReadU64(CElfCtrlBase + PicoLauncherProtocol.OffStatus)
        let cElfExit = SipAbi.ReadU64(CElfCtrlBase + PicoLauncherProtocol.OffGuestExitCode)
        let cWinFinalSt = SipAbi.ReadU64(CWinCtrlBase + PicoLauncherProtocol.OffStatus)
        let cWinExit = SipAbi.ReadU64(CWinCtrlBase + PicoLauncherProtocol.OffGuestExitCode)

        PicoProcessLauncher.TeardownSandbox(rustTask, rustThread, rustBootEp, rustBootRing, _rustPrivVmos)
        PicoProcessLauncher.TeardownSandbox(cElfTask, cElfThread, cElfBootEp, cElfBootRing, _cElfPrivVmos)
        PicoProcessLauncher.TeardownSandbox(cWinTask, cWinThread, cWinBootEp, cWinBootRing, _cWinPrivVmos)
        UnmapAndRevokeCtrlVmo(rustCtrlVmo, RustCtrlBase)
        UnmapAndRevokeCtrlVmo(cElfCtrlVmo, CElfCtrlBase)
        UnmapAndRevokeCtrlVmo(cWinCtrlVmo, CWinCtrlBase)
        PicoProcessLauncher.ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)

        if errCode != 0UL {
            outCRustElfOk = if !rustReady {
                rustDiag
            } else {
                errCode
            }
            outCWin64PeOk = cWinDiag
            outCRustFsOk = cElfDiag
            return false
        }
        if rustFinalSt != 2UL || rustExit != 0UL {
            outCRustElfOk = 0xDEAD6A50UL
            return false
        }
        if cElfFinalSt != 2UL || cElfExit != 0UL {
            outCRustElfOk = 0xDEAD6A51UL
            return false
        }
        if cWinFinalSt != 2UL || cWinExit != 0UL {
            outCRustElfOk = 0xDEAD6A52UL
            return false
        }

        if !VerifyColdRemountPersistence(ctx, rustDir, linuxCDir, winCDir) {
            outCRustElfOk = 0xDEAD6A60UL
            return false
        }

        outCRustElfOk = 1UL
        outCWin64PeOk = 1UL
        outCRustFsOk = 1UL
        outCRustFrameHash = compFrameHash
        return true
    }

    /// Verifies sandbox completion digest, >= 2 worker threads, >= 1 presented frame, >= 1 traversal denial, and >= 2 written files.
    /// @param ctrlBase Mapped launcher control VMO virtual base.
    /// @param expectedTag Expected 8-byte ASCII completion tag in DigestLo.
    /// @param expectedDigest Expected deterministic 64-bit digest in DigestHi.
    /// @returns True when every runtime metric matches.
    private func VerifySandboxMetrics(ctrlBase uint64, expectedTag uint64, expectedDigest uint64) bool {
        let digLo = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffDigestLo)
        let digHi = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffDigestHi)
        let threads = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffSpawnedThreads)
        let frames = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffPresentedFrames)
        let denials = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffTraversalDenied)
        let written = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffWrittenFiles)
        return digLo == expectedTag &&
            digHi == expectedDigest &&
            threads >= 2UL &&
            frames >= 1UL &&
            denials >= 1UL &&
            written >= 2UL
    }

    /// Forces a cold BasaltFS v2 remount from NVMe and verifies persisted outputs and deleted temp files for all three apps.
    /// @param ctx Active shell execution context.
    /// @param rustDir Capability-scoped directory inode for APPRUST.ELF.
    /// @param linuxCDir Capability-scoped directory inode for APPCELF.ELF.
    /// @param winCDir Capability-scoped directory inode for APPCWIN.EXE.
    /// @returns True when all three persisted outputs match byte-for-byte and all three unlinked temp files are absent.
    private func VerifyColdRemountPersistence(ctx ShellContext, rustDir uint32, linuxCDir uint32, winCDir uint32) bool {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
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
            return false
        }

        if !VerifyPersistedFile16(
            ctx,
            rustDir,
            FileRustOut0,
            FileRustOut1,
            PicoLauncherProtocol.TagRustStd,
            ExpectedRustDigest
        ) {
            return false
        }
        if !VerifyFileAbsent(ctx, rustDir, FileRustTmp0, FileRustTmp1) {
            return false
        }

        if !VerifyPersistedFile16(
            ctx,
            linuxCDir,
            FileCLinuxOut0,
            FileCLinuxOut1,
            PicoLauncherProtocol.TagClangC,
            ExpectedCElfDigest
        ) {
            return false
        }
        if !VerifyFileAbsent(ctx, linuxCDir, FileCTmp0, FileCTmp1) {
            return false
        }

        if !VerifyPersistedFile16(
            ctx,
            winCDir,
            FileCWinOut0,
            FileCWinOut1,
            PicoLauncherProtocol.TagWin64C,
            ExpectedCWinDigest
        ) {
            return false
        }
        if !VerifyFileAbsent(ctx, winCDir, FileWinTmp0, FileWinTmp1) {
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
    /// @returns True when the file exists, has length 16, and matches both words.
    private func VerifyPersistedFile16(
        ctx ShellContext,
        dirInode uint32,
        name0 uint64,
        name1 uint64,
        expectedLo uint64,
        expectedHi uint64
    ) bool {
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
            return false
        }
        var roVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctx.FsEp, out roVmo) {
            return false
        }
        if r1 != 16UL {
            let _ = SipAbi.CapRevoke(roVmo, 1UL)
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
        return ok
    }

    /// Verifies that an unlinked temporary filename does not exist in <paramref name="dirInode"/> after cold remount.
    /// @param ctx Active shell execution context.
    /// @param dirInode Parent directory inode identifier.
    /// @param name0 First 8-byte ASCII filename chunk.
    /// @param name1 Second 8-byte ASCII filename chunk.
    /// @returns True when FsOpReadFileRoVmo returns RpcErrNotFound confirming the file is absent.
    private func VerifyFileAbsent(ctx ShellContext, dirInode uint32, name0 uint64, name1 uint64) bool {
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
        if st == SipServiceProtocol.RpcOk {
            var roVmo uint64 = 0UL
            if SipServiceProtocol.RecvHandleBlocking(ctx.FsEp, out roVmo) {
                let _ = SipAbi.CapRevoke(roVmo, 1UL)
            }
            return false
        }
        return st == SipServiceProtocol.RpcErrNotFound
    }

    /// Verifies read-only UEFI GOP WC pixel parity across the top bar, background, Rust XOR tile, Linux C XOR tile, and Win64 C header bar.
    /// @param gopRoVmo Read-only derived GOP VMO grant handle.
    /// @param gopByteLen Total byte length of the GOP VMO.
    /// @param gopWidth Visible GOP horizontal resolution.
    /// @param gopHeight Visible GOP vertical resolution.
    /// @param gopStride GOP scanline stride in 32-bit pixels.
    /// @param gopFormat UEFI GOP pixel format (0=RGBX, 1=BGRX).
    /// @returns True when all five sampled GOP pixels match expected Wave 4A colors.
    private func VerifyThreeWindowGopReadback(
        gopRoVmo uint64,
        gopByteLen uint64,
        gopWidth uint32,
        gopHeight uint32,
        gopStride uint32,
        gopFormat uint32
    ) bool {
        if gopRoVmo == 0UL || gopByteLen < 4096UL || gopWidth < 640U || gopHeight < 480U || gopStride < gopWidth {
            return false
        }
        let mapLen = if gopByteLen > MaxGopVerifyBytes {
            MaxGopVerifyBytes
        } else {
            gopByteLen
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, gopRoVmo, GopVerifyBase, 0UL, mapLen, SipAbi.ProtRead, out mapped) != 0L {
            return false
        }
        SipAbi.MemoryFence()

        let pxTopBar = ReadGopPixelRgb24(8U, 8U, gopStride, gopFormat)
        let pxBg = ReadGopPixelRgb24(8U, 40U, gopStride, gopFormat)
        let pxRustXor = ReadGopPixelRgb24(38U, 62U, gopStride, gopFormat)
        let pxCElfXor = ReadGopPixelRgb24(232U, 128U, gopStride, gopFormat)
        let pxCWinHdr = ReadGopPixelRgb24(424U, 200U, gopStride, gopFormat)

        let _ = SipAbi.VmoUnmap(0UL, gopRoVmo, GopVerifyBase, 0UL, mapLen)
        return pxTopBar == 0x001E293BU &&
            pxBg == 0x00141A24U &&
            pxRustXor == 0x003319FFU &&
            pxCElfXor == 0x006C441CU &&
            pxCWinHdr == 0x00233B45U
    }

    /// Reads one pixel from the mapped GOP framebuffer and normalizes its 24-bit RGB channels into 0x00RRGGBB format.
    /// @param x Pixel X coordinate.
    /// @param y Pixel Y coordinate.
    /// @param gopStride Scanline stride in 32-bit pixels.
    /// @param gopFormat UEFI GOP pixel format (0=RGBX, 1=BGRX).
    /// @returns Normalized 24-bit 0x00RRGGBB color value.
    private func ReadGopPixelRgb24(x uint32, y uint32, gopStride uint32, gopFormat uint32) uint32 {
        let off = ((uint64(y) * uint64(gopStride)) + uint64(x)) * 4UL
        let raw = SipAbi.ReadU32(GopVerifyBase + off)
        if gopFormat == 1U {
            return raw & 0x00FFFFFFU
        }
        let r = raw & 0xFFU
        let g = (raw >> 8) & 0xFFU
        let b = (raw >> 16) & 0xFFU
        return (r << 16) | (g << 8) | b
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
