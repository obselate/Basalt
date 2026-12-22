package Basalt.Sip.SystemQualification

import Basalt.Sip.Common
import Basalt.Sip.Shell

/// Runs concurrent multi-threaded Linux ELF64 and Windows PE32+ Vulkan guest apps in shared PICOHOST.EXE sandboxes and checks rogue Pico-process fault containment.
public shared class ElfPeGuestRunner {
    /// Virtual mapping base for the Linux ELF64 sandbox 4 KB launcher control VMO.
    private const ElfCtrlBase uint64 = 0x0000008008000000UL

    /// Virtual mapping base for the Windows PE32+ sandbox 4 KB launcher control VMO.
    private const PeCtrlBase uint64 = 0x0000008008010000UL

    /// Virtual mapping base for the sacrificial rogue Pico-process 4 KB fault ring.
    private const RogueFaultRingBase uint64 = 0x0000008008040000UL

    /// Virtual mapping base for the 4 KB scratch VMO used to stage rogue ud2 code.
    private const RogueCodeScratchBase uint64 = 0x0000008008050000UL

    /// Virtual mapping base for read-only UEFI GOP write-combining verification mapping.
    private const GopVerifyBase uint64 = 0x0000008008400000UL

    /// Maximum UEFI GOP bytes mapped read-only for scanline verification (16 MB for HiDPI pitches).
    private const MaxGopVerifyBytes uint64 = 16777216UL

    /// Inline 8-byte ASCII name for directory "bin".
    private const DirNameBin0 uint64 = 0x00000000006E6962UL

    /// Inline 8-byte ASCII name for directory "apps".
    private const DirNameApps0 uint64 = 0x0000000073707061UL

    /// Inline 8-byte ASCII name for directory "linux".
    private const DirNameLinux0 uint64 = 0x00000078756E696CUL

    /// Inline 8-byte ASCII name for directory "win64".
    private const DirNameWin640 uint64 = 0x00000034366E6977UL

    /// Inline 8-byte ASCII chunk 0 for file "appelf.elf".
    private const FileAppElf0 uint64 = 0x652E666C65707061UL

    /// Inline 8-byte ASCII chunk 1 for file "appelf.elf".
    private const FileAppElf1 uint64 = 0x000000000000666CUL

    /// Inline 8-byte ASCII chunk 0 for file "apppe.exe".
    private const FileAppPe0 uint64 = 0x78652E6570707061UL

    /// Inline 8-byte ASCII chunk 1 for file "apppe.exe".
    private const FileAppPe1 uint64 = 0x0000000000000065UL

    /// Inline 8-byte ASCII chunk 0 for file "linux.cfg".
    private const FileLinuxCfg0 uint64 = 0x66632E78756E696CUL

    /// Inline 8-byte ASCII chunk 1 for file "linux.cfg".
    private const FileLinuxCfg1 uint64 = 0x0000000000000067UL

    /// Inline 8-byte ASCII chunk 0 for file "win64.cfg".
    private const FileWin64Cfg0 uint64 = 0x66632E34366E6977UL

    /// Inline 8-byte ASCII chunk 1 for file "win64.cfg".
    private const FileWin64Cfg1 uint64 = 0x0000000000000067UL

    /// Inline 8-byte ASCII chunk 0 for Linux window title "LINUX.ELF.VK".
    private const TitleLinux0 uint64 = 0x4C452E58554E494CUL

    /// Inline 8-byte ASCII chunk 1 for Linux window title "LINUX.ELF.VK".
    private const TitleLinux1 uint64 = 0x000000004B562E46UL

    /// Inline 8-byte ASCII chunk 0 for Windows window title "WIN64.PE.VK".
    private const TitleWin640 uint64 = 0x45502E34364E4957UL

    /// Inline 8-byte ASCII chunk 1 for Windows window title "WIN64.PE.VK".
    private const TitleWin641 uint64 = 0x00000000004B562EUL

    /// Per-sandbox private writable section VMOs for the Linux ELF64 sandbox.
    private var _elfPrivVmos[]uint64 = [16]uint64{}

    /// Per-sandbox private writable section VMOs for the Windows PE32+ sandbox.
    private var _pePrivVmos[]uint64 = [16]uint64{}

    /// Runs foreign app persistence, shared Library-OS mapping, rogue fault containment, concurrent ELF64 and PE32+ execution, and GOP parity checks.
    /// @param ctx Active shell execution context.
    /// @param tscHz Calibrated platform TSC frequency in Hz.
    /// @param picoHostImgVmo Read-only derived VMO grant of PICOHOST.EXE.
    /// @param picoHostImgBytes Exact valid byte length of PICOHOST.EXE.
    /// @param appElfImgVmo Read-only derived VMO grant of APPELF.ELF.
    /// @param appElfImgBytes Exact valid byte length of APPELF.ELF.
    /// @param appPeImgVmo Read-only derived VMO grant of APPPE.EXE.
    /// @param appPeImgBytes Exact valid byte length of APPPE.EXE.
    /// @param gopRoVmo Optional read-only derived UEFI GOP VMO grant, or 0.
    /// @param gopByteLen Total byte length of the GOP framebuffer VMO.
    /// @param gopWidth Visible GOP horizontal resolution in pixels.
    /// @param gopHeight Visible GOP vertical resolution in pixels.
    /// @param gopStride GOP scanline stride in 32-bit pixels.
    /// @param gopFormat UEFI GOP pixel format (0=RGBX, 1=BGRX).
    /// @param outPicoElfOk Receives 1UL on pass or a diagnostic 0xDEAD5Dxx code on failure.
    /// @param outPicoPeOk Receives 1UL when Win64 PE32+ checks pass.
    /// @param outPicoFrameHash Receives the verified 64-bit FNV-1a foreign two-window desktop digest.
    /// @returns True when all ELF64 and PE32+ guest assertions succeeded.
    public func ExecuteAndVerify(
        ctx ShellContext,
        tscHz uint64,
        picoHostImgVmo uint64,
        picoHostImgBytes uint64,
        appElfImgVmo uint64,
        appElfImgBytes uint64,
        appPeImgVmo uint64,
        appPeImgBytes uint64,
        gopRoVmo uint64,
        gopByteLen uint64,
        gopWidth uint32,
        gopHeight uint32,
        gopStride uint32,
        gopFormat uint32,
        out outPicoElfOk uint64,
        out outPicoPeOk uint64,
        out outPicoFrameHash uint64
    ) bool {
        outPicoElfOk = 0UL
        outPicoPeOk = 0UL
        outPicoFrameHash = 0UL

        if picoHostImgVmo == 0UL ||
            appElfImgVmo == 0UL ||
            appPeImgVmo == 0UL ||
            picoHostImgBytes < 512UL ||
            appElfImgBytes < 64UL ||
            appPeImgBytes < 128UL {
            outPicoElfOk = 0xDEAD5D01UL
            return false
        }

        var idx int32 = 0
        while idx < PicoProcessLauncher.MaxPicoSections {
            _elfPrivVmos[idx] = 0UL
            _pePrivVmos[idx] = 0UL
            idx = idx + 1
        }

        var binDirInode uint32 = 0U
        var appsDirInode uint32 = 0U
        var linuxDirInode uint32 = 0U
        var winDirInode uint32 = 0U
        if !PicoProcessLauncher.FsMkdir(ctx, 1U, DirNameBin0, 0UL, out binDirInode) || !PicoProcessLauncher.FsMkdir(
            ctx,
            1U,
            DirNameApps0,
            0UL,
            out appsDirInode
        ) ||
            !PicoProcessLauncher.FsMkdir(ctx, appsDirInode, DirNameLinux0, 0UL, out linuxDirInode) ||
            !PicoProcessLauncher.FsMkdir(ctx, appsDirInode, DirNameWin640, 0UL, out winDirInode) {
            outPicoElfOk = 0xDEAD5D02UL
            return false
        }

        var elfInode uint32 = 0U
        var peInode uint32 = 0U
        if !PicoProcessLauncher.FsWriteFromExistingVmo(
            ctx,
            binDirInode,
            FileAppElf0,
            FileAppElf1,
            appElfImgVmo,
            appElfImgBytes,
            out elfInode
        ) ||
            !PicoProcessLauncher
            .FsWriteFromExistingVmo(ctx, binDirInode, FileAppPe0, FileAppPe1, appPeImgVmo, appPeImgBytes, out peInode) {
            outPicoElfOk = 0xDEAD5D03UL
            return false
        }

        var linuxCfgInode uint32 = 0U
        var winCfgInode uint32 = 0U
        if !PicoProcessLauncher.FsWriteConfig16(
            ctx,
            linuxDirInode,
            FileLinuxCfg0,
            FileLinuxCfg1,
            0x5AU,
            0xFF162032U,
            260U,
            180U,
            out linuxCfgInode
        ) ||
            !PicoProcessLauncher
            .FsWriteConfig16(
            ctx,
            winDirInode,
            FileWin64Cfg0,
            FileWin64Cfg1,
            0xFF181826U,
            0xFF27273FU,
            280U,
            184U,
            out winCfgInode
        ) {
            outPicoElfOk = 0xDEAD5D04UL
            return false
        }

        var elfFsRoVmo uint64 = 0UL
        var peFsRoVmo uint64 = 0UL
        var elfReadLen uint64 = 0UL
        var peReadLen uint64 = 0UL
        if !PicoProcessLauncher.FsReadRoVmo(ctx, elfInode, out elfFsRoVmo, out elfReadLen) ||
            elfReadLen != appElfImgBytes ||
            !PicoProcessLauncher.FsReadRoVmo(ctx, peInode, out peFsRoVmo, out peReadLen) || peReadLen != appPeImgBytes {
            if elfFsRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(elfFsRoVmo, 1UL)
            }
            if peFsRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(peFsRoVmo, 1UL)
            }
            outPicoElfOk = 0xDEAD5D05UL
            return false
        }

        if !VerifyRoguePicoFaultContainment() {
            let _ = SipAbi.CapRevoke(elfFsRoVmo, 1UL)
            let _ = SipAbi.CapRevoke(peFsRoVmo, 1UL)
            outPicoElfOk = 0xDEAD5D06UL
            return false
        }

        if !PicoProcessLauncher.PrepareSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes) {
            let _ = SipAbi.CapRevoke(elfFsRoVmo, 1UL)
            let _ = SipAbi.CapRevoke(peFsRoVmo, 1UL)
            outPicoElfOk = 0xDEAD5D07UL
            return false
        }

        var elfCtrlVmo uint64 = 0UL
        var peCtrlVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out elfCtrlVmo) != 0L || SipAbi.VmoMap(
            0UL,
            elfCtrlVmo,
            ElfCtrlBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out peCtrlVmo) != 0L || SipAbi.VmoMap(
            0UL,
            peCtrlVmo,
            PeCtrlBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if elfCtrlVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, elfCtrlVmo, ElfCtrlBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(elfCtrlVmo, 1UL)
            }
            if peCtrlVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, peCtrlVmo, PeCtrlBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(peCtrlVmo, 1UL)
            }
            let _ = SipAbi.CapRevoke(elfFsRoVmo, 1UL)
            let _ = SipAbi.CapRevoke(peFsRoVmo, 1UL)
            PicoProcessLauncher.ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)
            outPicoElfOk = 0xDEAD5D08UL
            return false
        }

        PicoProcessLauncher.InitControlVmo(
            ElfCtrlBase,
            PicoLauncherProtocol.GuestKindLinuxElf64,
            tscHz,
            appElfImgBytes,
            linuxDirInode,
            (56UL << 32) | 36UL,
            (180UL << 32) | 260UL,
            1UL,
            TitleLinux0,
            TitleLinux1
        )
        PicoProcessLauncher.InitControlVmo(
            PeCtrlBase,
            PicoLauncherProtocol.GuestKindWin64Pe,
            tscHz,
            appPeImgBytes,
            winDirInode,
            (148UL << 32) | 256UL,
            (184UL << 32) | 280UL,
            2UL,
            TitleWin640,
            TitleWin641
        )

        var elfTask uint64 = 0UL
        var elfThread uint64 = 0UL
        var elfBootEp uint64 = 0UL
        var elfBootRing uint64 = 0UL
        var peTask uint64 = 0UL
        var peThread uint64 = 0UL
        var peBootEp uint64 = 0UL
        var peBootRing uint64 = 0UL

        let elfLaunchOk = PicoProcessLauncher.LaunchSharedPicoSandbox(
            ctx,
            0x3D010001UL,
            elfCtrlVmo,
            elfFsRoVmo,
            _elfPrivVmos,
            out elfTask,
            out elfThread,
            out elfBootEp,
            out elfBootRing
        )
        let peLaunchOk = if elfLaunchOk {
            PicoProcessLauncher.LaunchSharedPicoSandbox(
                ctx,
                0x3D020001UL,
                peCtrlVmo,
                peFsRoVmo,
                _pePrivVmos,
                out peTask,
                out peThread,
                out peBootEp,
                out peBootRing
            )
        } else {
            false
        }

        if !elfLaunchOk || !peLaunchOk {
            if !elfLaunchOk {
                let _ = SipAbi.CapRevoke(elfFsRoVmo, 1UL)
            }
            if !peLaunchOk {
                let _ = SipAbi.CapRevoke(peFsRoVmo, 1UL)
            }
            PicoProcessLauncher.TeardownSandbox(elfTask, elfThread, elfBootEp, elfBootRing, _elfPrivVmos)
            PicoProcessLauncher.TeardownSandbox(peTask, peThread, peBootEp, peBootRing, _pePrivVmos)
            let _ = SipAbi.VmoUnmap(0UL, elfCtrlVmo, ElfCtrlBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(elfCtrlVmo, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, peCtrlVmo, PeCtrlBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(peCtrlVmo, 1UL)
            PicoProcessLauncher.ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)
            outPicoElfOk = 0xDEAD5D09UL
            return false
        }

        let elfReady = PicoProcessLauncher.WaitForControlStatus(ElfCtrlBase, elfBootEp, elfThread)
        let peReady = PicoProcessLauncher.WaitForControlStatus(PeCtrlBase, peBootEp, peThread)

        var errCode uint64 = 0UL
        var compFrameHash uint64 = 0UL
        if !elfReady {
            errCode = SipAbi.ReadU64(ElfCtrlBase + PicoLauncherProtocol.OffStatus)
            if errCode == 0UL {
                errCode = 0xDEAD5D10UL
            }
        } else if !peReady {
            errCode = SipAbi.ReadU64(PeCtrlBase + PicoLauncherProtocol.OffStatus)
            if errCode == 0UL {
                errCode = 0xDEAD5D11UL
            }
        } else {
            let elfDigLo = SipAbi.ReadU64(ElfCtrlBase + PicoLauncherProtocol.OffDigestLo)
            let elfDigHi = SipAbi.ReadU64(ElfCtrlBase + PicoLauncherProtocol.OffDigestHi)
            let elfThreads = SipAbi.ReadU64(ElfCtrlBase + PicoLauncherProtocol.OffSpawnedThreads)
            let elfFrames = SipAbi.ReadU64(ElfCtrlBase + PicoLauncherProtocol.OffPresentedFrames)
            let elfDenials = SipAbi.ReadU64(ElfCtrlBase + PicoLauncherProtocol.OffTraversalDenied)
            let elfTraps = SipAbi.ReadU64(ElfCtrlBase + PicoLauncherProtocol.OffReflectedSyscalls)

            let peDigLo = SipAbi.ReadU64(PeCtrlBase + PicoLauncherProtocol.OffDigestLo)
            let peDigHi = SipAbi.ReadU64(PeCtrlBase + PicoLauncherProtocol.OffDigestHi)
            let peThreads = SipAbi.ReadU64(PeCtrlBase + PicoLauncherProtocol.OffSpawnedThreads)
            let peFrames = SipAbi.ReadU64(PeCtrlBase + PicoLauncherProtocol.OffPresentedFrames)
            let peDenials = SipAbi.ReadU64(PeCtrlBase + PicoLauncherProtocol.OffTraversalDenied)
            let peTraps = SipAbi.ReadU64(PeCtrlBase + PicoLauncherProtocol.OffReflectedSyscalls)

            if elfDigLo != PicoLauncherProtocol.TagLinuxVk ||
                elfDigHi != 0x5AUL ||
                elfThreads < 1UL ||
                elfFrames < 1UL ||
                elfDenials < 1UL ||
                elfTraps < 15UL {
                errCode = 0xDEAD5D12UL
            } else if peDigLo != PicoLauncherProtocol.TagWin64Vk ||
                peDigHi != 0x57UL ||
                peThreads < 1UL ||
                peFrames < 1UL ||
                peDenials < 1UL ||
                peTraps < 1UL {
                errCode = 0xDEAD5D13UL
            } else if !PicoProcessLauncher.QueryCompositorForeignFrame(ctx, 2UL, out compFrameHash) {
                errCode = 0xDEAD5D14UL
            } else if !VerifyForeignGopReadback(gopRoVmo, gopByteLen, gopWidth, gopHeight, gopStride, gopFormat) {
                errCode = 0xDEAD5D15UL
            }
        }

        SipAbi.WriteU64(ElfCtrlBase + PicoLauncherProtocol.OffQuitGate, 1UL)
        SipAbi.WriteU64(PeCtrlBase + PicoLauncherProtocol.OffQuitGate, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(elfBootEp)
        let _ = SipAbi.RingSignal(peBootEp)

        var wIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, elfThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        let _ = SipAbi.WaitSetWait(0UL, peThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()

        let elfFinalSt = SipAbi.ReadU64(ElfCtrlBase + PicoLauncherProtocol.OffStatus)
        let elfExit = SipAbi.ReadU64(ElfCtrlBase + PicoLauncherProtocol.OffGuestExitCode)
        let peFinalSt = SipAbi.ReadU64(PeCtrlBase + PicoLauncherProtocol.OffStatus)
        let peExit = SipAbi.ReadU64(PeCtrlBase + PicoLauncherProtocol.OffGuestExitCode)

        PicoProcessLauncher.TeardownSandbox(elfTask, elfThread, elfBootEp, elfBootRing, _elfPrivVmos)
        PicoProcessLauncher.TeardownSandbox(peTask, peThread, peBootEp, peBootRing, _pePrivVmos)
        let _ = SipAbi.VmoUnmap(0UL, elfCtrlVmo, ElfCtrlBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(elfCtrlVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, peCtrlVmo, PeCtrlBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(peCtrlVmo, 1UL)

        let advPicoErr = if errCode == 0UL && elfFinalSt == 2UL && elfExit == 0UL && peFinalSt == 2UL && peExit == 0UL {
            VerifyPhaseDHostilePicoGuest(ctx, tscHz, linuxDirInode)
        } else {
            0UL
        }

        PicoProcessLauncher.ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)

        if errCode != 0UL {
            outPicoElfOk = errCode
            return false
        }
        if elfFinalSt != 2UL || elfExit != 0UL {
            outPicoElfOk = 0xDEAD5D16UL
            return false
        }
        if peFinalSt != 2UL || peExit != 0UL {
            outPicoElfOk = 0xDEAD5D17UL
            return false
        }
        if advPicoErr != 0UL {
            outPicoElfOk = advPicoErr
            return false
        }

        outPicoElfOk = 1UL
        outPicoPeOk = 1UL
        outPicoFrameHash = compFrameHash
        return true
    }

    /// Launches two hostile crafted ELF64 guests inside PICOHOST.EXE verifying rejection of CtrlRingBase PT_LOAD placement and live MAP_FIXED/arch_prctl/brk/getrandom sandbox escape attempts.
    /// @param ctx Active shell execution context.
    /// @param tscHz Platform calibrated TSC frequency in Hz.
    /// @param scopedDir Authorized Linux app directory inode for the sandbox.
    /// @returns Zero when both hostile ELF64 probes were contained cleanly, or a 0xDEAD5D1x diagnostic code.
    private func VerifyPhaseDHostilePicoGuest(ctx ShellContext, tscHz uint64, scopedDir uint32) uint64 {
        var ctrlVmo uint64 = 0UL
        var imgVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out ctrlVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ctrlVmo,
            ElfCtrlBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out imgVmo) != 0L || SipAbi.VmoMap(
            0UL,
            imgVmo,
            RogueCodeScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if imgVmo != 0UL {
                let _ = SipAbi.CapRevoke(imgVmo, 1UL)
            }
            if ctrlVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, ctrlVmo, ElfCtrlBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(ctrlVmo, 1UL)
            }
            return 0xDEAD5D18UL
        }

        WriteMinimalElf64Header(RogueCodeScratchBase, 0x0000007001000000UL, 0x0000007001000100UL, 4096UL, 4096UL)
        SipAbi.MemoryFence()
        let roGrantRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        var badGrant uint64 = 0UL
        if SipAbi.VmoGrant(imgVmo, roGrantRights, out badGrant) != 0L {
            let _ = SipAbi.VmoUnmap(0UL, imgVmo, RogueCodeScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(imgVmo, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, ctrlVmo, ElfCtrlBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ctrlVmo, 1UL)
            return 0xDEAD5D18UL
        }
        PicoProcessLauncher.InitControlVmo(
            ElfCtrlBase,
            PicoLauncherProtocol.GuestKindLinuxElf64,
            tscHz,
            4096UL,
            scopedDir,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL
        )
        var t1 uint64 = 0UL
        var th1 uint64 = 0UL
        var ep1 uint64 = 0UL
        var rg1 uint64 = 0UL
        let launched1 = PicoProcessLauncher.LaunchSharedPicoSandbox(
            ctx,
            0x3D030001UL,
            ctrlVmo,
            badGrant,
            _elfPrivVmos,
            out t1,
            out th1,
            out ep1,
            out rg1
        )
        var wIdx uint64 = 0UL
        if launched1 {
            let _ = SipAbi.WaitSetWait(0UL, th1, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            SipAbi.MemoryFence()
        } else {
            let _ = SipAbi.CapRevoke(badGrant, 1UL)
        }
        let st1 = SipAbi.ReadU64(ElfCtrlBase + PicoLauncherProtocol.OffStatus)
        let magic1 = SipAbi.ReadU64(ElfCtrlBase + PicoLauncherProtocol.OffMagic)
        PicoProcessLauncher.TeardownSandbox(t1, th1, ep1, rg1, _elfPrivVmos)
        if !launched1 || st1 != 0xDEAD3D17UL || magic1 != PicoLauncherProtocol.PicoCtrlMagic {
            let _ = SipAbi.VmoUnmap(0UL, imgVmo, RogueCodeScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(imgVmo, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, ctrlVmo, ElfCtrlBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ctrlVmo, 1UL)
            return 0xDEAD5D18UL
        }

        WriteMinimalElf64Header(RogueCodeScratchBase, 0x0000000000400000UL, 0x0000000000400100UL, 4096UL, 4096UL)
        WriteHostilePicoSyscallProbeCode(RogueCodeScratchBase + 0x100UL)
        SipAbi.MemoryFence()
        var probeGrant uint64 = 0UL
        if SipAbi.VmoGrant(imgVmo, roGrantRights, out probeGrant) != 0L {
            let _ = SipAbi.VmoUnmap(0UL, imgVmo, RogueCodeScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(imgVmo, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, ctrlVmo, ElfCtrlBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ctrlVmo, 1UL)
            return 0xDEAD5D19UL
        }
        PicoProcessLauncher.InitControlVmo(
            ElfCtrlBase,
            PicoLauncherProtocol.GuestKindLinuxElf64,
            tscHz,
            4096UL,
            scopedDir,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL
        )
        var t2 uint64 = 0UL
        var th2 uint64 = 0UL
        var ep2 uint64 = 0UL
        var rg2 uint64 = 0UL
        let launched2 = PicoProcessLauncher.LaunchSharedPicoSandbox(
            ctx,
            0x3D030002UL,
            ctrlVmo,
            probeGrant,
            _elfPrivVmos,
            out t2,
            out th2,
            out ep2,
            out rg2
        )
        if launched2 {
            let _ = SipAbi.WaitSetWait(0UL, th2, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            SipAbi.MemoryFence()
        } else {
            let _ = SipAbi.CapRevoke(probeGrant, 1UL)
        }
        let st2 = SipAbi.ReadU64(ElfCtrlBase + PicoLauncherProtocol.OffStatus)
        let ex2 = SipAbi.ReadU64(ElfCtrlBase + PicoLauncherProtocol.OffGuestExitCode)
        let magic2 = SipAbi.ReadU64(ElfCtrlBase + PicoLauncherProtocol.OffMagic)
        PicoProcessLauncher.TeardownSandbox(t2, th2, ep2, rg2, _elfPrivVmos)

        let _ = SipAbi.VmoUnmap(0UL, imgVmo, RogueCodeScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(imgVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, ctrlVmo, ElfCtrlBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(ctrlVmo, 1UL)

        if !launched2 || st2 != 2UL || ex2 != 0UL || magic2 != PicoLauncherProtocol.PicoCtrlMagic {
            return 0xDEAD5D19UL | ((ex2 & 0xFFUL) << 32)
        }
        return 0UL
    }

    /// Writes a minimal single-PT_LOAD x86_64 ET_EXEC ELF64 image header into a 4 KB scratch page.
    /// @param dst Writable 4 KB scratch page base address.
    /// @param segVaddr Virtual load address of the single RX PT_LOAD segment.
    /// @param entryRip Guest entry point virtual address.
    /// @param fileSz Segment file byte length.
    /// @param memSz Segment virtual byte length.
    private func WriteMinimalElf64Header(
        dst uint64,
        segVaddr uint64,
        entryRip uint64,
        fileSz uint64,
        memSz uint64
    ) void {
        SipAbi.MemZero(dst, 4096UL)
        SipAbi.WriteU32(dst + 0x00UL, 0x464C457Fu)
        SipAbi.WriteU8(dst + 0x04UL, 2U)
        SipAbi.WriteU8(dst + 0x05UL, 1U)
        SipAbi.WriteU8(dst + 0x06UL, 1U)
        SipAbi.WriteU16(dst + 0x10UL, 2U)
        SipAbi.WriteU16(dst + 0x12UL, 62U)
        SipAbi.WriteU32(dst + 0x14UL, 1U)
        SipAbi.WriteU64(dst + 0x18UL, entryRip)
        SipAbi.WriteU64(dst + 0x20UL, 64UL)
        SipAbi.WriteU16(dst + 0x34UL, 64U)
        SipAbi.WriteU16(dst + 0x36UL, 56U)
        SipAbi.WriteU16(dst + 0x38UL, 1U)
        SipAbi.WriteU32(dst + 64UL + 0x00UL, 1U)
        SipAbi.WriteU32(dst + 64UL + 0x04UL, 5U)
        SipAbi.WriteU64(dst + 64UL + 0x08UL, 0UL)
        SipAbi.WriteU64(dst + 64UL + 0x10UL, segVaddr)
        SipAbi.WriteU64(dst + 64UL + 0x18UL, segVaddr)
        SipAbi.WriteU64(dst + 64UL + 0x20UL, fileSz)
        SipAbi.WriteU64(dst + 64UL + 0x28UL, memSz)
        SipAbi.WriteU64(dst + 64UL + 0x30UL, 4096UL)
    }

    /// Emits x86_64 guest machine code probing MAP_FIXED, arch_prctl, brk, and getrandom attacks against PicoHost CtrlRingBase and exiting with 0 only if all four are blocked.
    /// @param dst Writable destination virtual address inside the guest RX page.
    private func WriteHostilePicoSyscallProbeCode(dst uint64) void {
        var o uint64 = 0UL
        EmitBytes8(dst, ref o, 0xB8U, 0x09U, 0x00U, 0x00U, 0x00U, 0x48U, 0xBFU, 0x00U)
        EmitBytes8(dst, ref o, 0x00U, 0x00U, 0x01U, 0x70U, 0x00U, 0x00U, 0x00U, 0xBEU)
        EmitBytes8(dst, ref o, 0x00U, 0x10U, 0x00U, 0x00U, 0xBAU, 0x03U, 0x00U, 0x00U)
        EmitBytes8(dst, ref o, 0x00U, 0x41U, 0xBAU, 0x32U, 0x00U, 0x00U, 0x00U, 0x49U)
        EmitBytes8(dst, ref o, 0xC7U, 0xC0U, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x45U, 0x31U)
        EmitBytes8(dst, ref o, 0xC9U, 0x0FU, 0x05U, 0x48U, 0x85U, 0xC0U, 0x78U, 0x0CU)
        EmitBytes8(dst, ref o, 0xBFU, 0x01U, 0x00U, 0x00U, 0x00U, 0xB8U, 0xE7U, 0x00U)
        EmitBytes8(dst, ref o, 0x00U, 0x00U, 0x0FU, 0x05U, 0xB8U, 0x9EU, 0x00U, 0x00U)
        EmitBytes8(dst, ref o, 0x00U, 0xBFU, 0x03U, 0x10U, 0x00U, 0x00U, 0x48U, 0xBEU)
        EmitBytes8(dst, ref o, 0x00U, 0x00U, 0x00U, 0x01U, 0x70U, 0x00U, 0x00U, 0x00U)
        EmitBytes8(dst, ref o, 0x0FU, 0x05U, 0x48U, 0x85U, 0xC0U, 0x78U, 0x0CU, 0xBFU)
        EmitBytes8(dst, ref o, 0x02U, 0x00U, 0x00U, 0x00U, 0xB8U, 0xE7U, 0x00U, 0x00U)
        EmitBytes8(dst, ref o, 0x00U, 0x0FU, 0x05U, 0xB8U, 0x0CU, 0x00U, 0x00U, 0x00U)
        EmitBytes8(dst, ref o, 0x48U, 0xBFU, 0x00U, 0x00U, 0x00U, 0x00U, 0x40U, 0x00U)
        EmitBytes8(dst, ref o, 0x00U, 0x00U, 0x0FU, 0x05U, 0x48U, 0x39U, 0xF8U, 0x72U)
        EmitBytes8(dst, ref o, 0x0CU, 0xBFU, 0x03U, 0x00U, 0x00U, 0x00U, 0xB8U, 0xE7U)
        EmitBytes8(dst, ref o, 0x00U, 0x00U, 0x00U, 0x0FU, 0x05U, 0xB8U, 0x3EU, 0x01U)
        EmitBytes8(dst, ref o, 0x00U, 0x00U, 0x48U, 0xBFU, 0x00U, 0x00U, 0x00U, 0x01U)
        EmitBytes8(dst, ref o, 0x70U, 0x00U, 0x00U, 0x00U, 0xBEU, 0x10U, 0x00U, 0x00U)
        EmitBytes8(dst, ref o, 0x00U, 0x31U, 0xD2U, 0x0FU, 0x05U, 0x48U, 0x85U, 0xC0U)
        EmitBytes8(dst, ref o, 0x74U, 0x0CU, 0xBFU, 0x04U, 0x00U, 0x00U, 0x00U, 0xB8U)
        EmitBytes8(dst, ref o, 0xE7U, 0x00U, 0x00U, 0x00U, 0x0FU, 0x05U, 0x31U, 0xFFU)
        EmitBytes8(dst, ref o, 0xB8U, 0xE7U, 0x00U, 0x00U, 0x00U, 0x0FU, 0x05U, 0x90U)
    }

    /// Writes eight sequential instruction bytes into <paramref name="dst"/> at <paramref name="off"/> and advances <paramref name="off"/> by 8.
    /// @param dst Destination virtual base address.
    /// @param off In/out byte offset cursor.
    /// @param b0 Byte 0.
    /// @param b1 Byte 1.
    /// @param b2 Byte 2.
    /// @param b3 Byte 3.
    /// @param b4 Byte 4.
    /// @param b5 Byte 5.
    /// @param b6 Byte 6.
    /// @param b7 Byte 7.
    private func EmitBytes8(
        dst uint64,
        ref off uint64,
        b0 uint8,
        b1 uint8,
        b2 uint8,
        b3 uint8,
        b4 uint8,
        b5 uint8,
        b6 uint8,
        b7 uint8
    ) void {
        SipAbi.WriteU8(dst + off + 0UL, b0)
        SipAbi.WriteU8(dst + off + 1UL, b1)
        SipAbi.WriteU8(dst + off + 2UL, b2)
        SipAbi.WriteU8(dst + off + 3UL, b3)
        SipAbi.WriteU8(dst + off + 4UL, b4)
        SipAbi.WriteU8(dst + off + 5UL, b5)
        SipAbi.WriteU8(dst + off + 6UL, b6)
        SipAbi.WriteU8(dst + off + 7UL, b7)
        off = off + 8UL
    }

    /// Launches a sacrificial rogue Pico-process executing ud2 and verifies structured FaultRecord delivery and zero-leak cleanup.
    /// @returns True when the #UD fault was delivered with matching correlation tag and all resources were reclaimed.
    private func VerifyRoguePicoFaultContainment() bool {
        var faultRingVmo uint64 = 0UL
        var faultRecvEp uint64 = 0UL
        var faultSendEp uint64 = 0UL
        var codeVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out faultRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            faultRingVmo,
            RogueFaultRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(faultRingVmo, 16UL, out faultRecvEp, out faultSendEp) != 0L || SipAbi.VmoCreate(
            4096UL,
            out codeVmo
        ) != 0L ||
            SipAbi.VmoMap(0UL, codeVmo, RogueCodeScratchBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            if faultRecvEp != 0UL {
                let _ = SipAbi.CapRevoke(faultRecvEp, 0UL)
            }
            if faultSendEp != 0UL {
                let _ = SipAbi.CapRevoke(faultSendEp, 0UL)
            }
            if faultRingVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, RogueFaultRingBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
            }
            if codeVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, codeVmo, RogueCodeScratchBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(codeVmo, 1UL)
            }
            return false
        }

        SipAbi.MemZero(RogueFaultRingBase, 4096UL)
        SipAbi.WriteU8(RogueCodeScratchBase + 0UL, 0x0F)
        SipAbi.WriteU8(RogueCodeScratchBase + 1UL, 0x0B)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, codeVmo, RogueCodeScratchBase, 0UL, 4096UL)

        let rogueTag uint64 = 0x3DF00001UL
        var rogueTask uint64 = 0UL
        var rogueThread uint64 = 0UL
        var dummyLocal uint64 = 0UL
        let flags = SipAbi.TaskFlagPicoProcess | SipAbi.TaskFlagFaultTag
        var ok bool = SipAbi.TaskCreateWithBootstrap(
            flags,
            faultRecvEp,
            0UL,
            rogueTag,
            out rogueTask,
            out dummyLocal
        ) == 0L
        if ok {
            ok = SipAbi.VmoMap(rogueTask, codeVmo, 0x400000UL, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) == 0L
        }
        if ok {
            ok = SipAbi.ThreadSpawn(rogueTask, 0x400000UL, 0UL, 0UL, out rogueThread) == 0L
        }
        if ok {
            var wIdx uint64 = 0UL
            ok = SipAbi.WaitSetWait(0UL, faultRecvEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx) == 0L
            let _ = SipAbi.WaitSetWait(0UL, rogueThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            SipAbi.MemoryFence()
            let head = SipAbi.ReadU32(RogueFaultRingBase + 0x00UL)
            let slot = RogueFaultRingBase + 0x40UL
            let fTask = SipAbi.ReadU64(slot + 0x00UL)
            let fVec = uint64(SipAbi.ReadU32(slot + 0x08UL))
            ok = ok && head >= 1U && fTask == rogueTag && fVec == 6UL
        }

        if rogueThread != 0UL {
            let _ = SipAbi.CapRevoke(rogueThread, 0UL)
        }
        if rogueTask != 0UL {
            let _ = SipAbi.CapRevoke(rogueTask, 0UL)
        }
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)
        let _ = SipAbi.CapRevoke(faultSendEp, 0UL)
        let _ = SipAbi.CapRevoke(faultRecvEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, RogueFaultRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
        return ok
    }

    /// Verifies direct read-only UEFI GOP WC pixel parity across the top bar, background, Linux XOR tile, and Z-occluding Win64 banner.
    /// @param gopRoVmo Read-only derived GOP VMO grant handle.
    /// @param gopByteLen Total byte length of the GOP VMO.
    /// @param gopWidth Visible GOP horizontal resolution.
    /// @param gopHeight Visible GOP vertical resolution.
    /// @param gopStride GOP scanline stride in 32-bit pixels.
    /// @param gopFormat UEFI GOP pixel format (0=RGBX, 1=BGRX).
    /// @returns True when all four sampled GOP pixels match expected two-guest desktop colors.
    private func VerifyForeignGopReadback(
        gopRoVmo uint64,
        gopByteLen uint64,
        gopWidth uint32,
        gopHeight uint32,
        gopStride uint32,
        gopFormat uint32
    ) bool {
        if gopRoVmo == 0UL || gopByteLen < 4096UL || gopWidth < 320U || gopHeight < 220U || gopStride < gopWidth {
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
        let pxLinuxXor = ReadGopPixelRgb24(60U, 80U, gopStride, gopFormat)
        let pxWin64Banner = ReadGopPixelRgb24(276U, 168U, gopStride, gopFormat)

        let _ = SipAbi.VmoUnmap(0UL, gopRoVmo, GopVerifyBase, 0UL, mapLen)
        return pxTopBar == 0x001E293BU &&
            pxBg == 0x00141A24U &&
            pxLinuxXor == 0x005A0EC2U &&
            pxWin64Banner == 0x0027273FU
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
}
