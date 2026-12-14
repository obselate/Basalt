package Basalt.Sip.Shell

import Basalt.Sip.Common

/// Executes the Wave 3D Drawbridge foreign Library-OS verification pipeline launching concurrent multi-threaded Linux ELF64 and Windows PE32+ Vulkan apps.
public shared class ShellPicoPipeline {
    /// Virtual mapping base for mapping raw PICOHOST.EXE read-only while constructing shared immutable section VMOs.
    private const RawPicoBase uint64 = 0x0000008007000000UL

    /// Virtual mapping base for temporarily populating shared and private PICOHOST.EXE section VMOs.
    private const SecScratchBase uint64 = 0x0000008007800000UL

    /// Virtual mapping base for the Linux ELF64 sandbox 4 KiB launcher control VMO.
    private const ElfCtrlBase uint64 = 0x0000008008000000UL

    /// Virtual mapping base for the Windows PE32+ sandbox 4 KiB launcher control VMO.
    private const PeCtrlBase uint64 = 0x0000008008010000UL

    /// Virtual mapping base for the temporary 4 KiB scratch VMO used when initializing pre-brokered client session rings.
    private const BrokerRingScratch uint64 = 0x0000008008020000UL

    /// Virtual mapping base for the 4 KiB shell-side UI.COMP query session ring.
    private const CompQueryRingBase uint64 = 0x0000008008030000UL

    /// Virtual mapping base for the sacrificial rogue Pico-process 4 KiB fault ring.
    private const RogueFaultRingBase uint64 = 0x0000008008040000UL

    /// Virtual mapping base for the 4 KiB scratch VMO used to stage rogue code and small app config files.
    private const SmallScratchBase uint64 = 0x0000008008050000UL

    /// Virtual mapping base for read-only UEFI GOP write-combining verification mapping.
    private const GopVerifyBase uint64 = 0x0000008008400000UL

    /// Maximum UEFI GOP bytes mapped read-only for scanline verification (4 MiB).
    private const MaxGopVerifyBytes uint64 = 4194304UL

    /// Maximum PE32+ sections tracked for PICOHOST.EXE shared immutable and per-sandbox writable mappings.
    public const MaxPicoSections int32 = 16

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

    /// Shared immutable (RX/RO) PICOHOST.EXE section VMO handles mapped concurrently into every Pico-process.
    private var _sharedVmos[]uint64 = [16]uint64{}

    /// Target virtual addresses for each shared immutable PICOHOST.EXE section.
    private var _sharedVirts[]uint64 = [16]uint64{}

    /// Page-rounded byte lengths for each shared immutable PICOHOST.EXE section.
    private var _sharedBytes[]uint64 = [16]uint64{}

    /// Basalt MapProt protection flags (ProtReadExec or ProtRead) for each shared immutable PICOHOST.EXE section.
    private var _sharedProts[]uint64 = [16]uint64{}

    /// Number of prepared shared immutable PICOHOST.EXE sections.
    private var _sharedCount int32 = 0

    /// Raw file offsets of writable (.data) PICOHOST.EXE sections copied privately per sandbox.
    private var _privRawOffs[]uint64 = [16]uint64{}

    /// Initialized byte counts of writable PICOHOST.EXE sections.
    private var _privCopyBytes[]uint64 = [16]uint64{}

    /// Target virtual addresses of writable PICOHOST.EXE sections.
    private var _privVirts[]uint64 = [16]uint64{}

    /// Page-rounded byte lengths of writable PICOHOST.EXE sections.
    private var _privMapBytes[]uint64 = [16]uint64{}

    /// Number of writable PICOHOST.EXE sections cloned per sandbox.
    private var _privCount int32 = 0

    /// Per-sandbox private writable section VMOs for the Linux ELF64 sandbox.
    private var _elfPrivVmos[]uint64 = [16]uint64{}

    /// Per-sandbox private writable section VMOs for the Windows PE32+ sandbox.
    private var _pePrivVmos[]uint64 = [16]uint64{}

    /// Entry instruction pointer of PICOHOST.EXE.
    private var _picoEntryRip uint64 = 0UL

    /// Runs the complete Wave 3D foreign app persistence, shared Library-OS mapping, rogue fault containment, concurrent ELF64 + PE32+ execution, and GOP parity pipeline.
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
    /// @returns True when all Wave 3D assertions succeeded.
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

        var binDirInode uint32 = 0U
        var appsDirInode uint32 = 0U
        var linuxDirInode uint32 = 0U
        var winDirInode uint32 = 0U
        if !FsMkdir(ctx, 1U, DirNameBin0, 0UL, out binDirInode) ||
            !FsMkdir(ctx, 1U, DirNameApps0, 0UL, out appsDirInode) ||
            !FsMkdir(ctx, appsDirInode, DirNameLinux0, 0UL, out linuxDirInode) ||
            !FsMkdir(ctx, appsDirInode, DirNameWin640, 0UL, out winDirInode) {
            outPicoElfOk = 0xDEAD5D02UL
            return false
        }

        var elfInode uint32 = 0U
        var peInode uint32 = 0U
        if !FsWriteFromExistingVmo(
            ctx,
            binDirInode,
            FileAppElf0,
            FileAppElf1,
            appElfImgVmo,
            appElfImgBytes,
            out elfInode
        ) ||
            !FsWriteFromExistingVmo(ctx, binDirInode, FileAppPe0, FileAppPe1, appPeImgVmo, appPeImgBytes, out peInode) {
            outPicoElfOk = 0xDEAD5D03UL
            return false
        }

        var linuxCfgInode uint32 = 0U
        var winCfgInode uint32 = 0U
        if !FsWriteConfig16(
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
            !FsWriteConfig16(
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
        if !FsReadRoVmo(ctx, elfInode, out elfFsRoVmo, out elfReadLen) ||
            elfReadLen != appElfImgBytes ||
            !FsReadRoVmo(ctx, peInode, out peFsRoVmo, out peReadLen) ||
            peReadLen != appPeImgBytes {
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

        if !PrepareSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes) {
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
            ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)
            outPicoElfOk = 0xDEAD5D08UL
            return false
        }

        InitControlVmo(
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
        InitControlVmo(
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

        let elfLaunchOk = LaunchSharedPicoSandbox(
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
            LaunchSharedPicoSandbox(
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
            TeardownSandbox(elfTask, elfThread, elfBootEp, elfBootRing, _elfPrivVmos)
            TeardownSandbox(peTask, peThread, peBootEp, peBootRing, _pePrivVmos)
            let _ = SipAbi.VmoUnmap(0UL, elfCtrlVmo, ElfCtrlBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(elfCtrlVmo, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, peCtrlVmo, PeCtrlBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(peCtrlVmo, 1UL)
            ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)
            outPicoElfOk = 0xDEAD5D09UL
            return false
        }

        let elfReady = WaitForControlStatus(ElfCtrlBase, elfBootEp, elfThread)
        let peReady = WaitForControlStatus(PeCtrlBase, peBootEp, peThread)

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
            } else if !QueryCompositorForeignFrame(ctx, 2UL, out compFrameHash) {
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

        TeardownSandbox(elfTask, elfThread, elfBootEp, elfBootRing, _elfPrivVmos)
        TeardownSandbox(peTask, peThread, peBootEp, peBootRing, _pePrivVmos)
        let _ = SipAbi.VmoUnmap(0UL, elfCtrlVmo, ElfCtrlBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(elfCtrlVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, peCtrlVmo, PeCtrlBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(peCtrlVmo, 1UL)
        ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)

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

        outPicoElfOk = 1UL
        outPicoPeOk = 1UL
        outPicoFrameHash = compFrameHash
        return true
    }

    /// Creates one BasaltFS v1 directory under <paramref name="parentInode"/> and returns its allocated inode ID.
    /// @param ctx Active shell execution context.
    /// @param parentInode Parent directory inode identifier.
    /// @param name0 First 8-byte ASCII name chunk.
    /// @param name1 Second 8-byte ASCII name chunk.
    /// @param outInode Receives the created directory inode identifier.
    /// @returns True when FsOpMkdir succeeded.
    public func FsMkdir(ctx ShellContext, parentInode uint32, name0 uint64, name1 uint64, out outInode uint32) bool {
        outInode = 0U
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpMkdir,
            0U,
            ctx.AllocReqId(),
            uint64(parentInode),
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
        if st != SipServiceProtocol.RpcOk || r0 == 0UL {
            return false
        }
        outInode = uint32(r0 & 0xFFFFFFFFUL)
        return true
    }

    /// Persists an existing read-only VMO image into BasaltFS v1 under <paramref name="dirInode"/> via FsOpWriteFile.
    /// @param ctx Active shell execution context.
    /// @param dirInode Target parent directory inode identifier.
    /// @param name0 First 8-byte ASCII filename chunk.
    /// @param name1 Second 8-byte ASCII filename chunk.
    /// @param srcVmo Readable VMO handle with RightsGrant.
    /// @param byteLen Exact valid file byte length.
    /// @param outInode Receives the created file inode identifier.
    /// @returns True when FsOpWriteFile succeeded.
    public func FsWriteFromExistingVmo(
        ctx ShellContext,
        dirInode uint32,
        name0 uint64,
        name1 uint64,
        srcVmo uint64,
        byteLen uint64,
        out outInode uint32
    ) bool {
        outInode = 0U
        var grant uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(srcVmo, roRights, out grant) != 0L {
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(ctx.FsEp, grant) {
            let _ = SipAbi.CapRevoke(grant, 1UL)
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpWriteFile,
            0U,
            ctx.AllocReqId(),
            uint64(dirInode),
            byteLen,
            0UL,
            0UL,
            name0,
            name1,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk || r0 == 0UL {
            return false
        }
        outInode = uint32(r0 & 0xFFFFFFFFUL)
        return true
    }

    /// Writes a 16-byte four-word binary configuration file into BasaltFS v1 under <paramref name="dirInode"/>.
    /// @param ctx Active shell execution context.
    /// @param dirInode Target directory inode identifier.
    /// @param name0 First 8-byte ASCII filename chunk.
    /// @param name1 Second 8-byte ASCII filename chunk.
    /// @param w0 First 32-bit word stored at offset 0.
    /// @param w1 Second 32-bit word stored at offset 4.
    /// @param w2 Third 32-bit word stored at offset 8.
    /// @param w3 Fourth 32-bit word stored at offset 12.
    /// @param outInode Receives the created file inode identifier.
    /// @returns True when the file persisted cleanly.
    public func FsWriteConfig16(
        ctx ShellContext,
        dirInode uint32,
        name0 uint64,
        name1 uint64,
        w0 uint32,
        w1 uint32,
        w2 uint32,
        w3 uint32,
        out outInode uint32
    ) bool {
        outInode = 0U
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            SmallScratchBase,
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
        SipAbi.WriteU32(SmallScratchBase + 0x00UL, w0)
        SipAbi.WriteU32(SmallScratchBase + 0x04UL, w1)
        SipAbi.WriteU32(SmallScratchBase + 0x08UL, w2)
        SipAbi.WriteU32(SmallScratchBase + 0x0CUL, w3)
        SipAbi.MemoryFence()
        let ok = FsWriteFromExistingVmo(ctx, dirInode, name0, name1, vmo, 16UL, out outInode)
        let _ = SipAbi.VmoUnmap(0UL, vmo, SmallScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return ok
    }

    /// Re-opens a persisted BasaltFS v1 file as a zero-copy attenuated read-only VMO grant via FsOpReadFileRoVmo.
    /// @param ctx Active shell execution context.
    /// @param inodeId Persisted file inode identifier.
    /// @param outRoVmo Receives the zero-copy read-only VMO grant handle.
    /// @param outByteLen Receives the exact file byte length.
    /// @returns True when the file opened cleanly.
    public func FsReadRoVmo(ctx ShellContext, inodeId uint32, out outRoVmo uint64, out outByteLen uint64) bool {
        outRoVmo = 0UL
        outByteLen = 0UL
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
            uint64(inodeId),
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
        if st != SipServiceProtocol.RpcOk || r1 == 0UL {
            return false
        }
        var roVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctx.FsEp, out roVmo) {
            return false
        }
        outRoVmo = roVmo
        outByteLen = r1
        return true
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
            SipAbi.VmoMap(0UL, codeVmo, SmallScratchBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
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
                let _ = SipAbi.VmoUnmap(0UL, codeVmo, SmallScratchBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(codeVmo, 1UL)
            }
            return false
        }

        SipAbi.MemZero(RogueFaultRingBase, 4096UL)
        SipAbi.WriteU8(SmallScratchBase + 0UL, 0x0F)
        SipAbi.WriteU8(SmallScratchBase + 1UL, 0x0B)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, codeVmo, SmallScratchBase, 0UL, 4096UL)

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

    /// Parses PICOHOST.EXE once and creates ONE shared immutable set of RX/RO section VMOs reused across all concurrent Pico-processes.
    /// @param picoHostImgVmo Read-only derived VMO grant of PICOHOST.EXE.
    /// @param picoHostImgBytes Exact valid byte length of PICOHOST.EXE.
    /// @returns True when all immutable sections were staged once and writable section descriptors were recorded.
    public func PrepareSharedPicoHostTemplate(picoHostImgVmo uint64, picoHostImgBytes uint64) bool {
        _sharedCount = 0
        _privCount = 0
        _picoEntryRip = 0UL
        var i int32 = 0
        while i < MaxPicoSections {
            _sharedVmos[i] = 0UL
            _elfPrivVmos[i] = 0UL
            _pePrivVmos[i] = 0UL
            i = i + 1
        }

        let rawMapBytes = (picoHostImgBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
        var rawBase uint64 = 0UL
        if SipAbi.VmoMap(0UL, picoHostImgVmo, RawPicoBase, 0UL, rawMapBytes, SipAbi.ProtRead, out rawBase) != 0L {
            return false
        }
        if SipAbi.ReadU16(rawBase) != 0x5A4DU {
            let _ = SipAbi.VmoUnmap(0UL, picoHostImgVmo, RawPicoBase, 0UL, rawMapBytes)
            return false
        }
        let peOff = uint64(SipAbi.ReadU32(rawBase + 0x3CUL))
        if peOff + 264UL > picoHostImgBytes || SipAbi.ReadU32(rawBase + peOff) != 0x00004550U {
            let _ = SipAbi.VmoUnmap(0UL, picoHostImgVmo, RawPicoBase, 0UL, rawMapBytes)
            return false
        }
        let secCount = int32(SipAbi.ReadU16(rawBase + peOff + 6UL))
        let optSize = uint64(SipAbi.ReadU16(rawBase + peOff + 20UL))
        let optOff = peOff + 24UL
        let secTableOff = optOff + optSize
        if secCount <= 0 || secCount > MaxPicoSections || optSize < 112UL {
            let _ = SipAbi.VmoUnmap(0UL, picoHostImgVmo, RawPicoBase, 0UL, rawMapBytes)
            return false
        }

        let entryRva = uint64(SipAbi.ReadU32(rawBase + optOff + 16UL))
        let imageBase = SipAbi.ReadU64(rawBase + optOff + 24UL)
        _picoEntryRip = imageBase + entryRva

        var s int32 = 0
        while s < secCount {
            let sh = rawBase + secTableOff + (uint64(s) * 40UL)
            let vSize = uint64(SipAbi.ReadU32(sh + 8UL))
            let vRva = uint64(SipAbi.ReadU32(sh + 12UL))
            let rSize = uint64(SipAbi.ReadU32(sh + 16UL))
            let rPtr = uint64(SipAbi.ReadU32(sh + 20UL))
            let chars = SipAbi.ReadU32(sh + 36UL)
            let span = if vSize > rSize {
                vSize
            } else {
                rSize
            }
            if (chars & 0x02000000U) == 0U && span > 0UL {
                let mapBytes = (span + 4095UL) & 0xFFFFFFFFFFFFF000UL
                let copyBytes = if rSize < span {
                    rSize
                } else {
                    span
                }
                let isExec = (chars & 0x20000000U) != 0U
                let isWrite = (chars & 0x80000000U) != 0U
                if isExec && isWrite {
                    ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)
                    return false
                }
                if isWrite {
                    let pIdx = _privCount
                    _privRawOffs[pIdx] = rPtr
                    _privCopyBytes[pIdx] = copyBytes
                    _privVirts[pIdx] = imageBase + vRva
                    _privMapBytes[pIdx] = mapBytes
                    _privCount = pIdx + 1
                } else {
                    var vmo uint64 = 0UL
                    var mapped uint64 = 0UL
                    if SipAbi.VmoCreate(mapBytes, out vmo) != 0L || SipAbi.VmoMap(
                        0UL,
                        vmo,
                        SecScratchBase,
                        0UL,
                        mapBytes,
                        SipAbi.ProtReadWrite,
                        out mapped
                    ) != 0L {
                        if vmo != 0UL {
                            let _ = SipAbi.CapRevoke(vmo, 1UL)
                        }
                        ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)
                        return false
                    }
                    if copyBytes > 0UL {
                        SipAbi.MemCopy(SecScratchBase, rawBase + rPtr, copyBytes)
                    }
                    SipAbi.MemoryFence()
                    let _ = SipAbi.VmoUnmap(0UL, vmo, SecScratchBase, 0UL, mapBytes)
                    let shIdx = _sharedCount
                    _sharedVmos[shIdx] = vmo
                    _sharedVirts[shIdx] = imageBase + vRva
                    _sharedBytes[shIdx] = mapBytes
                    _sharedProts[shIdx] = if isExec {
                        SipAbi.ProtReadExec
                    } else {
                        SipAbi.ProtRead
                    }
                    _sharedCount = shIdx + 1
                }
            }
            s = s + 1
        }

        return _sharedCount > 0 && _picoEntryRip != 0UL
    }

    /// Unmaps raw PICOHOST.EXE and destroys the shared immutable RX/RO section VMOs after all sandboxes exit.
    /// @param picoHostImgVmo Read-only derived VMO grant of PICOHOST.EXE.
    /// @param picoHostImgBytes Exact valid byte length of PICOHOST.EXE.
    public func ReleaseSharedPicoHostTemplate(picoHostImgVmo uint64, picoHostImgBytes uint64) void {
        var i int32 = 0
        while i < _sharedCount {
            if _sharedVmos[i] != 0UL {
                let _ = SipAbi.CapRevoke(_sharedVmos[i], 1UL)
                _sharedVmos[i] = 0UL
            }
            i = i + 1
        }
        _sharedCount = 0
        _privCount = 0
        let rawMapBytes = (picoHostImgBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
        if picoHostImgVmo != 0UL && rawMapBytes > 0UL {
            let _ = SipAbi.VmoUnmap(0UL, picoHostImgVmo, RawPicoBase, 0UL, rawMapBytes)
        }
    }

    /// Populates a 4 KiB Wave 3D launcher control VMO with guest personality, window geometry, and magic signature.
    /// @param ctrlBase Mapped writable virtual base address of the control VMO.
    /// @param guestKind Guest personality selector (1=Linux ELF64, 2=Win64 PE32+).
    /// @param tscHz Platform calibrated TSC frequency in Hz.
    /// @param guestImgBytes Exact byte length of the guest binary.
    /// @param scopedRootInode Capability-scoped BasaltFS v1 directory inode identifier.
    /// @param winXY Packed window origin ((y << 32) | x).
    /// @param winWH Packed window dimensions ((h << 32) | w).
    /// @param winZOrder Compositor Z-order priority.
    /// @param title0 First 8-byte ASCII window title chunk.
    /// @param title1 Second 8-byte ASCII window title chunk.
    public func InitControlVmo(
        ctrlBase uint64,
        guestKind uint64,
        tscHz uint64,
        guestImgBytes uint64,
        scopedRootInode uint32,
        winXY uint64,
        winWH uint64,
        winZOrder uint64,
        title0 uint64,
        title1 uint64
    ) void {
        SipAbi.MemZero(ctrlBase, 4096UL)
        SipAbi.WriteU64(ctrlBase + PicoLauncherProtocol.OffGuestKind, guestKind)
        SipAbi.WriteU64(ctrlBase + PicoLauncherProtocol.OffTscHz, tscHz)
        SipAbi.WriteU64(ctrlBase + PicoLauncherProtocol.OffGuestImageBytes, guestImgBytes)
        SipAbi.WriteU64(ctrlBase + PicoLauncherProtocol.OffScopedFsRootInode, uint64(scopedRootInode))
        SipAbi.WriteU64(ctrlBase + PicoLauncherProtocol.OffWinXY, winXY)
        SipAbi.WriteU64(ctrlBase + PicoLauncherProtocol.OffWinWH, winWH)
        SipAbi.WriteU64(ctrlBase + PicoLauncherProtocol.OffWinZOrder, winZOrder)
        SipAbi.WriteU64(ctrlBase + PicoLauncherProtocol.OffTitle0, title0)
        SipAbi.WriteU64(ctrlBase + PicoLauncherProtocol.OffTitle1, title1)
        SipAbi.WriteU64(ctrlBase + PicoLauncherProtocol.OffMagic, PicoLauncherProtocol.PicoCtrlMagic)
        SipAbi.MemoryFence()
    }

    /// Creates one Pico-process sandbox mapping the shared RX/RO PICOHOST.EXE VMOs plus private RW .data VMOs and pre-brokers FS.ROOT, GPU.VK, and UI.COMP sessions with zero SUP.DIR access.
    /// @param ctx Active shell execution context.
    /// @param launchTag Correlation tag bound to the child task.
    /// @param ctrlVmo Launcher-owned 4 KiB control VMO handle.
    /// @param guestFsRoVmo Zero-copy read-only guest binary VMO from BasaltFS v1 (consumed on success).
    /// @param privVmos Output array receiving created private writable section VMOs.
    /// @param outTask Receives the child Task capability handle.
    /// @param outThread Receives the child main Thread capability handle.
    /// @param outBootEp Receives the parent end of the sandbox bootstrap/control channel.
    /// @param outBootRing Receives the backing ring VMO of the bootstrap channel.
    /// @returns True when the sandbox launched and received all 8 bootstrap capabilities cleanly.
    public func LaunchSharedPicoSandbox(
        ctx ShellContext,
        launchTag uint64,
        ctrlVmo uint64,
        guestFsRoVmo uint64,
        privVmos[]uint64,
        out outTask uint64,
        out outThread uint64,
        out outBootEp uint64,
        out outBootRing uint64
    ) bool {
        outTask = 0UL
        outThread = 0UL
        outBootEp = 0UL
        outBootRing = 0UL

        var bootRing uint64 = 0UL
        var parentBootEp uint64 = 0UL
        var childBootEp uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out bootRing) != 0L || SipAbi.ChannelCreate(
            bootRing,
            16UL,
            out parentBootEp,
            out childBootEp
        ) != 0L {
            if bootRing != 0UL {
                let _ = SipAbi.CapRevoke(bootRing, 1UL)
            }
            return false
        }

        var childTask uint64 = 0UL
        var childLocalEp uint64 = 0UL
        let flags = SipAbi.TaskFlagPicoProcess | SipAbi.TaskFlagBootstrapChannel | SipAbi.TaskFlagFaultTag
        if SipAbi.TaskCreateWithBootstrap(flags, 0UL, childBootEp, launchTag, out childTask, out childLocalEp) != 0L ||
            childLocalEp == 0UL {
            let _ = SipAbi.CapRevoke(parentBootEp, 0UL)
            let _ = SipAbi.CapRevoke(childBootEp, 0UL)
            let _ = SipAbi.CapRevoke(bootRing, 1UL)
            return false
        }

        var mapped uint64 = 0UL
        var mapOk = true
        var i int32 = 0
        while i < _sharedCount {
            if SipAbi.VmoMap(
                childTask,
                _sharedVmos[i],
                _sharedVirts[i],
                0UL,
                _sharedBytes[i],
                _sharedProts[i],
                out mapped
            ) != 0L {
                mapOk = false
                break
            }
            i = i + 1
        }

        i = 0
        while mapOk && i < _privCount {
            var pv uint64 = 0UL
            if SipAbi.VmoCreate(_privMapBytes[i], out pv) != 0L || SipAbi.VmoMap(
                0UL,
                pv,
                SecScratchBase,
                0UL,
                _privMapBytes[i],
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L {
                if pv != 0UL {
                    let _ = SipAbi.CapRevoke(pv, 1UL)
                }
                mapOk = false
                break
            }
            if _privCopyBytes[i] > 0UL {
                SipAbi.MemCopy(SecScratchBase, RawPicoBase + _privRawOffs[i], _privCopyBytes[i])
            }
            SipAbi.MemoryFence()
            let _ = SipAbi.VmoUnmap(0UL, pv, SecScratchBase, 0UL, _privMapBytes[i])
            if SipAbi.VmoMap(
                childTask,
                pv,
                _privVirts[i],
                0UL,
                _privMapBytes[i],
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L {
                let _ = SipAbi.CapRevoke(pv, 1UL)
                mapOk = false
                break
            }
            privVmos[i] = pv
            i = i + 1
        }

        if !mapOk {
            TeardownSandbox(childTask, 0UL, parentBootEp, bootRing, privVmos)
            return false
        }

        var fsEp uint64 = 0UL
        var fsRing uint64 = 0UL
        var gpuEp uint64 = 0UL
        var gpuRing uint64 = 0UL
        var compEp uint64 = 0UL
        var compRing uint64 = 0UL
        if !BrokerUnmappedServiceSession(ctx, SipServiceProtocol.ServiceTagFsRoot, out fsEp, out fsRing) ||
            !BrokerUnmappedServiceSession(ctx, VulkanCapsuleProtocol.ServiceTagGpuVk, out gpuEp, out gpuRing) ||
            !BrokerUnmappedServiceSession(ctx, VulkanCapsuleProtocol.ServiceTagUiComp, out compEp, out compRing) {
            RevokeOptionalPair(fsEp, fsRing)
            RevokeOptionalPair(gpuEp, gpuRing)
            RevokeOptionalPair(compEp, compRing)
            TeardownSandbox(childTask, 0UL, parentBootEp, bootRing, privVmos)
            return false
        }

        var ctrlGrant uint64 = 0UL
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(ctrlVmo, rwRights, out ctrlGrant) != 0L {
            RevokeOptionalPair(fsEp, fsRing)
            RevokeOptionalPair(gpuEp, gpuRing)
            RevokeOptionalPair(compEp, compRing)
            TeardownSandbox(childTask, 0UL, parentBootEp, bootRing, privVmos)
            return false
        }

        var childThread uint64 = 0UL
        if SipAbi.ThreadSpawn(childTask, _picoEntryRip, 0UL, childLocalEp, out childThread) != 0L ||
            childThread == 0UL {
            let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
            RevokeOptionalPair(fsEp, fsRing)
            RevokeOptionalPair(gpuEp, gpuRing)
            RevokeOptionalPair(compEp, compRing)
            TeardownSandbox(childTask, 0UL, parentBootEp, bootRing, privVmos)
            return false
        }

        var sent bool = SipServiceProtocol.SendHandleBlocking(parentBootEp, ctrlGrant)
        if sent {
            sent = SipServiceProtocol.SendHandleBlocking(parentBootEp, guestFsRoVmo)
        }
        if sent {
            sent = SipServiceProtocol.SendHandleBlocking(parentBootEp, fsEp)
        }
        if sent {
            sent = SipServiceProtocol.SendHandleBlocking(parentBootEp, fsRing)
        }
        if sent {
            sent = SipServiceProtocol.SendHandleBlocking(parentBootEp, gpuEp)
        }
        if sent {
            sent = SipServiceProtocol.SendHandleBlocking(parentBootEp, gpuRing)
        }
        if sent {
            sent = SipServiceProtocol.SendHandleBlocking(parentBootEp, compEp)
        }
        if sent {
            sent = SipServiceProtocol.SendHandleBlocking(parentBootEp, compRing)
        }
        if !sent {
            TeardownSandbox(childTask, childThread, parentBootEp, bootRing, privVmos)
            return false
        }

        outTask = childTask
        outThread = childThread
        outBootEp = parentBootEp
        outBootRing = bootRing
        return true
    }

    /// Brokers a service connection via SUP.DIR and unmaps the initialized 4 KiB client ring from SHELL before transfer into a Pico-process.
    /// @param ctx Active shell execution context.
    /// @param serviceTag Target service tag (FS.ROOT, GPU.VK, or UI.COMP).
    /// @param outClientEp Receives the client channel endpoint handle ready for linear transfer.
    /// @param outRingVmo Receives the unmapped client ring VMO handle ready for linear transfer.
    /// @returns True when the session connected and unmapped cleanly.
    private func BrokerUnmappedServiceSession(
        ctx ShellContext,
        serviceTag uint64,
        out outClientEp uint64,
        out outRingVmo uint64
    ) bool {
        outClientEp = 0UL
        outRingVmo = 0UL
        var ep uint64 = 0UL
        var ring uint64 = 0UL
        if !ShellProgram.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            serviceTag,
            BrokerRingScratch,
            ctx.AllocReqId(),
            out ep,
            out ring
        ) {
            return false
        }
        if SipAbi.VmoUnmap(0UL, ring, BrokerRingScratch, 0UL, 4096UL) != 0L {
            let _ = SipAbi.CapRevoke(ep, 0UL)
            let _ = SipAbi.CapRevoke(ring, 1UL)
            return false
        }
        outClientEp = ep
        outRingVmo = ring
        return true
    }

    /// Waits ticklessly on a sandbox bootstrap channel until control status becomes non-zero or the sandbox thread exits prematurely.
    /// @param ctrlBase Mapped virtual base of the sandbox control VMO.
    /// @param bootEp Parent bootstrap channel endpoint handle.
    /// @param childThread Sandbox main thread capability handle.
    /// @returns True when control status reached 1 (presented).
    public func WaitForControlStatus(ctrlBase uint64, bootEp uint64, childThread uint64) bool {
        while true {
            SipAbi.MemoryFence()
            let st = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffStatus)
            if st == 1UL {
                return true
            }
            if st != 0UL {
                return false
            }
            var thIdx uint64 = 0UL
            if SipAbi.WaitSetWait(0UL, childThread, 1UL, SipAbi.WaitAny, 0UL, out thIdx) == 0L {
                SipAbi.MemoryFence()
                return SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffStatus) == 1UL
            }
            var waitIdx uint64 = 0UL
            let wSt = SipAbi.WaitSetWait(0UL, bootEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
            if wSt != 0L {
                SipAbi.MemoryFence()
                return SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffStatus) == 1UL
            }
        }
        return false
    }

    /// Waits ticklessly until a CLI Pico-process exits and verifies clean lifecycle status 2 and exit code 0.
    /// @param ctrlBase Mapped virtual base of the sandbox control VMO.
    /// @param childThread Sandbox main thread capability handle.
    /// @returns True when the guest exited with status 2 and GuestExitCode == 0.
    public func WaitForCleanExit(ctrlBase uint64, childThread uint64) bool {
        var wIdx uint64 = 0UL
        let wSt = SipAbi.WaitSetWait(0UL, childThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()
        if wSt != 0L {
            return false
        }
        let st = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffStatus)
        let exitCode = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffGuestExitCode)
        return st == 2UL && exitCode == 0UL
    }

    /// Connects briefly to UI.COMP while foreign windows are active and verifies activeWindowCount == <paramref name="expectedWindows"/> and non-zero frame digest.
    /// @param ctx Active shell execution context.
    /// @param expectedWindows Expected live compositor window count.
    /// @param outFrameHash Receives CompositorScene.LastFrameHash for the live foreign desktop.
    /// @returns True when UI.COMP reported the expected active windows and a valid non-zero frame hash.
    public func QueryCompositorForeignFrame(ctx ShellContext, expectedWindows uint64, out outFrameHash uint64) bool {
        outFrameHash = 0UL
        var compEp uint64 = 0UL
        var compRing uint64 = 0UL
        if !ShellProgram.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            VulkanCapsuleProtocol.ServiceTagUiComp,
            CompQueryRingBase,
            ctx.AllocReqId(),
            out compEp,
            out compRing
        ) {
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            compEp,
            CompQueryRingBase,
            VulkanCapsuleProtocol.CompOpQueryStats,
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
        let _ = SipAbi.CapRevoke(compEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, compRing, CompQueryRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(compRing, 1UL)
        if st != SipServiceProtocol.RpcOk || r0 != expectedWindows || r2 == 0UL {
            return false
        }
        outFrameHash = r2
        return true
    }

    /// Verifies direct read-only UEFI GOP WC pixel parity across the top bar, background, Linux XOR tile, and Z-occluding Win64 banner.
    /// @param gopRoVmo Read-only derived GOP VMO grant handle.
    /// @param gopByteLen Total byte length of the GOP VMO.
    /// @param gopWidth Visible GOP horizontal resolution.
    /// @param gopHeight Visible GOP vertical resolution.
    /// @param gopStride GOP scanline stride in 32-bit pixels.
    /// @param gopFormat UEFI GOP pixel format (0=RGBX, 1=BGRX).
    /// @returns True when all four sampled GOP pixels match expected Wave 3D colors.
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

    /// Revokes an optional (endpoint, ringVmo) pair if non-zero during error cleanup.
    /// @param ep Optional channel endpoint handle.
    /// @param ringVmo Optional ring VMO handle.
    private func RevokeOptionalPair(ep uint64, ringVmo uint64) void {
        if ep != 0UL {
            let _ = SipAbi.CapRevoke(ep, 0UL)
        }
        if ringVmo != 0UL {
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
        }
    }

    /// Destroys a sandbox thread, task, bootstrap channel, bootstrap ring, and private writable section VMOs cleanly.
    /// @param task Child task capability handle, or 0.
    /// @param thread Child main thread capability handle, or 0.
    /// @param bootEp Parent bootstrap channel endpoint, or 0.
    /// @param bootRing Bootstrap channel backing ring VMO, or 0.
    /// @param privVmos Array of per-sandbox private writable section VMOs to destroy.
    public func TeardownSandbox(task uint64, thread uint64, bootEp uint64, bootRing uint64, privVmos[]uint64) void {
        if thread != 0UL {
            let _ = SipAbi.CapRevoke(thread, 0UL)
        }
        if task != 0UL {
            let _ = SipAbi.CapRevoke(task, 0UL)
        }
        if bootEp != 0UL {
            let _ = SipAbi.CapRevoke(bootEp, 0UL)
        }
        if bootRing != 0UL {
            let _ = SipAbi.CapRevoke(bootRing, 1UL)
        }
        var i int32 = 0
        while i < MaxPicoSections {
            if privVmos[i] != 0UL {
                let _ = SipAbi.CapRevoke(privVmos[i], 1UL)
                privVmos[i] = 0UL
            }
            i = i + 1
        }
    }
}
