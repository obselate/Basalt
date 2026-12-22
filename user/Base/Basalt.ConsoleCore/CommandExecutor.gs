package Basalt.Sip.Shell

import Basalt.Sip.Common

/// Executes all nine Basalt interactive console nouns (`system`, `service`, `task`, `device`, `volume`, `file`, `window`, `cap`, `pkg`) against live Ring-3 services and Ring-0 telemetry.
public class CommandExecutor {
    /// Temporary 256 KB scratch mapping base for FS reads, RPC list VMOs, and binary header checks.
    private const ScratchBase uint64 = 0x0000008010100000UL

    /// Base virtual address for per-task 4 KB PicoHost control VMOs (stride 4 KB, up to 8 concurrent tasks).
    private const PicoCtrlBase uint64 = 0x0000008016000000UL

    /// Maximum concurrent user-launched Pico-process tasks tracked by the interactive console.
    private const MaxTasks int32 = 8

    /// Maximum user-created VMO capabilities tracked by the `cap` noun.
    private const MaxCaps int32 = 16

    /// Active shell IPC context holding SUP.DIR and FS.ROOT channels.
    public var Ctx ShellContext

    /// Mapped virtual base address of read-only BasaltBootInfo v1, or 0 if unavailable.
    public var BootInfoBase uint64

    /// Connected UI.COMP compositor channel endpoint handle.
    public var CompEp uint64

    /// Mapped virtual base address of the 4 KB UI.COMP session ring.
    public var CompRingBase uint64

    /// Calibrated TSC frequency in Hertz.
    public var TscHz uint64

    /// Current working directory inode identifier (1 = root `/`).
    public var CwdInode uint32 = 1U

    /// Current working directory path ASCII buffer.
    public var CwdPath[]uint8 = [128]uint8{}

    /// Valid byte length of <see cref="CwdPath"/>.
    public var CwdPathLen int32 = 1

    /// Non-zero when the console requested a full screen clear.
    public var ClearRequested bool = false

    /// Requested window open target (0 = none, 1 = console, 2 = inspector).
    public var OpenWindowRequest uint32 = 0U

    /// Requested interactive console modal mode (0 = none, 1 = file view pager, 2 = file edit text editor).
    public var InteractiveMode uint32 = 0U

    /// Normalized target file path buffer for interactive pager or editor requests.
    public var InteractivePath[]uint8 = [256]uint8{}

    /// Valid byte length of <see cref="InteractivePath"/>.
    public var InteractivePathLen int32 = 0

    /// Active keyboard layout identifier (`KeyboardLayouts.LayoutUs`..`LayoutDvorak`).
    public var ActiveKeymap uint32 = KeyboardLayouts.LayoutUs

    /// Optional connected HID.IN client channel endpoint handle for live keymap synchronization.
    public var HidEp uint64 = 0UL

    /// Optional mapped virtual base address of the 4 KB HID.IN session ring.
    public var HidRingBase uint64 = 0UL

    /// Active console account identifier buffer (default `"default"`).
    public var CurrentUser[]uint8 = [32]uint8{}

    /// Valid byte length of <see cref="CurrentUser"/>.
    public var CurrentUserLen int32 = 0

    /// Active user workspace home directory path buffer (default `"/users/default"`).
    public var HomePath[]uint8 = [64]uint8{}

    /// Valid byte length of <see cref="HomePath"/>.
    public var HomePathLen int32 = 0

    /// Staged read-only VMO handles for first-boot `/apps` and `/lib` seeding.
    private var _stageVmos[]uint64 = [16]uint64{}

    /// Exact byte lengths for each staged image in <see cref="_stageVmos"/>.
    private var _stageBytes[]uint64 = [16]uint64{}

    /// Read-only PICOHOST.EXE VMO handle for launching user ELF/PE apps.
    private var _picoHostVmo uint64 = 0UL

    /// Exact byte length of PICOHOST.EXE.
    private var _picoHostBytes uint64 = 0UL

    /// True once shared PICOHOST.EXE template VMOs are prepared.
    private var _picoReady bool = false

    /// Tracked user task active flags.
    private var _taskActive[]uint32 = [8]uint32{}

    /// Tracked user task identifiers.
    private var _taskIds[]uint32 = [8]uint32{}

    /// Tracked user task kernel Task handles.
    private var _taskHandles[]uint64 = [8]uint64{}

    /// Tracked user task kernel Thread handles.
    private var _taskThreads[]uint64 = [8]uint64{}

    /// Tracked user task bootstrap channel endpoints.
    private var _taskBootEps[]uint64 = [8]uint64{}

    /// Tracked user task bootstrap channel ring VMOs.
    private var _taskBootRings[]uint64 = [8]uint64{}

    /// Tracked user task 4 KB control VMOs.
    private var _taskCtrlVmos[]uint64 = [8]uint64{}

    /// Tracked user task binary name chunks (first 8 bytes).
    private var _taskName0[]uint64 = [8]uint64{}

    /// Tracked user task binary name chunks (second 8 bytes).
    private var _taskName1[]uint64 = [8]uint64{}

    /// Tracked user task guest kind (1=ELF64, 2=PE32+).
    private var _taskKinds[]uint32 = [8]uint32{}

    /// Private writable section VMOs for tracked user tasks (MaxTasks * 16).
    private var _taskPrivVmos[]uint64 = [128]uint64{}

    /// Next monotonic user task identifier.
    private var _nextTaskId uint32 = 1U

    /// Tracked user capability active flags.
    private var _capActive[]uint32 = [16]uint32{}

    /// Tracked user capability numeric IDs.
    private var _capIds[]uint32 = [16]uint32{}

    /// Tracked user capability packed kernel handles.
    private var _capHandles[]uint64 = [16]uint64{}

    /// Tracked user capability byte lengths.
    private var _capSizes[]uint64 = [16]uint64{}

    /// Tracked user capability rights flags (1=ro, 2=rw).
    private var _capRights[]uint32 = [16]uint32{}

    /// Next monotonic user capability identifier.
    private var _nextCapId uint32 = 1U

    /// Last cached Ring-0 free memory page count (4 KB frames) for top-bar telemetry.
    public var CachedFreeFrames uint64 = 0UL

    /// Last cached Ring-0 total memory page count (4 KB frames) for top-bar telemetry.
    public var CachedTotalFrames uint64 = 0UL

    /// Last cached volume backend identifier (1=NVMe, 2=USB-GPT, 3=RAMDisk, 4=SATA-AHCI).
    public var CachedVolumeKind uint32 = 0U

    /// Last cached volume total 4 KB blocks.
    public var CachedVolumeTotalBlocks uint64 = 0UL

    /// Last cached volume used 4 KB blocks.
    public var CachedVolumeUsedBlocks uint64 = 0UL

    /// Reusable temporary table for pipe execution.
    private var _pipeScratch ConsoleTable = ConsoleTable()

    /// Initializes the command executor with live IPC channels and system metadata.
    /// @param ctx Active shell IPC context.
    /// @param bootInfoBase Mapped virtual base address of read-only BasaltBootInfo v1.
    /// @param compEp Connected UI.COMP channel endpoint.
    /// @param compRingBase Mapped virtual base address of the UI.COMP session ring.
    /// @param tscHz Platform calibrated TSC frequency in Hertz.
    /// @param picoHostVmo Read-only PICOHOST.EXE image VMO handle.
    /// @param picoHostBytes Exact byte length of PICOHOST.EXE.
    public init(
        ctx ShellContext,
        bootInfoBase uint64,
        compEp uint64,
        compRingBase uint64,
        tscHz uint64,
        picoHostVmo uint64,
        picoHostBytes uint64
    ) {
        Ctx = ctx
        BootInfoBase = bootInfoBase
        CompEp = compEp
        CompRingBase = compRingBase
        TscHz = tscHz
        _picoHostVmo = picoHostVmo
        _picoHostBytes = picoHostBytes
        CwdInode = 1U
        CwdPath[0] = 47U
        CwdPathLen = 1
        TextBuf.AppendLiteral(CurrentUser, ref CurrentUserLen, 32, "default")
        TextBuf.AppendLiteral(HomePath, ref HomePathLen, 64, "/users/default")
    }

    /// Binds a live HID.IN client session and synchronizes the active keyboard layout table immediately.
    /// @param hidEp Connected HID.IN client channel endpoint handle, or 0.
    /// @param hidRingBase Mapped virtual base address of the 4 KB HID.IN session ring.
    public func SetHidSession(hidEp uint64, hidRingBase uint64) void {
        HidEp = hidEp
        HidRingBase = hidRingBase
        if hidEp != 0UL && hidRingBase != 0UL {
            ConsoleUserAndKeymapHandler.PushKeymapToHid(this)
        }
    }

    /// Registers one staged boot binary VMO so first-boot volume seeding can populate `/apps` and `/lib`.
    /// @param slot Zero-based staged slot index (0..15).
    /// @param vmo Read-only VMO handle with RightsGrant.
    /// @param byteLen Exact image byte length.
    public func RegisterStagedBinary(slot int32, vmo uint64, byteLen uint64) void {
        if slot >= 0 && slot < 16 {
            _stageVmos[slot] = vmo
            _stageBytes[slot] = byteLen
        }
    }

    /// Seeds default workspace welcome note and optional staged foreign demo binaries without adding extra directories to root "/".
    public func SeedDefaultVolumeIfEmpty() void {
        var parentIno uint32 = 0U
        var appsId uint32 = 0U
        var appsKind uint32 = 0U
        var appsLen uint64 = 0UL
        var leafOff int32 = 0
        var leafLen int32 = 0

        let pBuf = [64]uint8{}
        var pLen int32 = 0
        TextBuf.AppendLiteral(pBuf, ref pLen, 64, "/users/default/work")
        var workId uint32 = 0U
        var workKind uint32 = 0U
        var workLen uint64 = 0UL
        if ResolvePathUtf8(
            pBuf,
            0,
            pLen,
            out parentIno,
            out workId,
            out workKind,
            out workLen,
            out leafOff,
            out leafLen
        ) &&
            workId != 0U &&
            workKind == 1U {
            pLen = 0
            TextBuf.AppendLiteral(pBuf, ref pLen, 64, "/users/default/work/welcome.txt")
            var wIno uint32 = 0U
            var wKind uint32 = 0U
            var wLen uint64 = 0UL
            if ResolvePathUtf8(pBuf, 0, pLen, out parentIno, out wIno, out wKind, out wLen, out leafOff, out leafLen) &&
                wIno == 0U {
                let msg = [256]uint8{}
                var mLen int32 = 0
                TextBuf.AppendLiteral(
                    msg,
                    ref mLen,
                    256,
                    "Basalt OS interactive workspace.\nTry: system audit\nTry: file list / | sort name\nTry: file info /users/default/work/welcome.txt\nTry: service list\n"
                )
                let _ = WriteBytesFile(workId, "welcome.txt", msg, 0, mLen)
            }
        }

        pLen = 0
        TextBuf.AppendLiteral(pBuf, ref pLen, 64, "/apps")
        if ResolvePathUtf8(
            pBuf,
            0,
            pLen,
            out parentIno,
            out appsId,
            out appsKind,
            out appsLen,
            out leafOff,
            out leafLen
        ) &&
            appsId != 0U &&
            appsKind == 1U {
            pLen = 0
            TextBuf.AppendLiteral(pBuf, ref pLen, 64, "/apps/app_elf.elf")
            var checkIno uint32 = 0U
            var checkKind uint32 = 0U
            var checkLen uint64 = 0UL
            if ResolvePathUtf8(
                pBuf,
                0,
                pLen,
                out parentIno,
                out checkIno,
                out checkKind,
                out checkLen,
                out leafOff,
                out leafLen
            ) &&
                checkIno == 0U {
                SeedStagedFile(appsId, "app_elf.elf", 0)
                SeedStagedFile(appsId, "app_pe.exe", 1)
                SeedStagedFile(appsId, "app_rust.elf", 2)
                SeedStagedFile(appsId, "app_c_elf.elf", 3)
                SeedStagedFile(appsId, "app_c_win.exe", 4)
                SeedStagedFile(appsId, "scene.dll", 5)
                SeedStagedFile(appsId, "qoiconv.elf", 6)
                SeedStagedFile(appsId, "brotli.elf", 7)
                SeedStagedFile(appsId, "ldbasalt.so", 8)
                SeedStagedFile(appsId, "libcpp.so", 9)
                SeedStagedFile(appsId, "app_cpp.elf", 10)
                SeedStagedFile(appsId, "mathcp.dll", 11)
                SeedStagedFile(appsId, "enginecp.dll", 12)
                SeedStagedFile(appsId, "addoncp.dll", 13)
                SeedStagedFile(appsId, "app_dx12.exe", 14)
            }
        }
        ConsoleUserAndKeymapHandler.LoadPersistedConfig(this)
        RefreshStatusTelemetry()
    }

    /// Refreshes cached Ring-0 memory and mounted volume telemetry for the desktop top bar.
    public func RefreshStatusTelemetry() void {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            Ctx.DirEp,
            Ctx.DirRingVaddr,
            SipServiceProtocol.DirOpSystemControl,
            0U,
            Ctx.AllocReqId(),
            1UL,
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
            CachedTotalFrames = r0
            CachedFreeFrames = r1
        }

        var v0 uint64 = 0UL
        var v1 uint64 = 0UL
        var v2 uint64 = 0UL
        var v3 uint64 = 0UL
        if SipServiceProtocol.CallSessionBlocking(
            Ctx.FsEp,
            Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
            0U,
            Ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out v0,
            out v1,
            out v2,
            out v3
        ) == SipServiceProtocol.RpcOk {
            CachedVolumeTotalBlocks = v0
            CachedVolumeUsedBlocks = v1
        }

        var b0 uint64 = 0UL
        var b1 uint64 = 0UL
        var b2 uint64 = 0UL
        var b3 uint64 = 0UL
        if SipServiceProtocol.CallSessionBlocking(
            Ctx.FsEp,
            Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpQueryBackend,
            0U,
            Ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out b0,
            out b1,
            out b2,
            out b3
        ) == SipServiceProtocol
            .RpcOk {
            if b0 == SipServiceProtocol.ServiceTagBlockAhci {
                CachedVolumeKind = 4U
            } else if b0 == SipServiceProtocol.ServiceTagBlockUsb {
                CachedVolumeKind = 2U
            } else if b3 == SipServiceProtocol.RamDiskSerialMagic {
                CachedVolumeKind = 3U
            } else {
                CachedVolumeKind = 1U
            }
        }
    }

    /// Executes a complete ASCII command line including pipes and stores the structured output in <paramref name="result"/>.
    /// @param line Input ASCII command buffer.
    /// @param len Valid byte length of <paramref name="line"/>.
    /// @param parsed Reusable parsed command line structure.
    /// @param result Reusable output table receiving structured command output.
    public func ExecuteLine(line[]uint8, len int32, parsed ParsedCommandLine, result ConsoleTable) void {
        ClearRequested = false
        OpenWindowRequest = 0U
        InteractiveMode = ConsolePagerEditor.ModeNone
        InteractivePathLen = 0
        result.Reset(ConsoleTable.KindEmpty)

        if !CommandParser.Parse(line, len, parsed) {
            result.SetError("Syntax error: unclosed quote or empty pipe segment")
            return
        }
        if parsed.StageCount == 0 {
            return
        }

        let st = parsed.Stages[0]
        let nOff = st.TokOffs[st.NounTok]
        let nLen = st.TokLens[st.NounTok]

        if TextBuf.EqualsIgnoreCase(line, nOff, nLen, "clear") {
            ClearRequested = true
            return
        }
        if TextBuf.EqualsIgnoreCase(line, nOff, nLen, "help") {
            ExecuteHelp(line, st, result)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, nOff, nLen, "system") {
            ExecuteSystem(line, st, result)
        } else if TextBuf.EqualsIgnoreCase(line, nOff, nLen, "service") {
            ExecuteService(line, st, result)
        } else if TextBuf.EqualsIgnoreCase(line, nOff, nLen, "task") {
            ExecuteTask(line, st, result)
        } else if TextBuf.EqualsIgnoreCase(line, nOff, nLen, "device") {
            ExecuteDevice(line, st, result)
        } else if TextBuf.EqualsIgnoreCase(line, nOff, nLen, "volume") {
            ExecuteVolume(line, st, result)
        } else if TextBuf.EqualsIgnoreCase(line, nOff, nLen, "file") {
            ExecuteFile(line, st, result)
        } else if TextBuf.EqualsIgnoreCase(line, nOff, nLen, "window") {
            ExecuteWindow(line, st, result)
        } else if TextBuf.EqualsIgnoreCase(line, nOff, nLen, "cap") {
            ExecuteCap(line, st, result)
        } else if TextBuf.EqualsIgnoreCase(line, nOff, nLen, "pkg") {
            PkgCommandHandler.Execute(this, line, st, result)
        } else if TextBuf.EqualsIgnoreCase(line, nOff, nLen, "net") {
            NetCommandHandler.Execute(this, line, st, result)
        } else if TextBuf.EqualsIgnoreCase(line, nOff, nLen, "install") {
            InstallCommandHandler.Execute(this, line, st, result)
        } else {
            result.SetError(
                if CompEp != 0UL {
                    "Unknown noun. Nouns: system, service, task, device, volume, file, window, cap, pkg, net, install (or help)"
                } else {
                    "Unknown noun. Nouns: system, service, task, device, volume, file, cap, pkg, net, install (or help)"
                }
            )
            return
        }

        if result.Kind != ConsoleTable.KindError && parsed.StageCount > 1 {
            let _ = PipeEvaluator.ApplyPipes(line, parsed, result, _pipeScratch)
        }
    }

    /// Populates a structured `service list` table directly for both the console and the visual inspector.
    /// @param result Destination table populated with active service rows.
    public func PopulateServiceList(result ConsoleTable) void {
        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("tag", false)
        let _ = result.AddColumn("state", false)
        let _ = result.AddColumn("restarts", true)
        let _ = result.AddColumn("sessions", true)
        let _ = result.AddColumn("launch", false)

        var outVmo uint64 = 0UL
        var outGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, rwGrant, out outGrant) != 0L {
            if outVmo != 0UL {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
            }
            result.SetError("Failed to allocate service list VMO")
            return
        }
        if !SipServiceProtocol.SendHandleBlocking(Ctx.DirEp, outGrant) {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            result.SetError("SUP.DIR handle transfer failed")
            return
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            Ctx.DirEp,
            Ctx.DirRingVaddr,
            SipServiceProtocol.DirOpListServices,
            0U,
            Ctx.AllocReqId(),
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
        var mapped uint64 = 0UL
        if st != SipServiceProtocol.RpcOk || SipAbi.VmoMap(
            0UL,
            outVmo,
            ScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtRead,
            out mapped
        ) != 0L {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            result.SetError("SUP.DIR service enumeration failed")
            return
        }

        let tmp = [32]uint8{}
        var i uint64 = 0UL
        while i < r0 && i < 32UL {
            let rec = ScratchBase + (i * 32UL)
            let tag = SipAbi.ReadU64(rec + 0x00UL)
            let launchTag = SipAbi.ReadU64(rec + 0x08UL)
            let restarts = SipAbi.ReadU32(rec + 0x10UL)
            let sessions = SipAbi.ReadU32(rec + 0x14UL)
            let healthy = SipAbi.ReadU32(rec + 0x18UL)
            let row = result.AddRow()
            if row >= 0 {
                var tLen int32 = 0
                TextBuf.AppendTag8(tmp, ref tLen, 32, tag)
                result.SetCellSlice(row, 0, tmp, 0, tLen, tag)
                result.SetCellLiteral(
                    row,
                    1,
                    if healthy != 0U {
                        "online"
                    } else {
                        "stopped"
                    },
                    uint64(healthy)
                )
                result.SetCellU64(row, 2, uint64(restarts))
                result.SetCellU64(row, 3, uint64(sessions))
                tLen = 0
                TextBuf.AppendLiteral(tmp, ref tLen, 32, "0x")
                TextBuf.AppendHexFixed(tmp, ref tLen, 32, launchTag, 8)
                result.SetCellSlice(row, 4, tmp, 0, tLen, launchTag)
            }
            i = i + 1UL
        }

        let _ = SipAbi.VmoUnmap(0UL, outVmo, ScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(outVmo, 1UL)
    }

    /// Populates a structured `file list` table for directory <paramref name="dirInode"/>.
    /// @param dirInode Target BasaltFS directory inode identifier.
    /// @param result Destination table populated with directory entries.
    public func PopulateFileList(dirInode uint32, result ConsoleTable) void {
        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("inode", true)
        let _ = result.AddColumn("kind", false)
        let _ = result.AddColumn("name", false)
        let _ = result.AddColumn("size", true)
        let _ = result.AddColumn("hash", false)

        let listBytes uint64 = 16384UL
        var outVmo uint64 = 0UL
        var outGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(listBytes, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, rwGrant, out outGrant) != 0L {
            if outVmo != 0UL {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
            }
            result.SetError("Failed to allocate directory list VMO")
            return
        }
        if !SipServiceProtocol.SendHandleBlocking(Ctx.FsEp, outGrant) {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            result.SetError("FS.ROOT handle transfer failed")
            return
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            Ctx.FsEp,
            Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpListDirUtf8,
            0U,
            Ctx.AllocReqId(),
            uint64(dirInode),
            0UL,
            listBytes,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        var mapped uint64 = 0UL
        if st != SipServiceProtocol.RpcOk || SipAbi.VmoMap(
            0UL,
            outVmo,
            ScratchBase,
            0UL,
            listBytes,
            SipAbi.ProtRead,
            out mapped
        ) != 0L {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            result.SetError("Directory listing failed")
            return
        }

        let tmp = [256]uint8{}
        var off uint64 = 0UL
        var i uint64 = 0UL
        while i < r0 && off < listBytes {
            let rec = ScratchBase + off
            let recLen = uint64(SipAbi.ReadU16(rec + 0x18UL))
            if recLen < 32UL || (off + recLen) > listBytes {
                break
            }
            let id = SipAbi.ReadU32(rec + 0x00UL)
            let kind = SipAbi.ReadU32(rec + 0x04UL)
            let byteLen = SipAbi.ReadU64(rec + 0x08UL)
            let hash64 = SipAbi.ReadU64(rec + 0x10UL)
            let nameLen = int32(SipAbi.ReadU16(rec + 0x1AUL))
            let row = result.AddRow()
            if row >= 0 {
                result.SetCellU64(row, 0, uint64(id))
                result.SetCellLiteral(
                    row,
                    1,
                    if kind == 1U {
                        "dir"
                    } else {
                        "file"
                    },
                    uint64(kind)
                )
                let copyN = if nameLen > 255 {
                    255
                } else {
                    nameLen
                }
                var j int32 = 0
                while j < copyN {
                    tmp[j] = SipAbi.ReadU8(rec + 0x20UL + uint64(j))
                    j = j + 1
                }
                result.SetCellSlice(row, 2, tmp, 0, copyN, 0UL)
                result.SetCellU64(row, 3, byteLen)
                var tLen int32 = 0
                TextBuf.AppendHexFixed(tmp, ref tLen, 256, hash64, 16)
                result.SetCellSlice(row, 4, tmp, 0, tLen, hash64)
            }
            off = off + recLen
            i = i + 1UL
        }

        let _ = SipAbi.VmoUnmap(0UL, outVmo, ScratchBase, 0UL, listBytes)
        let _ = SipAbi.CapRevoke(outVmo, 1UL)
    }

    /// Populates a structured `device list` table from the mapped read-only BasaltBootInfo PCIe inventory.
    /// @param result Destination table populated with PCIe endpoints.
    public func PopulateDeviceList(result ConsoleTable) void {
        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("bdf", false)
        let _ = result.AddColumn("vendor", false)
        let _ = result.AddColumn("device", false)
        let _ = result.AddColumn("class", false)
        let _ = result.AddColumn("msix", true)
        if BootInfoBase == 0UL {
            return
        }
        let devCount = uint64(SipAbi.ReadU32(BootInfoBase + 0x28UL))
        let devOff = uint64(SipAbi.ReadU32(BootInfoBase + 0x2CUL))
        let tmp = [32]uint8{}
        var i uint64 = 0UL
        while i < devCount && i < 64UL {
            let entry = BootInfoBase + devOff + (i * 128UL)
            let bdf = SipAbi.ReadU16(entry + 0x0AUL)
            let vid = SipAbi.ReadU16(entry + 0x0CUL)
            let did = SipAbi.ReadU16(entry + 0x0EUL)
            let cls = SipAbi.ReadU32(entry + 0x10UL) >> 8
            let msix = SipAbi.ReadU16(entry + 0x14UL)
            let row = result.AddRow()
            if row >= 0 {
                var tLen int32 = 0
                FormatBdf(tmp, ref tLen, 32, bdf)
                result.SetCellSlice(row, 0, tmp, 0, tLen, uint64(bdf))
                tLen = 0
                TextBuf.AppendHexFixed(tmp, ref tLen, 32, uint64(vid), 4)
                result.SetCellSlice(row, 1, tmp, 0, tLen, uint64(vid))
                tLen = 0
                TextBuf.AppendHexFixed(tmp, ref tLen, 32, uint64(did), 4)
                result.SetCellSlice(row, 2, tmp, 0, tLen, uint64(did))
                result.SetCellLiteral(row, 3, DescribePciClass(cls), uint64(cls))
                result.SetCellU64(row, 4, uint64(msix))
            }
            i = i + 1UL
        }
    }

    /// Populates a structured `task list` table of tracked user Pico-process tasks after reaping any exited threads.
    /// @param result Destination table populated with tracked tasks.
    public func PopulateTaskList(result ConsoleTable) void {
        ReapExitedTasks()
        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("id", true)
        let _ = result.AddColumn("kind", false)
        let _ = result.AddColumn("state", false)
        let _ = result.AddColumn("binary", false)
        let tmp = [32]uint8{}
        var i int32 = 0
        while i < MaxTasks {
            if _taskActive[i] != 0U {
                let row = result.AddRow()
                if row >= 0 {
                    result.SetCellU64(row, 0, uint64(_taskIds[i]))
                    result.SetCellLiteral(
                        row,
                        1,
                        if _taskKinds[i] == 1U {
                            "elf64"
                        } else {
                            "win64"
                        },
                        uint64(_taskKinds[i])
                    )
                    result.SetCellLiteral(row, 2, "running", 1UL)
                    var tLen int32 = 0
                    TextBuf.AppendName16(tmp, ref tLen, 32, _taskName0[i], _taskName1[i])
                    result.SetCellSlice(row, 3, tmp, 0, tLen, 0UL)
                }
            }
            i = i + 1
        }
    }

    /// Requests Supervisor to restart a named service tag directly (used by both console and inspector).
    /// @param serviceTag 8-byte uppercase ASCII service tag.
    /// @param action Action code (1=start, 2=stop, 3=restart).
    /// @returns RpcOk on success, or negative RPC status.
    public func ControlService(serviceTag uint64, action uint64) int32 {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        return SipServiceProtocol.CallSessionBlocking(
            Ctx.DirEp,
            Ctx.DirRingVaddr,
            SipServiceProtocol.DirOpServiceControl,
            0U,
            Ctx.AllocReqId(),
            serviceTag,
            action,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
    }

    /// Executes `help [noun]` emitting concise reference documentation.
    /// @param line Input ASCII buffer.
    /// @param st Parsed stage.
    /// @param result Output table.
    private func ExecuteHelp(line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        if st.TargetTok >= 0 {
            let tOff = st.TokOffs[st.TargetTok]
            let tLen = st.TokLens[st.TargetTok]
            if TextBuf.EqualsIgnoreCase(line, tOff, tLen, "system") {
                result.SetText(
                    "system [status] | version | audit | memory | cpus | compat | keymap | user | log | reboot | halt"
                )
                return
            }
            if TextBuf.EqualsIgnoreCase(line, tOff, tLen, "service") {
                result.SetText("service [list] | inspect <tag> | start <tag> | stop <tag> | restart <tag>")
                return
            }
            if TextBuf.EqualsIgnoreCase(line, tOff, tLen, "task") {
                result.SetText("task [list] | run <path> [wait:true|false] | inspect <id> | stop <id>")
                return
            }
            if TextBuf.EqualsIgnoreCase(line, tOff, tLen, "device") {
                result.SetText("device [list] | inspect <bdf>")
                return
            }
            if TextBuf.EqualsIgnoreCase(line, tOff, tLen, "volume") {
                result.SetText("volume [status] | sync | format confirm:yes")
                return
            }
            if TextBuf.EqualsIgnoreCase(line, tOff, tLen, "file") {
                result.SetText(
                    "file [list [path]] | cd <path|~> | read <path> [as:text|bytes] [limit:N] | view <path> | edit <path> | write <path> text:\"...\" | mkdir <path> | copy <src> to:<dst> | move <src> to:<dst> | remove <path> | hash <path>"
                )
                return
            }
            if TextBuf.EqualsIgnoreCase(line, tOff, tLen, "window") {
                if CompEp == 0UL {
                    result.SetError("Desktop compositor package not installed (UI.COMP offline)")
                    return
                }
                result.SetText(
                    "window [list] | focus <id> | move <id> x:<n> y:<n> | resize <id> w:<n> h:<n> | close <id> | open console|inspector"
                )
                return
            }
            if TextBuf.EqualsIgnoreCase(line, tOff, tLen, "cap") {
                result.SetText("cap [list] | create size:<bytes> | attenuate <id> rights:ro|rw | revoke <id>")
                return
            }
            if TextBuf.EqualsIgnoreCase(line, tOff, tLen, "pkg") {
                result.SetText("pkg [list] | info <name> | install <src> | remove <name> | run <name>")
                return
            }
            if TextBuf.EqualsIgnoreCase(line, tOff, tLen, "install") {
                result.SetText(
                    "install [status] | inspect | run [target:nvme|ahci] | update [target:nvme|ahci] | rollback [target:nvme|ahci]"
                )
                return
            }
        }
        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("noun", false)
        let _ = result.AddColumn("default", false)
        let _ = result.AddColumn("verbs", false)
        AddHelpRow(result, "system", "status", "version audit memory cpus compat keymap user log reboot halt")
        AddHelpRow(result, "service", "list", "inspect start stop restart")
        AddHelpRow(result, "task", "list", "run inspect stop")
        AddHelpRow(result, "device", "list", "inspect")
        AddHelpRow(result, "volume", "status", "list mount unmount sync format")
        AddHelpRow(result, "file", "list", "cd read view edit write mkdir copy move remove hash")
        if CompEp != 0UL {
            AddHelpRow(result, "window", "list", "focus move resize close open")
        }
        AddHelpRow(result, "cap", "list", "create attenuate revoke")
        AddHelpRow(result, "pkg", "list", "info sync search install remove run")
        AddHelpRow(result, "net", "status", "dhcp dns ping fetch time")
        AddHelpRow(result, "install", "status", "inspect run update rollback")
        AddHelpRow(result, "pipes", "table", "where sort select take")
    }

    /// Appends one help summary row.
    /// @param tbl Target table.
    /// @param noun Noun literal.
    /// @param defVerb Default verb literal.
    /// @param verbs Verb list literal.
    private func AddHelpRow(tbl ConsoleTable, noun string, defVerb string, verbs string) void {
        let r = tbl.AddRow()
        if r >= 0 {
            tbl.SetCellLiteral(r, 0, noun, 0UL)
            tbl.SetCellLiteral(r, 1, defVerb, 0UL)
            tbl.SetCellLiteral(r, 2, verbs, 0UL)
        }
    }

    /// Executes the `system` noun (`status`, `audit`, `memory`, `cpus`, `reboot`, `halt`).
    /// @param line Input ASCII buffer.
    /// @param st Parsed stage.
    /// @param result Output table.
    private func ExecuteSystem(line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        let hasVerb = st.VerbTok >= 0
        let vOff = if hasVerb {
            st.TokOffs[st.VerbTok]
        } else {
            0
        }
        let vLen = if hasVerb {
            st.TokLens[st.VerbTok]
        } else {
            0
        }

        if !hasVerb || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "status") {
            RefreshStatusTelemetry()
            result.Reset(ConsoleTable.KindKeyValue)
            let _ = result.AddColumn("key", false)
            let _ = result.AddColumn("value", false)
            let cpus = if BootInfoBase != 0UL {
                uint64(SipAbi.ReadU32(BootInfoBase + 0x18UL))
            } else {
                1UL
            }
            let iommuActive = if BootInfoBase != 0UL {
                SipAbi.ReadU8(BootInfoBase + 0x1CUL)
            } else {
                0U
            }
            let iommuKind = if BootInfoBase != 0UL {
                SipAbi.ReadU8(BootInfoBase + 0x1DUL)
            } else {
                0U
            }
            AddKvLiteral(result, "os_version", BaseBuildInfo.GetOsVersion())
            AddKvLiteral(result, "os_commit", BaseBuildInfo.GetOsCommit())
            AddKvU64(result, "cpus_online", cpus)
            AddKvU64(result, "tsc_mhz", TscHz / 1000000UL)
            AddKvLiteral(
                result,
                "iommu",
                if iommuActive == 0U {
                    "disabled"
                } else if iommuKind == 1U {
                    "Intel VT-d"
                } else if iommuKind == 2U {
                    "AMD-Vi"
                } else if iommuKind == 3U {
                    "ARM SMMUv3"
                } else {
                    "unknown"
                }
            )
            AddKvBytes(result, "memory_total", CachedTotalFrames * 4096UL)
            AddKvBytes(result, "memory_free", CachedFreeFrames * 4096UL)
            AddKvLiteral(
                result,
                "volume_backend",
                if CachedVolumeKind == 4U {
                    "SATA-AHCI"
                } else if CachedVolumeKind == 2U {
                    "USB-GPT"
                } else if CachedVolumeKind == 1U {
                    "NVMe"
                } else {
                    "RAMDisk"
                }
            )
            AddKvBytes(result, "volume_size", CachedVolumeTotalBlocks * 4096UL)
            AddKvLiteral(result, "keymap", KeyboardLayouts.GetName(ActiveKeymap))
            let uRow = result.AddRow()
            if uRow >= 0 {
                result.SetCellLiteral(uRow, 0, "account", 0UL)
                result.SetCellSlice(uRow, 1, CurrentUser, 0, CurrentUserLen, 0UL)
            }
            var t0 uint64 = 0UL
            var t1 uint64 = 0UL
            var t2 uint64 = 0UL
            var t3 uint64 = 0UL
            let clkSt = SipServiceProtocol.CallSessionBlocking(
                Ctx.DirEp,
                Ctx.DirRingVaddr,
                SipServiceProtocol.DirOpSystemControl,
                0U,
                Ctx.AllocReqId(),
                8UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out t0,
                out t1,
                out t2,
                out t3
            )
            if clkSt == SipServiceProtocol.RpcOk {
                AddKvUtcTimestamp(result, "utc_time", t0)
                let entFlags = uint32(t1 & 0xFFFFFFFFUL)
                AddKvLiteral(result, "entropy_sources", FormatEntropySources(entFlags))
            }
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "version") {
            result.Reset(ConsoleTable.KindKeyValue)
            let _ = result.AddColumn("key", false)
            let _ = result.AddColumn("value", false)
            AddKvLiteral(result, "os", "Basalt OS")
            AddKvLiteral(result, "version", BaseBuildInfo.GetOsVersion())
            AddKvLiteral(result, "commit", BaseBuildInfo.GetOsCommit())
            AddKvLiteral(result, "arch", ResolveRuntimeArch())
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "audit") || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "memory") {
            var outVmo uint64 = 0UL
            var outGrant uint64 = 0UL
            let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
            if SipAbi.VmoCreate(4096UL, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, rwGrant, out outGrant) != 0L {
                if outVmo != 0UL {
                    let _ = SipAbi.CapRevoke(outVmo, 1UL)
                }
                result.SetError("Failed to allocate audit output VMO")
                return
            }
            if !SipServiceProtocol.SendHandleBlocking(Ctx.DirEp, outGrant) {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
                result.SetError("SUP.DIR audit transfer failed")
                return
            }
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let stRpc = SipServiceProtocol.CallSessionBlocking(
                Ctx.DirEp,
                Ctx.DirRingVaddr,
                SipServiceProtocol.DirOpSystemControl,
                0U,
                Ctx.AllocReqId(),
                1UL,
                1UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            var mapped uint64 = 0UL
            if stRpc != SipServiceProtocol.RpcOk || SipAbi.VmoMap(
                0UL,
                outVmo,
                ScratchBase,
                0UL,
                4096UL,
                SipAbi.ProtRead,
                out mapped
            ) != 0L {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
                result.SetError("Ring-0 audit query failed")
                return
            }
            let totalF = SipAbi.ReadU64(ScratchBase + 0x00UL)
            let freeRep = SipAbi.ReadU64(ScratchBase + 0x08UL)
            let freeWalk = SipAbi.ReadU64(ScratchBase + 0x10UL)
            let kernF = SipAbi.ReadU64(ScratchBase + 0x18UL)
            let vmoF = SipAbi.ReadU64(ScratchBase + 0x20UL)
            let iommuF = SipAbi.ReadU64(ScratchBase + 0x28UL)
            let delta = SipAbi.ReadU64(ScratchBase + 0x30UL)
            let flags = SipAbi.ReadU64(ScratchBase + 0x38UL)
            let _ = SipAbi.VmoUnmap(0UL, outVmo, ScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(outVmo, 1UL)

            CachedTotalFrames = totalF
            CachedFreeFrames = freeRep
            result.Reset(ConsoleTable.KindKeyValue)
            let _ = result.AddColumn("metric", false)
            let _ = result.AddColumn("value", false)
            AddKvLiteral(
                result,
                "audit_passed",
                if (flags & 1UL) != 0UL {
                    "true"
                } else {
                    "false"
                }
            )
            AddKvU64(result, "frame_delta", delta)
            AddKvBytes(result, "total_ram", totalF * 4096UL)
            AddKvBytes(result, "free_ram", freeRep * 4096UL)
            AddKvU64(result, "free_walked_4k", freeWalk)
            AddKvU64(result, "kernel_4k", kernF)
            AddKvU64(result, "vmo_4k", vmoF)
            AddKvU64(result, "iommu_4k", iommuF)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "cpus") {
            let cpus = if BootInfoBase != 0UL {
                uint64(SipAbi.ReadU32(BootInfoBase + 0x18UL))
            } else {
                1UL
            }
            result.Reset(ConsoleTable.KindTable)
            let _ = result.AddColumn("cpu", true)
            let _ = result.AddColumn("role", false)
            let _ = result.AddColumn("tsc_mhz", true)
            let _ = result.AddColumn("scheduler", false)
            var c uint64 = 0UL
            while c < cpus && c < 64UL {
                let row = result.AddRow()
                if row >= 0 {
                    result.SetCellU64(row, 0, c)
                    result.SetCellLiteral(
                        row,
                        1,
                        if c == 0UL {
                            "bsp"
                        } else {
                            "ap"
                        },
                        c
                    )
                    result.SetCellU64(row, 2, TscHz / 1000000UL)
                    result.SetCellLiteral(row, 3, "tickless", 1UL)
                }
                c = c + 1UL
            }
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "compat") || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "log") {
            let wantLog = TextBuf.EqualsIgnoreCase(line, vOff, vLen, "log")
            var outVmo uint64 = 0UL
            var outGrant uint64 = 0UL
            let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
            if SipAbi.VmoCreate(4096UL, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, rwRights, out outGrant) != 0L ||
                !SipServiceProtocol
                .SendHandleBlocking(Ctx.DirEp, outGrant) {
                if outVmo != 0UL {
                    let _ = SipAbi.CapRevoke(outVmo, 1UL)
                }
                result.SetError("Failed to allocate flight recorder query buffer")
                return
            }
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let stRpc = SipServiceProtocol.CallSessionBlocking(
                Ctx.DirEp,
                Ctx.DirRingVaddr,
                SipServiceProtocol.DirOpSystemControl,
                0U,
                Ctx.AllocReqId(),
                5UL,
                1UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            var mapped uint64 = 0UL
            if stRpc != SipServiceProtocol.RpcOk || r0 < 4096UL || SipAbi.VmoMap(
                0UL,
                outVmo,
                ScratchBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
                result.SetError("Ring-0 flight recorder query failed")
                return
            }

            let magic = SipAbi.ReadU64(ScratchBase + 0x00UL)
            let archMachine = uint64(SipAbi.ReadU16(ScratchBase + 0x08UL))
            let bootSlot = uint64(SipAbi.ReadU8(ScratchBase + 0x0AUL))
            let onlineCpus = uint64(SipAbi.ReadU32(ScratchBase + 0x0CUL))
            let cycleHz = SipAbi.ReadU64(ScratchBase + 0x10UL)
            let iommuBackend = uint64(SipAbi.ReadU8(ScratchBase + 0x18UL))
            let pcieDevs = uint64(SipAbi.ReadU16(ScratchBase + 0x1AUL))
            let writeSeq = uint64(SipAbi.ReadU32(ScratchBase + 0x30UL))
            let payloadCrc = uint64(SipAbi.ReadU32(ScratchBase + 0x34UL))

            var qrLen int32 = 0
            let qrBuf = [96]uint8{}
            while qrLen < 80 {
                let ch = SipAbi.ReadU8(ScratchBase + 2112UL + uint64(qrLen))
                if ch == 0U || ch == 13U || ch == 10U {
                    break
                }
                qrBuf[qrLen] = ch
                qrLen = qrLen + 1
            }

            if !wantLog {
                let _ = SipAbi.VmoUnmap(0UL, outVmo, ScratchBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
                if magic != 0x31303030544C4642UL {
                    result.SetError("Invalid BFLT0001 flight recorder signature")
                    return
                }
                result.Reset(ConsoleTable.KindKeyValue)
                let _ = result.AddColumn("property", false)
                let _ = result.AddColumn("value", false)
                AddKvLiteral(
                    result,
                    "arch",
                    if archMachine == 0xAA64UL {
                        "arm64"
                    } else {
                        "x86_64"
                    }
                )
                AddKvU64(result, "cpus", onlineCpus)
                AddKvU64(result, "cycle_mhz", cycleHz / 1000000UL)
                AddKvLiteral(
                    result,
                    "iommu",
                    if iommuBackend == 1UL {
                        "intel-vtd"
                    } else if iommuBackend == 2UL {
                        "amd-vi"
                    } else if iommuBackend == 3UL {
                        "arm-smmuv3"
                    } else if iommuBackend == 0UL {
                        "none"
                    } else {
                        "unknown"
                    }
                )
                AddKvU64(result, "pcie_devices", pcieDevs)
                AddKvLiteral(
                    result,
                    "secure_boot",
                    if (r1 & 32UL) != 0UL {
                        "enabled"
                    } else {
                        "disabled"
                    }
                )
                AddKvLiteral(
                    result,
                    "boot_slot",
                    if bootSlot != 0UL {
                        "B"
                    } else {
                        "A"
                    }
                )
                AddKvLiteral(
                    result,
                    "nvme",
                    if (r1 & 1UL) != 0UL {
                        "online"
                    } else {
                        "absent"
                    }
                )
                AddKvLiteral(
                    result,
                    "sata_ahci",
                    if (r1 & 2UL) != 0UL {
                        "online"
                    } else {
                        "absent"
                    }
                )
                AddKvLiteral(
                    result,
                    "usb_xhci",
                    if (r1 & 4UL) != 0UL {
                        "online"
                    } else {
                        "absent"
                    }
                )
                AddKvLiteral(
                    result,
                    "network",
                    if (r1 & 8UL) != 0UL {
                        "online"
                    } else {
                        "absent"
                    }
                )
                AddKvLiteral(
                    result,
                    "gop_display",
                    if (r1 & 16UL) != 0UL {
                        "active"
                    } else {
                        "headless"
                    }
                )
                AddKvLiteral(
                    result,
                    "readonly_mode",
                    if (r1 & 64UL) != 0UL {
                        "true"
                    } else {
                        "false"
                    }
                )
                let qrRow = result.AddRow()
                if qrRow >= 0 {
                    result.SetCellLiteral(qrRow, 0, "qr_token", 0UL)
                    result.SetCellSlice(qrRow, 1, qrBuf, 0, qrLen, 0UL)
                }
                return
            }

            result.Reset(ConsoleTable.KindTable)
            let _ = result.AddColumn("seq", true)
            let _ = result.AddColumn("stage", false)
            let _ = result.AddColumn("gate", false)
            let _ = result.AddColumn("val0", true)
            let _ = result.AddColumn("val1", true)
            let count = if writeSeq < 16UL {
                writeSeq
            } else {
                16UL
            }
            let startSeq = writeSeq - count
            var idx uint64 = 0UL
            let tagBuf = [8]uint8{}
            while idx < count {
                let sNum = startSeq + idx
                let slot = sNum & 63UL
                let entAddr = ScratchBase + 64UL + (slot * 32UL)
                let stTag = SipAbi.ReadU32(entAddr + 8UL)
                let gtTag = SipAbi.ReadU32(entAddr + 12UL)
                let v0 = SipAbi.ReadU64(entAddr + 16UL)
                let v1 = SipAbi.ReadU64(entAddr + 24UL)
                let row = result.AddRow()
                if row >= 0 {
                    result.SetCellU64(row, 0, sNum)
                    tagBuf[0] = uint8(stTag & 0xFFU)
                    tagBuf[1] = uint8((stTag >> 8) & 0xFFU)
                    tagBuf[2] = uint8((stTag >> 16) & 0xFFU)
                    tagBuf[3] = uint8((stTag >> 24) & 0xFFU)
                    result.SetCellSlice(row, 1, tagBuf, 0, 4, uint64(stTag))
                    tagBuf[4] = uint8(gtTag & 0xFFU)
                    tagBuf[5] = uint8((gtTag >> 8) & 0xFFU)
                    tagBuf[6] = uint8((gtTag >> 16) & 0xFFU)
                    tagBuf[7] = uint8((gtTag >> 24) & 0xFFU)
                    result.SetCellSlice(row, 2, tagBuf, 4, 4, uint64(gtTag))
                    result.SetCellU64(row, 3, v0)
                    result.SetCellU64(row, 4, v1)
                }
                idx = idx + 1UL
            }
            let sumRow = result.AddRow()
            if sumRow >= 0 {
                result.SetCellU64(sumRow, 0, writeSeq)
                result.SetCellLiteral(sumRow, 1, "BFLT", 0UL)
                result.SetCellSlice(sumRow, 2, qrBuf, 0, qrLen, 0UL)
                result.SetCellU64(sumRow, 3, payloadCrc)
                result.SetCellU64(sumRow, 4, magic)
            }
            let _ = SipAbi.VmoUnmap(0UL, outVmo, ScratchBase, 0UL, 4096UL)
            if (r1 & 64UL) == 0UL && Ctx.FsEp != 0UL {
                var sysInode uint32 = 0U
                var sysKind uint32 = 0U
                var sysLen uint64 = 0UL
                if LookupChildEntry(1U, 0x00006D6574737973UL, 0UL, out sysInode, out sysKind, out sysLen) &&
                    sysInode != 0U {
                    let logName = [12]uint8{108U, 97U, 115U, 116U, 98U, 111U, 111U, 116U, 46U, 108U, 111U, 103U}
                    let _ = WriteExistingVmoUtf8(sysInode, logName, 0, 12, outVmo, 4096UL)
                }
            }
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "keymap") {
            ConsoleUserAndKeymapHandler.ExecuteKeymap(this, line, st, result)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "user") {
            ConsoleUserAndKeymapHandler.ExecuteUser(this, line, st, result)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "reboot") || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "halt") {
            let cmd = if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "reboot") {
                2UL
            } else {
                3UL
            }
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let _ = SipServiceProtocol.CallSessionBlocking(
                Ctx.DirEp,
                Ctx.DirRingVaddr,
                SipServiceProtocol.DirOpSystemControl,
                0U,
                Ctx.AllocReqId(),
                cmd,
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
            result.SetText(
                if cmd == 2UL {
                    "Rebooting machine..."
                } else {
                    "Halting machine..."
                }
            )
            return
        }

        result.SetError(
            "Unknown system verb. Try: status, version, audit, memory, cpus, compat, keymap, user, log, reboot, halt"
        )
    }

    /// Executes the `service` noun (`list`, `inspect`, `start`, `stop`, `restart`).
    /// @param line Input ASCII buffer.
    /// @param st Parsed stage.
    /// @param result Output table.
    private func ExecuteService(line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        let hasVerb = st.VerbTok >= 0
        let vOff = if hasVerb {
            st.TokOffs[st.VerbTok]
        } else {
            0
        }
        let vLen = if hasVerb {
            st.TokLens[st.VerbTok]
        } else {
            0
        }

        if !hasVerb || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "list") {
            PopulateServiceList(result)
            return
        }

        if st.TargetTok < 0 {
            result.SetError("Missing service tag (example: service restart BLK.NVME)")
            return
        }
        let tOff = st.TokOffs[st.TargetTok]
        let tLen = st.TokLens[st.TargetTok]
        let svcTag = TextBuf.EncodeUpperTag8(line, tOff, tLen)

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "inspect") {
            PopulateServiceList(_pipeScratch)
            var r int32 = 0
            while r < _pipeScratch.RowCount {
                if _pipeScratch.CellNums[r * ConsoleTable.MaxCols] == svcTag {
                    result.Reset(ConsoleTable.KindKeyValue)
                    let _ = result.AddColumn("field", false)
                    let _ = result.AddColumn("value", false)
                    var c int32 = 0
                    while c < _pipeScratch.ColCount {
                        let row = result.AddRow()
                        if row >= 0 {
                            result.SetCellSlice(
                                row,
                                0,
                                _pipeScratch.ColNames,
                                c * ConsoleTable.ColNameStride,
                                _pipeScratch.ColNameLens[c],
                                0UL
                            )
                            let idx = (r * ConsoleTable.MaxCols) + c
                            result.SetCellSlice(
                                row,
                                1,
                                _pipeScratch.CellText,
                                idx * ConsoleTable.CellStride,
                                _pipeScratch.CellLens[idx],
                                _pipeScratch.CellNums[idx]
                            )
                        }
                        c = c + 1
                    }
                    return
                }
                r = r + 1
            }
            result.SetError("Service not found. Run: service list")
            return
        }

        var action uint64 = 0UL
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "start") {
            action = 1UL
        } else if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "stop") {
            action = 2UL
        } else if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "restart") {
            action = 3UL
        } else {
            result.SetError("Unknown service verb. Try: list, inspect, start, stop, restart")
            return
        }

        let rpcSt = ControlService(svcTag, action)
        if rpcSt != SipServiceProtocol.RpcOk {
            result.SetError("Service lifecycle operation failed or service is protected")
            return
        }
        result.SetText("Service command completed")
    }

    /// Executes the `task` noun (`list`, `run`, `inspect`, `stop`).
    /// @param line Input ASCII buffer.
    /// @param st Parsed stage.
    /// @param result Output table.
    private func ExecuteTask(line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        let hasVerb = st.VerbTok >= 0
        let vOff = if hasVerb {
            st.TokOffs[st.VerbTok]
        } else {
            0
        }
        let vLen = if hasVerb {
            st.TokLens[st.VerbTok]
        } else {
            0
        }

        if !hasVerb || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "list") {
            PopulateTaskList(result)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "run") {
            if st.TargetTok < 0 {
                result.SetError("Usage: task run <path> [wait:true|false]")
                return
            }
            var waitFlag = true
            var wOff int32 = 0
            var wLen int32 = 0
            if st.TryGetOption(line, "wait", out wOff, out wLen) {
                if !TextBuf.TryParseBool(line, wOff, wLen, out waitFlag) {
                    result.SetError("wait option must be true or false")
                    return
                }
            }
            RunGuestBinary(line, st.TokOffs[st.TargetTok], st.TokLens[st.TargetTok], waitFlag, result)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "inspect") || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "stop") {
            if st.TargetTok < 0 {
                result.SetError("Usage: task inspect|stop <id>")
                return
            }
            var idVal uint64 = 0UL
            if !TextBuf.TryParseSizeOrU64(line, st.TokOffs[st.TargetTok], st.TokLens[st.TargetTok], out idVal) {
                result.SetError("Invalid numeric task id")
                return
            }
            ReapExitedTasks()
            var slot int32 = -1
            var i int32 = 0
            while i < MaxTasks {
                if _taskActive[i] != 0U && uint64(_taskIds[i]) == idVal {
                    slot = i
                    break
                }
                i = i + 1
            }
            if slot < 0 {
                result.SetError("Task id not found. Run: task list")
                return
            }
            if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "stop") {
                StopTaskSlot(slot)
                result.SetText("Task stopped and handles reclaimed")
                return
            }
            result.Reset(ConsoleTable.KindKeyValue)
            let _ = result.AddColumn("field", false)
            let _ = result.AddColumn("value", false)
            AddKvU64(result, "id", uint64(_taskIds[slot]))
            AddKvLiteral(
                result,
                "kind",
                if _taskKinds[slot] == 1U {
                    "Linux ELF64 Pico-process"
                } else {
                    "Win64 PE32+ Pico-process"
                }
            )
            let ctrlBase = PicoCtrlBase + (uint64(slot) * 4096UL)
            AddKvU64(result, "status", SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffStatus))
            AddKvU64(result, "traps", SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffReflectedSyscalls))
            return
        }

        result.SetError("Unknown task verb. Try: list, run, inspect, stop")
    }

    /// Launches a BasaltFS ELF64 or Win64 PE32+ guest binary in an isolated Pico-process sandbox.
    /// @param line Source command buffer.
    /// @param pathOff Path token offset.
    /// @param pathLen Path token length.
    /// @param waitForExit True to wait for completion and capture guest stdout.
    /// @param result Output table receiving exit status and stdout.
    public func RunGuestBinary(line[]uint8, pathOff int32, pathLen int32, waitForExit bool, result ConsoleTable) void {
        if _picoHostVmo == 0UL || _picoHostBytes == 0UL {
            let pkgsIno = EnsurePkgsDirectory()
            if pkgsIno != 0U {
                let nameBuf = [16]uint8{}
                var nameLen int32 = 0
                TextBuf.AppendLiteral(nameBuf, ref nameLen, 16, "picohost.exe")
                var pn0 uint64 = 0UL
                var pn1 uint64 = 0UL
                var pIno uint32 = 0U
                var pKind uint32 = 0U
                var pLen uint64 = 0UL
                if TextBuf.EncodeName16(nameBuf, 0, nameLen, out pn0, out pn1) &&
                    LookupChildEntry(pkgsIno, pn0, pn1, out pIno, out pKind, out pLen) &&
                    pKind == 2U {
                    var loadedVmo uint64 = 0UL
                    var loadedBytes uint64 = 0UL
                    if PicoProcessLauncher.FsReadRoVmo(Ctx, pIno, out loadedVmo, out loadedBytes) &&
                        loadedVmo != 0UL &&
                        loadedBytes > 0UL {
                        _picoHostVmo = loadedVmo
                        _picoHostBytes = loadedBytes
                    }
                }
            }
        }
        if _picoHostVmo == 0UL || _picoHostBytes == 0UL {
            result.SetError("Foreign OS compatibility package not installed (install picohost.exe to /pkgs)")
            return
        }
        var fileInode uint32 = 0U
        var fileKind uint32 = 0U
        var parentInode uint32 = 0U
        var n0 uint64 = 0UL
        var n1 uint64 = 0UL
        var fileLen uint64 = 0UL
        if !ResolvePath(
            line,
            pathOff,
            pathLen,
            out parentInode,
            out fileInode,
            out fileKind,
            out fileLen,
            out n0,
            out n1
        ) ||
            fileInode == 0U ||
            fileKind != 2U {
            result.SetError("Binary file not found in BasaltFS")
            return
        }

        var guestRoVmo uint64 = 0UL
        var guestBytes uint64 = 0UL
        if !PicoProcessLauncher.FsReadRoVmo(Ctx, fileInode, out guestRoVmo, out guestBytes) {
            result.SetError("Failed to open binary VMO from FS.ROOT")
            return
        }

        var mapped uint64 = 0UL
        var guestKind uint64 = 0UL
        var detectedFmt uint32 = FileFormatInspector.FormatBinary
        if SipAbi.VmoMap(0UL, guestRoVmo, ScratchBase, 0UL, 4096UL, SipAbi.ProtRead, out mapped) == 0L {
            let sampleLen = if guestBytes < 4096UL {
                guestBytes
            } else {
                4096UL
            }
            detectedFmt = FileFormatInspector.Classify(ScratchBase, sampleLen, guestBytes)
            if detectedFmt == FileFormatInspector.FormatElf64X64 {
                guestKind = 1UL
            } else if detectedFmt == FileFormatInspector.FormatPe64X64 {
                guestKind = 2UL
            }
            let _ = SipAbi.VmoUnmap(0UL, guestRoVmo, ScratchBase, 0UL, 4096UL)
        }
        if guestKind == 0UL {
            let _ = SipAbi.CapRevoke(guestRoVmo, 1UL)
            if detectedFmt == FileFormatInspector.FormatElf64Arm64 ||
                detectedFmt == FileFormatInspector.FormatPe64Arm64 {
                result.SetError("Executable targets ARM64, host is x86_64")
            } else {
                result.SetError("File is not an x86_64 ELF64 or Win64 PE32+ executable")
            }
            return
        }

        if !_picoReady {
            if !PicoProcessLauncher.PrepareSharedPicoHostTemplate(_picoHostVmo, _picoHostBytes) {
                let _ = SipAbi.CapRevoke(guestRoVmo, 1UL)
                result.SetError("Failed to prepare shared PICOHOST.EXE template")
                return
            }
            _picoReady = true
        }

        ReapExitedTasks()
        var slot int32 = -1
        var i int32 = 0
        while i < MaxTasks {
            if _taskActive[i] == 0U {
                slot = i
                break
            }
            i = i + 1
        }
        if slot < 0 {
            let _ = SipAbi.CapRevoke(guestRoVmo, 1UL)
            result.SetError("Maximum 8 concurrent tasks active. Stop a task first")
            return
        }

        var ctrlVmo uint64 = 0UL
        let ctrlBase = PicoCtrlBase + (uint64(slot) * 4096UL)
        if SipAbi.VmoCreate(4096UL, out ctrlVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ctrlVmo,
            ctrlBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if ctrlVmo != 0UL {
                let _ = SipAbi.CapRevoke(ctrlVmo, 1UL)
            }
            let _ = SipAbi.CapRevoke(guestRoVmo, 1UL)
            result.SetError("Failed to allocate Pico control VMO")
            return
        }

        let winX = uint64(80 + (slot * 36))
        let winY = uint64(110 + (slot * 28))
        let winXY = (winY << 32) | winX
        let winWH = (260UL << 32) | 380UL
        PicoProcessLauncher.InitControlVmo(
            ctrlBase,
            guestKind,
            TscHz,
            guestBytes,
            parentInode,
            winXY,
            winWH,
            uint64(10 + slot),
            n0,
            n1
        )

        let privTmp = [16]uint64{}
        var taskCap uint64 = 0UL
        var threadCap uint64 = 0UL
        var bootEp uint64 = 0UL
        var bootRing uint64 = 0UL
        let taskId = _nextTaskId
        _nextTaskId = _nextTaskId + 1U
        if !PicoProcessLauncher.LaunchSharedPicoSandbox(
            Ctx,
            0x7A5C0000UL + uint64(taskId),
            ctrlVmo,
            guestRoVmo,
            privTmp,
            out taskCap,
            out threadCap,
            out bootEp,
            out bootRing
        ) {
            let _ = SipAbi.VmoUnmap(0UL, ctrlVmo, ctrlBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ctrlVmo, 1UL)
            result.SetError("Failed to launch Pico-process sandbox")
            return
        }

        _taskActive[slot] = 1U
        _taskIds[slot] = taskId
        _taskHandles[slot] = taskCap
        _taskThreads[slot] = threadCap
        _taskBootEps[slot] = bootEp
        _taskBootRings[slot] = bootRing
        _taskCtrlVmos[slot] = ctrlVmo
        _taskName0[slot] = n0
        _taskName1[slot] = n1
        _taskKinds[slot] = uint32(guestKind)
        var p int32 = 0
        while p < 16 {
            _taskPrivVmos[(slot * 16) + p] = privTmp[p]
            p = p + 1
        }

        if !waitForExit {
            result.Reset(ConsoleTable.KindText)
            TextBuf.AppendLiteral(result.TextPool, ref result.TextLen, 4096, "Launched task ")
            TextBuf.AppendU64(result.TextPool, ref result.TextLen, 4096, uint64(taskId))
            TextBuf.AppendLiteral(result.TextPool, ref result.TextLen, 4096, " in background")
            return
        }

        var wIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, threadCap, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()
        let exitCode = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffGuestExitCode)
        let traps = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffReflectedSyscalls)
        let outLen = SipAbi.ReadU64(ctrlBase + PicoLauncherProtocol.OffStdoutLen)

        result.Reset(ConsoleTable.KindText)
        if outLen > 0UL {
            let capBytes = if outLen < PicoLauncherProtocol.MaxStdoutBlobBytes {
                outLen
            } else {
                PicoLauncherProtocol.MaxStdoutBlobBytes
            }
            var b uint64 = 0UL
            while b < capBytes && result.TextLen < 3800 {
                TextBuf.AppendByte(
                    result.TextPool,
                    ref result.TextLen,
                    4096,
                    SipAbi.ReadU8(ctrlBase + PicoLauncherProtocol.OffStdoutBlob + b)
                )
                b = b + 1UL
            }
            if result.TextLen > 0 && result.TextPool[result.TextLen - 1] != 10U {
                TextBuf.AppendByte(result.TextPool, ref result.TextLen, 4096, 10U)
            }
        }
        TextBuf.AppendLiteral(result.TextPool, ref result.TextLen, 4096, "exit=")
        TextBuf.AppendU64(result.TextPool, ref result.TextLen, 4096, exitCode)
        TextBuf.AppendLiteral(result.TextPool, ref result.TextLen, 4096, " traps=")
        TextBuf.AppendU64(result.TextPool, ref result.TextLen, 4096, traps)
        StopTaskSlot(slot)
    }

    /// Executes the `device` noun (`list`, `inspect`).
    /// @param line Input ASCII buffer.
    /// @param st Parsed stage.
    /// @param result Output table.
    private func ExecuteDevice(line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        let hasVerb = st.VerbTok >= 0
        let vOff = if hasVerb {
            st.TokOffs[st.VerbTok]
        } else {
            0
        }
        let vLen = if hasVerb {
            st.TokLens[st.VerbTok]
        } else {
            0
        }

        if !hasVerb || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "list") {
            PopulateDeviceList(result)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "inspect") {
            if st.TargetTok < 0 || BootInfoBase == 0UL {
                result.SetError("Usage: device inspect <bb:dd.f>")
                return
            }
            let tOff = st.TokOffs[st.TargetTok]
            let tLen = st.TokLens[st.TargetTok]
            let devCount = uint64(SipAbi.ReadU32(BootInfoBase + 0x28UL))
            let devOff = uint64(SipAbi.ReadU32(BootInfoBase + 0x2CUL))
            let bdfBuf = [16]uint8{}
            var i uint64 = 0UL
            while i < devCount {
                let entry = BootInfoBase + devOff + (i * 128UL)
                let bdf = SipAbi.ReadU16(entry + 0x0AUL)
                var bLen int32 = 0
                FormatBdf(bdfBuf, ref bLen, 16, bdf)
                if TextBuf.SliceEqualsIgnoreCase(bdfBuf, 0, bLen, line, tOff, tLen) {
                    result.Reset(ConsoleTable.KindKeyValue)
                    let _ = result.AddColumn("field", false)
                    let _ = result.AddColumn("value", false)
                    AddKvSlice(result, "bdf", bdfBuf, 0, bLen)
                    AddKvHex(result, "vendor_id", uint64(SipAbi.ReadU16(entry + 0x0CUL)), 4)
                    AddKvHex(result, "device_id", uint64(SipAbi.ReadU16(entry + 0x0EUL)), 4)
                    AddKvLiteral(result, "class", DescribePciClass(SipAbi.ReadU32(entry + 0x10UL) >> 8))
                    AddKvU64(result, "msix_vectors", uint64(SipAbi.ReadU16(entry + 0x14UL)))
                    AddKvBytes(result, "bar0_size", SipAbi.ReadU64(entry + 0x28UL))
                    AddKvBytes(result, "bar2_size", SipAbi.ReadU64(entry + 0x38UL))
                    AddKvBytes(result, "bar4_size", SipAbi.ReadU64(entry + 0x48UL))
                    return
                }
                i = i + 1UL
            }
            result.SetError("PCIe device not found. Run: device list")
            return
        }

        result.SetError("Unknown device verb. Try: list, inspect")
    }

    /// Executes the `volume` noun (`status`, `sync`, `format`).
    /// @param line Input ASCII buffer.
    /// @param st Parsed stage.
    /// @param result Output table.
    private func ExecuteVolume(line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        let hasVerb = st.VerbTok >= 0
        let vOff = if hasVerb {
            st.TokOffs[st.VerbTok]
        } else {
            0
        }
        let vLen = if hasVerb {
            st.TokLens[st.VerbTok]
        } else {
            0
        }

        if !hasVerb || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "status") {
            RefreshStatusTelemetry()
            var totalB uint64 = 0UL
            var usedB uint64 = 0UL
            var inodes uint64 = 0UL
            var gen uint64 = 0UL
            let _ = SipServiceProtocol.CallSessionBlocking(
                Ctx.FsEp,
                Ctx.FsRingVaddr,
                SipServiceProtocol.FsOpStatVolume,
                0U,
                Ctx.AllocReqId(),
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out totalB,
                out usedB,
                out inodes,
                out gen
            )
            result.Reset(ConsoleTable.KindKeyValue)
            let _ = result.AddColumn("field", false)
            let _ = result.AddColumn("value", false)
            AddKvLiteral(
                result,
                "backend",
                if CachedVolumeKind == 4U {
                    "BLK.AHCI (PCIe SATA AHCI)"
                } else if CachedVolumeKind == 2U {
                    "BLK.USB (GPT BasaltFS)"
                } else if CachedVolumeKind == 1U {
                    "BLK.NVME (GPT BasaltFS)"
                } else {
                    "BLK.NVME (RAM-disk fallback)"
                }
            )
            AddKvBytes(result, "capacity", totalB * 4096UL)
            AddKvBytes(result, "used", usedB * 4096UL)
            AddKvBytes(result, "free", (totalB - usedB) * 4096UL)
            AddKvU64(result, "live_inodes", inodes)
            AddKvU64(result, "commit_generation", gen)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "sync") {
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let syncSt = SipServiceProtocol.CallSessionBlocking(
                Ctx.FsEp,
                Ctx.FsRingVaddr,
                SipServiceProtocol.FsOpSyncVolume,
                0U,
                Ctx.AllocReqId(),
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
            let rpcSt = if syncSt == SipServiceProtocol.RpcOk {
                SipServiceProtocol.CallSessionBlocking(
                    Ctx.FsEp,
                    Ctx.FsRingVaddr,
                    SipServiceProtocol.FsOpRemountFromDisk,
                    0U,
                    Ctx.AllocReqId(),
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
            } else {
                syncSt
            }
            if rpcSt != SipServiceProtocol.RpcOk {
                result.SetError("Volume sync/verify failed")
                return
            }
            RefreshStatusTelemetry()
            result.SetText("Volume flushed and verified on disk")
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "format") {
            var cOff int32 = 0
            var cLen int32 = 0
            if !st.TryGetOption(line, "confirm", out cOff, out cLen) || !TextBuf.EqualsIgnoreCase(
                line,
                cOff,
                cLen,
                "yes"
            ) {
                result.SetError("Refused destructive format. Pass confirm:yes to format BasaltFS")
                return
            }
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let rpcSt = SipServiceProtocol.CallSessionBlocking(
                Ctx.FsEp,
                Ctx.FsRingVaddr,
                SipServiceProtocol.FsOpFormatVolume,
                0U,
                Ctx.AllocReqId(),
                SipServiceProtocol.FormatConfirmMagic,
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
            if rpcSt != SipServiceProtocol.RpcOk {
                result.SetError("Volume format failed")
                return
            }
            CwdInode = 1U
            CwdPath[0] = 47U
            CwdPathLen = 1
            SeedDefaultVolumeIfEmpty()
            result.SetText("BasaltFS v2 formatted cleanly (/system, /pkgs, /apps, /users, /volumes)")
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "list") {
            ExecuteVolumeList(result)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "mount") {
            ExecuteVolumeMount(line, st, result)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "unmount") {
            ExecuteVolumeUnmount(line, st, result)
            return
        }

        result.SetError("Unknown volume verb. Try: status, list, mount, unmount, sync, format confirm:yes")
    }

    /// Executes `volume list`, displaying the root `/` volume and all active `/volumes/<label>` mounts via `FsOpListMounts`.
    /// @param result Output structured table.
    private func ExecuteVolumeList(result ConsoleTable) void {
        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("mount", false)
        let _ = result.AddColumn("fs", false)
        let _ = result.AddColumn("mode", false)
        let _ = result.AddColumn("backend", false)
        let _ = result.AddColumn("capacity", true)

        var totalB uint64 = 0UL
        var usedB uint64 = 0UL
        var inodes uint64 = 0UL
        var gen uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            Ctx.FsEp,
            Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
            0U,
            Ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out totalB,
            out usedB,
            out inodes,
            out gen
        )
        let rootRow = result.AddRow()
        if rootRow >= 0 {
            result.SetCellLiteral(rootRow, 0, "/", 0UL)
            result.SetCellLiteral(rootRow, 1, "basaltfs", 1UL)
            result.SetCellLiteral(rootRow, 2, "rw", 0UL)
            let rootBk = if CachedVolumeKind == 4U {
                "BLK.AHCI"
            } else if CachedVolumeKind == 2U {
                "BLK.USB"
            } else {
                "BLK.NVME"
            }
            result.SetCellLiteral(rootRow, 3, rootBk, 0UL)
            let capBuf = [32]uint8{}
            var capLen int32 = 0
            TextBuf.AppendHumanBytes(capBuf, ref capLen, 32, totalB * 4096UL)
            result.SetCellSlice(rootRow, 4, capBuf, 0, capLen, totalB * 4096UL)
            SipHeap.Release(capBuf)
        }

        var outVmo uint64 = 0UL
        var outGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, rwGrant, out outGrant) != 0L {
            if outVmo != 0UL {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
            }
            return
        }
        if !SipServiceProtocol.SendHandleBlocking(Ctx.FsEp, outGrant) {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return
        }
        var mCount uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let listSt = SipServiceProtocol.CallSessionBlocking(
            Ctx.FsEp,
            Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpListMounts,
            0U,
            Ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out mCount,
            out r1,
            out r2,
            out r3
        )
        var mapped uint64 = 0UL
        let mapSt = if listSt == SipServiceProtocol.RpcOk {
            SipAbi.VmoMap(0UL, outVmo, ScratchBase, 0UL, 4096UL, SipAbi.ProtRead, out mapped)
        } else {
            -1L
        }
        if mapSt == 0L {
            let tmp = [48]uint8{}
            var i uint64 = 0UL
            while i < mCount && i < 4UL {
                let rec = ScratchBase + (i * SipServiceProtocol.MountRecordBytes)
                let fsKind = SipAbi.ReadU32(rec + 0x00UL)
                let isRo = SipAbi.ReadU32(rec + 0x04UL)
                let bTag = SipAbi.ReadU64(rec + 0x08UL)
                let mBlocks = SipAbi.ReadU64(rec + 0x10UL)
                let lblLen = int32(SipAbi.ReadU16(rec + 0x24UL))
                let row = result.AddRow()
                if row >= 0 {
                    var pLen int32 = 0
                    TextBuf.AppendLiteral(tmp, ref pLen, 48, "/volumes/")
                    var c int32 = 0
                    while c < lblLen && c < 24 && pLen < 48 {
                        tmp[pLen] = SipAbi.ReadU8(rec + 0x28UL + uint64(c))
                        pLen = pLen + 1
                        c = c + 1
                    }
                    result.SetCellSlice(row, 0, tmp, 0, pLen, i + 1UL)
                    let fsName = if fsKind == SipServiceProtocol.MountFsKindBasaltFs {
                        "basaltfs"
                    } else if fsKind == SipServiceProtocol.MountFsKindFat32 {
                        "fat32"
                    } else {
                        "external"
                    }
                    result.SetCellLiteral(row, 1, fsName, uint64(fsKind))
                    let modeName = if isRo != 0U {
                        "ro"
                    } else {
                        "rw"
                    }
                    result.SetCellLiteral(row, 2, modeName, uint64(isRo))
                    var tLen int32 = 0
                    TextBuf.AppendTag8(tmp, ref tLen, 48, bTag)
                    result.SetCellSlice(row, 3, tmp, 0, tLen, bTag)
                    var cLen int32 = 0
                    TextBuf.AppendHumanBytes(tmp, ref cLen, 48, mBlocks * 4096UL)
                    result.SetCellSlice(row, 4, tmp, 0, cLen, mBlocks * 4096UL)
                }
                i = i + 1UL
            }
            SipHeap.Release(tmp)
            let _ = SipAbi.VmoUnmap(0UL, outVmo, ScratchBase, 0UL, 4096UL)
        }
        let _ = SipAbi.CapRevoke(outVmo, 1UL)
    }

    /// Executes `volume mount <label> [backend:usb|ahci|nvme] [fstype:auto|basaltfs|fat32] [ro:true]`.
    /// @param line Input command line buffer.
    /// @param st Parsed command stage.
    /// @param result Output text or error result.
    private func ExecuteVolumeMount(line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        if st.TargetTok < 0 {
            result.SetError(
                "Usage: volume mount <label> [backend:usb|ahci|nvme] [fstype:auto|basaltfs|fat32] [ro:true]"
            )
            return
        }
        let lOff = st.TokOffs[st.TargetTok]
        let lLen = st.TokLens[st.TargetTok]
        if lLen <= 0 || lLen > 31 || !SipServiceProtocol.WriteRingPathSlice(Ctx.FsRingVaddr, line, lOff, lLen) {
            result.SetError("Invalid mount label")
            return
        }

        var backendTag = SipServiceProtocol.ServiceTagBlockUsb
        var optOff int32 = 0
        var optLen int32 = 0
        if st.TryGetOption(line, "backend", out optOff, out optLen) {
            if TextBuf.EqualsIgnoreCase(line, optOff, optLen, "nvme") || TextBuf.EqualsIgnoreCase(
                line,
                optOff,
                optLen,
                "BLK.NVME"
            ) {
                backendTag = SipServiceProtocol.ServiceTagBlockNvme
            } else if TextBuf.EqualsIgnoreCase(line, optOff, optLen, "ahci") || TextBuf.EqualsIgnoreCase(
                line,
                optOff,
                optLen,
                "BLK.AHCI"
            ) {
                backendTag = SipServiceProtocol.ServiceTagBlockAhci
            } else if TextBuf.EqualsIgnoreCase(line, optOff, optLen, "usb") || TextBuf.EqualsIgnoreCase(
                line,
                optOff,
                optLen,
                "BLK.USB"
            ) {
                backendTag = SipServiceProtocol.ServiceTagBlockUsb
            } else {
                backendTag = TextBuf.EncodeUpperTag8(line, optOff, optLen)
            }
        }

        var fsKind = SipServiceProtocol.MountFsKindAuto
        if st.TryGetOption(line, "fstype", out optOff, out optLen) {
            if TextBuf.EqualsIgnoreCase(line, optOff, optLen, "basaltfs") {
                fsKind = SipServiceProtocol.MountFsKindBasaltFs
            } else if TextBuf.EqualsIgnoreCase(line, optOff, optLen, "fat32") {
                fsKind = SipServiceProtocol.MountFsKindFat32
            } else if TextBuf.EqualsIgnoreCase(line, optOff, optLen, "auto") {
                fsKind = SipServiceProtocol.MountFsKindAuto
            } else {
                result.SetError("Unsupported fstype. Try: auto, basaltfs, fat32")
                return
            }
        }

        var reqFlags = SipServiceProtocol.FsFlagRingPath
        if st.TryGetOption(line, "ro", out optOff, out optLen) {
            var roBool = false
            if TextBuf.TryParseBool(line, optOff, optLen, out roBool) && roBool {
                reqFlags = reqFlags | SipServiceProtocol.FsFlagMountReadOnly
            }
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let rpcSt = SipServiceProtocol.CallSessionBlocking(
            Ctx.FsEp,
            Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpMountVolume,
            reqFlags,
            Ctx.AllocReqId(),
            backendTag,
            uint64(fsKind),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(lLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if rpcSt != SipServiceProtocol.RpcOk {
            if rpcSt == SipServiceProtocol.RpcErrExists {
                result.SetError("Mount label already active")
            } else if rpcSt == SipServiceProtocol.RpcErrUnsupportedFormat {
                result.SetError("Unrecognized or unavailable filesystem on target backend")
            } else if rpcSt == SipServiceProtocol.RpcErrNoSpace {
                result.SetError("Maximum 4 mounted volumes reached")
            } else {
                result.SetError("Volume mount failed")
            }
            return
        }
        result.SetText("Volume mounted cleanly under /volumes/")
    }

    /// Executes `volume unmount <label>`, flushing and detaching a mounted volume under `/volumes/<label>`.
    /// @param line Input command line buffer.
    /// @param st Parsed command stage.
    /// @param result Output text or error result.
    private func ExecuteVolumeUnmount(line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        if st.TargetTok < 0 {
            result.SetError("Usage: volume unmount <label>")
            return
        }
        let lOff = st.TokOffs[st.TargetTok]
        let lLen = st.TokLens[st.TargetTok]
        if lLen <= 0 || lLen > 31 || !SipServiceProtocol.WriteRingPathSlice(Ctx.FsRingVaddr, line, lOff, lLen) {
            result.SetError("Invalid mount label")
            return
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let rpcSt = SipServiceProtocol.CallSessionBlocking(
            Ctx.FsEp,
            Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpUnmountVolume,
            SipServiceProtocol.FsFlagRingPath,
            Ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(lLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if rpcSt != SipServiceProtocol.RpcOk {
            if rpcSt == SipServiceProtocol.RpcErrExists {
                result.SetError("Volume is busy (open scoped session or write stream)")
            } else if rpcSt == SipServiceProtocol.RpcErrNotFound {
                result.SetError("Mount label not found")
            } else {
                result.SetError("Volume unmount failed")
            }
            return
        }
        if SipServiceProtocol.IsMountedInode(CwdInode) {
            CwdInode = 1U
            CwdPath[0] = 47U
            CwdPathLen = 1
        }
        result.SetText("Volume unmounted cleanly")
    }

    /// Executes the `file` noun (`list`, `cd`, `read`, `write`, `mkdir`, `copy`, `move`, `remove`, `hash`).
    /// @param line Input ASCII buffer.
    /// @param st Parsed stage.
    /// @param result Output table.
    private func ExecuteFile(line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        let hasVerb = st.VerbTok >= 0
        let vOff = if hasVerb {
            st.TokOffs[st.VerbTok]
        } else {
            0
        }
        let vLen = if hasVerb {
            st.TokLens[st.VerbTok]
        } else {
            0
        }

        if !hasVerb || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "list") {
            var targetDir = CwdInode
            if st.TargetTok >= 0 {
                var pIno uint32 = 0U
                var ino uint32 = 0U
                var k uint32 = 0U
                var bl uint64 = 0UL
                var n0 uint64 = 0UL
                var n1 uint64 = 0UL
                if !ResolvePath(
                    line,
                    st.TokOffs[st.TargetTok],
                    st.TokLens[st.TargetTok],
                    out pIno,
                    out ino,
                    out k,
                    out bl,
                    out n0,
                    out n1
                ) ||
                    k != 1U {
                    result.SetError("Directory not found")
                    return
                }
                targetDir = ino
            }
            PopulateFileList(targetDir, result)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "cd") {
            if st.TargetTok < 0 {
                CwdInode = 1U
                CwdPath[0] = 47U
                CwdPathLen = 1
                result.SetText("/")
                return
            }
            var pIno uint32 = 0U
            var ino uint32 = 0U
            var k uint32 = 0U
            var bl uint64 = 0UL
            var n0 uint64 = 0UL
            var n1 uint64 = 0UL
            let tOff = st.TokOffs[st.TargetTok]
            let tLen = st.TokLens[st.TargetTok]
            if tLen == 1 && line[tOff] == 126U {
                var hParent uint32 = 0U
                var hIno uint32 = 0U
                var hKind uint32 = 0U
                var hBl uint64 = 0UL
                var hLeafOff int32 = 0
                var hLeafLen int32 = 0
                if !ResolvePathUtf8(
                    HomePath,
                    0,
                    HomePathLen,
                    out hParent,
                    out hIno,
                    out hKind,
                    out hBl,
                    out hLeafOff,
                    out hLeafLen
                ) ||
                    hIno == 0U ||
                    hKind != 1U {
                    result.SetError("User home directory not found")
                    return
                }
                CwdInode = hIno
                CwdPathLen = 0
                TextBuf.AppendSlice(CwdPath, ref CwdPathLen, 128, HomePath, 0, HomePathLen)
                result.Reset(ConsoleTable.KindText)
                TextBuf.AppendSlice(result.TextPool, ref result.TextLen, 4096, CwdPath, 0, CwdPathLen)
                return
            }
            if !ResolvePath(line, tOff, tLen, out pIno, out ino, out k, out bl, out n0, out n1) || k != 1U {
                result.SetError("Directory not found")
                return
            }
            CwdInode = ino
            UpdateCwdPathString(line, tOff, tLen, ino)
            result.Reset(ConsoleTable.KindText)
            TextBuf.AppendSlice(result.TextPool, ref result.TextLen, 4096, CwdPath, 0, CwdPathLen)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "mkdir") {
            if st.TargetTok < 0 {
                result.SetError("Usage: file mkdir <path>")
                return
            }
            var pIno uint32 = 0U
            var ino uint32 = 0U
            var k uint32 = 0U
            var bl uint64 = 0UL
            var lOff int32 = 0
            var lLen int32 = 0
            let tOff = st.TokOffs[st.TargetTok]
            let tLen = st.TokLens[st.TargetTok]
            if !ResolvePathUtf8(line, tOff, tLen, out pIno, out ino, out k, out bl, out lOff, out lLen) ||
                pIno == 0U ||
                lLen <= 0 ||
                lLen > 255 {
                result.SetError("Invalid parent directory or UTF-8 directory name (max 255 bytes)")
                return
            }
            if !SipServiceProtocol.WriteRingPathSlice(Ctx.FsRingVaddr, line, tOff + lOff, lLen) {
                result.SetError("Failed to stage UTF-8 directory name")
                return
            }
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let mkSt = SipServiceProtocol.CallSessionBlocking(
                Ctx.FsEp,
                Ctx.FsRingVaddr,
                SipServiceProtocol.FsOpMkdir,
                SipServiceProtocol.FsFlagRingPath,
                Ctx.AllocReqId(),
                uint64(pIno),
                0UL,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                uint64(lLen),
                out r0,
                out r1,
                out r2,
                out r3
            )
            if mkSt != SipServiceProtocol.RpcOk || r0 == 0UL {
                result.SetError("Failed to create directory (may already exist)")
                return
            }
            result.SetText("Directory created")
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "write") {
            if st.TargetTok < 0 {
                result.SetError("Usage: file write <path> text:\"...\"")
                return
            }
            var txtOff int32 = 0
            var txtLen int32 = 0
            if !st.TryGetOption(line, "text", out txtOff, out txtLen) {
                result.SetError("Missing text:\"...\" option")
                return
            }
            var pIno uint32 = 0U
            var ino uint32 = 0U
            var k uint32 = 0U
            var bl uint64 = 0UL
            var lOff int32 = 0
            var lLen int32 = 0
            let tOff = st.TokOffs[st.TargetTok]
            let tLen = st.TokLens[st.TargetTok]
            if !ResolvePathUtf8(line, tOff, tLen, out pIno, out ino, out k, out bl, out lOff, out lLen) ||
                pIno == 0U ||
                lLen <= 0 ||
                lLen > 255 {
                result.SetError("Invalid file path")
                return
            }
            if !WriteBytesFileUtf8(pIno, line, tOff + lOff, lLen, line, txtOff, txtLen) {
                result.SetError("File write failed")
                return
            }
            RefreshStatusTelemetry()
            result.SetText("File written")
            return
        }

        let isInfoVerb = TextBuf.EqualsIgnoreCase(line, vOff, vLen, "info")
        let isStatVerb = TextBuf.EqualsIgnoreCase(line, vOff, vLen, "stat")
        let isOpenVerb = TextBuf.EqualsIgnoreCase(line, vOff, vLen, "open")
        if isInfoVerb || isStatVerb || isOpenVerb {
            let isOpen = isOpenVerb
            if st.TargetTok < 0 {
                result.SetError("Usage: file info|stat|open <path>")
                return
            }
            var pIno uint32 = 0U
            var ino uint32 = 0U
            var k uint32 = 0U
            var bl uint64 = 0UL
            var lOff int32 = 0
            var lLen int32 = 0
            if !ResolvePathUtf8(
                line,
                st.TokOffs[st.TargetTok],
                st.TokLens[st.TargetTok],
                out pIno,
                out ino,
                out k,
                out bl,
                out lOff,
                out lLen
            ) ||
                ino == 0U {
                result.SetError("Path not found")
                return
            }
            if k == 1U {
                if isOpen {
                    PopulateFileList(ino, result)
                    return
                }
                result.Reset(ConsoleTable.KindKeyValue)
                let _ = result.AddColumn("field", false)
                let _ = result.AddColumn("value", false)
                AddKvU64(result, "inode", uint64(ino))
                AddKvLiteral(result, "kind", "dir")
                AddKvU64(result, "entries", bl)
                AppendInodeTimestamps(result, ino)
                return
            }

            var readBytes uint64 = 0UL
            var totalBytes uint64 = 0UL
            var fileHash uint64 = 0UL
            var sampleVmo uint64 = 0UL
            if !ReadLeadingRangeVmo(ino, 4096UL, out sampleVmo, out readBytes, out totalBytes, out fileHash) {
                result.SetError("Failed to inspect file header")
                return
            }
            var mapped uint64 = 0UL
            var fmtCode uint32 = FileFormatInspector.FormatEmpty
            if SipAbi.VmoMap(0UL, sampleVmo, ScratchBase, 0UL, 4096UL, SipAbi.ProtRead, out mapped) == 0L {
                fmtCode = FileFormatInspector.Classify(ScratchBase, readBytes, totalBytes)
                if isOpen && FileFormatInspector.IsTextFormat(fmtCode) {
                    result.Reset(ConsoleTable.KindText)
                    let showN = if readBytes < 2048UL {
                        readBytes
                    } else {
                        2048UL
                    }
                    var b uint64 = 0UL
                    while b < showN && result.TextLen < 3900 {
                        TextBuf.AppendByte(result.TextPool, ref result.TextLen, 4096, SipAbi.ReadU8(ScratchBase + b))
                        b = b + 1UL
                    }
                    let _ = SipAbi.VmoUnmap(0UL, sampleVmo, ScratchBase, 0UL, 4096UL)
                    let _ = SipAbi.CapRevoke(sampleVmo, 1UL)
                    return
                }
                let _ = SipAbi.VmoUnmap(0UL, sampleVmo, ScratchBase, 0UL, 4096UL)
            }
            let _ = SipAbi.CapRevoke(sampleVmo, 1UL)

            if isOpen {
                if fmtCode == FileFormatInspector.FormatBpkg {
                    result.SetText("Basalt Package (.bpkg) detected. Run 'pkg install <path>' to verify and install")
                    return
                }
                if TryOpenWithDeclarativeHandler(ino, fmtCode, totalBytes, result) {
                    return
                }
                result.Reset(ConsoleTable.KindError)
                TextBuf.AppendLiteral(result.TextPool, ref result.TextLen, 4096, "No installed app handles ")
                TextBuf.AppendLiteral(
                    result.TextPool,
                    ref result.TextLen,
                    4096,
                    FileFormatInspector.FormatLabel(fmtCode)
                )
                return
            }

            result.Reset(ConsoleTable.KindKeyValue)
            let _ = result.AddColumn("field", false)
            let _ = result.AddColumn("value", false)
            AddKvU64(result, "inode", uint64(ino))
            AddKvLiteral(result, "kind", "file")
            AddKvBytes(result, "size", totalBytes)
            AddKvHex(result, "fnv1a_64", fileHash, 16)
            AddKvLiteral(result, "format", FileFormatInspector.FormatLabel(fmtCode))
            AddKvLiteral(result, "handler", FileFormatInspector.DefaultHandler(fmtCode))
            AppendInodeTimestamps(result, ino)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "read") || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "hash") {
            if st.TargetTok < 0 {
                result.SetError("Usage: file read|hash <path>")
                return
            }
            var pIno uint32 = 0U
            var ino uint32 = 0U
            var k uint32 = 0U
            var bl uint64 = 0UL
            var lOff int32 = 0
            var lLen int32 = 0
            if !ResolvePathUtf8(
                line,
                st.TokOffs[st.TargetTok],
                st.TokLens[st.TargetTok],
                out pIno,
                out ino,
                out k,
                out bl,
                out lOff,
                out lLen
            ) ||
                ino == 0U ||
                k != 2U {
                result.SetError("File not found")
                return
            }
            var sampleVmo uint64 = 0UL
            var readBytes uint64 = 0UL
            var byteLen uint64 = 0UL
            var fileHash uint64 = 0UL
            if !ReadLeadingRangeVmo(ino, 4096UL, out sampleVmo, out readBytes, out byteLen, out fileHash) {
                result.SetError("Failed to read file from FS.ROOT")
                return
            }

            if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "hash") {
                let _ = SipAbi.CapRevoke(sampleVmo, 1UL)
                result.Reset(ConsoleTable.KindKeyValue)
                let _ = result.AddColumn("field", false)
                let _ = result.AddColumn("value", false)
                AddKvU64(result, "inode", uint64(ino))
                AddKvU64(result, "bytes", byteLen)
                AddKvHex(result, "fnv1a_64", fileHash, 16)
                return
            }

            var mapped uint64 = 0UL
            if SipAbi.VmoMap(0UL, sampleVmo, ScratchBase, 0UL, 4096UL, SipAbi.ProtRead, out mapped) != 0L {
                let _ = SipAbi.CapRevoke(sampleVmo, 1UL)
                result.SetError("Failed to map file read buffer")
                return
            }

            var asHex = false
            var aOff int32 = 0
            var aLen int32 = 0
            if st.TryGetOption(line, "as", out aOff, out aLen) && TextBuf.EqualsIgnoreCase(line, aOff, aLen, "bytes") {
                asHex = true
            }
            let fmtCode = FileFormatInspector.Classify(ScratchBase, readBytes, byteLen)
            if !asHex && !FileFormatInspector.IsTextFormat(fmtCode) {
                let _ = SipAbi.VmoUnmap(0UL, sampleVmo, ScratchBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(sampleVmo, 1UL)
                result.Reset(ConsoleTable.KindError)
                TextBuf.AppendLiteral(result.TextPool, ref result.TextLen, 4096, "Binary file (")
                TextBuf.AppendLiteral(
                    result.TextPool,
                    ref result.TextLen,
                    4096,
                    FileFormatInspector.FormatLabel(fmtCode)
                )
                TextBuf.AppendLiteral(
                    result.TextPool,
                    ref result.TextLen,
                    4096,
                    "). Use 'file read <path> as:bytes' or 'file info <path>'"
                )
                return
            }

            var limit uint64 = if asHex {
                256UL
            } else {
                2048UL
            }
            var lOptOff int32 = 0
            var lOptLen int32 = 0
            if st.TryGetOption(line, "limit", out lOptOff, out lOptLen) {
                var parsedLim uint64 = 0UL
                if TextBuf.TryParseSizeOrU64(line, lOptOff, lOptLen, out parsedLim) && parsedLim > 0UL {
                    limit = parsedLim
                }
            }
            let showBytes = if readBytes < limit {
                readBytes
            } else {
                limit
            }

            result.Reset(ConsoleTable.KindText)
            if asHex {
                var off uint64 = 0UL
                while off < showBytes && result.TextLen < 3800 {
                    TextBuf.AppendHexFixed(result.TextPool, ref result.TextLen, 4096, off, 4)
                    TextBuf.AppendLiteral(result.TextPool, ref result.TextLen, 4096, ": ")
                    var col uint64 = 0UL
                    while col < 16UL && (off + col) < showBytes {
                        TextBuf.AppendHexFixed(
                            result.TextPool,
                            ref result.TextLen,
                            4096,
                            uint64(SipAbi.ReadU8(ScratchBase + off + col)),
                            2
                        )
                        TextBuf.AppendByte(result.TextPool, ref result.TextLen, 4096, 32U)
                        col = col + 1UL
                    }
                    TextBuf.AppendByte(result.TextPool, ref result.TextLen, 4096, 10U)
                    off = off + 16UL
                }
            } else {
                var b uint64 = 0UL
                while b < showBytes && result.TextLen < 3900 {
                    let ch = SipAbi.ReadU8(ScratchBase + b)
                    if ch == 10U || ch == 13U || ch == 9U || (ch >= 32U && ch <= 126U) {
                        TextBuf.AppendByte(result.TextPool, ref result.TextLen, 4096, ch)
                    } else {
                        TextBuf.AppendByte(result.TextPool, ref result.TextLen, 4096, 46U)
                    }
                    b = b + 1UL
                }
            }
            let _ = SipAbi.VmoUnmap(0UL, sampleVmo, ScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(sampleVmo, 1UL)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "remove") {
            if st.TargetTok < 0 {
                result.SetError("Usage: file remove <path>")
                return
            }
            var pIno uint32 = 0U
            var ino uint32 = 0U
            var k uint32 = 0U
            var bl uint64 = 0UL
            var lOff int32 = 0
            var lLen int32 = 0
            let tOff = st.TokOffs[st.TargetTok]
            let tLen = st.TokLens[st.TargetTok]
            if !ResolvePathUtf8(line, tOff, tLen, out pIno, out ino, out k, out bl, out lOff, out lLen) ||
                ino == 0U ||
                ino == 1U ||
                lLen <= 0 {
                result.SetError("Path not found or cannot remove root")
                return
            }
            if !SipServiceProtocol.WriteRingPathSlice(Ctx.FsRingVaddr, line, tOff + lOff, lLen) {
                result.SetError("Invalid filename")
                return
            }
            let op = if k == 1U {
                SipServiceProtocol.FsOpRmdir
            } else {
                SipServiceProtocol.FsOpUnlink
            }
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let rpcSt = SipServiceProtocol.CallSessionBlocking(
                Ctx.FsEp,
                Ctx.FsRingVaddr,
                op,
                SipServiceProtocol.FsFlagRingPath,
                Ctx.AllocReqId(),
                uint64(pIno),
                0UL,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                uint64(lLen),
                out r0,
                out r1,
                out r2,
                out r3
            )
            if rpcSt == SipServiceProtocol.RpcErrDenied {
                result.SetError("Protected system directory cannot be removed")
                return
            }
            if rpcSt != SipServiceProtocol.RpcOk {
                result.SetError("Remove failed (directories must be empty)")
                return
            }
            RefreshStatusTelemetry()
            result.SetText("Removed")
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "move") || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "copy") {
            if st.TargetTok < 0 {
                result.SetError("Usage: file copy|move <src> to:<dst>")
                return
            }
            var dstOff int32 = 0
            var dstLen int32 = 0
            if !st.TryGetOption(line, "to", out dstOff, out dstLen) {
                result.SetError("Missing to:<dst> option")
                return
            }
            var sp uint32 = 0U
            var si uint32 = 0U
            var sk uint32 = 0U
            var sbl uint64 = 0UL
            var sLeafOff int32 = 0
            var sLeafLen int32 = 0
            let srcOff = st.TokOffs[st.TargetTok]
            let srcLen = st.TokLens[st.TargetTok]
            if !ResolvePathUtf8(line, srcOff, srcLen, out sp, out si, out sk, out sbl, out sLeafOff, out sLeafLen) ||
                si == 0U {
                result.SetError("Source path not found")
                return
            }
            var dp uint32 = 0U
            var di uint32 = 0U
            var dk uint32 = 0U
            var dbl uint64 = 0UL
            var dLeafOff int32 = 0
            var dLeafLen int32 = 0
            if !ResolvePathUtf8(line, dstOff, dstLen, out dp, out di, out dk, out dbl, out dLeafOff, out dLeafLen) ||
                dp == 0U {
                result.SetError("Destination parent directory not found")
                return
            }
            var finalNameOff = dstOff + dLeafOff
            var finalNameLen = dLeafLen
            if di != 0U && dk == 1U {
                dp = di
                finalNameOff = srcOff + sLeafOff
                finalNameLen = sLeafLen
            }
            if finalNameLen <= 0 || finalNameLen > 255 {
                result.SetError("Invalid destination filename")
                return
            }

            if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "move") {
                if !SipServiceProtocol.WriteRingPathSlice(Ctx.FsRingVaddr, line, finalNameOff, finalNameLen) {
                    result.SetError("Invalid destination filename")
                    return
                }
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let rpcSt = SipServiceProtocol.CallSessionBlocking(
                    Ctx.FsEp,
                    Ctx.FsRingVaddr,
                    SipServiceProtocol.FsOpRename,
                    SipServiceProtocol.FsFlagRingPath,
                    Ctx.AllocReqId(),
                    uint64(si),
                    uint64(dp),
                    0UL,
                    0UL,
                    SipServiceProtocol.RingPathOffset,
                    uint64(finalNameLen),
                    out r0,
                    out r1,
                    out r2,
                    out r3
                )
                if rpcSt != SipServiceProtocol.RpcOk {
                    result.SetError("Move failed")
                    return
                }
                result.SetText("Moved")
                return
            }

            if sk != 2U {
                result.SetError("Only regular files can be copied")
                return
            }
            var roVmo uint64 = 0UL
            var bLen uint64 = 0UL
            if !PicoProcessLauncher.FsReadRoVmo(Ctx, si, out roVmo, out bLen) {
                result.SetError("Failed to read source file")
                return
            }
            let copyOk = WriteExistingVmoUtf8(dp, line, finalNameOff, finalNameLen, roVmo, bLen)
            let _ = SipAbi.CapRevoke(roVmo, 1UL)
            if !copyOk {
                result.SetError("Copy write failed")
                return
            }
            RefreshStatusTelemetry()
            result.SetText("Copied")
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "view") || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "edit") {
            let isEdit = TextBuf.EqualsIgnoreCase(line, vOff, vLen, "edit")
            if st.TargetTok < 0 {
                result.SetError(
                    if isEdit {
                        "Usage: file edit <path>"
                    } else {
                        "Usage: file view <path>"
                    }
                )
                return
            }
            let tOff = st.TokOffs[st.TargetTok]
            let tLen = st.TokLens[st.TargetTok]
            var pIno uint32 = 0U
            var ino uint32 = 0U
            var k uint32 = 0U
            var bl uint64 = 0UL
            var lOff int32 = 0
            var lLen int32 = 0
            if !ResolvePathUtf8(line, tOff, tLen, out pIno, out ino, out k, out bl, out lOff, out lLen) ||
                pIno == 0U ||
                lLen <= 0 ||
                lLen > 255 {
                result.SetError("Invalid file path or missing parent directory")
                return
            }
            if !isEdit {
                if ino == 0U || k != 2U {
                    result.SetError("File not found")
                    return
                }
            } else if ino != 0U && k != 2U {
                result.SetError("Cannot edit a directory")
                return
            }
            BuildNormalizedTargetPath(line, tOff, tLen, InteractivePath, out InteractivePathLen)
            InteractiveMode = if isEdit {
                ConsolePagerEditor.ModeEdit
            } else {
                ConsolePagerEditor.ModeView
            }
            result.SetText(
                if isEdit {
                    "Opened editor"
                } else {
                    "Opened pager"
                }
            )
            return
        }

        result.SetError(
            "Unknown file verb. Try: list, cd, read, view, edit, write, mkdir, copy, move, remove, hash, info, open"
        )
    }

    /// Executes the `window` noun (`list`, `focus`, `move`, `resize`, `close`, `open`).
    /// @param line Input ASCII buffer.
    /// @param st Parsed stage.
    /// @param result Output table.
    private func ExecuteWindow(line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        if CompEp == 0UL {
            result.SetError("Desktop compositor package not installed (UI.COMP offline)")
            return
        }
        let hasVerb = st.VerbTok >= 0
        let vOff = if hasVerb {
            st.TokOffs[st.VerbTok]
        } else {
            0
        }
        let vLen = if hasVerb {
            st.TokLens[st.VerbTok]
        } else {
            0
        }

        if !hasVerb || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "list") {
            result.Reset(ConsoleTable.KindTable)
            let _ = result.AddColumn("id", true)
            let _ = result.AddColumn("title", false)
            let _ = result.AddColumn("x", true)
            let _ = result.AddColumn("y", true)
            let _ = result.AddColumn("w", true)
            let _ = result.AddColumn("h", true)
            let _ = result.AddColumn("focused", false)

            var outVmo uint64 = 0UL
            var outGrant uint64 = 0UL
            let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
            if SipAbi.VmoCreate(4096UL, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, rwGrant, out outGrant) != 0L {
                if outVmo != 0UL {
                    let _ = SipAbi.CapRevoke(outVmo, 1UL)
                }
                result.SetError("Failed to allocate window list VMO")
                return
            }
            if !SipServiceProtocol.SendHandleBlocking(CompEp, outGrant) {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
                result.SetError("UI.COMP transfer failed")
                return
            }
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let stRpc = SipServiceProtocol.CallSessionBlocking(
                CompEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpListWindows,
                0U,
                Ctx.AllocReqId(),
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
            var mapped uint64 = 0UL
            if stRpc != SipServiceProtocol.RpcOk || SipAbi.VmoMap(
                0UL,
                outVmo,
                ScratchBase,
                0UL,
                4096UL,
                SipAbi.ProtRead,
                out mapped
            ) != 0L {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
                result.SetError("Window listing failed")
                return
            }
            let tmp = [32]uint8{}
            var i uint64 = 0UL
            while i < r0 && i < 64UL {
                let rec = ScratchBase + (i * 64UL)
                let winId = SipAbi.ReadU32(rec + 0x00UL)
                let wx = SipAbi.ReadU32(rec + 0x04UL)
                let wy = SipAbi.ReadU32(rec + 0x08UL)
                let ww = SipAbi.ReadU32(rec + 0x0CUL)
                let wh = SipAbi.ReadU32(rec + 0x10UL)
                let focused = SipAbi.ReadU32(rec + 0x1CUL)
                let t0 = SipAbi.ReadU64(rec + 0x20UL)
                let t1 = SipAbi.ReadU64(rec + 0x28UL)
                let row = result.AddRow()
                if row >= 0 {
                    result.SetCellU64(row, 0, uint64(winId))
                    var tLen int32 = 0
                    TextBuf.AppendName16(tmp, ref tLen, 32, t0, t1)
                    result.SetCellSlice(row, 1, tmp, 0, tLen, 0UL)
                    result.SetCellU64(row, 2, uint64(wx))
                    result.SetCellU64(row, 3, uint64(wy))
                    result.SetCellU64(row, 4, uint64(ww))
                    result.SetCellU64(row, 5, uint64(wh))
                    result.SetCellLiteral(
                        row,
                        6,
                        if focused != 0U {
                            "yes"
                        } else {
                            "no"
                        },
                        uint64(focused)
                    )
                }
                i = i + 1UL
            }
            let _ = SipAbi.VmoUnmap(0UL, outVmo, ScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "open") {
            if st.TargetTok < 0 {
                result.SetError("Usage: window open console|inspector")
                return
            }
            let tOff = st.TokOffs[st.TargetTok]
            let tLen = st.TokLens[st.TargetTok]
            if TextBuf.EqualsIgnoreCase(line, tOff, tLen, "console") {
                OpenWindowRequest = 1U
                result.SetText("Opening Console window")
                return
            }
            if TextBuf.EqualsIgnoreCase(line, tOff, tLen, "inspector") || TextBuf.EqualsIgnoreCase(
                line,
                tOff,
                tLen,
                "files"
            ) ||
                TextBuf.EqualsIgnoreCase(line, tOff, tLen, "system") {
                OpenWindowRequest = 2U
                result.SetText("Opening Inspector window")
                return
            }
            result.SetError("Unknown window target. Try: console, inspector")
            return
        }

        if st.TargetTok < 0 {
            result.SetError("Missing window id. Run: window list")
            return
        }
        var winId uint64 = 0UL
        if !TextBuf.TryParseSizeOrU64(line, st.TokOffs[st.TargetTok], st.TokLens[st.TargetTok], out winId) ||
            winId == 0UL {
            result.SetError("Invalid window id")
            return
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "focus") {
            let stRpc = SipServiceProtocol.CallSessionBlocking(
                CompEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpFocusWindow,
                0U,
                Ctx.AllocReqId(),
                winId,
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
            result.SetText(
                if stRpc == SipServiceProtocol.RpcOk {
                    "Window focused"
                } else {
                    "Window focus failed"
                }
            )
            return
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "close") {
            let stRpc = SipServiceProtocol.CallSessionBlocking(
                CompEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpCloseWindow,
                0U,
                Ctx.AllocReqId(),
                winId,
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
            result.SetText(
                if stRpc == SipServiceProtocol.RpcOk {
                    "Window closed"
                } else {
                    "Window close failed"
                }
            )
            return
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "move") || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "resize") {
            let isMove = TextBuf.EqualsIgnoreCase(line, vOff, vLen, "move")
            var aOff int32 = 0
            var aLen int32 = 0
            var bOff int32 = 0
            var bLen int32 = 0
            var v0 uint64 = 0UL
            var v1 uint64 = 0UL
            let ok = if isMove {
                st.TryGetOption(line, "x", out aOff, out aLen) && st.TryGetOption(line, "y", out bOff, out bLen) &&
                    TextBuf.TryParseSizeOrU64(line, aOff, aLen, out v0) && TextBuf.TryParseSizeOrU64(
                    line,
                    bOff,
                    bLen,
                    out v1
                )
            } else {
                st.TryGetOption(line, "w", out aOff, out aLen) && st.TryGetOption(line, "h", out bOff, out bLen) &&
                    TextBuf.TryParseSizeOrU64(line, aOff, aLen, out v0) && TextBuf.TryParseSizeOrU64(
                    line,
                    bOff,
                    bLen,
                    out v1
                )
            }
            if !ok {
                result.SetError(
                    if isMove {
                        "Usage: window move <id> x:<n> y:<n>"
                    } else {
                        "Usage: window resize <id> w:<n> h:<n>"
                    }
                )
                return
            }
            let op = if isMove {
                VulkanCapsuleProtocol.CompOpMoveWindow
            } else {
                VulkanCapsuleProtocol.CompOpResizeWindow
            }
            let stRpc = SipServiceProtocol.CallSessionBlocking(
                CompEp,
                CompRingBase,
                op,
                0U,
                Ctx.AllocReqId(),
                winId,
                (v1 << 32) | (v0 & 0xFFFFFFFFUL),
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            result.SetText(
                if stRpc == SipServiceProtocol.RpcOk {
                    "Window updated"
                } else {
                    "Window update failed"
                }
            )
            return
        }
        result.SetError("Unknown window verb. Try: list, focus, move, resize, close, open")
    }

    /// Executes the `cap` noun (`list`, `create`, `attenuate`, `revoke`).
    /// @param line Input ASCII buffer.
    /// @param st Parsed stage.
    /// @param result Output table.
    private func ExecuteCap(line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        let hasVerb = st.VerbTok >= 0
        let vOff = if hasVerb {
            st.TokOffs[st.VerbTok]
        } else {
            0
        }
        let vLen = if hasVerb {
            st.TokLens[st.VerbTok]
        } else {
            0
        }

        if !hasVerb || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "list") {
            result.Reset(ConsoleTable.KindTable)
            let _ = result.AddColumn("id", true)
            let _ = result.AddColumn("handle", false)
            let _ = result.AddColumn("size", true)
            let _ = result.AddColumn("rights", false)
            let tmp = [32]uint8{}
            var i int32 = 0
            while i < MaxCaps {
                if _capActive[i] != 0U {
                    let row = result.AddRow()
                    if row >= 0 {
                        result.SetCellU64(row, 0, uint64(_capIds[i]))
                        var tLen int32 = 0
                        TextBuf.AppendLiteral(tmp, ref tLen, 32, "0x")
                        TextBuf.AppendHexFixed(tmp, ref tLen, 32, _capHandles[i], 16)
                        result.SetCellSlice(row, 1, tmp, 0, tLen, _capHandles[i])
                        result.SetCellU64(row, 2, _capSizes[i])
                        result.SetCellLiteral(
                            row,
                            3,
                            if _capRights[i] == 1U {
                                "ro"
                            } else {
                                "rw"
                            },
                            uint64(_capRights[i])
                        )
                    }
                }
                i = i + 1
            }
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "create") {
            var sOff int32 = 0
            var sLen int32 = 0
            var sizeBytes uint64 = 4096UL
            if st.TryGetOption(line, "size", out sOff, out sLen) {
                if !TextBuf.TryParseSizeOrU64(line, sOff, sLen, out sizeBytes) || sizeBytes == 0UL {
                    result.SetError("Invalid size value (example: size:64kb)")
                    return
                }
            }
            let pageBytes = (sizeBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
            var slot int32 = -1
            var i int32 = 0
            while i < MaxCaps {
                if _capActive[i] == 0U {
                    slot = i
                    break
                }
                i = i + 1
            }
            if slot < 0 {
                result.SetError("Capability table full (max 16). Revoke an unused cap first")
                return
            }
            var h uint64 = 0UL
            if SipAbi.VmoCreate(pageBytes, out h) != 0L {
                result.SetError("VmoCreate syscall failed")
                return
            }
            let id = _nextCapId
            _nextCapId = _nextCapId + 1U
            _capActive[slot] = 1U
            _capIds[slot] = id
            _capHandles[slot] = h
            _capSizes[slot] = pageBytes
            _capRights[slot] = 2U
            RefreshStatusTelemetry()
            result.Reset(ConsoleTable.KindKeyValue)
            let _ = result.AddColumn("field", false)
            let _ = result.AddColumn("value", false)
            AddKvU64(result, "id", uint64(id))
            AddKvHex(result, "handle", h, 16)
            AddKvBytes(result, "size", pageBytes)
            AddKvLiteral(result, "rights", "rw")
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "attenuate") {
            if st.TargetTok < 0 {
                result.SetError("Usage: cap attenuate <id> rights:ro|rw")
                return
            }
            var idVal uint64 = 0UL
            if !TextBuf.TryParseSizeOrU64(line, st.TokOffs[st.TargetTok], st.TokLens[st.TargetTok], out idVal) {
                result.SetError("Invalid cap id")
                return
            }
            var rOff int32 = 0
            var rLen int32 = 0
            var roOnly = true
            if st.TryGetOption(line, "rights", out rOff, out rLen) && TextBuf.EqualsIgnoreCase(line, rOff, rLen, "rw") {
                roOnly = false
            }
            let srcSlot = FindCapSlot(idVal)
            if srcSlot < 0 {
                result.SetError("Cap id not found")
                return
            }
            var dstSlot int32 = -1
            var i int32 = 0
            while i < MaxCaps {
                if _capActive[i] == 0U {
                    dstSlot = i
                    break
                }
                i = i + 1
            }
            if dstSlot < 0 {
                result.SetError("Capability table full")
                return
            }
            let mask = if roOnly {
                SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
            } else {
                SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
            }
            var derived uint64 = 0UL
            if SipAbi.VmoGrant(_capHandles[srcSlot], mask, out derived) != 0L {
                result.SetError("VmoGrant attenuation denied")
                return
            }
            let id = _nextCapId
            _nextCapId = _nextCapId + 1U
            _capActive[dstSlot] = 1U
            _capIds[dstSlot] = id
            _capHandles[dstSlot] = derived
            _capSizes[dstSlot] = _capSizes[srcSlot]
            _capRights[dstSlot] = if roOnly {
                1U
            } else {
                2U
            }
            result.Reset(ConsoleTable.KindKeyValue)
            let _ = result.AddColumn("field", false)
            let _ = result.AddColumn("value", false)
            AddKvU64(result, "id", uint64(id))
            AddKvHex(result, "handle", derived, 16)
            AddKvLiteral(
                result,
                "rights",
                if roOnly {
                    "ro"
                } else {
                    "rw"
                }
            )
            return
        }

        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "revoke") {
            if st.TargetTok < 0 {
                result.SetError("Usage: cap revoke <id>")
                return
            }
            var idVal uint64 = 0UL
            if !TextBuf.TryParseSizeOrU64(line, st.TokOffs[st.TargetTok], st.TokLens[st.TargetTok], out idVal) {
                result.SetError("Invalid cap id")
                return
            }
            let slot = FindCapSlot(idVal)
            if slot < 0 {
                result.SetError("Cap id not found")
                return
            }
            let _ = SipAbi.CapRevoke(_capHandles[slot], 1UL)
            _capActive[slot] = 0U
            _capHandles[slot] = 0UL
            RefreshStatusTelemetry()
            result.SetText("Capability revoked")
            return
        }

        result.SetError("Unknown cap verb. Try: list, create, attenuate, revoke")
    }

    /// Resolves an installed declarative media-type handler via `DirOpPkgResolveHandler` and inspects the target file via an attenuated single-file read-only VMO (stripping write, grant, and transfer rights).
    /// @param fileInode Target BasaltFS regular file inode.
    /// @param fmtCode Detected `FileFormatInspector` format code.
    /// @param totalBytes Total file byte length.
    /// @param result Output key-value table populated when a handler package is installed.
    /// @returns True when an installed declarative handler processed the file.
    private func TryOpenWithDeclarativeHandler(
        fileInode uint32,
        fmtCode uint32,
        totalBytes uint64,
        result ConsoleTable
    ) bool {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            Ctx.DirEp,
            Ctx.DirRingVaddr,
            BpkgProtocol.DirOpPkgResolveHandler,
            0U,
            Ctx.AllocReqId(),
            uint64(fmtCode),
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
        if st != SipServiceProtocol.RpcOk || r3 == 0UL || r3 > 48UL {
            return false
        }

        let handlerId = [48]uint8{}
        let idLen = int32(r3)
        var i int32 = 0
        while i < idLen {
            handlerId[i] = SipAbi.ReadU8(Ctx.DirRingVaddr + SipServiceProtocol.RingPathOffset + uint64(i))
            i = i + 1
        }

        var srcRoVmo uint64 = 0UL
        var vmoBytes uint64 = 0UL
        if !PicoProcessLauncher.FsReadRoVmo(Ctx, fileInode, out srcRoVmo, out vmoBytes) || srcRoVmo == 0UL {
            return false
        }
        var attenuatedVmo uint64 = 0UL
        let leafRoRights = SipAbi.RightsRead | SipAbi.RightsMap
        if SipAbi.VmoGrant(srcRoVmo, leafRoRights, out attenuatedVmo) != 0L || attenuatedVmo == 0UL {
            let _ = SipAbi.CapRevoke(srcRoVmo, 1UL)
            return false
        }
        let _ = SipAbi.CapRevoke(srcRoVmo, 1UL)

        var qoiW uint64 = 0UL
        var qoiH uint64 = 0UL
        var qoiCh uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, attenuatedVmo, ScratchBase, 0UL, 4096UL, SipAbi.ProtRead, out mapped) == 0L {
            if fmtCode == FileFormatInspector.FormatQoi && vmoBytes >= 14UL {
                qoiW = (uint64(SipAbi.ReadU8(ScratchBase + 4UL)) << 24) |
                (uint64(SipAbi.ReadU8(ScratchBase + 5UL)) << 16) |
                (uint64(SipAbi.ReadU8(ScratchBase + 6UL)) << 8) | uint64(SipAbi.ReadU8(ScratchBase + 7UL))
                qoiH = (uint64(SipAbi.ReadU8(ScratchBase + 8UL)) << 24) |
                (uint64(SipAbi.ReadU8(ScratchBase + 9UL)) << 16) |
                (uint64(SipAbi.ReadU8(ScratchBase + 10UL)) << 8) | uint64(SipAbi.ReadU8(ScratchBase + 11UL))
                qoiCh = uint64(SipAbi.ReadU8(ScratchBase + 12UL))
            }
            let _ = SipAbi.VmoUnmap(0UL, attenuatedVmo, ScratchBase, 0UL, 4096UL)
        }
        let _ = SipAbi.CapRevoke(attenuatedVmo, 1UL)

        result.Reset(ConsoleTable.KindKeyValue)
        let _ = result.AddColumn("field", false)
        let _ = result.AddColumn("value", false)
        AddKvSlice(result, "handler", handlerId, 0, idLen)
        AddKvLiteral(result, "format", FileFormatInspector.FormatLabel(fmtCode))
        AddKvU64(result, "inode", uint64(fileInode))
        AddKvBytes(result, "size", totalBytes)
        AddKvLiteral(result, "granted_rights", "ro-single-file")
        if fmtCode == FileFormatInspector.FormatQoi && qoiW > 0UL && qoiH > 0UL {
            AddKvU64(result, "width", qoiW)
            AddKvU64(result, "height", qoiH)
            AddKvU64(result, "channels", qoiCh)
        }
        return true
    }

    /// Ensures `/pkgs` exists in the BasaltFS root directory and returns its inode ID.
    /// @returns Non-zero inode identifier for `/pkgs`, or 0 on failure.
    private func EnsurePkgsDirectory() uint32 {
        let nameBuf = [8]uint8{}
        var nameLen int32 = 0
        TextBuf.AppendLiteral(nameBuf, ref nameLen, 8, "pkgs")
        var n0 uint64 = 0UL
        var n1 uint64 = 0UL
        let _ = TextBuf.EncodeName16(nameBuf, 0, nameLen, out n0, out n1)
        var ino uint32 = 0U
        var kind uint32 = 0U
        var bLen uint64 = 0UL
        if LookupChildEntry(1U, n0, n1, out ino, out kind, out bLen) && kind == 1U {
            return ino
        }
        var created uint32 = 0U
        if PicoProcessLauncher.FsMkdir(Ctx, 1U, n0, n1, out created) && created != 0U {
            return created
        }
        return 0U
    }

    /// Reaps any background user Pico-tasks whose main thread has already exited.
    private func ReapExitedTasks() void {
        var i int32 = 0
        while i < MaxTasks {
            if _taskActive[i] != 0U {
                var idx uint64 = 0UL
                if SipAbi.WaitSetWait(0UL, _taskThreads[i], 1UL, SipAbi.WaitAny, 0UL, out idx) == 0L {
                    StopTaskSlot(i)
                }
            }
            i = i + 1
        }
    }

    /// Stops and reclaims all resources for tracked user task <paramref name="slot"/>.
    /// @param slot Zero-based task slot index.
    private func StopTaskSlot(slot int32) void {
        let privTmp = [16]uint64{}
        var p int32 = 0
        while p < 16 {
            privTmp[p] = _taskPrivVmos[(slot * 16) + p]
            _taskPrivVmos[(slot * 16) + p] = 0UL
            p = p + 1
        }
        PicoProcessLauncher.TeardownSandbox(
            _taskHandles[slot],
            _taskThreads[slot],
            _taskBootEps[slot],
            _taskBootRings[slot],
            privTmp
        )
        let ctrlBase = PicoCtrlBase + (uint64(slot) * 4096UL)
        if _taskCtrlVmos[slot] != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _taskCtrlVmos[slot], ctrlBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_taskCtrlVmos[slot], 1UL)
            _taskCtrlVmos[slot] = 0UL
        }
        _taskHandles[slot] = 0UL
        _taskThreads[slot] = 0UL
        _taskBootEps[slot] = 0UL
        _taskBootRings[slot] = 0UL
        _taskActive[slot] = 0U
    }

    /// Finds the active capability slot matching <paramref name="idVal"/>.
    /// @param idVal Capability numeric ID.
    /// @returns Slot index or -1.
    private func FindCapSlot(idVal uint64) int32 {
        var i int32 = 0
        while i < MaxCaps {
            if _capActive[i] != 0U && uint64(_capIds[i]) == idVal {
                return i
            }
            i = i + 1
        }
        return -1
    }

    /// Seeds one staged boot binary into BasaltFS directory <paramref name="dirInode"/>.
    /// @param dirInode Target parent directory inode.
    /// @param fileName Filename literal (max 16 chars).
    /// @param stageSlot Index into <see cref="_stageVmos"/>.
    private func SeedStagedFile(dirInode uint32, fileName string, stageSlot int32) void {
        if stageSlot < 0 || stageSlot >= 16 || _stageVmos[stageSlot] == 0UL || _stageBytes[stageSlot] == 0UL {
            return
        }
        let buf = [16]uint8{}
        var len int32 = 0
        TextBuf.AppendLiteral(buf, ref len, 16, fileName)
        var n0 uint64 = 0UL
        var n1 uint64 = 0UL
        if !TextBuf.EncodeName16(buf, 0, len, out n0, out n1) {
            return
        }
        var outIno uint32 = 0U
        let _ = PicoProcessLauncher.FsWriteFromExistingVmo(
            Ctx,
            dirInode,
            n0,
            n1,
            _stageVmos[stageSlot],
            _stageBytes[stageSlot],
            out outIno
        )
    }

    /// Writes an ASCII slice into a new or replaced BasaltFS file by literal name.
    /// @param dirInode Parent directory inode.
    /// @param fileName Filename literal.
    /// @param data Source byte array.
    /// @param off Offset into <paramref name="data"/>.
    /// @param len Byte length to write.
    /// @returns True on success.
    private func WriteBytesFile(dirInode uint32, fileName string, data[]uint8, off int32, len int32) bool {
        let nb = [16]uint8{}
        var nLen int32 = 0
        TextBuf.AppendLiteral(nb, ref nLen, 16, fileName)
        var n0 uint64 = 0UL
        var n1 uint64 = 0UL
        if !TextBuf.EncodeName16(nb, 0, nLen, out n0, out n1) {
            return false
        }
        return WriteBytesFileRaw(dirInode, n0, n1, data, off, len)
    }

    /// Writes an ASCII slice into BasaltFS under (<paramref name="dirInode"/>, <paramref name="n0"/>, <paramref name="n1"/>).
    /// @param dirInode Parent directory inode.
    /// @param n0 First 8-byte name chunk.
    /// @param n1 Second 8-byte name chunk.
    /// @param data Source byte array.
    /// @param off Starting offset.
    /// @param len Byte length.
    /// @returns True on success.
    private func WriteBytesFileRaw(dirInode uint32, n0 uint64, n1 uint64, data[]uint8, off int32, len int32) bool {
        let mapBytes = ((uint64(len) + 4095UL) & 0xFFFFFFFFFFFFF000UL)
        let allocBytes = if mapBytes == 0UL {
            4096UL
        } else {
            mapBytes
        }
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(allocBytes, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            ScratchBase,
            0UL,
            allocBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return false
        }
        var i int32 = 0
        while i < len {
            SipAbi.WriteU8(ScratchBase + uint64(i), data[off + i])
            i = i + 1
        }
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, vmo, ScratchBase, 0UL, allocBytes)
        var outIno uint32 = 0U
        let ok = PicoProcessLauncher.FsWriteFromExistingVmo(Ctx, dirInode, n0, n1, vmo, uint64(len), out outIno)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return ok
    }

    /// Looks up one direct child entry by inline name inside directory <paramref name="dirInode"/>.
    /// @param dirInode Directory inode to list.
    /// @param name0 First 8-byte name chunk.
    /// @param name1 Second 8-byte name chunk.
    /// @param outInode Receives matching inode ID.
    /// @param outKind Receives inode kind (1=dir, 2=file).
    /// @param outByteLen Receives file byte length.
    /// @returns True when a matching child exists.
    private func LookupChildEntry(
        dirInode uint32,
        name0 uint64,
        name1 uint64,
        out outInode uint32,
        out outKind uint32,
        out outByteLen uint64
    ) bool {
        outInode = 0U
        outKind = 0U
        outByteLen = 0UL
        var outVmo uint64 = 0UL
        var outGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, rwGrant, out outGrant) != 0L {
            if outVmo != 0UL {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
            }
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(Ctx.FsEp, outGrant) {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            Ctx.FsEp,
            Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpListDir,
            0U,
            Ctx.AllocReqId(),
            uint64(dirInode),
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
        var mapped uint64 = 0UL
        if st != SipServiceProtocol.RpcOk || SipAbi.VmoMap(
            0UL,
            outVmo,
            ScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtRead,
            out mapped
        ) != 0L {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return false
        }
        var found = false
        var i uint64 = 0UL
        while i < r0 && i < 64UL {
            let rec = ScratchBase + (i * 64UL)
            if SipAbi.ReadU64(rec + 0x28UL) == name0 && SipAbi.ReadU64(rec + 0x30UL) == name1 {
                outInode = SipAbi.ReadU32(rec + 0x00UL)
                outKind = SipAbi.ReadU32(rec + 0x04UL)
                outByteLen = SipAbi.ReadU64(rec + 0x10UL)
                found = true
                break
            }
            i = i + 1UL
        }
        let _ = SipAbi.VmoUnmap(0UL, outVmo, ScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(outVmo, 1UL)
        return found
    }

    /// Reads a BasaltFS v2 file at <paramref name="pathBuf"/> directly into <paramref name="outBuf"/> up to <paramref name="outCap"/> bytes.
    /// @param pathBuf Absolute or CWD-relative UTF-8 path buffer.
    /// @param pathLen Valid byte length of <paramref name="pathBuf"/>.
    /// @param outBuf Destination byte buffer.
    /// @param outCap Maximum capacity of <paramref name="outBuf"/>.
    /// @param outLen Receives byte length copied into <paramref name="outBuf"/>.
    /// @param outExisted Receives true when the regular file existed on disk.
    /// @returns True when lookup succeeded (even if the file does not yet exist for `file edit`), or false on I/O error or directory collision.
    public func ReadFileIntoBuffer(
        pathBuf[]uint8,
        pathLen int32,
        outBuf[]uint8,
        outCap int32,
        out outLen int32,
        out outExisted bool
    ) bool {
        outLen = 0
        outExisted = false
        var pIno uint32 = 0U
        var ino uint32 = 0U
        var kind uint32 = 0U
        var bLen uint64 = 0UL
        var leafOff int32 = 0
        var leafLen int32 = 0
        if !ResolvePathUtf8(pathBuf, 0, pathLen, out pIno, out ino, out kind, out bLen, out leafOff, out leafLen) ||
            pIno == 0U {
            return false
        }
        if ino == 0U {
            return true
        }
        if kind != 2U {
            return false
        }
        outExisted = true
        if bLen == 0UL {
            return true
        }
        var roVmo uint64 = 0UL
        var readLen uint64 = 0UL
        if !PicoProcessLauncher.FsReadRoVmo(Ctx, ino, out roVmo, out readLen) {
            return false
        }
        let copyLen = if readLen > uint64(outCap) {
            outCap
        } else {
            int32(readLen)
        }
        let mapBytes = ((uint64(copyLen) + 4095UL) & 0xFFFFFFFFFFFFF000UL)
        let allocMap = if mapBytes == 0UL {
            4096UL
        } else {
            mapBytes
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, roVmo, ScratchBase, 0UL, allocMap, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(roVmo, 1UL)
            return false
        }
        var i int32 = 0
        while i < copyLen {
            outBuf[i] = SipAbi.ReadU8(ScratchBase + uint64(i))
            i = i + 1
        }
        let _ = SipAbi.VmoUnmap(0UL, roVmo, ScratchBase, 0UL, allocMap)
        let _ = SipAbi.CapRevoke(roVmo, 1UL)
        outLen = copyLen
        return true
    }

    /// Resolves a relative or absolute path token against <see cref="CwdPath"/> into <paramref name="dst"/>.
    /// @param src Source line buffer.
    /// @param off Path token offset.
    /// @param len Path token length.
    /// @param dst Destination path buffer (256 bytes).
    /// @param outLen Receives written normalized path length.
    private func BuildNormalizedTargetPath(src[]uint8, off int32, len int32, dst[]uint8, out outLen int32) void {
        outLen = 0
        if len > 0 && src[off] == 47U {
            TextBuf.AppendSlice(dst, ref outLen, 255, src, off, len)
            return
        }
        TextBuf.AppendSlice(dst, ref outLen, 255, CwdPath, 0, CwdPathLen)
        if outLen == 0 || dst[outLen - 1] != 47U {
            TextBuf.AppendByte(dst, ref outLen, 255, 47U)
        }
        TextBuf.AppendSlice(dst, ref outLen, 255, src, off, len)
    }

    /// Writes a byte slice into BasaltFS v2 under <paramref name="dirInode"/> with a 1..255 byte UTF-8 leaf filename.
    /// @param dirInode Parent directory inode identifier.
    /// @param nameBuf Source buffer containing the leaf filename bytes.
    /// @param nameOff Starting offset of the leaf filename inside <paramref name="nameBuf"/>.
    /// @param nameLen Byte length of the leaf filename (1..255).
    /// @param data Source payload byte array.
    /// @param off Starting payload offset.
    /// @param len Payload byte length.
    /// @returns True on success.
    public func WriteBytesFileUtf8(
        dirInode uint32,
        nameBuf[]uint8,
        nameOff int32,
        nameLen int32,
        data[]uint8,
        off int32,
        len int32
    ) bool {
        let mapBytes = ((uint64(len) + 4095UL) & 0xFFFFFFFFFFFFF000UL)
        let allocBytes = if mapBytes == 0UL {
            4096UL
        } else {
            mapBytes
        }
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(allocBytes, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            ScratchBase,
            0UL,
            allocBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return false
        }
        var i int32 = 0
        while i < len {
            SipAbi.WriteU8(ScratchBase + uint64(i), data[off + i])
            i = i + 1
        }
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, vmo, ScratchBase, 0UL, allocBytes)
        let ok = WriteExistingVmoUtf8(dirInode, nameBuf, nameOff, nameLen, vmo, uint64(len))
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return ok
    }

    /// Writes an existing readable VMO into BasaltFS v2 under <paramref name="dirInode"/> with a 1..255 byte UTF-8 leaf filename.
    /// @param dirInode Parent directory inode identifier.
    /// @param nameBuf Source buffer containing the leaf filename bytes.
    /// @param nameOff Starting offset of the leaf filename inside <paramref name="nameBuf"/>.
    /// @param nameLen Byte length of the leaf filename (1..255).
    /// @param srcVmo Readable VMO handle with RightsGrant.
    /// @param byteLen Exact file byte length.
    /// @returns True on success.
    public func WriteExistingVmoUtf8(
        dirInode uint32,
        nameBuf[]uint8,
        nameOff int32,
        nameLen int32,
        srcVmo uint64,
        byteLen uint64
    ) bool {
        if !SipServiceProtocol.WriteRingPathSlice(Ctx.FsRingVaddr, nameBuf, nameOff, nameLen) {
            return false
        }
        var grant uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(srcVmo, roRights, out grant) != 0L {
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(Ctx.FsEp, grant) {
            let _ = SipAbi.CapRevoke(grant, 1UL)
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            Ctx.FsEp,
            Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath,
            Ctx.AllocReqId(),
            uint64(dirInode),
            byteLen,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nameLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        return st == SipServiceProtocol.RpcOk && r0 != 0UL
    }

    /// Reads up to <paramref name="maxBytes"/> from offset 0 of file <paramref name="fileInode"/> via FsOpReadRange into a newly allocated VMO handle.
    /// @param fileInode Target regular file inode identifier.
    /// @param maxBytes Maximum leading bytes to read (up to 4096).
    /// @param outVmo Receives caller-owned VMO handle containing the read bytes.
    /// @param outBytesRead Receives actual byte count copied into <paramref name="outVmo"/>.
    /// @param outTotalBytes Receives total file byte length.
    /// @param outHash Receives the file's 64-bit FNV-1a digest.
    /// @returns True when FsOpReadRange succeeded cleanly.
    private func ReadLeadingRangeVmo(
        fileInode uint32,
        maxBytes uint64,
        out outVmo uint64,
        out outBytesRead uint64,
        out outTotalBytes uint64,
        out outHash uint64
    ) bool {
        outVmo = 0UL
        outBytesRead = 0UL
        outTotalBytes = 0UL
        outHash = 0UL
        let allocBytes = if maxBytes <= 4096UL {
            4096UL
        } else {
            (maxBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
        }
        var grant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(allocBytes, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, rwGrant, out grant) != 0L {
            if outVmo != 0UL {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
                outVmo = 0UL
            }
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(Ctx.FsEp, grant) {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            outVmo = 0UL
            return false
        }
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            Ctx.FsEp,
            Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpReadRange,
            0U,
            Ctx.AllocReqId(),
            uint64(fileInode),
            0UL,
            maxBytes,
            0UL,
            0UL,
            0UL,
            out outBytesRead,
            out outTotalBytes,
            out outHash,
            out r3
        )
        if st != SipServiceProtocol.RpcOk {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            outVmo = 0UL
            return false
        }
        return true
    }

    /// Resolves an arbitrary 1..1024 byte UTF-8 path via server-side FsOpLookupPath in O(depth).
    /// @param buf Source UTF-8 path buffer.
    /// @param off Path starting offset.
    /// @param len Path byte length.
    /// @param outParent Receives parent directory inode identifier.
    /// @param outInode Receives resolved entry inode identifier (0 if leaf does not yet exist).
    /// @param outKind Receives entry kind (1=dir, 2=file, 0=missing).
    /// @param outByteLen Receives entry byte length or child count.
    /// @param outLeafOff Receives byte offset of the leaf segment relative to <paramref name="off"/>.
    /// @param outLeafLen Receives byte length of the leaf segment (1..255, or 0 for root/dot).
    /// @returns True when all intermediate directories existed and leaf syntax is valid.
    public func ResolvePathUtf8(
        buf[]uint8,
        off int32,
        len int32,
        out outParent uint32,
        out outInode uint32,
        out outKind uint32,
        out outByteLen uint64,
        out outLeafOff int32,
        out outLeafLen int32
    ) bool {
        outParent = 1U
        outInode = 0U
        outKind = 0U
        outByteLen = 0UL
        outLeafOff = 0
        outLeafLen = 0
        if len <= 0 || !SipServiceProtocol.WriteRingPathSlice(Ctx.FsRingVaddr, buf, off, len) {
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            Ctx.FsEp,
            Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpLookupPath,
            SipServiceProtocol.FsFlagRingPath,
            Ctx.AllocReqId(),
            uint64(CwdInode),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(len),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk {
            return false
        }
        outInode = uint32(r0 & 0xFFFFFFFFUL)
        outParent = uint32(r1 & 0xFFFFFFFFUL)
        outKind = uint32(r2 & 0xFFFFUL)
        outLeafLen = int32((r2 >> 16) & 0xFFFFUL)
        outLeafOff = int32((r2 >> 32) & 0xFFFFFFFFUL)
        outByteLen = r3
        return true
    }

    /// Resolves an absolute or relative BasaltFS path into its parent directory inode, final inode (0 if creating), kind, length, and inline leaf name (max 16 bytes).
    /// @param buf Source ASCII buffer.
    /// @param off Path starting offset.
    /// @param len Path byte length.
    /// @param outParent Receives parent directory inode.
    /// @param outInode Receives resolved entry inode (0 if leaf does not yet exist).
    /// @param outKind Receives entry kind (1=dir, 2=file, 0=missing).
    /// @param outByteLen Receives entry byte length.
    /// @param outName0 Receives leaf first 8-byte name chunk.
    /// @param outName1 Receives leaf second 8-byte name chunk.
    /// @returns True when all intermediate directories existed.
    public func ResolvePath(
        buf[]uint8,
        off int32,
        len int32,
        out outParent uint32,
        out outInode uint32,
        out outKind uint32,
        out outByteLen uint64,
        out outName0 uint64,
        out outName1 uint64
    ) bool {
        outName0 = 0UL
        outName1 = 0UL
        var leafOff int32 = 0
        var leafLen int32 = 0
        if !ResolvePathUtf8(
            buf,
            off,
            len,
            out outParent,
            out outInode,
            out outKind,
            out outByteLen,
            out leafOff,
            out leafLen
        ) {
            return false
        }
        if leafLen > 0 && leafLen <= 16 {
            let _ = TextBuf.EncodeName16(buf, off + leafOff, leafLen, out outName0, out outName1)
        }
        return true
    }

    /// Updates <see cref="CwdPath"/> after a successful directory change.
    /// @param line Input command buffer.
    /// @param off Path token offset.
    /// @param len Path token length.
    /// @param targetInode Resolved directory inode.
    private func UpdateCwdPathString(line[]uint8, off int32, len int32, targetInode uint32) void {
        if targetInode == 1U {
            CwdPath[0] = 47U
            CwdPathLen = 1
            return
        }
        if line[off] == 47U {
            CwdPathLen = 0
            TextBuf.AppendSlice(CwdPath, ref CwdPathLen, 128, line, off, len)
        } else {
            if CwdPathLen > 1 {
                TextBuf.AppendByte(CwdPath, ref CwdPathLen, 128, 47U)
            }
            TextBuf.AppendSlice(CwdPath, ref CwdPathLen, 128, line, off, len)
        }
    }

    /// Formats a 16-bit PCI Bus/Device/Function requester identifier as `bb:dd.f`.
    /// @param dst Target byte buffer.
    /// @param len Current length updated in place.
    /// @param cap Buffer capacity.
    /// @param bdf Packed 16-bit PCI BDF.
    private func FormatBdf(dst[]uint8, ref len int32, cap int32, bdf uint16) void {
        let bus = uint64((bdf >> 8) & 0xFFU)
        let dev = uint64((bdf >> 3) & 0x1FU)
        let fn = uint64(bdf & 0x07U)
        TextBuf.AppendHexFixed(dst, ref len, cap, bus, 2)
        TextBuf.AppendByte(dst, ref len, cap, 58U)
        TextBuf.AppendHexFixed(dst, ref len, cap, dev, 2)
        TextBuf.AppendByte(dst, ref len, cap, 46U)
        TextBuf.AppendU64(dst, ref len, cap, fn)
    }

    /// Returns a human-readable class label for a 24-bit PCI Class/Subclass/ProgIf code.
    /// @param cls24 24-bit PCI class code.
    /// @returns Concise device class string literal.
    private func DescribePciClass(cls24 uint32) string {
        let baseCls = cls24 >> 16
        let subCls = (cls24 >> 8) & 0xFFU
        if cls24 == 0x010802U {
            return "NVMe Storage"
        }
        if cls24 == 0x010601U {
            return "SATA AHCI"
        }
        if cls24 == 0x0C0330U {
            return "USB xHCI"
        }
        if baseCls == 0x03U {
            return "Display GPU"
        }
        if baseCls == 0x02U {
            return "Network"
        }
        if baseCls == 0x01U {
            return "Storage"
        }
        if baseCls == 0x04U {
            return "Audio/Media"
        }
        if baseCls == 0x06U && subCls == 0x04U {
            return "PCIe Bridge"
        }
        if baseCls == 0x06U {
            return "Host Bridge"
        }
        if baseCls == 0x0CU {
            return "Serial Bus"
        }
        return "PCIe Device"
    }

    /// Queries Supervisor for the active kernel architecture without retaining any VMO handle.
    /// @returns Architecture label (`x86_64`, `arm64`, or `unknown`).
    private func ResolveRuntimeArch() string {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            Ctx.DirEp,
            Ctx.DirRingVaddr,
            SipServiceProtocol.DirOpGetBootImageVmo,
            0U,
            Ctx.AllocReqId(),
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
        if st != SipServiceProtocol.RpcOk {
            return "unknown"
        }
        var imgVmo uint64 = 0UL
        let gotHandle = SipServiceProtocol.RecvHandleBlocking(Ctx.DirEp, out imgVmo)
        if gotHandle && imgVmo != 0UL {
            let _ = SipAbi.CapRevoke(imgVmo, 1UL)
        }
        if r2 == 2UL {
            return "arm64"
        }
        return "x86_64"
    }

    /// Appends a literal key-value pair row to <paramref name="tbl"/>.
    /// @param tbl Target table.
    /// @param key Key literal.
    /// @param val Value literal.
    private func AddKvLiteral(tbl ConsoleTable, key string, val string) void {
        let r = tbl.AddRow()
        if r >= 0 {
            tbl.SetCellLiteral(r, 0, key, 0UL)
            tbl.SetCellLiteral(r, 1, val, 0UL)
        }
    }

    /// Appends a slice key-value pair row to <paramref name="tbl"/>.
    /// @param tbl Target table.
    /// @param key Key literal.
    /// @param buf Value byte buffer.
    /// @param off Starting offset.
    /// @param len Byte length.
    private func AddKvSlice(tbl ConsoleTable, key string, buf[]uint8, off int32, len int32) void {
        let r = tbl.AddRow()
        if r >= 0 {
            tbl.SetCellLiteral(r, 0, key, 0UL)
            tbl.SetCellSlice(r, 1, buf, off, len, 0UL)
        }
    }

    /// Appends a base-10 unsigned 64-bit key-value pair row to <paramref name="tbl"/>.
    /// @param tbl Target table.
    /// @param key Key literal.
    /// @param val Unsigned integer value.
    private func AddKvU64(tbl ConsoleTable, key string, val uint64) void {
        let r = tbl.AddRow()
        if r >= 0 {
            tbl.SetCellLiteral(r, 0, key, 0UL)
            tbl.SetCellU64(r, 1, val)
        }
    }

    /// Appends a human-readable byte-quantity key-value pair row to <paramref name="tbl"/>.
    /// @param tbl Target table.
    /// @param key Key literal.
    /// @param bytes Byte count.
    private func AddKvBytes(tbl ConsoleTable, key string, bytes uint64) void {
        let tmp = [32]uint8{}
        var len int32 = 0
        TextBuf.AppendHumanBytes(tmp, ref len, 32, bytes)
        let r = tbl.AddRow()
        if r >= 0 {
            tbl.SetCellLiteral(r, 0, key, 0UL)
            tbl.SetCellSlice(r, 1, tmp, 0, len, bytes)
        }
    }

    /// Appends a 0x-prefixed fixed-width hex key-value pair row to <paramref name="tbl"/>.
    /// @param tbl Target table.
    /// @param key Key literal.
    /// @param val Value to format.
    /// @param digits Hex digit width.
    private func AddKvHex(tbl ConsoleTable, key string, val uint64, digits int32) void {
        let tmp = [24]uint8{}
        var len int32 = 0
        TextBuf.AppendLiteral(tmp, ref len, 24, "0x")
        TextBuf.AppendHexFixed(tmp, ref len, 24, val, digits)
        let r = tbl.AddRow()
        if r >= 0 {
            tbl.SetCellLiteral(r, 0, key, 0UL)
            tbl.SetCellSlice(r, 1, tmp, 0, len, val)
        }
    }

    /// Appends an ISO-8601 UTC timestamp row or "unsynced" when <paramref name="unixSec"/> is zero.
    /// @param tbl Target key-value table.
    /// @param key Key label.
    /// @param unixSec Unix UTC seconds, or 0 when unsynchronized.
    private func AddKvUtcTimestamp(tbl ConsoleTable, key string, unixSec uint64) void {
        if unixSec == 0UL {
            AddKvLiteral(tbl, key, "unsynced")
            return
        }
        let isoBuf = [24]uint8{}
        let isoLen = UtcWallClock.FormatIso8601Utc(unixSec, isoBuf, 0)
        AddKvSlice(tbl, key, isoBuf, 0, isoLen)
    }

    /// Maps a BasaltBootPlatformExt entropy source bitmask to a concise human-readable description.
    /// @param flags Hardware entropy source bitmask.
    /// @returns Static descriptive label.
    private func FormatEntropySources(flags uint32) string {
        let hasUefi = (flags & HardwareCsprng.SourceUefiRng) != 0U
        let hasCpu = (flags & HardwareCsprng.SourceCpuRng) != 0U
        let hasRdSeed = (flags & HardwareCsprng.SourceCpuRdSeed) != 0U
        if hasUefi && hasRdSeed {
            return "uefi-rng,cpu-rdseed,cpu-rdrand"
        }
        if hasUefi && hasCpu {
            return "uefi-rng,cpu-rng"
        }
        if hasRdSeed {
            return "cpu-rdseed,cpu-rdrand"
        }
        if hasCpu {
            return "cpu-rng"
        }
        if hasUefi {
            return "uefi-rng"
        }
        return "unavailable"
    }

    /// Queries BasaltFS v2 created and modified UTC timestamps for <paramref name="ino"/> and appends rows to <paramref name="tbl"/>.
    /// @param tbl Target key-value table.
    /// @param ino Target inode identifier.
    private func AppendInodeTimestamps(tbl ConsoleTable, ino uint32) void {
        var cUtc uint64 = 0UL
        var mUtc uint64 = 0UL
        var kOut uint64 = 0UL
        var bOut uint64 = 0UL
        let tsSt = SipServiceProtocol.CallSessionBlocking(
            Ctx.FsEp,
            Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpQueryTimestamps,
            0U,
            Ctx.AllocReqId(),
            uint64(ino),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out cUtc,
            out mUtc,
            out kOut,
            out bOut
        )
        if tsSt == SipServiceProtocol.RpcOk {
            AddKvUtcTimestamp(tbl, "created_utc", cUtc)
            AddKvUtcTimestamp(tbl, "modified_utc", mUtc)
        }
    }
}
