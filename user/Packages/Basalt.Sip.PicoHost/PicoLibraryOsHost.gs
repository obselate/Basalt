package Basalt.Sip.PicoHost

import Basalt.Sip.Common

/// Ring-3 Drawbridge Library-OS host orchestrating multi-threaded Linux ELF64 (static-PIE C and Rust std) and Windows PE32+ (EXE and user DLL) workloads.
public shared class PicoLibraryOsHost {
    /// Virtual base address for the 4 KB launcher control VMO.
    private const CtrlRingBase uint64 = 0x0000007001000000UL

    /// Virtual base address for the read-only raw foreign guest image VMO mapped from BasaltFS v2 (disjoint from 64 MB OpenFileMapBase and PrivateStageBase).
    private const RawGuestImageBase uint64 = 0x0000007009000000UL

    /// Maximum supported foreign executable size in bytes (4 MB).
    private const MaxGuestImageBytes uint64 = 4194304UL

    /// True while a Wave 3D/4A bootstrap Pico-process session is active.
    public var IsLibraryOsActive bool = false

    /// Calibrated platform TSC frequency in Hz supplied by the launcher control VMO.
    public var PlatformTscHz uint64 = 1000000000UL

    /// Active bootstrap/control channel endpoint handle shared with the launcher.
    private var _bootEp uint64 = 0UL

    /// Mapped 4 KB launcher control VMO handle.
    private var _ctrlVmo uint64 = 0UL

    /// Read-only raw guest executable VMO handle received during bootstrap.
    private var _rawGuestVmo uint64 = 0UL

    /// Page-rounded byte size mapped at RawGuestImageBase.
    private var _rawGuestMapBytes uint64 = 0UL

    /// Active guest personality (1=Linux ELF64, 2=Win64 PE32+).
    private var _guestKind uint64 = 0UL

    /// Current Linux sys_brk program break address.
    private var _brkCurrent uint64 = 0x0000003000000000UL

    /// Highest mapped Linux sys_brk page boundary.
    private var _brkMappedEnd uint64 = 0x0000003000000000UL

    /// Runs a full Drawbridge foreign application sandbox bootstrapped via <paramref name="bootEp"/>.
    /// @param bootEp Child-local bootstrap channel endpoint moved into slot 0 at TaskCreate.
    public func RunFromBootstrap(bootEp uint64) void {
        IsLibraryOsActive = true
        _bootEp = bootEp
        _ctrlVmo = 0UL
        _rawGuestVmo = 0UL
        _rawGuestMapBytes = 0UL
        _brkCurrent = PicoHostProgram.GuestBrkStart
        _brkMappedEnd = PicoHostProgram.GuestBrkStart
        PicoVmSpace.Reset()

        var ctrlVmo uint64 = 0UL
        var guestImgVmo uint64 = 0UL
        var fsEp uint64 = 0UL
        var fsRingVmo uint64 = 0UL
        var gpuEp uint64 = 0UL
        var gpuRingVmo uint64 = 0UL
        var compEp uint64 = 0UL
        var compRingVmo uint64 = 0UL

        if !SipServiceProtocol.RecvHandleBlocking(bootEp, out ctrlVmo) || !SipServiceProtocol.RecvHandleBlocking(
            bootEp,
            out guestImgVmo
        ) ||
            !SipServiceProtocol.RecvHandleBlocking(bootEp, out fsEp) || !SipServiceProtocol.RecvHandleBlocking(
            bootEp,
            out fsRingVmo
        ) ||
            !SipServiceProtocol.RecvHandleBlocking(bootEp, out gpuEp) || !SipServiceProtocol.RecvHandleBlocking(
            bootEp,
            out gpuRingVmo
        ) ||
            !SipServiceProtocol.RecvHandleBlocking(bootEp, out compEp) || !SipServiceProtocol.RecvHandleBlocking(
            bootEp,
            out compRingVmo
        ) {
            ShutdownAll(0xDEAD3D01UL)
            return
        }

        _ctrlVmo = ctrlVmo
        _rawGuestVmo = guestImgVmo

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, _ctrlVmo, CtrlRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            ShutdownAll(0xDEAD3D02UL)
            return
        }

        if SipAbi.ReadU64(CtrlRingBase + PicoLauncherProtocol.OffMagic) != PicoLauncherProtocol.PicoCtrlMagic {
            FailAndExit(0xDEAD3D03UL)
            return
        }

        _guestKind = SipAbi.ReadU64(CtrlRingBase + PicoLauncherProtocol.OffGuestKind)
        let tscHz = SipAbi.ReadU64(CtrlRingBase + PicoLauncherProtocol.OffTscHz)
        if tscHz > 0UL {
            PlatformTscHz = tscHz
        }
        let guestImageBytes = SipAbi.ReadU64(CtrlRingBase + PicoLauncherProtocol.OffGuestImageBytes)
        let scopedFsRootInode = uint32(SipAbi.ReadU64(CtrlRingBase + PicoLauncherProtocol.OffScopedFsRootInode))
        let winXY = SipAbi.ReadU64(CtrlRingBase + PicoLauncherProtocol.OffWinXY)
        let winWH = SipAbi.ReadU64(CtrlRingBase + PicoLauncherProtocol.OffWinWH)
        let winZOrder = SipAbi.ReadU64(CtrlRingBase + PicoLauncherProtocol.OffWinZOrder)
        let title0 = SipAbi.ReadU64(CtrlRingBase + PicoLauncherProtocol.OffTitle0)
        let title1 = SipAbi.ReadU64(CtrlRingBase + PicoLauncherProtocol.OffTitle1)

        if guestImageBytes < 64UL || guestImageBytes > MaxGuestImageBytes {
            FailAndExit(0xDEAD3D04UL)
            return
        }
        _rawGuestMapBytes = (guestImageBytes + 4095UL) & ElfPeGuestLoader.PageMask
        if SipAbi.VmoMap(
            0UL,
            _rawGuestVmo,
            RawGuestImageBase,
            0UL,
            _rawGuestMapBytes,
            SipAbi.ProtRead,
            out mapped
        ) != 0L {
            FailAndExit(0xDEAD3D05UL)
            return
        }

        let mainTid = if _guestKind == PicoLauncherProtocol.GuestKindWin64Pe {
            4001U
        } else {
            1001U
        }
        if !PicoSyncTable.InitializeMainThread(_guestKind, mainTid) {
            FailAndExit(0xDEAD3D06UL)
            return
        }
        if !PicoVfsClient.Initialize(fsEp, fsRingVmo, scopedFsRootInode) {
            FailAndExit(0xDEAD3D07UL)
            return
        }
        if !PicoVulkanBridge.Initialize(
            _guestKind,
            gpuEp,
            gpuRingVmo,
            compEp,
            compRingVmo,
            winXY,
            winWH,
            winZOrder,
            title0,
            title1
        ) {
            FailAndExit(0xDEAD3D08UL)
            return
        }

        let mainTf = PicoSyncTable.TrapFrameArrayBase
        let stubRip = PicoHostProgram.GetTrapEntryStubAddr()
        if SipAbi.PicoTrapRegister(stubRip, mainTf) != 0L {
            FailAndExit(0xDEAD3D09UL)
            return
        }

        PicoHostProgram.GuestExitCode = 0xFFFFFFFFUL
        PicoHostProgram.DigestLo = 0UL
        PicoHostProgram.DigestHi = 0UL

        if _guestKind == PicoLauncherProtocol.GuestKindLinuxElf64 {
            var entryRip uint64 = 0UL
            var guestRsp uint64 = 0UL
            var loadedBase uint64 = 0UL
            let guestArgc = SipAbi.ReadU64(CtrlRingBase + PicoLauncherProtocol.OffArgc)
            let loadSt = ElfPeGuestLoader.LoadElf64WithArgsAndAuxv(
                RawGuestImageBase,
                guestImageBytes,
                PicoVulkanBridge.GetSysvDlsymAddr(),
                guestArgc,
                CtrlRingBase + PicoLauncherProtocol.OffArgvBlob,
                out entryRip,
                out guestRsp,
                out loadedBase
            )
            if loadSt != 0L {
                FailAndExit(0xDEAD3D10UL + uint64(-loadSt))
                return
            }
            let _ = PicoHostProgram.EnterGuest(entryRip, guestRsp, mainTf)
        } else if _guestKind == PicoLauncherProtocol.GuestKindWin64Pe {
            if !Win64ModuleProjector.InitializeProjectedDlls() {
                FailAndExit(0xDEAD3D20UL)
                return
            }
            var entryRip uint64 = 0UL
            var guestRsp uint64 = 0UL
            var loadedBase uint64 = 0UL
            var tebBase uint64 = 0UL
            let loadSt = ElfPeGuestLoader.LoadPe32PlusWithImports(
                RawGuestImageBase,
                guestImageBytes,
                true,
                out entryRip,
                out guestRsp,
                out loadedBase,
                out tebBase
            )
            if loadSt != 0L {
                FailAndExit(0xDEAD3D30UL + uint64(-loadSt))
                return
            }
            let pebAddr = tebBase + 0x200UL
            Win64ModuleProjector.AttachToPeb(pebAddr, loadedBase)
            PicoSyncTable.SharedPebAddr = pebAddr
            SipAbi.WriteU64(mainTf + 0xC8UL, tebBase)
            Win64ModuleProjector.RunPendingDllMains(mainTf, guestRsp)
            let _ = PicoHostProgram.EnterGuest(entryRip, guestRsp, mainTf)
        } else {
            FailAndExit(0xDEAD3D0AUL)
            return
        }

        PicoVfsClient.FlushAll()
        WriteControlMetrics(2UL)
        ShutdownAll(2UL)
    }

    /// Dispatches a reflected SYSCALL trap during Wave 3D/4A execution across all main and worker threads.
    /// @param tfAddr Active thread PicoTrapFrame virtual base address.
    /// @param sysno Trapped guest RAX value.
    /// @returns Zero to resume guest execution, or 1 to unwind cleanly out of the calling guest thread.
    public func HandleTrappedSyscall(tfAddr uint64, sysno uint64) uint64 {
        if _guestKind == PicoLauncherProtocol.GuestKindLinuxElf64 {
            return HandleLinuxSyscall(tfAddr, sysno)
        }
        return HandleWindowsSyscall(tfAddr, sysno)
    }

    /// Appends guest stdout or stderr bytes into the launcher control VMO capture ring for interactive console display.
    /// @param bufAddr Readable guest source buffer address.
    /// @param byteCount Number of bytes written by the guest.
    public func AppendCapturedOutput(bufAddr uint64, byteCount uint64) void {
        if !IsLibraryOsActive || _ctrlVmo == 0UL || byteCount == 0UL || !PicoVmSpace.IsValidGuestBuffer(
            bufAddr,
            byteCount
        ) {
            return
        }
        let curLen = SipAbi.ReadU64(CtrlRingBase + PicoLauncherProtocol.OffStdoutLen)
        if curLen >= PicoLauncherProtocol.MaxStdoutBlobBytes {
            return
        }
        let avail = PicoLauncherProtocol.MaxStdoutBlobBytes - curLen
        let copyLen = if byteCount < avail {
            byteCount
        } else {
            avail
        }
        SipAbi.MemCopy(CtrlRingBase + PicoLauncherProtocol.OffStdoutBlob + curLen, bufAddr, copyLen)
        SipAbi.WriteU64(CtrlRingBase + PicoLauncherProtocol.OffStdoutLen, curLen + copyLen)
        SipAbi.MemoryFence()
    }

    /// Records guest stdout completion digest words and signals the launcher with Status=1 (presented).
    /// @param bufAddr Readable guest source buffer address.
    /// @param byteCount Number of bytes written to stdout.
    public func OnStdoutWrite(bufAddr uint64, byteCount uint64) void {
        AppendCapturedOutput(bufAddr, byteCount)
        if byteCount < 16UL || !PicoVmSpace.IsValidGuestBuffer(bufAddr, 16UL) {
            return
        }
        let lo = SipAbi.ReadU64(bufAddr)
        let isKnownTag = lo == PicoLauncherProtocol.TagLinuxVk ||
            lo == PicoLauncherProtocol.TagWin64Vk ||
            lo == PicoLauncherProtocol.TagRustStd ||
            lo == PicoLauncherProtocol.TagClangC ||
            lo == PicoLauncherProtocol.TagWin64C ||
            lo == PicoLauncherProtocol.TagCppElf ||
            lo == PicoLauncherProtocol.TagDx12Win
        if !isKnownTag && (PicoHostProgram.DigestLo != 0UL || PicoVulkanBridge.PresentedFrames == 0UL) {
            return
        }
        PicoHostProgram.DigestLo = lo
        PicoHostProgram.DigestHi = SipAbi.ReadU64(bufAddr + 8UL)
        WriteControlMetrics(1UL)
        if _bootEp != 0UL {
            let _ = SipAbi.RingSignal(_bootEp)
        }
    }

    /// Blocks ticklessly on the bootstrap channel until QuitGate becomes non-zero, then writes 'Q' to <paramref name="dstBuf"/>.
    /// @param dstBuf Writable guest destination buffer address.
    /// @param maxBytes Maximum bytes requested by the guest stdin read.
    /// @returns Number of bytes written (1 when maxBytes >= 1, else 0).
    public func ReadStdinQuitGate(dstBuf uint64, maxBytes uint64) uint64 {
        if maxBytes == 0UL || !PicoVmSpace.IsValidGuestBuffer(dstBuf, 1UL) {
            return 0UL
        }
        while SipAbi.ReadU64(CtrlRingBase + PicoLauncherProtocol.OffQuitGate) == 0UL {
            var waitIdx uint64 = 0UL
            let st = SipAbi.WaitSetWait(0UL, _bootEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
            if st != 0L {
                break
            }
        }
        SipAbi.WriteU8(dstBuf, 0x51)
        return 1UL
    }

    /// Services the full Linux x86_64 syscall surface required by off-the-shelf clang C and rustc std static-PIE binaries.
    /// @param tfAddr Calling thread PicoTrapFrame virtual base address.
    /// @param sysno Linux x86_64 syscall number from guest RAX.
    /// @returns Zero to resume guest execution, or 1 on thread or process exit.
    private func HandleLinuxSyscall(tfAddr uint64, sysno uint64) uint64 {
        let arg0 = SipAbi.ReadU64(tfAddr + 0x30UL)
        let arg1 = SipAbi.ReadU64(tfAddr + 0x28UL)
        let arg2 = SipAbi.ReadU64(tfAddr + 0x08UL)
        let arg3 = SipAbi.ReadU64(tfAddr + 0x48UL)
        let arg4 = SipAbi.ReadU64(tfAddr + 0x38UL)
        let arg5 = SipAbi.ReadU64(tfAddr + 0x40UL)
        let slot = PicoSyncTable.SlotFromTrapFrame(tfAddr)

        if sysno == 0UL {
            if arg0 == 0UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, ReadStdinQuitGate(arg1, arg2))
                return 0UL
            }
            if arg0 >= 3UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoVfsClient.Read(int32(arg0 - 3UL), arg1, arg2)))
                return 0UL
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF7UL)
            return 0UL
        }

        if sysno == 1UL {
            if arg0 == 1UL || arg0 == 2UL {
                if arg0 == 1UL {
                    OnStdoutWrite(arg1, arg2)
                } else {
                    AppendCapturedOutput(arg1, arg2)
                }
                SipAbi.WriteU64(tfAddr + 0x00UL, arg2)
                return 0UL
            }
            if arg0 >= 3UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoVfsClient.Write(int32(arg0 - 3UL), arg1, arg2)))
                return 0UL
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF7UL)
            return 0UL
        }

        if sysno == 2UL {
            var vfsSlot int32 = -1
            let st = PicoVfsClient.Open(arg0, arg1, false, out vfsSlot)
            SipAbi.WriteU64(
                tfAddr + 0x00UL,
                if st < 0L {
                    uint64(st)
                } else {
                    uint64(vfsSlot + 3)
                }
            )
            return 0UL
        }

        if sysno == 3UL {
            if arg0 >= 3UL && PicoVfsClient.Close(int32(arg0 - 3UL)) {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            } else {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF7UL)
            }
            return 0UL
        }

        if sysno == 4UL || sysno == 6UL {
            if !PicoVmSpace.IsValidGuestBuffer(arg1, 144UL) {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF2UL)
                return 0UL
            }
            var k uint32 = 0U
            var ino uint64 = 0UL
            var sz uint64 = 0UL
            let st = PicoVfsClient.StatPath(arg0, out k, out ino, out sz)
            if st == 0L {
                WriteLinuxStatStruct(arg1, k, ino, sz)
                SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            } else {
                SipAbi.WriteU64(tfAddr + 0x00UL, uint64(st))
            }
            return 0UL
        }

        if sysno == 5UL {
            if !PicoVmSpace.IsValidGuestBuffer(arg1, 144UL) {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF2UL)
                return 0UL
            }
            if arg0 <= 2UL {
                WriteLinuxStatStruct(arg1, PicoVfsClient.FdKindDevNull, arg0 + 1UL, 0UL)
                SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
                return 0UL
            }
            var k uint32 = 0U
            var ino uint64 = 0UL
            var sz uint64 = 0UL
            if PicoVfsClient.TryStatSlot(int32(arg0 - 3UL), out k, out ino, out sz) {
                WriteLinuxStatStruct(arg1, k, ino, sz)
                SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
                return 0UL
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF7UL)
            return 0UL
        }

        if sysno == 7UL || sysno == 271UL {
            if arg1 <= 64UL && PicoVmSpace.IsValidGuestBuffer(arg0, arg1 * 8UL) {
                var idx uint64 = 0UL
                while idx < arg1 {
                    let ent = arg0 + (idx * 8UL)
                    SipAbi.WriteU16(ent + 6UL, 0U)
                    idx = idx + 1UL
                }
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if sysno == 8UL {
            if arg0 >= 3UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoVfsClient.Seek(int32(arg0 - 3UL), int64(arg1), arg2)))
                return 0UL
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFE3UL)
            return 0UL
        }

        if sysno == 9UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, HandleLinuxMmap(arg0, arg1, arg2, arg3, arg4, arg5))
            return 0UL
        }

        if sysno == 10UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoVmSpace.ProtectRange(arg0, arg1, arg2)))
            return 0UL
        }

        if sysno == 11UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoVmSpace.UnmapRange(arg0, arg1)))
            return 0UL
        }

        if sysno == 12UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, HandleLinuxBrk(arg0))
            return 0UL
        }

        if sysno == 13UL {
            if arg0 == 9UL || arg0 == 19UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFEAUL)
                return 0UL
            }
            if PicoVmSpace.IsValidGuestBuffer(arg2, 32UL) {
                SipAbi.MemZero(arg2, 32UL)
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if sysno == 14UL {
            let sz = if arg3 > 16UL {
                16UL
            } else {
                arg3
            }
            if sz > 0UL && PicoVmSpace.IsValidGuestBuffer(arg2, sz) {
                SipAbi.MemZero(arg2, sz)
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if sysno == 16UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFE7UL)
            return 0UL
        }

        if sysno == 17UL {
            if arg0 >= 3UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoVfsClient.PRead(int32(arg0 - 3UL), arg1, arg2, arg3)))
                return 0UL
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF7UL)
            return 0UL
        }

        if sysno == 18UL {
            if arg0 >= 3UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoVfsClient.PWrite(int32(arg0 - 3UL), arg1, arg2, arg3)))
                return 0UL
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF7UL)
            return 0UL
        }

        if sysno == 19UL || sysno == 20UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, uint64(HandleLinuxReadvWritev(sysno == 20UL, arg0, arg1, arg2)))
            return 0UL
        }

        if sysno == 21UL {
            var k uint32 = 0U
            var ino uint64 = 0UL
            var sz uint64 = 0UL
            SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoVfsClient.StatPath(arg0, out k, out ino, out sz)))
            return 0UL
        }

        if sysno == 24UL {
            let _ = SipAbi.ThreadYield()
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if sysno == 28UL {
            if arg2 == 102UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFEAUL)
            } else {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            }
            return 0UL
        }

        if sysno == 35UL || sysno == 230UL {
            let reqPtr = if sysno == 35UL {
                arg0
            } else {
                arg2
            }
            if PicoVmSpace.IsValidGuestBuffer(reqPtr, 16UL) {
                let rawSec = SipAbi.ReadU64(reqPtr + 0UL)
                let rawNsec = SipAbi.ReadU64(reqPtr + 8UL)
                let sec = if rawSec > 3600UL {
                    3600UL
                } else {
                    rawSec
                }
                let nsec = if rawNsec > 999999999UL {
                    999999999UL
                } else {
                    rawNsec
                }
                let delta = (sec * PlatformTscHz) + ((nsec * PlatformTscHz) / 1000000000UL)
                if delta > 0UL {
                    PicoSyncTable.SleepUntilTsc(slot, PicoHostProgram.ReadTsc() + delta)
                }
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if sysno == 39UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, 1001UL)
            return 0UL
        }

        if sysno == 56UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, PicoSyncTable.SpawnLinuxCloneThread(tfAddr, arg1, arg2, arg3, arg4, arg0))
            return 0UL
        }

        if sysno == 60UL {
            if slot == 0 {
                PicoHostProgram.GuestExitCode = arg0
            }
            return 1UL
        }

        if sysno == 63UL {
            if PicoVmSpace.IsValidGuestBuffer(arg0, 390UL) {
                WriteLinuxUname(arg0)
                SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            } else {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF2UL)
            }
            return 0UL
        }

        if sysno == 72UL {
            if arg1 == 1UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, 1UL)
            } else if arg1 == 2UL || arg1 == 3UL || arg1 == 4UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            } else {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFEAUL)
            }
            return 0UL
        }

        if sysno == 74UL || sysno == 75UL {
            if arg0 >= 3UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoVfsClient.Flush(int32(arg0 - 3UL))))
            } else {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            }
            return 0UL
        }

        if sysno == 79UL {
            if arg1 >= 2UL && PicoVmSpace.IsValidGuestBuffer(arg0, 2UL) {
                SipAbi.WriteU8(arg0 + 0UL, 0x2FU)
                SipAbi.WriteU8(arg0 + 1UL, 0U)
                SipAbi.WriteU64(tfAddr + 0x00UL, 2UL)
            } else {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFDEUL)
            }
            return 0UL
        }

        if sysno == 87UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoVfsClient.Unlink(arg0, false)))
            return 0UL
        }

        if sysno == 89UL || sysno == 267UL {
            let pAddr = if sysno == 89UL {
                arg0
            } else {
                arg1
            }
            let bufAddr = if sysno == 89UL {
                arg1
            } else {
                arg2
            }
            let bufLen = if sysno == 89UL {
                arg2
            } else {
                arg3
            }
            if PicoVmSpace.IsValidGuestBuffer(pAddr, 16UL) && bufLen >= 8UL && PicoVmSpace.IsValidGuestBuffer(
                bufAddr,
                8UL
            ) &&
                MatchProcSelfExe(pAddr) {
                SipAbi.WriteU64(bufAddr, 0x7070612F6E69622FUL)
                SipAbi.WriteU64(tfAddr + 0x00UL, 8UL)
            } else {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFFEUL)
            }
            return 0UL
        }

        if sysno == 102UL || sysno == 104UL || sysno == 107UL || sysno == 108UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, 1000UL)
            return 0UL
        }

        if sysno == 131UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoSyncTable.HandleSigAltStack(slot, arg0, arg1)))
            return 0UL
        }

        if sysno == 157UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if sysno == 158UL {
            if arg0 == 0x1002UL {
                if arg1 >= PicoVmSpace.GuestVaCeiling {
                    SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFEAUL)
                    return 0UL
                }
                PicoHostProgram.WriteFsBase(arg1)
                SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
                return 0UL
            }
            if arg0 == 0x1003UL {
                if !PicoVmSpace.IsValidGuestBuffer(arg1, 8UL) {
                    SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF2UL)
                    return 0UL
                }
                SipAbi.WriteU64(arg1, PicoHostProgram.ReadFsBase())
                SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
                return 0UL
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFEAUL)
            return 0UL
        }

        if sysno == 186UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoSyncTable.GetSlotTid(slot)))
            return 0UL
        }

        if sysno == 202UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, HandleLinuxFutex(slot, arg0, arg1, arg2, arg3, arg5))
            return 0UL
        }

        if sysno == 204UL {
            let clearLen = if arg1 > 128UL {
                128UL
            } else {
                arg1
            }
            if arg1 >= 8UL && PicoVmSpace.IsValidGuestBuffer(arg2, clearLen) {
                SipAbi.MemZero(arg2, clearLen)
                SipAbi.WriteU64(arg2, 0x0FUL)
                SipAbi.WriteU64(tfAddr + 0x00UL, 8UL)
            } else {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFEAUL)
            }
            return 0UL
        }

        if sysno == 217UL {
            if arg0 >= 3UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoVfsClient.GetDents64(int32(arg0 - 3UL), arg1, arg2)))
            } else {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF7UL)
            }
            return 0UL
        }

        if sysno == 218UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoSyncTable.SetSlotClearTid(slot, arg0)))
            return 0UL
        }

        if sysno == 228UL {
            if !PicoVmSpace.IsValidGuestBuffer(arg1, 16UL) {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF2UL)
                return 0UL
            }
            let tsc = PicoHostProgram.ReadTsc()
            let sec = tsc / PlatformTscHz
            let rem = tsc % PlatformTscHz
            let nsec = (rem * 1000000000UL) / PlatformTscHz
            SipAbi.WriteU64(arg1 + 0x00UL, sec)
            SipAbi.WriteU64(arg1 + 0x08UL, nsec)
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if sysno == 229UL {
            if PicoVmSpace.IsValidGuestBuffer(arg1, 16UL) {
                SipAbi.WriteU64(arg1 + 0x00UL, 0UL)
                SipAbi.WriteU64(arg1 + 0x08UL, 1UL)
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if sysno == 231UL {
            PicoHostProgram.GuestExitCode = arg0
            return 1UL
        }

        if sysno == 257UL {
            var vfsSlot int32 = -1
            let openSt = PicoVfsClient.Open(arg1, arg2, false, out vfsSlot)
            SipAbi.WriteU64(
                tfAddr + 0x00UL,
                if openSt < 0L {
                    uint64(openSt)
                } else {
                    uint64(vfsSlot + 3)
                }
            )
            return 0UL
        }

        if sysno == 262UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, uint64(HandleLinuxNewfstatat(arg0, arg1, arg2, arg3)))
            return 0UL
        }

        if sysno == 263UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoVfsClient.Unlink(arg1, false)))
            return 0UL
        }

        if sysno == 273UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if sysno == 302UL {
            if PicoVmSpace.IsValidGuestBuffer(arg3, 16UL) {
                let lim = if arg1 == 3UL {
                    2097152UL
                } else if arg1 == 7UL {
                    64UL
                } else {
                    0xFFFFFFFFFFFFFFFFUL
                }
                SipAbi.WriteU64(arg3 + 0UL, lim)
                SipAbi.WriteU64(arg3 + 8UL, lim)
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if sysno == 318UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, PicoVfsClient.FillRandomBytes(arg0, arg1))
            return 0UL
        }

        if sysno == 332UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, uint64(HandleLinuxStatx(arg0, arg1, arg2, arg4)))
            return 0UL
        }

        SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFDAUL)
        return 0UL
    }

    /// Handles Linux mmap (syscall 9) supporting PROT_NONE virtual reservations, MAP_ANONYMOUS, MAP_FIXED, and zero-copy RO file mappings.
    /// @param addr Hint or fixed target virtual address.
    /// @param len Requested mapping byte length.
    /// @param prot Linux PROT_* bitmask.
    /// @param flags Linux MAP_* bitmask.
    /// @param fd File descriptor for file-backed mappings.
    /// @param offset Page-aligned file offset.
    /// @returns Mapped virtual address, or negative Linux errno encoded as uint64.
    private func HandleLinuxMmap(addr uint64, len uint64, prot uint64, flags uint64, fd uint64, offset uint64) uint64 {
        if (prot & 6UL) == 6UL {
            return 0xFFFFFFFFFFFFFFF3UL
        }
        let isAnon = (flags & 0x20UL) != 0UL
        let isFixed = (flags & 0x10UL) != 0UL
        if isAnon {
            if prot == 0UL && !isFixed {
                let res = PicoVmSpace.ReserveProtNone(len)
                return if res != 0UL {
                    res
                } else {
                    0xFFFFFFFFFFFFFFF4UL
                }
            }
            let mapProt = if (prot & 2UL) != 0UL {
                SipAbi.ProtReadWrite
            } else {
                SipAbi.ProtRead
            }
            let mapped = PicoVmSpace.AllocAnonymous(addr, len, isFixed, mapProt)
            return if mapped != 0UL {
                mapped
            } else {
                0xFFFFFFFFFFFFFFF4UL
            }
        }
        if fd >= 3UL {
            let vfsSlot = int32(fd - 3UL)
            let isPrivate = (flags & 0x02UL) != 0UL
            if isPrivate || isFixed || (prot & 6UL) != 0UL {
                var fileBase uint64 = 0UL
                var fileLen uint64 = 0UL
                if !PicoVfsClient.TryGetMappedView(vfsSlot, out fileBase, out fileLen) {
                    return 0xFFFFFFFFFFFFFFF7UL
                }
                let st = PicoVmSpace.MapVfsFilePrivate(addr, len, prot, isFixed, fileBase, fileLen, offset)
                return uint64(st)
            }
            let mapped = PicoVmSpace.MapVfsFileReadOnly(vfsSlot, offset, len)
            return if mapped != 0UL {
                mapped
            } else {
                0xFFFFFFFFFFFFFFEAUL
            }
        }
        return 0xFFFFFFFFFFFFFFF3UL
    }

    /// Handles Linux sys_brk (syscall 12) growing the guest heap in 4 KB-aligned chunks registered with PicoVmSpace.
    /// @param reqEnd Requested new program break address, or 0 to query current break.
    /// @returns Active program break virtual address.
    private func HandleLinuxBrk(reqEnd uint64) uint64 {
        PicoSyncTable.AcquireSpinLock(0x10UL)
        if reqEnd == 0UL {
            let cur = _brkCurrent
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            return cur
        }
        if reqEnd > _brkMappedEnd && reqEnd <= 0x0000003800000000UL {
            let growBytes = ((reqEnd - _brkMappedEnd) + 4095UL) & ElfPeGuestLoader.PageMask
            var brkVmo uint64 = 0UL
            var mapped uint64 = 0UL
            if growBytes > 0UL && growBytes <= 33554432UL && SipAbi.VmoCreate(growBytes, out brkVmo) == 0L &&
                SipAbi.VmoMap(0UL, brkVmo, _brkMappedEnd, 0UL, growBytes, SipAbi.ProtReadWrite, out mapped) == 0L {
                let start = _brkMappedEnd
                _brkMappedEnd = _brkMappedEnd + growBytes
                _brkCurrent = reqEnd
                PicoSyncTable.ReleaseSpinLock(0x10UL)
                let _ = PicoVmSpace.RegisterExistingVmo(start, growBytes, brkVmo, PicoVmSpace.KindOwnedVmo)
                return reqEnd
            }
            if brkVmo != 0UL {
                let _ = SipAbi.CapRevoke(brkVmo, 1UL)
            }
        } else if reqEnd >= PicoHostProgram.GuestBrkStart && reqEnd <= _brkMappedEnd {
            _brkCurrent = reqEnd
        }
        let res = _brkCurrent
        PicoSyncTable.ReleaseSpinLock(0x10UL)
        return res
    }

    /// Handles Linux futex (syscall 202) supporting FUTEX_WAIT, FUTEX_WAKE, FUTEX_WAIT_BITSET, FUTEX_WAKE_BITSET, private flag, and timeouts.
    /// @param slot Calling Pico thread slot index.
    /// @param uaddr Guest 32-bit futex word address.
    /// @param op Raw futex op including FUTEX_PRIVATE_FLAG and FUTEX_CLOCK_REALTIME bits.
    /// @param val Expected value (wait) or max wake count (wake).
    /// @param timeoutPtr Optional struct timespec pointer (relative for WAIT, absolute for WAIT_BITSET), or 0.
    /// @param val3 Bitset mask for WAIT_BITSET and WAKE_BITSET.
    /// @returns 0 or wake count on success, or negative Linux errno encoded as uint64.
    private func HandleLinuxFutex(
        slot int32,
        uaddr uint64,
        op uint64,
        val uint64,
        timeoutPtr uint64,
        val3 uint64
    ) uint64 {
        let cmd = op & 0x7FUL
        if cmd == 0UL || cmd == 9UL {
            let bitset = if cmd == 9UL {
                uint32(val3 & 0xFFFFFFFFUL)
            } else {
                0xFFFFFFFFU
            }
            var deadline = SipAbi.NoDeadline
            if PicoVmSpace.IsValidGuestBuffer(timeoutPtr, 16UL) {
                let rawSec = SipAbi.ReadU64(timeoutPtr + 0UL)
                let rawNsec = SipAbi.ReadU64(timeoutPtr + 8UL)
                let sec = if rawSec > 3600UL {
                    3600UL
                } else {
                    rawSec
                }
                let nsec = if rawNsec > 999999999UL {
                    999999999UL
                } else {
                    rawNsec
                }
                let delta = (sec * PlatformTscHz) + ((nsec * PlatformTscHz) / 1000000000UL)
                deadline = if cmd == 9UL {
                    delta
                } else {
                    PicoHostProgram.ReadTsc() + delta
                }
            }
            return uint64(PicoSyncTable.FutexWaitEx(slot, uaddr, val & 0xFFFFFFFFUL, 4UL, bitset, deadline))
        }
        if cmd == 1UL || cmd == 10UL {
            let bitset = if cmd == 10UL {
                uint32(val3 & 0xFFFFFFFFUL)
            } else {
                0xFFFFFFFFU
            }
            return PicoSyncTable.FutexWakeBitset(uaddr, uint32(val & 0xFFFFFFFFUL), bitset)
        }
        return 0xFFFFFFFFFFFFFFDAUL
    }

    /// Handles Linux readv (19) and writev (20) scatter-gather I/O across stdout, stderr, and VFS descriptors.
    /// @param isWrite True for writev, false for readv.
    /// @param fd Target file descriptor.
    /// @param iovAddr Guest pointer to struct iovec array.
    /// @param iovCnt Count of iovec elements.
    /// @returns Total bytes transferred, or negative Linux errno.
    private func HandleLinuxReadvWritev(isWrite bool, fd uint64, iovAddr uint64, iovCnt uint64) int64 {
        if iovCnt > 64UL || !PicoVmSpace.IsValidGuestBuffer(iovAddr, iovCnt * 16UL) {
            return -22L
        }
        var total int64 = 0L
        var i uint64 = 0UL
        while i < iovCnt {
            let basePtr = SipAbi.ReadU64(iovAddr + (i * 16UL) + 0UL)
            let len = SipAbi.ReadU64(iovAddr + (i * 16UL) + 8UL)
            if len > 0UL {
                if isWrite {
                    if fd == 1UL || fd == 2UL {
                        if fd == 1UL {
                            OnStdoutWrite(basePtr, len)
                        } else {
                            AppendCapturedOutput(basePtr, len)
                        }
                        total = total + int64(len)
                    } else if fd >= 3UL {
                        let w = PicoVfsClient.Write(int32(fd - 3UL), basePtr, len)
                        if w < 0L {
                            return w
                        }
                        total = total + w
                    } else {
                        return -9L
                    }
                } else {
                    if fd == 0UL {
                        total = total + int64(ReadStdinQuitGate(basePtr, len))
                    } else if fd >= 3UL {
                        let r = PicoVfsClient.Read(int32(fd - 3UL), basePtr, len)
                        if r < 0L {
                            return r
                        }
                        total = total + r
                        if uint64(r) < len {
                            break
                        }
                    } else {
                        return -9L
                    }
                }
            }
            i = i + 1UL
        }
        return total
    }

    /// Handles Linux newfstatat (262) supporting AT_EMPTY_PATH (0x1000) and scoped path lookups.
    /// @param dirfd Directory fd or AT_FDCWD (-100).
    /// @param pathAddr Guest path string pointer.
    /// @param statBuf Output struct stat buffer (144 bytes).
    /// @param flags AT_* flags.
    /// @returns 0 on success, or negative Linux errno.
    private func HandleLinuxNewfstatat(dirfd uint64, pathAddr uint64, statBuf uint64, flags uint64) int64 {
        if !PicoVmSpace.IsValidGuestBuffer(statBuf, 144UL) {
            return -14L
        }
        var k uint32 = 0U
        var ino uint64 = 0UL
        var sz uint64 = 0UL
        if (flags & 0x1000UL) != 0UL &&
            (!PicoVmSpace.IsValidGuestBuffer(pathAddr, 1UL) || SipAbi.ReadU8(pathAddr) == 0U) {
            if dirfd <= 2UL {
                WriteLinuxStatStruct(statBuf, PicoVfsClient.FdKindDevNull, dirfd + 1UL, 0UL)
                return 0L
            }
            if !PicoVfsClient.TryStatSlot(int32(dirfd - 3UL), out k, out ino, out sz) {
                return -9L
            }
            WriteLinuxStatStruct(statBuf, k, ino, sz)
            return 0L
        }
        let st = PicoVfsClient.StatPath(pathAddr, out k, out ino, out sz)
        if st != 0L {
            return st
        }
        WriteLinuxStatStruct(statBuf, k, ino, sz)
        return 0L
    }

    /// Handles Linux statx (332) supporting AT_EMPTY_PATH (0x1000) on open fds and scoped path lookups.
    /// @param dirfd File descriptor or AT_FDCWD (-100).
    /// @param pathAddr Guest path pointer.
    /// @param flags AT_* flags.
    /// @param statxBuf Output struct statx buffer (256 bytes).
    /// @returns 0 on success, or negative Linux errno.
    private func HandleLinuxStatx(dirfd uint64, pathAddr uint64, flags uint64, statxBuf uint64) int64 {
        if !PicoVmSpace.IsValidGuestBuffer(statxBuf, 256UL) {
            return -14L
        }
        var k uint32 = 0U
        var ino uint64 = 0UL
        var sz uint64 = 0UL
        if (flags & 0x1000UL) != 0UL &&
            (!PicoVmSpace.IsValidGuestBuffer(pathAddr, 1UL) || SipAbi.ReadU8(pathAddr) == 0U) {
            if dirfd <= 2UL {
                WriteLinuxStatxStruct(statxBuf, PicoVfsClient.FdKindDevNull, dirfd + 1UL, 0UL)
                return 0L
            }
            if !PicoVfsClient.TryStatSlot(int32(dirfd - 3UL), out k, out ino, out sz) {
                return -9L
            }
            WriteLinuxStatxStruct(statxBuf, k, ino, sz)
            return 0L
        }
        let st = PicoVfsClient.StatPath(pathAddr, out k, out ino, out sz)
        if st != 0L {
            return st
        }
        WriteLinuxStatxStruct(statxBuf, k, ino, sz)
        return 0L
    }

    /// Populates a 144-byte x86_64 Linux struct stat buffer from VFS metadata.
    /// @param dst Writable guest struct stat pointer.
    /// @param fdKind VFS descriptor kind.
    /// @param inodeId Inode number.
    /// @param byteLen Exact file byte length.
    private func WriteLinuxStatStruct(dst uint64, fdKind uint32, inodeId uint64, byteLen uint64) void {
        SipAbi.MemZero(dst, 144UL)
        let mode = if fdKind == PicoVfsClient.FdKindScopedDir {
            0x41EDU
        } else if fdKind == PicoVfsClient.FdKindDevNull || fdKind == PicoVfsClient.FdKindDevRandom {
            0x21B6U
        } else {
            0x81A4U
        }
        SipAbi.WriteU64(dst + 0x00UL, 1UL)
        SipAbi.WriteU64(dst + 0x08UL, inodeId)
        SipAbi.WriteU64(dst + 0x10UL, 1UL)
        SipAbi.WriteU32(dst + 0x18UL, mode)
        SipAbi.WriteU32(dst + 0x1CUL, 1000U)
        SipAbi.WriteU32(dst + 0x20UL, 1000U)
        SipAbi.WriteU64(dst + 0x30UL, byteLen)
        SipAbi.WriteU64(dst + 0x38UL, 4096UL)
        SipAbi.WriteU64(dst + 0x40UL, (byteLen + 511UL) >> 9)
    }

    /// Populates a 256-byte x86_64 Linux struct statx buffer from VFS metadata.
    /// @param dst Writable guest struct statx pointer.
    /// @param fdKind VFS descriptor kind.
    /// @param inodeId Inode number.
    /// @param byteLen Exact file byte length.
    private func WriteLinuxStatxStruct(dst uint64, fdKind uint32, inodeId uint64, byteLen uint64) void {
        SipAbi.MemZero(dst, 256UL)
        let mode = if fdKind == PicoVfsClient.FdKindScopedDir {
            uint16(0x41EDU)
        } else if fdKind == PicoVfsClient.FdKindDevNull || fdKind == PicoVfsClient.FdKindDevRandom {
            uint16(0x21B6U)
        } else {
            uint16(0x81A4U)
        }
        SipAbi.WriteU32(dst + 0x00UL, 0x07FFU)
        SipAbi.WriteU32(dst + 0x04UL, 4096U)
        SipAbi.WriteU32(dst + 0x10UL, 1U)
        SipAbi.WriteU32(dst + 0x14UL, 1000U)
        SipAbi.WriteU32(dst + 0x18UL, 1000U)
        SipAbi.WriteU16(dst + 0x1CUL, mode)
        SipAbi.WriteU64(dst + 0x20UL, inodeId)
        SipAbi.WriteU64(dst + 0x28UL, byteLen)
        SipAbi.WriteU64(dst + 0x30UL, (byteLen + 511UL) >> 9)
    }

    /// Writes standard Linux utsname strings ("Linux", "basalt", "6.12.0", "#1 SMP", "x86_64") into a 390-byte buffer.
    /// @param dst Writable guest struct utsname pointer.
    private func WriteLinuxUname(dst uint64) void {
        SipAbi.MemZero(dst, 390UL)
        SipAbi.WriteU64(dst + 0UL, 0x00000078756E694CUL)
        SipAbi.WriteU64(dst + 65UL, 0x0000746C61736162UL)
        SipAbi.WriteU64(dst + 130UL, 0x0000302E32312E36UL)
        SipAbi.WriteU64(dst + 195UL, 0x0000504D53203123UL)
        SipAbi.WriteU64(dst + 260UL, 0x000034365F363878UL)
    }

    /// Checks whether <paramref name="p"/> equals "/proc/self/exe".
    /// @param p Guest ASCII string pointer.
    /// @returns True on exact match.
    private func MatchProcSelfExe(p uint64) bool -> SipAbi.ReadU8(p + 0UL) == 0x2FU && SipAbi.ReadU8(
        p + 1UL
    ) == 0x70U &&
        SipAbi.ReadU8(p + 2UL) == 0x72U && SipAbi.ReadU8(p + 3UL) == 0x6FU && SipAbi.ReadU8(p + 4UL) == 0x63U &&
        SipAbi.ReadU8(p + 5UL) == 0x2FU && SipAbi.ReadU8(p + 6UL) == 0x73U && SipAbi.ReadU8(p + 7UL) == 0x65U &&
        SipAbi.ReadU8(p + 8UL) == 0x6CU && SipAbi.ReadU8(p + 9UL) == 0x66U && SipAbi.ReadU8(p + 10UL) == 0x2FU &&
        SipAbi.ReadU8(p + 11UL) == 0x65U && SipAbi.ReadU8(p + 12UL) == 0x78U && SipAbi.ReadU8(p + 13UL) == 0x65U &&
        SipAbi.ReadU8(p + 14UL) == 0U

    /// Services reflected Windows x64 raw NT syscalls during Wave 3D/4A execution.
    /// @param tfAddr Calling thread PicoTrapFrame virtual base address.
    /// @param ssn Windows x64 NT syscall service number from guest RAX.
    /// @returns Zero to resume guest execution, or 1 on NtTerminateThread or NtTerminateProcess.
    private func HandleWindowsSyscall(tfAddr uint64, ssn uint64) uint64 {
        let arg0 = SipAbi.ReadU64(tfAddr + 0x48UL)
        let arg1 = SipAbi.ReadU64(tfAddr + 0x08UL)
        let arg2 = SipAbi.ReadU64(tfAddr + 0x38UL)

        if ssn == 0x0031UL {
            if PicoVmSpace.IsValidGuestBuffer(arg0, 8UL) {
                SipAbi.WriteU64(arg0, PicoHostProgram.ReadTsc())
            }
            if PicoVmSpace.IsValidGuestBuffer(arg1, 8UL) {
                SipAbi.WriteU64(arg1, PlatformTscHz)
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if ssn == 0x0018UL {
            if !PicoVmSpace.IsValidGuestBuffer(arg1, 8UL) || !PicoVmSpace.IsValidGuestBuffer(arg2, 8UL) {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xC0000005UL)
                return 0UL
            }
            let reqBytes = SipAbi.ReadU64(arg2)
            let alignedBytes = (reqBytes + 4095UL) & ElfPeGuestLoader.PageMask
            let addr = PicoVmSpace.AllocAnonymous(0UL, alignedBytes, false, SipAbi.ProtReadWrite)
            if addr == 0UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xC0000017UL)
                return 0UL
            }
            SipAbi.WriteU64(arg1, addr)
            SipAbi.WriteU64(arg2, alignedBytes)
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if ssn == 0x0008UL {
            if arg0 == 1UL {
                OnStdoutWrite(arg1, arg2)
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if ssn == 0x0053UL {
            return 1UL
        }

        if ssn == 0x002CUL {
            PicoHostProgram.GuestExitCode = arg1
            return 1UL
        }

        SipAbi.WriteU64(tfAddr + 0x00UL, 0xC0000002UL)
        return 0UL
    }

    /// Writes current sandbox telemetry metrics and lifecycle status into the launcher control VMO.
    /// @param status Lifecycle status value (1=presented, 2=exited, or 0xDEAD3Dxx error sentinel).
    private func WriteControlMetrics(status uint64) void {
        if _ctrlVmo == 0UL {
            return
        }
        SipAbi.WriteU64(CtrlRingBase + PicoLauncherProtocol.OffGuestExitCode, PicoHostProgram.GuestExitCode)
        SipAbi.WriteU64(CtrlRingBase + PicoLauncherProtocol.OffReflectedSyscalls, PicoSyncTable.CollectTotalTrapCount())
        SipAbi.WriteU64(CtrlRingBase + PicoLauncherProtocol.OffSpawnedThreads, PicoSyncTable.SpawnedWorkerCount)
        SipAbi.WriteU64(CtrlRingBase + PicoLauncherProtocol.OffDigestLo, PicoHostProgram.DigestLo)
        SipAbi.WriteU64(CtrlRingBase + PicoLauncherProtocol.OffDigestHi, PicoHostProgram.DigestHi)
        SipAbi.WriteU64(CtrlRingBase + PicoLauncherProtocol.OffPresentedFrames, PicoVulkanBridge.PresentedFrames)
        SipAbi.WriteU64(CtrlRingBase + PicoLauncherProtocol.OffTraversalDenied, PicoVfsClient.TraversalDeniedCount)
        SipAbi.WriteU64(CtrlRingBase + PicoLauncherProtocol.OffWrittenFiles, PicoVfsClient.WrittenFilesCount)
        SipAbi.MemoryFence()
        SipAbi.WriteU64(CtrlRingBase + PicoLauncherProtocol.OffStatus, status)
        SipAbi.MemoryFence()
    }

    /// Records a diagnostic failure sentinel in the control VMO, signals the launcher, and tears down all resources.
    /// @param errCode Non-zero diagnostic error code (0xDEAD3Dxx).
    private func FailAndExit(errCode uint64) void {
        WriteControlMetrics(errCode)
        ShutdownAll(errCode)
    }

    /// Cleanly releases all guest mappings, Vulkan bridge, VFS client, projected DLLs, thread slots, and bootstrap handles.
    /// @param finalStatus Final status code written prior to signaling the launcher.
    private func ShutdownAll(finalStatus uint64) void {
        let _ = finalStatus
        PicoVmSpace.ShutdownAll()
        PicoVulkanBridge.Shutdown()
        PicoVfsClient.Shutdown()
        if Win64ModuleProjector.IsInitialized {
            Win64ModuleProjector.Shutdown()
        }
        PicoSyncTable.ShutdownAllSlots()

        if _rawGuestVmo != 0UL {
            if _rawGuestMapBytes != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _rawGuestVmo, RawGuestImageBase, 0UL, _rawGuestMapBytes)
            }
            let _ = SipAbi.CapRevoke(_rawGuestVmo, 1UL)
            _rawGuestVmo = 0UL
        }

        if _bootEp != 0UL {
            let _ = SipAbi.RingSignal(_bootEp)
            let _ = SipAbi.CapRevoke(_bootEp, 0UL)
            _bootEp = 0UL
        }

        if _ctrlVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _ctrlVmo, CtrlRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_ctrlVmo, 1UL)
            _ctrlVmo = 0UL
        }
    }
}
