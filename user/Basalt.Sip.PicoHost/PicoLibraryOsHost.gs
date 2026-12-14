package Basalt.Sip.PicoHost

import Basalt.Sip.Common

/// Ring-3 Drawbridge Library-OS host orchestrating Wave 3D multi-threaded Linux ELF64 and Windows PE32+ foreign workloads.
public shared class PicoLibraryOsHost {
    /// Virtual base address for the 4 KiB launcher control VMO.
    private const CtrlRingBase uint64 = 0x0000007001000000UL

    /// Virtual base address for the read-only raw foreign guest image VMO mapped from BasaltFS v1.
    private const RawGuestImageBase uint64 = 0x0000007005000000UL

    /// Maximum concurrently tracked dynamic guest memory mappings (mmap, brk, VirtualAlloc).
    private const MaxTrackedMaps int32 = 32

    /// True while a Wave 3D bootstrap Pico-process session is active.
    public var IsWave3DActive bool = false

    /// Calibrated platform TSC frequency in Hz supplied by the launcher control VMO.
    public var PlatformTscHz uint64 = 1000000000UL

    /// Active bootstrap/control channel endpoint handle shared with ShellPicoPipeline.
    private var _bootEp uint64 = 0UL

    /// Mapped 4 KiB launcher control VMO handle.
    private var _ctrlVmo uint64 = 0UL

    /// Read-only raw guest executable VMO handle received during bootstrap.
    private var _rawGuestVmo uint64 = 0UL

    /// Page-rounded byte size mapped at RawGuestImageBase.
    private var _rawGuestMapBytes uint64 = 0UL

    /// Active guest personality (1=Linux ELF64, 2=Win64 PE32+).
    private var _guestKind uint64 = 0UL

    /// Next 4 KiB-aligned virtual base address for dynamic guest allocations.
    private var _allocCursor uint64 = 0x0000005000000000UL

    /// Current Linux sys_brk program break address.
    private var _brkCurrent uint64 = 0x0000003000000000UL

    /// Highest mapped Linux sys_brk page boundary.
    private var _brkMappedEnd uint64 = 0x0000003000000000UL

    /// Tracked guest dynamic mapping base virtual addresses.
    private var _mapAddr[]uint64 = [32]uint64{}

    /// Tracked guest dynamic mapping byte lengths.
    private var _mapBytes[]uint64 = [32]uint64{}

    /// Tracked guest dynamic mapping VMO handles.
    private var _mapVmo[]uint64 = [32]uint64{}

    /// Tracked guest dynamic mapping ownership flags (1=owned anonymous VMO, 0=borrowed VFS RO VMO).
    private var _mapOwned[]uint32 = [32]uint32{}

    /// Runs a full Drawbridge Wave 3D foreign application sandbox bootstrapped via <paramref name="bootEp"/>.
    /// @param bootEp Child-local bootstrap channel endpoint moved into slot 0 at TaskCreate.
    public func RunFromBootstrap(bootEp uint64) void {
        IsWave3DActive = true
        _bootEp = bootEp
        _ctrlVmo = 0UL
        _rawGuestVmo = 0UL
        _rawGuestMapBytes = 0UL
        _allocCursor = PicoHostProgram.GuestAllocStart
        _brkCurrent = PicoHostProgram.GuestBrkStart
        _brkMappedEnd = PicoHostProgram.GuestBrkStart

        var i int32 = 0
        while i < MaxTrackedMaps {
            _mapAddr[i] = 0UL
            _mapBytes[i] = 0UL
            _mapVmo[i] = 0UL
            _mapOwned[i] = 0U
            i = i + 1
        }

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

        if guestImageBytes < 64UL || guestImageBytes > 1048576UL {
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
            let loadSt = ElfPeGuestLoader.LoadElf64WithAuxv(
                RawGuestImageBase,
                guestImageBytes,
                PicoVulkanBridge.GetSysvDlsymAddr(),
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
            let _ = PicoHostProgram.EnterGuest(entryRip, guestRsp, mainTf)
        } else {
            FailAndExit(0xDEAD3D0AUL)
            return
        }

        WriteControlMetrics(2UL)
        ShutdownAll(2UL)
    }

    /// Dispatches a reflected SYSCALL trap during Wave 3D execution across all main and worker threads.
    /// @param tfAddr Active thread PicoTrapFrame virtual base address.
    /// @param sysno Trapped guest RAX value.
    /// @returns Zero to resume guest execution, or 1 to unwind cleanly out of the calling guest thread.
    public func HandleTrappedSyscall(tfAddr uint64, sysno uint64) uint64 {
        if _guestKind == PicoLauncherProtocol.GuestKindLinuxElf64 {
            return HandleLinuxWave3DSyscall(tfAddr, sysno)
        }
        return HandleWindowsWave3DSyscall(tfAddr, sysno)
    }

    /// Records guest stdout completion digest words and signals the launcher with Status=1 (presented).
    /// @param bufAddr Readable guest source buffer address.
    /// @param byteCount Number of bytes written to stdout.
    public func OnStdoutWrite(bufAddr uint64, byteCount uint64) void {
        if byteCount >= 16UL && bufAddr >= 0x10000UL {
            PicoHostProgram.DigestLo = SipAbi.ReadU64(bufAddr)
            PicoHostProgram.DigestHi = SipAbi.ReadU64(bufAddr + 8UL)
            WriteControlMetrics(1UL)
            if _bootEp != 0UL {
                let _ = SipAbi.RingSignal(_bootEp)
            }
        }
    }

    /// Blocks ticklessly on the bootstrap channel until QuitGate becomes non-zero, then writes 'Q' to <paramref name="dstBuf"/>.
    /// @param dstBuf Writable guest destination buffer address.
    /// @param maxBytes Maximum bytes requested by the guest stdin read.
    /// @returns Number of bytes written (1 when maxBytes >= 1, else 0).
    public func ReadStdinQuitGate(dstBuf uint64, maxBytes uint64) uint64 {
        if maxBytes == 0UL || dstBuf < 0x10000UL {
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

    /// Allocates and tracks a page-rounded anonymous guest VMO mapped with strict W^X protection.
    /// @param byteLength Requested byte size (rounded up to 4 KiB).
    /// @param mapProt Basalt MapProt protection flags (ProtRead or ProtReadWrite).
    /// @returns Mapped Ring-3 virtual base address, or 0 on failure.
    public func AllocTrackedAnonymousVmo(byteLength uint64, mapProt uint64) uint64 {
        let aligned = (byteLength + 4095UL) & ElfPeGuestLoader.PageMask
        if aligned == 0UL || aligned > 16777216UL {
            return 0UL
        }
        PicoSyncTable.AcquireSpinLock(0x10UL)
        let slot = FindFreeMapSlotLocked()
        if slot < 0 {
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            return 0UL
        }
        var vmo uint64 = 0UL
        if SipAbi.VmoCreate(aligned, out vmo) != 0L {
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            return 0UL
        }
        let target = _allocCursor
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, vmo, target, 0UL, aligned, mapProt, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            return 0UL
        }
        _allocCursor = _allocCursor + aligned + 4096UL
        _mapAddr[slot] = mapped
        _mapBytes[slot] = aligned
        _mapVmo[slot] = vmo
        _mapOwned[slot] = 1U
        PicoSyncTable.ReleaseSpinLock(0x10UL)
        return mapped
    }

    /// Unmaps and (when owned) revokes a tracked guest virtual mapping starting at <paramref name="baseAddr"/>.
    /// @param baseAddr Virtual base address previously returned by AllocTrackedAnonymousVmo or file-backed mmap.
    /// @returns True when a matching tracked mapping was found and released.
    public func FreeTrackedVmo(baseAddr uint64) bool {
        PicoSyncTable.AcquireSpinLock(0x10UL)
        var i int32 = 0
        while i < MaxTrackedMaps {
            if _mapAddr[i] == baseAddr && _mapVmo[i] != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _mapVmo[i], _mapAddr[i], 0UL, _mapBytes[i])
                if _mapOwned[i] != 0U {
                    let _ = SipAbi.CapRevoke(_mapVmo[i], 1UL)
                }
                _mapAddr[i] = 0UL
                _mapBytes[i] = 0UL
                _mapVmo[i] = 0UL
                _mapOwned[i] = 0U
                PicoSyncTable.ReleaseSpinLock(0x10UL)
                return true
            }
            i = i + 1
        }
        PicoSyncTable.ReleaseSpinLock(0x10UL)
        return false
    }

    /// Services the full Wave 3D x86_64 Linux syscall surface (VFS, VM, TLS, clock, clone, futex, exit).
    /// @param tfAddr Calling thread PicoTrapFrame virtual base address.
    /// @param sysno Linux x86_64 syscall number from guest RAX.
    /// @returns Zero to resume guest execution, or 1 on thread or process exit.
    private func HandleLinuxWave3DSyscall(tfAddr uint64, sysno uint64) uint64 {
        let arg0 = SipAbi.ReadU64(tfAddr + 0x30UL)
        let arg1 = SipAbi.ReadU64(tfAddr + 0x28UL)
        let arg2 = SipAbi.ReadU64(tfAddr + 0x08UL)
        let arg3 = SipAbi.ReadU64(tfAddr + 0x48UL)
        let arg4 = SipAbi.ReadU64(tfAddr + 0x38UL)
        let arg5 = SipAbi.ReadU64(tfAddr + 0x40UL)
        let slot = PicoSyncTable.SlotFromTrapFrame(tfAddr)

        if sysno == 39UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, 1001UL)
            return 0UL
        }
        if sysno == 186UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, uint64(PicoSyncTable.GetSlotTid(slot)))
            return 0UL
        }

        if sysno == 158UL {
            if arg0 == 0x1002UL {
                PicoHostProgram.WriteFsBase(arg1)
                SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
                return 0UL
            }
            if arg0 == 0x1003UL {
                SipAbi.WriteU64(arg1, PicoHostProgram.ReadFsBase())
                SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
                return 0UL
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFEAUL)
            return 0UL
        }

        if sysno == 228UL {
            if arg1 < 0x10000UL {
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

        if sysno == 257UL {
            var vfsSlot int32 = -1
            let openSt = PicoVfsClient.OpenReadOnly(arg1, out vfsSlot)
            if openSt < 0L {
                SipAbi.WriteU64(tfAddr + 0x00UL, uint64(openSt))
            } else {
                SipAbi.WriteU64(tfAddr + 0x00UL, uint64(vfsSlot + 3))
            }
            return 0UL
        }

        if sysno == 0UL {
            if arg0 == 0UL {
                let n = ReadStdinQuitGate(arg1, arg2)
                SipAbi.WriteU64(tfAddr + 0x00UL, n)
                return 0UL
            }
            if arg0 >= 3UL {
                let rd = PicoVfsClient.Read(int32(arg0 - 3UL), arg1, arg2)
                SipAbi.WriteU64(tfAddr + 0x00UL, uint64(rd))
                return 0UL
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF7UL)
            return 0UL
        }

        if sysno == 17UL {
            if arg0 >= 3UL {
                let rd = PicoVfsClient.PRead(int32(arg0 - 3UL), arg1, arg2, arg3)
                SipAbi.WriteU64(tfAddr + 0x00UL, uint64(rd))
                return 0UL
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF7UL)
            return 0UL
        }

        if sysno == 1UL {
            if arg0 == 1UL {
                OnStdoutWrite(arg1, arg2)
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, arg2)
            return 0UL
        }

        if sysno == 8UL {
            if arg0 >= 3UL {
                let pos = PicoVfsClient.Seek(int32(arg0 - 3UL), int64(arg1), arg2)
                SipAbi.WriteU64(tfAddr + 0x00UL, uint64(pos))
                return 0UL
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF7UL)
            return 0UL
        }

        if sysno == 5UL {
            if arg0 >= 3UL && arg1 >= 0x10000UL {
                var sz uint64 = 0UL
                if PicoVfsClient.TryGetFileSize(int32(arg0 - 3UL), out sz) {
                    SipAbi.MemZero(arg1, 144UL)
                    SipAbi.WriteU32(arg1 + 0x18UL, 0x8124U)
                    SipAbi.WriteU64(arg1 + 0x30UL, sz)
                    SipAbi.WriteU64(arg1 + 0x38UL, 4096UL)
                    SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
                    return 0UL
                }
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF7UL)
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

        if sysno == 9UL {
            if (arg2 & 6UL) == 6UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF3UL)
                return 0UL
            }
            if (arg3 & 0x20UL) != 0UL {
                let prot = if (arg2 & 2UL) != 0UL {
                    SipAbi.ProtReadWrite
                } else {
                    SipAbi.ProtRead
                }
                let addr = AllocTrackedAnonymousVmo(arg1, prot)
                SipAbi.WriteU64(
                    tfAddr + 0x00UL,
                    if addr != 0UL {
                        addr
                    } else {
                        0xFFFFFFFFFFFFFFF4UL
                    }
                )
                return 0UL
            }
            if arg4 >= 3UL && (arg2 & 6UL) == 0UL {
                let aligned = (arg1 + 4095UL) & ElfPeGuestLoader.PageMask
                PicoSyncTable.AcquireSpinLock(0x10UL)
                let mapSlot = FindFreeMapSlotLocked()
                if mapSlot >= 0 {
                    let target = _allocCursor
                    var vmo uint64 = 0UL
                    if PicoVfsClient.MapFileReadOnlyAt(int32(arg4 - 3UL), target, arg5, aligned, out vmo) {
                        _allocCursor = _allocCursor + aligned + 4096UL
                        _mapAddr[mapSlot] = target
                        _mapBytes[mapSlot] = aligned
                        _mapVmo[mapSlot] = vmo
                        _mapOwned[mapSlot] = 0U
                        PicoSyncTable.ReleaseSpinLock(0x10UL)
                        SipAbi.WriteU64(tfAddr + 0x00UL, target)
                        return 0UL
                    }
                }
                PicoSyncTable.ReleaseSpinLock(0x10UL)
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFEAUL)
                return 0UL
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF3UL)
            return 0UL
        }

        if sysno == 10UL {
            if (arg2 & 6UL) == 6UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFF3UL)
                return 0UL
            }
            let newProt = if (arg2 & 4UL) != 0UL {
                SipAbi.ProtReadExec
            } else if (arg2 & 2UL) != 0UL {
                SipAbi.ProtReadWrite
            } else {
                SipAbi.ProtRead
            }
            let st = ProtectTrackedVmo(arg0, newProt)
            SipAbi.WriteU64(tfAddr + 0x00UL, uint64(st))
            return 0UL
        }

        if sysno == 11UL {
            if FreeTrackedVmo(arg0) {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            } else {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFEAUL)
            }
            return 0UL
        }

        if sysno == 12UL {
            PicoSyncTable.AcquireSpinLock(0x10UL)
            if arg0 == 0UL {
                let cur = _brkCurrent
                PicoSyncTable.ReleaseSpinLock(0x10UL)
                SipAbi.WriteU64(tfAddr + 0x00UL, cur)
                return 0UL
            }
            if arg0 > _brkMappedEnd {
                let growBytes = ((arg0 - _brkMappedEnd) + 4095UL) & ElfPeGuestLoader.PageMask
                let mapSlot = FindFreeMapSlotLocked()
                var brkVmo uint64 = 0UL
                var mapped uint64 = 0UL
                if mapSlot >= 0 && SipAbi.VmoCreate(growBytes, out brkVmo) == 0L && SipAbi.VmoMap(
                    0UL,
                    brkVmo,
                    _brkMappedEnd,
                    0UL,
                    growBytes,
                    SipAbi.ProtReadWrite,
                    out mapped
                ) == 0L {
                    _mapAddr[mapSlot] = _brkMappedEnd
                    _mapBytes[mapSlot] = growBytes
                    _mapVmo[mapSlot] = brkVmo
                    _mapOwned[mapSlot] = 1U
                    _brkMappedEnd = _brkMappedEnd + growBytes
                    _brkCurrent = arg0
                }
            } else if arg0 >= PicoHostProgram.GuestBrkStart {
                _brkCurrent = arg0
            }
            let res = _brkCurrent
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            SipAbi.WriteU64(tfAddr + 0x00UL, res)
            return 0UL
        }

        if sysno == 56UL {
            let childTid = PicoSyncTable.SpawnLinuxCloneThread(tfAddr, arg1, arg2, arg3, arg4, arg0)
            SipAbi.WriteU64(tfAddr + 0x00UL, childTid)
            return 0UL
        }

        if sysno == 202UL {
            let futexOp = arg1 & 0x7FUL
            if futexOp == 0UL {
                let st = PicoSyncTable.FutexWait(slot, arg0, arg2 & 0xFFFFFFFFUL, 4UL)
                SipAbi.WriteU64(tfAddr + 0x00UL, uint64(st))
                return 0UL
            }
            if futexOp == 1UL {
                let woken = PicoSyncTable.FutexWake(arg0, uint32(arg2 & 0xFFFFFFFFUL))
                SipAbi.WriteU64(tfAddr + 0x00UL, woken)
                return 0UL
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFDAUL)
            return 0UL
        }

        if sysno == 60UL {
            if slot == 0 {
                PicoHostProgram.GuestExitCode = arg0
            }
            return 1UL
        }

        if sysno == 231UL {
            PicoHostProgram.GuestExitCode = arg0
            return 1UL
        }

        SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFDAUL)
        return 0UL
    }

    /// Services reflected Windows x64 raw NT syscalls during Wave 3D execution.
    /// @param tfAddr Calling thread PicoTrapFrame virtual base address.
    /// @param ssn Windows x64 NT syscall service number from guest RAX.
    /// @returns Zero to resume guest execution, or 1 on NtTerminateThread or NtTerminateProcess.
    private func HandleWindowsWave3DSyscall(tfAddr uint64, ssn uint64) uint64 {
        let arg0 = SipAbi.ReadU64(tfAddr + 0x48UL)
        let arg1 = SipAbi.ReadU64(tfAddr + 0x08UL)
        let arg2 = SipAbi.ReadU64(tfAddr + 0x38UL)

        if ssn == 0x0031UL {
            if arg0 >= 0x10000UL {
                SipAbi.WriteU64(arg0, PicoHostProgram.ReadTsc())
            }
            if arg1 >= 0x10000UL {
                SipAbi.WriteU64(arg1, PlatformTscHz)
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if ssn == 0x0018UL {
            let reqBytes = SipAbi.ReadU64(arg2)
            let alignedBytes = (reqBytes + 4095UL) & ElfPeGuestLoader.PageMask
            let addr = AllocTrackedAnonymousVmo(alignedBytes, SipAbi.ProtReadWrite)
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

    /// Updates protection flags in-place on a tracked anonymous guest mapping via MapProt.ProtReplace.
    /// @param baseAddr Virtual base address of the tracked mapping.
    /// @param newProt Replacement Basalt MapProt protection mask.
    /// @returns 0 on success, or -22 (-EINVAL) if not found or invalid.
    private func ProtectTrackedVmo(baseAddr uint64, newProt uint64) int64 {
        PicoSyncTable.AcquireSpinLock(0x10UL)
        var i int32 = 0
        while i < MaxTrackedMaps {
            if _mapAddr[i] == baseAddr && _mapVmo[i] != 0UL && _mapOwned[i] != 0U {
                var mapped uint64 = 0UL
                let st = SipAbi.VmoMap(
                    0UL,
                    _mapVmo[i],
                    _mapAddr[i],
                    0UL,
                    _mapBytes[i],
                    newProt | SipAbi.ProtReplace,
                    out mapped
                )
                PicoSyncTable.ReleaseSpinLock(0x10UL)
                if st == 0L {
                    return 0L
                }
                return -13L
            }
            i = i + 1
        }
        PicoSyncTable.ReleaseSpinLock(0x10UL)
        return -22L
    }

    /// Finds an unused slot in the tracked dynamic mapping table while holding lock 0x10.
    /// @returns Free slot index (0..31), or -1 if full.
    private func FindFreeMapSlotLocked() int32 {
        var i int32 = 0
        while i < MaxTrackedMaps {
            if _mapVmo[i] == 0UL {
                return i
            }
            i = i + 1
        }
        return -1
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
        var i int32 = 0
        while i < MaxTrackedMaps {
            if _mapVmo[i] != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _mapVmo[i], _mapAddr[i], 0UL, _mapBytes[i])
                if _mapOwned[i] != 0U {
                    let _ = SipAbi.CapRevoke(_mapVmo[i], 1UL)
                }
                _mapAddr[i] = 0UL
                _mapBytes[i] = 0UL
                _mapVmo[i] = 0UL
                _mapOwned[i] = 0U
            }
            i = i + 1
        }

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
        IsWave3DActive = false
    }
}
