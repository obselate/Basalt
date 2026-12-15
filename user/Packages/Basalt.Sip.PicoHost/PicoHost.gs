package Basalt.Sip.PicoHost

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// In-process Ring-3 G# Library-OS SIP hosting unmodified Linux ELF64 and Windows PE32+ guests via Call 11 trap reflection.
public shared class PicoHostProgram {
    /// Virtual address of the 4 KiB VMO holding the thread PicoTrapFrame and host unwind slots.
    public const TrapFrameVaddr uint64 = 0x0000007001100000UL

    /// Virtual base address of the guard-paged 16 KiB trap-handler stack VMO.
    public const HandlerStackBase uint64 = 0x0000007001201000UL

    /// Byte size of the dedicated Ring-3 trap-handler stack VMO (16 KiB).
    public const HandlerStackBytes uint64 = 16384UL

    /// Starting virtual base address for dynamic guest mmap and NtAllocateVirtualMemory allocations.
    public const GuestAllocStart uint64 = 0x0000005000000000UL

    /// Starting virtual base address for Linux sys_brk heap allocations (disjoint from SipLocalHeap at 0x40_0000_0000).
    public const GuestBrkStart uint64 = 0x0000003000000000UL

    /// Virtual address of a read-only test VMO used during adversarial PicoTrapRegister rejection checks.
    public const AdvRoTestVaddr uint64 = 0x0000007001300000UL

    /// Default virtual base address of the coordination VMO when launched in direct modes 1..3 with coordVaddr == 0.
    public const DefaultCoordBase uint64 = 0x0000007002000000UL

    /// Mode selector active for this Pico-process (1 = Linux ELF64, 2 = Windows PE32+, 3 = Adversarial and bounce latency).
    public var ActiveMode uint64 = 0UL

    /// Mapped coordination VMO base address shared with the kernel proof harness.
    public var CoordAddr uint64 = 0UL

    /// One-based Pico worker identifier used for Linux PID and TID responses.
    public var WorkerId uint64 = 1UL

    /// Next 4 KiB-aligned virtual address for anonymous guest VMO allocations.
    public var AllocCursor uint64 = 0UL

    /// Current Linux brk program break virtual address.
    public var BrkCurrent uint64 = 0UL

    /// Highest mapped Linux brk page boundary virtual address.
    public var BrkMappedEnd uint64 = 0UL

    /// Guest exit code recorded from sys_exit_group or NtTerminateProcess.
    public var GuestExitCode uint64 = 0xFFFFFFFFUL

    /// First 8-byte digest word written by the guest via sys_write or NtWriteFile.
    public var DigestLo uint64 = 0UL

    /// Second 8-byte digest word written by the guest via sys_write or NtWriteFile.
    public var DigestHi uint64 = 0UL

    /// Count of reflected adversarial raw syscalls observed in Mode 3.
    public var AdvReflectedCount uint64 = 0UL

    /// Flag set to 1 when adversarial non-canonical GuestRsp is safely intercepted in Mode 3.
    public var AdvBadRspContained uint64 = 0UL

    /// Flag verifying DF=0 clean RFLAGS on trap-handler entry during the adversarial DF=1 syscall test.
    public var AdvCleanDfObserved uint64 = 0UL

    /// Returns the Ring-3 executable address of PicoTrapEntryStub for Call 11 registration.
    /// @returns User-executable instruction pointer of PicoTrapEntryStub.
    @DllImport("sip_abi", EntryPoint: "PicoGetTrapEntryStubAddr")
    public func GetTrapEntryStubAddr() uint64;

    /// Enters unmodified guest machine code at entryRip with guestRsp and returns when PicoTrapHandle signals exit.
    /// @param entryRip Guest entry point instruction pointer.
    /// @param guestRsp Guest initial stack pointer.
    /// @param trapFrameVaddr Registered PicoTrapFrame virtual base address.
    /// @returns Zero once the guest exits cleanly.
    @DllImport("sip_abi", EntryPoint: "PicoEnterGuest")
    public func EnterGuest(entryRip uint64, guestRsp uint64, trapFrameVaddr uint64) uint64;

    /// Reads the current Ring-3 FS segment base via RDFSBASE.
    /// @returns Current 64-bit FS base address.
    @DllImport("sip_abi", EntryPoint: "PicoReadFsBase")
    public func ReadFsBase() uint64;

    /// Writes the Ring-3 FS segment base via WRFSBASE.
    /// @param value Canonical 64-bit FS base address.
    @DllImport("sip_abi", EntryPoint: "PicoWriteFsBase")
    public func WriteFsBase(value uint64) void;

    /// Reads the current Ring-3 GS segment base via RDGSBASE.
    /// @returns Current 64-bit GS base address.
    @DllImport("sip_abi", EntryPoint: "PicoReadGsBase")
    public func ReadGsBase() uint64;

    /// Writes the Ring-3 GS segment base via WRGSBASE.
    /// @param value Canonical 64-bit GS base address.
    @DllImport("sip_abi", EntryPoint: "PicoWriteGsBase")
    public func WriteGsBase(value uint64) void;

    /// Reads the serialized 64-bit Time Stamp Counter via LFENCE and RDTSC.
    /// @returns Current 64-bit TSC tick count.
    @DllImport("sip_abi", EntryPoint: "PicoRdtsc")
    public func ReadTsc() uint64;

    /// Returns the entry address of the adversarial spoofed-RCX raw syscall guest payload.
    /// @returns User-executable instruction pointer of PicoAdvSpoofGuest.
    @DllImport("sip_abi", EntryPoint: "PicoGetAdvSpoofGuestAddr")
    public func GetAdvSpoofGuestAddr() uint64;

    /// Returns the entry address of the adversarial non-canonical RSP guest payload.
    /// @returns User-executable instruction pointer of PicoAdvBadRspGuest.
    @DllImport("sip_abi", EntryPoint: "PicoGetAdvBadRspGuestAddr")
    public func GetAdvBadRspGuestAddr() uint64;

    /// Returns the entry address of the 1,000-bounce syscall latency benchmark guest payload.
    /// @returns User-executable instruction pointer of PicoBounceGuest.
    @DllImport("sip_abi", EntryPoint: "PicoGetBounceGuestAddr")
    public func GetBounceGuestAddr() uint64;

    /// Primary SIP entry point invoked by SipStart with mode selector and coordination VMO address, or a Ring-3 bootstrap endpoint.
    /// @param mode Execution mode (1 = ELF64, 2 = PE32+, 3 = Adversarial and latency) or child-local bootstrap channel handle.
    /// @param coordVaddr Mapped virtual base address of the coordination VMO, or 0 to use DefaultCoordBase in modes 1..3.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(mode uint64, coordVaddr uint64) void {
        if mode >= 0x100000000UL && coordVaddr == 0UL {
            PicoLibraryOsHost.RunFromBootstrap(mode)
            return
        }
        let effectiveCoord = if coordVaddr != 0UL {
            coordVaddr
        } else {
            DefaultCoordBase
        }
        ActiveMode = mode
        CoordAddr = effectiveCoord
        WorkerId = SipAbi.ReadU64(effectiveCoord + 0x18UL)
        AllocCursor = GuestAllocStart
        BrkCurrent = GuestBrkStart
        BrkMappedEnd = GuestBrkStart
        GuestExitCode = 0xFFFFFFFFUL
        DigestLo = 0UL
        DigestHi = 0UL
        AdvReflectedCount = 0UL
        AdvBadRspContained = 0UL
        AdvCleanDfObserved = 0UL

        let doneEp = SipAbi.ReadU64(effectiveCoord + 0x00UL)
        let rawGuestAddr = SipAbi.ReadU64(effectiveCoord + 0x08UL)
        let rawGuestLen = SipAbi.ReadU64(effectiveCoord + 0x10UL)

        var tfVmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out tfVmo) != 0L {
            FinishWithError(effectiveCoord, doneEp, 0xDEAD0101UL)
            return
        }
        var mappedTf uint64 = 0UL
        if SipAbi.VmoMap(0UL, tfVmo, TrapFrameVaddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mappedTf) != 0L {
            FinishWithError(effectiveCoord, doneEp, 0xDEAD0102UL)
            return
        }

        var hsVmo uint64 = 0UL
        if SipAbi.VmoCreate(HandlerStackBytes, out hsVmo) != 0L {
            FinishWithError(effectiveCoord, doneEp, 0xDEAD0103UL)
            return
        }
        var mappedHs uint64 = 0UL
        if SipAbi.VmoMap(
            0UL,
            hsVmo,
            HandlerStackBase,
            0UL,
            HandlerStackBytes,
            SipAbi.ProtReadWrite,
            out mappedHs
        ) != 0L {
            FinishWithError(effectiveCoord, doneEp, 0xDEAD0104UL)
            return
        }

        SipAbi.WriteU64(TrapFrameVaddr + 0x90UL, HandlerStackBase + HandlerStackBytes)
        SipAbi.WriteU32(TrapFrameVaddr + 0x98UL, 0u)
        SipAbi.WriteU32(TrapFrameVaddr + 0x9CUL, 0u)
        SipAbi.WriteU64(TrapFrameVaddr + 0xC0UL, 0UL)
        SipAbi.WriteU64(TrapFrameVaddr + 0xC8UL, 0UL)

        let stubRip = GetTrapEntryStubAddr()
        if mode == 3UL {
            RunAdversarialAndBounceSuite(effectiveCoord, doneEp, stubRip)
            return
        }

        let regSt = SipAbi.PicoTrapRegister(stubRip, TrapFrameVaddr)
        if regSt != 0L {
            FinishWithError(effectiveCoord, doneEp, 0xDEAD0105UL)
            return
        }

        if mode == 1UL {
            var entryRip uint64 = 0UL
            var guestRsp uint64 = 0UL
            var loadedBase uint64 = 0UL
            let loadSt = ElfPeGuestLoader.LoadElf64(
                rawGuestAddr,
                rawGuestLen,
                out entryRip,
                out guestRsp,
                out loadedBase
            )
            if loadSt != 0L {
                FinishWithError(effectiveCoord, doneEp, 0xDEAD0200UL + uint64(-loadSt))
                return
            }

            let _ = EnterGuest(entryRip, guestRsp, TrapFrameVaddr)
            let traps = uint64(SipAbi.ReadU32(TrapFrameVaddr + 0x9CUL))
            SipAbi.WriteU64(effectiveCoord + 0x28UL, traps)
            SipAbi.WriteU64(effectiveCoord + 0x30UL, GuestExitCode)
            SipAbi.WriteU64(effectiveCoord + 0x38UL, loadedBase)
            SipAbi.WriteU64(effectiveCoord + 0x40UL, DigestLo)
            SipAbi.WriteU64(effectiveCoord + 0x48UL, DigestHi)
            SipAbi.WriteU64(
                effectiveCoord + 0x50UL,
                if GuestExitCode == 0UL {
                    1UL
                } else {
                    0UL
                }
            )
            SipAbi.WriteU64(effectiveCoord + 0x20UL, 1UL)
            SipAbi.MemoryFence()
            if doneEp != 0UL {
                let _ = SipAbi.RingSignal(doneEp)
            }
            return
        }

        if mode == 2UL {
            var entryRip uint64 = 0UL
            var guestRsp uint64 = 0UL
            var loadedBase uint64 = 0UL
            var tebBase uint64 = 0UL
            let loadSt = ElfPeGuestLoader.LoadPe32Plus(
                rawGuestAddr,
                rawGuestLen,
                out entryRip,
                out guestRsp,
                out loadedBase,
                out tebBase
            )
            if loadSt != 0L {
                FinishWithError(effectiveCoord, doneEp, 0xDEAD0300UL + uint64(-loadSt))
                return
            }

            SipAbi.WriteU64(TrapFrameVaddr + 0xC8UL, tebBase)
            let _ = EnterGuest(entryRip, guestRsp, TrapFrameVaddr)
            let traps = uint64(SipAbi.ReadU32(TrapFrameVaddr + 0x9CUL))
            SipAbi.WriteU64(effectiveCoord + 0x28UL, traps)
            SipAbi.WriteU64(effectiveCoord + 0x30UL, GuestExitCode)
            SipAbi.WriteU64(effectiveCoord + 0x38UL, loadedBase)
            SipAbi.WriteU64(effectiveCoord + 0x40UL, DigestLo)
            SipAbi.WriteU64(effectiveCoord + 0x48UL, DigestHi)
            SipAbi.WriteU64(
                effectiveCoord + 0x50UL,
                if GuestExitCode == 0UL {
                    1UL
                } else {
                    0UL
                }
            )
            SipAbi.WriteU64(effectiveCoord + 0x20UL, 1UL)
            SipAbi.MemoryFence()
            if doneEp != 0UL {
                let _ = SipAbi.RingSignal(doneEp)
            }
            return
        }

        FinishWithError(effectiveCoord, doneEp, 0xDEAD01FFUL)
    }

    /// Executes Mode 3 adversarial PicoTrapRegister boundary tests, raw syscall reflection, non-canonical RSP containment, and 1,000-bounce timing.
    /// @param coordVaddr Mapped coordination VMO base address.
    /// @param doneEp Completion IPC channel endpoint handle.
    /// @param stubRip Executable address of PicoTrapEntryStub.
    public func RunAdversarialAndBounceSuite(coordVaddr uint64, doneEp uint64, stubRip uint64) void {
        var roVmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out roVmo) != 0L {
            FinishWithError(coordVaddr, doneEp, 0xDEAD0401UL)
            return
        }
        var mappedRo uint64 = 0UL
        if SipAbi.VmoMap(0UL, roVmo, AdvRoTestVaddr, 0UL, 4096UL, SipAbi.ProtRead, out mappedRo) != 0L {
            FinishWithError(coordVaddr, doneEp, 0xDEAD0402UL)
            return
        }

        var badRejected uint64 = 0UL
        if SipAbi.PicoTrapRegister(0x0000800000000000UL, TrapFrameVaddr) == -1L {
            badRejected = badRejected + 1UL
        }
        if SipAbi.PicoTrapRegister(0xDEADBEEFCAFE0000UL, TrapFrameVaddr) == -1L {
            badRejected = badRejected + 1UL
        }
        if SipAbi.PicoTrapRegister(0xFFFF800000101000UL, TrapFrameVaddr) == -1L {
            badRejected = badRejected + 1UL
        }
        if SipAbi.PicoTrapRegister(0x00007FFFFFFF0000UL, TrapFrameVaddr) == -1L {
            badRejected = badRejected + 1UL
        }
        if SipAbi.PicoTrapRegister(TrapFrameVaddr, TrapFrameVaddr) == -1L {
            badRejected = badRejected + 1UL
        }
        if SipAbi.PicoTrapRegister(stubRip, 0x0000800000000000UL) == -1L {
            badRejected = badRejected + 1UL
        }
        if SipAbi.PicoTrapRegister(stubRip, 0xFFFF800000200000UL) == -1L {
            badRejected = badRejected + 1UL
        }
        if SipAbi.PicoTrapRegister(stubRip, AdvRoTestVaddr) == -1L {
            badRejected = badRejected + 1UL
        }
        var ign0 uint64 = 0UL
        var ign1 uint64 = 0UL
        if SipAbi.Syscall6(11UL, stubRip, TrapFrameVaddr, 1UL, 0UL, 0UL, 0UL, out ign0, out ign1) == -1L {
            badRejected = badRejected + 1UL
        }

        if SipAbi.PicoTrapRegister(stubRip, TrapFrameVaddr) != 0L {
            FinishWithError(coordVaddr, doneEp, 0xDEAD0403UL)
            return
        }

        var advStackVmo uint64 = 0UL
        if SipAbi.VmoCreate(ElfPeGuestLoader.GuestStackBytes, out advStackVmo) != 0L {
            FinishWithError(coordVaddr, doneEp, 0xDEAD0404UL)
            return
        }
        var advStackMapped uint64 = 0UL
        if SipAbi.VmoMap(
            0UL,
            advStackVmo,
            ElfPeGuestLoader.GuestStackBase,
            0UL,
            ElfPeGuestLoader.GuestStackBytes,
            SipAbi.ProtReadWrite,
            out advStackMapped
        ) != 0L {
            FinishWithError(coordVaddr, doneEp, 0xDEAD0405UL)
            return
        }
        let advRsp = (ElfPeGuestLoader.GuestStackBase + ElfPeGuestLoader.GuestStackBytes) - 32UL

        let _ = EnterGuest(GetAdvSpoofGuestAddr(), advRsp, TrapFrameVaddr)
        let spoofOk = GuestExitCode == 0UL && AdvCleanDfObserved == 1UL

        let _ = EnterGuest(GetAdvBadRspGuestAddr(), advRsp, TrapFrameVaddr)

        let _ = EnterGuest(GetBounceGuestAddr(), advRsp, TrapFrameVaddr)
        let _ = EnterGuest(GetBounceGuestAddr(), advRsp, TrapFrameVaddr)
        let sampleBase = coordVaddr + 0x200UL
        var pass uint64 = 0UL
        while pass < 100UL {
            let t0 = ReadTsc()
            var rep uint64 = 0UL
            while rep < 16UL {
                let _ = EnterGuest(GetBounceGuestAddr(), advRsp, TrapFrameVaddr)
                rep = rep + 1UL
            }
            let t1 = ReadTsc()
            SipAbi.WriteU64(sampleBase + (pass * 8UL), (t1 - t0) / 16000UL)
            pass = pass + 1UL
        }

        var si uint64 = 1UL
        while si < 100UL {
            let key = SipAbi.ReadU64(sampleBase + (si * 8UL))
            var sj = si
            while sj > 0UL {
                let prev = SipAbi.ReadU64(sampleBase + ((sj - 1UL) * 8UL))
                if prev <= key {
                    break
                }
                SipAbi.WriteU64(sampleBase + (sj * 8UL), prev)
                sj = sj - 1UL
            }
            SipAbi.WriteU64(sampleBase + (sj * 8UL), key)
            si = si + 1UL
        }
        let avgCycles = SipAbi.ReadU64(sampleBase + (50UL * 8UL))
        let p99Cycles = SipAbi.ReadU64(sampleBase + (98UL * 8UL))
        let p100Cycles = SipAbi.ReadU64(sampleBase + (99UL * 8UL))

        SipAbi.WriteU64(coordVaddr + 0x50UL, badRejected)
        SipAbi.WriteU64(
            coordVaddr + 0x58UL,
            if spoofOk {
                AdvReflectedCount
            } else {
                0UL
            }
        )
        SipAbi.WriteU64(coordVaddr + 0x60UL, AdvBadRspContained)
        SipAbi.WriteU64(coordVaddr + 0x68UL, 1000UL)
        SipAbi.WriteU64(coordVaddr + 0x70UL, avgCycles)
        SipAbi.WriteU64(coordVaddr + 0x78UL, p99Cycles)
        SipAbi.WriteU64(coordVaddr + 0x80UL, p100Cycles)
        SipAbi.WriteU64(coordVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()
        if doneEp != 0UL {
            let _ = SipAbi.RingSignal(doneEp)
        }
    }

    /// Ring-3 trap handler invoked by PicoTrapEntryStub on every reflected guest SYSCALL.
    /// @param tfAddr Virtual base address of the populated PicoTrapFrame.
    /// @returns Zero to resume the guest in Ring 3, or 1 to unwind cleanly back to PicoEnterGuest.
    @UnmanagedCallersOnly(EntryPoint: "PicoTrapHandle")
    public func TrapHandle(tfAddr uint64) uint64 {
        let sysno = SipAbi.ReadU64(tfAddr + 0x00UL)
        if PicoLibraryOsHost.IsLibraryOsActive {
            return PicoLibraryOsHost.HandleTrappedSyscall(tfAddr, sysno)
        }
        if ActiveMode == 1UL {
            return HandleLinuxSyscall(tfAddr, sysno)
        }
        if ActiveMode == 2UL {
            return HandleWindowsNtSyscall(tfAddr, sysno)
        }
        return HandleAdversarialSyscall(tfAddr, sysno)
    }

    /// Services reflected x86_64 Linux guest syscalls in Ring 3 using Basalt VMO and FSGSBASE primitives.
    /// @param tfAddr Virtual base address of the active PicoTrapFrame.
    /// @param sysno Linux x86_64 syscall number from guest RAX.
    /// @returns Zero to resume guest execution, or 1 when the guest invokes exit or exit_group.
    public func HandleLinuxSyscall(tfAddr uint64, sysno uint64) uint64 {
        let arg0 = SipAbi.ReadU64(tfAddr + 0x30UL)
        let arg1 = SipAbi.ReadU64(tfAddr + 0x28UL)
        let arg2 = SipAbi.ReadU64(tfAddr + 0x08UL)

        if sysno == 39UL || sysno == 186UL {
            SipAbi.WriteU64(tfAddr + 0x00UL, 1000UL + WorkerId)
            return 0UL
        }

        if sysno == 158UL {
            if arg0 == 0x1002UL {
                WriteFsBase(arg1)
                SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
                return 0UL
            }
            if arg0 == 0x1003UL {
                SipAbi.WriteU64(arg1, ReadFsBase())
                SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
                return 0UL
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFEAUL)
            return 0UL
        }

        if sysno == 9UL {
            let pagesBytes = (arg1 + 4095UL) & ElfPeGuestLoader.PageMask
            if pagesBytes == 0UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFEAUL)
                return 0UL
            }
            let addr = AllocGuestRwPages(pagesBytes)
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

        if sysno == 12UL {
            if arg0 == 0UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, BrkCurrent)
                return 0UL
            }
            if arg0 > BrkMappedEnd {
                let growBytes = ((arg0 - BrkMappedEnd) + 4095UL) & ElfPeGuestLoader.PageMask
                var brkVmo uint64 = 0UL
                var mapped uint64 = 0UL
                if SipAbi.VmoCreate(growBytes, out brkVmo) == 0L && SipAbi.VmoMap(
                    0UL,
                    brkVmo,
                    BrkMappedEnd,
                    0UL,
                    growBytes,
                    SipAbi.ProtReadWrite,
                    out mapped
                ) == 0L {
                    BrkMappedEnd = BrkMappedEnd + growBytes
                    BrkCurrent = arg0
                }
            } else if arg0 >= GuestBrkStart {
                BrkCurrent = arg0
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, BrkCurrent)
            return 0UL
        }

        if sysno == 1UL {
            if arg0 == 1UL && arg2 >= 16UL {
                DigestLo = SipAbi.ReadU64(arg1)
                DigestHi = SipAbi.ReadU64(arg1 + 8UL)
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, arg2)
            return 0UL
        }

        if sysno == 60UL || sysno == 231UL {
            GuestExitCode = arg0
            return 1UL
        }

        SipAbi.WriteU64(tfAddr + 0x00UL, 0xFFFFFFFFFFFFFFDAUL)
        return 0UL
    }

    /// Services reflected Windows x64 NT guest syscalls in Ring 3 using Basalt VMO and RDTSC primitives.
    /// @param tfAddr Virtual base address of the active PicoTrapFrame.
    /// @param ssn Windows x64 NT syscall service number from guest RAX.
    /// @returns Zero to resume guest execution, or 1 when the guest invokes NtTerminateProcess.
    public func HandleWindowsNtSyscall(tfAddr uint64, ssn uint64) uint64 {
        let arg0 = SipAbi.ReadU64(tfAddr + 0x48UL)
        let arg1 = SipAbi.ReadU64(tfAddr + 0x08UL)
        let arg2 = SipAbi.ReadU64(tfAddr + 0x38UL)

        if ssn == 0x0018UL {
            let reqBytes = SipAbi.ReadU64(arg2)
            let alignedBytes = (reqBytes + 4095UL) & ElfPeGuestLoader.PageMask
            let addr = AllocGuestRwPages(alignedBytes)
            if addr == 0UL {
                SipAbi.WriteU64(tfAddr + 0x00UL, 0xC0000017UL)
                return 0UL
            }
            SipAbi.WriteU64(arg1, addr)
            SipAbi.WriteU64(arg2, alignedBytes)
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if ssn == 0x0031UL {
            SipAbi.WriteU64(arg0, ReadTsc())
            if arg1 != 0UL {
                SipAbi.WriteU64(arg1, 10000000UL)
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if ssn == 0x0008UL {
            if arg0 == 1UL && arg2 >= 16UL {
                DigestLo = SipAbi.ReadU64(arg1)
                DigestHi = SipAbi.ReadU64(arg1 + 8UL)
            }
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if ssn == 0x002CUL {
            GuestExitCode = arg1
            return 1UL
        }

        SipAbi.WriteU64(tfAddr + 0x00UL, 0xC0000002UL)
        return 0UL
    }

    /// Services Mode 3 adversarial raw-syscall containment and 1,000-bounce benchmark reflections.
    /// @param tfAddr Virtual base address of the active PicoTrapFrame.
    /// @param sysno Trapped guest RAX value.
    /// @returns Zero to resume guest execution, or 1 to terminate and unwind cleanly.
    public func HandleAdversarialSyscall(tfAddr uint64, sysno uint64) uint64 {
        let guestRsp = SipAbi.ReadU64(tfAddr + 0x80UL)
        if guestRsp >= 0x0000800000000000UL {
            if sysno == 0xBAD057ACUL && guestRsp == 0xDEADBEEFCAFE0000UL {
                AdvBadRspContained = 1UL
            }
            GuestExitCode = 0UL
            return 1UL
        }

        if sysno == 0xB00CUL {
            SipAbi.WriteU64(tfAddr + 0x00UL, 0UL)
            return 0UL
        }

        if sysno == 231UL {
            GuestExitCode = SipAbi.ReadU64(tfAddr + 0x30UL)
            return 1UL
        }

        if sysno == 0x1337UL {
            let entryRflags = SipAbi.ReadU64(tfAddr + 0xD0UL)
            if (entryRflags & 0x400UL) == 0UL {
                AdvCleanDfObserved = 1UL
            }
            AdvReflectedCount = AdvReflectedCount + 1UL
            SipAbi.WriteU64(tfAddr + 0x00UL, 0x5A5AUL)
            return 0UL
        }

        if sysno <= 14UL {
            AdvReflectedCount = AdvReflectedCount + 1UL
            SipAbi.WriteU64(tfAddr + 0x00UL, 0x5A5AUL)
            return 0UL
        }

        GuestExitCode = 0xDEADUL
        return 1UL
    }

    /// Allocates and maps page-aligned read-write guest memory via VmoCreate and VmoMap.
    /// @param byteLength Page-aligned byte size to allocate.
    /// @returns Mapped Ring-3 virtual base address, or 0 on failure.
    public func AllocGuestRwPages(byteLength uint64) uint64 {
        var vmo uint64 = 0UL
        if SipAbi.VmoCreate(byteLength, out vmo) != 0L {
            return 0UL
        }
        let target = AllocCursor
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, vmo, target, 0UL, byteLength, SipAbi.ProtReadWrite, out mapped) != 0L {
            return 0UL
        }
        AllocCursor = AllocCursor + byteLength + 4096UL
        return mapped
    }

    /// Records a failure sentinel in the coordination VMO and signals the supervisor endpoint.
    /// @param coordVaddr Mapped coordination VMO base address.
    /// @param doneEp Completion IPC channel endpoint handle.
    /// @param code Non-zero diagnostic error code.
    public func FinishWithError(coordVaddr uint64, doneEp uint64, code uint64) void {
        SipAbi.WriteU64(coordVaddr + 0x20UL, code)
        SipAbi.MemoryFence()
        if doneEp != 0UL {
            let _ = SipAbi.RingSignal(doneEp)
        }
    }
}
