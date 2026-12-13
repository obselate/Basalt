package Basalt.Sip.AbiClient

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Immutable Ring-3 G# compatibility client exercising all 15 frozen Ring-0 ABI syscalls, error codes, and register invariants.
public shared class AbiClientProgram {
    /// Virtual base address for the shared result VMO transferred by the root supervisor.
    public const ResultBase uint64 = 0x0000008001000000UL

    /// Virtual base address for the read-only BasaltBootInfo VMO transferred by the root supervisor.
    public const BootInfoBase uint64 = 0x0000008001100000UL

    /// Virtual base address for scratch VMO map, reprotect, and unmap verification.
    public const ScratchBase uint64 = 0x0000008001200000UL

    /// Virtual base address for the Call 11 PicoTrapFrame verification page.
    public const TrapFrameBase uint64 = 0x0000008001300000UL

    /// Virtual base address for Call 13 BAR0 MMIO mapping verification.
    public const Bar0Base uint64 = 0x0000008002200000UL

    /// Non-identity 20 GiB IOVA used for Call 12 DMA bind and selective DmaNone unbind verification.
    public const TestIova uint64 = 0x0000000500000000UL

    /// Returns the Ring-3 executable address of AbiClientPicoTrapStub for Call 11 registration.
    /// @returns User-executable instruction pointer of AbiClientPicoTrapStub.
    @DllImport("sip_abi", EntryPoint: "AbiClientGetPicoTrapStubAddr")
    public func GetPicoTrapStubAddr() uint64;

    /// Executes a raw syscall reflected via Call 11 PicoTrapRegister and returns the XORed marker.
    /// @param marker 64-bit test marker loaded into RAX before executing raw syscall.
    /// @returns Reflected response value returned from AbiClientPicoTrapStub.
    @DllImport("sip_abi", EntryPoint: "AbiClientRunPicoBounce")
    public func RunPicoBounce(marker uint64) uint64;

    /// Returns the executable address of AbiClientWorkerStub for Call 7 ThreadSpawn verification.
    /// @returns User-executable instruction pointer of AbiClientWorkerStub.
    @DllImport("sip_abi", EntryPoint: "AbiClientGetWorkerStubAddr")
    public func GetWorkerStubAddr() uint64;

    /// Invokes a Ring-0 syscall checking preserved GPRs and zeroed R9/R10 on return.
    /// @param callId Syscall identifier.
    /// @param arg0 First argument in RDI.
    /// @param arg1 Second argument in RSI.
    /// @param arg2 Third argument in RDX.
    /// @param out0 Receives primary output value in RDX.
    /// @param leakMask Receives zero when all preserved GPRs and zeroed R9/R10 invariants hold.
    /// @returns Signed 64-bit KernelStatus code returned in RAX.
    @DllImport("sip_abi", EntryPoint: "AbiClientCheckSyscallRegs")
    public func CheckSyscallRegs(
        callId uint64,
        arg0 uint64,
        arg1 uint64,
        arg2 uint64,
        out out0 uint64,
        out leakMask uint64
    ) int64;

    /// Entry point invoked by SipStart with the child bootstrap channel handle in <paramref name="bootEp"/>.
    /// @param bootEp Packed bootstrap channel endpoint handle installed at slot 0 by Call 10 TaskCreate.
    /// @param reserved Unused secondary argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(bootEp uint64, reserved uint64) void {
        let _ = reserved
        var resVmo uint64 = 0UL
        var bootInfoVmo uint64 = 0UL
        var devCap uint64 = 0UL
        if !RecvHandleBlocking(bootEp, out resVmo) ||
            !RecvHandleBlocking(bootEp, out bootInfoVmo) ||
            !RecvHandleBlocking(bootEp, out devCap) {
            let _ = SipAbi.RingSignal(bootEp)
            return
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, resVmo, ResultBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.RingSignal(bootEp)
            return
        }

        var layoutOk uint64 = 0UL
        if SipAbi.VmoMap(0UL, bootInfoVmo, BootInfoBase, 0UL, 8192UL, SipAbi.ProtRead, out mapped) == 0L {
            let magic = SipAbi.ReadU64(BootInfoBase + 0x00UL)
            let abiVer = SipAbi.ReadU32(BootInfoBase + 0x08UL)
            let hdrBytes = SipAbi.ReadU32(BootInfoBase + 0x0CUL)
            let tscHz = SipAbi.ReadU64(BootInfoBase + 0x10UL)
            let cpus = SipAbi.ReadU32(BootInfoBase + 0x18UL)
            if magic == SipAbi.BootInfoMagic && abiVer == 1U && hdrBytes == 128U && tscHz > 0UL && cpus >= 1U {
                layoutOk = 1UL
            }
            let _ = SipAbi.VmoUnmap(0UL, bootInfoVmo, BootInfoBase, 0UL, 8192UL)
        }
        let _ = SipAbi.CapRevoke(bootInfoVmo, 1UL)

        var callsMask uint64 = 0UL
        var statusChecks uint64 = 0UL
        var regLeaks uint64 = 0UL
        var o0 uint64 = 0UL
        var o1 uint64 = 0UL
        var leak uint64 = 0UL

        if CheckSyscallRegs(0UL, 0UL, 0UL, 0UL, out o0, out leak) == -1L && o0 == 0UL {
            statusChecks = statusChecks + 1UL
        }
        if leak != 0UL {
            regLeaks = regLeaks + 1UL
        }
        if CheckSyscallRegs(99UL, 0x1234UL, 0x5678UL, 0UL, out o0, out leak) == -1L && o0 == 0UL {
            statusChecks = statusChecks + 1UL
        }
        if leak != 0UL {
            regLeaks = regLeaks + 1UL
        }

        var vmo uint64 = 0UL
        if CheckSyscallRegs(0UL, 8192UL, 0UL, 0UL, out vmo, out leak) == 0L && vmo != 0UL {
            callsMask = callsMask | (1UL << 0)
        }
        if leak != 0UL {
            regLeaks = regLeaks + 1UL
        }

        if SipAbi.VmoMap(0UL, vmo, ScratchBase, 0UL, 8192UL, SipAbi.ProtReadWrite, out mapped) == 0L &&
            SipAbi.VmoProtect(0UL, vmo, ScratchBase, 0UL, 8192UL, SipAbi.ProtRead) == 0L && SipAbi.VmoUnmap(
            0UL,
            vmo,
            ScratchBase,
            0UL,
            4096UL
        ) == 0L &&
            SipAbi.VmoUnmap(0UL, vmo, ScratchBase + 4096UL, 4096UL, 4096UL) == 0L {
            callsMask = callsMask | (1UL << 1)
        }
        if SipAbi.Syscall6(1UL, 0UL, vmo, ScratchBase, 0UL, 4096UL, 7UL, out o0, out o1) == -4L &&
            o0 == 0UL &&
            o1 == 0UL {
            statusChecks = statusChecks + 1UL
        }

        var derivedVmo uint64 = 0UL
        if SipAbi.CapGrant(vmo, SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer, out derivedVmo) == 0L &&
            derivedVmo != 0UL {
            callsMask = callsMask | (1UL << 2)
        }
        if SipAbi.Syscall6(2UL, derivedVmo, SipAbi.RightsWrite, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == -3L &&
            o0 == 0UL {
            statusChecks = statusChecks + 1UL
        }

        var ringVmo uint64 = 0UL
        var epA uint64 = 0UL
        var epB uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out ringVmo) == 0L && SipAbi.ChannelCreate(ringVmo, 16UL, out epA, out epB) == 0L {
            callsMask = callsMask | (1UL << 4)
        }
        if SipAbi.Syscall6(4UL, ringVmo, 3UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == -1L && o0 == 0UL && o1 == 0UL {
            statusChecks = statusChecks + 1UL
        }

        if SipAbi.RingSignal(epA) == 0L {
            callsMask = callsMask | (1UL << 5)
        }
        if SipAbi.Syscall6(5UL, vmo, 0UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == -2L {
            statusChecks = statusChecks + 1UL
        }

        var slotTok uint64 = 0UL
        var recvdVmo uint64 = 0UL
        if SipAbi.HandleTransferSend(epA, derivedVmo, out slotTok) == 0L && SipAbi.HandleTransferRecv(
            epB,
            out recvdVmo
        ) == 0L &&
            recvdVmo != 0UL {
            callsMask = callsMask | (1UL << 6)
        }
        if SipAbi.Syscall6(6UL, epB, 0UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == -9L && o0 == 0UL {
            statusChecks = statusChecks + 1UL
        }

        if SipAbi.CapRevoke(vmo, 0UL) == 0L && SipAbi.CapRevoke(vmo, 1UL) == 0L {
            callsMask = callsMask | (1UL << 3)
        }
        if SipAbi.CapRevoke(recvdVmo, 1UL) == -2L {
            statusChecks = statusChecks + 1UL
        }

        if CheckSyscallRegs(8UL, 0UL, 0UL, 0UL, out o0, out leak) == 0L {
            callsMask = callsMask | (1UL << 8)
        }
        if leak != 0UL {
            regLeaks = regLeaks + 1UL
        }

        var wIdx uint64 = 0UL
        let drainPoll = SipAbi.WaitSetWait(0UL, epB, 1UL, SipAbi.WaitAny, 0UL, out wIdx)
        if drainPoll == 0L || drainPoll == -9L {
            var workerTh uint64 = 0UL
            if SipAbi.ThreadSpawn(0UL, GetWorkerStubAddr(), 0UL, epA, out workerTh) == 0L && workerTh != 0UL {
                callsMask = callsMask | (1UL << 7)
                if SipAbi.WaitSetWait(0UL, epB, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx) == 0L &&
                    SipAbi.WaitSetWait(0UL, workerTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx) == 0L {
                    callsMask = callsMask | (1UL << 9)
                }
                let _ = SipAbi.CapRevoke(workerTh, 0UL)
            }
        }
        if SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, 1000UL, out wIdx) == -9L {
            statusChecks = statusChecks + 1UL
        }

        var childRing uint64 = 0UL
        var cSupEp uint64 = 0UL
        var cChildEp uint64 = 0UL
        var childTask uint64 = 0UL
        var childLocalEp uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out childRing) == 0L && SipAbi.ChannelCreate(
            childRing,
            16UL,
            out cSupEp,
            out cChildEp
        ) == 0L &&
            SipAbi
            .TaskCreateWithBootstrap(
            SipAbi.TaskFlagBootstrapChannel | SipAbi.TaskFlagFaultTag,
            0UL,
            cChildEp,
            0xAB1C0001UL,
            out childTask,
            out childLocalEp
        ) == 0L &&
            childTask != 0UL &&
            childLocalEp != 0UL {
            callsMask = callsMask | (1UL << 10)
            let _ = SipAbi.CapRevoke(childTask, 0UL)
            let _ = SipAbi.CapRevoke(cSupEp, 0UL)
            let _ = SipAbi.CapRevoke(childRing, 1UL)
        }

        var trapVmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out trapVmo) == 0L && SipAbi.VmoMap(
            0UL,
            trapVmo,
            TrapFrameBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) == 0L &&
            SipAbi.PicoTrapRegister(GetPicoTrapStubAddr(), TrapFrameBase) == 0L {
            let marker uint64 = 0xBA5A1701UL
            if RunPicoBounce(marker) == (marker ^ 0x1122334455667788UL) {
                callsMask = callsMask | (1UL << 11)
            }
            let _ = SipAbi.VmoUnmap(0UL, trapVmo, TrapFrameBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(trapVmo, 1UL)
        }

        var dmaVmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out dmaVmo) == 0L && SipAbi.IommuBindVmo(
            devCap,
            dmaVmo,
            TestIova,
            SipAbi.DmaReadWrite
        ) == 0L &&
            SipAbi.IommuUnbindVmo(devCap, dmaVmo, TestIova) == 0L && SipAbi.IommuBindVmo(
            devCap,
            dmaVmo,
            TestIova,
            SipAbi.DmaRead
        ) == 0L &&
            SipAbi.IommuUnbindVmo(devCap, dmaVmo, TestIova) == 0L {
            callsMask = callsMask | (1UL << 12)
        }
        if SipAbi.IommuBindVmo(devCap, dmaVmo, 0UL, SipAbi.DmaRead) == -1L {
            statusChecks = statusChecks + 1UL
        }
        if dmaVmo != 0UL {
            let _ = SipAbi.CapRevoke(dmaVmo, 1UL)
        }

        var barVirt uint64 = 0UL
        if SipAbi.MmioMapBar(devCap, 0UL, Bar0Base, out barVirt) == 0L && barVirt == Bar0Base {
            callsMask = callsMask | (1UL << 13)
        }
        if SipAbi.Syscall6(13UL, devCap, 9UL, Bar0Base + 0x100000UL, 0UL, 0UL, 0UL, out o0, out o1) == -1L &&
            o0 == 0UL {
            statusChecks = statusChecks + 1UL
        }

        var irqHandle uint64 = 0UL
        if SipAbi.IrqBindEvent(devCap, 0UL, out irqHandle) == 0L && irqHandle != 0UL {
            callsMask = callsMask | (1UL << 14)
            let _ = SipAbi.CapRevoke(irqHandle, 0UL)
        }
        if SipAbi.Syscall6(14UL, devCap, 999UL, 0UL, 0UL, 0UL, 0UL, out o0, out o1) == -1L && o0 == 0UL {
            statusChecks = statusChecks + 1UL
        }

        let _ = SipAbi.CapRevoke(epA, 0UL)
        let _ = SipAbi.CapRevoke(epB, 0UL)
        let _ = SipAbi.CapRevoke(ringVmo, 1UL)

        var callsCount uint64 = 0UL
        var bit uint64 = 0UL
        while bit < 15UL {
            if ((callsMask >> int32(bit)) & 1UL) != 0UL {
                callsCount = callsCount + 1UL
            }
            bit = bit + 1UL
        }

        let overallOk = if callsCount == 15UL && statusChecks >= 12UL && layoutOk == 1UL && regLeaks == 0UL {
            1UL
        } else {
            0xDEADAB10UL | (callsCount << 8) | statusChecks
        }
        SipAbi.WriteU64(ResultBase + 0x08UL, callsCount)
        SipAbi.WriteU64(ResultBase + 0x10UL, statusChecks)
        SipAbi.WriteU64(ResultBase + 0x18UL, layoutOk)
        SipAbi.WriteU64(ResultBase + 0x20UL, regLeaks)
        SipAbi.MemoryFence()
        SipAbi.WriteU64(ResultBase + 0x00UL, overallOk)
        SipAbi.MemoryFence()

        let _ = SipAbi.VmoUnmap(0UL, resVmo, ResultBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(resVmo, 1UL)
        let _ = SipAbi.RingSignal(bootEp)
    }

    /// Blocks on <paramref name="ep"/> until one capability handle is dequeued via Call 6 HandleTransferRecv.
    /// @param ep Receiver channel endpoint handle.
    /// @param outHandle Receives the dequeued packed 64-bit capability handle.
    /// @returns True when a non-zero capability handle was received.
    private func RecvHandleBlocking(ep uint64, out outHandle uint64) bool {
        outHandle = 0UL
        var st = SipAbi.HandleTransferRecv(ep, out outHandle)
        while st == -9L {
            var waitIdx uint64 = 0UL
            if SipAbi.WaitSetWait(0UL, ep, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx) != 0L {
                return false
            }
            st = SipAbi.HandleTransferRecv(ep, out outHandle)
        }
        return st == 0L && outHandle != 0UL
    }
}
