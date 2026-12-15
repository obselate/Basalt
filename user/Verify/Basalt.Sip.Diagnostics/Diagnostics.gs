package Basalt.Sip.Diagnostics

import Basalt.Sip.Common
import System.Runtime.CompilerServices
import System.Runtime.InteropServices

/// Interface exercising dynamic interface dispatch resolution and polymorphic inline cache misses in Ring 3.
public interface IDispatchOperation {
    /// Evaluates an arithmetic operation over <paramref name="input"/>.
    /// @param input Unsigned 64-bit input operand.
    /// @returns Computed unsigned 64-bit result.
    func Evaluate(input uint64) uint64;
}

/// Base class verifying virtual method tables, inheritance, and runtime type checks in Ring-3 G# SIPs.
public open class TransformBase {
    /// Per-instance bias stored on the per-SIP managed heap.
    public var Bias uint64

    /// Initializes a new instance of <see cref="TransformBase"/>.
    /// @param bias Initial per-instance bias value.
    public init(bias uint64) {
        Bias = bias
    }

    /// Computes a base virtual transformation over <paramref name="value"/>.
    /// @param value Input value.
    /// @returns Transformed value.
    public open func Transform(value uint64) uint64 -> value + Bias
}

/// Derived class implementing <see cref="IDispatchOperation"/> and overriding <see cref="TransformBase.Transform"/>.
public class ScaledTransform : TransformBase, IDispatchOperation {
    /// Multiplicative factor applied by this implementation.
    public var Scale uint64

    /// Initializes a new instance of <see cref="ScaledTransform"/>.
    /// @param bias Per-instance bias value.
    /// @param scale Per-instance multiplier.
    public init(bias uint64, scale uint64) : base(bias) {
        Scale = scale
    }

    /// Overrides virtual transformation with a scaled computation.
    /// @param value Input value.
    /// @returns Scaled and biased value.
    public override func Transform(value uint64) uint64 -> (value * Scale) + Bias

    /// Returns a derived-only bonus value after smart-cast narrowing.
    /// @returns Bonus value computed from scale and bias.
    public func ScaledBonus() uint64 -> Scale + Bias + 100UL

    /// Implements <see cref="IDispatchOperation.Evaluate"/> via scaled addition.
    /// @param input Unsigned 64-bit input operand.
    /// @returns Computed result.
    public func Evaluate(input uint64) uint64 -> (input * Scale) + Bias
}

/// Secondary derived class providing a distinct vtable and interface target to force polymorphic cache misses.
public class MaskedTransform : TransformBase, IDispatchOperation {
    /// XOR mask applied by this implementation.
    public var Mask uint64

    /// Initializes a new instance of <see cref="MaskedTransform"/>.
    /// @param bias Per-instance bias value.
    /// @param mask Bitwise XOR mask.
    public init(bias uint64, mask uint64) : base(bias) {
        Mask = mask
    }

    /// Overrides virtual transformation with an XOR computation.
    /// @param value Input value.
    /// @returns Masked and biased value.
    public override func Transform(value uint64) uint64 -> (value ^ Mask) + Bias

    /// Implements <see cref="IDispatchOperation.Evaluate"/> via bitwise XOR and bias addition.
    /// @param input Unsigned 64-bit input operand.
    /// @returns Computed result.
    public func Evaluate(input uint64) uint64 -> (input ^ Mask) + Bias
}

/// Explicit-layout union verifying float32 IEEE-754 bit representation in Ring-3 G# SIPs.
@StructLayout(LayoutKind.Explicit)
public struct Float32Bits {
    /// Single-precision IEEE-754 floating-point view at offset 0.
    @FieldOffset(0)
    public var FloatVal float32

    /// Raw 32-bit unsigned integer bit pattern view at offset 0.
    @FieldOffset(0)
    public var RawBits uint32
}

/// Static initializer holder verifying .cctor execution via Basalt.ZeroCore ClassConstructorRunner.
public shared class StaticChecksumState {
    /// Precomputed static checksum initialized once by the type static constructor.
    public var Checksum uint64 = ComputeSeedChecksum()

    /// Computes the deterministic static seed checksum during static class construction.
    /// @returns Deterministic 64-bit checksum value.
    private func ComputeSeedChecksum() uint64 -> (0xBA5A17UL * 17UL) + 33UL
}

/// Ring-3 G# boot diagnostics SIP validating relocated execution, managed heap recycling, OOP dispatch, 24 MiB VMOs, PCI GPU discovery, and GOP framebuffer WC mapping.
public shared class DiagnosticsProgram {
    /// Minimum relocated RIP expected when launched at 0x0000_0002_4000_0000.
    public const RelocatedBaseMin uint64 = 0x0000000240000000UL

    /// Virtual mapping base for the result telemetry VMO received from the root supervisor.
    public const ResultVaddr uint64 = 0x0000008020000000UL

    /// Virtual mapping base for the read-only BasaltBootInfo VMO received from the root supervisor.
    public const BootInfoVaddr uint64 = 0x0000008020100000UL

    /// Virtual mapping base for the UEFI GOP write-combining framebuffer VMO.
    public const GopMapVaddr uint64 = 0x0000008021000000UL

    /// Virtual mapping base for the 24 MiB large-VMO allocation proof.
    public const LargeVmoVaddr uint64 = 0x0000008400000000UL

    /// Byte length of the large-VMO proof (24 MiB).
    public const LargeVmoBytes uint64 = 25165824UL

    /// Returns the current instruction pointer inside DIAG.EXE.
    /// @returns Current 64-bit RIP.
    @DllImport("sip_abi", EntryPoint: "DiagGetCurrentRip")
    @SuppressGCTransition
    public func GetCurrentRip() uint64;

    /// Entry point invoked by SipStart with the child-local bootstrap channel endpoint in slot 0.
    /// @param bootstrapEp Child-local bootstrap channel endpoint handle.
    /// @param unusedArg Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(bootstrapEp uint64, unusedArg uint64) void {
        let _ = unusedArg
        var resVmo uint64 = 0UL
        var bootInfoVmo uint64 = 0UL
        if !RecvHandleBlocking(bootstrapEp, out resVmo) || !RecvHandleBlocking(bootstrapEp, out bootInfoVmo) {
            return
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, resVmo, ResultVaddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(resVmo, 1UL)
            let _ = SipAbi.CapRevoke(bootInfoVmo, 1UL)
            let _ = SipAbi.RingSignal(bootstrapEp)
            return
        }

        var bootInfoMappedBytes uint64 = 16384UL
        if SipAbi.VmoMap(0UL, bootInfoVmo, BootInfoVaddr, 0UL, bootInfoMappedBytes, SipAbi.ProtRead, out mapped) != 0L {
            SipAbi.WriteU64(ResultVaddr + 0x00UL, 0xDEAD3A01UL)
            SipAbi.MemoryFence()
            let _ = SipAbi.VmoUnmap(0UL, resVmo, ResultVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(resVmo, 1UL)
            let _ = SipAbi.CapRevoke(bootInfoVmo, 1UL)
            let _ = SipAbi.RingSignal(bootstrapEp)
            return
        }
        let imgOff = uint64(SipAbi.ReadU32(BootInfoVaddr + 0x34UL))
        let imgCnt = uint64(SipAbi.ReadU32(BootInfoVaddr + 0x30UL))
        let rawBootBytes = imgOff + (imgCnt * 32UL)
        let fullBootBytes = if rawBootBytes > 16384UL {
            (rawBootBytes + 4095UL) & ~4095UL
        } else {
            16384UL
        }
        if fullBootBytes > bootInfoMappedBytes {
            let _ = SipAbi.VmoUnmap(0UL, bootInfoVmo, BootInfoVaddr, 0UL, bootInfoMappedBytes)
            if SipAbi.VmoMap(0UL, bootInfoVmo, BootInfoVaddr, 0UL, fullBootBytes, SipAbi.ProtRead, out mapped) != 0L {
                SipAbi.WriteU64(ResultVaddr + 0x00UL, 0xDEAD3A01UL)
                SipAbi.MemoryFence()
                let _ = SipAbi.VmoUnmap(0UL, resVmo, ResultVaddr, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(resVmo, 1UL)
                let _ = SipAbi.CapRevoke(bootInfoVmo, 1UL)
                let _ = SipAbi.RingSignal(bootstrapEp)
                return
            }
            bootInfoMappedBytes = fullBootBytes
        }

        let gopByteLen = SipAbi.ReadU64(BootInfoVaddr + 0x60UL)
        var gopVmo uint64 = 0UL
        if gopByteLen > 0UL {
            let _ = RecvHandleBlocking(bootstrapEp, out gopVmo)
        }

        let relocOk = GetCurrentRip() >= RelocatedBaseMin
        let cctorOk = StaticChecksumState.Checksum == ((0xBA5A17UL * 17UL) + 33UL)
        let oopOk = VerifyOopAndInterfaceDispatch()
        let arraysFloatOk = VerifyArraysAndFloats()
        let heapOk = VerifyHeapRecycling()
        let largeVmoOk = VerifyLargeVmo24MiB()
        let gpuOk = VerifyPciGpuDiscovery(BootInfoVaddr)
        let gopOk = VerifyGopFramebufferVmo(BootInfoVaddr, gopVmo)

        var status uint64 = 1UL
        if !relocOk {
            status = 0xDEAD3A10UL
        } else if !cctorOk {
            status = 0xDEAD3A11UL
        } else if !oopOk {
            status = 0xDEAD3A12UL
        } else if !arraysFloatOk {
            status = 0xDEAD3A13UL
        } else if !heapOk {
            status = 0xDEAD3A14UL
        } else if !largeVmoOk {
            status = 0xDEAD3A15UL
        } else if !gpuOk {
            status = 0xDEAD3A16UL
        } else if !gopOk {
            status = 0xDEAD3A17UL
        }

        SipAbi.WriteU64(
            ResultVaddr + 0x08UL,
            if gopOk {
                1UL
            } else {
                0UL
            }
        )
        SipAbi.WriteU64(
            ResultVaddr + 0x10UL,
            if gpuOk {
                1UL
            } else {
                0UL
            }
        )
        SipAbi.WriteU64(ResultVaddr + 0x18UL, SipAbi.HeapGetSegmentCount())
        SipAbi.WriteU64(ResultVaddr + 0x20UL, SipAbi.HeapGetLiveBytes())
        SipAbi.MemoryFence()
        SipAbi.WriteU64(ResultVaddr + 0x00UL, status)
        SipAbi.MemoryFence()

        if gopVmo != 0UL {
            let _ = SipAbi.CapRevoke(gopVmo, 1UL)
        }
        let _ = SipAbi.VmoUnmap(0UL, bootInfoVmo, BootInfoVaddr, 0UL, bootInfoMappedBytes)
        let _ = SipAbi.CapRevoke(bootInfoVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, resVmo, ResultVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(resVmo, 1UL)
        let _ = SipAbi.RingSignal(bootstrapEp)
    }

    /// Blocks until one transferred capability handle arrives on <paramref name="endpoint"/>.
    /// @param endpoint Channel endpoint handle to receive from.
    /// @param outHandle Receives the transferred capability handle.
    /// @returns True when a non-zero handle was dequeued cleanly.
    private func RecvHandleBlocking(endpoint uint64, out outHandle uint64) bool {
        outHandle = 0UL
        var st = SipAbi.HandleTransferRecv(endpoint, out outHandle)
        while st == -9L {
            var waitIdx uint64 = 0UL
            if SipAbi.WaitSetWait(0UL, endpoint, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx) != 0L {
                return false
            }
            st = SipAbi.HandleTransferRecv(endpoint, out outHandle)
        }
        return st == 0L && outHandle != 0UL
    }

    /// Dispatches <see cref="IDispatchOperation.Evaluate"/> through a non-inlined call site to test monomorphic cache hits and polymorphic misses.
    /// @param op Interface reference to invoke.
    /// @param x Operand passed to <see cref="IDispatchOperation.Evaluate"/>.
    /// @returns Result returned by the concrete implementation.
    @MethodImpl(MethodImplOptions.NoInlining)
    private func InvokeInterfaceOp(op IDispatchOperation, x uint64) uint64 -> op.Evaluate(x)

    /// Dispatches <see cref="TransformBase.Transform"/> through a non-inlined virtual call site.
    /// @param target Base class reference.
    /// @param x Operand passed to <see cref="TransformBase.Transform"/>.
    /// @returns Result returned by the concrete virtual override.
    @MethodImpl(MethodImplOptions.NoInlining)
    private func InvokeVirtualTransform(target TransformBase, x uint64) uint64 -> target.Transform(x)

    /// Evaluates a non-inlined runtime type test and smart-cast against <see cref="ScaledTransform"/>.
    /// @param target Candidate base class reference.
    /// @returns <see cref="ScaledTransform.ScaledBonus"/> when <paramref name="target"/> is a <see cref="ScaledTransform"/>, or 0 otherwise.
    @MethodImpl(MethodImplOptions.NoInlining)
    private func CheckIsAlpha(target TransformBase) uint64 {
        if target is ScaledTransform {
            return target.ScaledBonus()
        }
        return 0UL
    }

    /// Verifies class inheritance, virtual overrides, smart-cast type tests, and monomorphic plus polymorphic interface dispatch.
    /// @returns True when all OOP and interface dispatch checks pass.
    private func VerifyOopAndInterfaceDispatch() bool {
        let a = ScaledTransform(7UL, 3UL)
        let b = MaskedTransform(5UL, 0xFFUL)

        let vA = InvokeVirtualTransform(a, 10UL)
        let vB = InvokeVirtualTransform(b, 10UL)
        if vA != 37UL || vB != (0xF5UL + 5UL) {
            SipHeap.Release(a)
            SipHeap.Release(b)
            return false
        }

        let bonusA = CheckIsAlpha(a)
        let bonusB = CheckIsAlpha(b)
        if bonusA != 110UL || bonusB != 0UL {
            SipHeap.Release(a)
            SipHeap.Release(b)
            return false
        }

        let i1 = InvokeInterfaceOp(a, 12UL)
        let i2 = InvokeInterfaceOp(a, 20UL)
        let i3 = InvokeInterfaceOp(b, 0x0FUL)
        let i4 = InvokeInterfaceOp(a, 4UL)

        SipHeap.Release(a)
        SipHeap.Release(b)
        return i1 == 43UL && i2 == 67UL && i3 == (0xF0UL + 5UL) && i4 == 19UL
    }

    /// Verifies runtime value-type and reference-type arrays, Array.Length, float32/float64 arithmetic, and explicit-layout bit casts.
    /// @returns True when all array and floating-point checks pass.
    private func VerifyArraysAndFloats() bool {
        let nums = [32]uint64{}
        if nums.Length != 32 {
            SipHeap.Release(nums)
            return false
        }
        var sum uint64 = 0UL
        var i int32 = 0
        while i < nums.Length {
            nums[i] = uint64(i) * 3UL
            sum = sum + nums[i]
            i = i + 1
        }
        SipHeap.Release(nums)
        if sum != 1488UL {
            return false
        }

        let refs = [2]TransformBase{}
        let item0 = ScaledTransform(2UL, 4UL)
        let item1 = MaskedTransform(1UL, 0x0FUL)
        refs[0] = item0
        refs[1] = item1
        let refSum = refs[0].Transform(5UL) + refs[1].Transform(5UL)
        SipHeap.Release(item0)
        SipHeap.Release(item1)
        SipHeap.Release(refs)
        if refSum != (22UL + 11UL) {
            return false
        }

        var bits = Float32Bits{}
        bits.FloatVal = 1.5f
        if bits.RawBits != 0x3FC00000U {
            return false
        }

        let d0 float64 = 12.5
        let d1 float64 = 3.5
        let dSum = d0 + d1
        return dSum > 15.99 && dSum < 16.01
    }

    /// Allocates and recycles 4,096 class and array pairs via SipHeap.Release while requiring zero segment growth beyond segment 1.
    /// @returns True when 4,096 allocation-and-release cycles complete inside a single 256 KiB VMO segment.
    private func VerifyHeapRecycling() bool {
        var i uint64 = 0UL
        while i < 4096UL {
            let obj = ScaledTransform(i, 2UL)
            let buf = [16]uint64{}
            buf[0] = obj.Transform(10UL)
            buf[15] = i
            let check = buf[0] == (20UL + i) && buf[15] == i
            SipHeap.Release(buf)
            SipHeap.Release(obj)
            if !check {
                return false
            }
            i = i + 1UL
        }
        return SipAbi.HeapGetSegmentCount() == 1UL
    }

    /// Creates, maps, verifies at 0, 16 MiB, and 24 MiB - 8, unmaps, and closes a 24 MiB VMO via Calls 0, 1, and 3.
    /// @returns True when the 24 MiB VMO round-trip succeeds cleanly.
    private func VerifyLargeVmo24MiB() bool {
        var largeVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(LargeVmoBytes, out largeVmo) != 0L || largeVmo == 0UL {
            return false
        }
        if SipAbi.VmoMap(0UL, largeVmo, LargeVmoVaddr, 0UL, LargeVmoBytes, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(largeVmo, 1UL)
            return false
        }

        let off0 uint64 = 0UL
        let off16M uint64 = 16777216UL
        let offTail uint64 = LargeVmoBytes - 8UL
        SipAbi.WriteU64(LargeVmoVaddr + off0, 0xAA00000000000001UL)
        SipAbi.WriteU64(LargeVmoVaddr + off16M, 0xBB16000000000002UL)
        SipAbi.WriteU64(LargeVmoVaddr + offTail, 0xCC24000000000003UL)
        SipAbi.MemoryFence()

        let ok = SipAbi.ReadU64(LargeVmoVaddr + off0) == 0xAA00000000000001UL && SipAbi.ReadU64(
            LargeVmoVaddr + off16M
        ) == 0xBB16000000000002UL &&
            SipAbi.ReadU64(LargeVmoVaddr + offTail) == 0xCC24000000000003UL

        let unmapSt = SipAbi.VmoUnmap(0UL, largeVmo, LargeVmoVaddr, 0UL, LargeVmoBytes)
        let closeSt = SipAbi.CapRevoke(largeVmo, 1UL)
        return ok && unmapSt == 0L && closeSt == 0L
    }

    /// Scans the BasaltBootInfo PCIe device directory for at least one Class 0x03 display controller.
    /// @param bootInfoVaddr Mapped virtual base of BasaltBootInfo.
    /// @returns True when a PCI Class 0x03 GPU or display controller is published.
    private func VerifyPciGpuDiscovery(bootInfoVaddr uint64) bool {
        let devCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x28UL))
        let devTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x2CUL))
        var i uint64 = 0UL
        while i < devCount {
            let entry = bootInfoVaddr + devTableOff + (i * 128UL)
            let classRev = SipAbi.ReadU32(entry + 0x10UL)
            if (classRev >> 24) == 0x03U {
                let vendorId = SipAbi.ReadU16(entry + 0x0CUL)
                if vendorId != 0U {
                    return true
                }
            }
            i = i + 1UL
        }
        return false
    }

    /// Verifies the UEFI GOP write-combining physical MMIO VMO rejects execute mapping, maps RW, writes and reads back row 0 pixels, and unmaps cleanly.
    /// @param bootInfoVaddr Mapped virtual base of BasaltBootInfo.
    /// @param gopVmo Transferred GOP framebuffer VMO handle.
    /// @returns True when GOP geometry, execute-denial, WC mapping, and pixel readback all pass.
    private func VerifyGopFramebufferVmo(bootInfoVaddr uint64, gopVmo uint64) bool {
        let gopPhys = SipAbi.ReadU64(bootInfoVaddr + 0x58UL)
        let gopBytes = SipAbi.ReadU64(bootInfoVaddr + 0x60UL)
        let gopWidth = SipAbi.ReadU32(bootInfoVaddr + 0x68UL)
        let gopHeight = SipAbi.ReadU32(bootInfoVaddr + 0x6CUL)
        let gopStride = SipAbi.ReadU32(bootInfoVaddr + 0x70UL)
        if gopVmo == 0UL ||
            gopPhys == 0UL ||
            gopBytes < 4096UL ||
            gopWidth == 0U ||
            gopHeight == 0U ||
            gopStride < gopWidth {
            return false
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, gopVmo, GopMapVaddr, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) != -3L {
            return false
        }
        if SipAbi.VmoMap(0UL, gopVmo, GopMapVaddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            return false
        }

        let orig0 = SipAbi.ReadU32(GopMapVaddr + 0UL)
        let orig1 = SipAbi.ReadU32(GopMapVaddr + 4UL)
        SipAbi.WriteU32(GopMapVaddr + 0UL, 0x00112233U)
        SipAbi.WriteU32(GopMapVaddr + 4UL, 0x00445566U)
        SipAbi.MemoryFence()
        let readOk = SipAbi.ReadU32(GopMapVaddr + 0UL) == 0x00112233U && SipAbi.ReadU32(
            GopMapVaddr + 4UL
        ) == 0x00445566U
        SipAbi.WriteU32(GopMapVaddr + 0UL, orig0)
        SipAbi.WriteU32(GopMapVaddr + 4UL, orig1)
        SipAbi.MemoryFence()

        let unmapSt = SipAbi.VmoUnmap(0UL, gopVmo, GopMapVaddr, 0UL, 4096UL)
        return readOk && unmapSt == 0L
    }
}
