package Basalt.Sip.KernelChecks

import Basalt.Sip.Common

/// Zero-allocation Ring-3 telemetry formatter, kernel audit snapshot client, and halt controller for kernel verification checks.
public shared class KernelTelemetryClient {
    /// Byte offset of the 1024-byte ASCII serial staging buffer inside the 4 KB root control VMO.
    private const SerialBufOffset uint64 = 0x400UL

    /// Byte offset of the 32-byte base-10 digit scratch buffer inside the 4 KB root control VMO.
    private const ScratchDigitsOffset uint64 = 0x800UL

    /// Maximum ASCII bytes written per Ring-0 serial command flush.
    private const MaxFlushBytes uint64 = 1024UL

    /// Root task kernel service endpoint handle paired with the Ring-0 BSP service loop.
    private var _serviceEp uint64 = 0UL

    /// Virtual base address of the 4 KB root control and telemetry VMO.
    private var _resultVaddr uint64 = 0UL

    /// Current byte cursor inside the serial staging buffer.
    private var _pos uint64 = 0UL

    /// Baseline free frame count captured immediately before executing checks.
    public var BaselineFreeFrames uint64 = 0UL

    /// Baseline IOMMU frame count captured immediately before executing checks.
    public var BaselineIommuFrames uint64 = 0UL

    /// Baseline task frame count captured immediately before executing checks.
    public var BaselineTaskFrames uint64 = 0UL

    /// Baseline thread frame count captured immediately before executing checks.
    public var BaselineThreadFrames uint64 = 0UL

    /// Baseline VMO frame count captured immediately before executing checks.
    public var BaselineVmoFrames uint64 = 0UL

    /// Initializes the telemetry client with the root kernel service endpoint and control VMO virtual base.
    /// @param serviceEp Root task kernel service channel endpoint handle.
    /// @param resultVaddr Mapped 4 KB root control VMO virtual base address.
    public func Init(serviceEp uint64, resultVaddr uint64) void {
        _serviceEp = serviceEp
        _resultVaddr = resultVaddr
        _pos = 0UL
    }

    /// Requests a live Ring-0 KernelAudit.VerifyAll snapshot into control VMO slots 49 through 67.
    /// @returns True when the Ring-0 double-entry audit passed with zero violations and zero frame delta.
    public func RequestAudit() bool {
        if _serviceEp == 0UL || _resultVaddr == 0UL {
            return false
        }
        SipAbi.WriteU64(_resultVaddr + 0x178UL, 0UL)
        SipAbi.WriteU64(_resultVaddr + 0x180UL, 1UL)
        SipAbi.MemoryFence()
        while SipAbi.ReadU64(_resultVaddr + 0x180UL) != 0UL {
            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, _serviceEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            SipAbi.MemoryFence()
        }
        SipAbi.MemoryFence()
        return SipAbi.ReadU64(_resultVaddr + 0x1C0UL) == 1UL
    }

    /// Captures the clean baseline frame counts after root task startup and emits audit_baseline telemetry.
    /// @param stage Logical check stage name.
    /// @returns True when the baseline double-entry audit passed.
    public func CaptureBaseline(stage string) bool {
        let ok = RequestAudit()
        BaselineFreeFrames = ReadSlot(50UL)
        BaselineVmoFrames = ReadSlot(53UL)
        BaselineIommuFrames = ReadSlot(54UL)
        BaselineTaskFrames = ReadSlot(60UL)
        BaselineThreadFrames = ReadSlot(61UL)
        EmitCurrentAuditEvent(stage, "audit_baseline")
        return ok
    }

    /// Reads one 64-bit word from the latest Ring-0 audit snapshot (slot indices 49 through 67).
    /// @param slotIndex Control VMO 64-bit word index (49..67).
    /// @returns 64-bit value at <paramref name="slotIndex"/>.
    public func ReadSlot(slotIndex uint64) uint64 -> SipAbi.ReadU64(_resultVaddr + (slotIndex * 8UL))

    /// Reads the latest bounded same-core direct handoff counter from control VMO slot 67.
    /// @returns Total direct thread handoffs observed by Ring 0.
    public func ReadDirectHandoffs() uint64 -> ReadSlot(67UL)

    /// Reads the latest total timer preemption counter from control VMO slot 65 upper 32 bits.
    /// @returns Total hardware timer preemptions observed by Ring 0.
    public func ReadPreemptions() uint64 -> ReadSlot(65UL) >> 32

    /// Reads the latest total Local APIC timer interrupt count from control VMO slot 65 lower 32 bits.
    /// @returns Total Local APIC timer interrupts observed by Ring 0.
    public func ReadTimerIrqs() uint64 -> ReadSlot(65UL) & 0xFFFFFFFFUL

    /// Reads the latest completed IPI TLB shootdown acknowledgement count from control VMO slot 66 upper 32 bits.
    /// @returns Total remote IPI TLB shootdown acknowledgements.
    public func ReadIpiShootdownAcks() uint64 -> ReadSlot(66UL) >> 32

    /// Reads the latest IOMMU hardware DMA fault count from control VMO slot 66 lower 32 bits.
    /// @returns Total IOMMU hardware faults logged by Ring 0.
    public func ReadHardwareFaults() uint64 -> ReadSlot(66UL) & 0xFFFFFFFFUL

    /// Computes leaked frames relative to <paramref name="beforeFree"/> using the most recent audit snapshot.
    /// @param beforeFree Free frame count captured before a sub-check.
    /// @returns Zero when free frames returned to <paramref name="beforeFree"/>, or positive leak count.
    public func ComputeLeakedSince(beforeFree uint64) uint64 {
        let curFree = ReadSlot(50UL)
        if beforeFree >= curFree {
            return beforeFree - curFree
        }
        return curFree - beforeFree
    }

    /// Requests a live audit and computes leaked frames relative to <paramref name="beforeFree"/>.
    /// @param beforeFree Free frame count captured before a sub-check.
    /// @returns Zero when audit passed and free frames match <paramref name="beforeFree"/>.
    public func AuditLeakedSince(beforeFree uint64) uint64 {
        if !RequestAudit() {
            return 0xDEADUL
        }
        return ComputeLeakedSince(beforeFree)
    }

    /// Requests Ring-0 system halt (QEMU exit 33 on 0, exit 67 on non-zero) and never returns.
    /// @param failCode Zero for pass exit, or non-zero for failure exit.
    public func RequestHalt(failCode uint64) void {
        Flush()
        if _serviceEp == 0UL || _resultVaddr == 0UL {
            return
        }
        SipAbi.WriteU64(_resultVaddr + 0x178UL, failCode)
        SipAbi.WriteU64(_resultVaddr + 0x180UL, 3UL)
        SipAbi.MemoryFence()
        while true {
            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, _serviceEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        }
    }

    /// Flushes buffered ASCII telemetry bytes to COM1 serial via Ring-0 command 4.
    public func Flush() void {
        if _pos == 0UL || _serviceEp == 0UL || _resultVaddr == 0UL {
            _pos = 0UL
            return
        }
        SipAbi.WriteU64(_resultVaddr + 0x178UL, _pos)
        SipAbi.MemoryFence()
        SipAbi.WriteU64(_resultVaddr + 0x180UL, 4UL)
        SipAbi.MemoryFence()
        while SipAbi.ReadU64(_resultVaddr + 0x180UL) != 0UL {
            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, _serviceEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            SipAbi.MemoryFence()
        }
        _pos = 0UL
    }

    /// Emits a plain ASCII log line terminated by CRLF.
    /// @param line ASCII text line.
    public func WriteLine(line string) void {
        AppendLiteral(line)
        AppendByte(13U)
        AppendByte(10U)
        Flush()
    }

    /// Begins a structured @EVENT telemetry record.
    /// @param stage Logical check stage name.
    /// @param gate Specific gate identifier.
    /// @param status Gate status token (pass or fail).
    public func BeginEvent(stage string, gate string, status string) void {
        _pos = 0UL
        AppendLiteral("@EVENT stage=")
        AppendLiteral(stage)
        AppendLiteral(" gate=")
        AppendLiteral(gate)
        AppendLiteral(" status=")
        AppendLiteral(status)
    }

    /// Begins a structured @EVENT telemetry record with a load-tier suffix appended to <paramref name="gate"/> so per-tier records remain unique.
    /// @param stage Logical check stage name.
    /// @param gate Base metric gate identifier.
    /// @param tier Load tier selector (0=idle, 1=light, 2=heavy).
    /// @param status Gate status token (pass or fail).
    public func BeginTierEvent(stage string, gate string, tier uint64, status string) void {
        _pos = 0UL
        AppendLiteral("@EVENT stage=")
        AppendLiteral(stage)
        AppendLiteral(" gate=")
        AppendLiteral(gate)
        if tier == 0UL {
            AppendLiteral("_idle")
        } else if tier == 1UL {
            AppendLiteral("_light")
        } else {
            AppendLiteral("_heavy")
        }
        AppendLiteral(" status=")
        AppendLiteral(status)
    }

    /// Appends a decimal key=value field to the active @EVENT record.
    /// @param key Field name.
    /// @param val Unsigned 64-bit decimal value.
    public func FieldDec(key string, val uint64) void {
        AppendByte(32U)
        AppendLiteral(key)
        AppendByte(61U)
        AppendDec(val)
    }

    /// Appends a 16-digit 0x-prefixed hexadecimal key=value field to the active @EVENT record.
    /// @param key Field name.
    /// @param val Unsigned 64-bit hexadecimal value.
    public func FieldHex(key string, val uint64) void {
        AppendByte(32U)
        AppendLiteral(key)
        AppendLiteral("=0x")
        AppendHex64(val)
    }

    /// Terminates and flushes the active @EVENT record.
    public func EndEvent() void {
        AppendByte(13U)
        AppendByte(10U)
        Flush()
    }

    /// Emits a complete double-entry audit @EVENT record from the latest control VMO snapshot.
    /// @param stage Logical check stage name.
    /// @param gate Audit gate label (audit, audit_live, or audit_baseline).
    public func EmitCurrentAuditEvent(stage string, gate string) void {
        let passed = ReadSlot(56UL) == 1UL
        BeginEvent(
            stage,
            gate,
            if passed {
                "pass"
            } else {
                "fail"
            }
        )
        FieldDec("total", ReadSlot(49UL))
        FieldDec("free", ReadSlot(50UL))
        FieldDec("popcount", ReadSlot(57UL))
        FieldDec("ktables", ReadSlot(58UL))
        FieldDec("cpu", ReadSlot(59UL))
        FieldDec("tasks", ReadSlot(60UL))
        FieldDec("threads", ReadSlot(61UL))
        FieldDec("vmos", ReadSlot(53UL))
        FieldDec("iommu", ReadSlot(54UL))
        FieldDec("rwx", ReadSlot(62UL))
        FieldDec("sup", ReadSlot(63UL))
        FieldDec("handles", ReadSlot(64UL))
        FieldDec("delta", ReadSlot(55UL))
        EndEvent()
    }

    /// Emits failure diagnostics and halts QEMU with failure exit code 67.
    /// @param stage Logical check stage name.
    /// @param gate Failing gate name.
    /// @param code Diagnostic error code.
    public func FailAndHalt(stage string, gate string, code uint64) void {
        BeginEvent(stage, gate, "fail")
        FieldHex("err", code)
        EndEvent()
        RequestHalt(1UL)
    }

    /// Appends one ASCII byte to the serial buffer, auto-flushing if full.
    /// @param ch ASCII byte value.
    private func AppendByte(ch uint8) void {
        if _pos >= MaxFlushBytes {
            Flush()
        }
        SipAbi.WriteU8(_resultVaddr + SerialBufOffset + _pos, ch)
        _pos = _pos + 1UL
    }

    /// Appends an ASCII string literal without heap allocation.
    /// @param lit Literal string.
    private func AppendLiteral(lit string) void {
        var i int32 = 0
        let n = lit.Length
        while i < n {
            let v = uint32(lit[i])
            AppendByte(
                if v <= 0x7FU {
                    uint8(v)
                } else {
                    0x3FU
                }
            )
            i = i + 1
        }
    }

    /// Formats an unsigned 64-bit integer in base 10 into the serial staging buffer.
    /// @param val Value to format.
    private func AppendDec(val uint64) void {
        if val == 0UL {
            AppendByte(48U)
            return
        }
        var n = val
        var count uint64 = 0UL
        while n > 0UL && count < 24UL {
            let digit = uint8((n % 10UL) + 48UL)
            SipAbi.WriteU8(_resultVaddr + ScratchDigitsOffset + count, digit)
            n = n / 10UL
            count = count + 1UL
        }
        while count > 0UL {
            count = count - 1UL
            AppendByte(SipAbi.ReadU8(_resultVaddr + ScratchDigitsOffset + count))
        }
    }

    /// Formats an unsigned 64-bit integer as 16 uppercase hexadecimal digits.
    /// @param val Value to format.
    private func AppendHex64(val uint64) void {
        var shift int32 = 60
        while shift >= 0 {
            let nib = uint8((val >> shift) & 0xFUL)
            AppendByte(
                if nib < 10U {
                    nib + 48U
                } else {
                    nib + 55U
                }
            )
            shift = shift - 4
        }
    }
}
