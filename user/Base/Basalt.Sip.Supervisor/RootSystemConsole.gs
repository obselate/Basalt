package Basalt.Sip.Supervisor

import Basalt.Sip.Common

/// Zero-allocation Ring-3 root serial telemetry and kernel audit command client backed by the root control VMO.
public shared class RootSystemConsole {
    /// Byte offset of the 1024-byte ASCII serial log staging buffer inside the 4 KiB root control VMO.
    private const SerialBufOffset uint64 = 0x400UL

    /// Byte offset of the 32-byte temporary decimal digit scratch buffer inside the 4 KiB root control VMO.
    private const ScratchDigitsOffset uint64 = 0x800UL

    /// Maximum ASCII bytes written per Ring-0 serial command flush.
    private const MaxFlushBytes uint64 = 1024UL

    /// Root task service channel endpoint paired with the Ring-0 BSP service loop.
    private var _serviceEp uint64 = 0UL

    /// Virtual base address of the 4 KiB root control and telemetry VMO.
    private var _resultVaddr uint64 = 0UL

    /// Current byte cursor inside the serial staging buffer.
    private var _pos uint64 = 0UL

    /// Initializes the root system console with the kernel service endpoint and control VMO base address.
    /// @param serviceEp Root task service channel endpoint handle.
    /// @param resultVaddr Virtual base address of the 4 KiB root control VMO.
    public func Init(serviceEp uint64, resultVaddr uint64) void {
        _serviceEp = serviceEp
        _resultVaddr = resultVaddr
        _pos = 0UL
    }

    /// Requests a live Ring-0 KernelAudit.VerifyAll snapshot into control VMO slots 49 through 66.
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

    /// Reads one 64-bit word from the most recent Ring-0 audit snapshot (slot indices 49 through 66).
    /// @param slotIndex Control VMO 64-bit word index (49..66).
    /// @returns Value stored at the requested control VMO word index.
    public func ReadSnapshotSlot(slotIndex uint64) uint64 -> SipAbi.ReadU64(_resultVaddr + (slotIndex * 8UL))

    /// Requests Ring-0 to render the HiDPI Hardware Compatibility Summary card and scannable Version-4 QR code on GOP.
    /// @param compatFlags Bitmask of verified hardware probes.
    /// @param verifiedImages Count of verified staged Base OS PE32+ images.
    public func RenderHardwareCompatQrCard(compatFlags uint64, verifiedImages uint64) void {
        Flush()
        if _serviceEp == 0UL || _resultVaddr == 0UL {
            return
        }
        SipAbi.WriteU64(_resultVaddr + 0x170UL, verifiedImages)
        SipAbi.WriteU64(_resultVaddr + 0x178UL, compatFlags)
        SipAbi.MemoryFence()
        SipAbi.WriteU64(_resultVaddr + 0x180UL, 6UL)
        SipAbi.MemoryFence()
        while SipAbi.ReadU64(_resultVaddr + 0x180UL) != 0UL {
            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, _serviceEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            SipAbi.MemoryFence()
        }
    }

    /// Requests a clean or failure Ring-0 system halt (QEMU exit 33 on 0, exit 67 on non-zero) and never returns.
    /// @param failCode Zero for clean pass exit, or non-zero for failure exit.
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

    /// Flushes any buffered ASCII bytes to COM1 serial through Ring-0 system command 4.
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

    /// Emits a plain ASCII line followed by CRLF to COM1 serial.
    /// @param line ASCII text line to emit.
    public func WriteLine(line string) void {
        AppendLiteral(line)
        AppendByte(13U)
        AppendByte(10U)
        Flush()
    }

    /// Starts a structured @EVENT telemetry record.
    /// @param stage Logical check or boot stage identifier.
    /// @param gate Specific gate identifier within the stage.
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

    /// Appends a space-delimited decimal key=value field to the active @EVENT line.
    /// @param key Field name.
    /// @param val Unsigned 64-bit decimal value.
    public func FieldDec(key string, val uint64) void {
        AppendByte(32U)
        AppendLiteral(key)
        AppendByte(61U)
        AppendDec(val)
    }

    /// Appends a space-delimited 16-digit uppercase 0x-prefixed hexadecimal key=value field to the active @EVENT line.
    /// @param key Field name.
    /// @param val Unsigned 64-bit hexadecimal value.
    public func FieldHex(key string, val uint64) void {
        AppendByte(32U)
        AppendLiteral(key)
        AppendLiteral("=0x")
        AppendHex64(val)
    }

    /// Terminates and flushes the active @EVENT line with CRLF.
    public func EndEvent() void {
        AppendByte(13U)
        AppendByte(10U)
        Flush()
    }

    /// Emits a structured double-entry audit @EVENT record from the latest control VMO snapshot.
    /// @param stage Logical stage name.
    /// @param gate Gate name (for example audit or audit_baseline).
    public func EmitCurrentAuditEvent(stage string, gate string) void {
        let passed = SipAbi.ReadU64(_resultVaddr + 0x1C0UL) == 1UL
        BeginEvent(
            stage,
            gate,
            if passed {
                "pass"
            } else {
                "fail"
            }
        )
        FieldDec("total", ReadSnapshotSlot(49UL))
        FieldDec("free", ReadSnapshotSlot(50UL))
        FieldDec("popcount", ReadSnapshotSlot(57UL))
        FieldDec("ktables", ReadSnapshotSlot(58UL))
        FieldDec("cpu", ReadSnapshotSlot(59UL))
        FieldDec("tasks", ReadSnapshotSlot(60UL))
        FieldDec("threads", ReadSnapshotSlot(61UL))
        FieldDec("vmos", ReadSnapshotSlot(53UL))
        FieldDec("iommu", ReadSnapshotSlot(54UL))
        FieldDec("rwx", ReadSnapshotSlot(62UL))
        FieldDec("sup", ReadSnapshotSlot(63UL))
        FieldDec("handles", ReadSnapshotSlot(64UL))
        FieldDec("delta", ReadSnapshotSlot(55UL))
        EndEvent()
    }

    /// Appends one ASCII byte into the control VMO serial buffer, auto-flushing if full.
    /// @param ch ASCII byte value.
    private func AppendByte(ch uint8) void {
        if _pos >= MaxFlushBytes {
            Flush()
        }
        SipAbi.WriteU8(_resultVaddr + SerialBufOffset + _pos, ch)
        _pos = _pos + 1UL
    }

    /// Appends an ASCII literal string into the control VMO serial buffer without heap allocation.
    /// @param lit Literal string to write.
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
