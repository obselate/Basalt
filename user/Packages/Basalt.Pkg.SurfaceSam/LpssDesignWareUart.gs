package Basalt.Pkg.SurfaceSam

import Basalt.Sip.Common

/// Drives an Intel LPSS Synopsys DesignWare APB 16550A 32-bit MMIO UART at 4,000,000 baud with 64-byte FIFOs and hardware RTS/CTS auto-flow-control, with an in-memory simulated ring fallback for deterministic testing.
public shared class LpssDesignWareUart {
    /// Virtual base address for mapping PCIe BAR0 of the leased Intel LPSS UART controller.
    private const UartMmioBase uint64 = 0x0000008003300000UL

    /// PCI Vendor ID for Intel Corporation.
    private const IntelVendorId uint32 = 0x8086U

    /// PCI Base Class 0x07 (Communication Controller) passed to DirOpAcquirePciDevice.
    private const PciClassCommsBase uint64 = 0x070000UL

    /// DesignWare UART RBR/THR/DLL register offset (32-bit aligned).
    private const RegData uint64 = 0x00UL

    /// DesignWare UART IER/DLM register offset (32-bit aligned).
    private const RegIer uint64 = 0x04UL

    /// DesignWare UART IIR/FCR register offset (32-bit aligned).
    private const RegIirFcr uint64 = 0x08UL

    /// DesignWare UART LCR register offset (32-bit aligned).
    private const RegLcr uint64 = 0x0CUL

    /// DesignWare UART MCR register offset (32-bit aligned).
    private const RegMcr uint64 = 0x10UL

    /// DesignWare UART LSR register offset (32-bit aligned).
    private const RegLsr uint64 = 0x14UL

    /// DesignWare UART USR (UART Status Register) offset.
    private const RegUsr uint64 = 0x7CUL

    /// DesignWare UART DLF (Divisor Latch Fraction) register offset.
    private const RegDlf uint64 = 0xC0UL

    /// Intel LPSS private fractional clock parameter register offset.
    private const RegLpssPrvClock uint64 = 0x200UL

    /// Intel LPSS private reset control register offset.
    private const RegLpssResets uint64 = 0x204UL

    /// Intel LPSS private capabilities register offset.
    private const RegLpssCaps uint64 = 0x2FCUL

    /// Capacity in bytes of the simulated RX ring buffer.
    private const SimRxCap int32 = 4096

    /// Capacity in bytes of the simulated TX capture buffer.
    private const SimTxCap int32 = 256

    /// True when a physical Intel LPSS UART controller was leased and mapped.
    public var HardwareActive bool = false

    /// Packed `(deviceId << 16) | vendorId` of the leased Intel LPSS UART controller, or 0.
    public var LeasedVidDid uint32 = 0U

    /// Raw Intel LPSS capabilities register value read at BAR0 offset `0x2FC`, or 0.
    public var LpssCaps uint32 = 0U

    /// Packed `(deviceId << 16) | vendorId` of the first matched LPSS UART even if BAR0 sizing or mapping failed.
    public var FirstMatchedVidDid uint32 = 0U

    /// RPC status code returned by the primary `DirOpAcquirePciDevice` probe.
    public var LastAcquireStatus int32 = 0

    /// BAR0 byte length returned by `DirOpAcquirePciDevice` for the matched LPSS UART, or 0.
    public var LastBar0Bytes uint64 = 0UL

    /// Signed kernel status code returned by `SipAbi.MmioMapBar` for the matched LPSS UART, or 0.
    public var LastMapStatus int64 = 0L

    /// Leased PCIe DeviceCap handle for the Intel LPSS UART controller, or 0.
    private var _devCap uint64 = 0UL

    /// Mapped virtual base address of BAR0 when <see cref="HardwareActive"/> is true.
    private var _mmioBase uint64 = 0UL

    /// Simulated RX ring storage used when physical LPSS hardware is absent or during self-tests.
    private var _simRxBuf[]uint8 = [4096]uint8{}

    /// Read head index into <see cref="_simRxBuf"/>.
    private var _simRxHead int32 = 0

    /// Write tail index into <see cref="_simRxBuf"/>.
    private var _simRxTail int32 = 0

    /// Simulated TX capture buffer recording outbound wire frames when <see cref="_captureTx"/> is armed.
    private var _simTxCapture[]uint8 = [256]uint8{}

    /// Valid byte count currently stored in <see cref="_simTxCapture"/>.
    private var _simTxLen int32 = 0

    /// True when outbound TX bytes should be appended to <see cref="_simTxCapture"/>.
    private var _captureTx bool = false

    /// True while simulated loopback mode temporarily overrides hardware I/O for in-memory self-tests.
    private var _forceSimMode bool = false

    /// Resets UART software state and simulated ring buffers.
    public func ResetState() void {
        HardwareActive = false
        LeasedVidDid = 0U
        LpssCaps = 0U
        FirstMatchedVidDid = 0U
        LastAcquireStatus = 0
        LastBar0Bytes = 0UL
        LastMapStatus = 0L
        _devCap = 0UL
        _mmioBase = 0UL
        _simRxHead = 0
        _simRxTail = 0
        _simTxLen = 0
        _captureTx = false
        _forceSimMode = false
    }

    /// Probes Supervisor for a known Intel LPSS UART0 PCIe controller and initializes it at 4,000,000 baud 8N1 with hardware RTS/CTS auto-flow-control.
    /// @param dirEp Filtered SUP.DIR channel endpoint handle.
    /// @param dirRingBase Mapped 4 KB filtered SUP.DIR session ring base address.
    /// @param reqId Monotonic RPC request ID counter incremented per probe.
    /// @param tscHz Platform calibrated hardware timer frequency in Hz.
    /// @returns True when an Intel LPSS UART controller was leased, mapped, and initialized.
    public func TryAcquireAndInitialize(dirEp uint64, dirRingBase uint64, ref reqId uint64, tscHz uint64) bool {
        let _ = tscHz
        if TryProbeDeviceId(dirEp, dirRingBase, ref reqId, 0x51A8U, false) {
            return true
        }
        if TryProbeDeviceId(dirEp, dirRingBase, ref reqId, 0xA0A8U, false) {
            return true
        }
        if TryProbeDeviceId(dirEp, dirRingBase, ref reqId, 0x7E25U, false) {
            return true
        }
        if TryProbeDeviceId(dirEp, dirRingBase, ref reqId, 0x54A8U, false) {
            return true
        }
        if TryProbeDeviceId(dirEp, dirRingBase, ref reqId, 0x43A8U, false) {
            return true
        }
        if TryProbeDeviceId(dirEp, dirRingBase, ref reqId, 0xA825U, false) {
            return true
        }
        if TryProbeDeviceId(dirEp, dirRingBase, ref reqId, 0x7725U, false) {
            return true
        }
        if TryProbeDeviceId(dirEp, dirRingBase, ref reqId, 0x7AA8U, false) {
            return true
        }
        if TryProbeDeviceId(dirEp, dirRingBase, ref reqId, 0x7A28U, false) {
            return true
        }
        if TryProbeDeviceId(dirEp, dirRingBase, ref reqId, 0x34A8U, true) {
            return true
        }
        if TryProbeDeviceId(dirEp, dirRingBase, ref reqId, 0x9DA8U, true) {
            return true
        }
        if TryProbeDeviceId(dirEp, dirRingBase, ref reqId, 0x9D27U, true) {
            return true
        }
        if TryProbeDeviceId(dirEp, dirRingBase, ref reqId, 0x02A8U, true) {
            return true
        }
        if TryProbeDeviceId(dirEp, dirRingBase, ref reqId, 0x06A8U, true) {
            return true
        }
        return false
    }

    /// Releases any leased Intel LPSS PCIe DeviceCap handle cleanly on service shutdown.
    public func Shutdown() void {
        if _devCap != 0UL {
            let _ = SipAbi.CapRevoke(_devCap, 0UL)
            _devCap = 0UL
        }
        HardwareActive = false
        _mmioBase = 0UL
        LeasedVidDid = 0U
        LpssCaps = 0U
        FirstMatchedVidDid = 0U
        LastAcquireStatus = 0
        LastBar0Bytes = 0UL
        LastMapStatus = 0L
    }

    /// Enables or disables forced in-memory simulation mode for startup self-tests.
    /// @param enabled True to route UART reads and writes strictly through simulated buffers.
    public func SetForceSimMode(enabled bool) void {
        _forceSimMode = enabled
    }

    /// Clears and arms or disarms outbound TX wire byte capture.
    /// @param enabled True to record outbound bytes into the capture buffer.
    public func ArmTxCapture(enabled bool) void {
        _simTxLen = 0
        _captureTx = enabled
    }

    /// Returns the number of captured outbound TX bytes since the last <see cref="ArmTxCapture"/> call.
    /// @returns Captured byte length (0..256).
    public func GetCapturedTxLen() int32 -> _simTxLen

    /// Reads one captured outbound TX byte at <paramref name="index"/>.
    /// @param index Zero-based byte offset inside the capture buffer.
    /// @returns Captured byte value, or 0 when out of bounds.
    public func GetCapturedTxByte(index int32) uint8 {
        if index < 0 || index >= _simTxLen {
            return 0U
        }
        return _simTxCapture[index]
    }

    /// Clears all unread bytes in the simulated RX ring buffer.
    public func ClearSimulatedRx() void {
        _simRxHead = 0
        _simRxTail = 0
    }

    /// Enqueues <paramref name="len"/> bytes from <paramref name="src"/> starting at <paramref name="off"/> into the simulated RX ring.
    /// @param src Source byte array.
    /// @param off Starting byte offset in <paramref name="src"/>.
    /// @param len Number of bytes to enqueue.
    /// @returns Number of bytes accepted into the simulated RX ring.
    public func PushSimulatedRx(src[]uint8, off int32, len int32) int32 {
        var pushed int32 = 0
        var i int32 = 0
        while i < len {
            let nextTail = (_simRxTail + 1) & (SimRxCap - 1)
            if nextTail == _simRxHead {
                break
            }
            _simRxBuf[_simRxTail] = src[off + i]
            _simRxTail = nextTail
            pushed = pushed + 1
            i = i + 1
        }
        return pushed
    }

    /// Reads up to <paramref name="maxLen"/> immediately available bytes from hardware RBR or the simulated RX ring without blocking.
    /// @param dst Destination byte array.
    /// @param maxLen Maximum bytes to store in <paramref name="dst"/>.
    /// @returns Number of bytes read (0 when none available).
    public func ReadAvailable(dst[]uint8, maxLen int32) int32 {
        var count int32 = 0
        if HardwareActive && !_forceSimMode {
            while count < maxLen {
                let lsr = SipAbi.ReadU32(_mmioBase + RegLsr)
                if lsr == 0xFFFFFFFFU || (lsr & 1U) == 0U {
                    break
                }
                dst[count] = uint8(SipAbi.ReadU32(_mmioBase + RegData) & 0xFFU)
                count = count + 1
            }
            return count
        }
        while count < maxLen && _simRxHead != _simRxTail {
            dst[count] = _simRxBuf[_simRxHead]
            _simRxHead = (_simRxHead + 1) & (SimRxCap - 1)
            count = count + 1
        }
        return count
    }

    /// Transmits <paramref name="len"/> bytes from <paramref name="src"/> starting at <paramref name="off"/> to the UART TX FIFO and optional capture buffer.
    /// @param src Source byte array.
    /// @param off Starting byte offset in <paramref name="src"/>.
    /// @param len Byte length to transmit.
    /// @param tscHz Platform calibrated hardware timer frequency in Hz.
    /// @returns True when all bytes were written within the bounded timeout.
    public func WriteBytes(src[]uint8, off int32, len int32, tscHz uint64) bool {
        if len <= 0 {
            return true
        }
        if _captureTx {
            var c int32 = 0
            while c < len && _simTxLen < SimTxCap {
                _simTxCapture[_simTxLen] = src[off + c]
                _simTxLen = _simTxLen + 1
                c = c + 1
            }
        }
        if !HardwareActive || _forceSimMode {
            return true
        }
        let maxTicks = if tscHz >= 1000UL {
            (tscHz * 50UL) / 1000UL
        } else {
            100000000UL
        }
        let startTsc = SipAbi.ReadTsc()
        var i int32 = 0
        while i < len {
            var ready = false
            while true {
                let usr = SipAbi.ReadU32(_mmioBase + RegUsr)
                let lsr = SipAbi.ReadU32(_mmioBase + RegLsr)
                if usr == 0xFFFFFFFFU && lsr == 0xFFFFFFFFU {
                    return false
                }
                if (usr & 2U) != 0U || (lsr & 0x20U) != 0U {
                    ready = true
                    break
                }
                if (SipAbi.ReadTsc() - startTsc) >= maxTicks {
                    break
                }
                SipAbi.SpinPause()
            }
            if !ready {
                return false
            }
            SipAbi.WriteU32(_mmioBase + RegData, uint32(src[off + i]))
            i = i + 1
        }
        SipAbi.MemoryFence()
        return true
    }

    /// Probes one specific Intel LPSS UART0 PCI Device ID via DirOpAcquirePciDevice and initializes BAR0 if matched.
    /// @param dirEp Filtered SUP.DIR channel endpoint handle.
    /// @param dirRingBase Mapped 4 KB SUP.DIR session ring base address.
    /// @param reqId Monotonic RPC request ID counter.
    /// @param deviceId Intel PCI Device ID to match under Vendor 0x8086.
    /// @param is120Mhz True for 120 MHz spt_uart_info controllers, false for 100 MHz bxt_uart_info controllers.
    /// @returns True when matched, mapped, and initialized.
    private func TryProbeDeviceId(
        dirEp uint64,
        dirRingBase uint64,
        ref reqId uint64,
        deviceId uint32,
        is120Mhz bool
    ) bool {
        let vidDid = (uint64(deviceId) << 16) | uint64(IntelVendorId)
        let curReq = reqId
        reqId = reqId + 1UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            dirEp,
            dirRingBase,
            SipServiceProtocol.DirOpAcquirePciDevice,
            2U,
            curReq,
            vidDid,
            PciClassCommsBase,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if deviceId == 0x51A8U || st == SipServiceProtocol.RpcOk {
            LastAcquireStatus = st
        }
        if st != SipServiceProtocol.RpcOk {
            return false
        }
        if FirstMatchedVidDid == 0U {
            FirstMatchedVidDid = uint32(r0 & 0xFFFFFFFFUL)
        }
        LastBar0Bytes = r2
        var devCap uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(dirEp, out devCap) || devCap == 0UL {
            return false
        }
        if r2 < 4096UL {
            let _ = SipAbi.CapRevoke(devCap, 0UL)
            return false
        }
        var mapped uint64 = 0UL
        let mapSt = SipAbi.MmioMapBar(devCap, 0UL, UartMmioBase, out mapped)
        LastMapStatus = mapSt
        if mapSt != 0L || mapped == 0UL {
            let _ = SipAbi.CapRevoke(devCap, 0UL)
            return false
        }

        let caps = SipAbi.ReadU32(mapped + RegLpssCaps)
        LpssCaps = caps
        if caps == 0xFFFFFFFFU {
            let _ = SipAbi.CapRevoke(devCap, 0UL)
            return false
        }

        _devCap = devCap
        _mmioBase = mapped
        LeasedVidDid = uint32(r0 & 0xFFFFFFFFUL)
        ConfigureHardwareRegisters(is120Mhz)
        HardwareActive = true
        return true
    }

    /// Resets the Intel LPSS UART block, programs the fractional clock divider for 64 MHz UART clock, and enables 4,000,000 baud 8N1 with 64-byte FIFOs and hardware RTS/CTS AFCE.
    /// @param is120Mhz True to program M=8, N=15 for a 120 MHz base clock, false for M=16, N=25 on a 100 MHz base clock.
    private func ConfigureHardwareRegisters(is120Mhz bool) void {
        SipAbi.WriteU32(_mmioBase + RegLpssResets, 0U)
        SipAbi.MemoryFence()
        var p int32 = 0
        while p < 256 {
            SipAbi.SpinPause()
            p = p + 1
        }
        SipAbi.WriteU32(_mmioBase + RegLpssResets, 0x07U)
        SipAbi.MemoryFence()

        let mVal uint32 = if is120Mhz {
            8U
        } else {
            16U
        }
        let nVal uint32 = if is120Mhz {
            15U
        } else {
            25U
        }
        let clkDiv = (nVal << 16) | (mVal << 1)
        SipAbi.WriteU32(_mmioBase + RegLpssPrvClock, clkDiv)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(_mmioBase + RegLpssPrvClock, clkDiv | 1U)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(_mmioBase + RegLpssPrvClock, 0x80000000U | clkDiv | 1U)
        SipAbi.MemoryFence()

        SipAbi.WriteU32(_mmioBase + RegIer, 0U)
        SipAbi.WriteU32(_mmioBase + RegMcr, 0U)
        WaitDesignWareIdle()

        SipAbi.WriteU32(_mmioBase + RegLcr, 0x83U)
        SipAbi.WriteU32(_mmioBase + RegDlf, 0U)
        SipAbi.WriteU32(_mmioBase + RegData, 1U)
        SipAbi.WriteU32(_mmioBase + RegIer, 0U)
        WaitDesignWareIdle()
        SipAbi.WriteU32(_mmioBase + RegLcr, 0x03U)

        SipAbi.WriteU32(_mmioBase + RegIirFcr, 0x87U)
        SipAbi.WriteU32(_mmioBase + RegMcr, 0x2BU)
        SipAbi.MemoryFence()

        var drain int32 = 0
        while drain < 256 && (SipAbi.ReadU32(_mmioBase + RegLsr) & 1U) != 0U {
            let _ = SipAbi.ReadU32(_mmioBase + RegData)
            drain = drain + 1
        }
    }

    /// Waits boundedly for the DesignWare UART USR busy bit to clear and clears any IIR busy-detect condition before writing LCR.
    private func WaitDesignWareIdle() void {
        var i int32 = 0
        while i < 4096 {
            let usr = SipAbi.ReadU32(_mmioBase + RegUsr)
            if (usr & 1U) == 0U {
                break
            }
            SipAbi.SpinPause()
            i = i + 1
        }
        let iir = SipAbi.ReadU32(_mmioBase + RegIirFcr)
        if (iir & 0x0FU) == 0x07U {
            let _ = SipAbi.ReadU32(_mmioBase + RegUsr)
        }
    }
}
