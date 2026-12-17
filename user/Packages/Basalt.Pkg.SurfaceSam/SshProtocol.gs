package Basalt.Pkg.SurfaceSam

import Basalt.Sip.Common

/// Implements the Microsoft Surface Serial Hub (SSH v2) byte-stream framing, CRC-16/CCITT-FALSE validation, ACK/NAK reliability layer, synchronous request exchange, and asynchronous event dispatch.
public shared class SshProtocol {
    /// Leading SSH synchronization byte 0.
    public const SynByte0 uint8 = 0xAAU

    /// Leading SSH synchronization byte 1.
    public const SynByte1 uint8 = 0x55U

    /// SSH frame type for sequenced data requiring an immediate ACK response.
    public const FrameTypeDataSeq uint8 = 0x80U

    /// SSH frame type for unsequenced data requiring no ACK.
    public const FrameTypeDataNsq uint8 = 0x00U

    /// SSH frame type for a 10-byte positive acknowledgement control frame.
    public const FrameTypeAck uint8 = 0x40U

    /// SSH frame type for a 10-byte negative acknowledgement control frame.
    public const FrameTypeNak uint8 = 0x04U

    /// SSH command payload type marker byte.
    public const PayloadTypeCmd uint8 = 0x80U

    /// SSH source and target identifier for the host operating system.
    public const TidHost uint8 = 0x00U

    /// SSH target identifier for the main Surface Aggregator Module (SAM) EC.
    public const TidSam uint8 = 0x01U

    /// SSH target identifier for the Keyboard and Peripheral (KIP) hub.
    public const TidKip uint8 = 0x02U

    /// Highest reserved request identifier assigned to asynchronous EC events (1..38).
    public const MaxEventRqid uint16 = 38U

    /// Maximum supported SSH frame payload byte length.
    public const MaxFramePayload int32 = 512

    /// Capacity in bytes of the streaming receive resynchronization buffer.
    private const RxStreamCap int32 = 1024

    /// Cumulative count of CRC-valid SSH data frames processed.
    public var RxFramesOk uint64 = 0UL

    /// Cumulative count of SSH frames dropped due to payload CRC failure.
    public var RxCrcErrors uint64 = 0UL

    /// Cumulative count of 10-byte SSH ACK frames transmitted to the EC.
    public var AcksSent uint64 = 0UL

    /// Cumulative count of 10-byte SSH NAK frames transmitted to the EC.
    public var NaksSent uint64 = 0UL

    /// Timestamp in TSC ticks of the most recent UART RX byte activity.
    public var LastRxActivityTsc uint64 = 0UL

    /// Sliding receive byte stream buffer for SYN search and frame reassembly.
    private var _rxStream[]uint8 = [1024]uint8{}

    /// Current valid byte length buffered in <see cref="_rxStream"/>.
    private var _rxLen int32 = 0

    /// Temporary UART read chunk buffer.
    private var _rxTmp[]uint8 = [256]uint8{}

    /// Reusable outbound command frame assembly buffer.
    private var _txFrameBuf[]uint8 = [600]uint8{}

    /// Reusable 10-byte outbound ACK/NAK control frame buffer.
    private var _ctrlFrameBuf[]uint8 = [16]uint8{}

    /// Synchronous response payload capture buffer.
    private var _respBuf[]uint8 = [512]uint8{}

    /// Captured synchronous response payload length in bytes.
    private var _respLen int32 = 0

    /// True while <see cref="SendRequestSync"/> is awaiting a response for <see cref="_pendingRqid"/>.
    private var _awaitingResp bool = false

    /// True once the matching response for <see cref="_pendingRqid"/> has been captured.
    private var _respReady bool = false

    /// Active synchronous request identifier awaiting completion.
    private var _pendingRqid uint16 = 0U

    /// True once an outbound sequenced transmission was acknowledged by <see cref="FrameTypeAck"/>.
    private var _txAcked bool = false

    /// True when the EC returned <see cref="FrameTypeNak"/> for the active transmission.
    private var _txNaked bool = false

    /// Sequence number of the active outbound sequenced frame.
    private var _pendingTxSeq uint8 = 0U

    /// Next outbound SSH frame sequence number (0..255).
    private var _nextSeq uint8 = 0U

    /// Next outbound SSH request identifier (39..65535).
    private var _nextRqid uint16 = 39U

    /// Sequence number of the last accepted sequenced incoming frame for retransmit deduplication.
    private var _lastRxSeq uint8 = 0U

    /// True once at least one sequenced incoming frame has been processed.
    private var _hasLastRxSeq bool = false

    /// Resets all SSH framing counters, sequence numbers, and receive buffers.
    public func Reset() void {
        RxFramesOk = 0UL
        RxCrcErrors = 0UL
        AcksSent = 0UL
        NaksSent = 0UL
        LastRxActivityTsc = 0UL
        _rxLen = 0
        _respLen = 0
        _awaitingResp = false
        _respReady = false
        _pendingRqid = 0U
        _txAcked = false
        _txNaked = false
        _pendingTxSeq = 0U
        _nextSeq = 0U
        _nextRqid = 39U
        _lastRxSeq = 0U
        _hasLastRxSeq = false
    }

    /// Computes CRC-16/CCITT-FALSE (`crc_itu_t` with initial value `0xFFFF`, polynomial `0x1021`, MSB-first, no final XOR) matching the Surface SSH wire format.
    /// @param buf Source byte array.
    /// @param off Starting byte offset.
    /// @param len Byte length to checksum.
    /// @returns Computed 16-bit CRC value (`0xFFFF` for empty slices).
    public func ComputeCrc16(buf[]uint8, off int32, len int32) uint16 {
        var crc uint32 = 0xFFFFU
        var i int32 = 0
        while i < len {
            crc = crc ^ (uint32(buf[off + i]) << 8)
            var b int32 = 0
            while b < 8 {
                if (crc & 0x8000U) != 0U {
                    crc = ((crc << 1) ^ 0x1021U) & 0xFFFFU
                } else {
                    crc = (crc << 1) & 0xFFFFU
                }
                b = b + 1
            }
            i = i + 1
        }
        return uint16(crc & 0xFFFFU)
    }

    /// Encodes a 10-byte SSH ACK or NAK control frame into <paramref name="dst"/>.
    /// @param frameType Control frame type (<see cref="FrameTypeAck"/> or <see cref="FrameTypeNak"/>).
    /// @param seq Sequence number echoed in ACK frames (0 for NAK).
    /// @param dst Destination byte array (at least 10 bytes).
    /// @returns Always 10 bytes.
    public func EncodeControlFrame(frameType uint8, seq uint8, dst[]uint8) int32 {
        dst[0] = SynByte0
        dst[1] = SynByte1
        dst[2] = frameType
        dst[3] = 0U
        dst[4] = 0U
        dst[5] = seq
        let hdrCrc = ComputeCrc16(dst, 2, 4)
        dst[6] = uint8(hdrCrc & 0xFFU)
        dst[7] = uint8((hdrCrc >> 8) & 0xFFU)
        dst[8] = 0xFFU
        dst[9] = 0xFFU
        return 10
    }

    /// Encodes a complete SSH v2 command frame (`SYN` + header + header CRC + command + payload + payload CRC) into <paramref name="dst"/>.
    /// @param sequenced True for <see cref="FrameTypeDataSeq"/>, false for <see cref="FrameTypeDataNsq"/>.
    /// @param seq 8-bit SSH sequence counter.
    /// @param tc Target category byte.
    /// @param tid Target identifier byte.
    /// @param sid Source identifier byte.
    /// @param iid Instance identifier byte.
    /// @param rqid 16-bit request or event identifier.
    /// @param cid Command identifier byte.
    /// @param payload Optional command payload array.
    /// @param payloadOff Starting offset inside <paramref name="payload"/>.
    /// @param payloadLen Byte length of command payload (0..504).
    /// @param dst Destination wire buffer (at least `18 + payloadLen` bytes).
    /// @returns Total encoded wire length in bytes, or 0 if invalid.
    public func EncodeCommandFrame(
        sequenced bool,
        seq uint8,
        tc uint8,
        tid uint8,
        sid uint8,
        iid uint8,
        rqid uint16,
        cid uint8,
        payload[]uint8,
        payloadOff int32,
        payloadLen int32,
        dst[]uint8
    ) int32 {
        if payloadLen < 0 || (payloadLen + 8) > MaxFramePayload {
            return 0
        }
        let pldBytes = payloadLen + 8
        dst[0] = SynByte0
        dst[1] = SynByte1
        dst[2] = if sequenced {
            FrameTypeDataSeq
        } else {
            FrameTypeDataNsq
        }
        dst[3] = uint8(pldBytes & 0xFF)
        dst[4] = uint8((pldBytes >> 8) & 0xFF)
        dst[5] = seq
        let hdrCrc = ComputeCrc16(dst, 2, 4)
        dst[6] = uint8(hdrCrc & 0xFFU)
        dst[7] = uint8((hdrCrc >> 8) & 0xFFU)

        dst[8] = PayloadTypeCmd
        dst[9] = tc
        dst[10] = tid
        dst[11] = sid
        dst[12] = iid
        dst[13] = uint8(rqid & 0xFFU)
        dst[14] = uint8((rqid >> 8) & 0xFFU)
        dst[15] = cid

        var i int32 = 0
        while i < payloadLen {
            dst[16 + i] = payload[payloadOff + i]
            i = i + 1
        }
        let pldCrc = ComputeCrc16(dst, 8, pldBytes)
        dst[8 + pldBytes] = uint8(pldCrc & 0xFFU)
        dst[9 + pldBytes] = uint8((pldCrc >> 8) & 0xFFU)
        return 10 + pldBytes
    }

    /// Drains all available bytes from <see cref="LpssDesignWareUart"/>, resynchronizes on SSH frames, responds with ACK/NAK, and dispatches responses and events.
    /// @param tscHz Platform calibrated hardware timer frequency in Hz.
    /// @returns True when at least one byte was read or one complete frame was processed.
    public func PollAndProcess(tscHz uint64) bool {
        var didWork = false
        while true {
            let space = RxStreamCap - _rxLen
            if space <= 0 {
                break
            }
            let want = if space > 256 {
                256
            } else {
                space
            }
            let got = LpssDesignWareUart.ReadAvailable(_rxTmp, want)
            if got <= 0 {
                break
            }
            didWork = true
            LastRxActivityTsc = SipAbi.ReadTsc()
            var i int32 = 0
            while i < got {
                _rxStream[_rxLen + i] = _rxTmp[i]
                i = i + 1
            }
            _rxLen = _rxLen + got
        }

        if ProcessRxBuffer(tscHz) {
            didWork = true
        }
        return didWork
    }

    /// Transmits one sequenced SSH command request with up to three retries and waits boundedly for ACK and optional matching response payload.
    /// @param tc Target category byte.
    /// @param tid Target identifier byte.
    /// @param iid Instance identifier byte.
    /// @param cid Command identifier byte.
    /// @param expectResponse True when a matching command response payload is required.
    /// @param reqPayload Request payload byte array.
    /// @param reqLen Request payload byte length.
    /// @param respDst Destination buffer receiving response bytes when <paramref name="expectResponse"/> is true.
    /// @param maxRespLen Maximum response capacity in <paramref name="respDst"/>.
    /// @param outRespLen Receives actual response byte length.
    /// @param tscHz Platform calibrated hardware timer frequency in Hz.
    /// @returns True when acknowledged (and response captured when expected).
    public func SendRequestSync(
        tc uint8,
        tid uint8,
        iid uint8,
        cid uint8,
        expectResponse bool,
        reqPayload[]uint8,
        reqLen int32,
        respDst[]uint8,
        maxRespLen int32,
        out outRespLen int32,
        tscHz uint64
    ) bool {
        outRespLen = 0
        let rqid = AllocNextRqid()
        let seq = _nextSeq
        _nextSeq = uint8((uint32(_nextSeq) + 1U) & 0xFFU)

        let frameLen = EncodeCommandFrame(
            true,
            seq,
            tc,
            tid,
            TidHost,
            iid,
            rqid,
            cid,
            reqPayload,
            0,
            reqLen,
            _txFrameBuf
        )
        if frameLen <= 0 {
            return false
        }

        let oneMsTicks = if tscHz >= 1000UL {
            tscHz / 1000UL
        } else {
            2000000UL
        }
        let attemptTimeoutTicks = oneMsTicks * 200UL

        var attempt int32 = 0
        while attempt < 3 {
            _pendingTxSeq = seq
            _txAcked = false
            _txNaked = false
            _pendingRqid = rqid
            _awaitingResp = expectResponse
            _respReady = false
            _respLen = 0

            if !LpssDesignWareUart.WriteBytes(_txFrameBuf, 0, frameLen, tscHz) {
                attempt = attempt + 1
                continue
            }

            let startTsc = SipAbi.ReadTsc()
            while true {
                let _ = PollAndProcess(tscHz)
                if _txNaked {
                    break
                }
                if _txAcked && (!expectResponse || _respReady) {
                    _awaitingResp = false
                    if expectResponse {
                        let copyLen = if _respLen > maxRespLen {
                            maxRespLen
                        } else {
                            _respLen
                        }
                        var k int32 = 0
                        while k < copyLen {
                            respDst[k] = _respBuf[k]
                            k = k + 1
                        }
                        outRespLen = copyLen
                    }
                    return true
                }
                if (SipAbi.ReadTsc() - startTsc) >= attemptTimeoutTicks {
                    break
                }
                SipAbi.SpinPause()
            }
            attempt = attempt + 1
        }
        _awaitingResp = false
        return false
    }

    /// Actively drains and processes incoming SSH frames for <paramref name="ms"/> milliseconds using spin-polling to prevent 64-byte UART FIFO overrun.
    /// @param ms Duration in milliseconds to poll the UART RX FIFO.
    /// @param tscHz Platform calibrated hardware timer frequency in Hz.
    public func DrainForMs(ms uint64, tscHz uint64) void {
        let ticks = if tscHz >= 1000UL {
            (tscHz * ms) / 1000UL
        } else {
            ms * 2000000UL
        }
        let start = SipAbi.ReadTsc()
        while (SipAbi.ReadTsc() - start) < ticks {
            let _ = PollAndProcess(tscHz)
            SipAbi.SpinPause()
        }
    }

    /// Allocates the next valid non-event SSH request identifier (39..65535).
    /// @returns Allocated 16-bit request identifier.
    private func AllocNextRqid() uint16 {
        let cur = _nextRqid
        var next = uint32(_nextRqid) + 1U
        if next > 0xFFFFU || next <= uint32(MaxEventRqid) {
            next = uint32(MaxEventRqid) + 1U
        }
        _nextRqid = uint16(next)
        return cur
    }

    /// Scans <see cref="_rxStream"/> for complete SSH frames, handles resynchronization, and dispatches valid packets.
    /// @param tscHz Platform calibrated hardware timer frequency in Hz.
    /// @returns True when at least one complete frame was processed or dropped.
    private func ProcessRxBuffer(tscHz uint64) bool {
        var progressed = false
        while _rxLen >= 2 {
            var synPos int32 = -1
            var i int32 = 0
            while i + 1 < _rxLen {
                if _rxStream[i] == SynByte0 && _rxStream[i + 1] == SynByte1 {
                    synPos = i
                    break
                }
                i = i + 1
            }
            if synPos < 0 {
                if _rxStream[_rxLen - 1] == SynByte0 {
                    _rxStream[0] = SynByte0
                    _rxLen = 1
                } else {
                    _rxLen = 0
                }
                break
            }
            if synPos > 0 {
                ConsumeRxPrefix(synPos)
            }
            if _rxLen < 10 {
                break
            }

            let fType = _rxStream[2]
            let pldLen = int32(_rxStream[3]) | (int32(_rxStream[4]) << 8)
            let seq = _rxStream[5]
            let hdrCrcRx = uint16(_rxStream[6]) | (uint16(_rxStream[7]) << 8)
            let hdrCrcCalc = ComputeCrc16(_rxStream, 2, 4)
            let validType = fType == FrameTypeDataSeq ||
                fType == FrameTypeDataNsq ||
                fType == FrameTypeAck ||
                fType == FrameTypeNak
            let validLen = if fType == FrameTypeAck || fType == FrameTypeNak {
                pldLen == 0
            } else {
                pldLen >= 8 && pldLen <= MaxFramePayload
            }
            if !validType || !validLen || hdrCrcRx != hdrCrcCalc {
                ConsumeRxPrefix(1)
                progressed = true
                continue
            }

            let totalBytes = 10 + pldLen
            if _rxLen < totalBytes {
                break
            }

            let pldCrcRx = uint16(_rxStream[8 + pldLen]) | (uint16(_rxStream[9 + pldLen]) << 8)
            let pldCrcCalc = ComputeCrc16(_rxStream, 8, pldLen)
            if pldCrcRx != pldCrcCalc {
                RxCrcErrors = RxCrcErrors + 1UL
                if fType == FrameTypeDataSeq {
                    SendControlFrame(FrameTypeNak, 0U, tscHz)
                }
                ConsumeRxPrefix(totalBytes)
                progressed = true
                continue
            }

            progressed = true
            if fType == FrameTypeAck {
                if seq == _pendingTxSeq {
                    _txAcked = true
                }
            } else if fType == FrameTypeNak {
                _txNaked = true
            } else {
                RxFramesOk = RxFramesOk + 1UL
                var isDup = false
                if fType == FrameTypeDataSeq {
                    SendControlFrame(FrameTypeAck, seq, tscHz)
                    if _hasLastRxSeq && seq == _lastRxSeq {
                        isDup = true
                    } else {
                        _lastRxSeq = seq
                        _hasLastRxSeq = true
                    }
                }
                if !isDup && pldLen >= 8 && _rxStream[8] == PayloadTypeCmd {
                    DispatchCommandPayload(pldLen, tscHz)
                }
            }
            ConsumeRxPrefix(totalBytes)
        }
        return progressed
    }

    /// Dispatches a validated `ssh_command` payload starting at offset 8 of <see cref="_rxStream"/>.
    /// @param pldLen Total payload byte length including the 8-byte `ssh_command` header.
    /// @param tscHz Platform calibrated hardware timer frequency in Hz.
    private func DispatchCommandPayload(pldLen int32, tscHz uint64) void {
        let tc = _rxStream[9]
        let sid = _rxStream[11]
        let iid = _rxStream[12]
        let rqid = uint16(_rxStream[13]) | (uint16(_rxStream[14]) << 8)
        let cid = _rxStream[15]
        let dataLen = pldLen - 8

        if _awaitingResp && rqid == _pendingRqid {
            var i int32 = 0
            while i < dataLen && i < MaxFramePayload {
                _respBuf[i] = _rxStream[16 + i]
                i = i + 1
            }
            _respLen = i
            _respReady = true
            return
        }

        if rqid >= 1U && rqid <= MaxEventRqid {
            SurfaceHidTranslator.HandleEvent(tc, sid, iid, cid, _rxStream, 16, dataLen, tscHz)
        }
    }

    /// Encodes and transmits a 10-byte SSH ACK or NAK control frame and updates protocol telemetry counters.
    /// @param frameType Control frame type (<see cref="FrameTypeAck"/> or <see cref="FrameTypeNak"/>).
    /// @param seq Sequence number for ACK (0 for NAK).
    /// @param tscHz Platform calibrated hardware timer frequency in Hz.
    private func SendControlFrame(frameType uint8, seq uint8, tscHz uint64) void {
        let n = EncodeControlFrame(frameType, seq, _ctrlFrameBuf)
        let _ = LpssDesignWareUart.WriteBytes(_ctrlFrameBuf, 0, n, tscHz)
        if frameType == FrameTypeAck {
            AcksSent = AcksSent + 1UL
        } else if frameType == FrameTypeNak {
            NaksSent = NaksSent + 1UL
        }
    }

    /// Removes the leading <paramref name="count"/> bytes from <see cref="_rxStream"/> by shifting remaining bytes left.
    /// @param count Number of leading bytes to discard.
    private func ConsumeRxPrefix(count int32) void {
        if count <= 0 {
            return
        }
        if count >= _rxLen {
            _rxLen = 0
            return
        }
        let rem = _rxLen - count
        var i int32 = 0
        while i < rem {
            _rxStream[i] = _rxStream[count + i]
            i = i + 1
        }
        _rxLen = rem
    }
}
