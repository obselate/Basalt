package Basalt.Sip.Network

import Basalt.Sip.Common

/// Pure-G# RFC 4330 SNTPv4 client exchanging 48-byte UDP port 123 timestamps and anchoring <see cref="UtcWallClock"/>.
public shared class SntpClient {
    /// Seconds separating the NTP epoch (1900-01-01T00:00:00Z) from the Unix epoch (1970-01-01T00:00:00Z).
    public const NtpToUnixEpochDelta uint64 = 2208988800UL

    /// Standard SNTP/NTP UDP destination port (123).
    public const SntpPort uint16 = 123U

    /// Lower sanity floor for accepted SNTP Unix UTC timestamps (2025-01-01T00:00:00Z).
    private const MinValidUnixSec uint64 = 1735689600UL

    /// Upper sanity ceiling for accepted SNTP Unix UTC timestamps (2050-01-01T00:00:00Z).
    private const MaxValidUnixSec uint64 = 2524608000UL

    /// Maximum backward clock correction allowed once anchored to a valid wall clock (30 days).
    private const MaxBackwardJumpSec uint64 = 2592000UL

    /// Executes an RFC 4330 SNTPv4 query against <paramref name="serverIpv4"/> (or GatewayIpv4 when 0) and updates <see cref="UtcWallClock"/>.
    /// @param serverIpv4 Target SNTP server IPv4 address in host byte order, or 0 to query GatewayIpv4.
    /// @param tscHz Calibrated hardware cycle frequency in Hertz for round-trip microsecond computation.
    /// @param outUnixUtcSec Receives the synchronized Unix UTC seconds on success.
    /// @param outStratum Receives the server stratum (1..15).
    /// @param outRttUs Receives the measured round-trip latency in microseconds.
    /// @param outClockFlags Receives the updated <see cref="UtcWallClock.SourceFlags"/> bitmask.
    /// @returns RpcOk on authenticated origin-timestamp match, or RpcErrIo on timeout or invalid reply.
    public func SyncUtc(
        serverIpv4 uint32,
        tscHz uint64,
        out outUnixUtcSec uint64,
        out outStratum uint64,
        out outRttUs uint64,
        out outClockFlags uint64
    ) int32 {
        outUnixUtcSec = 0UL
        outStratum = 0UL
        outRttUs = 0UL
        outClockFlags = uint64(UtcWallClock.SourceFlags)

        let targetIp = if serverIpv4 != 0U {
            serverIpv4
        } else {
            IpStackState.GatewayIpv4
        }
        var dstMac uint64 = 0UL
        if !IpStackState.ResolveArp(targetIp, out dstMac) {
            return SipServiceProtocol.RpcErrIo
        }

        let localPort = IpStackState.AllocEphemeralPort()
        let txCookieHi = uint32(HardwareCsprng.NextU64(0x534E545048493031UL) & 0xFFFFFFFFUL) | 0x80000000U
        let txCookieLo = uint32(HardwareCsprng.NextU64(0x534E54504C4F3032UL) & 0xFFFFFFFFUL)
        let hz = if tscHz >= 1000000UL {
            tscHz
        } else {
            2000000000UL
        }

        var attempt uint32 = 0U
        while attempt < 2U {
            let tx = NetLinkManager.TxBuildScratchVirt
            let udpLen uint32 = 56U
            IpStackState.WriteEthIpv4Header(tx, dstMac, targetIp, 17U, udpLen)
            let udp = tx + 34UL
            IpStackState.WriteBe16(udp + 0UL, localPort)
            IpStackState.WriteBe16(udp + 2UL, SntpPort)
            IpStackState.WriteBe16(udp + 4UL, uint16(udpLen))
            IpStackState.WriteBe16(udp + 6UL, 0U)
            let ntp = udp + 8UL
            SipAbi.MemZero(ntp, 48UL)
            SipAbi.WriteU8(ntp + 0UL, 0x23U)
            IpStackState.WriteBe32(ntp + 40UL, txCookieHi)
            IpStackState.WriteBe32(ntp + 44UL, txCookieLo)
            let csum = IpStackState.ComputeIpv4TransportChecksum(IpStackState.LocalIpv4, targetIp, 17U, udp, udpLen)
            IpStackState.WriteBe16(
                udp + 6UL,
                if csum == 0U {
                    0xFFFFU
                } else {
                    csum
                }
            )

            let sendCycles = SipAbi.ReadTsc()
            if !NetLinkManager.TransmitFrame(tx, 34U + udpLen) {
                attempt = attempt + 1U
                continue
            }

            var loops uint32 = 0U
            while loops < 24U {
                var ethPtr uint64 = 0UL
                var ethLen uint32 = 0U
                var descIdx uint16 = 0U
                if !NetLinkManager.WaitForRxFrameTimed(400UL, out ethPtr, out ethLen, out descIdx) {
                    break
                }
                let rxCycles = SipAbi.ReadTsc()
                let isEthIpv4 = IpStackState.ReadBe16(ethPtr + 12UL) == 0x0800U && ethLen >= 90U
                let isUdpFromTarget = isEthIpv4 && SipAbi.ReadU8(ethPtr + 23UL) == 17U
                if isUdpFromTarget && IpStackState.ReadBe32(ethPtr + 26UL) == targetIp {
                    let ihl = uint32(SipAbi.ReadU8(ethPtr + 14UL) & 0x0FU) * 4U
                    if ihl >= 20U && (14U + ihl + 56U) <= ethLen {
                        let rUdp = ethPtr + 14UL + uint64(ihl)
                        let rUdpLen = uint32(IpStackState.ReadBe16(rUdp + 4UL))
                        let rSrcPort = IpStackState.ReadBe16(rUdp + 0UL)
                        let rDstPort = IpStackState.ReadBe16(rUdp + 2UL)
                        let portMatch = rSrcPort == SntpPort && rDstPort == localPort
                        if portMatch && rUdpLen >= 56U && (14U + ihl + rUdpLen) <= ethLen {
                            let rNtp = rUdp + 8UL
                            let liVnMode = SipAbi.ReadU8(rNtp + 0UL)
                            let li = (liVnMode >> 6) & 3U
                            let mode = liVnMode & 7U
                            let stratum = SipAbi.ReadU8(rNtp + 1UL)
                            let origHi = IpStackState.ReadBe32(rNtp + 24UL)
                            let origLo = IpStackState.ReadBe32(rNtp + 28UL)
                            let txSec = uint64(IpStackState.ReadBe32(rNtp + 40UL))
                            NetLinkManager.RecycleRxBuffer(descIdx)
                            let validHdr = li != 3U && mode == 4U && stratum >= 1U && stratum <= 15U
                            let validCookie = origHi == txCookieHi && origLo == txCookieLo
                            if validHdr && validCookie && txSec >= NtpToUnixEpochDelta {
                                let unixSec = txSec - NtpToUnixEpochDelta
                                if unixSec < MinValidUnixSec || unixSec > MaxValidUnixSec {
                                    return SipServiceProtocol.RpcErrIo
                                }
                                let curUtc = UtcWallClock.NowUnixSeconds()
                                if curUtc >= MinValidUnixSec &&
                                    unixSec < curUtc &&
                                    (curUtc - unixSec) > MaxBackwardJumpSec {
                                    return SipServiceProtocol.RpcErrIo
                                }
                                UtcWallClock.UpdateFromSntp(unixSec, rxCycles)
                                let deltaCycles = if rxCycles > sendCycles {
                                    rxCycles - sendCycles
                                } else {
                                    0UL
                                }
                                outUnixUtcSec = unixSec
                                outStratum = uint64(stratum)
                                outRttUs = (deltaCycles * 1000000UL) / hz
                                outClockFlags = uint64(UtcWallClock.SourceFlags)
                                return SipServiceProtocol.RpcOk
                            }
                            return SipServiceProtocol.RpcErrIo
                        }
                    }
                }
                let _ = IpStackState.HandleBackgroundFrame(ethPtr, ethLen)
                NetLinkManager.RecycleRxBuffer(descIdx)
                loops = loops + 1U
            }
            attempt = attempt + 1U
        }
        return SipServiceProtocol.RpcErrIo
    }
}
