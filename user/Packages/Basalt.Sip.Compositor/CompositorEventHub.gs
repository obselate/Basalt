package Basalt.Sip.Compositor

import Basalt.Sip.Common

/// Manages per-client 4 KB SPSC event rings, wake notification channels, and fallback poll queues for UI.COMP input and window lifecycle delivery.
public shared class CompositorEventHub {
    /// Maximum concurrent compositor client sessions supported by the event hub.
    private const MaxClients int32 = 15

    /// Fallback in-memory event queue capacity per client when no SPSC event ring is subscribed.
    private const FallbackSlots int32 = 32

    /// Power-of-two index mask for the 32-slot fallback event queue per client.
    private const FallbackMask uint32 = 31U

    /// Virtual mapping base for subscribed client 4 KB SPSC event rings (4 KB stride per client).
    private const ClientEventRingBase uint64 = 0x0000008001200000UL

    /// Per-client subscribed 4 KB SPSC event ring VMO grants, or 0 when unsubscribed.
    private var _evRingVmo[]uint64 = [15]uint64{}

    /// Per-client wake channel endpoint handles signaled whenever an event is pushed to the SPSC ring.
    private var _evWakeEp[]uint64 = [15]uint64{}

    /// Per-client fallback queue producer write counters.
    private var _fbHead[]uint32 = [15]uint32{}

    /// Per-client fallback queue consumer read counters.
    private var _fbTail[]uint32 = [15]uint32{}

    /// Fallback event window identifiers (MaxClients * FallbackSlots).
    private var _fbWin[]uint32 = [480]uint32{}

    /// Fallback event kind identifiers (MaxClients * FallbackSlots).
    private var _fbKind[]uint32 = [480]uint32{}

    /// Fallback event parameter 0 words (MaxClients * FallbackSlots).
    private var _fbP0[]uint32 = [480]uint32{}

    /// Fallback event parameter 1 words (MaxClients * FallbackSlots).
    private var _fbP1[]uint32 = [480]uint32{}

    /// Fallback event parameter 2 words (MaxClients * FallbackSlots).
    private var _fbP2[]uint32 = [480]uint32{}

    /// Fallback event parameter 3 words (MaxClients * FallbackSlots).
    private var _fbP3[]uint32 = [480]uint32{}

    /// Fallback event monotonic TSC timestamps (MaxClients * FallbackSlots).
    private var _fbTs[]uint64 = [480]uint64{}

    /// Subscribes a server-owned 4 KB SPSC event ring VMO and wake channel endpoint for session <paramref name="slot"/>.
    /// @param slot Zero-based client session index (0..14).
    /// @param ringVmo Linearly transferred RW 4 KB root event ring VMO.
    /// @param wakeEp Linearly received wake notification channel endpoint handle.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func SubscribeClient(slot int32, ringVmo uint64, wakeEp uint64) int32 {
        if slot < 0 || slot >= MaxClients || ringVmo == 0UL || wakeEp == 0UL {
            return SipServiceProtocol.RpcErrInvalid
        }

        let ringAddr = ClientEventRingBase + (uint64(slot) * 4096UL)
        ClearSubscribedHandlesOnly(slot)

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ringVmo, ringAddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            return SipServiceProtocol.RpcErrDenied
        }
        if SipAbi.ReadU64(ringAddr + 0x00UL) != VulkanCapsuleProtocol.CompEventRingMagic {
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, ringAddr, 0UL, 4096UL)
            return SipServiceProtocol.RpcErrInvalid
        }

        _evRingVmo[slot] = ringVmo
        _evWakeEp[slot] = wakeEp

        var flushed = false
        while _fbHead[slot] != _fbTail[slot] {
            let idx = (slot * FallbackSlots) + int32(_fbTail[slot] & FallbackMask)
            let ok = VulkanCapsuleProtocol.TryPushEvent(
                ringAddr,
                _fbWin[idx],
                _fbKind[idx],
                _fbP0[idx],
                _fbP1[idx],
                _fbP2[idx],
                _fbP3[idx],
                _fbTs[idx]
            )
            if !ok {
                break
            }
            _fbTail[slot] = _fbTail[slot] + 1U
            flushed = true
        }
        if flushed {
            let _ = SipAbi.RingSignal(wakeEp)
        }
        return SipServiceProtocol.RpcOk
    }

    /// Enqueues one compositor input or window lifecycle event for client session <paramref name="slot"/> without blocking.
    /// @param slot Zero-based owning client session index (0..14).
    /// @param windowId Target one-based window identifier.
    /// @param eventKind Event kind constant (VulkanCapsuleProtocol.CompEvent*).
    /// @param p0 First 32-bit payload word.
    /// @param p1 Second 32-bit payload word.
    /// @param p2 Third 32-bit payload word.
    /// @param p3 Fourth 32-bit payload word.
    public func Enqueue(
        slot int32,
        windowId uint32,
        eventKind uint32,
        p0 uint32,
        p1 uint32,
        p2 uint32,
        p3 uint32
    ) void {
        if slot < 0 || slot >= MaxClients || eventKind == VulkanCapsuleProtocol.CompEventNone {
            return
        }
        let ts = SipAbi.ReadTsc()
        if _evRingVmo[slot] != 0UL {
            let ringAddr = ClientEventRingBase + (uint64(slot) * 4096UL)
            if VulkanCapsuleProtocol.TryPushEvent(ringAddr, windowId, eventKind, p0, p1, p2, p3, ts) {
                if _evWakeEp[slot] != 0UL {
                    let _ = SipAbi.RingSignal(_evWakeEp[slot])
                }
            }
            return
        }

        let head = _fbHead[slot]
        let tail = _fbTail[slot]
        if (head - tail) >= uint32(FallbackSlots) {
            _fbTail[slot] = tail + 1U
        }
        let idx = (slot * FallbackSlots) + int32(head & FallbackMask)
        _fbWin[idx] = windowId
        _fbKind[idx] = eventKind
        _fbP0[idx] = p0
        _fbP1[idx] = p1
        _fbP2[idx] = p2
        _fbP3[idx] = p3
        _fbTs[idx] = ts
        _fbHead[slot] = head + 1U
    }

    /// Pops the next queued event for client session <paramref name="slot"/> for CompOpPollEvent.
    /// @param slot Zero-based client session index (0..14).
    /// @param outWinId Receives the target window identifier, or 0 when empty.
    /// @param outKind Receives the event kind, or CompEventNone when empty.
    /// @param outP0 Receives payload word 0.
    /// @param outP1 Receives payload word 1.
    /// @param outP2 Receives payload word 2.
    /// @param outP3 Receives payload word 3.
    /// @param outTs Receives the event TSC timestamp.
    /// @returns True when an event was dequeued.
    public func TryPoll(
        slot int32,
        out outWinId uint32,
        out outKind uint32,
        out outP0 uint32,
        out outP1 uint32,
        out outP2 uint32,
        out outP3 uint32,
        out outTs uint64
    ) bool {
        outWinId = 0U
        outKind = VulkanCapsuleProtocol.CompEventNone
        outP0 = 0U
        outP1 = 0U
        outP2 = 0U
        outP3 = 0U
        outTs = 0UL
        if slot < 0 || slot >= MaxClients {
            return false
        }
        if _evRingVmo[slot] != 0UL {
            let ringAddr = ClientEventRingBase + (uint64(slot) * 4096UL)
            return VulkanCapsuleProtocol.TryPopEvent(
                ringAddr,
                out outWinId,
                out outKind,
                out outP0,
                out outP1,
                out outP2,
                out outP3,
                out outTs
            )
        }
        let head = _fbHead[slot]
        let tail = _fbTail[slot]
        if head == tail {
            return false
        }
        let idx = (slot * FallbackSlots) + int32(tail & FallbackMask)
        outWinId = _fbWin[idx]
        outKind = _fbKind[idx]
        outP0 = _fbP0[idx]
        outP1 = _fbP1[idx]
        outP2 = _fbP2[idx]
        outP3 = _fbP3[idx]
        outTs = _fbTs[idx]
        _fbTail[slot] = tail + 1U
        return true
    }

    /// Unmaps and revokes any subscribed event ring and wake endpoint and resets fallback queues for <paramref name="slot"/>.
    /// @param slot Zero-based client session index (0..14).
    public func ClearClient(slot int32) void {
        if slot < 0 || slot >= MaxClients {
            return
        }
        ClearSubscribedHandlesOnly(slot)
        _fbHead[slot] = 0U
        _fbTail[slot] = 0U
    }

    /// Releases every subscribed event ring and wake endpoint across all client slots.
    public func ClearAll() void {
        var i int32 = 0
        while i < MaxClients {
            ClearClient(i)
            i = i + 1
        }
    }

    /// Unmaps and revokes the subscribed event ring VMO and wake channel endpoint for <paramref name="slot"/>.
    /// @param slot Zero-based client session index (0..14).
    private func ClearSubscribedHandlesOnly(slot int32) void {
        if _evWakeEp[slot] != 0UL {
            let _ = SipAbi.CapRevoke(_evWakeEp[slot], 0UL)
            _evWakeEp[slot] = 0UL
        }
        if _evRingVmo[slot] != 0UL {
            let ringAddr = ClientEventRingBase + (uint64(slot) * 4096UL)
            let _ = SipAbi.VmoUnmap(0UL, _evRingVmo[slot], ringAddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_evRingVmo[slot], 1UL)
            _evRingVmo[slot] = 0UL
        }
    }
}
