package Basalt.Sip.Compositor

import Basalt.Sdk
import Basalt.Sip.Common

/// Manages dynamically scaled per-client 4 KB SPSC event rings, wake notification channels, and fallback poll queues for UI.COMP input and window lifecycle delivery.
public shared class CompositorEventHub {
    /// Initial dynamically growable client slot capacity.
    private const InitialCapacity int32 = 16

    /// Fallback in-memory event queue capacity per client when no SPSC event ring is subscribed.
    private const FallbackSlots int32 = 32

    /// Power-of-two index mask for the 32-slot fallback event queue per client.
    private const FallbackMask uint32 = 31U

    /// Current allocated client slot capacity across all per-client event tables.
    private var _cap int32 = 0

    /// Per-client subscribed 4 KB SPSC event ring VMO handles, or 0 when unsubscribed.
    private var _evRingVmo[]uint64 = [16]uint64{}

    /// Per-client mapped virtual base addresses allocated from <see cref="BasaltVaAllocator"/> for subscribed 4 KB event rings.
    private var _evRingAddr[]uint64 = [16]uint64{}

    /// Per-client wake channel endpoint handles signaled whenever an event is pushed to the SPSC ring.
    private var _evWakeEp[]uint64 = [16]uint64{}

    /// Per-client fallback queue producer write counters.
    private var _fbHead[]uint32 = [16]uint32{}

    /// Per-client fallback queue consumer read counters.
    private var _fbTail[]uint32 = [16]uint32{}

    /// Fallback event window identifiers (_cap * FallbackSlots).
    private var _fbWin[]uint32 = [512]uint32{}

    /// Fallback event kind identifiers (_cap * FallbackSlots).
    private var _fbKind[]uint32 = [512]uint32{}

    /// Fallback event parameter 0 words (_cap * FallbackSlots).
    private var _fbP0[]uint32 = [512]uint32{}

    /// Fallback event parameter 1 words (_cap * FallbackSlots).
    private var _fbP1[]uint32 = [512]uint32{}

    /// Fallback event parameter 2 words (_cap * FallbackSlots).
    private var _fbP2[]uint32 = [512]uint32{}

    /// Fallback event parameter 3 words (_cap * FallbackSlots).
    private var _fbP3[]uint32 = [512]uint32{}

    /// Fallback event monotonic TSC timestamps (_cap * FallbackSlots).
    private var _fbTs[]uint64 = [512]uint64{}

    /// Ensures internal per-client event tables can index <paramref name="slot"/>.
    /// @param slot Zero-based client session slot index.
    private func EnsureCapacity(slot int32) void {
        if _cap == 0 {
            _cap = InitialCapacity
        }
        if slot < _cap {
            return
        }
        var nextCap = _cap
        while nextCap <= slot {
            nextCap = nextCap * 2
        }
        let nextRingVmo = [nextCap]uint64{}
        let nextRingAddr = [nextCap]uint64{}
        let nextWakeEp = [nextCap]uint64{}
        let nextHead = [nextCap]uint32{}
        let nextTail = [nextCap]uint32{}
        var i int32 = 0
        while i < _cap {
            nextRingVmo[i] = _evRingVmo[i]
            nextRingAddr[i] = _evRingAddr[i]
            nextWakeEp[i] = _evWakeEp[i]
            nextHead[i] = _fbHead[i]
            nextTail[i] = _fbTail[i]
            i = i + 1
        }
        _evRingVmo = nextRingVmo
        _evRingAddr = nextRingAddr
        _evWakeEp = nextWakeEp
        _fbHead = nextHead
        _fbTail = nextTail

        let oldTotal = _cap * FallbackSlots
        let nextTotal = nextCap * FallbackSlots
        let nextWin = [nextTotal]uint32{}
        let nextKind = [nextTotal]uint32{}
        let nextP0 = [nextTotal]uint32{}
        let nextP1 = [nextTotal]uint32{}
        let nextP2 = [nextTotal]uint32{}
        let nextP3 = [nextTotal]uint32{}
        let nextTs = [nextTotal]uint64{}
        var k int32 = 0
        while k < oldTotal {
            nextWin[k] = _fbWin[k]
            nextKind[k] = _fbKind[k]
            nextP0[k] = _fbP0[k]
            nextP1[k] = _fbP1[k]
            nextP2[k] = _fbP2[k]
            nextP3[k] = _fbP3[k]
            nextTs[k] = _fbTs[k]
            k = k + 1
        }
        _fbWin = nextWin
        _fbKind = nextKind
        _fbP0 = nextP0
        _fbP1 = nextP1
        _fbP2 = nextP2
        _fbP3 = nextP3
        _fbTs = nextTs
        _cap = nextCap
    }

    /// Subscribes a server-owned 4 KB SPSC event ring VMO and wake channel endpoint for session <paramref name="slot"/>.
    /// @param slot Zero-based client session index.
    /// @param ringVmo Linearly transferred RW 4 KB root event ring VMO.
    /// @param wakeEp Linearly received wake notification channel endpoint handle.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func SubscribeClient(slot int32, ringVmo uint64, wakeEp uint64) int32 {
        if slot < 0 || ringVmo == 0UL || wakeEp == 0UL {
            return SipServiceProtocol.RpcErrInvalid
        }
        EnsureCapacity(slot)
        ClearSubscribedHandlesOnly(slot)

        let ringAddr = BasaltVaAllocator.Allocate(4096UL)
        if ringAddr == 0UL {
            return SipServiceProtocol.RpcErrNoSpace
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ringVmo, ringAddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            BasaltVaAllocator.Release(ringAddr, 4096UL)
            return SipServiceProtocol.RpcErrDenied
        }
        if SipAbi.ReadU64(ringAddr + 0x00UL) != VulkanCapsuleProtocol.CompEventRingMagic {
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, ringAddr, 0UL, 4096UL)
            BasaltVaAllocator.Release(ringAddr, 4096UL)
            return SipServiceProtocol.RpcErrInvalid
        }

        _evRingVmo[slot] = ringVmo
        _evRingAddr[slot] = ringAddr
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
    /// @param slot Zero-based owning client session index.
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
        if slot < 0 || eventKind == VulkanCapsuleProtocol.CompEventNone {
            return
        }
        EnsureCapacity(slot)
        let ts = SipAbi.ReadTsc()
        if _evRingVmo[slot] != 0UL && _evRingAddr[slot] != 0UL {
            if VulkanCapsuleProtocol.TryPushEvent(_evRingAddr[slot], windowId, eventKind, p0, p1, p2, p3, ts) {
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
    /// @param slot Zero-based client session index.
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
        if slot < 0 || slot >= _cap {
            return false
        }
        if _evRingVmo[slot] != 0UL && _evRingAddr[slot] != 0UL {
            return VulkanCapsuleProtocol.TryPopEvent(
                _evRingAddr[slot],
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
    /// @param slot Zero-based client session index.
    public func ClearClient(slot int32) void {
        if slot < 0 || slot >= _cap {
            return
        }
        ClearSubscribedHandlesOnly(slot)
        _fbHead[slot] = 0U
        _fbTail[slot] = 0U
    }

    /// Releases every subscribed event ring and wake endpoint across all active client slots.
    public func ClearAll() void {
        var i int32 = 0
        while i < _cap {
            ClearClient(i)
            i = i + 1
        }
    }

    /// Unmaps and revokes the subscribed event ring VMO and wake channel endpoint for <paramref name="slot"/>.
    /// @param slot Zero-based client session index.
    private func ClearSubscribedHandlesOnly(slot int32) void {
        if _evWakeEp[slot] != 0UL {
            let _ = SipAbi.CapRevoke(_evWakeEp[slot], 0UL)
            _evWakeEp[slot] = 0UL
        }
        if _evRingVmo[slot] != 0UL {
            let ringAddr = _evRingAddr[slot]
            if ringAddr != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _evRingVmo[slot], ringAddr, 0UL, 4096UL)
                BasaltVaAllocator.Release(ringAddr, 4096UL)
                _evRingAddr[slot] = 0UL
            }
            let _ = SipAbi.CapRevoke(_evRingVmo[slot], 1UL)
            _evRingVmo[slot] = 0UL
        }
    }
}
