package Basalt.Sip.RingBench

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 G# zero-copy IPC benchmark, timed-wait, thread-reap, teardown-race, and supervised worker SIP.
public shared class RingBenchProgram {
    /// Fixed virtual address where the coordination VMO is mapped.
    public const CoordBase uint64 = 0x0000008001000000UL

    /// Starting virtual address for the eight 16 KiB shared ring VMOs.
    public const RingRegionBase uint64 = 0x0000008002000000UL

    /// Virtual address stride between consecutive ring VMO mappings (64 KiB).
    public const RingRegionStride uint64 = 0x10000UL

    /// Byte size of each shared ring VMO (16 KiB).
    public const RingVmoBytes uint64 = 16384UL

    /// Power-of-two slot capacity of each shared ring VMO.
    public const RingCapacity uint64 = 1024UL

    /// Bitmask applied to monotonic ring indices for wrap-around slot lookup.
    public const RingMask uint64 = 1023UL

    /// Number of concurrent producer-consumer channel pairs (16 worker threads total).
    public const PairCount uint64 = 8UL

    /// Worker index sentinel for immediate clean exit in the 80-thread reap stress mode.
    public const ReapWorkerId uint64 = 0x100UL

    /// Verification magic token written by a respawned healthy worker.
    public const RespawnMagic uint64 = 0xBA5A173B00000002UL

    /// Returns the Ring-3 virtual address of RingBenchWorkerStub for ThreadSpawn.
    /// @returns User-executable instruction pointer of the worker thread entry stub.
    @DllImport("sip_abi", EntryPoint: "SipGetWorkerStubAddr")
    public func GetWorkerStubAddr() uint64;

    /// Primary entry point dispatching benchmark, crash, respawn, timed-wait, reap, or teardown-race modes.
    /// @param mode Execution mode selector passed in RDI, or child-local bootstrap channel handle (> 0xFFFF).
    /// @param coordVaddr Virtual base address of the mapped coordination VMO, or 0 to use CoordBase.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(mode uint64, coordVaddr uint64) void {
        let baseAddr = if coordVaddr != 0UL {
            coordVaddr
        } else {
            CoordBase
        }
        if mode > 0xFFFFUL {
            let subMode = SipAbi.ReadU64(baseAddr + 0x1F8UL)
            let handleMask = SipAbi.ReadU64(baseAddr + 0x1F0UL)
            var h uint64 = 0UL
            if (handleMask & 1UL) != 0UL {
                if !RecvBootstrapHandle(mode, out h) {
                    SipAbi.WriteU64(baseAddr + 0x30UL, 0xDEAD0001UL)
                    return
                }
                SipAbi.WriteU64(baseAddr + 0x00UL, h)
            }
            if (handleMask & 2UL) != 0UL {
                if !RecvBootstrapHandle(mode, out h) {
                    SipAbi.WriteU64(baseAddr + 0x30UL, 0xDEAD0002UL)
                    return
                }
                SipAbi.WriteU64(baseAddr + 0x08UL, h)
            }
            if (handleMask & 4UL) != 0UL {
                if !RecvBootstrapHandle(mode, out h) {
                    SipAbi.WriteU64(baseAddr + 0x30UL, 0xDEAD0003UL)
                    return
                }
                SipAbi.WriteU64(baseAddr + 0x10UL, h)
            }
            SipAbi.MemoryFence()
            Main(subMode, baseAddr)
            return
        }
        if mode == 1UL {
            RunTenMillionBench(baseAddr)
            return
        }
        if mode == 2UL {
            RunForcedCrashWorker(baseAddr)
            return
        }
        if mode == 3UL {
            RunRespawnedHealthyWorker(baseAddr)
            return
        }
        if mode == 4UL {
            RunTimedBlockingWait(baseAddr)
            return
        }
        if mode == 5UL {
            RunThreadReapStress(baseAddr)
            return
        }
        if mode == 6UL {
            RunTeardownRaceWorker(baseAddr)
            return
        }
    }

    /// Blocks on <paramref name="bootEp"/> until one transferred capability handle is dequeued.
    /// @param bootEp Child-local bootstrap channel endpoint handle.
    /// @param outHandle Receives the dequeued packed 64-bit capability handle.
    /// @returns True when a non-zero capability handle was received.
    private func RecvBootstrapHandle(bootEp uint64, out outHandle uint64) bool {
        outHandle = 0UL
        var st = SipAbi.HandleTransferRecv(bootEp, out outHandle)
        while st == -9L {
            var waitIdx uint64 = 0UL
            if SipAbi.WaitSetWait(0UL, bootEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx) != 0L {
                return false
            }
            st = SipAbi.HandleTransferRecv(bootEp, out outHandle)
        }
        return st == 0L && outHandle != 0UL
    }

    /// Runs 8 producer and 8 consumer G# threads exchanging 10,000,000 zero-copy ring messages under preemption.
    /// @param coordVaddr Virtual base address of the mapped coordination VMO.
    public func RunTenMillionBench(coordVaddr uint64) void {
        let coordVmoHandle = SipAbi.ReadU64(coordVaddr + 0x00UL)
        let messagesPerPair = SipAbi.ReadU64(coordVaddr + 0x08UL)
        let workerStubRip = GetWorkerStubAddr()
        SipAbi.WriteU64(coordVaddr + 0x38UL, 0UL)

        var pair uint64 = 0UL
        while pair < PairCount {
            var ringVmo uint64 = 0UL
            let cSt = SipAbi.VmoCreate(RingVmoBytes, out ringVmo)
            if cSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x30UL, 0xDEAD0010UL)
                return
            }

            let ringAddr = RingRegionBase + (pair * RingRegionStride)
            var mappedAddr uint64 = 0UL
            let mSt = SipAbi.VmoMap(0UL, ringVmo, ringAddr, 0UL, RingVmoBytes, SipAbi.ProtReadWrite, out mappedAddr)
            if mSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x30UL, 0xDEAD0011UL)
                return
            }

            var epA uint64 = 0UL
            var epB uint64 = 0UL
            let chSt = SipAbi.ChannelCreate(ringVmo, RingCapacity, out epA, out epB)
            if chSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x30UL, 0xDEAD0012UL)
                return
            }

            let desc = coordVaddr + 0x200UL + (pair * 64UL)
            SipAbi.WriteU64(desc + 0x00UL, ringAddr)
            SipAbi.WriteU64(desc + 0x08UL, epA)
            SipAbi.WriteU64(desc + 0x10UL, epB)
            SipAbi.WriteU64(desc + 0x18UL, 0UL)
            SipAbi.WriteU64(desc + 0x20UL, 0UL)
            SipAbi.WriteU64(desc + 0x28UL, 0UL)
            SipAbi.WriteU64(desc + 0x30UL, 0UL)
            SipAbi.WriteU64(desc + 0x38UL, 0UL)
            pair = pair + 1UL
        }

        SipAbi.MemoryFence()

        var w uint64 = 0UL
        while w < (PairCount * 2UL) {
            var threadHandle uint64 = 0UL
            let spSt = SipAbi.ThreadSpawn(0UL, workerStubRip, 0UL, w, out threadHandle)
            if spSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x30UL, 0xDEAD0013UL)
                return
            }
            SipAbi.WriteU64(coordVaddr + 0x100UL + (w * 8UL), threadHandle)
            w = w + 1UL
        }

        SipAbi.MemoryFence()

        var joinIdx uint64 = 0UL
        let joinSt = SipAbi.WaitSetWait(
            coordVmoHandle,
            0x100UL,
            PairCount * 2UL,
            SipAbi.WaitAll,
            SipAbi.NoDeadline,
            out joinIdx
        )
        if joinSt != 0L {
            SipAbi.WriteU64(coordVaddr + 0x30UL, 0xDEAD0014UL)
            return
        }

        var r uint64 = 0UL
        while r < (PairCount * 2UL) {
            let th = SipAbi.ReadU64(coordVaddr + 0x100UL + (r * 8UL))
            let revSt = SipAbi.CapRevoke(th, 0UL)
            if revSt != 0L {
                let _ = SipAbi.AtomicAddU64(coordVaddr + 0x38UL, 1UL)
            }
            r = r + 1UL
        }

        var totalMsgs uint64 = 0UL
        var totalSignals uint64 = 0UL
        var totalWaits uint64 = 0UL
        var allOk uint64 = 1UL
        var p uint64 = 0UL
        while p < PairCount {
            let desc = coordVaddr + 0x200UL + (p * 64UL)
            let expectedSum = SipAbi.ReadU64(desc + 0x18UL)
            let actualSum = SipAbi.ReadU64(desc + 0x20UL)
            let recvCount = SipAbi.ReadU64(desc + 0x28UL)
            totalMsgs = totalMsgs + recvCount
            totalSignals = totalSignals + SipAbi.ReadU64(desc + 0x30UL)
            totalWaits = totalWaits + SipAbi.ReadU64(desc + 0x38UL)
            if recvCount != messagesPerPair || expectedSum != actualSum {
                allOk = 0UL
            }
            p = p + 1UL
        }

        SipAbi.WriteU64(coordVaddr + 0x10UL, totalMsgs)
        SipAbi.WriteU64(coordVaddr + 0x18UL, allOk)
        SipAbi.WriteU64(coordVaddr + 0x20UL, totalSignals)
        SipAbi.WriteU64(coordVaddr + 0x28UL, totalWaits)
        SipAbi.WriteU64(coordVaddr + 0x30UL, 1UL)
        SipAbi.MemoryFence()
    }

    /// Entry point for each Ring-3 G# producer, consumer, or reap-test worker thread.
    /// @param workerId Worker index (0..7 producers, 8..15 consumers, ReapWorkerId for clean exit).
    @UnmanagedCallersOnly(EntryPoint: "RingBenchWorkerEntry")
    public func WorkerEntry(workerId uint64) void {
        if workerId == ReapWorkerId {
            let _ = SipAbi.ThreadYield()
            return
        }
        let messagesPerPair = SipAbi.ReadU64(CoordBase + 0x08UL)
        if workerId < PairCount {
            RunProducer(workerId, messagesPerPair)
        } else {
            RunConsumer(workerId - PairCount, messagesPerPair)
        }
    }

    /// Produces messageCount checksummed 64-bit messages into pair's shared VMO ring.
    /// @param pair Zero-based channel pair index (0..7).
    /// @param messageCount Number of zero-copy messages to publish.
    public func RunProducer(pair uint64, messageCount uint64) void {
        let desc = CoordBase + 0x200UL + (pair * 64UL)
        let ringBase = SipAbi.ReadU64(desc + 0x00UL)
        let epA = SipAbi.ReadU64(desc + 0x08UL)
        let salt = (pair + 1UL) * 0x9E3779B97F4A7C15UL

        var sum uint64 = 0UL
        var signals uint64 = 0UL
        var waits uint64 = 0UL
        var waitIdx uint64 = 0UL
        var seq uint64 = 0UL

        while seq < messageCount {
            while (seq - SipAbi.ReadU64(ringBase + 0x40UL)) >= RingCapacity {
                SipAbi.WriteU64(ringBase + 0x08UL, 1UL)
                SipAbi.MemoryFence()
                if SipAbi.ReadU64(ringBase + 0x48UL) != 0UL {
                    let sSt = SipAbi.RingSignal(epA)
                    if sSt != 0L {
                        let _ = SipAbi.AtomicAddU64(CoordBase + 0x38UL, 1UL)
                    }
                    signals = signals + 1UL
                }
                if (seq - SipAbi.ReadU64(ringBase + 0x40UL)) < RingCapacity {
                    SipAbi.WriteU64(ringBase + 0x08UL, 0UL)
                    break
                }
                let wSt = SipAbi.WaitSetWait(0UL, epA, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
                if wSt != 0L {
                    let _ = SipAbi.AtomicAddU64(CoordBase + 0x38UL, 1UL)
                }
                SipAbi.WriteU64(ringBase + 0x08UL, 0UL)
                waits = waits + 1UL
            }

            let val = salt ^ (seq * 0x100000001B3UL)
            let slotAddr = ringBase + 0x80UL + ((seq & RingMask) * 8UL)
            SipAbi.WriteU64(slotAddr, val)
            sum = sum + val
            seq = seq + 1UL
            SipAbi.WriteU64(ringBase + 0x00UL, seq)

            if (seq & 255UL) == 0UL || SipAbi.ReadU64(ringBase + 0x48UL) != 0UL {
                SipAbi.MemoryFence()
                let sSt = SipAbi.RingSignal(epA)
                if sSt != 0L {
                    let _ = SipAbi.AtomicAddU64(CoordBase + 0x38UL, 1UL)
                }
                signals = signals + 1UL
            }
        }

        SipAbi.MemoryFence()
        let finalSt = SipAbi.RingSignal(epA)
        if finalSt != 0L {
            let _ = SipAbi.AtomicAddU64(CoordBase + 0x38UL, 1UL)
        }
        signals = signals + 1UL

        SipAbi.WriteU64(desc + 0x18UL, sum)
        let _ = SipAbi.AtomicAddU64(desc + 0x30UL, signals)
        let _ = SipAbi.AtomicAddU64(desc + 0x38UL, waits)
    }

    /// Consumes messageCount 64-bit messages from pair's shared VMO ring and verifies checksum.
    /// @param pair Zero-based channel pair index (0..7).
    /// @param messageCount Number of zero-copy messages to consume.
    public func RunConsumer(pair uint64, messageCount uint64) void {
        let desc = CoordBase + 0x200UL + (pair * 64UL)
        let ringBase = SipAbi.ReadU64(desc + 0x00UL)
        let epB = SipAbi.ReadU64(desc + 0x10UL)

        var sum uint64 = 0UL
        var signals uint64 = 0UL
        var waits uint64 = 0UL
        var waitIdx uint64 = 0UL
        var seq uint64 = 0UL

        while seq < messageCount {
            while SipAbi.ReadU64(ringBase + 0x00UL) <= seq {
                SipAbi.WriteU64(ringBase + 0x48UL, 1UL)
                SipAbi.MemoryFence()
                if SipAbi.ReadU64(ringBase + 0x08UL) != 0UL {
                    let sSt = SipAbi.RingSignal(epB)
                    if sSt != 0L {
                        let _ = SipAbi.AtomicAddU64(CoordBase + 0x38UL, 1UL)
                    }
                    signals = signals + 1UL
                }
                if SipAbi.ReadU64(ringBase + 0x00UL) > seq {
                    SipAbi.WriteU64(ringBase + 0x48UL, 0UL)
                    break
                }
                let wSt = SipAbi.WaitSetWait(0UL, epB, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
                if wSt != 0L {
                    let _ = SipAbi.AtomicAddU64(CoordBase + 0x38UL, 1UL)
                }
                SipAbi.WriteU64(ringBase + 0x48UL, 0UL)
                waits = waits + 1UL
            }

            let slotAddr = ringBase + 0x80UL + ((seq & RingMask) * 8UL)
            let val = SipAbi.ReadU64(slotAddr)
            sum = sum + val
            seq = seq + 1UL
            SipAbi.WriteU64(ringBase + 0x40UL, seq)

            if (seq & 255UL) == 0UL || SipAbi.ReadU64(ringBase + 0x08UL) != 0UL {
                SipAbi.MemoryFence()
                let sSt = SipAbi.RingSignal(epB)
                if sSt != 0L {
                    let _ = SipAbi.AtomicAddU64(CoordBase + 0x38UL, 1UL)
                }
                signals = signals + 1UL
            }
        }

        SipAbi.MemoryFence()
        let finalSt = SipAbi.RingSignal(epB)
        if finalSt != 0L {
            let _ = SipAbi.AtomicAddU64(CoordBase + 0x38UL, 1UL)
        }
        signals = signals + 1UL

        SipAbi.WriteU64(desc + 0x20UL, sum)
        SipAbi.WriteU64(desc + 0x28UL, seq)
        let _ = SipAbi.AtomicAddU64(desc + 0x30UL, signals)
        let _ = SipAbi.AtomicAddU64(desc + 0x38UL, waits)
    }

    /// Signals alive state and triggers a deliberate null-guard page fault so Supervisor.gs receives a FaultRecord.
    /// @param coordVaddr Virtual base address of the worker coordination VMO.
    public func RunForcedCrashWorker(coordVaddr uint64) void {
        let pingEp = SipAbi.ReadU64(coordVaddr + 0x00UL)
        SipAbi.WriteU64(coordVaddr + 0x08UL, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(pingEp)
        let faultVal = SipAbi.ReadU64(0UL)
        SipAbi.WriteU64(coordVaddr + 0x10UL, faultVal)
    }

    /// Writes the respawn verification magic token and signals Supervisor.gs that the replacement worker is healthy.
    /// @param coordVaddr Virtual base address of the respawned worker coordination VMO.
    public func RunRespawnedHealthyWorker(coordVaddr uint64) void {
        let doneEp = SipAbi.ReadU64(coordVaddr + 0x00UL)
        let round = SipAbi.ReadU64(coordVaddr + 0x10UL)
        SipAbi.WriteU64(coordVaddr + 0x08UL, RespawnMagic + round)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(doneEp)
    }

    /// Exercises a real blocking Ring-3 Call 9 WaitSetWait timer deadline and records TimedOut (-9).
    /// @param coordVaddr Virtual base address of the coordination VMO.
    public func RunTimedBlockingWait(coordVaddr uint64) void {
        let delayTicks = SipAbi.ReadU64(coordVaddr + 0x00UL)
        var waitIdx uint64 = 0UL
        let st = SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, delayTicks, out waitIdx)
        if st == -9L {
            SipAbi.WriteU64(coordVaddr + 0x08UL, 1UL)
        } else {
            SipAbi.WriteU64(coordVaddr + 0x08UL, 0xDEAD0040UL)
        }
        SipAbi.MemoryFence()
    }

    /// Spawns, joins, and reaps targetCount worker threads via CapRevoke to prove thread-slot and stack recycling.
    /// @param coordVaddr Virtual base address of the coordination VMO.
    public func RunThreadReapStress(coordVaddr uint64) void {
        let targetCount = SipAbi.ReadU64(coordVaddr + 0x00UL)
        let workerStubRip = GetWorkerStubAddr()
        var reaped uint64 = 0UL
        while reaped < targetCount {
            var th uint64 = 0UL
            let spSt = SipAbi.ThreadSpawn(0UL, workerStubRip, 0UL, ReapWorkerId, out th)
            if spSt != 0L || th == 0UL {
                SipAbi.WriteU64(coordVaddr + 0x10UL, 0xDEAD0050UL)
                return
            }
            var waitIdx uint64 = 0UL
            let wSt = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
            if wSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x10UL, 0xDEAD0051UL)
                return
            }
            let rSt = SipAbi.CapRevoke(th, 0UL)
            if rSt != 0L {
                SipAbi.WriteU64(coordVaddr + 0x10UL, 0xDEAD0052UL)
                return
            }
            reaped = reaped + 1UL
            SipAbi.WriteU64(coordVaddr + 0x08UL, reaped)
        }
        SipAbi.WriteU64(coordVaddr + 0x10UL, 1UL)
        SipAbi.MemoryFence()
    }

    /// Hammers Ring-0 TaskLock syscalls and shared VMO reads continuously across cores until killed by concurrent teardown.
    /// @param coordVaddr Virtual base address of the coordination VMO.
    public func RunTeardownRaceWorker(coordVaddr uint64) void {
        let _ = SipAbi.AtomicAddU64(coordVaddr + 0x08UL, 1UL)
        let sharedReadAddr = SipAbi.ReadU64(coordVaddr + 0x00UL)
        var iter uint64 = 0UL
        while true {
            if sharedReadAddr != 0UL {
                let _ = SipAbi.ReadU64(sharedReadAddr)
            }
            var vmo uint64 = 0UL
            let cSt = SipAbi.VmoCreate(4096UL, out vmo)
            if cSt == 0L && vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            iter = iter + 1UL
            if (iter & 7UL) == 0UL {
                let _ = SipAbi.ThreadYield()
            }
        }
    }
}
