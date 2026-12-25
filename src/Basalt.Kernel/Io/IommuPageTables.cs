using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Io
{
    /// <summary>Fixed holding-pen storage buffering up to 256 destroyed-VMO physical frames awaiting a batched hardware IOTLB invalidation.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct PendingIommuFlushStorage
    {
        /// <summary>4 KB physical frame addresses withheld from <see cref="PhysicalAllocator"/> until hardware IOTLB sync confirms.</summary>
        internal fixed ulong Frames[256];

        /// <summary>One-based owning device identifier associated with each held frame in <see cref="Frames"/>.</summary>
        internal fixed uint FrameDeviceIds[256];

        /// <summary>Distinct one-based device identifiers requiring a batched domain IOTLB invalidation on drain.</summary>
        internal fixed uint DirtyDeviceIds[16];
    }

    /// <summary>Implements IOMMU Second-Level Page Table allocation, mapping, RMRR seeding, permanent hardware frame tracking, and frame quarantine.</summary>
    internal static unsafe partial class IommuDomainStore
    {
        /// <summary>Hard upper cap on destroyed-VMO 4 KB frames buffered before forcing a synchronous hardware IOTLB drain.</summary>
        internal const uint MaxPendingFlushFrames = 256u;

        /// <summary>Hard upper cap on distinct dirty IOMMU devices buffered in the destroyed-VMO holding pen before forcing a drain.</summary>
        internal const uint MaxPendingFlushDevices = 16u;

        /// <summary>Number of 4 KB permanent frame physical address entries stored per linked frame-list page (511 entries plus 1 next-page pointer).</summary>
        private const uint PermFrameEntriesPerPage = 511u;

        /// <summary>Count of permanent boot IOMMU 4 KB hardware frames recorded in the linked permanent frame-list chain.</summary>
        internal static uint PermanentHwFrameCount;

        /// <summary>Physical address of the head 4 KB page in the singly-linked permanent hardware frame-list chain.</summary>
        private static ulong _permListHeadPhys;

        /// <summary>Physical address of the tail 4 KB page in the singly-linked permanent hardware frame-list chain.</summary>
        private static ulong _permListTailPhys;

        /// <summary>Number of entries currently populated in the tail 4 KB permanent frame-list page (0..511).</summary>
        private static uint _permListTailCount;

        /// <summary>Count of unconfirmed 4 KB frames quarantined in <see cref="PhysicalAllocator.QuarantinedBitmapPhys"/> after invalidation timeouts.</summary>
        internal static ulong QuarantinedHwFrameCount;

        /// <summary>Current count of destroyed-VMO 4 KB frames buffered in the holding pen awaiting batched hardware IOTLB invalidation.</summary>
        internal static uint PendingFlushFrameCount;

        /// <summary>Cumulative count of batched holding-pen hardware IOTLB drains executed since boot or test reset.</summary>
        internal static ulong TotalDeferredFlushBatches;

        /// <summary>Cumulative count of destroyed-VMO 4 KB frames drained through the holding pen since boot or test reset.</summary>
        internal static ulong TotalDeferredFlushFrames;

        /// <summary>Exact total count of 4 KB frames currently allocated to permanent IOMMU tables, frame-list chain pages, binding block pages, quarantined frames, pending-flush holding pen frames, and active SLPTs.</summary>
        internal static ulong AllocatedFrameCount;

        /// <summary>Count of distinct dirty devices queued in <see cref="_pendingFlush"/>.</summary>
        private static uint _pendingFlushDirtyDeviceCount;

        /// <summary>Bounded holding pen buffering destroyed-VMO 4 KB frames awaiting hardware IOTLB confirmation.</summary>
        private static PendingIommuFlushStorage _pendingFlush;

        /// <summary>Lowest dirty word index set in the quarantine bitmap when <see cref="QuarantinedHwFrameCount"/> is non-zero.</summary>
        private static int _quarantinedMinWord;

        /// <summary>Highest dirty word index set in the quarantine bitmap when <see cref="QuarantinedHwFrameCount"/> is non-zero.</summary>
        private static int _quarantinedMaxWord;

        /// <summary>Returns the physical address of permanent boot IOMMU hardware frame <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based index below <see cref="PermanentHwFrameCount"/>.</param>
        /// <returns>4 KB physical frame address, or 0 if out of range.</returns>
        internal static ulong GetPermanentHwFramePhys(uint index)
        {
            if (index >= PermanentHwFrameCount || _permListHeadPhys == 0UL)
            {
                return 0UL;
            }
            uint pageIdx = index / PermFrameEntriesPerPage;
            uint slotIdx = index % PermFrameEntriesPerPage;
            ulong curPhys = _permListHeadPhys;
            for (uint p = 0u; p < pageIdx && curPhys != 0UL; p++)
            {
                ulong* pg = (ulong*)PhysicalAllocator.PhysToVirt(curPhys);
                curPhys = pg[PermFrameEntriesPerPage];
            }
            if (curPhys == 0UL)
            {
                return 0UL;
            }
            return ((ulong*)PhysicalAllocator.PhysToVirt(curPhys))[slotIdx];
        }

        /// <summary>Walks every permanent hardware frame and every 4 KB frame-list chain page, marking each unique in <see cref="Audit.KernelAudit"/>.</summary>
        /// <param name="seenWords">Audit uniqueness bitmap words.</param>
        /// <param name="freeWords">Physical allocator free bitmap words.</param>
        /// <param name="usedWords">Active word count in the bitmaps.</param>
        /// <param name="violations">Violation counter incremented on duplicate, free-bit, or invalid frame collisions.</param>
        /// <returns>Exact count of permanent hardware frames plus chain-list metadata pages visited.</returns>
        internal static ulong WalkPermanentUniqueFrames(
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            ulong count = 0UL;
            ulong curPhys = _permListHeadPhys;
            while (curPhys != 0UL)
            {
                MarkSlptFrameUnique(curPhys, seenWords, freeWords, usedWords, ref violations);
                count++;
                ulong* pg = (ulong*)PhysicalAllocator.PhysToVirt(curPhys);
                ulong nextPhys = pg[PermFrameEntriesPerPage];
                uint limit = curPhys == _permListTailPhys ? _permListTailCount : PermFrameEntriesPerPage;
                for (uint i = 0u; i < limit; i++)
                {
                    MarkSlptFrameUnique(pg[i], seenWords, freeWords, usedWords, ref violations);
                    count++;
                }
                curPhys = nextPhys;
            }
            return count;
        }

        /// <summary>Reports whether <paramref name="framePhys"/> is currently quarantined against allocator reuse.</summary>
        /// <param name="framePhys">4 KB-aligned physical frame address.</param>
        /// <returns>True when the frame bit is set in the dynamic quarantine bitmap.</returns>
        internal static bool IsFrameQuarantined(ulong framePhys)
        {
            if (framePhys == 0 || (framePhys & (PhysicalAllocator.Page4K - 1UL)) != 0 || QuarantinedHwFrameCount == 0)
            {
                return false;
            }
            ulong* qWords = PhysicalAllocator.GetQuarantinedBitmapWords();
            if (qWords == null)
            {
                return false;
            }
            if (!PhysicalAllocator.TryPhysToCompactBit(framePhys, out ulong bitIdx))
            {
                return false;
            }
            int wordIdx = (int)(bitIdx >> 6);
            ulong bit = 1UL << (int)(bitIdx & 63UL);
            return (qWords[wordIdx] & bit) != 0UL;
        }

        /// <summary>Walks every quarantined 4 KB physical frame in the dynamic quarantine bitmap and marks it unique in <see cref="Audit.KernelAudit"/>.</summary>
        /// <param name="seenWords">Audit uniqueness bitmap words.</param>
        /// <param name="freeWords">Physical allocator free bitmap words.</param>
        /// <param name="usedWords">Active word count in the bitmaps.</param>
        /// <param name="violations">Violation counter incremented on duplicate, free-bit, or invalid frame collisions.</param>
        /// <returns>Exact count of quarantined 4 KB frames visited.</returns>
        internal static ulong WalkQuarantinedUniqueFrames(
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            ulong* qWords = PhysicalAllocator.GetQuarantinedBitmapWords();
            if (qWords == null || QuarantinedHwFrameCount == 0 || _quarantinedMinWord > _quarantinedMaxWord)
            {
                return 0UL;
            }
            int maxW = _quarantinedMaxWord < PhysicalAllocator.BitmapWordCount ? _quarantinedMaxWord : (PhysicalAllocator.BitmapWordCount - 1);
            ulong count = 0UL;
            for (int w = _quarantinedMinWord; w <= maxW; w++)
            {
                ulong word = qWords[w];
                while (word != 0UL)
                {
                    int bit = KernelPlatform.TrailingZeroCount64(word);
                    ulong phys = PhysicalAllocator.CompactBitToPhys(((ulong)w << 6) + (ulong)bit);
                    MarkSlptFrameUnique(phys, seenWords, freeWords, usedWords, ref violations);
                    count++;
                    word &= word - 1UL;
                }
            }
            return count;
        }

        /// <summary>Records an unconfirmed 4 KB physical frame withheld from physical allocator reuse after an IOMMU timeout.</summary>
        /// <param name="framePhys">4 KB-aligned physical frame address.</param>
        internal static void QuarantineUnconfirmedFrame(ulong framePhys)
        {
            QuarantineFrameInternal(framePhys, alreadyCountedInAllocated: false);
        }

        /// <summary>Records an unconfirmed 4 KB physical frame in the dynamic quarantine bitmap without returning it to <see cref="PhysicalAllocator"/>.</summary>
        /// <param name="framePhys">4 KB-aligned physical frame address.</param>
        /// <param name="alreadyCountedInAllocated">True when the frame is already accounted in <see cref="AllocatedFrameCount"/> (such as an SLPT frame).</param>
        private static void QuarantineFrameInternal(ulong framePhys, bool alreadyCountedInAllocated)
        {
            if (framePhys == 0 || (framePhys & (PhysicalAllocator.Page4K - 1UL)) != 0)
            {
                return;
            }
            ulong* qWords = PhysicalAllocator.GetQuarantinedBitmapWords();
            if (qWords == null)
            {
                return;
            }
            if (!PhysicalAllocator.TryPhysToCompactBit(framePhys, out ulong bitIdx))
            {
                return;
            }
            int wordIdx = (int)(bitIdx >> 6);
            ulong bit = 1UL << (int)(bitIdx & 63UL);
            if ((qWords[wordIdx] & bit) != 0UL)
            {
                return;
            }
            qWords[wordIdx] |= bit;
            PhysicalAllocator.ClearAllocatedBitForQuarantine(bitIdx);
            if (QuarantinedHwFrameCount == 0)
            {
                _quarantinedMinWord = wordIdx;
                _quarantinedMaxWord = wordIdx;
            }
            else
            {
                if (wordIdx < _quarantinedMinWord)
                {
                    _quarantinedMinWord = wordIdx;
                }
                if (wordIdx > _quarantinedMaxWord)
                {
                    _quarantinedMaxWord = wordIdx;
                }
            }
            QuarantinedHwFrameCount++;
            if (!alreadyCountedInAllocated)
            {
                AllocatedFrameCount++;
            }
        }

        /// <summary>Resets permanent hardware frame and quarantine ledgers during boot or host test initialization.</summary>
        /// <param name="freePermanentFrames">True when resetting within the same <see cref="PhysicalAllocator.InitEpoch"/> so previously allocated permanent hardware frames are returned to the allocator.</param>
        private static void ResetPageTableLedgers(bool freePermanentFrames)
        {
            if (freePermanentFrames && _permListHeadPhys != 0UL)
            {
                ulong curPhys = _permListHeadPhys;
                while (curPhys != 0UL)
                {
                    ulong* pg = (ulong*)PhysicalAllocator.PhysToVirt(curPhys);
                    ulong nextPhys = pg[PermFrameEntriesPerPage];
                    uint limit = curPhys == _permListTailPhys ? _permListTailCount : PermFrameEntriesPerPage;
                    for (uint i = 0u; i < limit; i++)
                    {
                        if (pg[i] != 0UL)
                        {
                            PhysicalAllocator.FreeFrame4K(pg[i]);
                        }
                    }
                    PhysicalAllocator.FreeFrame4K(curPhys);
                    curPhys = nextPhys;
                }
            }
            _permListHeadPhys = 0UL;
            _permListTailPhys = 0UL;
            _permListTailCount = 0u;
            PermanentHwFrameCount = 0u;
            AllocatedFrameCount = 0UL;
            ulong* qWords = PhysicalAllocator.GetQuarantinedBitmapWords();
            if (qWords != null && QuarantinedHwFrameCount > 0 && PhysicalAllocator.BitmapWordCount > 0)
            {
                int maxW = _quarantinedMaxWord < PhysicalAllocator.BitmapWordCount ? _quarantinedMaxWord : (PhysicalAllocator.BitmapWordCount - 1);
                for (int w = _quarantinedMinWord; w <= maxW; w++)
                {
                    qWords[w] = 0;
                }
            }
            QuarantinedHwFrameCount = 0;
            _quarantinedMinWord = 0;
            _quarantinedMaxWord = 0;
            fixed (PendingIommuFlushStorage* pf = &_pendingFlush)
            {
                if (freePermanentFrames && PendingFlushFrameCount > 0u)
                {
                    uint pCount = PendingFlushFrameCount <= MaxPendingFlushFrames ? PendingFlushFrameCount : MaxPendingFlushFrames;
                    for (uint i = 0; i < pCount; i++)
                    {
                        if (pf->Frames[i] != 0UL)
                        {
                            PhysicalAllocator.FreeFrame4K(pf->Frames[i]);
                        }
                    }
                }
                for (uint i = 0; i < MaxPendingFlushFrames; i++)
                {
                    pf->Frames[i] = 0UL;
                    pf->FrameDeviceIds[i] = 0u;
                }
                for (uint d = 0; d < MaxPendingFlushDevices; d++)
                {
                    pf->DirtyDeviceIds[d] = 0u;
                }
            }
            PendingFlushFrameCount = 0u;
            _pendingFlushDirtyDeviceCount = 0u;
            TotalDeferredFlushBatches = 0UL;
            TotalDeferredFlushFrames = 0UL;
        }

        /// <summary>Walks every destroyed-VMO 4 KB frame buffered in the pending-flush holding pen and marks it unique in <see cref="Audit.KernelAudit"/>.</summary>
        /// <param name="seenWords">Audit uniqueness bitmap words.</param>
        /// <param name="freeWords">Physical allocator free bitmap words.</param>
        /// <param name="usedWords">Active word count in the bitmaps.</param>
        /// <param name="violations">Violation counter incremented on duplicate, free-bit, or invalid frame collisions.</param>
        /// <returns>Exact count of buffered holding-pen 4 KB frames visited.</returns>
        internal static ulong WalkPendingFlushUniqueFrames(
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            if (PendingFlushFrameCount == 0u)
            {
                return 0UL;
            }
            ulong count = 0UL;
            fixed (PendingIommuFlushStorage* pf = &_pendingFlush)
            {
                uint limit = PendingFlushFrameCount <= MaxPendingFlushFrames ? PendingFlushFrameCount : MaxPendingFlushFrames;
                for (uint i = 0; i < limit; i++)
                {
                    MarkSlptFrameUnique(pf->Frames[i], seenWords, freeWords, usedWords, ref violations);
                    count++;
                }
            }
            return count;
        }

        /// <summary>Records one destroyed-VMO 4 KB backing frame in the bounded holding pen while holding TaskLock and VmoLock.</summary>
        /// <param name="framePhys">4 KB-aligned physical backing frame address.</param>
        /// <param name="deviceId">One-based device identifier awaiting hardware IOTLB invalidation.</param>
        /// <returns>True when the frame was buffered in the holding pen.</returns>
        internal static bool EnqueuePendingFlushFrameLocked(ulong framePhys, uint deviceId)
        {
            if (framePhys == 0UL || (framePhys & (PhysicalAllocator.Page4K - 1UL)) != 0UL || deviceId == 0u || PendingFlushFrameCount >= MaxPendingFlushFrames)
            {
                return false;
            }
            fixed (PendingIommuFlushStorage* pf = &_pendingFlush)
            {
                uint idx = PendingFlushFrameCount;
                pf->Frames[idx] = framePhys;
                pf->FrameDeviceIds[idx] = deviceId;
                PendingFlushFrameCount = idx + 1u;
                AllocatedFrameCount++;
            }
            return true;
        }

        /// <summary>Registers <paramref name="deviceId"/> in the pending-flush dirty device set while holding TaskLock and VmoLock.</summary>
        /// <param name="deviceId">One-based device identifier whose SLPT entries were cleared.</param>
        /// <returns>True when the device is present or added within <see cref="MaxPendingFlushDevices"/>.</returns>
        private static bool RecordPendingFlushDirtyDeviceLocked(uint deviceId)
        {
            if (deviceId == 0u)
            {
                return false;
            }
            fixed (PendingIommuFlushStorage* pf = &_pendingFlush)
            {
                for (uint i = 0; i < _pendingFlushDirtyDeviceCount; i++)
                {
                    if (pf->DirtyDeviceIds[i] == deviceId)
                    {
                        return true;
                    }
                }
                if (_pendingFlushDirtyDeviceCount >= MaxPendingFlushDevices)
                {
                    return false;
                }
                pf->DirtyDeviceIds[_pendingFlushDirtyDeviceCount++] = deviceId;
                return true;
            }
        }

        /// <summary>Checks whether <paramref name="frameCount"/> frames from <paramref name="deviceId"/> fit inside the 256-frame holding pen.</summary>
        /// <param name="frameCount">Number of 4 KB frames to buffer.</param>
        /// <param name="deviceId">One-based dirty device identifier.</param>
        /// <returns>True when buffering would not exceed the 256-frame or 16-device caps.</returns>
        private static bool CanAcceptPendingFlushLocked(uint frameCount, uint deviceId)
        {
            if (frameCount == 0u || frameCount > MaxPendingFlushFrames || (PendingFlushFrameCount + frameCount) > MaxPendingFlushFrames)
            {
                return false;
            }
            fixed (PendingIommuFlushStorage* pf = &_pendingFlush)
            {
                for (uint i = 0; i < _pendingFlushDirtyDeviceCount; i++)
                {
                    if (pf->DirtyDeviceIds[i] == deviceId)
                    {
                        return true;
                    }
                }
            }
            return _pendingFlushDirtyDeviceCount < MaxPendingFlushDevices;
        }

        /// <summary>Synchronously flushes every dirty device in the destroyed-VMO holding pen and frees confirmed frames (or quarantines unconfirmed ones) while acquiring TaskLock and VmoLock.</summary>
        /// <returns>True when every batched hardware IOTLB invalidation confirmed cleanly.</returns>
        internal static bool DrainPendingDestroyedVmoFlushes()
        {
            if (PendingFlushFrameCount == 0u)
            {
                return true;
            }
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                bool ok = DrainPendingDestroyedVmoFlushesLocked();
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return ok;
            }
        }

        /// <summary>Synchronously flushes every dirty device in the destroyed-VMO holding pen and releases confirmed frames while holding TaskLock and VmoLock.</summary>
        /// <returns>True when every hardware IOTLB invalidation confirmed cleanly, or false if any device timed out and its frames were quarantined.</returns>
        internal static bool DrainPendingDestroyedVmoFlushesLocked()
        {
            uint frameCount = PendingFlushFrameCount;
            uint devCount = _pendingFlushDirtyDeviceCount;
            if (frameCount == 0u && devCount == 0u)
            {
                return true;
            }

            bool allOk = true;
            uint* failedDevIds = stackalloc uint[(int)MaxPendingFlushDevices];
            uint failedDevCount = 0u;

            fixed (PendingIommuFlushStorage* pf = &_pendingFlush)
            {
                for (uint d = 0; d < devCount; d++)
                {
                    uint devId = pf->DirtyDeviceIds[d];
                    pf->DirtyDeviceIds[d] = 0u;
                    DeviceDescriptor* dev = GetDevicePtr(devId);
                    if (dev == null || dev->Active == 0 || dev->SlptRootPhys == 0UL)
                    {
                        continue;
                    }
                    bool synced = KernelPlatform.IommuSyncIotlb(dev->UnitIndex, dev->DomainId);
                    if (!synced)
                    {
                        allOk = false;
                        if (failedDevCount < MaxPendingFlushDevices)
                        {
                            failedDevIds[failedDevCount++] = devId;
                        }
                        SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
                        SyncDeviceMsixStateLocked(dev, enable: false);
                        dev->Quarantined = 1u;
                        dev->PermanentlyQuarantined = 1u;
                    }
                }

                for (uint i = 0; i < frameCount; i++)
                {
                    ulong phys = pf->Frames[i];
                    uint ownerDev = pf->FrameDeviceIds[i];
                    pf->Frames[i] = 0UL;
                    pf->FrameDeviceIds[i] = 0u;
                    if (phys == 0UL)
                    {
                        continue;
                    }
                    bool devFailed = false;
                    for (uint f = 0; f < failedDevCount; f++)
                    {
                        if (failedDevIds[f] == ownerDev)
                        {
                            devFailed = true;
                            break;
                        }
                    }
                    if (devFailed)
                    {
                        QuarantineFrameInternal(phys, alreadyCountedInAllocated: true);
                    }
                    else
                    {
                        PhysicalAllocator.FreeFrame4K(phys);
                        if (AllocatedFrameCount > 0UL)
                        {
                            AllocatedFrameCount--;
                        }
                    }
                }
            }

            PendingFlushFrameCount = 0u;
            _pendingFlushDirtyDeviceCount = 0u;
            TotalDeferredFlushBatches++;
            TotalDeferredFlushFrames += frameCount;
            return allOk;
        }

        /// <summary>Records one permanent 4 KB physical frame owned by boot IOMMU hardware tables in a dynamically chained 4 KB frame-list page sequence.</summary>
        /// <param name="framePhys">4 KB-aligned physical frame address allocated from <see cref="PhysicalAllocator"/>.</param>
        /// <returns>True when the frame was recorded cleanly, or false on invalid input or out-of-memory allocating a chain page.</returns>
        internal static bool RegisterPermanentHardwareFrame(ulong framePhys)
        {
            if (framePhys == 0UL || (framePhys & (PhysicalAllocator.Page4K - 1UL)) != 0UL)
            {
                return false;
            }
            if (_permListTailPhys == 0UL || _permListTailCount >= PermFrameEntriesPerPage)
            {
                ulong newPagePhys = PhysicalAllocator.AllocZeroFrame4K();
                if (newPagePhys == 0UL)
                {
                    return false;
                }
                if (_permListHeadPhys == 0UL)
                {
                    _permListHeadPhys = newPagePhys;
                }
                else
                {
                    ulong* oldTail = (ulong*)PhysicalAllocator.PhysToVirt(_permListTailPhys);
                    oldTail[PermFrameEntriesPerPage] = newPagePhys;
                }
                _permListTailPhys = newPagePhys;
                _permListTailCount = 0u;
                AllocatedFrameCount++;
            }
            ulong* tail = (ulong*)PhysicalAllocator.PhysToVirt(_permListTailPhys);
            tail[_permListTailCount++] = framePhys;
            PermanentHwFrameCount++;
            AllocatedFrameCount++;
            return true;
        }

        /// <summary>Rolls back all permanent hardware frames and newly appended chain-list pages added after a saved checkpoint.</summary>
        /// <param name="savedHeadPhys">Saved head chain page physical address prior to the failed operation.</param>
        /// <param name="savedTailPhys">Saved tail chain page physical address prior to the failed operation.</param>
        /// <param name="savedTailCount">Saved populated entry count inside <paramref name="savedTailPhys"/>.</param>
        private static void RollbackPermanentHardwareFrames(ulong savedHeadPhys, ulong savedTailPhys, uint savedTailCount)
        {
            if (savedHeadPhys == 0UL)
            {
                ulong curPhys = _permListHeadPhys;
                while (curPhys != 0UL)
                {
                    ulong* pg = (ulong*)PhysicalAllocator.PhysToVirt(curPhys);
                    ulong nextPhys = pg[PermFrameEntriesPerPage];
                    uint limit = curPhys == _permListTailPhys ? _permListTailCount : PermFrameEntriesPerPage;
                    for (uint i = 0u; i < limit; i++)
                    {
                        if (pg[i] != 0UL)
                        {
                            PhysicalAllocator.FreeFrame4K(pg[i]);
                            if (PermanentHwFrameCount > 0u)
                            {
                                PermanentHwFrameCount--;
                            }
                            if (AllocatedFrameCount > 0UL)
                            {
                                AllocatedFrameCount--;
                            }
                        }
                    }
                    PhysicalAllocator.FreeFrame4K(curPhys);
                    if (AllocatedFrameCount > 0UL)
                    {
                        AllocatedFrameCount--;
                    }
                    curPhys = nextPhys;
                }
                _permListHeadPhys = 0UL;
                _permListTailPhys = 0UL;
                _permListTailCount = 0u;
                return;
            }

            ulong* savedTail = (ulong*)PhysicalAllocator.PhysToVirt(savedTailPhys);
            uint savedLimit = _permListTailPhys == savedTailPhys ? _permListTailCount : PermFrameEntriesPerPage;
            for (uint i = savedTailCount; i < savedLimit; i++)
            {
                if (savedTail[i] != 0UL)
                {
                    PhysicalAllocator.FreeFrame4K(savedTail[i]);
                    savedTail[i] = 0UL;
                    if (PermanentHwFrameCount > 0u)
                    {
                        PermanentHwFrameCount--;
                    }
                    if (AllocatedFrameCount > 0UL)
                    {
                        AllocatedFrameCount--;
                    }
                }
            }

            ulong extraPhys = savedTail[PermFrameEntriesPerPage];
            savedTail[PermFrameEntriesPerPage] = 0UL;
            while (extraPhys != 0UL)
            {
                ulong* pg = (ulong*)PhysicalAllocator.PhysToVirt(extraPhys);
                ulong nextPhys = pg[PermFrameEntriesPerPage];
                uint limit = extraPhys == _permListTailPhys ? _permListTailCount : PermFrameEntriesPerPage;
                for (uint i = 0u; i < limit; i++)
                {
                    if (pg[i] != 0UL)
                    {
                        PhysicalAllocator.FreeFrame4K(pg[i]);
                        if (PermanentHwFrameCount > 0u)
                        {
                            PermanentHwFrameCount--;
                        }
                        if (AllocatedFrameCount > 0UL)
                        {
                            AllocatedFrameCount--;
                        }
                    }
                }
                PhysicalAllocator.FreeFrame4K(extraPhys);
                if (AllocatedFrameCount > 0UL)
                {
                    AllocatedFrameCount--;
                }
                extraPhys = nextPhys;
            }

            _permListTailPhys = savedTailPhys;
            _permListTailCount = savedTailCount;
        }

        /// <summary>Builds a permanent 1-to-1 VT-d or AMD-Vi SLPT hierarchy covering all firmware unity regions applicable to <paramref name="dev"/>, rolling back all allocated frames on failure.</summary>
        /// <param name="dev">Discovered device descriptor with <see cref="DeviceDescriptor.HasRmrr"/> set.</param>
        /// <param name="backendKind">Hardware IOMMU backend kind determining page-table entry bit layout.</param>
        /// <param name="slptLevels">Number of SLPT page-table levels (3, 4, or 5).</param>
        /// <param name="coherent">True when hardware IOMMU page walks snoop CPU caches.</param>
        /// <param name="outRootPhys">Receives the permanent 4 KB SLPT root physical address on success.</param>
        /// <returns>True when every unity region for <paramref name="dev"/> was mapped 1-to-1 cleanly.</returns>
        internal static bool TryBuildPermanentRmrrSlpt(DeviceDescriptor* dev, IommuBackendKind backendKind, int slptLevels, bool coherent, out ulong outRootPhys)
        {
            outRootPhys = 0UL;
            if (dev == null || dev->Active == 0 || dev->HasRmrr == 0)
            {
                return false;
            }
            if (dev->RmrrSlptRootPhys != 0UL)
            {
                outRootPhys = dev->RmrrSlptRootPhys;
                return true;
            }

            for (uint r = 0; r < AcpiIommu.RmrrRegionCount; r++)
            {
                DmarRmrrRegion* region = AcpiIommu.GetRmrrRegion(r);
                if (!AcpiIommu.DoesRmrrApplyToBdf(region, dev->Segment, dev->Bdf))
                {
                    continue;
                }
                if (region->LimitPhys < region->BasePhys)
                {
                    return false;
                }
            }

            ulong savedHeadPhys = _permListHeadPhys;
            ulong savedTailPhys = _permListTailPhys;
            uint savedTailCount = _permListTailCount;

            ulong rootPhys = PhysicalAllocator.AllocZeroFrame4K();
            if (rootPhys == 0UL)
            {
                return false;
            }
            if (!RegisterPermanentHardwareFrame(rootPhys))
            {
                PhysicalAllocator.FreeFrame4K(rootPhys);
                RollbackPermanentHardwareFrames(savedHeadPhys, savedTailPhys, savedTailCount);
                return false;
            }

            int levels = slptLevels == 3 ? 3 : (slptLevels == 5 ? 5 : 4);
            for (uint r = 0; r < AcpiIommu.RmrrRegionCount; r++)
            {
                DmarRmrrRegion* region = AcpiIommu.GetRmrrRegion(r);
                if (!AcpiIommu.DoesRmrrApplyToBdf(region, dev->Segment, dev->Bdf))
                {
                    continue;
                }
                ulong startPage = region->BasePhys & ~0xFFFUL;
                ulong endPage = region->LimitPhys & ~0xFFFUL;
                ulong pageCount = ((endPage - startPage) >> 12) + 1UL;
                for (ulong p = 0; p < pageCount; p++)
                {
                    ulong phys = startPage + (p << 12);
                    if (!MapPermanentRmrrPage4K(rootPhys, backendKind, levels, coherent, phys))
                    {
                        RollbackPermanentHardwareFrames(savedHeadPhys, savedTailPhys, savedTailCount);
                        return false;
                    }
                }
            }

            dev->RmrrSlptRootPhys = rootPhys;
            outRootPhys = rootPhys;
            return true;
        }

        /// <summary>Maps one 4 KB 1-to-1 VT-d RMRR or AMD-Vi IVMD leaf inside a permanent SLPT tree tracked in the permanent frame list.</summary>
        /// <param name="rootPhys">Permanent SLPT root physical address.</param>
        /// <param name="backendKind">Hardware IOMMU backend kind determining page-table entry bit layout.</param>
        /// <param name="slptLevels">Number of SLPT levels (3, 4, or 5).</param>
        /// <param name="coherent">True when IOMMU page walks snoop CPU caches.</param>
        /// <param name="phys">4 KB-aligned physical address mapped at identical IOVA.</param>
        /// <returns>True when the 1-to-1 leaf entry was installed.</returns>
        private static bool MapPermanentRmrrPage4K(ulong rootPhys, IommuBackendKind backendKind, int slptLevels, bool coherent, ulong phys)
        {
            ulong curTablePhys = rootPhys;
            for (int level = slptLevels; level > 1; level--)
            {
                int shift = 12 + ((level - 1) * 9);
                int idx = (int)((phys >> shift) & 0x1FFUL);
                ulong* table = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                ulong entry = table[idx];
                bool present = backendKind == IommuBackendKind.AmdVi
                    ? ((entry & 1UL) != 0UL)
                    : (backendKind == IommuBackendKind.ArmSmmuV3 ? ((entry & 3UL) == 3UL) : ((entry & 3UL) != 0UL));
                if (!present)
                {
                    ulong childPhys = PhysicalAllocator.AllocZeroFrame4K();
                    if (childPhys == 0UL)
                    {
                        return false;
                    }
                    if (!RegisterPermanentHardwareFrame(childPhys))
                    {
                        PhysicalAllocator.FreeFrame4K(childPhys);
                        return false;
                    }
                    int nextLevel = level - 1;
                    ulong dirBits = backendKind == IommuBackendKind.AmdVi
                        ? (1UL | ((ulong)(nextLevel & 7) << 9) | (1UL << 61) | (1UL << 62))
                        : 0x3UL;
                    table[idx] = (childPhys & PageTables.AddrMask) | dirBits;
                    KernelPlatform.FlushCacheLineIfNeeded((ulong)(table + idx), coherent);
                    curTablePhys = childPhys;
                }
                else
                {
                    curTablePhys = entry & PageTables.AddrMask;
                }
            }

            int leafIdx = (int)((phys >> 12) & 0x1FFUL);
            ulong* leafTable = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
            ulong leafBits = backendKind == IommuBackendKind.AmdVi
                ? (1UL | (1UL << 61) | (1UL << 62))
                : (backendKind == IommuBackendKind.ArmSmmuV3
                    ? (0x3UL | (1UL << 2) | (1UL << 6) | (1UL << 10) | (1UL << 11) | (3UL << 53))
                    : 0x3UL);
            leafTable[leafIdx] = (phys & PageTables.AddrMask) | leafBits;
            KernelPlatform.FlushCacheLineIfNeeded((ulong)(leafTable + leafIdx), coherent);
            return true;
        }

        /// <summary>Looks up a non-quarantined RMRR device's permanent fallback SLPT root for seamless hardware context continuity.</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="domainId">Receives the device's hardware IOMMU domain identifier.</param>
        /// <param name="rmrrRootPhys">Receives the permanent 4 KB RMRR SLPT root physical address.</param>
        /// <returns>True when the endpoint should revert to its permanent RMRR SLPT rather than not-present.</returns>
        internal static bool TryGetDeviceRmrrFallback(ushort segment, ushort bdf, out ushort domainId, out ulong rmrrRootPhys)
        {
            domainId = 0;
            rmrrRootPhys = 0UL;
            uint devId = FindDeviceByBdf(segment, bdf);
            if (devId == 0)
            {
                return false;
            }
            DeviceDescriptor* dev = GetDevicePtr(devId);
            if (dev == null ||
                dev->Active == 0 ||
                dev->HasRmrr == 0 ||
                dev->RmrrSlptRootPhys == 0UL ||
                dev->Quarantined != 0 ||
                dev->PermanentlyQuarantined != 0)
            {
                return false;
            }
            domainId = dev->DomainId;
            rmrrRootPhys = dev->RmrrSlptRootPhys;
            return true;
        }

        /// <summary>Seeds 1-to-1 RMRR page translations inside a freshly allocated active device SLPT root.</summary>
        /// <param name="dev">Target RMRR device descriptor.</param>
        /// <param name="slptRootPhys">Freshly allocated active SLPT root physical address.</param>
        /// <param name="quotaGroupId">Optional quota group charged for allocated intermediate SLPT frames.</param>
        /// <returns>True when every applicable RMRR page was mapped.</returns>
        private static bool SeedActiveSlptRmrrMappings(DeviceDescriptor* dev, ulong slptRootPhys, uint quotaGroupId = 0u)
        {
            for (uint r = 0; r < AcpiIommu.RmrrRegionCount; r++)
            {
                DmarRmrrRegion* region = AcpiIommu.GetRmrrRegion(r);
                if (!AcpiIommu.DoesRmrrApplyToBdf(region, dev->Segment, dev->Bdf))
                {
                    continue;
                }
                ulong startPage = region->BasePhys & ~0xFFFUL;
                ulong endPage = region->LimitPhys & ~0xFFFUL;
                if (endPage < startPage)
                {
                    continue;
                }
                ulong pageCount = ((endPage - startPage) >> 12) + 1UL;
                for (ulong p = 0; p < pageCount; p++)
                {
                    ulong phys = startPage + (p << 12);
                    if (!MapSlpt4K(slptRootPhys, phys, phys, DmaRights.ReadWrite, slptFrameCount: &dev->SlptFrameCount, isDeviceMmio: BackendKind == IommuBackendKind.ArmSmmuV3, quotaGroupId: quotaGroupId))
                    {
                        return false;
                    }
                }
            }
            return true;
        }

        /// <summary>Resolves the hardware SLPT root physical address for a VT-d unit from a 4-level or 5-level software SLPT root.</summary>
        /// <param name="softwareRootPhys">4 KB physical address of the software SLPT root table.</param>
        /// <param name="unitAgaw">Target unit AW encoding (1 for 3-level 39-bit, 2 for 4-level 48-bit, 3 for 5-level 57-bit).</param>
        /// <param name="softwareLevels">Software SLPT depth (defaults to active <see cref="SlptLevels"/> when 0).</param>
        /// <returns>4 KB physical root address matching <paramref name="unitAgaw"/>, or 0 if unmapped.</returns>
        internal static ulong ResolveVtdUnitSlptRoot(ulong softwareRootPhys, byte unitAgaw, int softwareLevels = 0)
        {
            if (softwareRootPhys == 0UL)
            {
                return 0UL;
            }
            int swLevels = softwareLevels != 0 ? softwareLevels : (SlptLevels != 0 ? SlptLevels : 4);
            int targetLevels = unitAgaw == 1 ? 3 : (unitAgaw == 3 ? 5 : 4);
            ulong curPhys = softwareRootPhys & PageTables.AddrMask;
            if (targetLevels > swLevels)
            {
                return 0UL;
            }
            for (int d = swLevels; d > targetLevels; d--)
            {
                ulong entry0 = *(ulong*)KernelPlatform.PhysToVirt(curPhys);
                if ((entry0 & 1UL) == 0UL)
                {
                    return 0UL;
                }
                curPhys = entry0 & PageTables.AddrMask;
            }
            return curPhys;
        }

        /// <summary>Allocates one zeroed 4 KB SLPT frame, charging <paramref name="quotaGroupId"/> and incrementing <see cref="AllocatedFrameCount"/>.</summary>
        /// <param name="quotaGroupId">Optional quota group identifier charged for the allocated frame.</param>
        /// <returns>4 KB physical frame address, or 0 on allocation or quota failure.</returns>
        private static ulong AllocSlptFrame(uint quotaGroupId = 0u)
        {
            if (quotaGroupId != 0u && !TaskQuotaStore.TryChargeFramesLocked(quotaGroupId, 1UL))
            {
                return 0UL;
            }
            ulong phys = PhysicalAllocator.AllocZeroFrame4K();
            if (phys == 0UL)
            {
                if (quotaGroupId != 0u)
                {
                    TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                }
                return 0UL;
            }
            AllocatedFrameCount++;
            return phys;
        }

        /// <summary>Frees one 4 KB SLPT frame, refunding <paramref name="quotaGroupId"/> and decrementing <see cref="AllocatedFrameCount"/>.</summary>
        /// <param name="phys">4 KB physical frame address.</param>
        /// <param name="quotaGroupId">Optional quota group identifier to refund.</param>
        private static void FreeSlptFrame(ulong phys, uint quotaGroupId = 0u)
        {
            if (phys != 0)
            {
                PhysicalAllocator.FreeFrame4K(phys);
                if (AllocatedFrameCount > 0)
                {
                    AllocatedFrameCount--;
                }
                if (quotaGroupId != 0u)
                {
                    TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                }
            }
        }

        /// <summary>Maps one 4 KB physical page at <paramref name="iova"/> inside a VT-d, AMD-Vi, or ARM SMMUv3 translation table.</summary>
        /// <param name="rootPhys">Physical address of the SLPT root table.</param>
        /// <param name="iova">4 KB-aligned I/O virtual address.</param>
        /// <param name="framePhys">4 KB-aligned physical backing frame address.</param>
        /// <param name="rights">Requested DMA read/write permissions.</param>
        /// <param name="slptFrameCount">Optional per-device counter incremented when allocating intermediate SLPT frames.</param>
        /// <param name="isDeviceMmio">True when mapping a device doorbell page such as GITS_TRANSLATER with Device-nGnRnE attributes.</param>
        /// <param name="quotaGroupId">Optional quota group identifier charged for allocated intermediate SLPT frames.</param>
        /// <returns>True when the leaf entry was written successfully.</returns>
        internal static bool MapSlpt4K(ulong rootPhys, ulong iova, ulong framePhys, DmaRights rights, uint* slptFrameCount = null, bool isDeviceMmio = false, uint quotaGroupId = 0u)
        {
            ulong curTablePhys = rootPhys;
            for (int level = SlptLevels; level > 1; level--)
            {
                int shift = 12 + ((level - 1) * 9);
                int idx = (int)((iova >> shift) & 0x1FFUL);
                ulong* table = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                ulong entry = table[idx];
                if (!IsSlptEntryPresent(entry))
                {
                    ulong childPhys = AllocSlptFrame(quotaGroupId);
                    if (childPhys == 0)
                    {
                        return false;
                    }
                    if (slptFrameCount != null)
                    {
                        (*slptFrameCount)++;
                    }
                    table[idx] = FormatSlptDirEntry(childPhys, level - 1);
                    KernelPlatform.FlushCacheLineIfNeeded((ulong)(table + idx), IsPageWalkCoherent);
                    curTablePhys = childPhys;
                }
                else
                {
                    if (level == 2 && IsSlpt2MLeaf(entry))
                    {
                        return false;
                    }
                    curTablePhys = entry & PageTables.AddrMask;
                }
            }

            int leafIdx = (int)((iova >> 12) & 0x1FFUL);
            ulong* leafTable = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
            leafTable[leafIdx] = FormatSlptLeafEntry(framePhys, rights, isDeviceMmio);
            KernelPlatform.FlushCacheLineIfNeeded((ulong)(leafTable + leafIdx), IsPageWalkCoherent);
            return true;
        }

        /// <summary>Maps one verified contiguous 2 MB superpage leaf at <paramref name="iova"/> inside a VT-d, AMD-Vi, or ARM SMMUv3 SLPT.</summary>
        /// <param name="rootPhys">Physical address of the SLPT root table.</param>
        /// <param name="iova">2 MB-aligned I/O virtual address.</param>
        /// <param name="basePhys">2 MB-aligned contiguous physical base address owned by one VMO.</param>
        /// <param name="rights">Uniform hardware DMA read/write permissions for the full 2 MB range.</param>
        /// <param name="slptFrameCount">Optional per-device counter incremented when allocating intermediate SLPT frames.</param>
        /// <param name="quotaGroupId">Optional quota group identifier charged for allocated intermediate SLPT frames.</param>
        /// <returns>True when the 2 MB superpage leaf was installed cleanly without colliding with an existing PD entry.</returns>
        internal static bool MapSlpt2M(ulong rootPhys, ulong iova, ulong basePhys, DmaRights rights, uint* slptFrameCount = null, uint quotaGroupId = 0u)
        {
            if (rootPhys == 0UL || (iova & (PageTables.Page2M - 1UL)) != 0UL || (basePhys & (PageTables.Page2M - 1UL)) != 0UL)
            {
                return false;
            }
            ulong curTablePhys = rootPhys;
            for (int level = SlptLevels; level > 2; level--)
            {
                int shift = 12 + ((level - 1) * 9);
                int idx = (int)((iova >> shift) & 0x1FFUL);
                ulong* table = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                ulong entry = table[idx];
                if (!IsSlptEntryPresent(entry))
                {
                    ulong childPhys = AllocSlptFrame(quotaGroupId);
                    if (childPhys == 0UL)
                    {
                        return false;
                    }
                    if (slptFrameCount != null)
                    {
                        (*slptFrameCount)++;
                    }
                    table[idx] = FormatSlptDirEntry(childPhys, level - 1);
                    KernelPlatform.FlushCacheLineIfNeeded((ulong)(table + idx), IsPageWalkCoherent);
                    curTablePhys = childPhys;
                }
                else
                {
                    curTablePhys = entry & PageTables.AddrMask;
                }
            }

            int pdIdx = (int)((iova >> 21) & 0x1FFUL);
            ulong* pdTable = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
            if (IsSlptEntryPresent(pdTable[pdIdx]) || IsSlpt2MLeaf(pdTable[pdIdx]))
            {
                return false;
            }
            pdTable[pdIdx] = FormatSlpt2MLeafEntry(basePhys, rights);
            KernelPlatform.FlushCacheLineIfNeeded((ulong)(pdTable + pdIdx), IsPageWalkCoherent);
            return true;
        }

        /// <summary>Atomically splits a present 2 MB superpage leaf covering <paramref name="iova"/> into 512 equivalent 4 KB SLPT leaves.</summary>
        /// <param name="rootPhys">Physical address of the SLPT root table.</param>
        /// <param name="iova">Any IOVA inside the target 2 MB superpage.</param>
        /// <param name="slptFrameCount">Optional per-device SLPT frame counter incremented for the new Level-1 table.</param>
        /// <param name="quotaGroupId">Optional quota group identifier charged for the new Level-1 table.</param>
        /// <returns>True when the 2 MB leaf was replaced with a 512-entry 4 KB leaf table.</returns>
        internal static bool SplitSlpt2MTo4K(ulong rootPhys, ulong iova, uint* slptFrameCount = null, uint quotaGroupId = 0u)
        {
            if (rootPhys == 0UL)
            {
                return false;
            }
            ulong curTablePhys = rootPhys;
            for (int level = SlptLevels; level > 2; level--)
            {
                int shift = 12 + ((level - 1) * 9);
                int idx = (int)((iova >> shift) & 0x1FFUL);
                ulong* table = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                ulong entry = table[idx];
                if (!IsSlptEntryPresent(entry))
                {
                    return false;
                }
                curTablePhys = entry & PageTables.AddrMask;
            }

            int pdIdx = (int)((iova >> 21) & 0x1FFUL);
            ulong* pdTable = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
            ulong pdEntry = pdTable[pdIdx];
            if (!IsSlpt2MLeaf(pdEntry))
            {
                return false;
            }

            ulong ptPhys = AllocSlptFrame(quotaGroupId);
            if (ptPhys == 0UL)
            {
                return false;
            }
            ulong basePhys = ExtractSlpt2MPhys(pdEntry);
            DmaRights rights = ExtractSlpt2MRights(pdEntry);
            ulong* ptTable = (ulong*)KernelPlatform.PhysToVirt(ptPhys);
            for (uint p = 0; p < 512u; p++)
            {
                ptTable[p] = FormatSlptLeafEntry(basePhys + ((ulong)p * PageTables.Page4K), rights, isDeviceMmio: false);
            }
            if (!IsPageWalkCoherent)
            {
                for (ulong off = 0UL; off < PageTables.Page4K; off += 64UL)
                {
                    KernelPlatform.FlushCacheLineIfNeeded((ulong)((byte*)ptTable + off), coherent: false);
                }
            }
            pdTable[pdIdx] = FormatSlptDirEntry(ptPhys, 1);
            KernelPlatform.FlushCacheLineIfNeeded((ulong)(pdTable + pdIdx), IsPageWalkCoherent);
            if (slptFrameCount != null)
            {
                (*slptFrameCount)++;
            }
            return true;
        }

        /// <summary>Unmaps a contiguous IOVA range across 4 KB and 2 MB SLPT leaves, splitting any partially overlapping 2 MB leaf atomically.</summary>
        /// <param name="rootPhys">Physical address of the SLPT root table.</param>
        /// <param name="startIova">4 KB-aligned starting IOVA.</param>
        /// <param name="pageCount">Number of 4 KB pages to unmap.</param>
        /// <param name="slptFrameCount">Optional per-device SLPT frame counter updated if a 2 MB split allocates a leaf table.</param>
        /// <param name="quotaGroupId">Optional quota group identifier charged if a 2 MB split allocates a leaf table.</param>
        /// <param name="touched2MLeaf">Receives true whenever a 2 MB superpage leaf was cleared or split and requires domain-wide IOTLB flush.</param>
        /// <returns>True if at least one present entry was cleared.</returns>
        internal static bool UnmapSlptRange(
            ulong rootPhys,
            ulong startIova,
            uint pageCount,
            uint* slptFrameCount,
            uint quotaGroupId,
            out bool touched2MLeaf)
        {
            touched2MLeaf = false;
            if (rootPhys == 0UL || pageCount == 0u)
            {
                return false;
            }
            bool anyCleared = false;
            uint p = 0u;
            while (p < pageCount)
            {
                ulong curIova = startIova + ((ulong)p * PageTables.Page4K);
                ulong curTablePhys = rootPhys;
                bool foundPd = true;
                for (int level = SlptLevels; level > 2; level--)
                {
                    int shift = 12 + ((level - 1) * 9);
                    int idx = (int)((curIova >> shift) & 0x1FFUL);
                    ulong* table = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                    ulong entry = table[idx];
                    if (!IsSlptEntryPresent(entry))
                    {
                        foundPd = false;
                        break;
                    }
                    curTablePhys = entry & PageTables.AddrMask;
                }
                if (!foundPd)
                {
                    uint pagesLeftIn2M = 512u - (uint)((curIova >> 12) & 0x1FFUL);
                    uint skip = (pageCount - p) < pagesLeftIn2M ? (pageCount - p) : pagesLeftIn2M;
                    p += skip;
                    continue;
                }

                int pdIdx = (int)((curIova >> 21) & 0x1FFUL);
                ulong* pdTable = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                ulong pdEntry = pdTable[pdIdx];
                if (IsSlpt2MLeaf(pdEntry))
                {
                    if ((curIova & (PageTables.Page2M - 1UL)) == 0UL && (pageCount - p) >= 512u)
                    {
                        touched2MLeaf = true;
                        pdTable[pdIdx] = 0UL;
                        KernelPlatform.FlushCacheLineIfNeeded((ulong)(pdTable + pdIdx), IsPageWalkCoherent);
                        anyCleared = true;
                        p += 512u;
                        continue;
                    }
                    if (!SplitSlpt2MTo4K(rootPhys, curIova, slptFrameCount, quotaGroupId))
                    {
                        return anyCleared;
                    }
                    touched2MLeaf = true;
                }

                if (UnmapSlpt4K(rootPhys, curIova))
                {
                    anyCleared = true;
                }
                p++;
            }
            return anyCleared;
        }

        /// <summary>Unlinks empty SLPT leaf page tables covering [<paramref name="startIova"/>, <paramref name="startIova"/> + <paramref name="pageCount"/> * 4 KB) so the caller can flush IOTLB before freeing or quarantining them.</summary>
        /// <param name="rootPhys">Physical address of the SLPT root table.</param>
        /// <param name="startIova">4 KB-aligned starting IOVA.</param>
        /// <param name="pageCount">Number of 4 KB pages unbound.</param>
        /// <param name="slptFrameCount">Per-device counter of non-root SLPT frames.</param>
        /// <param name="outFrames">Output buffer receiving unlinked 4 KB leaf table physical addresses.</param>
        /// <param name="maxFrames">Maximum number of frame addresses that fit in <paramref name="outFrames"/>.</param>
        /// <returns>Count of unlinked SLPT leaf table frames written to <paramref name="outFrames"/>.</returns>
        private static uint UnlinkEmptySlptLeafTablesInRange(
            ulong rootPhys,
            ulong startIova,
            uint pageCount,
            uint* slptFrameCount,
            ulong* outFrames,
            uint maxFrames)
        {
            if (rootPhys == 0 || pageCount == 0 || slptFrameCount == null || *slptFrameCount <= 64u || outFrames == null || maxFrames == 0u)
            {
                return 0u;
            }
            ulong endIova = startIova + ((ulong)pageCount * PageTables.Page4K);
            ulong cur = startIova & ~(PageTables.Page2M - 1UL);
            uint unlinked = 0u;
            while (cur < endIova && unlinked < maxFrames && *slptFrameCount > 64u)
            {
                ulong curTablePhys = rootPhys;
                bool foundParent = true;
                for (int level = SlptLevels; level > 2; level--)
                {
                    int shift = 12 + ((level - 1) * 9);
                    int idx = (int)((cur >> shift) & 0x1FFUL);
                    ulong* table = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                    ulong entry = table[idx];
                    if (!IsSlptEntryPresent(entry))
                    {
                        foundParent = false;
                        break;
                    }
                    curTablePhys = entry & PageTables.AddrMask;
                }
                if (foundParent)
                {
                    int pdIdx = (int)((cur >> 21) & 0x1FFUL);
                    ulong* pdTable = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                    ulong pdEntry = pdTable[pdIdx];
                    if (IsSlptEntryPresent(pdEntry) && !IsSlpt2MLeaf(pdEntry))
                    {
                        ulong leafPhys = pdEntry & PageTables.AddrMask;
                        ulong* leafTable = (ulong*)KernelPlatform.PhysToVirt(leafPhys);
                        bool empty = true;
                        for (int e = 0; e < 512; e++)
                        {
                            if (IsSlptEntryPresent(leafTable[e]))
                            {
                                empty = false;
                                break;
                            }
                        }
                        if (empty)
                        {
                            pdTable[pdIdx] = 0UL;
                            KernelPlatform.FlushCacheLineIfNeeded((ulong)(pdTable + pdIdx), IsPageWalkCoherent);
                            outFrames[unlinked++] = leafPhys;
                            if (*slptFrameCount > 0u)
                            {
                                (*slptFrameCount)--;
                            }
                        }
                    }
                }
                cur += PageTables.Page2M;
            }
            return unlinked;
        }

        /// <summary>Clears one 4 KB leaf entry at <paramref name="iova"/> inside a device Second-Level Page Table.</summary>
        /// <param name="rootPhys">Physical address of the SLPT root table.</param>
        /// <param name="iova">4 KB-aligned I/O virtual address to unmap.</param>
        /// <returns>True if a present leaf entry was cleared.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool UnmapSlpt4K(ulong rootPhys, ulong iova)
        {
            ulong curTablePhys = rootPhys;
            for (int level = SlptLevels; level > 1; level--)
            {
                int shift = 12 + ((level - 1) * 9);
                int idx = (int)((iova >> shift) & 0x1FFUL);
                ulong* table = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                ulong entry = table[idx];
                if (level == 2 && IsSlpt2MLeaf(entry))
                {
                    return false;
                }
                if (!IsSlptEntryPresent(entry))
                {
                    return false;
                }
                curTablePhys = entry & PageTables.AddrMask;
            }

            int leafIdx = (int)((iova >> 12) & 0x1FFUL);
            ulong* leafTable = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
            if (!IsSlptEntryPresent(leafTable[leafIdx]))
            {
                return false;
            }
            leafTable[leafIdx] = 0UL;
            KernelPlatform.FlushCacheLineIfNeeded((ulong)(leafTable + leafIdx), IsPageWalkCoherent);
            return true;
        }

        /// <summary>Resolves <paramref name="iova"/> inside <paramref name="rootPhys"/> to its backing 4 KB physical address and superpage indicator.</summary>
        /// <param name="rootPhys">Physical address of the SLPT root table.</param>
        /// <param name="iova">4 KB-aligned I/O virtual address.</param>
        /// <param name="physAddr">Receives the resolved 4 KB-aligned physical address on success.</param>
        /// <param name="is2MLeaf">Receives true when <paramref name="iova"/> is translated by a Level-2 2 MB superpage leaf.</param>
        /// <returns>True when a present 4 KB or 2 MB leaf translates <paramref name="iova"/>.</returns>
        internal static bool TryLookupSlptMapping(ulong rootPhys, ulong iova, out ulong physAddr, out bool is2MLeaf)
        {
            physAddr = 0UL;
            is2MLeaf = false;
            if (rootPhys == 0UL)
            {
                return false;
            }
            ulong curTablePhys = rootPhys;
            for (int level = SlptLevels; level > 1; level--)
            {
                int shift = 12 + ((level - 1) * 9);
                int idx = (int)((iova >> shift) & 0x1FFUL);
                ulong* table = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                ulong entry = table[idx];
                if (level == 2 && IsSlpt2MLeaf(entry))
                {
                    physAddr = ExtractSlpt2MPhys(entry) + (iova & 0x1F_F000UL);
                    is2MLeaf = true;
                    return true;
                }
                if (!IsSlptEntryPresent(entry))
                {
                    return false;
                }
                curTablePhys = entry & PageTables.AddrMask;
            }
            int leafIdx = (int)((iova >> 12) & 0x1FFUL);
            ulong* leafTable = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
            ulong leaf = leafTable[leafIdx];
            if (!IsSlptEntryPresent(leaf))
            {
                return false;
            }
            physAddr = leaf & PageTables.AddrMask;
            return true;
        }

        /// <summary>Looks up a raw 64-bit SLPT leaf entry for <paramref name="iova"/> inside <paramref name="rootPhys"/>, resolving 2 MB leaves to the exact 4 KB sub-page address.</summary>
        /// <param name="rootPhys">Physical address of the SLPT root table.</param>
        /// <param name="iova">4 KB-aligned I/O virtual address.</param>
        /// <param name="leafEntry">Receives the raw or synthesized 64-bit leaf entry when present.</param>
        /// <returns>True when a present 4 KB or 2 MB leaf entry exists at <paramref name="iova"/>.</returns>
        internal static bool TryLookupSlptLeaf(ulong rootPhys, ulong iova, out ulong leafEntry)
        {
            leafEntry = 0;
            if (rootPhys == 0)
            {
                return false;
            }
            ulong curTablePhys = rootPhys;
            for (int level = SlptLevels; level > 1; level--)
            {
                int shift = 12 + ((level - 1) * 9);
                int idx = (int)((iova >> shift) & 0x1FFUL);
                ulong* table = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
                ulong entry = table[idx];
                if (level == 2 && IsSlpt2MLeaf(entry))
                {
                    ulong subPhys = ExtractSlpt2MPhys(entry) + (iova & 0x1F_F000UL);
                    leafEntry = (entry & ~PageTables.AddrMask) | (subPhys & PageTables.AddrMask);
                    return true;
                }
                if (!IsSlptEntryPresent(entry))
                {
                    return false;
                }
                curTablePhys = entry & PageTables.AddrMask;
            }
            int leafIdx = (int)((iova >> 12) & 0x1FFUL);
            ulong* leafTable = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
            ulong leaf = leafTable[leafIdx];
            if (!IsSlptEntryPresent(leaf))
            {
                return false;
            }
            leafEntry = leaf;
            return true;
        }

        /// <summary>Recursively frees every 4 KB table frame in a device SLPT hierarchy after synchronous IOTLB flush.</summary>
        /// <param name="tablePhys">Physical address of the current SLPT table.</param>
        /// <param name="level">Current table level (3, 4, or 5 at root, 1 at leaf PT).</param>
        /// <param name="quotaGroupId">Optional quota group identifier refunded for each freed frame.</param>
        private static void DestroySlptTree(ulong tablePhys, int level, uint quotaGroupId = 0u)
        {
            if (tablePhys == 0)
            {
                return;
            }
            if (level > 1)
            {
                ulong* table = (ulong*)KernelPlatform.PhysToVirt(tablePhys);
                for (int i = 0; i < 512; i++)
                {
                    ulong entry = table[i];
                    if (level == 2 && IsSlpt2MLeaf(entry))
                    {
                        continue;
                    }
                    if (IsSlptEntryPresent(entry))
                    {
                        DestroySlptTree(entry & PageTables.AddrMask, level - 1, quotaGroupId);
                    }
                }
            }
            FreeSlptFrame(tablePhys, quotaGroupId);
        }

        /// <summary>Recursively quarantines every 4 KB table frame in an SLPT hierarchy whose hardware invalidation timed out.</summary>
        /// <param name="tablePhys">Physical address of the current SLPT table.</param>
        /// <param name="level">Current table level (3, 4, or 5 at root, 1 at leaf PT).</param>
        /// <param name="quotaGroupId">Optional quota group identifier retaining each quarantined frame.</param>
        private static void QuarantineSlptTree(ulong tablePhys, int level, uint quotaGroupId = 0u)
        {
            if (tablePhys == 0)
            {
                return;
            }
            if (level > 1)
            {
                ulong* table = (ulong*)KernelPlatform.PhysToVirt(tablePhys);
                for (int i = 0; i < 512; i++)
                {
                    ulong entry = table[i];
                    if (level == 2 && IsSlpt2MLeaf(entry))
                    {
                        continue;
                    }
                    if (IsSlptEntryPresent(entry))
                    {
                        QuarantineSlptTree(entry & PageTables.AddrMask, level - 1, quotaGroupId);
                    }
                }
            }
            QuarantineFrameInternal(tablePhys, alreadyCountedInAllocated: true);
            if (quotaGroupId != 0u)
            {
                TaskQuotaStore.RecordQuarantinedFramesLocked(quotaGroupId, 1UL);
            }
        }

        /// <summary>Recursively walks an active device SLPT tree, marking every table frame unique in <see cref="Audit.KernelAudit"/>.</summary>
        /// <param name="tablePhys">Physical address of the current SLPT table.</param>
        /// <param name="level">Current level (3, 4, or 5 at root, 1 at leaf PT).</param>
        /// <param name="seenWords">Audit uniqueness bitmap words.</param>
        /// <param name="freeWords">Physical allocator free bitmap words.</param>
        /// <param name="usedWords">Active word count in the bitmaps.</param>
        /// <param name="violations">Violation counter incremented on duplicate or invalid frames.</param>
        /// <returns>Exact count of 4 KB SLPT frames visited.</returns>
        internal static ulong WalkSlptUniqueFrames(
            ulong tablePhys,
            int level,
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            MarkSlptFrameUnique(tablePhys, seenWords, freeWords, usedWords, ref violations);
            ulong count = 1;
            if (level <= 1)
            {
                return count;
            }
            ulong* table = (ulong*)KernelPlatform.PhysToVirt(tablePhys);
            for (int i = 0; i < 512; i++)
            {
                ulong entry = table[i];
                if (level == 2 && IsSlpt2MLeaf(entry))
                {
                    continue;
                }
                if (IsSlptEntryPresent(entry))
                {
                    count += WalkSlptUniqueFrames(entry & PageTables.AddrMask, level - 1, seenWords, freeWords, usedWords, ref violations);
                }
            }
            return count;
        }

        /// <summary>Checks whether a 64-bit Level-2 SLPT entry encodes a 2 MB superpage leaf for the active <see cref="BackendKind"/>.</summary>
        /// <param name="entry">Raw 64-bit Level-2 SLPT entry.</param>
        /// <returns>True when the entry is a present 2 MB superpage leaf rather than a child PT pointer.</returns>
        internal static bool IsSlpt2MLeaf(ulong entry)
        {
            if (BackendKind == IommuBackendKind.AmdVi)
            {
                return (entry & 1UL) != 0UL && ((entry >> 9) & 7UL) == 7UL;
            }
            if (BackendKind == IommuBackendKind.ArmSmmuV3)
            {
                return (entry & 3UL) == 1UL;
            }
            return (entry & 3UL) != 0UL && (entry & (1UL << 7)) != 0UL;
        }

        /// <summary>Extracts the 2 MB-aligned physical base address from a Level-2 2 MB SLPT superpage leaf.</summary>
        /// <param name="entry">Raw 64-bit Level-2 2 MB leaf entry.</param>
        /// <returns>2 MB-aligned physical base address.</returns>
        private static ulong ExtractSlpt2MPhys(ulong entry)
        {
            return entry & (PageTables.AddrMask & ~(PageTables.Page2M - 1UL));
        }

        /// <summary>Extracts the hardware DMA read/write permissions from a Level-2 2 MB SLPT superpage leaf.</summary>
        /// <param name="entry">Raw 64-bit Level-2 2 MB leaf entry.</param>
        /// <returns>Decoded <see cref="DmaRights"/>.</returns>
        private static DmaRights ExtractSlpt2MRights(ulong entry)
        {
            if (BackendKind == IommuBackendKind.AmdVi)
            {
                DmaRights r = DmaRights.None;
                if ((entry & (1UL << 61)) != 0UL) r |= DmaRights.Read;
                if ((entry & (1UL << 62)) != 0UL) r |= DmaRights.Write;
                return r;
            }
            if (BackendKind == IommuBackendKind.ArmSmmuV3)
            {
                return ((entry >> 6) & 3UL) == 1UL ? DmaRights.ReadWrite : DmaRights.Read;
            }
            DmaRights vtd = DmaRights.None;
            if ((entry & 1UL) != 0UL) vtd |= DmaRights.Read;
            if ((entry & 2UL) != 0UL) vtd |= DmaRights.Write;
            return vtd;
        }

        /// <summary>Formats a Level-2 2 MB superpage leaf entry for Intel VT-d, AMD-Vi, or ARM SMMUv3 translation tables.</summary>
        /// <param name="basePhys">2 MB-aligned contiguous physical base address.</param>
        /// <param name="rights">Requested hardware DMA read/write permissions.</param>
        /// <returns>Encoded 64-bit 2 MB SLPT leaf entry.</returns>
        private static ulong FormatSlpt2MLeafEntry(ulong basePhys, DmaRights rights)
        {
            ulong addr = basePhys & (PageTables.AddrMask & ~(PageTables.Page2M - 1UL));
            if (BackendKind == IommuBackendKind.AmdVi)
            {
                ulong bits = 1UL | (7UL << 9) | 0x000F_F000UL;
                if ((rights & DmaRights.Read) != 0) bits |= 1UL << 61;
                if ((rights & DmaRights.Write) != 0) bits |= 1UL << 62;
                return addr | bits;
            }
            if (BackendKind == IommuBackendKind.ArmSmmuV3)
            {
                ulong ap = (rights & DmaRights.Write) != 0 ? (1UL << 6) : (3UL << 6);
                return addr | 0x1UL | (3UL << 8) | ap | (1UL << 10) | (1UL << 11) | (3UL << 53);
            }
            ulong vtdBits = 1UL << 7;
            if ((rights & DmaRights.Read) != 0) vtdBits |= 1UL << 0;
            if ((rights & DmaRights.Write) != 0) vtdBits |= 1UL << 1;
            return addr | vtdBits;
        }

        /// <summary>Checks whether a 64-bit VT-d, AMD-Vi, or ARM SMMUv3 SLPT entry is present.</summary>
        /// <param name="entry">Raw 64-bit SLPT entry.</param>
        /// <returns>True when present according to the active <see cref="BackendKind"/>.</returns>
        private static bool IsSlptEntryPresent(ulong entry)
        {
            if (BackendKind == IommuBackendKind.AmdVi)
            {
                return (entry & 1UL) != 0UL;
            }
            if (BackendKind == IommuBackendKind.ArmSmmuV3)
            {
                return (entry & 3UL) == 3UL;
            }
            return (entry & 3UL) != 0UL;
        }

        /// <summary>Formats a non-leaf SLPT directory entry for Intel VT-d, AMD-Vi, or ARM SMMUv3 with zero illegal reserved bits.</summary>
        /// <param name="childPhys">4 KB-aligned physical address of the child SLPT table.</param>
        /// <param name="nextLevel">Child level number (4, 3, 2, or 1) used by AMD-Vi NextLevel bits [11:9].</param>
        /// <returns>Encoded 64-bit SLPT directory entry.</returns>
        private static ulong FormatSlptDirEntry(ulong childPhys, int nextLevel)
        {
            ulong addr = childPhys & PageTables.AddrMask;
            if (BackendKind == IommuBackendKind.AmdVi)
            {
                return addr | 1UL | ((ulong)(nextLevel & 7) << 9) | (1UL << 61) | (1UL << 62);
            }
            return addr | 0x3UL;
        }

        /// <summary>Formats a 4 KB leaf SLPT entry for Intel VT-d, AMD-Vi, or ARM SMMUv3 VMSAv8-64 translation.</summary>
        /// <param name="framePhys">4 KB-aligned physical backing frame address.</param>
        /// <param name="rights">Requested hardware DMA read/write permissions.</param>
        /// <param name="isDeviceMmio">True when encoding Device-nGnRnE attributes for an ARM SMMUv3 MSI-X doorbell page.</param>
        /// <returns>Encoded 64-bit SLPT leaf entry.</returns>
        private static ulong FormatSlptLeafEntry(ulong framePhys, DmaRights rights, bool isDeviceMmio)
        {
            ulong addr = framePhys & PageTables.AddrMask;
            if (BackendKind == IommuBackendKind.AmdVi)
            {
                ulong bits = 1UL;
                if ((rights & DmaRights.Read) != 0) bits |= 1UL << 61;
                if ((rights & DmaRights.Write) != 0) bits |= 1UL << 62;
                return addr | bits;
            }
            if (BackendKind == IommuBackendKind.ArmSmmuV3)
            {
                ulong attr = isDeviceMmio ? (1UL << 2) : (3UL << 8);
                ulong ap = (rights & DmaRights.Write) != 0 ? (1UL << 6) : (3UL << 6);
                return addr | 0x3UL | attr | ap | (1UL << 10) | (1UL << 11) | (3UL << 53);
            }

            ulong vtdBits = 0UL;
            if ((rights & DmaRights.Read) != 0) vtdBits |= 1UL << 0;
            if ((rights & DmaRights.Write) != 0) vtdBits |= 1UL << 1;
            return addr | vtdBits;
        }

        /// <summary>Marks one 4 KB SLPT physical frame in the audit uniqueness bitmap.</summary>
        /// <param name="phys">4 KB physical frame address.</param>
        /// <param name="seenWords">Audit seen bitmap words.</param>
        /// <param name="freeWords">Free bitmap words.</param>
        /// <param name="usedWords">Active word count.</param>
        /// <param name="violations">Violation counter incremented on collision or invalid frame.</param>
        private static void MarkSlptFrameUnique(
            ulong phys,
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            if (!PhysicalAllocator.TryPhysToCompactBit(phys, out ulong bitIdx))
            {
                violations++;
                return;
            }
            int wordIdx = (int)(bitIdx >> 6);
            if (wordIdx >= usedWords)
            {
                violations++;
                return;
            }
            ulong bit = 1UL << (int)(bitIdx & 63UL);
            if ((freeWords[wordIdx] & bit) != 0 || (seenWords[wordIdx] & bit) != 0)
            {
                violations++;
                return;
            }
            seenWords[wordIdx] |= bit;
        }
    }
}
