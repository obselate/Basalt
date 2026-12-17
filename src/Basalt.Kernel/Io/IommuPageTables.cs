using System.Runtime.CompilerServices;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Io
{
    /// <summary>Implements IOMMU Second-Level Page Table allocation, mapping, RMRR seeding, permanent hardware frame tracking, and frame quarantine.</summary>
    internal static unsafe partial class IommuDomainStore
    {
        /// <summary>Dynamic boot-proportional capacity of permanent boot IOMMU hardware table 4 KB frames tracked for KernelAudit.</summary>
        internal static int MaxPermanentHwFrames;

        /// <summary>Maximum 4 KB pages permitted per DMAR RMRR region when constructing 1-to-1 SLPT mappings (256 MB).</summary>
        private const ulong MaxRmrrPagesPerRegion = 65536UL;

        /// <summary>Count of permanent boot IOMMU 4 KB hardware frames recorded in the dynamic permanent frame list.</summary>
        internal static uint PermanentHwFrameCount;

        /// <summary>Count of unconfirmed 4 KB frames quarantined in <see cref="PhysicalAllocator.QuarantinedBitmapPhys"/> after invalidation timeouts.</summary>
        internal static ulong QuarantinedHwFrameCount;

        /// <summary>Exact total count of 4 KB frames currently allocated to permanent IOMMU tables, quarantined frames, and active SLPTs.</summary>
        internal static ulong AllocatedFrameCount;

        /// <summary>Physical base address of the permanently carved permanent IOMMU hardware frame address array.</summary>
        private static ulong _permanentFramesPhys;

        /// <summary>Lowest dirty word index set in the quarantine bitmap when <see cref="QuarantinedHwFrameCount"/> is non-zero.</summary>
        private static int _quarantinedMinWord;

        /// <summary>Highest dirty word index set in the quarantine bitmap when <see cref="QuarantinedHwFrameCount"/> is non-zero.</summary>
        private static int _quarantinedMaxWord;

        /// <summary>Returns the physical address of permanent boot IOMMU hardware frame <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based index below <see cref="PermanentHwFrameCount"/>.</param>
        /// <returns>4 KB physical frame address, or 0 if out of range.</returns>
        internal static ulong GetPermanentHwFramePhys(uint index)
        {
            if (index >= PermanentHwFrameCount || _permanentFramesPhys == 0UL)
            {
                return 0;
            }
            return ((ulong*)PhysicalAllocator.PhysToVirt(_permanentFramesPhys))[index];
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
            ulong frame = framePhys >> 12;
            if (frame < (PhysicalAllocator.MinUsablePhys >> 12) || frame >= PhysicalAllocator.MaxManagedFrames)
            {
                return false;
            }
            int wordIdx = (int)(frame >> 6);
            ulong bit = 1UL << (int)(frame & 63UL);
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
                    ulong phys = (((ulong)w << 6) + (ulong)bit) << 12;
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
            ulong frame = framePhys >> 12;
            if (frame < (PhysicalAllocator.MinUsablePhys >> 12) || frame >= PhysicalAllocator.MaxManagedFrames)
            {
                return;
            }
            int wordIdx = (int)(frame >> 6);
            ulong bit = 1UL << (int)(frame & 63UL);
            if ((qWords[wordIdx] & bit) != 0UL)
            {
                return;
            }
            qWords[wordIdx] |= bit;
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
            ulong* frames = _permanentFramesPhys != 0UL ? (ulong*)PhysicalAllocator.PhysToVirt(_permanentFramesPhys) : null;
            if (freePermanentFrames && frames != null)
            {
                uint count = PermanentHwFrameCount <= (uint)MaxPermanentHwFrames ? PermanentHwFrameCount : (uint)MaxPermanentHwFrames;
                for (uint i = 0; i < count; i++)
                {
                    if (frames[i] != 0UL)
                    {
                        PhysicalAllocator.FreeFrame4K(frames[i]);
                    }
                }
            }
            PermanentHwFrameCount = 0;
            AllocatedFrameCount = 0;
            if (frames != null)
            {
                for (int i = 0; i < MaxPermanentHwFrames; i++)
                {
                    frames[i] = 0;
                }
            }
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
        }

        /// <summary>Records one permanent 4 KB physical frame owned by boot IOMMU Root, Context, IRTA, or QI hardware tables.</summary>
        /// <param name="framePhys">4 KB-aligned physical frame address allocated from <see cref="PhysicalAllocator"/>.</param>
        internal static void RegisterPermanentHardwareFrame(ulong framePhys)
        {
            if (framePhys == 0 || _permanentFramesPhys == 0UL || PermanentHwFrameCount >= (uint)MaxPermanentHwFrames)
            {
                return;
            }
            ulong* frames = (ulong*)PhysicalAllocator.PhysToVirt(_permanentFramesPhys);
            frames[PermanentHwFrameCount++] = framePhys;
            AllocatedFrameCount++;
        }

        /// <summary>Builds a permanent 1-to-1 VT-d or AMD-Vi SLPT hierarchy covering all firmware unity regions applicable to <paramref name="dev"/>.</summary>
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
            if (PermanentHwFrameCount >= MaxPermanentHwFrames)
            {
                return false;
            }

            ulong rootPhys = PhysicalAllocator.AllocZeroFrame4K();
            if (rootPhys == 0UL)
            {
                return false;
            }
            RegisterPermanentHardwareFrame(rootPhys);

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
                if (endPage < startPage)
                {
                    continue;
                }
                ulong pageCount = ((endPage - startPage) >> 12) + 1UL;
                if (pageCount > MaxRmrrPagesPerRegion)
                {
                    return false;
                }
                for (ulong p = 0; p < pageCount; p++)
                {
                    ulong phys = startPage + (p << 12);
                    if (!MapPermanentRmrrPage4K(rootPhys, backendKind, levels, coherent, phys))
                    {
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
                    if (PermanentHwFrameCount >= MaxPermanentHwFrames)
                    {
                        return false;
                    }
                    ulong childPhys = PhysicalAllocator.AllocZeroFrame4K();
                    if (childPhys == 0UL)
                    {
                        return false;
                    }
                    RegisterPermanentHardwareFrame(childPhys);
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
                if (pageCount > MaxRmrrPagesPerRegion)
                {
                    return false;
                }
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
                    curTablePhys = entry & PageTables.AddrMask;
                }
            }

            int leafIdx = (int)((iova >> 12) & 0x1FFUL);
            ulong* leafTable = (ulong*)KernelPlatform.PhysToVirt(curTablePhys);
            leafTable[leafIdx] = FormatSlptLeafEntry(framePhys, rights, isDeviceMmio);
            KernelPlatform.FlushCacheLineIfNeeded((ulong)(leafTable + leafIdx), IsPageWalkCoherent);
            return true;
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
                    if (IsSlptEntryPresent(pdEntry))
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

        /// <summary>Looks up a raw 64-bit SLPT leaf entry for <paramref name="iova"/> inside <paramref name="rootPhys"/>.</summary>
        /// <param name="rootPhys">Physical address of the SLPT root table.</param>
        /// <param name="iova">4 KB-aligned I/O virtual address.</param>
        /// <param name="leafEntry">Receives the raw 64-bit leaf entry when present.</param>
        /// <returns>True when a present leaf entry exists at <paramref name="iova"/>.</returns>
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
                if (IsSlptEntryPresent(entry))
                {
                    count += WalkSlptUniqueFrames(entry & PageTables.AddrMask, level - 1, seenWords, freeWords, usedWords, ref violations);
                }
            }
            return count;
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
            if (phys == 0 || (phys & (PhysicalAllocator.Page4K - 1UL)) != 0)
            {
                violations++;
                return;
            }
            ulong frame = phys >> 12;
            if (frame < (PhysicalAllocator.MinUsablePhys >> 12) || frame >= PhysicalAllocator.MaxManagedFrames)
            {
                violations++;
                return;
            }
            int wordIdx = (int)(frame >> 6);
            if (wordIdx >= usedWords)
            {
                violations++;
                return;
            }
            ulong bit = 1UL << (int)(frame & 63UL);
            if ((freeWords[wordIdx] & bit) != 0 || (seenWords[wordIdx] & bit) != 0)
            {
                violations++;
                return;
            }
            seenWords[wordIdx] |= bit;
        }
    }
}
