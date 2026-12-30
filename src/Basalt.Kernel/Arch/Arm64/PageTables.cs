using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Arch
{
    /// <summary>Manages 4-level ARM64 VMSAv8-64 4 KB granule translation tables with dual TTBR0/TTBR1 isolation and W^X auditing.</summary>
    internal static unsafe class PageTables
    {
        /// <summary>Base virtual address of the kernel higher-half direct physical map (TTBR1_EL1 L0[256]).</summary>
        internal const ulong HigherHalfBase = 0xFFFF_8000_0000_0000UL;

        /// <summary>Expected PE32+ COFF machine identifier for ARM64 executables (IMAGE_FILE_MACHINE_ARM64).</summary>
        internal const ushort ExpectedPeMachine = 0xAA64;

        /// <summary>Exclusive end of the permanently unmapped Ring-3 null-dereference guard region (64 KB).</summary>
        internal const ulong NullGuardEnd = 0x0000_0000_0001_0000UL;

        /// <summary>Lowest valid Ring-3 virtual address immediately above the 64 KB null guard.</summary>
        internal const ulong UserVirtMin = 0x0000_0000_0001_0000UL;

        /// <summary>Exclusive upper bound of Ring-3 virtual space in TTBR0_EL1 L0[0..255].</summary>
        internal const ulong UserVirtMax = 0x0000_8000_0000_0000UL;

        /// <summary>Descriptor valid bit (bit 0).</summary>
        internal const ulong DescValid = 1UL << 0;

        /// <summary>Table (L0..L2) or Page (L3) discriminator bit (bit 1).</summary>
        internal const ulong DescTableOrPage = 1UL << 1;

        /// <summary>Descriptor AttrIndx 0: Normal Inner/Outer Write-Back Read/Write-Allocate (MAIR byte 0 = 0xFF).</summary>
        internal const ulong AttrNormalWb = 0UL << 2;

        /// <summary>Descriptor AttrIndx 1: Device-nGnRnE strongly ordered MMIO (MAIR byte 1 = 0x00).</summary>
        internal const ulong AttrDeviceMmio = 1UL << 2;

        /// <summary>Descriptor AttrIndx 2: Normal Non-Cacheable / Write-Combining (MAIR byte 2 = 0x44).</summary>
        internal const ulong AttrNormalNc = 2UL << 2;

        /// <summary>Access Permission bit AP[1] enabling EL0 access (bit 6).</summary>
        internal const ulong PteApUser = 1UL << 6;

        /// <summary>Access Permission bit AP[2] selecting read-only access (bit 7).</summary>
        internal const ulong PteApReadOnly = 1UL << 7;

        /// <summary>Shareability field Inner Shareable (SH = 0b11, bits [9:8]).</summary>
        internal const ulong PteShInner = 3UL << 8;

        /// <summary>Access Flag bit (AF = 1, bit 10).</summary>
        internal const ulong PteAf = 1UL << 10;

        /// <summary>Non-Global bit marking EL0 task-private TLB entries (nG = 1, bit 11).</summary>
        internal const ulong PteNg = 1UL << 11;

        /// <summary>Privileged Execute-Never bit forbidding EL1 instruction fetch (PXN = 1, bit 53).</summary>
        internal const ulong PtePxn = 1UL << 53;

        /// <summary>Unprivileged Execute-Never bit forbidding EL0 instruction fetch (UXN = 1, bit 54).</summary>
        internal const ulong PteUxn = 1UL << 54;

        /// <summary>MAIR_EL1 attribute table: Idx0=0xFF (Normal WB), Idx1=0x00 (Device-nGnRnE), Idx2=0x44 (Normal NC/WC).</summary>
        internal const ulong MairEl1Value = 0x0000_0000_0044_00FFUL;

        /// <summary>Physical 4 KB frame address mask inside a 64-bit VMSAv8-64 descriptor (bits [47:12]).</summary>
        internal const ulong AddrMask = 0x0000_FFFF_FFFF_F000UL;

        /// <summary>Standard 4 KB page size in bytes.</summary>
        internal const ulong Page4K = 0x1000UL;

        /// <summary>Huge 2 MB block size in bytes.</summary>
        internal const ulong Page2M = 0x20_0000UL;

        /// <summary>Indicates whether the higher-half VMSAv8-64 kernel tables are active.</summary>
        internal static bool IsActive;

        /// <summary>Physical address of the root kernel L0 translation table loaded in TTBR1_EL1.</summary>
        internal static ulong Pml4Physical;

        /// <summary>Always false on ARM64 because hardware split TTBR0_EL1 and TTBR1_EL1 tables already isolate EL0 from EL1.</summary>
        internal static bool KptiEnabled => false;

        /// <summary>Always 0 on ARM64 because separate software KPTI template tables are not needed.</summary>
        internal static ulong KptiPml4Physical => 0UL;

        /// <summary>Exact count of 4 KB frames allocated for the root kernel page-table hierarchy.</summary>
        internal static ulong KernelTableFrameCount;

        /// <summary>Number of 4 KB root frames allocated per task address space on ARM64 (always 1).</summary>
        internal static ulong TaskRootFrameCount => 1UL;

        /// <summary>Returns 0 on ARM64 because software KPTI templates are not used.</summary>
        /// <returns>Zero.</returns>
        internal static ulong AuditKptiTemplate() => 0UL;

        /// <summary>Returns 0 on ARM64 because TTBR0_EL1 and TTBR1_EL1 are isolated in hardware.</summary>
        /// <param name="taskRootPhys">Unused task root physical address.</param>
        /// <returns>Zero.</returns>
        internal static ulong AuditKptiUserRoot(ulong taskRootPhys)
        {
            _ = taskRootPhys;
            return 0UL;
        }

        /// <summary>Threshold of per-task user page-table frames above which empty tables are reclaimed on unmap.</summary>
        internal const uint UserTablePruneThreshold = 512u;

        /// <summary>Translates a page-table physical frame address to a writable entry array pointer.</summary>
        /// <param name="phys">Physical address of the 4 KB page-table frame.</param>
        /// <returns>Pointer to the 512 64-bit entries of the table.</returns>
        private static ulong* TableVirt(ulong phys)
        {
            return (ulong*)KernelPlatform.PhysToVirt(phys);
        }

        /// <summary>Resets root paging state before building a fresh kernel L0 hierarchy.</summary>
        internal static void ResetForBoot()
        {
            IsActive = false;
            Pml4Physical = 0;
            KernelTableFrameCount = 0;
        }

        /// <summary>Allocates a zeroed 4 KB page-table frame and tracks it when owned by the kernel hierarchy.</summary>
        /// <param name="isKernelTable">True if the frame belongs to the root kernel translation hierarchy.</param>
        /// <returns>Physical address of the newly zeroed 4 KB frame.</returns>
        internal static ulong AllocZeroTablePhys(bool isKernelTable)
        {
            ulong phys = PhysicalAllocator.AllocZeroFrame4K();
            if (phys == 0)
            {
                KernelPlatform.Panic("Out of physical frames while allocating ARM64 translation table");
            }
            if (isKernelTable)
            {
                KernelTableFrameCount++;
            }
            return phys;
        }

        /// <summary>Ensures a table descriptor exists at <paramref name="index"/> inside <paramref name="tablePhys"/>.</summary>
        /// <param name="tablePhys">Physical address of the parent translation table.</param>
        /// <param name="index">Zero-based slot index (0..511).</param>
        /// <param name="isKernelTable">True when allocating frames for the root kernel hierarchy.</param>
        /// <returns>Physical address of the child translation table.</returns>
        private static ulong EnsureTableEntry(ulong tablePhys, int index, bool isKernelTable)
        {
            ulong* table = TableVirt(tablePhys);
            ulong entry = table[index];
            if ((entry & 0x3UL) == 0x3UL)
            {
                return entry & AddrMask;
            }
            ulong childPhys = AllocZeroTablePhys(isKernelTable);
            table[index] = (childPhys & AddrMask) | DescValid | DescTableOrPage;
            return childPhys;
        }

        /// <summary>Maps a 2 MB block descriptor at <paramref name="virt"/> to <paramref name="phys"/> with <paramref name="attrs"/>.</summary>
        /// <param name="rootPhys">Physical address of the L0 root table.</param>
        /// <param name="virt">2 MB-aligned virtual address.</param>
        /// <param name="phys">2 MB-aligned physical address.</param>
        /// <param name="attrs">VMSAv8-64 block attribute bits (without low type bits [1:0]).</param>
        internal static void Map2M(ulong rootPhys, ulong virt, ulong phys, ulong attrs)
        {
            int l0Idx = (int)((virt >> 39) & 0x1FFUL);
            int l1Idx = (int)((virt >> 30) & 0x1FFUL);
            int l2Idx = (int)((virt >> 21) & 0x1FFUL);

            ulong l1Phys = EnsureTableEntry(rootPhys, l0Idx, isKernelTable: true);
            ulong l2Phys = EnsureTableEntry(l1Phys, l1Idx, isKernelTable: true);
            ulong* l2 = TableVirt(l2Phys);
            l2[l2Idx] = (phys & ~0x1F_FFFFUL) | (attrs & ~0x3UL) | DescValid;
        }

        /// <summary>Splits an existing 2 MB block mapping if present and installs a 4 KB page descriptor at <paramref name="virt"/>.</summary>
        /// <param name="rootPhys">Physical address of the L0 root table.</param>
        /// <param name="virt">4 KB-aligned virtual address.</param>
        /// <param name="phys">4 KB-aligned physical address.</param>
        /// <param name="attrs">VMSAv8-64 page attribute bits (without low type bits [1:0]).</param>
        internal static void Split2MAndSet4K(ulong rootPhys, ulong virt, ulong phys, ulong attrs)
        {
            int l0Idx = (int)((virt >> 39) & 0x1FFUL);
            int l1Idx = (int)((virt >> 30) & 0x1FFUL);
            int l2Idx = (int)((virt >> 21) & 0x1FFUL);
            int l3Idx = (int)((virt >> 12) & 0x1FFUL);

            ulong l1Phys = EnsureTableEntry(rootPhys, l0Idx, isKernelTable: true);
            ulong l2Phys = EnsureTableEntry(l1Phys, l1Idx, isKernelTable: true);
            ulong* l2 = TableVirt(l2Phys);
            ulong l2Entry = l2[l2Idx];

            ulong l3Phys;
            if ((l2Entry & 0x3UL) == 0x1UL)
            {
                l3Phys = AllocZeroTablePhys(isKernelTable: true);
                ulong* l3 = TableVirt(l3Phys);
                ulong basePhys = l2Entry & ~0x1F_FFFFUL;
                ulong leafAttrs = (l2Entry & ~AddrMask) & ~0x3UL;
                for (int i = 0; i < 512; i++)
                {
                    l3[i] = (basePhys + ((ulong)i * Page4K)) | leafAttrs | DescValid | DescTableOrPage;
                }
                l2[l2Idx] = (l3Phys & AddrMask) | DescValid | DescTableOrPage;
            }
            else if ((l2Entry & 0x3UL) == 0x3UL)
            {
                l3Phys = l2Entry & AddrMask;
            }
            else
            {
                l3Phys = AllocZeroTablePhys(isKernelTable: true);
                l2[l2Idx] = (l3Phys & AddrMask) | DescValid | DescTableOrPage;
            }

            ulong* targetL3 = TableVirt(l3Phys);
            targetL3[l3Idx] = (phys & AddrMask) | (attrs & ~0x3UL) | DescValid | DescTableOrPage;
        }

        /// <summary>Maps a 4 KB hardware MMIO page as Device-nGnRnE kernel RW+PXN+UXN inside the higher-half direct map.</summary>
        /// <param name="physAddr">Physical address within the 4 KB MMIO page.</param>
        internal static void MapKernelMmio4K(ulong physAddr)
        {
            ulong pagePhys = physAddr & ~0xFFFUL;
            ulong attrs = AttrDeviceMmio | PteAf | PtePxn | PteUxn;
            Split2MAndSet4K(Pml4Physical, HigherHalfBase + pagePhys, pagePhys, attrs);
        }

        /// <summary>Unmaps a single 4 KB kernel higher-half page to serve as an unmapped stack guard page.</summary>
        /// <param name="physAddr">4 KB-aligned physical address backing the higher-half guard slot.</param>
        internal static void UnmapKernelGuardPage4K(ulong physAddr)
        {
            ulong pagePhys = physAddr & ~0xFFFUL;
            ulong virt = HigherHalfBase + pagePhys;
            ulong normalAttrs = AttrNormalWb | PteShInner | PteAf | PtePxn | PteUxn;
            Split2MAndSet4K(Pml4Physical, virt, pagePhys, normalAttrs);

            int l0Idx = (int)((virt >> 39) & 0x1FFUL);
            int l1Idx = (int)((virt >> 30) & 0x1FFUL);
            int l2Idx = (int)((virt >> 21) & 0x1FFUL);
            int l3Idx = (int)((virt >> 12) & 0x1FFUL);

            ulong* l0 = TableVirt(Pml4Physical);
            ulong* l1 = TableVirt(l0[l0Idx] & AddrMask);
            ulong* l2 = TableVirt(l1[l1Idx] & AddrMask);
            ulong* l3 = TableVirt(l2[l2Idx] & AddrMask);
            l3[l3Idx] = 0UL;
            CpuNative.Invlpg(virt);
        }

        /// <summary>Maps a 2 MB hardware MMIO region as Device-nGnRnE kernel RW+PXN+UXN inside the higher-half direct map.</summary>
        /// <param name="physAddr2M">2 MB-aligned physical base address.</param>
        internal static void MapKernelMmio2M(ulong physAddr2M)
        {
            ulong alignedPhys = physAddr2M & ~0x1F_FFFFUL;
            ulong attrs = AttrDeviceMmio | PteAf | PtePxn | PteUxn;
            Map2M(Pml4Physical, HigherHalfBase + alignedPhys, alignedPhys, attrs);
        }

        /// <summary>Maps a 4 KB hardware MMIO page into both identity (early boot) and higher-half maps as Device-nGnRnE.</summary>
        /// <param name="physAddr">Physical address within the 4 KB MMIO page.</param>
        internal static void MapEarlyBootMmio4K(ulong physAddr)
        {
            ulong pagePhys = physAddr & ~0xFFFUL;
            ulong attrs = AttrDeviceMmio | PteAf | PtePxn | PteUxn;
            Split2MAndSet4K(Pml4Physical, pagePhys, pagePhys, attrs);
            Split2MAndSet4K(Pml4Physical, HigherHalfBase + pagePhys, pagePhys, attrs);
        }

        /// <summary>Clears and reclaims all lower-half boot identity-map L0[0..255] entries after pivoting into higher half.</summary>
        /// <returns>Number of 4 KB page-table frames returned to <see cref="PhysicalAllocator"/>.</returns>
        internal static ulong ReleaseLowerHalfIdentityMap()
        {
            ulong reclaimed = 0;
            ulong* l0 = TableVirt(Pml4Physical);
            for (int i = 0; i < 256; i++)
            {
                ulong l0Entry = l0[i];
                if ((l0Entry & 0x3UL) != 0x3UL)
                {
                    l0[i] = 0;
                    continue;
                }
                ulong l1Phys = l0Entry & AddrMask;
                l0[i] = 0;
                reclaimed += FreeSubtreeRecursive(l1Phys, 3, isKernelTable: true);
            }
            CpuNative.WriteCr3(Pml4Physical);
            CpuNative.TlbiAllIs();
            return reclaimed;
        }

        /// <summary>Recursively frees a lower-half translation table subtree.</summary>
        /// <param name="tablePhys">Physical address of the current table.</param>
        /// <param name="level">Hierarchy level (3 = L1, 2 = L2, 1 = L3).</param>
        /// <param name="isKernelTable">True to decrement <see cref="KernelTableFrameCount"/> for each freed frame.</param>
        /// <returns>Total number of 4 KB frames freed.</returns>
        private static ulong FreeSubtreeRecursive(ulong tablePhys, int level, bool isKernelTable)
        {
            ulong freed = 0;
            if (level > 1)
            {
                ulong* table = TableVirt(tablePhys);
                for (int i = 0; i < 512; i++)
                {
                    ulong entry = table[i];
                    if ((entry & 0x3UL) == 0x3UL)
                    {
                        freed += FreeSubtreeRecursive(entry & AddrMask, level - 1, isKernelTable);
                    }
                }
            }
            PhysicalAllocator.FreeFrame4K(tablePhys);
            if (isKernelTable)
            {
                KernelTableFrameCount--;
            }
            return freed + 1;
        }

        /// <summary>Walks a VMSAv8-64 translation hierarchy and counts any W^X violations (writable and executable simultaneously).</summary>
        /// <param name="tablePhys">Physical address of the table to inspect.</param>
        /// <param name="level">Hierarchy level (4 = L0, 3 = L1, 2 = L2, 1 = L3).</param>
        /// <param name="leafCount">Receives the total count of active leaf block and page mappings.</param>
        /// <returns>Number of W^X violations detected (must be zero).</returns>
        internal static ulong AuditWxRecursive(ulong tablePhys, int level, out ulong leafCount)
        {
            leafCount = 0;
            ulong violations = 0;
            ulong* table = TableVirt(tablePhys);
            for (int i = 0; i < 512; i++)
            {
                ulong entry = table[i];
                if ((entry & DescValid) == 0UL)
                {
                    continue;
                }
                bool isLeaf = level == 1 ? ((entry & 0x3UL) == 0x3UL) : ((entry & 0x3UL) == 0x1UL);
                if (isLeaf)
                {
                    leafCount++;
                    bool writable = (entry & PteApReadOnly) == 0UL;
                    bool execEl1 = (entry & PtePxn) == 0UL;
                    bool execEl0 = (entry & PteUxn) == 0UL;
                    if (writable && (execEl1 || execEl0))
                    {
                        violations++;
                    }
                    continue;
                }
                if (level > 1 && (entry & 0x3UL) == 0x3UL)
                {
                    violations += AuditWxRecursive(entry & AddrMask, level - 1, out ulong childLeaves);
                    leafCount += childLeaves;
                }
            }
            return violations;
        }

        /// <summary>Audits only L0[0..255] user entries of a task's TTBR0_EL1 table for W^X and PXN=1 invariants.</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 table.</param>
        /// <returns>Number of W^X or supervisor-execute violations detected.</returns>
        internal static ulong AuditTaskUserWx(ulong taskRootPhys)
        {
            if (taskRootPhys == 0)
            {
                return 0;
            }
            ulong violations = 0;
            ulong* l0 = TableVirt(taskRootPhys);
            for (int i = 0; i < 256; i++)
            {
                ulong entry = l0[i];
                if ((entry & 0x3UL) != 0x3UL)
                {
                    continue;
                }
                violations += AuditTaskUserWxSubtree(entry & AddrMask, 3);
            }
            return violations;
        }

        /// <summary>Recursively checks user-half leaf descriptors for W^X, EL0 permission, and PXN=1 isolation.</summary>
        /// <param name="tablePhys">Physical address of the current table.</param>
        /// <param name="level">Hierarchy level (3 = L1, 2 = L2, 1 = L3).</param>
        /// <returns>Violation count.</returns>
        private static ulong AuditTaskUserWxSubtree(ulong tablePhys, int level)
        {
            ulong violations = 0;
            ulong* table = TableVirt(tablePhys);
            for (int i = 0; i < 512; i++)
            {
                ulong entry = table[i];
                if ((entry & DescValid) == 0UL)
                {
                    continue;
                }
                bool isLeaf = level == 1 ? ((entry & 0x3UL) == 0x3UL) : ((entry & 0x3UL) == 0x1UL);
                if (isLeaf)
                {
                    bool writable = (entry & PteApReadOnly) == 0UL;
                    bool execEl0 = (entry & PteUxn) == 0UL;
                    bool execEl1 = (entry & PtePxn) == 0UL;
                    if ((writable && execEl0) || execEl1)
                    {
                        violations++;
                    }
                    continue;
                }
                if (level > 1 && (entry & 0x3UL) == 0x3UL)
                {
                    violations += AuditTaskUserWxSubtree(entry & AddrMask, level - 1);
                }
            }
            return violations;
        }

        /// <summary>Verifies supervisor boundary isolation across kernel higher-half L0[256..511] or task TTBR0 L0[256..511].</summary>
        /// <param name="rootPhys">Physical address of the L0 table to audit.</param>
        /// <returns>Number of supervisor boundary violations detected (must be zero).</returns>
        internal static ulong AuditSupervisorBoundary(ulong rootPhys)
        {
            ulong violations = 0;
            ulong* l0 = TableVirt(rootPhys);
            if (rootPhys != Pml4Physical)
            {
                for (int i = 256; i < 512; i++)
                {
                    if ((l0[i] & DescValid) != 0UL)
                    {
                        violations++;
                    }
                }
                return violations;
            }

            for (int i = 256; i < 512; i++)
            {
                ulong entry = l0[i];
                if ((entry & 0x3UL) == 0x3UL)
                {
                    violations += AuditKernelHalfNoUserAccess(entry & AddrMask, 3);
                }
            }
            return violations;
        }

        /// <summary>Recursively verifies that no kernel higher-half leaf mapping sets AP[1] (EL0 access) or clears UXN.</summary>
        /// <param name="tablePhys">Physical address of the current table.</param>
        /// <param name="level">Hierarchy level (3 = L1, 2 = L2, 1 = L3).</param>
        /// <returns>Number of violations detected.</returns>
        private static ulong AuditKernelHalfNoUserAccess(ulong tablePhys, int level)
        {
            ulong violations = 0;
            ulong* table = TableVirt(tablePhys);
            for (int i = 0; i < 512; i++)
            {
                ulong entry = table[i];
                if ((entry & DescValid) == 0UL)
                {
                    continue;
                }
                bool isLeaf = level == 1 ? ((entry & 0x3UL) == 0x3UL) : ((entry & 0x3UL) == 0x1UL);
                if (isLeaf)
                {
                    if ((entry & PteApUser) != 0UL || (entry & PteUxn) == 0UL)
                    {
                        violations++;
                    }
                    continue;
                }
                if (level > 1 && (entry & 0x3UL) == 0x3UL)
                {
                    violations += AuditKernelHalfNoUserAccess(entry & AddrMask, level - 1);
                }
            }
            return violations;
        }

        /// <summary>Counts all 4 KB translation table frames owned by a task's L0[0..255] hierarchy including the root L0 frame.</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <returns>Total count of 4 KB frames in the task's user hierarchy.</returns>
        internal static ulong CountUserTableFrames(ulong taskRootPhys)
        {
            if (taskRootPhys == 0)
            {
                return 0;
            }
            ulong count = 1;
            ulong* l0 = TableVirt(taskRootPhys);
            for (int i = 0; i < 256; i++)
            {
                ulong entry = l0[i];
                if ((entry & 0x3UL) == 0x3UL)
                {
                    count += CountSubtreeFrames(entry & AddrMask, 3);
                }
            }
            return count;
        }

        /// <summary>Recursively counts 4 KB table frames in a subtree.</summary>
        /// <param name="tablePhys">Physical address of the current table.</param>
        /// <param name="level">Hierarchy level (3 = L1, 2 = L2, 1 = L3).</param>
        /// <returns>Frame count.</returns>
        private static ulong CountSubtreeFrames(ulong tablePhys, int level)
        {
            ulong count = 1;
            if (level > 1)
            {
                ulong* table = TableVirt(tablePhys);
                for (int i = 0; i < 512; i++)
                {
                    ulong entry = table[i];
                    if ((entry & 0x3UL) == 0x3UL)
                    {
                        count += CountSubtreeFrames(entry & AddrMask, level - 1);
                    }
                }
            }
            return count;
        }

        /// <summary>Creates a fresh zeroed task EL0 root translation table for TTBR0_EL1 while TTBR1_EL1 remains permanently kernel-owned.</summary>
        /// <returns>Physical address of the new task L0 root table, or 0 on out-of-memory.</returns>
        internal static ulong CreateTaskPml4()
        {
            return PhysicalAllocator.AllocZeroFrame4K();
        }

        /// <summary>Maps one 4 KB normal-memory user page into <paramref name="taskRootPhys"/> enforcing strict W^X and I-cache coherency.</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <param name="userVirt">4 KB-aligned Ring-3 virtual address.</param>
        /// <param name="phys">4 KB-aligned backing physical frame address.</param>
        /// <param name="writable">True for RW+UXN+PXN mapping.</param>
        /// <param name="executable">True for RO+ExecEL0+PXN mapping (mutually exclusive with <paramref name="writable"/>).</param>
        /// <param name="flushLocalTlb">True to broadcast TLB invalidation for <paramref name="userVirt"/>.</param>
        /// <param name="mutationEpoch">Optional per-task epoch counter incremented on mutation.</param>
        /// <param name="userTableFrameCount">Optional per-task page-table frame counter incremented on table allocation.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged when allocating intermediate user page-table frames.</param>
        /// <returns>True when the page was mapped cleanly.</returns>
        internal static bool MapUser4K(
            ulong taskRootPhys,
            ulong userVirt,
            ulong phys,
            bool writable,
            bool executable,
            bool flushLocalTlb = true,
            ulong* mutationEpoch = null,
            uint* userTableFrameCount = null,
            uint quotaGroupId = 0u)
        {
            if (writable && executable)
            {
                return false;
            }
            ulong attrs = AttrNormalWb | PteApUser | PteShInner | PteAf | PteNg | PtePxn;
            if (!writable)
            {
                attrs |= PteApReadOnly;
            }
            if (!executable)
            {
                attrs |= PteUxn;
            }
            bool ok = MapUserLeaf4K(taskRootPhys, userVirt, phys, attrs, flushLocalTlb, mutationEpoch, userTableFrameCount, quotaGroupId);
            if (ok && executable)
            {
                CpuNative.SyncInstructionCachePage(KernelPlatform.PhysToVirt(phys & AddrMask));
            }
            return ok;
        }

        /// <summary>Maps one 4 KB Device-nGnRnE MMIO page into <paramref name="taskRootPhys"/> (always PXN=1, UXN=1).</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <param name="userVirt">4 KB-aligned Ring-3 virtual address.</param>
        /// <param name="phys">4 KB-aligned physical MMIO address.</param>
        /// <param name="writable">True for user-writable MMIO, or false for read-only MMIO.</param>
        /// <param name="flushLocalTlb">True to invalidate TLB for <paramref name="userVirt"/>.</param>
        /// <param name="mutationEpoch">Optional per-task epoch counter incremented on mutation.</param>
        /// <param name="userTableFrameCount">Optional per-task page-table frame counter incremented on table allocation.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged when allocating intermediate user page-table frames.</param>
        /// <returns>True when mapped cleanly.</returns>
        internal static bool MapUserMmio4K(
            ulong taskRootPhys,
            ulong userVirt,
            ulong phys,
            bool writable,
            bool flushLocalTlb = true,
            ulong* mutationEpoch = null,
            uint* userTableFrameCount = null,
            uint quotaGroupId = 0u)
        {
            ulong attrs = AttrDeviceMmio | PteApUser | PteAf | PteNg | PtePxn | PteUxn;
            if (!writable)
            {
                attrs |= PteApReadOnly;
            }
            return MapUserLeaf4K(taskRootPhys, userVirt, phys, attrs, flushLocalTlb, mutationEpoch, userTableFrameCount, quotaGroupId);
        }

        /// <summary>Maps one 4 KB Normal Non-Cacheable (Write-Combining) page into <paramref name="taskRootPhys"/> (always PXN=1, UXN=1).</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <param name="userVirt">4 KB-aligned Ring-3 virtual address.</param>
        /// <param name="phys">4 KB-aligned physical framebuffer/BAR address.</param>
        /// <param name="writable">True for user-writable access, or false for read-only.</param>
        /// <param name="flushLocalTlb">True to invalidate TLB for <paramref name="userVirt"/>.</param>
        /// <param name="mutationEpoch">Optional per-task epoch counter incremented on mutation.</param>
        /// <param name="userTableFrameCount">Optional per-task page-table frame counter incremented on table allocation.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged when allocating intermediate user page-table frames.</param>
        /// <returns>True when mapped cleanly.</returns>
        internal static bool MapUserWc4K(
            ulong taskRootPhys,
            ulong userVirt,
            ulong phys,
            bool writable,
            bool flushLocalTlb = true,
            ulong* mutationEpoch = null,
            uint* userTableFrameCount = null,
            uint quotaGroupId = 0u)
        {
            ulong attrs = AttrNormalNc | PteApUser | PteShInner | PteAf | PteNg | PtePxn | PteUxn;
            if (!writable)
            {
                attrs |= PteApReadOnly;
            }
            return MapUserLeaf4K(taskRootPhys, userVirt, phys, attrs, flushLocalTlb, mutationEpoch, userTableFrameCount, quotaGroupId);
        }

        /// <summary>Maps one 2 MB Normal Non-Cacheable (Write-Combining) block into <paramref name="taskRootPhys"/> (always PXN=1, UXN=1).</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <param name="userVirt">2 MB-aligned Ring-3 virtual address.</param>
        /// <param name="phys">2 MB-aligned physical BAR/framebuffer address.</param>
        /// <param name="writable">True for user-writable access, or false for read-only.</param>
        /// <param name="flushLocalTlb">True to invalidate TLB for <paramref name="userVirt"/>.</param>
        /// <param name="mutationEpoch">Optional per-task epoch counter incremented on mutation.</param>
        /// <param name="userTableFrameCount">Optional per-task page-table frame counter incremented on table allocation.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged when allocating intermediate user page-table frames.</param>
        /// <returns>True when mapped cleanly.</returns>
        internal static bool MapUserWc2M(
            ulong taskRootPhys,
            ulong userVirt,
            ulong phys,
            bool writable,
            bool flushLocalTlb = true,
            ulong* mutationEpoch = null,
            uint* userTableFrameCount = null,
            uint quotaGroupId = 0u)
        {
            if (taskRootPhys == 0 ||
                userVirt < UserVirtMin ||
                userVirt >= UserVirtMax ||
                (userVirt & (Page2M - 1UL)) != 0UL ||
                (phys & (Page2M - 1UL)) != 0UL)
            {
                return false;
            }
            int l0Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int l1Idx = (int)((userVirt >> 30) & 0x1FFUL);
            int l2Idx = (int)((userVirt >> 21) & 0x1FFUL);
            if (l0Idx >= 256)
            {
                return false;
            }
            if (!EnsureUserTable(taskRootPhys, l0Idx, userTableFrameCount, quotaGroupId, out ulong l1Phys) ||
                !EnsureUserTable(l1Phys, l1Idx, userTableFrameCount, quotaGroupId, out ulong l2Phys))
            {
                return false;
            }
            ulong* l2 = TableVirt(l2Phys);
            if ((l2[l2Idx] & DescValid) != 0UL)
            {
                return false;
            }
            ulong attrs = AttrNormalNc | PteApUser | PteShInner | PteAf | PteNg | PtePxn | PteUxn;
            if (!writable)
            {
                attrs |= PteApReadOnly;
            }
            l2[l2Idx] = (phys & ~0x1F_FFFFUL) | attrs | DescValid;
            if (mutationEpoch != null)
            {
                (*mutationEpoch)++;
            }
            if (flushLocalTlb)
            {
                KernelPlatform.InvalidatePage(userVirt);
            }
            return true;
        }

        /// <summary>Core helper installing a 4 KB L3 user leaf descriptor with exact VMSAv8-64 attributes.</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <param name="userVirt">4 KB-aligned Ring-3 virtual address.</param>
        /// <param name="phys">4 KB-aligned physical address.</param>
        /// <param name="attrs">VMSAv8-64 L3 page attribute bits.</param>
        /// <param name="flushLocalTlb">True to invalidate TLB for <paramref name="userVirt"/>.</param>
        /// <param name="mutationEpoch">Optional per-task epoch counter incremented on mutation.</param>
        /// <param name="userTableFrameCount">Optional per-task page-table frame counter incremented on table allocation.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged when allocating intermediate user page-table frames.</param>
        /// <returns>True when installed cleanly.</returns>
        private static bool MapUserLeaf4K(
            ulong taskRootPhys,
            ulong userVirt,
            ulong phys,
            ulong attrs,
            bool flushLocalTlb,
            ulong* mutationEpoch,
            uint* userTableFrameCount,
            uint quotaGroupId)
        {
            if (taskRootPhys == 0 ||
                userVirt < UserVirtMin ||
                userVirt >= UserVirtMax ||
                (userVirt & 0xFFFUL) != 0UL ||
                (phys & 0xFFFUL) != 0UL)
            {
                return false;
            }
            int l0Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int l1Idx = (int)((userVirt >> 30) & 0x1FFUL);
            int l2Idx = (int)((userVirt >> 21) & 0x1FFUL);
            int l3Idx = (int)((userVirt >> 12) & 0x1FFUL);
            if (l0Idx >= 256)
            {
                return false;
            }
            if (!EnsureUserTable(taskRootPhys, l0Idx, userTableFrameCount, quotaGroupId, out ulong l1Phys) ||
                !EnsureUserTable(l1Phys, l1Idx, userTableFrameCount, quotaGroupId, out ulong l2Phys) ||
                !EnsureUserTable(l2Phys, l2Idx, userTableFrameCount, quotaGroupId, out ulong l3Phys))
            {
                return false;
            }
            ulong* l3 = TableVirt(l3Phys);
            ulong oldPte = l3[l3Idx];
            ulong newPte = (phys & AddrMask) | (attrs & ~0x3UL) | DescValid | DescTableOrPage;
            if (oldPte == newPte)
            {
                return true;
            }
            l3[l3Idx] = newPte;
            if (mutationEpoch != null)
            {
                (*mutationEpoch)++;
            }
            if (flushLocalTlb)
            {
                KernelPlatform.InvalidatePage(userVirt);
            }
            return true;
        }

        /// <summary>Ensures a user-half intermediate table entry exists, allocating a fresh 4 KB frame on demand.</summary>
        /// <param name="parentPhys">Physical address of the parent table.</param>
        /// <param name="idx">Zero-based slot index.</param>
        /// <param name="userTableFrameCount">Optional counter incremented when a new table frame is allocated.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged when allocating a new intermediate page-table frame.</param>
        /// <param name="childPhys">Receives the physical address of the child table.</param>
        /// <returns>True when the child table exists or was allocated.</returns>
        private static bool EnsureUserTable(ulong parentPhys, int idx, uint* userTableFrameCount, uint quotaGroupId, out ulong childPhys)
        {
            ulong* parent = TableVirt(parentPhys);
            ulong entry = parent[idx];
            if ((entry & 0x3UL) == 0x3UL)
            {
                childPhys = entry & AddrMask;
                return true;
            }
            if ((entry & DescValid) != 0UL)
            {
                childPhys = 0;
                return false;
            }
            if (quotaGroupId != 0u && !TaskQuotaStore.TryChargeFramesLocked(quotaGroupId, 1UL))
            {
                childPhys = 0;
                return false;
            }
            childPhys = PhysicalAllocator.AllocZeroFrame4K();
            if (childPhys == 0)
            {
                if (quotaGroupId != 0u)
                {
                    TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                }
                return false;
            }
            if (userTableFrameCount != null)
            {
                (*userTableFrameCount)++;
            }
            parent[idx] = (childPhys & AddrMask) | DescValid | DescTableOrPage;
            return true;
        }

        /// <summary>Reports whether <paramref name="userVirt"/> is currently mapped by a user-accessible 2 MB block descriptor at L2.</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <param name="userVirt">Ring-3 virtual address inside the candidate 2 MB region.</param>
        /// <returns>True when the enclosing L2 descriptor is a valid EL0 2 MB block.</returns>
        internal static bool HasUser2MLargePageAt(ulong taskRootPhys, ulong userVirt)
        {
            if (taskRootPhys == 0UL || userVirt < Page2M || userVirt >= UserVirtMax)
            {
                return false;
            }
            int l0Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int l1Idx = (int)((userVirt >> 30) & 0x1FFUL);
            int l2Idx = (int)((userVirt >> 21) & 0x1FFUL);
            if (l0Idx >= 256)
            {
                return false;
            }
            ulong* l0 = TableVirt(taskRootPhys);
            if ((l0[l0Idx] & 0x3UL) != 0x3UL)
            {
                return false;
            }
            ulong* l1 = TableVirt(l0[l0Idx] & AddrMask);
            if ((l1[l1Idx] & 0x3UL) != 0x3UL)
            {
                return false;
            }
            ulong* l2 = TableVirt(l1[l1Idx] & AddrMask);
            ulong entry = l2[l2Idx];
            return (entry & 0x3UL) == 0x1UL && (entry & PteApUser) != 0UL;
        }

        /// <summary>Maps a 2 MB-aligned physically contiguous normal-memory block into <paramref name="taskRootPhys"/> with strict W^X and I-cache coherency.</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <param name="userVirt">2 MB-aligned Ring-3 virtual address.</param>
        /// <param name="phys2M">2 MB-aligned physical base address of 512 contiguous backing frames.</param>
        /// <param name="writable">True for RW+UXN+PXN mapping.</param>
        /// <param name="executable">True for RO+ExecEL0+PXN mapping (mutually exclusive with <paramref name="writable"/>).</param>
        /// <param name="flushLocalTlb">True to invalidate TLB for <paramref name="userVirt"/>.</param>
        /// <param name="mutationEpoch">Optional per-task epoch counter incremented when replacing an existing descriptor.</param>
        /// <param name="userTableFrameCount">Optional per-task page-table frame counter incremented on table allocation.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged when allocating intermediate user page-table frames.</param>
        /// <returns>True when the 2 MB block mapping is installed.</returns>
        internal static bool MapUser2M(
            ulong taskRootPhys,
            ulong userVirt,
            ulong phys2M,
            bool writable,
            bool executable,
            bool flushLocalTlb = true,
            ulong* mutationEpoch = null,
            uint* userTableFrameCount = null,
            uint quotaGroupId = 0u)
        {
            if (writable && executable)
            {
                return false;
            }
            if (taskRootPhys == 0UL ||
                (userVirt & (Page2M - 1UL)) != 0UL ||
                (phys2M & (Page2M - 1UL)) != 0UL ||
                userVirt < Page2M ||
                userVirt >= UserVirtMax ||
                userVirt + Page2M > UserVirtMax)
            {
                return false;
            }
            int l0Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int l1Idx = (int)((userVirt >> 30) & 0x1FFUL);
            int l2Idx = (int)((userVirt >> 21) & 0x1FFUL);
            if (l0Idx >= 256)
            {
                return false;
            }
            if (!EnsureUserTable(taskRootPhys, l0Idx, userTableFrameCount, quotaGroupId, out ulong l1Phys) ||
                !EnsureUserTable(l1Phys, l1Idx, userTableFrameCount, quotaGroupId, out ulong l2Phys))
            {
                return false;
            }
            ulong* l2 = TableVirt(l2Phys);
            ulong oldEntry = l2[l2Idx];
            if ((oldEntry & 0x3UL) == 0x3UL)
            {
                return false;
            }
            ulong attrs = AttrNormalWb | PteApUser | PteShInner | PteAf | PteNg | PtePxn;
            if (!writable)
            {
                attrs |= PteApReadOnly;
            }
            if (!executable)
            {
                attrs |= PteUxn;
            }
            ulong newEntry = (phys2M & ~0x1F_FFFFUL) | attrs | DescValid;
            if (oldEntry == newEntry)
            {
                return true;
            }
            l2[l2Idx] = newEntry;
            if (oldEntry != 0UL && mutationEpoch != null)
            {
                (*mutationEpoch)++;
            }
            if (executable)
            {
                ulong baseVirt = KernelPlatform.PhysToVirt(phys2M & ~0x1F_FFFFUL);
                for (uint i = 0u; i < 512u; i++)
                {
                    CpuNative.SyncInstructionCachePage(baseVirt + ((ulong)i * Page4K));
                }
            }
            if (oldEntry != 0UL && flushLocalTlb)
            {
                KernelPlatform.InvalidatePage(userVirt);
            }
            return true;
        }

        /// <summary>Splits a user 2 MB L2 block descriptor enclosing <paramref name="userVirt"/> into 512 4 KB L3 page descriptors preserving all original attributes.</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <param name="userVirt">Ring-3 virtual address inside the candidate 2 MB region.</param>
        /// <param name="mutationEpoch">Optional per-task epoch counter incremented when a split occurs.</param>
        /// <param name="userTableFrameCount">Optional per-task counter incremented for the newly allocated L3 table frame.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged for the new L3 table frame.</param>
        /// <returns>True when no 2 MB block was present or the split succeeded, or false on out-of-memory or quota failure.</returns>
        internal static bool SplitUser2MTo4K(
            ulong taskRootPhys,
            ulong userVirt,
            ulong* mutationEpoch = null,
            uint* userTableFrameCount = null,
            uint quotaGroupId = 0u)
        {
            if (taskRootPhys == 0UL || userVirt < Page2M || userVirt >= UserVirtMax)
            {
                return true;
            }
            int l0Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int l1Idx = (int)((userVirt >> 30) & 0x1FFUL);
            int l2Idx = (int)((userVirt >> 21) & 0x1FFUL);
            if (l0Idx >= 256)
            {
                return true;
            }
            ulong* l0 = TableVirt(taskRootPhys);
            if ((l0[l0Idx] & 0x3UL) != 0x3UL)
            {
                return true;
            }
            ulong* l1 = TableVirt(l0[l0Idx] & AddrMask);
            if ((l1[l1Idx] & 0x3UL) != 0x3UL)
            {
                return true;
            }
            ulong* l2 = TableVirt(l1[l1Idx] & AddrMask);
            ulong l2Entry = l2[l2Idx];
            if ((l2Entry & 0x3UL) != 0x1UL)
            {
                return true;
            }
            if (quotaGroupId != 0u && !TaskQuotaStore.TryChargeFramesLocked(quotaGroupId, 1UL))
            {
                return false;
            }
            ulong l3Phys = PhysicalAllocator.AllocZeroFrame4K();
            if (l3Phys == 0UL)
            {
                if (quotaGroupId != 0u)
                {
                    TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                }
                return false;
            }
            if (userTableFrameCount != null)
            {
                (*userTableFrameCount)++;
            }
            ulong basePhys = l2Entry & ~0x1F_FFFFUL;
            ulong leafAttrs = (l2Entry & ~AddrMask) & ~0x3UL;
            ulong* l3 = TableVirt(l3Phys);
            for (int i = 0; i < 512; i++)
            {
                l3[i] = (basePhys + ((ulong)i * Page4K)) | leafAttrs | DescValid | DescTableOrPage;
            }
            l2[l2Idx] = (l3Phys & AddrMask) | DescValid | DescTableOrPage;
            if (mutationEpoch != null)
            {
                (*mutationEpoch)++;
            }
            return true;
        }

        /// <summary>Unmaps a 2 MB user block entry at <paramref name="userVirt"/>.</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <param name="userVirt">2 MB-aligned Ring-3 virtual address.</param>
        /// <param name="flushLocalTlb">True to invalidate TLB.</param>
        /// <param name="mutationEpoch">Optional per-task epoch counter incremented on mutation.</param>
        /// <returns>True when a 2 MB block entry was present and cleared.</returns>
        internal static bool UnmapUser2M(ulong taskRootPhys, ulong userVirt, bool flushLocalTlb = true, ulong* mutationEpoch = null)
        {
            if (taskRootPhys == 0 || userVirt < UserVirtMin || userVirt >= UserVirtMax || (userVirt & (Page2M - 1UL)) != 0UL)
            {
                return false;
            }
            int l0Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int l1Idx = (int)((userVirt >> 30) & 0x1FFUL);
            int l2Idx = (int)((userVirt >> 21) & 0x1FFUL);
            if (l0Idx >= 256)
            {
                return false;
            }
            ulong* l0 = TableVirt(taskRootPhys);
            if ((l0[l0Idx] & 0x3UL) != 0x3UL)
            {
                return false;
            }
            ulong* l1 = TableVirt(l0[l0Idx] & AddrMask);
            if ((l1[l1Idx] & 0x3UL) != 0x3UL)
            {
                return false;
            }
            ulong* l2 = TableVirt(l1[l1Idx] & AddrMask);
            if ((l2[l2Idx] & 0x3UL) != 0x1UL)
            {
                return false;
            }
            l2[l2Idx] = 0UL;
            if (mutationEpoch != null)
            {
                (*mutationEpoch)++;
            }
            if (flushLocalTlb)
            {
                KernelPlatform.InvalidatePage(userVirt);
            }
            return true;
        }

        /// <summary>Unmaps a 4 KB user leaf entry at <paramref name="userVirt"/>.</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <param name="userVirt">4 KB-aligned Ring-3 virtual address.</param>
        /// <param name="flushLocalTlb">True to invalidate TLB.</param>
        /// <param name="mutationEpoch">Optional per-task epoch counter incremented on mutation.</param>
        /// <returns>True when a 4 KB entry was present and cleared.</returns>
        internal static bool UnmapUser4K(ulong taskRootPhys, ulong userVirt, bool flushLocalTlb = true, ulong* mutationEpoch = null)
        {
            if (taskRootPhys == 0 || userVirt < UserVirtMin || userVirt >= UserVirtMax)
            {
                return false;
            }
            int l0Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int l1Idx = (int)((userVirt >> 30) & 0x1FFUL);
            int l2Idx = (int)((userVirt >> 21) & 0x1FFUL);
            int l3Idx = (int)((userVirt >> 12) & 0x1FFUL);
            if (l0Idx >= 256)
            {
                return false;
            }
            ulong* l0 = TableVirt(taskRootPhys);
            if ((l0[l0Idx] & 0x3UL) != 0x3UL)
            {
                return false;
            }
            ulong* l1 = TableVirt(l0[l0Idx] & AddrMask);
            if ((l1[l1Idx] & 0x3UL) != 0x3UL)
            {
                return false;
            }
            ulong* l2 = TableVirt(l1[l1Idx] & AddrMask);
            if ((l2[l2Idx] & 0x3UL) != 0x3UL)
            {
                return false;
            }
            ulong* l3 = TableVirt(l2[l2Idx] & AddrMask);
            if ((l3[l3Idx] & 0x3UL) != 0x3UL)
            {
                return false;
            }
            l3[l3Idx] = 0UL;
            if (mutationEpoch != null)
            {
                (*mutationEpoch)++;
            }
            if (flushLocalTlb)
            {
                KernelPlatform.InvalidatePage(userVirt);
            }
            return true;
        }

        /// <summary>Checks whether all 512 entries of a 4 KB translation table are zero.</summary>
        /// <param name="tablePhys">Physical address of the table.</param>
        /// <returns>True when every entry is zero.</returns>
        private static bool IsTableEmpty(ulong tablePhys)
        {
            ulong* table = TableVirt(tablePhys);
            for (int i = 0; i < 512; i++)
            {
                if (table[i] != 0UL)
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Unlinks empty L3/L2/L1 tables across [<paramref name="startVirt"/>, <paramref name="startVirt"/> + <paramref name="pageCount"/> * 4 KB) into <paramref name="outFreedFrames"/>.</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <param name="startVirt">Starting Ring-3 virtual address.</param>
        /// <param name="pageCount">Number of 4 KB pages unmapped.</param>
        /// <param name="userTableFrameCount">Optional per-task table frame counter decremented per unlinked frame.</param>
        /// <param name="outFreedFrames">Caller buffer receiving unlinked table physical addresses.</param>
        /// <param name="maxFreedFrames">Maximum capacity of <paramref name="outFreedFrames"/>.</param>
        /// <returns>Number of unlinked table frames written to <paramref name="outFreedFrames"/>.</returns>
        internal static uint UnlinkEmptyUserTablesInRange(
            ulong taskRootPhys,
            ulong startVirt,
            ulong pageCount,
            uint* userTableFrameCount,
            ulong* outFreedFrames,
            uint maxFreedFrames)
        {
            if (taskRootPhys == 0 || pageCount == 0 || outFreedFrames == null || maxFreedFrames == 0u)
            {
                return 0u;
            }
            uint count = 0u;
            ulong byteLength = pageCount * Page4K;
            ulong cur = startVirt & ~(Page2M - 1UL);
            ulong end = startVirt + byteLength;
            ulong* l0 = TableVirt(taskRootPhys);

            while (cur < end && cur < UserVirtMax && count < maxFreedFrames)
            {
                int l0Idx = (int)((cur >> 39) & 0x1FFUL);
                int l1Idx = (int)((cur >> 30) & 0x1FFUL);
                int l2Idx = (int)((cur >> 21) & 0x1FFUL);
                if (l0Idx < 256 && (l0[l0Idx] & 0x3UL) == 0x3UL)
                {
                    ulong l1Phys = l0[l0Idx] & AddrMask;
                    ulong* l1 = TableVirt(l1Phys);
                    if ((l1[l1Idx] & 0x3UL) == 0x3UL)
                    {
                        ulong l2Phys = l1[l1Idx] & AddrMask;
                        ulong* l2 = TableVirt(l2Phys);
                        if ((l2[l2Idx] & 0x3UL) == 0x3UL)
                        {
                            ulong l3Phys = l2[l2Idx] & AddrMask;
                            if (IsTableEmpty(l3Phys))
                            {
                                l2[l2Idx] = 0UL;
                                outFreedFrames[count++] = l3Phys;
                                if (userTableFrameCount != null && *userTableFrameCount > 0u)
                                {
                                    (*userTableFrameCount)--;
                                }
                                if (count < maxFreedFrames && IsTableEmpty(l2Phys))
                                {
                                    l1[l1Idx] = 0UL;
                                    outFreedFrames[count++] = l2Phys;
                                    if (userTableFrameCount != null && *userTableFrameCount > 0u)
                                    {
                                        (*userTableFrameCount)--;
                                    }
                                    if (count < maxFreedFrames && IsTableEmpty(l1Phys))
                                    {
                                        l0[l0Idx] = 0UL;
                                        outFreedFrames[count++] = l1Phys;
                                        if (userTableFrameCount != null && *userTableFrameCount > 0u)
                                        {
                                            (*userTableFrameCount)--;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                ulong next = cur + Page2M;
                if (next < cur)
                {
                    break;
                }
                cur = next;
            }
            return count;
        }

        /// <summary>Looks up a mapped Ring-3 leaf descriptor (4 KB page or 2 MB block) for <paramref name="userVirt"/>.</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <param name="userVirt">Ring-3 virtual address to translate.</param>
        /// <param name="pteValue">Receives the resolved leaf descriptor (synthesized to page-aligned physical frame for 2 MB blocks).</param>
        /// <returns>True when a valid EL0 leaf mapping exists.</returns>
        internal static bool TryLookupUserPte(ulong taskRootPhys, ulong userVirt, out ulong pteValue)
        {
            pteValue = 0;
            if (taskRootPhys == 0 || userVirt < UserVirtMin || userVirt >= UserVirtMax)
            {
                return false;
            }
            int l0Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int l1Idx = (int)((userVirt >> 30) & 0x1FFUL);
            int l2Idx = (int)((userVirt >> 21) & 0x1FFUL);
            int l3Idx = (int)((userVirt >> 12) & 0x1FFUL);
            if (l0Idx >= 256)
            {
                return false;
            }
            ulong* l0 = TableVirt(taskRootPhys);
            if ((l0[l0Idx] & 0x3UL) != 0x3UL)
            {
                return false;
            }
            ulong* l1 = TableVirt(l0[l0Idx] & AddrMask);
            if ((l1[l1Idx] & 0x3UL) != 0x3UL)
            {
                return false;
            }
            ulong* l2 = TableVirt(l1[l1Idx] & AddrMask);
            ulong l2Entry = l2[l2Idx];
            if ((l2Entry & 0x3UL) == 0x1UL)
            {
                if ((l2Entry & PteApUser) == 0UL)
                {
                    return false;
                }
                ulong pagePhys = (l2Entry & ~0x1F_FFFFUL) + (userVirt & 0x1F_F000UL);
                pteValue = (l2Entry & ~AddrMask) | (pagePhys & AddrMask) | DescValid | DescTableOrPage;
                return true;
            }
            if ((l2Entry & 0x3UL) != 0x3UL)
            {
                return false;
            }
            ulong* l3 = TableVirt(l2Entry & AddrMask);
            ulong l3Entry = l3[l3Idx];
            if ((l3Entry & 0x3UL) != 0x3UL || (l3Entry & PteApUser) == 0UL)
            {
                return false;
            }
            pteValue = l3Entry;
            return true;
        }

        /// <summary>Reports whether <paramref name="userVirt"/> is mapped user-executable (AP[1]=1, UXN=0, PXN=1).</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <param name="userVirt">Ring-3 virtual address.</param>
        /// <returns>True when executable from EL0.</returns>
        internal static bool IsUserExecutableAddress(ulong taskRootPhys, ulong userVirt)
        {
            return TryLookupUserPte(taskRootPhys, userVirt, out ulong pte) && IsLeafUserExecutable(pte);
        }

        /// <summary>Reports whether <paramref name="userVirt"/> is mapped user-writable data (AP[1]=1, AP[2]=0, UXN=1).</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <param name="userVirt">Ring-3 virtual address.</param>
        /// <returns>True when writable data from EL0.</returns>
        internal static bool IsUserWritableAddress(ulong taskRootPhys, ulong userVirt)
        {
            return TryLookupUserPte(taskRootPhys, userVirt, out ulong pte) && IsLeafUserWritableData(pte);
        }

        /// <summary>Frees every L0[0..255] table frame and the root L0 frame of a terminated user task.</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        internal static void DestroyTaskPml4(ulong taskRootPhys)
        {
            if (taskRootPhys == 0 || taskRootPhys == Pml4Physical)
            {
                return;
            }
            ulong* l0 = TableVirt(taskRootPhys);
            for (int i = 0; i < 256; i++)
            {
                ulong entry = l0[i];
                if ((entry & 0x3UL) == 0x3UL)
                {
                    FreeSubtreeRecursive(entry & AddrMask, 3, isKernelTable: false);
                }
            }
            PhysicalAllocator.FreeFrame4K(taskRootPhys);
        }

        /// <summary>Frees a trampoline-only task L0 hierarchy in O(1).</summary>
        /// <param name="taskRootPhys">Physical address of the task L0 root table.</param>
        /// <param name="trampVirt">4 KB-aligned virtual address of the sole trampoline mapping.</param>
        internal static void DestroyTrampolineOnlyPml4(ulong taskRootPhys, ulong trampVirt)
        {
            if (taskRootPhys == 0 || taskRootPhys == Pml4Physical)
            {
                return;
            }
            int l0Idx = (int)((trampVirt >> 39) & 0x1FFUL);
            int l1Idx = (int)((trampVirt >> 30) & 0x1FFUL);
            int l2Idx = (int)((trampVirt >> 21) & 0x1FFUL);
            ulong* l0 = TableVirt(taskRootPhys);
            if ((l0[l0Idx] & 0x3UL) == 0x3UL)
            {
                ulong l1Phys = l0[l0Idx] & AddrMask;
                ulong* l1 = TableVirt(l1Phys);
                if ((l1[l1Idx] & 0x3UL) == 0x3UL)
                {
                    ulong l2Phys = l1[l1Idx] & AddrMask;
                    ulong* l2 = TableVirt(l2Phys);
                    if ((l2[l2Idx] & 0x3UL) == 0x3UL)
                    {
                        PhysicalAllocator.FreeFrame4K(l2[l2Idx] & AddrMask);
                    }
                    PhysicalAllocator.FreeFrame4K(l2Phys);
                }
                PhysicalAllocator.FreeFrame4K(l1Phys);
            }
            PhysicalAllocator.FreeFrame4K(taskRootPhys);
        }

        /// <summary>Reports whether a resolved user leaf descriptor permits EL0 writes and forbids execution (W^X data).</summary>
        /// <param name="leafPte">Resolved user leaf descriptor.</param>
        /// <returns>True when AP[2]=0 (writable) and UXN=1 (non-executable).</returns>
        internal static bool IsLeafUserWritableData(ulong leafPte)
        {
            return (leafPte & PteApReadOnly) == 0UL && (leafPte & PteUxn) != 0UL;
        }

        /// <summary>Reports whether a resolved user leaf descriptor permits EL0 instruction execution.</summary>
        /// <param name="leafPte">Resolved user leaf descriptor.</param>
        /// <returns>True when UXN=0 and PXN=1.</returns>
        internal static bool IsLeafUserExecutable(ulong leafPte)
        {
            return (leafPte & PteUxn) == 0UL && (leafPte & PtePxn) != 0UL;
        }

        /// <summary>Reports whether a VMSAv8-64 descriptor at <paramref name="level"/> references a child table frame.</summary>
        /// <param name="entry">Raw 64-bit descriptor.</param>
        /// <param name="level">Hierarchy level (4 = L0, 3 = L1, 2 = L2, 1 = L3).</param>
        /// <returns>True when <paramref name="level"/> is above L3 and bits [1:0] are 0b11.</returns>
        internal static bool IsIntermediateTableEntry(ulong entry, int level)
        {
            return level > 1 && (entry & 0x3UL) == 0x3UL;
        }

        /// <summary>Returns the required stack alignment mask for a Pico-process syscall reflection stack pointer on ARM64 (always 16-byte aligned).</summary>
        /// <param name="configuredRsp">Optional dedicated handler stack pointer from <c>PicoTrapFrame.HandlerRsp</c>.</param>
        /// <returns>0xF enforcing 16-byte ARM64 SP_EL0 alignment.</returns>
        internal static ulong PicoStackAlignMask(ulong configuredRsp)
        {
            _ = configuredRsp;
            return 0xFUL;
        }

        /// <summary>Extracts normalized fault metadata when an ARM64 EL0 synchronous exception matches the task's subscribed Pico fault mask.</summary>
        /// <param name="frame">Hardware trap frame captured on EL0 exception entry.</param>
        /// <param name="faultMask">Subscribed <see cref="PicoTrap.ValidFaultMask"/> subset.</param>
        /// <param name="rawFaultAddr">Fallback fault address (unused on ARM64 where FAR_EL1 is in <paramref name="frame"/>).</param>
        /// <param name="normalizedVec">Receives the normalized exception vector.</param>
        /// <param name="rawErrCode">Receives the lower 32 bits of ESR_EL1.</param>
        /// <param name="faultAddr">Receives FAR_EL1 on aborts and alignment faults or 0 otherwise.</param>
        /// <param name="guestRip">Receives faulting ELR_EL1.</param>
        /// <param name="guestRsp">Receives faulting SP_EL0.</param>
        /// <param name="guestFlags">Receives sanitized SPSR_EL1 NZCV flags.</param>
        /// <returns>True when the exception matches <paramref name="faultMask"/>.</returns>
        internal static bool TryExtractPicoReflectableFault(
            TrapFrame* frame,
            ulong faultMask,
            ulong rawFaultAddr,
            out uint normalizedVec,
            out uint rawErrCode,
            out ulong faultAddr,
            out ulong guestRip,
            out ulong guestRsp,
            out ulong guestFlags)
        {
            _ = rawFaultAddr;
            normalizedVec = 0u;
            rawErrCode = 0u;
            faultAddr = 0UL;
            guestRip = 0UL;
            guestRsp = 0UL;
            guestFlags = 0UL;
            uint ec = (uint)((frame->Esr >> 26) & 0x3FUL);
            uint candVec;
            if (ec == 0x20u || ec == 0x24u)
            {
                candVec = 14u;
            }
            else if (ec == 0x3Cu || ec == 0x32u)
            {
                candVec = (faultMask & PicoTrap.FaultMaskBreakpoint) != 0UL ? 3u : 6u;
            }
            else if (ec == 0x00u || ec == 0x0Eu)
            {
                candVec = 6u;
            }
            else if (ec == 0x22u || ec == 0x26u)
            {
                candVec = 13u;
            }
            else
            {
                candVec = (uint)frame->Vector;
            }
            if (candVec >= 32u || (((1UL << (int)candVec) & PicoTrap.ValidFaultMask & faultMask) == 0UL))
            {
                return false;
            }
            normalizedVec = candVec;
            rawErrCode = (uint)(frame->Esr & 0xFFFF_FFFFUL);
            faultAddr = (candVec == 14u || candVec == 13u) ? frame->Far : 0UL;
            guestRip = frame->Elr;
            guestRsp = frame->SpEl0;
            guestFlags = frame->Spsr & 0xF000_0000UL;
            return true;
        }

        /// <summary>Saves ARM64 X0..X30 into <paramref name="dstRegs"/> and redirects <paramref name="frame"/> to the EL0 Pico fault handler.</summary>
        /// <param name="frame">Mutable hardware trap frame.</param>
        /// <param name="dstRegs">31-element register destination buffer inside <see cref="PicoFaultFrame"/>.</param>
        /// <param name="handlerRip">Validated EL0 fault handler PC.</param>
        /// <param name="handlerRsp">Validated 16-byte-aligned EL0 fault handler SP.</param>
        /// <param name="faultFrameVaddr">Virtual address of <see cref="PicoFaultFrame"/> passed in X0.</param>
        /// <param name="faultVec">Normalized fault vector passed in X1.</param>
        /// <param name="faultAddr">Faulting linear address passed in X2.</param>
        internal static void SaveAndRedirectPicoFaultFrame(
            TrapFrame* frame,
            ulong* dstRegs,
            ulong handlerRip,
            ulong handlerRsp,
            ulong faultFrameVaddr,
            uint faultVec,
            ulong faultAddr)
        {
            dstRegs[0] = frame->X0;
            dstRegs[1] = frame->X1;
            dstRegs[2] = frame->X2;
            dstRegs[3] = frame->X3;
            dstRegs[4] = frame->X4;
            dstRegs[5] = frame->X5;
            dstRegs[6] = frame->X6;
            dstRegs[7] = frame->X7;
            dstRegs[8] = frame->X8;
            dstRegs[9] = frame->X9;
            dstRegs[10] = frame->X10;
            dstRegs[11] = frame->X11;
            dstRegs[12] = frame->X12;
            dstRegs[13] = frame->X13;
            dstRegs[14] = frame->X14;
            dstRegs[15] = frame->X15;
            dstRegs[16] = frame->X16;
            dstRegs[17] = frame->X17;
            dstRegs[18] = frame->X18;
            dstRegs[19] = frame->X19;
            dstRegs[20] = frame->X20;
            dstRegs[21] = frame->X21;
            dstRegs[22] = frame->X22;
            dstRegs[23] = frame->X23;
            dstRegs[24] = frame->X24;
            dstRegs[25] = frame->X25;
            dstRegs[26] = frame->X26;
            dstRegs[27] = frame->X27;
            dstRegs[28] = frame->X28;
            dstRegs[29] = frame->X29;
            dstRegs[30] = frame->X30;
            frame->Elr = handlerRip;
            frame->SpEl0 = handlerRsp;
            frame->Spsr = 0UL;
            frame->X0 = faultFrameVaddr;
            frame->X1 = faultVec;
            frame->X2 = faultAddr;
        }
    }
}
