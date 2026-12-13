using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Manages 4-level x86_64 PML4 page tables, per-task user address spaces, W^X auditing, and supervisor boundary checks.</summary>
    internal static unsafe class PageTables
    {
        /// <summary>Base virtual address of the kernel higher-half direct physical map.</summary>
        internal const ulong HigherHalfBase = 0xFFFF_8000_0000_0000UL;

        /// <summary>Lowest valid Ring-3 virtual address (PML4 index 1).</summary>
        internal const ulong UserVirtMin = 0x0000_0080_0000_0000UL;

        /// <summary>Exclusive upper bound of canonical Ring-3 virtual space.</summary>
        internal const ulong UserVirtMax = 0x0000_8000_0000_0000UL;

        /// <summary>PTE Present bit (bit 0).</summary>
        internal const ulong PtePresent = 1UL << 0;

        /// <summary>PTE Read/Write bit (bit 1).</summary>
        internal const ulong PteWrite = 1UL << 1;

        /// <summary>PTE User/Supervisor bit (bit 2).</summary>
        internal const ulong PteUser = 1UL << 2;

        /// <summary>PDE/PDPTE Page Size bit indicating a huge leaf mapping (bit 7).</summary>
        internal const ulong PtePs = 1UL << 7;

        /// <summary>PTE No-Execute bit (bit 63).</summary>
        internal const ulong PteNx = 1UL << 63;

        /// <summary>Physical 4 KiB frame address mask inside a 64-bit page-table entry.</summary>
        internal const ulong AddrMask = 0x000F_FFFF_FFFF_F000UL;

        /// <summary>Standard 4 KiB page size in bytes.</summary>
        internal const ulong Page4K = 0x1000UL;

        /// <summary>Huge 2 MiB page size in bytes.</summary>
        internal const ulong Page2M = 0x20_0000UL;

        /// <summary>Indicates whether the kernel PML4 and higher-half direct map are loaded in CR3.</summary>
        internal static bool IsActive;

        /// <summary>Physical address of the root kernel PML4 table.</summary>
        internal static ulong Pml4Physical;

        /// <summary>Sample virtual address inside the RX kernel code section used by fault self-tests.</summary>
        internal static ulong KernelTextSampleAddress;

        /// <summary>Exact count of 4 KiB frames allocated for the root kernel page-table hierarchy.</summary>
        internal static ulong KernelTableFrameCount;

        /// <summary>Translates a page-table physical frame address to a writable entry array pointer.</summary>
        /// <param name="phys">Physical address of the 4 KiB page-table frame.</param>
        /// <returns>Pointer to the 512 64-bit entries of the table.</returns>
        private static ulong* TableVirt(ulong phys)
        {
            return (ulong*)KernelPlatform.PhysToVirt(phys);
        }

        /// <summary>Resets root paging state before building a fresh kernel PML4.</summary>
        internal static void ResetForBoot()
        {
            IsActive = false;
            Pml4Physical = 0;
            KernelTextSampleAddress = 0;
            KernelTableFrameCount = 0;
        }

        /// <summary>Allocates a zeroed 4 KiB page-table frame and updates <see cref="KernelTableFrameCount"/> for kernel tables.</summary>
        /// <param name="isKernelTable">True if the frame belongs to the permanent kernel root hierarchy.</param>
        /// <returns>The allocated physical frame address, or 0 on out-of-memory.</returns>
        internal static ulong AllocZeroTablePhys(bool isKernelTable)
        {
            ulong phys = PhysicalAllocator.AllocZeroFrame4K();
            if (phys != 0 && isKernelTable)
            {
                KernelTableFrameCount++;
            }
            return phys;
        }

        /// <summary>Initializes an empty root kernel PML4 with supervisor-only mappings for host unit and fuzz tests.</summary>
        /// <returns>True if the root PML4 frame was allocated successfully.</returns>
        internal static bool InitializeHostRootPml4()
        {
            ResetForBoot();
            ulong pml4 = AllocZeroTablePhys(isKernelTable: true);
            if (pml4 == 0)
            {
                return false;
            }
            Pml4Physical = pml4;
            return true;
        }

        /// <summary>Returns the physical address of an existing child page table or allocates a new zeroed table.</summary>
        /// <param name="parentPhys">Physical address of the parent table.</param>
        /// <param name="index">Zero-based entry index (0 to 511).</param>
        /// <param name="extraFlags">Additional permission flags such as <see cref="PteUser"/>.</param>
        /// <param name="isKernelTable">True when allocating for the root kernel table hierarchy.</param>
        /// <returns>The physical address of the child table, or 0 on allocation failure.</returns>
        private static ulong GetOrCreateTablePhys(ulong parentPhys, int index, ulong extraFlags, bool isKernelTable)
        {
            ulong* parent = TableVirt(parentPhys);
            ulong entry = parent[index];
            if ((entry & PtePresent) != 0)
            {
                if (extraFlags != 0 && (entry & extraFlags) != extraFlags)
                {
                    parent[index] = entry | extraFlags;
                }
                return entry & AddrMask;
            }
            ulong childPhys = AllocZeroTablePhys(isKernelTable);
            if (childPhys == 0)
            {
                return 0;
            }
            parent[index] = (childPhys & AddrMask) | PtePresent | PteWrite | extraFlags;
            return childPhys;
        }

        /// <summary>Installs a supervisor 2 MiB huge-page mapping in the root kernel PML4.</summary>
        /// <param name="pml4Phys">Physical address of the root PML4.</param>
        /// <param name="virt">2 MiB-aligned virtual address.</param>
        /// <param name="phys">2 MiB-aligned physical address.</param>
        /// <param name="flags">PTE protection flags.</param>
        internal static void Map2M(ulong pml4Phys, ulong virt, ulong phys, ulong flags)
        {
            int pml4Idx = (int)((virt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((virt >> 30) & 0x1FFUL);
            int pdIdx = (int)((virt >> 21) & 0x1FFUL);

            ulong pdptPhys = GetOrCreateTablePhys(pml4Phys, pml4Idx, 0, isKernelTable: true);
            ulong pdPhys = pdptPhys != 0 ? GetOrCreateTablePhys(pdptPhys, pdptIdx, 0, isKernelTable: true) : 0;
            if (pdPhys == 0)
            {
                KernelPlatform.Panic("Kernel Map2M page table allocation failed");
                return;
            }
            ulong* pd = TableVirt(pdPhys);
            pd[pdIdx] = (phys & ~0x1F_FFFFUL) | PtePs | flags;
        }

        /// <summary>Splits an enclosing 2 MiB supervisor mapping if needed and assigns a 4 KiB PTE in the kernel PML4.</summary>
        /// <param name="pml4Phys">Physical address of the root PML4.</param>
        /// <param name="virt">4 KiB-aligned virtual address.</param>
        /// <param name="phys">4 KiB-aligned physical address.</param>
        /// <param name="flags">PTE protection flags.</param>
        internal static void Split2MAndSet4K(ulong pml4Phys, ulong virt, ulong phys, ulong flags)
        {
            int pml4Idx = (int)((virt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((virt >> 30) & 0x1FFUL);
            int pdIdx = (int)((virt >> 21) & 0x1FFUL);
            int ptIdx = (int)((virt >> 12) & 0x1FFUL);

            ulong pdptPhys = GetOrCreateTablePhys(pml4Phys, pml4Idx, 0, isKernelTable: true);
            ulong pdPhys = pdptPhys != 0 ? GetOrCreateTablePhys(pdptPhys, pdptIdx, 0, isKernelTable: true) : 0;
            if (pdPhys == 0)
            {
                KernelPlatform.Panic("Kernel Split2M page table allocation failed");
                return;
            }
            ulong* pd = TableVirt(pdPhys);
            ulong pde = pd[pdIdx];

            ulong ptPhys;
            if ((pde & PtePresent) != 0 && (pde & PtePs) != 0)
            {
                ulong basePhys = pde & ~0x1F_FFFFUL;
                ulong inheritedFlags = pde & (PtePresent | PteWrite | PteNx);
                ptPhys = AllocZeroTablePhys(isKernelTable: true);
                if (ptPhys == 0)
                {
                    KernelPlatform.Panic("Kernel Split2M PT frame allocation failed");
                    return;
                }
                ulong* ptNew = TableVirt(ptPhys);
                for (int i = 0; i < 512; i++)
                {
                    ptNew[i] = (basePhys + ((ulong)i * Page4K)) | inheritedFlags;
                }
                pd[pdIdx] = (ptPhys & AddrMask) | PtePresent | PteWrite;
            }
            else if ((pde & PtePresent) != 0)
            {
                ptPhys = pde & AddrMask;
            }
            else
            {
                ptPhys = AllocZeroTablePhys(isKernelTable: true);
                if (ptPhys == 0)
                {
                    KernelPlatform.Panic("Kernel 4K PT frame allocation failed");
                    return;
                }
                pd[pdIdx] = (ptPhys & AddrMask) | PtePresent | PteWrite;
            }

            ulong* pt = TableVirt(ptPhys);
            pt[ptIdx] = (phys & AddrMask) | flags;
        }

        /// <summary>Recursively walks a page-table subtree and counts leaf mappings that violate W^X.</summary>
        /// <param name="tablePhys">Physical address of the current table.</param>
        /// <param name="level">Hierarchy level (4 for PML4, 3 for PDPT, 2 for PD, 1 for PT).</param>
        /// <param name="leafCount">Receives the total number of present leaf mappings visited.</param>
        /// <returns>The count of leaf entries that are both writable and executable.</returns>
        internal static ulong AuditWxRecursive(ulong tablePhys, int level, out ulong leafCount)
        {
            ulong* table = TableVirt(tablePhys);
            ulong violations = 0;
            leafCount = 0;

            for (int i = 0; i < 512; i++)
            {
                ulong entry = table[i];
                if ((entry & PtePresent) == 0)
                {
                    continue;
                }

                bool isLeaf = level == 1 || ((level == 2 || level == 3) && (entry & PtePs) != 0);
                if (isLeaf)
                {
                    leafCount++;
                    bool isWritable = (entry & PteWrite) != 0;
                    bool isExecutable = (entry & PteNx) == 0;
                    if (isWritable && isExecutable)
                    {
                        violations++;
                    }
                }
                else
                {
                    ulong childPhys = entry & AddrMask;
                    violations += AuditWxRecursive(childPhys, level - 1, out ulong childLeaves);
                    leafCount += childLeaves;
                }
            }

            return violations;
        }

        /// <summary>Audits W^X compliance strictly across Ring-3 user slots PML4[1..255] of a task address space.</summary>
        /// <param name="taskPml4Phys">Physical address of the task PML4.</param>
        /// <returns>The count of user leaf mappings violating W^X.</returns>
        internal static ulong AuditTaskUserWx(ulong taskPml4Phys)
        {
            ulong* pml4 = TableVirt(taskPml4Phys);
            ulong violations = 0;
            for (int i = 1; i < 256; i++)
            {
                ulong entry = pml4[i];
                if ((entry & PtePresent) == 0)
                {
                    continue;
                }
                violations += AuditWxRecursive(entry & AddrMask, 3, out _);
            }
            return violations;
        }

        /// <summary>Recursively checks that no present entry in a supervisor subtree exposes the User (U=1) bit.</summary>
        /// <param name="tablePhys">Physical address of the supervisor subtree root.</param>
        /// <param name="level">Hierarchy level (3 for PDPT, 2 for PD, 1 for PT).</param>
        /// <returns>Count of entries erroneously marked user-accessible.</returns>
        private static ulong AuditNoUserRecursive(ulong tablePhys, int level)
        {
            ulong* table = TableVirt(tablePhys);
            ulong violations = 0;
            for (int i = 0; i < 512; i++)
            {
                ulong entry = table[i];
                if ((entry & PtePresent) == 0)
                {
                    continue;
                }
                if ((entry & PteUser) != 0)
                {
                    violations++;
                }
                bool isLeaf = level == 1 || ((level == 2 || level == 3) && (entry & PtePs) != 0);
                if (!isLeaf)
                {
                    violations += AuditNoUserRecursive(entry & AddrMask, level - 1);
                }
            }
            return violations;
        }

        /// <summary>Verifies that PML4[0] and PML4[256..511] are strictly supervisor-only (U=0) and match the kernel root on tasks.</summary>
        /// <param name="pml4Phys">Physical address of the PML4 to audit.</param>
        /// <returns>Total count of supervisor boundary violations.</returns>
        internal static ulong AuditSupervisorBoundary(ulong pml4Phys)
        {
            ulong* pml4 = TableVirt(pml4Phys);
            ulong violations = 0;

            if (pml4Phys != Pml4Physical && Pml4Physical != 0)
            {
                ulong* kernelPml4 = TableVirt(Pml4Physical);
                if (pml4[0] != kernelPml4[0])
                {
                    violations++;
                }
                for (int i = 256; i < 512; i++)
                {
                    if (pml4[i] != kernelPml4[i])
                    {
                        violations++;
                    }
                }
                return violations;
            }

            if ((pml4[0] & PtePresent) != 0)
            {
                if ((pml4[0] & PteUser) != 0)
                {
                    violations++;
                }
                violations += AuditNoUserRecursive(pml4[0] & AddrMask, 3);
            }

            for (int i = 256; i < 512; i++)
            {
                ulong entry = pml4[i];
                if ((entry & PtePresent) == 0)
                {
                    continue;
                }
                if ((entry & PteUser) != 0)
                {
                    violations++;
                }
                violations += AuditNoUserRecursive(entry & AddrMask, 3);
            }

            return violations;
        }

        /// <summary>Counts all 4 KiB page-table frames owned by a task PML4 (the PML4 itself plus PML4[1..255] sub-tables).</summary>
        /// <param name="taskPml4Phys">Physical address of the task PML4.</param>
        /// <returns>Exact number of 4 KiB page-table frames owned by the task.</returns>
        internal static ulong CountUserTableFrames(ulong taskPml4Phys)
        {
            if (taskPml4Phys == 0 || taskPml4Phys == Pml4Physical)
            {
                return 0;
            }
            ulong count = 1;
            ulong* pml4 = TableVirt(taskPml4Phys);
            for (int i = 1; i < 256; i++)
            {
                if ((pml4[i] & PtePresent) == 0)
                {
                    continue;
                }
                count++;
                ulong pdptPhys = pml4[i] & AddrMask;
                ulong* pdpt = TableVirt(pdptPhys);
                for (int j = 0; j < 512; j++)
                {
                    if ((pdpt[j] & PtePresent) == 0 || (pdpt[j] & PtePs) != 0)
                    {
                        continue;
                    }
                    count++;
                    ulong pdPhys = pdpt[j] & AddrMask;
                    ulong* pd = TableVirt(pdPhys);
                    for (int k = 0; k < 512; k++)
                    {
                        if ((pd[k] & PtePresent) == 0 || (pd[k] & PtePs) != 0)
                        {
                            continue;
                        }
                        count++;
                    }
                }
            }
            return count;
        }

        /// <summary>Allocates an isolated per-task PML4 inheriting supervisor-only kernel mappings in PML4[0] and PML4[256..511].</summary>
        /// <returns>Physical address of the new task PML4, or 0 on allocation failure.</returns>
        internal static ulong CreateTaskPml4()
        {
            ulong taskPml4Phys = PhysicalAllocator.AllocZeroFrame4K();
            if (taskPml4Phys == 0)
            {
                return 0;
            }
            ulong* src = TableVirt(Pml4Physical);
            ulong* dst = TableVirt(taskPml4Phys);
            dst[0] = src[0];
            for (int i = 256; i < 512; i++)
            {
                dst[i] = src[i];
            }
            return taskPml4Phys;
        }

        /// <summary>Maps a 4 KiB physical frame into a Ring-3 task virtual address with strict W^X enforcement.</summary>
        /// <param name="taskPml4Phys">Physical address of the target task PML4.</param>
        /// <param name="userVirt">4 KiB-aligned Ring-3 virtual address inside PML4[1..255].</param>
        /// <param name="physFrame">4 KiB-aligned physical backing frame address.</param>
        /// <param name="writable">True to grant write permission.</param>
        /// <param name="executable">True to grant instruction execute permission (disallowed when <paramref name="writable"/> is true).</param>
        /// <returns>True if the page was mapped successfully.</returns>
        internal static bool MapUser4K(ulong taskPml4Phys, ulong userVirt, ulong physFrame, bool writable, bool executable)
        {
            if (writable && executable)
            {
                return false;
            }
            if ((userVirt & (Page4K - 1)) != 0 || (physFrame & (Page4K - 1)) != 0)
            {
                return false;
            }
            if (userVirt < UserVirtMin || userVirt >= UserVirtMax)
            {
                return false;
            }

            int pml4Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((userVirt >> 30) & 0x1FFUL);
            int pdIdx = (int)((userVirt >> 21) & 0x1FFUL);
            int ptIdx = (int)((userVirt >> 12) & 0x1FFUL);

            ulong pdptPhys = GetOrCreateTablePhys(taskPml4Phys, pml4Idx, PteUser, isKernelTable: false);
            if (pdptPhys == 0)
            {
                return false;
            }
            ulong pdPhys = GetOrCreateTablePhys(pdptPhys, pdptIdx, PteUser, isKernelTable: false);
            if (pdPhys == 0)
            {
                return false;
            }
            ulong ptPhys = GetOrCreateTablePhys(pdPhys, pdIdx, PteUser, isKernelTable: false);
            if (ptPhys == 0)
            {
                return false;
            }

            ulong flags = PtePresent | PteUser;
            if (writable)
            {
                flags |= PteWrite;
            }
            if (!executable)
            {
                flags |= PteNx;
            }

            ulong* pt = TableVirt(ptPhys);
            pt[ptIdx] = (physFrame & AddrMask) | flags;
            KernelPlatform.InvalidatePage(userVirt);
            return true;
        }

        /// <summary>Unmaps a 4 KiB Ring-3 virtual page from a task address space and invalidates its TLB entry.</summary>
        /// <param name="taskPml4Phys">Physical address of the target task PML4.</param>
        /// <param name="userVirt">4 KiB-aligned Ring-3 virtual address to clear.</param>
        /// <returns>True if a present PTE was cleared.</returns>
        internal static bool UnmapUser4K(ulong taskPml4Phys, ulong userVirt)
        {
            if ((userVirt & (Page4K - 1)) != 0 || userVirt < UserVirtMin || userVirt >= UserVirtMax)
            {
                return false;
            }

            int pml4Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((userVirt >> 30) & 0x1FFUL);
            int pdIdx = (int)((userVirt >> 21) & 0x1FFUL);
            int ptIdx = (int)((userVirt >> 12) & 0x1FFUL);

            ulong* pml4 = TableVirt(taskPml4Phys);
            if ((pml4[pml4Idx] & PtePresent) == 0)
            {
                return false;
            }
            ulong* pdpt = TableVirt(pml4[pml4Idx] & AddrMask);
            if ((pdpt[pdptIdx] & PtePresent) == 0 || (pdpt[pdptIdx] & PtePs) != 0)
            {
                return false;
            }
            ulong* pd = TableVirt(pdpt[pdptIdx] & AddrMask);
            if ((pd[pdIdx] & PtePresent) == 0 || (pd[pdIdx] & PtePs) != 0)
            {
                return false;
            }
            ulong* pt = TableVirt(pd[pdIdx] & AddrMask);
            if ((pt[ptIdx] & PtePresent) == 0)
            {
                return false;
            }

            pt[ptIdx] = 0;
            KernelPlatform.InvalidatePage(userVirt);
            return true;
        }

        /// <summary>Frees every user-space page-table frame (PML4[1..255] sub-tables and the PML4 frame itself) of a task.</summary>
        /// <param name="taskPml4Phys">Physical address of the task PML4 to reclaim.</param>
        internal static void DestroyTaskPml4(ulong taskPml4Phys)
        {
            if (taskPml4Phys == 0 || taskPml4Phys == Pml4Physical)
            {
                return;
            }
            ulong* pml4 = TableVirt(taskPml4Phys);
            for (int i = 1; i < 256; i++)
            {
                if ((pml4[i] & PtePresent) == 0)
                {
                    continue;
                }
                ulong pdptPhys = pml4[i] & AddrMask;
                ulong* pdpt = TableVirt(pdptPhys);
                for (int j = 0; j < 512; j++)
                {
                    if ((pdpt[j] & PtePresent) == 0 || (pdpt[j] & PtePs) != 0)
                    {
                        continue;
                    }
                    ulong pdPhys = pdpt[j] & AddrMask;
                    ulong* pd = TableVirt(pdPhys);
                    for (int k = 0; k < 512; k++)
                    {
                        if ((pd[k] & PtePresent) == 0 || (pd[k] & PtePs) != 0)
                        {
                            continue;
                        }
                        ulong ptPhys = pd[k] & AddrMask;
                        PhysicalAllocator.FreeFrame4K(ptPhys);
                    }
                    PhysicalAllocator.FreeFrame4K(pdPhys);
                }
                PhysicalAllocator.FreeFrame4K(pdptPhys);
            }
            PhysicalAllocator.FreeFrame4K(taskPml4Phys);
        }
    }
}
