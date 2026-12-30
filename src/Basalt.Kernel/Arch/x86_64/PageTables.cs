using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Arch
{
    /// <summary>Manages 4-level x86_64 PML4 page tables, higher-half supervisor isolation, full PML4[0..255] user spaces, and W^X auditing.</summary>
    internal static unsafe class PageTables
    {
        /// <summary>Base virtual address of the kernel higher-half direct physical map.</summary>
        internal const ulong HigherHalfBase = 0xFFFF_8000_0000_0000UL;

        /// <summary>Expected PE32+ COFF machine identifier for x86_64 executables (IMAGE_FILE_MACHINE_AMD64).</summary>
        internal const ushort ExpectedPeMachine = 0x8664;

        /// <summary>Exclusive end of the permanently unmapped Ring-3 null-dereference guard region (64 KB).</summary>
        internal const ulong NullGuardEnd = 0x0000_0000_0001_0000UL;

        /// <summary>Lowest valid Ring-3 virtual address immediately above the 64 KB null guard.</summary>
        internal const ulong UserVirtMin = 0x0000_0000_0001_0000UL;

        /// <summary>Exclusive upper bound of canonical Ring-3 virtual space.</summary>
        internal const ulong UserVirtMax = 0x0000_8000_0000_0000UL;

        /// <summary>PTE Present bit (bit 0).</summary>
        internal const ulong PtePresent = 1UL << 0;

        /// <summary>PTE Read/Write bit (bit 1).</summary>
        internal const ulong PteWrite = 1UL << 1;

        /// <summary>PTE User/Supervisor bit (bit 2).</summary>
        internal const ulong PteUser = 1UL << 2;

        /// <summary>PTE Page Write-Through bit for MMIO mappings (bit 3).</summary>
        internal const ulong PtePwt = 1UL << 3;

        /// <summary>PTE Page Cache-Disable bit for strong uncacheable MMIO mappings (bit 4).</summary>
        internal const ulong PtePcd = 1UL << 4;

        /// <summary>PDE/PDPTE Page Size bit indicating a huge leaf mapping (bit 7).</summary>
        internal const ulong PtePs = 1UL << 7;

        /// <summary>4 KB leaf PTE Page Attribute Table selector bit selecting PA4 Write-Combining when PCD=0 and PWT=0 (bit 7).</summary>
        internal const ulong PtePat4K = 1UL << 7;

        /// <summary>2 MB huge PDE Page Attribute Table selector bit selecting PA4 Write-Combining when PCD=0 and PWT=0 (bit 12).</summary>
        internal const ulong PtePat2M = 1UL << 12;

        /// <summary>IA32_PAT MSR address configuring x86_64 memory cache types.</summary>
        internal const uint MsrPat = 0x277u;

        /// <summary>IA32_PAT value keeping PA0=WB, PA1=WT, PA2=UC-, PA3=UC, and setting PA4=WC (0x01) for write-combining framebuffers.</summary>
        internal const ulong PatMsrValue = 0x0007_0401_0007_0406UL;

        /// <summary>PTE Global bit retaining supervisor TLB entries across non-global CR3 switches when CR4.PGE is enabled (bit 8).</summary>
        internal const ulong PteGlobal = 1UL << 8;

        /// <summary>PTE No-Execute bit (bit 63).</summary>
        internal const ulong PteNx = 1UL << 63;

        /// <summary>Physical 4 KB frame address mask inside a 64-bit page-table entry.</summary>
        internal const ulong AddrMask = 0x000F_FFFF_FFFF_F000UL;

        /// <summary>Standard 4 KB page size in bytes.</summary>
        internal const ulong Page4K = 0x1000UL;

        /// <summary>Huge 2 MB page size in bytes.</summary>
        internal const ulong Page2M = 0x20_0000UL;

        /// <summary>Indicates whether the kernel PML4 and higher-half direct map are loaded in CR3.</summary>
        internal static bool IsActive;

        /// <summary>Physical address of the root kernel PML4 table.</summary>
        internal static ulong Pml4Physical;

        /// <summary>Indicates whether conditional Kernel Page Table Isolation (KPTI) paired user roots are active.</summary>
        internal static bool KptiEnabled;

        /// <summary>Physical address of the minimal higher-half KPTI template PML4 copied into every task's user PML4, or 0 when KPTI is inactive.</summary>
        internal static ulong KptiPml4Physical;

        /// <summary>Exact count of 4 KB frames allocated for the root kernel and KPTI template page-table hierarchies.</summary>
        internal static ulong KernelTableFrameCount;

        /// <summary>Number of 4 KB root frames allocated per task address space (2 contiguous frames with KPTI, 1 otherwise).</summary>
        internal static ulong TaskRootFrameCount => KptiEnabled ? 2UL : 1UL;

        /// <summary>Threshold of per-task user page-table frames above which empty tables are reclaimed on unmap.</summary>
        internal const uint UserTablePruneThreshold = 512u;

        /// <summary>Bitmask of populated higher-half kernel entries in PML4[256..319].</summary>
        private static ulong _kernelPml4Mask0;

        /// <summary>Bitmask of populated higher-half kernel entries in PML4[320..383].</summary>
        private static ulong _kernelPml4Mask1;

        /// <summary>Bitmask of populated higher-half kernel entries in PML4[384..447].</summary>
        private static ulong _kernelPml4Mask2;

        /// <summary>Bitmask of populated higher-half kernel entries in PML4[448..511].</summary>
        private static ulong _kernelPml4Mask3;

        /// <summary>Bitmask of populated minimal KPTI entries in PML4[256..319].</summary>
        private static ulong _kptiPml4Mask0;

        /// <summary>Bitmask of populated minimal KPTI entries in PML4[320..383].</summary>
        private static ulong _kptiPml4Mask1;

        /// <summary>Bitmask of populated minimal KPTI entries in PML4[384..447].</summary>
        private static ulong _kptiPml4Mask2;

        /// <summary>Bitmask of populated minimal KPTI entries in PML4[448..511].</summary>
        private static ulong _kptiPml4Mask3;

        /// <summary>Translates a page-table physical frame address to a writable entry array pointer.</summary>
        /// <param name="phys">Physical address of the 4 KB page-table frame.</param>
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
            KptiEnabled = false;
            KptiPml4Physical = 0;
            KernelTableFrameCount = 0;
            _kernelPml4Mask0 = 0UL;
            _kernelPml4Mask1 = 0UL;
            _kernelPml4Mask2 = 0UL;
            _kernelPml4Mask3 = 0UL;
            _kptiPml4Mask0 = 0UL;
            _kptiPml4Mask1 = 0UL;
            _kptiPml4Mask2 = 0UL;
            _kptiPml4Mask3 = 0UL;
        }

        /// <summary>Returns the physical address of the Ring-3 user PML4 root paired with <paramref name="taskPml4Phys"/>.</summary>
        /// <param name="taskPml4Phys">Physical address of the task's kernel-side PML4 root.</param>
        /// <returns><paramref name="taskPml4Phys"/> + 4 KB when KPTI is active, or <paramref name="taskPml4Phys"/> otherwise.</returns>
        internal static ulong GetTaskUserPml4Physical(ulong taskPml4Phys)
        {
            return KptiEnabled && taskPml4Phys != 0UL && taskPml4Phys != Pml4Physical
                ? (taskPml4Phys + Page4K)
                : taskPml4Phys;
        }

        /// <summary>Records that higher-half KPTI template <paramref name="pml4Index"/> (256..511) is populated.</summary>
        /// <param name="pml4Index">Zero-based PML4 slot index.</param>
        private static void RecordKptiPml4Slot(int pml4Index)
        {
            if (pml4Index < 256 || pml4Index >= 512)
            {
                return;
            }
            int rel = pml4Index - 256;
            ulong bit = 1UL << (rel & 63);
            int group = rel >> 6;
            if (group == 0) _kptiPml4Mask0 |= bit;
            else if (group == 1) _kptiPml4Mask1 |= bit;
            else if (group == 2) _kptiPml4Mask2 |= bit;
            else _kptiPml4Mask3 |= bit;
        }

        /// <summary>Mirrors a modified user-half PML4 slot from the kernel-side task PML4 into its paired KPTI user PML4.</summary>
        /// <param name="taskPml4Phys">Physical address of the task's kernel-side PML4 root.</param>
        /// <param name="pml4Idx">Zero-based lower-half PML4 slot index (0..255).</param>
        private static void SyncKptiUserPml4Slot(ulong taskPml4Phys, int pml4Idx)
        {
            if (KptiEnabled && taskPml4Phys != 0UL && taskPml4Phys != Pml4Physical && pml4Idx < 256)
            {
                TableVirt(taskPml4Phys + Page4K)[pml4Idx] = TableVirt(taskPml4Phys)[pml4Idx];
            }
        }

        /// <summary>Allocates the minimal higher-half KPTI template PML4 and enables paired user-root isolation.</summary>
        /// <returns>True when the KPTI template root was allocated cleanly.</returns>
        internal static bool InitializeKptiTemplate()
        {
            if (KptiPml4Physical != 0UL)
            {
                KptiEnabled = true;
                return true;
            }
            ulong root = AllocZeroTablePhys(isKernelTable: true);
            if (root == 0UL)
            {
                return false;
            }
            KptiPml4Physical = root;
            KptiEnabled = true;
            return true;
        }

        /// <summary>Maps a single 4 KB supervisor-only page into the minimal higher-half KPTI template PML4.</summary>
        /// <param name="higherHalfVirt">4 KB-aligned higher-half virtual address (&gt;= <see cref="HigherHalfBase"/>).</param>
        /// <param name="physAddr">4 KB-aligned backing physical address.</param>
        /// <param name="flags">Supervisor leaf protection flags (must not include <see cref="PteUser"/> or W+X).</param>
        /// <returns>True when the page was mapped into the KPTI template.</returns>
        internal static bool MapKptiPage4K(ulong higherHalfVirt, ulong physAddr, ulong flags)
        {
            if (KptiPml4Physical == 0UL || higherHalfVirt < HigherHalfBase ||
                (higherHalfVirt & (Page4K - 1UL)) != 0UL || (physAddr & (Page4K - 1UL)) != 0UL)
            {
                return false;
            }
            if ((flags & PteUser) != 0UL || ((flags & PteWrite) != 0UL && (flags & PteNx) == 0UL))
            {
                return false;
            }
            int pml4Idx = (int)((higherHalfVirt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((higherHalfVirt >> 30) & 0x1FFUL);
            int pdIdx = (int)((higherHalfVirt >> 21) & 0x1FFUL);
            int ptIdx = (int)((higherHalfVirt >> 12) & 0x1FFUL);

            ulong pdptPhys = GetOrCreateTablePhys(KptiPml4Physical, pml4Idx, 0UL, isKernelTable: true);
            if (pdptPhys == 0UL)
            {
                return false;
            }
            RecordKptiPml4Slot(pml4Idx);
            ulong pdPhys = GetOrCreateTablePhys(pdptPhys, pdptIdx, 0UL, isKernelTable: true);
            if (pdPhys == 0UL)
            {
                return false;
            }
            ulong ptPhys = GetOrCreateTablePhys(pdPhys, pdIdx, 0UL, isKernelTable: true);
            if (ptPhys == 0UL)
            {
                return false;
            }
            TableVirt(ptPhys)[ptIdx] = (physAddr & AddrMask) | flags;
            return true;
        }

        /// <summary>Maps a contiguous higher-half direct-mapped byte range into the minimal KPTI template PML4 at 4 KB granularity.</summary>
        /// <param name="higherHalfStart">Starting higher-half virtual address.</param>
        /// <param name="byteLen">Byte length of the range.</param>
        /// <param name="flags">Supervisor leaf protection flags.</param>
        /// <returns>True when every 4 KB page covering the range was mapped cleanly.</returns>
        internal static bool MapKptiHigherHalfRange4K(ulong higherHalfStart, ulong byteLen, ulong flags)
        {
            if (byteLen == 0UL || higherHalfStart < HigherHalfBase)
            {
                return true;
            }
            ulong start = higherHalfStart & ~(Page4K - 1UL);
            ulong end = (higherHalfStart + byteLen + Page4K - 1UL) & ~(Page4K - 1UL);
            for (ulong v = start; v < end; v += Page4K)
            {
                if (!MapKptiPage4K(v, v - HigherHalfBase, flags))
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Recursively verifies that a KPTI template subtree exposes zero user bits, zero huge pages, and zero W+X leaves.</summary>
        /// <param name="tablePhys">Physical address of the current table.</param>
        /// <param name="level">Hierarchy level (3 for PDPT, 2 for PD, 1 for PT).</param>
        /// <returns>Count of KPTI isolation violations.</returns>
        private static ulong AuditKptiSubtreeRecursive(ulong tablePhys, int level)
        {
            ulong* table = TableVirt(tablePhys);
            ulong violations = 0UL;
            for (int i = 0; i < 512; i++)
            {
                ulong entry = table[i];
                if ((entry & PtePresent) == 0UL)
                {
                    continue;
                }
                if ((entry & PteUser) != 0UL)
                {
                    violations++;
                }
                if (level > 1)
                {
                    if ((entry & PtePs) != 0UL)
                    {
                        violations++;
                        continue;
                    }
                    violations += AuditKptiSubtreeRecursive(entry & AddrMask, level - 1);
                }
                else
                {
                    if ((entry & PteWrite) != 0UL && (entry & PteNx) == 0UL)
                    {
                        violations++;
                    }
                }
            }
            return violations;
        }

        /// <summary>Marks an existing 4 KB higher-half kernel leaf mapping with <see cref="PteGlobal"/> in <see cref="Pml4Physical"/>.</summary>
        /// <param name="higherHalfVirt">4 KB-aligned higher-half virtual address.</param>
        internal static void SetKernelPageGlobal4K(ulong higherHalfVirt)
        {
            if (Pml4Physical == 0UL || higherHalfVirt < HigherHalfBase)
            {
                return;
            }
            int pml4Idx = (int)((higherHalfVirt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((higherHalfVirt >> 30) & 0x1FFUL);
            int pdIdx = (int)((higherHalfVirt >> 21) & 0x1FFUL);
            int ptIdx = (int)((higherHalfVirt >> 12) & 0x1FFUL);

            ulong* pml4 = TableVirt(Pml4Physical);
            if ((pml4[pml4Idx] & PtePresent) == 0UL)
            {
                return;
            }
            ulong* pdpt = TableVirt(pml4[pml4Idx] & AddrMask);
            if ((pdpt[pdptIdx] & PtePresent) == 0UL || (pdpt[pdptIdx] & PtePs) != 0UL)
            {
                return;
            }
            ulong* pd = TableVirt(pdpt[pdptIdx] & AddrMask);
            ulong pde = pd[pdIdx];
            if ((pde & PtePresent) == 0UL)
            {
                return;
            }
            if ((pde & PtePs) != 0UL)
            {
                ulong basePhys = pde & ~0x1F_FFFFUL;
                ulong inheritedFlags = (pde & (PtePresent | PteWrite | PtePwt | PtePcd | PteGlobal | PteNx))
                    | ((pde & PtePat2M) != 0UL ? PtePat4K : 0UL);
                ulong ptPhys = AllocZeroTablePhys(isKernelTable: true);
                if (ptPhys == 0UL)
                {
                    return;
                }
                ulong* ptNew = TableVirt(ptPhys);
                for (int i = 0; i < 512; i++)
                {
                    ptNew[i] = (basePhys + ((ulong)i * Page4K)) | inheritedFlags;
                }
                pd[pdIdx] = (ptPhys & AddrMask) | PtePresent | PteWrite;
                ptNew[ptIdx] |= PteGlobal;
                return;
            }
            ulong* pt = TableVirt(pde & AddrMask);
            if ((pt[ptIdx] & PtePresent) != 0UL)
            {
                pt[ptIdx] |= PteGlobal;
            }
        }

        /// <summary>Marks a higher-half byte range in <see cref="Pml4Physical"/> with <see cref="PteGlobal"/> at 4 KB granularity.</summary>
        /// <param name="higherHalfStart">Starting higher-half virtual address.</param>
        /// <param name="byteLen">Range length in bytes.</param>
        internal static void SetKernelRangeGlobal4K(ulong higherHalfStart, ulong byteLen)
        {
            if (byteLen == 0UL || higherHalfStart < HigherHalfBase)
            {
                return;
            }
            ulong start = higherHalfStart & ~(Page4K - 1UL);
            ulong end = (higherHalfStart + byteLen + Page4K - 1UL) & ~(Page4K - 1UL);
            for (ulong v = start; v < end; v += Page4K)
            {
                SetKernelPageGlobal4K(v);
            }
        }

        /// <summary>Recursively sets <see cref="PteGlobal"/> on all supervisor leaf mappings under <paramref name="tablePhys"/> when KPTI is inactive.</summary>
        /// <param name="tablePhys">Physical address of the current page-table level.</param>
        /// <param name="level">Hierarchy level (3 for PDPT, 2 for PD, 1 for PT).</param>
        private static void MarkSubtreeGlobalRecursive(ulong tablePhys, int level)
        {
            ulong* table = TableVirt(tablePhys);
            for (int i = 0; i < 512; i++)
            {
                ulong entry = table[i];
                if ((entry & PtePresent) == 0UL || (entry & PteUser) != 0UL)
                {
                    continue;
                }
                if (level == 1 || (entry & PtePs) != 0UL)
                {
                    table[i] = entry | PteGlobal;
                }
                else
                {
                    MarkSubtreeGlobalRecursive(entry & AddrMask, level - 1);
                }
            }
        }

        /// <summary>Sets <see cref="PteGlobal"/> across all higher-half kernel leaf mappings in <see cref="Pml4Physical"/> when KPTI is inactive.</summary>
        internal static void EnableGlobalOnKernelHigherHalf()
        {
            if (KptiEnabled || Pml4Physical == 0UL)
            {
                return;
            }
            ulong* pml4 = TableVirt(Pml4Physical);
            for (int i = 256; i < 512; i++)
            {
                ulong entry = pml4[i];
                if ((entry & PtePresent) == 0UL || (entry & PteUser) != 0UL)
                {
                    continue;
                }
                MarkSubtreeGlobalRecursive(entry & AddrMask, 3);
            }
        }

        /// <summary>Audits the minimal higher-half KPTI template PML4 for cleared lower half, zero huge direct-map pages, U=0, and W^X.</summary>
        /// <returns>Count of KPTI template isolation violations.</returns>
        internal static ulong AuditKptiTemplate()
        {
            if (!KptiEnabled || KptiPml4Physical == 0UL)
            {
                return 0UL;
            }
            ulong* pml4 = TableVirt(KptiPml4Physical);
            ulong violations = 0UL;
            for (int i = 0; i < 256; i++)
            {
                if ((pml4[i] & PtePresent) != 0UL)
                {
                    violations++;
                }
            }
            for (int i = 256; i < 512; i++)
            {
                ulong entry = pml4[i];
                if ((entry & PtePresent) == 0UL)
                {
                    continue;
                }
                if ((entry & PteUser) != 0UL)
                {
                    violations++;
                }
                violations += AuditKptiSubtreeRecursive(entry & AddrMask, 3);
            }
            return violations;
        }

        /// <summary>Audits a task's paired KPTI user PML4 root for exact lower-half parity and strict higher-half template confinement.</summary>
        /// <param name="taskPml4Phys">Physical address of the task's kernel-side PML4 root.</param>
        /// <returns>Count of KPTI user-root parity or higher-half leakage violations.</returns>
        internal static ulong AuditKptiUserRoot(ulong taskPml4Phys)
        {
            if (!KptiEnabled || KptiPml4Physical == 0UL || taskPml4Phys == 0UL || taskPml4Phys == Pml4Physical)
            {
                return 0UL;
            }
            ulong* kernelTask = TableVirt(taskPml4Phys);
            ulong* userTask = TableVirt(taskPml4Phys + Page4K);
            ulong* kptiTemplate = TableVirt(KptiPml4Physical);
            ulong violations = 0UL;
            for (int i = 0; i < 256; i++)
            {
                if ((userTask[i] & ~0x60UL) != (kernelTask[i] & ~0x60UL))
                {
                    violations++;
                }
            }
            for (int i = 256; i < 512; i++)
            {
                if ((userTask[i] & ~0x60UL) != (kptiTemplate[i] & ~0x60UL))
                {
                    violations++;
                }
            }
            return violations;
        }

        /// <summary>Records that higher-half kernel <paramref name="pml4Index"/> (256..511) is populated for O(1) task PML4 creation.</summary>
        /// <param name="pml4Index">Zero-based PML4 slot index.</param>
        private static void RecordKernelPml4Slot(int pml4Index)
        {
            if (pml4Index < 256 || pml4Index >= 512)
            {
                return;
            }
            int rel = pml4Index - 256;
            ulong bit = 1UL << (rel & 63);
            int group = rel >> 6;
            if (group == 0) _kernelPml4Mask0 |= bit;
            else if (group == 1) _kernelPml4Mask1 |= bit;
            else if (group == 2) _kernelPml4Mask2 |= bit;
            else _kernelPml4Mask3 |= bit;
        }

        /// <summary>Copies all active higher-half entries covered by <paramref name="mask"/> from <paramref name="src"/> to <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination task PML4 pointer.</param>
        /// <param name="src">Source root kernel PML4 pointer.</param>
        /// <param name="baseSlot">Starting PML4 slot index (256, 320, 384, or 448).</param>
        /// <param name="mask">Bitmask of populated slots within this 64-slot group.</param>
        private static void CopyMaskedPml4Slots(ulong* dst, ulong* src, int baseSlot, ulong mask)
        {
            while (mask != 0UL)
            {
                int bit = KernelPlatform.TrailingZeroCount64(mask);
                int idx = baseSlot + bit;
                dst[idx] = src[idx];
                mask &= mask - 1UL;
            }
        }

        /// <summary>Allocates a zeroed 4 KB page-table frame and updates <see cref="KernelTableFrameCount"/> for kernel tables.</summary>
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

        /// <summary>Increments a per-task PML4 mutation epoch pointer while preserving the non-zero invariant.</summary>
        /// <param name="mutationEpoch">Optional pointer to the task's <c>Pml4MutationEpoch</c> counter mutated under VmoLock.</param>
        private static void BumpMutationEpoch(ulong* mutationEpoch)
        {
            if (mutationEpoch == null)
            {
                return;
            }
            ulong next = (*mutationEpoch) + 1UL;
            *mutationEpoch = next == 0UL ? 1UL : next;
        }

        /// <summary>Checks whether all 512 entries of a 4 KB page-table frame are non-present.</summary>
        /// <param name="table">Pointer to the 512-entry page table.</param>
        /// <returns>True when every entry in the table has its Present bit clear.</returns>
        private static bool IsTableEmpty(ulong* table)
        {
            for (int i = 0; i < 512; i++)
            {
                if ((table[i] & PtePresent) != 0UL)
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Returns the physical address of an existing child page table or allocates a new zeroed table.</summary>
        /// <param name="parentPhys">Physical address of the parent table.</param>
        /// <param name="index">Zero-based entry index (0 to 511).</param>
        /// <param name="extraFlags">Additional permission flags such as <see cref="PteUser"/>.</param>
        /// <param name="isKernelTable">True when allocating for the root kernel table hierarchy.</param>
        /// <param name="userTableFrameCount">Optional per-task counter incremented when a new user page-table frame is allocated.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged when allocating a user page-table frame.</param>
        /// <returns>The physical address of the child table, or 0 on allocation failure.</returns>
        private static ulong GetOrCreateTablePhys(ulong parentPhys, int index, ulong extraFlags, bool isKernelTable, uint* userTableFrameCount = null, uint quotaGroupId = 0u)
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
            if (!isKernelTable && quotaGroupId != 0u && !TaskQuotaStore.TryChargeFramesLocked(quotaGroupId, 1UL))
            {
                return 0;
            }
            ulong childPhys = AllocZeroTablePhys(isKernelTable);
            if (childPhys == 0)
            {
                if (!isKernelTable && quotaGroupId != 0u)
                {
                    TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                }
                return 0;
            }
            if (!isKernelTable && userTableFrameCount != null)
            {
                (*userTableFrameCount)++;
            }
            parent[index] = (childPhys & AddrMask) | PtePresent | PteWrite | extraFlags;
            if (isKernelTable && parentPhys == Pml4Physical && index >= 256)
            {
                RecordKernelPml4Slot(index);
            }
            return childPhys;
        }

        /// <summary>Installs a supervisor 2 MB huge-page mapping in the root kernel PML4.</summary>
        /// <param name="pml4Phys">Physical address of the root PML4.</param>
        /// <param name="virt">2 MB-aligned virtual address.</param>
        /// <param name="phys">2 MB-aligned physical address.</param>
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

        /// <summary>Splits an enclosing 2 MB supervisor mapping if needed and assigns a 4 KB PTE in the kernel PML4.</summary>
        /// <param name="pml4Phys">Physical address of the root PML4.</param>
        /// <param name="virt">4 KB-aligned virtual address.</param>
        /// <param name="phys">4 KB-aligned physical address.</param>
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
                ulong inheritedFlags = (pde & (PtePresent | PteWrite | PtePwt | PtePcd | PteGlobal | PteNx))
                    | ((pde & PtePat2M) != 0UL ? PtePat4K : 0UL);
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

        /// <summary>Maps a 4 KB hardware MMIO page strongly uncacheable (RW+NX+PCD+PWT) in the higher-half kernel PML4.</summary>
        /// <param name="physAddr">Physical address of the MMIO register page.</param>
        internal static void MapKernelMmio4K(ulong physAddr)
        {
            ulong alignedPhys = physAddr & AddrMask;
            ulong virt = HigherHalfBase + alignedPhys;
            ulong flags = PtePresent | PteWrite | PtePwt | PtePcd | PteNx;
            Split2MAndSet4K(Pml4Physical, virt, alignedPhys, flags);
            KernelPlatform.InvalidatePage(virt);
        }

        /// <summary>Splits the enclosing 2 MB higher-half direct-map leaf if needed and unmaps a 4 KB kernel stack guard page.</summary>
        /// <param name="physAddr">4 KB-aligned physical address of the guard frame to unmap.</param>
        internal static void UnmapKernelGuardPage4K(ulong physAddr)
        {
            if (!IsActive || Pml4Physical == 0UL)
            {
                return;
            }
            ulong pagePhys = physAddr & AddrMask;
            ulong virt = HigherHalfBase + pagePhys;
            ulong normalFlags = PtePresent | PteWrite | PteNx;
            Split2MAndSet4K(Pml4Physical, virt, pagePhys, normalFlags);

            int pml4Idx = (int)((virt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((virt >> 30) & 0x1FFUL);
            int pdIdx = (int)((virt >> 21) & 0x1FFUL);
            int ptIdx = (int)((virt >> 12) & 0x1FFUL);

            ulong* pml4 = TableVirt(Pml4Physical);
            ulong* pdpt = TableVirt(pml4[pml4Idx] & AddrMask);
            ulong* pd = TableVirt(pdpt[pdptIdx] & AddrMask);
            ulong* pt = TableVirt(pd[pdIdx] & AddrMask);
            pt[ptIdx] = 0UL;
            KernelPlatform.InvalidatePage(virt);
        }

        /// <summary>Maps a 2 MB hardware MMIO window (such as PCIe ECAM) strongly uncacheable (RW+NX+PCD+PWT) in the higher-half kernel PML4.</summary>
        /// <param name="physAddr2M">2 MB-aligned physical base address of the MMIO window.</param>
        internal static void MapKernelMmio2M(ulong physAddr2M)
        {
            ulong aligned2M = physAddr2M & ~0x1F_FFFFUL;
            ulong virt = HigherHalfBase + aligned2M;
            ulong flags = PtePresent | PteWrite | PtePwt | PtePcd | PteNx;
            Map2M(Pml4Physical, virt, aligned2M, flags);
        }

        /// <summary>Reclaims all temporary lower-half PML4[0..255] identity tables after the kernel completes higher-half entry.</summary>
        /// <returns>The number of temporary 4 KB page-table frames returned to <see cref="PhysicalAllocator"/>.</returns>
        internal static ulong ReleaseLowerHalfIdentityMap()
        {
            if (Pml4Physical == 0)
            {
                return 0;
            }
            ulong reclaimed = 0;
            ulong* pml4 = TableVirt(Pml4Physical);
            for (int i = 0; i < 256; i++)
            {
                if ((pml4[i] & PtePresent) == 0)
                {
                    continue;
                }
                ulong pdptPhys = pml4[i] & AddrMask;
                pml4[i] = 0;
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
                        KernelTableFrameCount--;
                        reclaimed++;
                    }
                    PhysicalAllocator.FreeFrame4K(pdPhys);
                    KernelTableFrameCount--;
                    reclaimed++;
                }
                PhysicalAllocator.FreeFrame4K(pdptPhys);
                KernelTableFrameCount--;
                reclaimed++;
            }
            KernelPlatform.FlushTlbGlobal();
            return reclaimed;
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

        /// <summary>Audits W^X compliance strictly across Ring-3 user slots PML4[0..255] of a task address space.</summary>
        /// <param name="taskPml4Phys">Physical address of the task PML4.</param>
        /// <returns>The count of user leaf mappings violating W^X.</returns>
        internal static ulong AuditTaskUserWx(ulong taskPml4Phys)
        {
            ulong* pml4 = TableVirt(taskPml4Phys);
            ulong violations = 0;
            for (int i = 0; i < 256; i++)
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

        /// <summary>Checks that the 64 KB Ring-3 null-guard window [0x0..0xFFFF] has zero present mappings in a task PML4.</summary>
        /// <param name="pml4">Pointer to the task PML4 entry array.</param>
        /// <returns>Count of present entries violating the null-guard window.</returns>
        private static ulong AuditNullGuardUnmapped(ulong* pml4)
        {
            if ((pml4[0] & PtePresent) == 0)
            {
                return 0;
            }
            ulong* pdpt = TableVirt(pml4[0] & AddrMask);
            if ((pdpt[0] & PtePresent) == 0)
            {
                return 0;
            }
            if ((pdpt[0] & PtePs) != 0)
            {
                return 1;
            }
            ulong* pd = TableVirt(pdpt[0] & AddrMask);
            if ((pd[0] & PtePresent) == 0)
            {
                return 0;
            }
            if ((pd[0] & PtePs) != 0)
            {
                return 1;
            }
            ulong* pt = TableVirt(pd[0] & AddrMask);
            ulong violations = 0;
            int guardPages = (int)(NullGuardEnd / Page4K);
            for (int i = 0; i < guardPages; i++)
            {
                if ((pt[i] & PtePresent) != 0)
                {
                    violations++;
                }
            }
            return violations;
        }

        /// <summary>Verifies higher-half supervisor isolation (U=0), cleared kernel lower half, task higher-half parity, and null-guard integrity.</summary>
        /// <param name="pml4Phys">Physical address of the PML4 to audit.</param>
        /// <returns>Total count of supervisor or null-guard boundary violations.</returns>
        internal static ulong AuditSupervisorBoundary(ulong pml4Phys)
        {
            ulong* pml4 = TableVirt(pml4Phys);
            ulong violations = 0;

            if (pml4Phys != Pml4Physical && Pml4Physical != 0)
            {
                ulong* kernelPml4 = TableVirt(Pml4Physical);
                for (int i = 256; i < 512; i++)
                {
                    if ((pml4[i] & ~0x60UL) != (kernelPml4[i] & ~0x60UL))
                    {
                        violations++;
                    }
                }
                violations += AuditNullGuardUnmapped(pml4);
                return violations;
            }

            for (int i = 0; i < 256; i++)
            {
                if ((pml4[i] & PtePresent) != 0)
                {
                    violations++;
                }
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

        /// <summary>Counts all 4 KB page-table frames owned by a task PML4 (the PML4 itself plus PML4[0..255] sub-tables).</summary>
        /// <param name="taskPml4Phys">Physical address of the task PML4.</param>
        /// <returns>Exact number of 4 KB page-table frames owned by the task.</returns>
        internal static ulong CountUserTableFrames(ulong taskPml4Phys)
        {
            if (taskPml4Phys == 0 || taskPml4Phys == Pml4Physical)
            {
                return 0;
            }
            ulong count = TaskRootFrameCount;
            ulong* pml4 = TableVirt(taskPml4Phys);
            for (int i = 0; i < 256; i++)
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

        /// <summary>Allocates an isolated per-task PML4 (or paired 8 KB kernel and KPTI user roots when KPTI is active).</summary>
        /// <returns>Physical address of the new kernel-side task PML4, or 0 on allocation failure.</returns>
        internal static ulong CreateTaskPml4()
        {
            ulong taskPml4Phys = KptiEnabled
                ? PhysicalAllocator.AllocZeroContiguous4K(2u)
                : PhysicalAllocator.AllocZeroFrame4K();
            if (taskPml4Phys == 0)
            {
                return 0;
            }
            ulong* src = TableVirt(Pml4Physical);
            ulong* dst = TableVirt(taskPml4Phys);
            CopyMaskedPml4Slots(dst, src, 256, _kernelPml4Mask0);
            CopyMaskedPml4Slots(dst, src, 320, _kernelPml4Mask1);
            CopyMaskedPml4Slots(dst, src, 384, _kernelPml4Mask2);
            CopyMaskedPml4Slots(dst, src, 448, _kernelPml4Mask3);
            if (KptiEnabled && KptiPml4Physical != 0UL)
            {
                ulong* kptiSrc = TableVirt(KptiPml4Physical);
                ulong* userDst = TableVirt(taskPml4Phys + Page4K);
                CopyMaskedPml4Slots(userDst, kptiSrc, 256, _kptiPml4Mask0);
                CopyMaskedPml4Slots(userDst, kptiSrc, 320, _kptiPml4Mask1);
                CopyMaskedPml4Slots(userDst, kptiSrc, 384, _kptiPml4Mask2);
                CopyMaskedPml4Slots(userDst, kptiSrc, 448, _kptiPml4Mask3);
            }
            return taskPml4Phys;
        }

        /// <summary>Maps a 4 KB physical frame into a Ring-3 task virtual address inside [0x10000..0x7FFF_FFFF_FFFF] with strict W^X enforcement.</summary>
        /// <param name="taskPml4Phys">Physical address of the target task PML4.</param>
        /// <param name="userVirt">4 KB-aligned Ring-3 virtual address inside PML4[0..255] above the 64 KB null guard.</param>
        /// <param name="physFrame">4 KB-aligned physical backing frame address.</param>
        /// <param name="writable">True to grant write permission.</param>
        /// <param name="executable">True to grant instruction execute permission (disallowed when <paramref name="writable"/> is true).</param>
        /// <param name="flushLocalTlb">True to invalidate the local CPU TLB entry when replacing an existing present mapping.</param>
        /// <param name="mutationEpoch">Optional per-task epoch pointer bumped when an existing present PTE changes.</param>
        /// <param name="userTableFrameCount">Optional per-task counter tracking allocated intermediate user page-table frames.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged when allocating intermediate user page-table frames.</param>
        /// <returns>True if the page was mapped successfully.</returns>
        internal static bool MapUser4K(
            ulong taskPml4Phys,
            ulong userVirt,
            ulong physFrame,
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

            ulong pdptPhys = GetOrCreateTablePhys(taskPml4Phys, pml4Idx, PteUser, isKernelTable: false, userTableFrameCount, quotaGroupId);
            if (pdptPhys == 0)
            {
                return false;
            }
            SyncKptiUserPml4Slot(taskPml4Phys, pml4Idx);
            ulong pdPhys = GetOrCreateTablePhys(pdptPhys, pdptIdx, PteUser, isKernelTable: false, userTableFrameCount, quotaGroupId);
            if (pdPhys == 0)
            {
                return false;
            }
            ulong ptPhys = GetOrCreateTablePhys(pdPhys, pdIdx, PteUser, isKernelTable: false, userTableFrameCount, quotaGroupId);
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
            ulong oldPte = pt[ptIdx];
            ulong newPte = (physFrame & AddrMask) | flags;
            if ((oldPte & ~0x60UL) == newPte)
            {
                return true;
            }
            pt[ptIdx] = newPte;
            if ((oldPte & PtePresent) != 0)
            {
                BumpMutationEpoch(mutationEpoch);
                if (flushLocalTlb && KernelPlatform.IsActiveCr3(taskPml4Phys))
                {
                    KernelPlatform.InvalidatePage(userVirt);
                }
            }
            return true;
        }

        /// <summary>Maps a 4 KB hardware MMIO BAR page into a Ring-3 task virtual address as strongly uncacheable NX with caller-controlled write permission.</summary>
        /// <param name="taskPml4Phys">Physical address of the target task PML4.</param>
        /// <param name="userVirt">4 KB-aligned Ring-3 virtual address inside PML4[0..255] above the 64 KB null guard.</param>
        /// <param name="mmioPhys">4 KB-aligned physical address of the PCIe MMIO BAR page.</param>
        /// <param name="writable">True to grant write permission, or false for read-only uncacheable MMIO access.</param>
        /// <param name="flushLocalTlb">True to invalidate the local CPU TLB entry when replacing an existing present mapping.</param>
        /// <param name="mutationEpoch">Optional per-task epoch pointer bumped when an existing present PTE changes.</param>
        /// <param name="userTableFrameCount">Optional per-task counter tracking allocated intermediate user page-table frames.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged when allocating intermediate user page-table frames.</param>
        /// <returns>True if the uncacheable user MMIO page was mapped successfully.</returns>
        internal static bool MapUserMmio4K(
            ulong taskPml4Phys,
            ulong userVirt,
            ulong mmioPhys,
            bool writable = true,
            bool flushLocalTlb = true,
            ulong* mutationEpoch = null,
            uint* userTableFrameCount = null,
            uint quotaGroupId = 0u)
        {
            if ((userVirt & (Page4K - 1)) != 0 || (mmioPhys & (Page4K - 1)) != 0)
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

            ulong pdptPhys = GetOrCreateTablePhys(taskPml4Phys, pml4Idx, PteUser, isKernelTable: false, userTableFrameCount, quotaGroupId);
            if (pdptPhys == 0)
            {
                return false;
            }
            SyncKptiUserPml4Slot(taskPml4Phys, pml4Idx);
            ulong pdPhys = GetOrCreateTablePhys(pdptPhys, pdptIdx, PteUser, isKernelTable: false, userTableFrameCount, quotaGroupId);
            if (pdPhys == 0)
            {
                return false;
            }
            ulong ptPhys = GetOrCreateTablePhys(pdPhys, pdIdx, PteUser, isKernelTable: false, userTableFrameCount, quotaGroupId);
            if (ptPhys == 0)
            {
                return false;
            }

            ulong flags = PtePresent | PteUser | (writable ? PteWrite : 0UL) | PtePwt | PtePcd | PteNx;
            ulong* pt = TableVirt(ptPhys);
            ulong oldPte = pt[ptIdx];
            ulong newPte = (mmioPhys & AddrMask) | flags;
            if ((oldPte & ~0x60UL) == newPte)
            {
                return true;
            }
            pt[ptIdx] = newPte;
            if ((oldPte & PtePresent) != 0)
            {
                BumpMutationEpoch(mutationEpoch);
                if (flushLocalTlb && KernelPlatform.IsActiveCr3(taskPml4Phys))
                {
                    KernelPlatform.InvalidatePage(userVirt);
                }
            }
            return true;
        }

        /// <summary>Maps a 4 KB physical framebuffer or prefetchable MMIO page into Ring 3 with PAT PA4 Write-Combining and NX.</summary>
        /// <param name="taskPml4Phys">Physical address of the target task PML4.</param>
        /// <param name="userVirt">4 KB-aligned Ring-3 virtual address inside PML4[0..255] above the 64 KB null guard.</param>
        /// <param name="mmioPhys">4 KB-aligned physical address of the framebuffer or MMIO page.</param>
        /// <param name="writable">True to grant write permission, or false for read-only write-combining access.</param>
        /// <param name="flushLocalTlb">True to invalidate the local CPU TLB entry when replacing an existing present mapping.</param>
        /// <param name="mutationEpoch">Optional per-task epoch pointer bumped when an existing present PTE changes.</param>
        /// <param name="userTableFrameCount">Optional per-task counter tracking allocated intermediate user page-table frames.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged when allocating intermediate user page-table frames.</param>
        /// <returns>True if the write-combining user page was mapped successfully.</returns>
        internal static bool MapUserWc4K(
            ulong taskPml4Phys,
            ulong userVirt,
            ulong mmioPhys,
            bool writable,
            bool flushLocalTlb = true,
            ulong* mutationEpoch = null,
            uint* userTableFrameCount = null,
            uint quotaGroupId = 0u)
        {
            if ((userVirt & (Page4K - 1)) != 0 || (mmioPhys & (Page4K - 1)) != 0)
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

            ulong pdptPhys = GetOrCreateTablePhys(taskPml4Phys, pml4Idx, PteUser, isKernelTable: false, userTableFrameCount, quotaGroupId);
            if (pdptPhys == 0)
            {
                return false;
            }
            SyncKptiUserPml4Slot(taskPml4Phys, pml4Idx);
            ulong pdPhys = GetOrCreateTablePhys(pdptPhys, pdptIdx, PteUser, isKernelTable: false, userTableFrameCount, quotaGroupId);
            if (pdPhys == 0)
            {
                return false;
            }
            ulong ptPhys = GetOrCreateTablePhys(pdPhys, pdIdx, PteUser, isKernelTable: false, userTableFrameCount, quotaGroupId);
            if (ptPhys == 0)
            {
                return false;
            }

            ulong flags = PtePresent | PteUser | (writable ? PteWrite : 0UL) | PtePat4K | PteNx;
            ulong* pt = TableVirt(ptPhys);
            ulong oldPte = pt[ptIdx];
            ulong newPte = (mmioPhys & AddrMask) | flags;
            if ((oldPte & ~0x60UL) == newPte)
            {
                return true;
            }
            pt[ptIdx] = newPte;
            if ((oldPte & PtePresent) != 0)
            {
                BumpMutationEpoch(mutationEpoch);
                if (flushLocalTlb && KernelPlatform.IsActiveCr3(taskPml4Phys))
                {
                    KernelPlatform.InvalidatePage(userVirt);
                }
            }
            return true;
        }

        /// <summary>Maps a 2 MB-aligned physical framebuffer or prefetchable MMIO huge page into Ring 3 with PAT PA4 Write-Combining and NX.</summary>
        /// <param name="taskPml4Phys">Physical address of the target task PML4.</param>
        /// <param name="userVirt">2 MB-aligned Ring-3 virtual address inside PML4[0..255] above the 64 KB null guard.</param>
        /// <param name="mmioPhys">2 MB-aligned physical address of the prefetchable MMIO BAR region.</param>
        /// <param name="writable">True to grant write permission, or false for read-only write-combining access.</param>
        /// <param name="flushLocalTlb">True to invalidate the local CPU TLB entry when replacing an existing present mapping.</param>
        /// <param name="mutationEpoch">Optional per-task epoch pointer bumped when an existing present PDE changes.</param>
        /// <param name="userTableFrameCount">Optional per-task counter tracking allocated intermediate user page-table frames.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged when allocating intermediate user page-table frames.</param>
        /// <returns>True if the 2 MB write-combining huge page was mapped successfully.</returns>
        internal static bool MapUserWc2M(
            ulong taskPml4Phys,
            ulong userVirt,
            ulong mmioPhys,
            bool writable,
            bool flushLocalTlb = true,
            ulong* mutationEpoch = null,
            uint* userTableFrameCount = null,
            uint quotaGroupId = 0u)
        {
            if ((userVirt & (Page2M - 1UL)) != 0UL || (mmioPhys & (Page2M - 1UL)) != 0UL)
            {
                return false;
            }
            if (userVirt < Page2M || userVirt >= UserVirtMax || userVirt + Page2M > UserVirtMax)
            {
                return false;
            }

            int pml4Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((userVirt >> 30) & 0x1FFUL);
            int pdIdx = (int)((userVirt >> 21) & 0x1FFUL);

            ulong pdptPhys = GetOrCreateTablePhys(taskPml4Phys, pml4Idx, PteUser, isKernelTable: false, userTableFrameCount, quotaGroupId);
            if (pdptPhys == 0)
            {
                return false;
            }
            SyncKptiUserPml4Slot(taskPml4Phys, pml4Idx);
            ulong pdPhys = GetOrCreateTablePhys(pdptPhys, pdptIdx, PteUser, isKernelTable: false, userTableFrameCount, quotaGroupId);
            if (pdPhys == 0)
            {
                return false;
            }

            ulong* pd = TableVirt(pdPhys);
            ulong oldPde = pd[pdIdx];
            if ((oldPde & PtePresent) != 0UL && (oldPde & PtePs) == 0UL)
            {
                return false;
            }

            ulong flags = PtePresent | PteUser | (writable ? PteWrite : 0UL) | PtePs | PtePat2M | PteNx;
            ulong newPde = (mmioPhys & ~0x1F_FFFFUL) | flags;
            pd[pdIdx] = newPde;
            if ((oldPde & PtePresent) != 0UL)
            {
                if (oldPde != newPde)
                {
                    BumpMutationEpoch(mutationEpoch);
                }
                if (flushLocalTlb && KernelPlatform.IsActiveCr3(taskPml4Phys))
                {
                    KernelPlatform.InvalidatePage(userVirt);
                }
            }
            return true;
        }

        /// <summary>Reports whether <paramref name="userVirt"/> is currently mapped by a user-accessible 2 MB huge-page leaf PDE.</summary>
        /// <param name="taskPml4Phys">Physical address of the target task PML4.</param>
        /// <param name="userVirt">Ring-3 virtual address inside the candidate 2 MB region.</param>
        /// <returns>True when the enclosing PDE is present, user-accessible, and has the Page Size (PS) bit set.</returns>
        internal static bool HasUser2MLargePageAt(ulong taskPml4Phys, ulong userVirt)
        {
            if (taskPml4Phys == 0UL || userVirt < Page2M || userVirt >= UserVirtMax)
            {
                return false;
            }
            int pml4Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((userVirt >> 30) & 0x1FFUL);
            int pdIdx = (int)((userVirt >> 21) & 0x1FFUL);
            ulong* pml4 = TableVirt(taskPml4Phys);
            if ((pml4[pml4Idx] & (PtePresent | PteUser)) != (PtePresent | PteUser))
            {
                return false;
            }
            ulong* pdpt = TableVirt(pml4[pml4Idx] & AddrMask);
            if ((pdpt[pdptIdx] & (PtePresent | PteUser)) != (PtePresent | PteUser) || (pdpt[pdptIdx] & PtePs) != 0UL)
            {
                return false;
            }
            ulong* pd = TableVirt(pdpt[pdptIdx] & AddrMask);
            return (pd[pdIdx] & (PtePresent | PteUser | PtePs)) == (PtePresent | PteUser | PtePs);
        }

        /// <summary>Maps a 2 MB-aligned physically contiguous normal-memory block into a Ring-3 task with strict W^X enforcement.</summary>
        /// <param name="taskPml4Phys">Physical address of the target task PML4.</param>
        /// <param name="userVirt">2 MB-aligned Ring-3 virtual address inside PML4[0..255].</param>
        /// <param name="phys2M">2 MB-aligned physical base address of 512 contiguous backing frames.</param>
        /// <param name="writable">True to grant write permission.</param>
        /// <param name="executable">True to grant instruction execute permission (disallowed when <paramref name="writable"/> is true).</param>
        /// <param name="flushLocalTlb">True to invalidate the local CPU TLB entry when replacing an existing present mapping.</param>
        /// <param name="mutationEpoch">Optional per-task epoch pointer bumped when an existing present PDE changes.</param>
        /// <param name="userTableFrameCount">Optional per-task counter tracking allocated intermediate user page-table frames.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged when allocating intermediate user page-table frames.</param>
        /// <returns>True when the 2 MB user leaf mapping is installed.</returns>
        internal static bool MapUser2M(
            ulong taskPml4Phys,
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
            if ((userVirt & (Page2M - 1UL)) != 0UL || (phys2M & (Page2M - 1UL)) != 0UL)
            {
                return false;
            }
            if (userVirt < Page2M || userVirt >= UserVirtMax || userVirt + Page2M > UserVirtMax)
            {
                return false;
            }

            int pml4Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((userVirt >> 30) & 0x1FFUL);
            int pdIdx = (int)((userVirt >> 21) & 0x1FFUL);

            ulong pdptPhys = GetOrCreateTablePhys(taskPml4Phys, pml4Idx, PteUser, isKernelTable: false, userTableFrameCount, quotaGroupId);
            if (pdptPhys == 0UL)
            {
                return false;
            }
            SyncKptiUserPml4Slot(taskPml4Phys, pml4Idx);
            ulong pdPhys = GetOrCreateTablePhys(pdptPhys, pdptIdx, PteUser, isKernelTable: false, userTableFrameCount, quotaGroupId);
            if (pdPhys == 0UL)
            {
                return false;
            }

            ulong* pd = TableVirt(pdPhys);
            ulong oldPde = pd[pdIdx];
            if ((oldPde & PtePresent) != 0UL && (oldPde & PtePs) == 0UL)
            {
                return false;
            }

            ulong flags = PtePresent | PteUser | PtePs;
            if (writable)
            {
                flags |= PteWrite;
            }
            if (!executable)
            {
                flags |= PteNx;
            }
            ulong newPde = (phys2M & ~0x1F_FFFFUL) | flags;
            if ((oldPde & ~0x60UL) == newPde)
            {
                return true;
            }
            pd[pdIdx] = newPde;
            if ((oldPde & PtePresent) != 0UL)
            {
                BumpMutationEpoch(mutationEpoch);
                if (flushLocalTlb && KernelPlatform.IsActiveCr3(taskPml4Phys))
                {
                    KernelPlatform.InvalidatePage(userVirt);
                }
            }
            return true;
        }

        /// <summary>Splits a user 2 MB huge-page PDE enclosing <paramref name="userVirt"/> into 512 4 KB leaf PTEs preserving all original attributes and physical addresses.</summary>
        /// <param name="taskPml4Phys">Physical address of the target task PML4.</param>
        /// <param name="userVirt">Ring-3 virtual address inside the candidate 2 MB region.</param>
        /// <param name="mutationEpoch">Optional per-task epoch pointer bumped when a split occurs.</param>
        /// <param name="userTableFrameCount">Optional per-task counter incremented for the newly allocated PT frame.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged for the new PT frame.</param>
        /// <returns>True when no 2 MB leaf was present or the split succeeded, or false on out-of-memory or quota failure.</returns>
        internal static bool SplitUser2MTo4K(
            ulong taskPml4Phys,
            ulong userVirt,
            ulong* mutationEpoch = null,
            uint* userTableFrameCount = null,
            uint quotaGroupId = 0u)
        {
            if (taskPml4Phys == 0UL || userVirt < Page2M || userVirt >= UserVirtMax)
            {
                return true;
            }
            int pml4Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((userVirt >> 30) & 0x1FFUL);
            int pdIdx = (int)((userVirt >> 21) & 0x1FFUL);
            ulong* pml4 = TableVirt(taskPml4Phys);
            if ((pml4[pml4Idx] & PtePresent) == 0UL)
            {
                return true;
            }
            ulong* pdpt = TableVirt(pml4[pml4Idx] & AddrMask);
            if ((pdpt[pdptIdx] & PtePresent) == 0UL || (pdpt[pdptIdx] & PtePs) != 0UL)
            {
                return true;
            }
            ulong* pd = TableVirt(pdpt[pdptIdx] & AddrMask);
            ulong pde = pd[pdIdx];
            if ((pde & (PtePresent | PtePs)) != (PtePresent | PtePs))
            {
                return true;
            }
            if (quotaGroupId != 0u && !TaskQuotaStore.TryChargeFramesLocked(quotaGroupId, 1UL))
            {
                return false;
            }
            ulong ptPhys = AllocZeroTablePhys(isKernelTable: false);
            if (ptPhys == 0UL)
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
            ulong basePhys = pde & ~0x1F_FFFFUL;
            ulong inheritedFlags = (pde & (PtePresent | PteWrite | PteUser | PtePwt | PtePcd | PteNx))
                | ((pde & PtePat2M) != 0UL ? PtePat4K : 0UL);
            ulong* pt = TableVirt(ptPhys);
            for (int i = 0; i < 512; i++)
            {
                pt[i] = (basePhys + ((ulong)i * Page4K)) | inheritedFlags;
            }
            pd[pdIdx] = (ptPhys & AddrMask) | PtePresent | PteWrite | PteUser;
            BumpMutationEpoch(mutationEpoch);
            return true;
        }

        /// <summary>Unmaps a 2 MB huge Ring-3 virtual mapping from a task address space when present.</summary>
        /// <param name="taskPml4Phys">Physical address of the target task PML4.</param>
        /// <param name="userVirt">2 MB-aligned Ring-3 virtual address to clear.</param>
        /// <param name="flushLocalTlb">True to invoke local INVLPG when active in CR3.</param>
        /// <param name="mutationEpoch">Optional per-task epoch pointer bumped when a present 2 MB PDE is cleared.</param>
        /// <returns>True if a present 2 MB user PDE was cleared.</returns>
        internal static bool UnmapUser2M(
            ulong taskPml4Phys,
            ulong userVirt,
            bool flushLocalTlb = true,
            ulong* mutationEpoch = null)
        {
            if ((userVirt & (Page2M - 1UL)) != 0UL || userVirt < Page2M || userVirt >= UserVirtMax)
            {
                return false;
            }

            int pml4Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((userVirt >> 30) & 0x1FFUL);
            int pdIdx = (int)((userVirt >> 21) & 0x1FFUL);

            ulong* pml4 = TableVirt(taskPml4Phys);
            if ((pml4[pml4Idx] & PtePresent) == 0UL)
            {
                return false;
            }
            ulong* pdpt = TableVirt(pml4[pml4Idx] & AddrMask);
            if ((pdpt[pdptIdx] & PtePresent) == 0UL || (pdpt[pdptIdx] & PtePs) != 0UL)
            {
                return false;
            }
            ulong* pd = TableVirt(pdpt[pdptIdx] & AddrMask);
            if ((pd[pdIdx] & (PtePresent | PtePs)) != (PtePresent | PtePs))
            {
                return false;
            }

            pd[pdIdx] = 0UL;
            BumpMutationEpoch(mutationEpoch);
            if (flushLocalTlb && KernelPlatform.IsActiveCr3(taskPml4Phys))
            {
                KernelPlatform.InvalidatePage(userVirt);
            }
            return true;
        }

        /// <summary>Unmaps a 4 KB Ring-3 virtual page from a task address space, prunes empty tables above the frame threshold, and optionally invalidates its local TLB entry.</summary>
        /// <param name="taskPml4Phys">Physical address of the target task PML4.</param>
        /// <param name="userVirt">4 KB-aligned Ring-3 virtual address to clear.</param>
        /// <param name="flushLocalTlb">True to invoke local INVLPG when active in CR3.</param>
        /// <param name="mutationEpoch">Optional per-task epoch pointer bumped when a present PTE is cleared.</param>
        /// <param name="userTableFrameCount">Optional per-task counter guiding bounded empty page-table reclamation.</param>
        /// <returns>True if a present PTE was cleared.</returns>
        internal static bool UnmapUser4K(
            ulong taskPml4Phys,
            ulong userVirt,
            bool flushLocalTlb = true,
            ulong* mutationEpoch = null,
            uint* userTableFrameCount = null)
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
            ulong pdptPhys = pml4[pml4Idx] & AddrMask;
            ulong* pdpt = TableVirt(pdptPhys);
            if ((pdpt[pdptIdx] & PtePresent) == 0 || (pdpt[pdptIdx] & PtePs) != 0)
            {
                return false;
            }
            ulong pdPhys = pdpt[pdptIdx] & AddrMask;
            ulong* pd = TableVirt(pdPhys);
            if ((pd[pdIdx] & PtePresent) == 0 || (pd[pdIdx] & PtePs) != 0)
            {
                return false;
            }
            ulong ptPhys = pd[pdIdx] & AddrMask;
            ulong* pt = TableVirt(ptPhys);
            if ((pt[ptIdx] & PtePresent) == 0)
            {
                return false;
            }

            pt[ptIdx] = 0;
            BumpMutationEpoch(mutationEpoch);
            if (flushLocalTlb && KernelPlatform.IsActiveCr3(taskPml4Phys))
            {
                KernelPlatform.InvalidatePage(userVirt);
            }
            return true;
        }

        /// <summary>Unlinks empty user PT, PD, and PDPT frames covering [<paramref name="startVirt"/>, <paramref name="startVirt"/> + <paramref name="pageCount"/> * 4 KB) without freeing them so the caller can perform a TLB shootdown before physical frame release.</summary>
        /// <param name="taskPml4Phys">Physical address of the target task PML4.</param>
        /// <param name="startVirt">4 KB-aligned starting Ring-3 virtual address.</param>
        /// <param name="pageCount">Number of 4 KB pages unmapped in this operation.</param>
        /// <param name="userTableFrameCount">Per-task counter of allocated intermediate user page-table frames.</param>
        /// <param name="outFreedFrames">Output buffer receiving unlinked 4 KB table frame physical addresses to free after shootdown.</param>
        /// <param name="maxFreedFrames">Maximum number of frame addresses that fit in <paramref name="outFreedFrames"/>.</param>
        /// <returns>Number of unlinked table frame addresses written to <paramref name="outFreedFrames"/>.</returns>
        internal static uint UnlinkEmptyUserTablesInRange(
            ulong taskPml4Phys,
            ulong startVirt,
            ulong pageCount,
            uint* userTableFrameCount,
            ulong* outFreedFrames,
            uint maxFreedFrames)
        {
            if (taskPml4Phys == 0 ||
                pageCount == 0 ||
                userTableFrameCount == null ||
                *userTableFrameCount <= UserTablePruneThreshold ||
                outFreedFrames == null ||
                maxFreedFrames == 0u)
            {
                return 0u;
            }
            ulong endVirt = startVirt + (pageCount * Page4K);
            if (startVirt < UserVirtMin || endVirt > UserVirtMax || endVirt < startVirt)
            {
                return 0u;
            }

            uint unlinked = 0u;
            ulong* pml4 = TableVirt(taskPml4Phys);
            ulong cur = startVirt & ~(Page2M - 1UL);
            while (cur < endVirt && unlinked < maxFreedFrames && *userTableFrameCount > UserTablePruneThreshold)
            {
                int pml4Idx = (int)((cur >> 39) & 0x1FFUL);
                int pdptIdx = (int)((cur >> 30) & 0x1FFUL);
                int pdIdx = (int)((cur >> 21) & 0x1FFUL);

                if ((pml4[pml4Idx] & PtePresent) != 0UL)
                {
                    ulong pdptPhys = pml4[pml4Idx] & AddrMask;
                    ulong* pdpt = TableVirt(pdptPhys);
                    if ((pdpt[pdptIdx] & PtePresent) != 0UL && (pdpt[pdptIdx] & PtePs) == 0UL)
                    {
                        ulong pdPhys = pdpt[pdptIdx] & AddrMask;
                        ulong* pd = TableVirt(pdPhys);
                        if ((pd[pdIdx] & PtePresent) != 0UL && (pd[pdIdx] & PtePs) == 0UL)
                        {
                            ulong ptPhys = pd[pdIdx] & AddrMask;
                            ulong* pt = TableVirt(ptPhys);
                            if (IsTableEmpty(pt))
                            {
                                pd[pdIdx] = 0UL;
                                outFreedFrames[unlinked++] = ptPhys;
                                if (*userTableFrameCount > 0u)
                                {
                                    (*userTableFrameCount)--;
                                }
                                if (unlinked < maxFreedFrames && IsTableEmpty(pd))
                                {
                                    pdpt[pdptIdx] = 0UL;
                                    outFreedFrames[unlinked++] = pdPhys;
                                    if (*userTableFrameCount > 0u)
                                    {
                                        (*userTableFrameCount)--;
                                    }
                                    if (unlinked < maxFreedFrames && IsTableEmpty(pdpt))
                                    {
                                        pml4[pml4Idx] = 0UL;
                                        SyncKptiUserPml4Slot(taskPml4Phys, pml4Idx);
                                        outFreedFrames[unlinked++] = pdptPhys;
                                        if (*userTableFrameCount > 0u)
                                        {
                                            (*userTableFrameCount)--;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                cur += Page2M;
            }
            return unlinked;
        }

        /// <summary>Looks up the leaf 4 KB page-table entry for a user-space virtual address in <paramref name="taskPml4Phys"/>.</summary>
        /// <param name="taskPml4Phys">Physical address of the task PML4.</param>
        /// <param name="userVirt">Target Ring-3 virtual address.</param>
        /// <param name="pteValue">Receives the raw 64-bit leaf PTE value when present.</param>
        /// <returns>True if <paramref name="userVirt"/> resolves to a present user-accessible 4 KB page.</returns>
        internal static bool TryLookupUserPte(ulong taskPml4Phys, ulong userVirt, out ulong pteValue)
        {
            pteValue = 0;
            if (taskPml4Phys == 0 || userVirt < UserVirtMin || userVirt >= UserVirtMax)
            {
                return false;
            }

            int pml4Idx = (int)((userVirt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((userVirt >> 30) & 0x1FFUL);
            int pdIdx = (int)((userVirt >> 21) & 0x1FFUL);
            int ptIdx = (int)((userVirt >> 12) & 0x1FFUL);

            ulong* pml4 = TableVirt(taskPml4Phys);
            if ((pml4[pml4Idx] & (PtePresent | PteUser)) != (PtePresent | PteUser))
            {
                return false;
            }
            ulong* pdpt = TableVirt(pml4[pml4Idx] & AddrMask);
            if ((pdpt[pdptIdx] & (PtePresent | PteUser)) != (PtePresent | PteUser) || (pdpt[pdptIdx] & PtePs) != 0)
            {
                return false;
            }
            ulong* pd = TableVirt(pdpt[pdptIdx] & AddrMask);
            ulong pde = pd[pdIdx];
            if ((pde & (PtePresent | PteUser)) != (PtePresent | PteUser))
            {
                return false;
            }
            if ((pde & PtePs) != 0UL)
            {
                ulong physPage = (pde & ~0x1F_FFFFUL) + (userVirt & 0x1F_F000UL);
                pteValue = (physPage & AddrMask) | (pde & (PtePresent | PteWrite | PteUser | PtePwt | PtePcd | PteNx));
                return true;
            }
            ulong* pt = TableVirt(pde & AddrMask);
            ulong leaf = pt[ptIdx];
            if ((leaf & (PtePresent | PteUser)) != (PtePresent | PteUser))
            {
                return false;
            }
            pteValue = leaf;
            return true;
        }

        /// <summary>Checks whether <paramref name="userVirt"/> maps to a present user-executable page in <paramref name="taskPml4Phys"/>.</summary>
        /// <param name="taskPml4Phys">Physical address of the task PML4.</param>
        /// <param name="userVirt">Target Ring-3 instruction pointer.</param>
        /// <returns>True when the address is mapped Present, User, and executable (NX=0).</returns>
        internal static bool IsUserExecutableAddress(ulong taskPml4Phys, ulong userVirt)
        {
            return TryLookupUserPte(taskPml4Phys, userVirt, out ulong leaf) && (leaf & PteNx) == 0;
        }

        /// <summary>Checks whether <paramref name="userVirt"/> maps to a present user-writable non-executable page in <paramref name="taskPml4Phys"/>.</summary>
        /// <param name="taskPml4Phys">Physical address of the task PML4.</param>
        /// <param name="userVirt">Target Ring-3 stack or data address.</param>
        /// <returns>True when the address is mapped Present, User, Writable, and non-executable.</returns>
        internal static bool IsUserWritableAddress(ulong taskPml4Phys, ulong userVirt)
        {
            return TryLookupUserPte(taskPml4Phys, userVirt, out ulong leaf) && (leaf & PteWrite) != 0 && (leaf & PteNx) != 0;
        }

        /// <summary>Frees every user-space page-table frame (PML4[0..255] sub-tables and the PML4 frame itself) of a task.</summary>
        /// <param name="taskPml4Phys">Physical address of the task PML4 to reclaim.</param>
        internal static void DestroyTaskPml4(ulong taskPml4Phys)
        {
            if (taskPml4Phys == 0 || taskPml4Phys == Pml4Physical)
            {
                return;
            }
            ulong* pml4 = TableVirt(taskPml4Phys);
            for (int i = 0; i < 256; i++)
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
            if (KptiEnabled)
            {
                PhysicalAllocator.FreeFrame4K(taskPml4Phys + Page4K);
            }
        }

        /// <summary>Frees a trampoline-only task PML4 hierarchy in O(1) without scanning all lower-half entries.</summary>
        /// <param name="taskPml4Phys">Physical address of the task PML4 to reclaim.</param>
        /// <param name="trampVirt">4 KB-aligned virtual address of the sole trampoline mapping.</param>
        internal static void DestroyTrampolineOnlyPml4(ulong taskPml4Phys, ulong trampVirt)
        {
            if (taskPml4Phys == 0 || taskPml4Phys == Pml4Physical)
            {
                return;
            }
            int pml4Idx = (int)((trampVirt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((trampVirt >> 30) & 0x1FFUL);
            int pdIdx = (int)((trampVirt >> 21) & 0x1FFUL);
            ulong* pml4 = TableVirt(taskPml4Phys);
            if ((pml4[pml4Idx] & PtePresent) != 0)
            {
                ulong pdptPhys = pml4[pml4Idx] & AddrMask;
                ulong* pdpt = TableVirt(pdptPhys);
                if ((pdpt[pdptIdx] & PtePresent) != 0 && (pdpt[pdptIdx] & PtePs) == 0)
                {
                    ulong pdPhys = pdpt[pdptIdx] & AddrMask;
                    ulong* pd = TableVirt(pdPhys);
                    if ((pd[pdIdx] & PtePresent) != 0 && (pd[pdIdx] & PtePs) == 0)
                    {
                        PhysicalAllocator.FreeFrame4K(pd[pdIdx] & AddrMask);
                    }
                    PhysicalAllocator.FreeFrame4K(pdPhys);
                }
                PhysicalAllocator.FreeFrame4K(pdptPhys);
            }
            PhysicalAllocator.FreeFrame4K(taskPml4Phys);
            if (KptiEnabled)
            {
                PhysicalAllocator.FreeFrame4K(taskPml4Phys + Page4K);
            }
        }

        /// <summary>Reports whether a resolved user leaf PTE permits Ring-3 writes and forbids execution (W^X writable data).</summary>
        /// <param name="leafPte">Resolved user leaf page-table entry.</param>
        /// <returns>True when the leaf entry is user-writable and non-executable.</returns>
        internal static bool IsLeafUserWritableData(ulong leafPte)
        {
            return (leafPte & (PteWrite | PteNx)) == (PteWrite | PteNx);
        }

        /// <summary>Reports whether a resolved user leaf PTE permits Ring-3 instruction execution.</summary>
        /// <param name="leafPte">Resolved user leaf page-table entry.</param>
        /// <returns>True when the leaf entry has execution enabled.</returns>
        internal static bool IsLeafUserExecutable(ulong leafPte)
        {
            return (leafPte & PteNx) == 0UL;
        }

        /// <summary>Reports whether a page-table entry at <paramref name="level"/> points to a child page-table frame rather than being absent or a huge leaf mapping.</summary>
        /// <param name="entry">Raw 64-bit page-table entry.</param>
        /// <param name="level">Hierarchy level (4 = root, 3 = PDPT, 2 = PD, 1 = PT).</param>
        /// <returns>True when <paramref name="entry"/> references a child page-table frame.</returns>
        internal static bool IsIntermediateTableEntry(ulong entry, int level)
        {
            if ((entry & PtePresent) == 0UL)
            {
                return false;
            }
            if ((level == 3 || level == 2) && (entry & PtePs) != 0UL)
            {
                return false;
            }
            return level > 1;
        }

        /// <summary>Returns the required stack alignment mask for a Pico-process syscall reflection stack pointer on x86_64.</summary>
        /// <param name="configuredRsp">Optional dedicated handler stack pointer from <c>PicoTrapFrame.HandlerRsp</c>.</param>
        /// <returns>0xF for a dedicated handler stack, or 7 for an in-place guest stack.</returns>
        internal static ulong PicoStackAlignMask(ulong configuredRsp)
        {
            return configuredRsp != 0UL ? 0xFUL : 7UL;
        }

        /// <summary>Extracts normalized fault metadata when an x86_64 Ring-3 exception matches the task's subscribed Pico fault mask.</summary>
        /// <param name="frame">Hardware trap frame captured on exception entry.</param>
        /// <param name="faultMask">Subscribed <see cref="PicoTrap.ValidFaultMask"/> subset.</param>
        /// <param name="rawFaultAddr">Linear fault address read from CR2 on #PF.</param>
        /// <param name="normalizedVec">Receives the normalized exception vector.</param>
        /// <param name="rawErrCode">Receives the hardware error code.</param>
        /// <param name="faultAddr">Receives the linear fault address on #PF or 0 otherwise.</param>
        /// <param name="guestRip">Receives the faulting guest RIP.</param>
        /// <param name="guestRsp">Receives the faulting guest RSP.</param>
        /// <param name="guestFlags">Receives sanitized guest RFLAGS.</param>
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
            normalizedVec = 0u;
            rawErrCode = 0u;
            faultAddr = 0UL;
            guestRip = 0UL;
            guestRsp = 0UL;
            guestFlags = 0UL;
            if (frame->Vector >= 32UL)
            {
                return false;
            }
            ulong bit = 1UL << (int)frame->Vector;
            if ((bit & PicoTrap.ValidFaultMask & faultMask) == 0UL)
            {
                return false;
            }
            normalizedVec = (uint)frame->Vector;
            rawErrCode = (uint)frame->ErrorCode;
            faultAddr = frame->Vector == 14UL ? rawFaultAddr : 0UL;
            guestRip = frame->Rip;
            guestRsp = frame->Rsp;
            guestFlags = (frame->Rflags & PicoTrap.SanitizedRflagsMask) | PicoTrap.InitialUserRflags;
            return true;
        }

        /// <summary>Saves x86_64 guest GPRs into <paramref name="dstRegs"/> and redirects <paramref name="frame"/> to the Ring-3 Pico fault handler.</summary>
        /// <param name="frame">Mutable hardware trap frame.</param>
        /// <param name="dstRegs">31-element register destination buffer inside <see cref="PicoFaultFrame"/>.</param>
        /// <param name="handlerRip">Validated Ring-3 fault handler RIP.</param>
        /// <param name="handlerRsp">Validated Ring-3 fault handler RSP.</param>
        /// <param name="faultFrameVaddr">Virtual address of <see cref="PicoFaultFrame"/> passed in RDI.</param>
        /// <param name="faultVec">Normalized fault vector passed in RSI.</param>
        /// <param name="faultAddr">Faulting linear address passed in RDX.</param>
        internal static void SaveAndRedirectPicoFaultFrame(
            TrapFrame* frame,
            ulong* dstRegs,
            ulong handlerRip,
            ulong handlerRsp,
            ulong faultFrameVaddr,
            uint faultVec,
            ulong faultAddr)
        {
            dstRegs[0] = frame->Rax;
            dstRegs[1] = frame->Rcx;
            dstRegs[2] = frame->Rdx;
            dstRegs[3] = frame->Rbx;
            dstRegs[4] = frame->Rbp;
            dstRegs[5] = frame->Rsi;
            dstRegs[6] = frame->Rdi;
            dstRegs[7] = frame->R8;
            dstRegs[8] = frame->R9;
            dstRegs[9] = frame->R10;
            dstRegs[10] = frame->R11;
            dstRegs[11] = frame->R12;
            dstRegs[12] = frame->R13;
            dstRegs[13] = frame->R14;
            dstRegs[14] = frame->R15;
            for (int i = 15; i < 31; i++)
            {
                dstRegs[i] = 0UL;
            }
            frame->Rip = handlerRip;
            frame->Rsp = handlerRsp;
            frame->Rflags = PicoTrap.InitialUserRflags;
            frame->Rdi = faultFrameVaddr;
            frame->Rsi = faultVec;
            frame->Rdx = faultAddr;
        }
    }
}
