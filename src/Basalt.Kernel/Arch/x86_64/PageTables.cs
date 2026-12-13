using Basalt.Kernel.Memory;

namespace Basalt.Kernel.Arch.X86_64
{
    internal static unsafe class PageTables
    {
        internal const ulong HigherHalfBase = 0xFFFF_8000_0000_0000UL;
        internal const ulong UserVirtMin = 0x0000_0080_0000_0000UL;
        internal const ulong UserVirtMax = 0x0000_8000_0000_0000UL;

        private const ulong PtePresent = 1UL << 0;
        private const ulong PteWrite = 1UL << 1;
        private const ulong PteUser = 1UL << 2;
        private const ulong PtePs = 1UL << 7;
        private const ulong PteNx = 1UL << 63;
        private const ulong AddrMask = 0x000F_FFFF_FFFF_F000UL;
        private const ulong Page4K = 0x1000UL;
        private const ulong Page2M = 0x20_0000UL;

        private const uint ImageScnMemExecute = 0x20000000u;
        private const uint ImageScnMemWrite = 0x80000000u;

        private const uint MsrEfer = 0xC0000080u;
        private const ulong EferSce = 1UL << 0;
        private const ulong EferNxe = 1UL << 11;
        private const ulong Cr0Wp = 1UL << 16;

        private const ulong Cr4Osfxsr = 1UL << 9;
        private const ulong Cr4Osxmmexcpt = 1UL << 10;
        private const ulong Cr4Umip = 1UL << 11;
        private const ulong Cr4Fsgsbase = 1UL << 16;
        private const ulong Cr4Pcide = 1UL << 17;
        private const ulong Cr4Osxsave = 1UL << 18;
        private const ulong Cr4Smep = 1UL << 20;
        private const ulong Cr4Smap = 1UL << 21;

        internal static bool IsActive;
        internal static ulong Pml4Physical;
        internal static ulong KernelTextSampleAddress;

        private static ulong* TableVirt(ulong phys)
        {
            return (ulong*)PhysicalAllocator.PhysToVirt(phys);
        }

        private static ulong AllocZeroTablePhys()
        {
            ulong phys = PhysicalAllocator.AllocZeroFrame4K();
            if (phys == 0)
            {
                SerialCom1.WriteLine("[FAIL] Page table frame allocation failed");
                CpuNative.QemuExit(0x21);
            }
            return phys;
        }

        private static ulong GetOrCreateTablePhys(ulong parentPhys, int index, ulong extraFlags)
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
            ulong childPhys = AllocZeroTablePhys();
            parent[index] = (childPhys & AddrMask) | PtePresent | PteWrite | extraFlags;
            return childPhys;
        }

        private static void Map2M(ulong pml4Phys, ulong virt, ulong phys, ulong flags)
        {
            int pml4Idx = (int)((virt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((virt >> 30) & 0x1FFUL);
            int pdIdx = (int)((virt >> 21) & 0x1FFUL);

            ulong pdptPhys = GetOrCreateTablePhys(pml4Phys, pml4Idx, 0);
            ulong pdPhys = GetOrCreateTablePhys(pdptPhys, pdptIdx, 0);
            ulong* pd = TableVirt(pdPhys);
            pd[pdIdx] = (phys & ~0x1F_FFFFUL) | PtePs | flags;
        }

        private static void Split2MAndSet4K(ulong pml4Phys, ulong virt, ulong phys, ulong flags)
        {
            int pml4Idx = (int)((virt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((virt >> 30) & 0x1FFUL);
            int pdIdx = (int)((virt >> 21) & 0x1FFUL);
            int ptIdx = (int)((virt >> 12) & 0x1FFUL);

            ulong pdptPhys = GetOrCreateTablePhys(pml4Phys, pml4Idx, 0);
            ulong pdPhys = GetOrCreateTablePhys(pdptPhys, pdptIdx, 0);
            ulong* pd = TableVirt(pdPhys);
            ulong pde = pd[pdIdx];

            ulong ptPhys;
            if ((pde & PtePresent) != 0 && (pde & PtePs) != 0)
            {
                ulong basePhys = pde & ~0x1F_FFFFUL;
                ulong inheritedFlags = pde & (PtePresent | PteWrite | PteNx);
                ptPhys = AllocZeroTablePhys();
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
                ptPhys = AllocZeroTablePhys();
                pd[pdIdx] = (ptPhys & AddrMask) | PtePresent | PteWrite;
            }

            ulong* pt = TableVirt(ptPhys);
            pt[ptIdx] = (phys & AddrMask) | flags;
        }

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

            ulong pdptPhys = GetOrCreateTablePhys(taskPml4Phys, pml4Idx, PteUser);
            ulong pdPhys = GetOrCreateTablePhys(pdptPhys, pdptIdx, PteUser);
            ulong ptPhys = GetOrCreateTablePhys(pdPhys, pdIdx, PteUser);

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
            CpuNative.Invlpg(userVirt);
            return true;
        }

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
            CpuNative.Invlpg(userVirt);
            return true;
        }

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

        internal static bool Initialize()
        {
            ulong imageBase = CpuNative.GetImageBase();
            uint peOffset = *(uint*)(imageBase + 0x3C);
            byte* peHeader = (byte*)(imageBase + peOffset);
            if (*(uint*)peHeader != 0x00004550u)
            {
                SerialCom1.WriteLine("[FAIL] Invalid PE32+ header at __ImageBase");
                return false;
            }

            ushort sectionCount = *(ushort*)(peHeader + 6);
            ushort optHeaderSize = *(ushort*)(peHeader + 20);

            ulong mapLimit = (PhysicalAllocator.MaxPhysicalAddress + 0x3FFF_FFFFUL) & ~0x3FFF_FFFFUL;
            if (mapLimit > 0x10_0000_0000UL)
            {
                mapLimit = 0x10_0000_0000UL;
            }

            Pml4Physical = AllocZeroTablePhys();

            ulong rwNx2M = PtePresent | PteWrite | PteNx;
            for (ulong phys = 0; phys < mapLimit; phys += Page2M)
            {
                Map2M(Pml4Physical, phys, phys, rwNx2M);
                Map2M(Pml4Physical, HigherHalfBase + phys, phys, rwNx2M);
            }

            byte* sections = peHeader + 24 + optHeaderSize;
            uint firstSectionRva = *(uint*)(sections + 12);
            ulong headerEnd = (imageBase + firstSectionRva + Page4K - 1) & ~(Page4K - 1);
            for (ulong addr = imageBase; addr < headerEnd; addr += Page4K)
            {
                Split2MAndSet4K(Pml4Physical, addr, addr, PtePresent | PteNx);
            }

            KernelTextSampleAddress = 0;
            for (int s = 0; s < sectionCount; s++)
            {
                byte* sec = sections + (s * 40);
                uint virtSize = *(uint*)(sec + 8);
                uint virtAddr = *(uint*)(sec + 12);
                uint rawSize = *(uint*)(sec + 16);
                uint chars = *(uint*)(sec + 36);

                uint span = virtSize > rawSize ? virtSize : rawSize;
                if (span == 0)
                {
                    continue;
                }

                ulong secStart = (imageBase + virtAddr) & ~(Page4K - 1);
                ulong secEnd = (imageBase + virtAddr + span + Page4K - 1) & ~(Page4K - 1);

                bool isExec = (chars & ImageScnMemExecute) != 0;
                bool isWrite = (chars & ImageScnMemWrite) != 0;

                if (isExec && isWrite)
                {
                    SerialCom1.WriteLine("[FAIL] PE section requests RWX");
                    return false;
                }

                ulong pageFlags;
                if (isExec)
                {
                    pageFlags = PtePresent;
                    if (KernelTextSampleAddress == 0)
                    {
                        KernelTextSampleAddress = secStart;
                    }
                }
                else if (isWrite)
                {
                    pageFlags = PtePresent | PteWrite | PteNx;
                }
                else
                {
                    pageFlags = PtePresent | PteNx;
                }

                for (ulong addr = secStart; addr < secEnd; addr += Page4K)
                {
                    Split2MAndSet4K(Pml4Physical, addr, addr, pageFlags);
                }
            }

            if (KernelTextSampleAddress == 0)
            {
                SerialCom1.WriteLine("[FAIL] No RX kernel text page found");
                return false;
            }

            ulong rwxViolations = AuditWxRecursive(Pml4Physical, 4, out ulong leafCount);
            if (rwxViolations != 0)
            {
                SerialCom1.WriteLine("[FAIL] PML4 W^X audit detected RWX pages");
                return false;
            }

            ulong efer = CpuNative.ReadMsr(MsrEfer);
            CpuNative.WriteMsr(MsrEfer, efer | EferNxe | EferSce);

            CpuNative.WriteCr3(Pml4Physical);
            IsActive = true;

            ulong cr0 = CpuNative.ReadCr0();
            CpuNative.WriteCr0(cr0 | Cr0Wp);

            ulong cr4 = CpuNative.ReadCr4();
            ulong desiredCr4 = Cr4Osfxsr | Cr4Osxmmexcpt | Cr4Umip | Cr4Fsgsbase | Cr4Osxsave | Cr4Smep | Cr4Smap;
            if (CpuIdFloor.HasPcid)
            {
                desiredCr4 |= Cr4Pcide;
            }
            CpuNative.WriteCr4(cr4 | desiredCr4);

            ushort mzHigherHalf = *(ushort*)(HigherHalfBase + imageBase);
            if (mzHigherHalf != 0x5A4Du)
            {
                SerialCom1.WriteLine("[FAIL] Higher-half direct map verification failed");
                return false;
            }

            SerialCom1.Write("[BASALT] PML4 W^X verified (0 RWX pages, ");
            SerialCom1.WriteDec(leafCount);
            SerialCom1.WriteLine(" leaf mappings)");
            return true;
        }
    }
}
