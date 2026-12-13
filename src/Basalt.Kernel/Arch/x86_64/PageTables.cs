using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Arch.X86_64
{
    internal static unsafe class PageTables
    {
        internal const ulong HigherHalfBase = 0xFFFF_8000_0000_0000UL;

        private const ulong PtePresent = 1UL << 0;
        private const ulong PteWrite = 1UL << 1;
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

        private static ulong _poolCursor;
        private static ulong _poolEnd;

        internal static ulong Pml4Physical;
        internal static ulong KernelTextSampleAddress;

        private static ulong* AllocZeroFrame()
        {
            if (_poolCursor + Page4K > _poolEnd)
            {
                SerialCom1.WriteLine("[FAIL] Page table frame pool exhausted");
                CpuNative.QemuExit(0x21);
            }
            ulong* frame = (ulong*)_poolCursor;
            _poolCursor += Page4K;
            for (int i = 0; i < 512; i++)
            {
                frame[i] = 0;
            }
            return frame;
        }

        private static ulong* GetOrCreateTable(ulong* parent, int index)
        {
            ulong entry = parent[index];
            if ((entry & PtePresent) != 0)
            {
                return (ulong*)(entry & AddrMask);
            }
            ulong* child = AllocZeroFrame();
            parent[index] = ((ulong)child & AddrMask) | PtePresent | PteWrite;
            return child;
        }

        private static void Map2M(ulong* pml4, ulong virt, ulong phys, ulong flags)
        {
            int pml4Idx = (int)((virt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((virt >> 30) & 0x1FFUL);
            int pdIdx = (int)((virt >> 21) & 0x1FFUL);

            ulong* pdpt = GetOrCreateTable(pml4, pml4Idx);
            ulong* pd = GetOrCreateTable(pdpt, pdptIdx);
            pd[pdIdx] = (phys & ~0x1F_FFFFUL) | PtePs | flags;
        }

        private static void Split2MAndSet4K(ulong* pml4, ulong virt, ulong phys, ulong flags)
        {
            int pml4Idx = (int)((virt >> 39) & 0x1FFUL);
            int pdptIdx = (int)((virt >> 30) & 0x1FFUL);
            int pdIdx = (int)((virt >> 21) & 0x1FFUL);
            int ptIdx = (int)((virt >> 12) & 0x1FFUL);

            ulong* pdpt = GetOrCreateTable(pml4, pml4Idx);
            ulong* pd = GetOrCreateTable(pdpt, pdptIdx);
            ulong pde = pd[pdIdx];

            ulong* pt;
            if ((pde & PtePresent) != 0 && (pde & PtePs) != 0)
            {
                ulong basePhys = pde & ~0x1F_FFFFUL;
                ulong inheritedFlags = (pde & (PtePresent | PteWrite | PteNx));
                pt = AllocZeroFrame();
                for (int i = 0; i < 512; i++)
                {
                    pt[i] = (basePhys + ((ulong)i * Page4K)) | inheritedFlags;
                }
                pd[pdIdx] = ((ulong)pt & AddrMask) | PtePresent | PteWrite;
            }
            else if ((pde & PtePresent) != 0)
            {
                pt = (ulong*)(pde & AddrMask);
            }
            else
            {
                pt = AllocZeroFrame();
                pd[pdIdx] = ((ulong)pt & AddrMask) | PtePresent | PteWrite;
            }

            pt[ptIdx] = (phys & AddrMask) | flags;
        }

        private static ulong AuditWxRecursive(ulong* table, int level, out ulong leafCount)
        {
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
                    ulong* child = (ulong*)(entry & AddrMask);
                    violations += AuditWxRecursive(child, level - 1, out ulong childLeaves);
                    leafCount += childLeaves;
                }
            }

            return violations;
        }

        internal static bool Initialize(byte* memMapBuffer, nuint memMapSize, nuint descriptorSize)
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
            uint sizeOfImage = *(uint*)(peHeader + 24 + 56);
            ulong imageEnd = (imageBase + sizeOfImage + Page4K - 1) & ~(Page4K - 1);
            ulong currentRsp = CpuNative.ReadRsp();

            ulong maxPhys = 0x1_0000_0000UL;
            if (GopConsole.FrameBufferBase != 0)
            {
                ulong fbEnd = GopConsole.FrameBufferBase + GopConsole.FrameBufferSize;
                if (fbEnd > maxPhys)
                {
                    maxPhys = fbEnd;
                }
            }

            ulong bestPoolBase = 0;
            ulong bestPoolBytes = 0;
            nuint descCount = memMapSize / descriptorSize;

            for (nuint i = 0; i < descCount; i++)
            {
                EfiMemoryDescriptor* desc = (EfiMemoryDescriptor*)(memMapBuffer + (i * descriptorSize));
                ulong regionStart = desc->PhysicalStart;
                ulong regionBytes = desc->NumberOfPages * Page4K;
                ulong regionEnd = regionStart + regionBytes;

                if (regionEnd > maxPhys)
                {
                    maxPhys = regionEnd;
                }

                if (desc->Type == 7 && regionStart >= 0x20_0000UL && regionBytes >= 0x40_0000UL)
                {
                    bool overlapsImage = regionStart < imageEnd && regionEnd > imageBase;
                    bool overlapsStack = regionStart < (currentRsp + 0x2_0000UL) && regionEnd > (currentRsp - 0x2_0000UL);
                    if (!overlapsImage && !overlapsStack && regionBytes > bestPoolBytes)
                    {
                        bestPoolBase = regionStart;
                        bestPoolBytes = regionBytes;
                    }
                }
            }

            if (bestPoolBase == 0)
            {
                SerialCom1.WriteLine("[FAIL] No conventional memory pool for page tables");
                return false;
            }

            _poolCursor = bestPoolBase;
            _poolEnd = bestPoolBase + 0x20_0000UL;

            ulong mapLimit = (maxPhys + 0x3FFF_FFFFUL) & ~0x3FFF_FFFFUL;
            if (mapLimit > 0x10_0000_0000UL)
            {
                mapLimit = 0x10_0000_0000UL;
            }

            ulong* pml4 = AllocZeroFrame();
            Pml4Physical = (ulong)pml4;

            ulong rwNx2M = PtePresent | PteWrite | PteNx;
            for (ulong phys = 0; phys < mapLimit; phys += Page2M)
            {
                Map2M(pml4, phys, phys, rwNx2M);
                Map2M(pml4, HigherHalfBase + phys, phys, rwNx2M);
            }

            byte* sections = peHeader + 24 + optHeaderSize;
            uint firstSectionRva = *(uint*)(sections + 12);
            ulong headerEnd = (imageBase + firstSectionRva + Page4K - 1) & ~(Page4K - 1);
            for (ulong addr = imageBase; addr < headerEnd; addr += Page4K)
            {
                Split2MAndSet4K(pml4, addr, addr, PtePresent | PteNx);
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
                    Split2MAndSet4K(pml4, addr, addr, pageFlags);
                }
            }

            if (KernelTextSampleAddress == 0)
            {
                SerialCom1.WriteLine("[FAIL] No RX kernel text page found");
                return false;
            }

            ulong rwxViolations = AuditWxRecursive(pml4, 4, out ulong leafCount);
            if (rwxViolations != 0)
            {
                SerialCom1.WriteLine("[FAIL] PML4 W^X audit detected RWX pages");
                return false;
            }

            ulong efer = CpuNative.ReadMsr(MsrEfer);
            CpuNative.WriteMsr(MsrEfer, efer | EferNxe | EferSce);

            CpuNative.WriteCr3(Pml4Physical);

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
