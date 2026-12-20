using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Constructs the higher-half W^X PML4 hierarchy, relocates PE32+ DIR64 pointers, and enables CPU security controls.</summary>
    internal static unsafe class PageTablesBootInit
    {
        /// <summary>PE32+ section characteristic bit marking executable code.</summary>
        private const uint ImageScnMemExecute = 0x20000000u;

        /// <summary>PE32+ section characteristic bit marking writable data.</summary>
        private const uint ImageScnMemWrite = 0x80000000u;

        /// <summary>PE32+ base relocation type indicating a 64-bit absolute virtual address fixup.</summary>
        private const ushort ImageRelBasedDir64 = 10;

        /// <summary>Model-Specific Register address for IA32_EFER.</summary>
        private const uint MsrEfer = 0xC0000080u;

        /// <summary>IA32_EFER Syscall Enable bit (bit 0).</summary>
        private const ulong EferSce = 1UL << 0;

        /// <summary>IA32_EFER No-Execute Enable bit (bit 11).</summary>
        private const ulong EferNxe = 1UL << 11;

        /// <summary>CR0 Write Protect bit enforcing read-only pages in Ring 0 (bit 16).</summary>
        private const ulong Cr0Wp = 1UL << 16;

        /// <summary>CR4 Page Global Enable bit cleared consistently across BSP and APs (bit 7).</summary>
        private const ulong Cr4Pge = 1UL << 7;

        /// <summary>Total count of PE32+ DIR64 pointers rebased to <see cref="PageTables.HigherHalfBase"/>.</summary>
        internal static ulong AppliedRelocationCount;

        /// <summary>Builds temporary lower-half plus permanent higher-half W^X tables across all discovered RAM up to 64 TB, loads CR3, rebases PE32+ DIR64 fixups, and enables supported CR0/CR4/XSAVE controls.</summary>
        /// <param name="memMapBuffer">Captured UEFI memory map bytes.</param>
        /// <param name="memMapSize">Valid byte length of <paramref name="memMapBuffer"/>.</param>
        /// <param name="descriptorSize">Stride in bytes between consecutive <see cref="EfiMemoryDescriptor"/> records.</param>
        /// <param name="appliedRelocs">Receives the exact count of rebased DIR64 image pointers.</param>
        /// <returns>True if all W^X, relocation, higher-half direct-map, and extended state checks succeed.</returns>
        internal static bool PrepareHigherHalfAndActivate(
            byte* memMapBuffer,
            nuint memMapSize,
            nuint descriptorSize,
            out ulong appliedRelocs)
        {
            appliedRelocs = 0;
            AppliedRelocationCount = 0;
            PageTables.ResetForBoot();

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
            uint sizeOfImage = *(uint*)(peHeader + 80);
            uint numDataDirs = *(uint*)(peHeader + 132);
            uint relocRva = numDataDirs > 5u ? *(uint*)(peHeader + 176) : 0u;
            uint relocSize = numDataDirs > 5u ? *(uint*)(peHeader + 180) : 0u;

            PageTables.Pml4Physical = PageTables.AllocZeroTablePhys(isKernelTable: true);
            if (PageTables.Pml4Physical == 0)
            {
                SerialCom1.WriteLine("[FAIL] Kernel PML4 frame allocation failed");
                return false;
            }

            ulong rwNx2M = PageTables.PtePresent | PageTables.PteWrite | PageTables.PteNx;
            ulong lowIdentityLimit = (PhysicalAllocator.MaxPhysicalAddress + 0x3FFF_FFFFUL) & ~0x3FFF_FFFFUL;
            if (lowIdentityLimit < 0x1_0000_0000UL)
            {
                lowIdentityLimit = 0x1_0000_0000UL;
            }
            if (lowIdentityLimit > 0x1_0000_0000UL)
            {
                lowIdentityLimit = 0x1_0000_0000UL;
            }

            for (ulong phys = 0; phys < lowIdentityLimit; phys += PageTables.Page2M)
            {
                PageTables.Map2M(PageTables.Pml4Physical, phys, phys, rwNx2M);
                PageTables.Map2M(PageTables.Pml4Physical, PageTables.HigherHalfBase + phys, phys, rwNx2M);
            }

            if (memMapBuffer != null && descriptorSize != 0 && memMapSize >= descriptorSize)
            {
                nuint descCount = memMapSize / descriptorSize;
                for (nuint i = 0; i < descCount; i++)
                {
                    EfiMemoryDescriptor* desc = (EfiMemoryDescriptor*)(memMapBuffer + (i * descriptorSize));
                    if (desc->Type == 11u || desc->Type == 12u || desc->NumberOfPages == 0UL)
                    {
                        continue;
                    }
                    ulong regionStart = desc->PhysicalStart;
                    ulong byteLen = desc->NumberOfPages * PhysicalAllocator.Page4K;
                    if (byteLen / PhysicalAllocator.Page4K != desc->NumberOfPages || regionStart >= PhysicalAllocator.MaxSupportedPhysBytes)
                    {
                        continue;
                    }
                    ulong regionEnd = regionStart + byteLen;
                    if (regionEnd < regionStart || regionEnd > PhysicalAllocator.MaxSupportedPhysBytes)
                    {
                        regionEnd = PhysicalAllocator.MaxSupportedPhysBytes;
                    }
                    MapHigherHalfRange2M(regionStart, regionEnd, lowIdentityLimit, rwNx2M);
                }
            }

            ulong bootRsp = CpuNative.ReadRsp();
            EnsureDualMapped2M(imageBase, imageBase + sizeOfImage, lowIdentityLimit, rwNx2M);
            ulong rspLow = bootRsp > PageTables.Page2M ? (bootRsp - PageTables.Page2M) : 0UL;
            EnsureDualMapped2M(rspLow, bootRsp + PageTables.Page2M, lowIdentityLimit, rwNx2M);
            if (CpuIdFloor.RsdpPhysicalAddress != 0UL)
            {
                EnsureDualMapped2M(CpuIdFloor.RsdpPhysicalAddress, CpuIdFloor.RsdpPhysicalAddress + PageTables.Page2M, lowIdentityLimit, rwNx2M);
            }
            if (memMapBuffer != null && memMapSize > 0)
            {
                ulong mapPhys = (ulong)memMapBuffer;
                EnsureDualMapped2M(mapPhys, mapPhys + memMapSize, lowIdentityLimit, rwNx2M);
            }
            if (PhysicalAllocator.FreeBitmapPhys != 0UL)
            {
                ulong bmpBytes = (((ulong)(uint)PhysicalAllocator.BitmapWordCount * 8UL) + PhysicalAllocator.Page4K - 1UL) & ~(PhysicalAllocator.Page4K - 1UL);
                EnsureDualMapped2M(PhysicalAllocator.FreeBitmapPhys, PhysicalAllocator.FreeBitmapPhys + (bmpBytes * 3UL), lowIdentityLimit, rwNx2M);
            }

            if (GopConsole.FrameBufferBase != 0 && GopConsole.FrameBufferSize != 0)
            {
                ulong fbStart4K = GopConsole.FrameBufferBase & ~(PageTables.Page4K - 1UL);
                ulong fbEnd4K = (GopConsole.FrameBufferBase + GopConsole.FrameBufferSize + PageTables.Page4K - 1UL) & ~(PageTables.Page4K - 1UL);
                ulong wcNx2M = PageTables.PtePresent | PageTables.PteWrite | PageTables.PtePat2M | PageTables.PteNx;
                ulong wcNx4K = PageTables.PtePresent | PageTables.PteWrite | PageTables.PtePat4K | PageTables.PteNx;
                ulong cur = fbStart4K;
                while (cur < fbEnd4K)
                {
                    if ((cur & (PageTables.Page2M - 1UL)) == 0UL && (fbEnd4K - cur) >= PageTables.Page2M)
                    {
                        PageTables.Map2M(PageTables.Pml4Physical, PageTables.HigherHalfBase + cur, cur, wcNx2M);
                        cur += PageTables.Page2M;
                    }
                    else
                    {
                        PageTables.Split2MAndSet4K(PageTables.Pml4Physical, PageTables.HigherHalfBase + cur, cur, wcNx4K);
                        cur += PageTables.Page4K;
                    }
                }
            }

            byte* sections = peHeader + 24 + optHeaderSize;
            uint firstSectionRva = *(uint*)(sections + 12);
            ulong headerEnd = (imageBase + firstSectionRva + PageTables.Page4K - 1) & ~(PageTables.Page4K - 1);
            for (ulong addr = imageBase; addr < headerEnd; addr += PageTables.Page4K)
            {
                PageTables.Split2MAndSet4K(PageTables.Pml4Physical, addr, addr, PageTables.PtePresent | PageTables.PteNx);
            }

            bool foundExecSection = false;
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

                ulong secStart = (imageBase + virtAddr) & ~(PageTables.Page4K - 1);
                ulong secEnd = (imageBase + virtAddr + span + PageTables.Page4K - 1) & ~(PageTables.Page4K - 1);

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
                    pageFlags = PageTables.PtePresent;
                    foundExecSection = true;
                }
                else if (isWrite)
                {
                    pageFlags = PageTables.PtePresent | PageTables.PteWrite | PageTables.PteNx;
                }
                else
                {
                    pageFlags = PageTables.PtePresent | PageTables.PteNx;
                }

                for (ulong addr = secStart; addr < secEnd; addr += PageTables.Page4K)
                {
                    PageTables.Split2MAndSet4K(PageTables.Pml4Physical, addr, addr, pageFlags);
                }
            }

            if (!foundExecSection)
            {
                SerialCom1.WriteLine("[FAIL] No RX kernel text page found");
                return false;
            }

            ulong efer = CpuNative.ReadMsr(MsrEfer);
            CpuNative.WriteMsr(MsrEfer, efer | EferNxe | EferSce);
            CpuNative.WriteMsr(PageTables.MsrPat, PageTables.PatMsrValue);

            ulong cr0 = CpuNative.ReadCr0();
            CpuNative.WriteCr0(cr0 | Cr0Wp);

            CpuNative.WriteCr3(PageTables.Pml4Physical);
            PageTables.IsActive = true;
            GopConsole.RebaseToHigherHalf(PageTables.HigherHalfBase);

            if (relocRva != 0 && relocSize >= 8u)
            {
                ulong imageEnd = imageBase + sizeOfImage;
                ulong cursor = PageTables.HigherHalfBase + imageBase + relocRva;
                ulong relocEnd = cursor + relocSize;
                while (cursor + 8UL <= relocEnd)
                {
                    uint pageRva = *(uint*)cursor;
                    uint blockSize = *(uint*)(cursor + 4);
                    if (blockSize < 8u || cursor + blockSize > relocEnd)
                    {
                        break;
                    }
                    uint count = (blockSize - 8u) >> 1;
                    ushort* entries = (ushort*)(cursor + 8);
                    for (uint i = 0; i < count; i++)
                    {
                        ushort entry = entries[i];
                        ushort relocType = (ushort)(entry >> 12);
                        uint offset = entry & 0x0FFFu;
                        if (relocType == ImageRelBasedDir64)
                        {
                            ulong* slot = (ulong*)(PageTables.HigherHalfBase + imageBase + pageRva + offset);
                            ulong val = *slot;
                            if (val >= imageBase && val < imageEnd)
                            {
                                *slot = val + PageTables.HigherHalfBase;
                                appliedRelocs++;
                            }
                        }
                    }
                    cursor += blockSize;
                }
            }

            AppliedRelocationCount = appliedRelocs;

            for (ulong addr = imageBase; addr < headerEnd; addr += PageTables.Page4K)
            {
                PageTables.Split2MAndSet4K(PageTables.Pml4Physical, PageTables.HigherHalfBase + addr, addr, PageTables.PtePresent | PageTables.PteNx);
            }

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

                ulong secStart = (imageBase + virtAddr) & ~(PageTables.Page4K - 1);
                ulong secEnd = (imageBase + virtAddr + span + PageTables.Page4K - 1) & ~(PageTables.Page4K - 1);
                bool isExec = (chars & ImageScnMemExecute) != 0;
                bool isWrite = (chars & ImageScnMemWrite) != 0;
                ulong pageFlags = isExec
                    ? PageTables.PtePresent
                    : (isWrite ? (PageTables.PtePresent | PageTables.PteWrite | PageTables.PteNx) : (PageTables.PtePresent | PageTables.PteNx));

                for (ulong addr = secStart; addr < secEnd; addr += PageTables.Page4K)
                {
                    PageTables.Split2MAndSet4K(PageTables.Pml4Physical, PageTables.HigherHalfBase + addr, addr, pageFlags);
                }
            }

            CpuNative.WriteCr3(PageTables.Pml4Physical);

            ulong rwxViolations = PageTables.AuditWxRecursive(PageTables.Pml4Physical, 4, out ulong leafCount);
            if (rwxViolations != 0)
            {
                SerialCom1.WriteLine("[FAIL] PML4 W^X audit detected RWX pages");
                return false;
            }

            ulong cr4 = CpuNative.ReadCr4() & ~Cr4Pge;
            CpuNative.WriteCr4(cr4);
            ulong desiredCr4 = CpuIdFloor.BuildEnabledCr4FeatureMask();
            CpuNative.WriteCr4(cr4 | desiredCr4);

            if (!CpuIdFloor.InitializeXsave())
            {
                SerialCom1.WriteLine("[FAIL] XSAVE/XCR0 initialization failed");
                return false;
            }

            ushort mzHigherHalf = *(ushort*)(PageTables.HigherHalfBase + imageBase);
            if (mzHigherHalf != 0x5A4Du)
            {
                SerialCom1.WriteLine("[FAIL] Higher-half direct map verification failed");
                return false;
            }

            Telemetry.Begin("early_boot", "pml4_wx", "pass");
            Telemetry.FieldDec("rwx", rwxViolations);
            Telemetry.FieldDec("leaves", leafCount);
            Telemetry.FieldDec("ktables", PageTables.KernelTableFrameCount);
            Telemetry.End();

            SerialCom1.Write("[BASALT] PML4 W^X verified (0 RWX pages, ");
            SerialCom1.WriteDec(leafCount);
            SerialCom1.WriteLine(" leaf mappings)");
            return true;
        }

        /// <summary>Maps all 2 MB physical pages in [<paramref name="startPhys"/>, <paramref name="endPhys"/>) above <paramref name="alreadyMappedLimit"/> into the higher-half direct map.</summary>
        /// <param name="startPhys">Inclusive physical start address.</param>
        /// <param name="endPhys">Exclusive physical end address.</param>
        /// <param name="alreadyMappedLimit">Lower physical address already mapped in the higher half.</param>
        /// <param name="flags">2 MB leaf page flags.</param>
        private static void MapHigherHalfRange2M(ulong startPhys, ulong endPhys, ulong alreadyMappedLimit, ulong flags)
        {
            if (endPhys <= alreadyMappedLimit || endPhys <= startPhys)
            {
                return;
            }
            ulong start2M = startPhys & ~(PageTables.Page2M - 1UL);
            ulong end2M = (endPhys + PageTables.Page2M - 1UL) & ~(PageTables.Page2M - 1UL);
            if (start2M < alreadyMappedLimit)
            {
                start2M = alreadyMappedLimit;
            }
            if (end2M > PhysicalAllocator.MaxSupportedPhysBytes)
            {
                end2M = PhysicalAllocator.MaxSupportedPhysBytes;
            }
            for (ulong phys = start2M; phys < end2M; phys += PageTables.Page2M)
            {
                PageTables.Map2M(PageTables.Pml4Physical, PageTables.HigherHalfBase + phys, phys, flags);
            }
        }

        /// <summary>Ensures any 2 MB physical pages in [<paramref name="startPhys"/>, <paramref name="endPhys"/>) above <paramref name="mapLimit"/> are mapped in both lower and higher halves.</summary>
        /// <param name="startPhys">Inclusive physical start address.</param>
        /// <param name="endPhys">Exclusive physical end address.</param>
        /// <param name="mapLimit">Upper physical address already identity and direct mapped.</param>
        /// <param name="flags">2 MB leaf page flags.</param>
        private static void EnsureDualMapped2M(ulong startPhys, ulong endPhys, ulong mapLimit, ulong flags)
        {
            if (endPhys <= mapLimit || endPhys <= startPhys)
            {
                return;
            }
            ulong start2M = startPhys & ~(PageTables.Page2M - 1UL);
            ulong end2M = (endPhys + PageTables.Page2M - 1UL) & ~(PageTables.Page2M - 1UL);
            if (start2M < mapLimit)
            {
                start2M = mapLimit;
            }
            for (ulong phys = start2M; phys < end2M; phys += PageTables.Page2M)
            {
                PageTables.Map2M(PageTables.Pml4Physical, phys, phys, flags);
                PageTables.Map2M(PageTables.Pml4Physical, PageTables.HigherHalfBase + phys, phys, flags);
            }
        }
    }
}
