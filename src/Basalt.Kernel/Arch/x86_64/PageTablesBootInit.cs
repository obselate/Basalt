using Basalt.Kernel.Memory;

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

        /// <summary>CR4 OSFXSR bit enabling SSE state save/restore (bit 9).</summary>
        private const ulong Cr4Osfxsr = 1UL << 9;

        /// <summary>CR4 OSXMMEXCPT bit enabling unmasked SIMD floating-point exceptions (bit 10).</summary>
        private const ulong Cr4Osxmmexcpt = 1UL << 10;

        /// <summary>CR4 UMIP bit restricting SGDT/SIDT/SLDT/SMSW/STR to Ring 0 (bit 11).</summary>
        private const ulong Cr4Umip = 1UL << 11;

        /// <summary>CR4 FSGSBASE bit enabling RDFSBASE/WRFSBASE instructions (bit 16).</summary>
        private const ulong Cr4Fsgsbase = 1UL << 16;

        /// <summary>CR4 PCIDE bit enabling Process Context Identifiers when supported (bit 17).</summary>
        private const ulong Cr4Pcide = 1UL << 17;

        /// <summary>CR4 OSXSAVE bit enabling XSAVE extended state instructions (bit 18).</summary>
        private const ulong Cr4Osxsave = 1UL << 18;

        /// <summary>CR4 SMEP bit preventing supervisor execution of user pages (bit 20).</summary>
        private const ulong Cr4Smep = 1UL << 20;

        /// <summary>CR4 SMAP bit preventing inadvertent supervisor access to user pages (bit 21).</summary>
        private const ulong Cr4Smap = 1UL << 21;

        /// <summary>Total count of PE32+ DIR64 pointers rebased to <see cref="PageTables.HigherHalfBase"/>.</summary>
        internal static ulong AppliedRelocationCount;

        /// <summary>Builds temporary lower-half plus permanent higher-half W^X tables, loads CR3, rebases PE32+ DIR64 fixups, and enables CR0/CR4/XSAVE.</summary>
        /// <param name="appliedRelocs">Receives the exact count of rebased DIR64 image pointers.</param>
        /// <returns>True if all W^X, relocation, higher-half direct-map, and XSAVE checks succeed.</returns>
        internal static bool PrepareHigherHalfAndActivate(out ulong appliedRelocs)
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

            ulong mapLimit = (PhysicalAllocator.MaxPhysicalAddress + 0x3FFF_FFFFUL) & ~0x3FFF_FFFFUL;
            if (mapLimit > 0x10_0000_0000UL)
            {
                mapLimit = 0x10_0000_0000UL;
            }

            PageTables.Pml4Physical = PageTables.AllocZeroTablePhys(isKernelTable: true);
            if (PageTables.Pml4Physical == 0)
            {
                SerialCom1.WriteLine("[FAIL] Kernel PML4 frame allocation failed");
                return false;
            }

            ulong rwNx2M = PageTables.PtePresent | PageTables.PteWrite | PageTables.PteNx;
            for (ulong phys = 0; phys < mapLimit; phys += PageTables.Page2M)
            {
                PageTables.Map2M(PageTables.Pml4Physical, phys, phys, rwNx2M);
                PageTables.Map2M(PageTables.Pml4Physical, PageTables.HigherHalfBase + phys, phys, rwNx2M);
            }

            ulong bootRsp = CpuNative.ReadRsp();
            EnsureDualMapped2M(imageBase, imageBase + sizeOfImage, mapLimit, rwNx2M);
            ulong rspLow = bootRsp > PageTables.Page2M ? (bootRsp - PageTables.Page2M) : 0UL;
            EnsureDualMapped2M(rspLow, bootRsp + PageTables.Page2M, mapLimit, rwNx2M);
            if (CpuIdFloor.RsdpPhysicalAddress != 0UL)
            {
                EnsureDualMapped2M(CpuIdFloor.RsdpPhysicalAddress, CpuIdFloor.RsdpPhysicalAddress + PageTables.Page2M, mapLimit, rwNx2M);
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

            PageTables.KernelTextSampleAddress = 0;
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
                    if (PageTables.KernelTextSampleAddress == 0)
                    {
                        PageTables.KernelTextSampleAddress = PageTables.HigherHalfBase + secStart;
                    }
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

            if (PageTables.KernelTextSampleAddress == 0)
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
            ulong desiredCr4 = Cr4Osfxsr | Cr4Osxmmexcpt | Cr4Fsgsbase | Cr4Osxsave | Cr4Smep | Cr4Smap;
            if (CpuIdFloor.HasUmip)
            {
                desiredCr4 |= Cr4Umip;
            }
            if (CpuIdFloor.HasPcid)
            {
                desiredCr4 |= Cr4Pcide;
            }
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

            Telemetry.Begin("stage1", "pml4_wx", "pass");
            Telemetry.FieldDec("rwx", rwxViolations);
            Telemetry.FieldDec("leaves", leafCount);
            Telemetry.FieldDec("ktables", PageTables.KernelTableFrameCount);
            Telemetry.End();

            SerialCom1.Write("[BASALT] PML4 W^X verified (0 RWX pages, ");
            SerialCom1.WriteDec(leafCount);
            SerialCom1.WriteLine(" leaf mappings)");
            return true;
        }

        /// <summary>Ensures any 2 MiB physical pages in [<paramref name="startPhys"/>, <paramref name="endPhys"/>) above <paramref name="mapLimit"/> are mapped in both lower and higher halves.</summary>
        /// <param name="startPhys">Inclusive physical start address.</param>
        /// <param name="endPhys">Exclusive physical end address.</param>
        /// <param name="mapLimit">Upper physical address already identity and direct mapped.</param>
        /// <param name="flags">2 MiB leaf page flags.</param>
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
