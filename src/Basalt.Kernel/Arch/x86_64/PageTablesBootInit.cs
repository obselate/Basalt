using Basalt.Kernel.Memory;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Constructs and activates the kernel W^X PML4 hierarchy from the loaded PE32+ image headers.</summary>
    internal static unsafe class PageTablesBootInit
    {
        /// <summary>PE32+ section characteristic bit marking executable code.</summary>
        private const uint ImageScnMemExecute = 0x20000000u;

        /// <summary>PE32+ section characteristic bit marking writable data.</summary>
        private const uint ImageScnMemWrite = 0x80000000u;

        /// <summary>Model-Specific Register address for IA32_EFER.</summary>
        private const uint MsrEfer = 0xC0000080u;

        /// <summary>IA32_EFER Syscall Enable bit (bit 0).</summary>
        private const ulong EferSce = 1UL << 0;

        /// <summary>IA32_EFER No-Execute Enable bit (bit 11).</summary>
        private const ulong EferNxe = 1UL << 11;

        /// <summary>CR0 Write Protect bit enforcing read-only pages in Ring 0 (bit 16).</summary>
        private const ulong Cr0Wp = 1UL << 16;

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

        /// <summary>Maps physical RAM, enforces per-section W^X on the kernel image, enables CR0/CR4/EFER protections, and loads CR3.</summary>
        /// <returns>True if all W^X and higher-half direct-map checks succeed.</returns>
        internal static bool Initialize()
        {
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
                        PageTables.KernelTextSampleAddress = secStart;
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

            ulong rwxViolations = PageTables.AuditWxRecursive(PageTables.Pml4Physical, 4, out ulong leafCount);
            if (rwxViolations != 0)
            {
                SerialCom1.WriteLine("[FAIL] PML4 W^X audit detected RWX pages");
                return false;
            }

            ulong efer = CpuNative.ReadMsr(MsrEfer);
            CpuNative.WriteMsr(MsrEfer, efer | EferNxe | EferSce);

            CpuNative.WriteCr3(PageTables.Pml4Physical);
            PageTables.IsActive = true;

            ulong cr0 = CpuNative.ReadCr0();
            CpuNative.WriteCr0(cr0 | Cr0Wp);

            ulong cr4 = CpuNative.ReadCr4();
            ulong desiredCr4 = Cr4Osfxsr | Cr4Osxmmexcpt | Cr4Umip | Cr4Fsgsbase | Cr4Osxsave | Cr4Smep | Cr4Smap;
            if (CpuIdFloor.HasPcid)
            {
                desiredCr4 |= Cr4Pcide;
            }
            CpuNative.WriteCr4(cr4 | desiredCr4);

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
    }
}
