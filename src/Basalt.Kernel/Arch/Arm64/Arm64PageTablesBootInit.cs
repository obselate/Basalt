using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Arch.Arm64
{
    /// <summary>Constructs the higher-half ARM64 VMSAv8-64 kernel map, rebases PE32+ relocations, and activates EL1 paging.</summary>
    internal static unsafe class Arm64PageTablesBootInit
    {
        /// <summary>Count of PE32+ DIR64 relocations applied to BOOTAA64.EFI prior to higher-half pivot.</summary>
        internal static ulong AppliedRelocationCount;

        /// <summary>Encoded TCR_EL1 value cached for secondary-CPU PSCI bring-up.</summary>
        internal static ulong ActiveTcrEl1;

        /// <summary>Encoded SCTLR_EL1 value cached for secondary-CPU PSCI bring-up.</summary>
        internal static ulong ActiveSctlrEl1;

        /// <summary>Builds higher-half W^X VMSAv8-64 tables, applies PE32+ DIR64 relocations, and activates EL1h paging.</summary>
        /// <param name="memMapBuffer">Captured UEFI memory map bytes.</param>
        /// <param name="memMapSize">Valid byte length of <paramref name="memMapBuffer"/>.</param>
        /// <param name="descriptorSize">Stride in bytes between consecutive UEFI descriptors.</param>
        /// <param name="appliedRelocs">Receives the count of applied DIR64 relocations.</param>
        /// <returns>True when higher-half activation and W^X auditing succeeded.</returns>
        internal static bool PrepareHigherHalfAndActivate(
            byte* memMapBuffer,
            nuint memMapSize,
            nuint descriptorSize,
            out ulong appliedRelocs)
        {
            appliedRelocs = 0UL;
            AppliedRelocationCount = 0UL;
            PageTables.ResetForBoot();

            PageTables.Pml4Physical = PageTables.AllocZeroTablePhys(isKernelTable: true);

            ulong maxPhys = PhysicalAllocator.MaxPhysicalAddress;
            ulong imageBase = CpuNative.GetImageBase();
            uint peOffset = *(uint*)(imageBase + 0x3C);
            byte* peHeader = (byte*)(imageBase + peOffset);
            uint sizeOfImage = *(uint*)(peHeader + 24 + 56);
            ulong imageEnd = (imageBase + sizeOfImage + PageTables.Page4K - 1UL) & ~(PageTables.Page4K - 1UL);
            if (imageEnd > maxPhys)
            {
                maxPhys = imageEnd;
            }
            if (maxPhys < 0x1_0000_0000UL)
            {
                maxPhys = 0x1_0000_0000UL;
            }

            ulong maxMapLimit = PhysicalAllocator.MaxSupportedPhysBytes;
            if (maxPhys > maxMapLimit)
            {
                maxPhys = maxMapLimit;
            }

            ulong directMapEnd = (maxPhys + PageTables.Page2M - 1UL) & ~(PageTables.Page2M - 1UL);
            ulong kernelRwBlockAttrs = PageTables.AttrNormalWb | PageTables.PteShInner | PageTables.PteAf | PageTables.PtePxn | PageTables.PteUxn;

            for (ulong p = 0UL; p < directMapEnd; p += PageTables.Page2M)
            {
                PageTables.Map2M(PageTables.Pml4Physical, p, p, kernelRwBlockAttrs);
                PageTables.Map2M(PageTables.Pml4Physical, PageTables.HigherHalfBase + p, p, kernelRwBlockAttrs);
            }

            if (memMapBuffer != null && descriptorSize != 0)
            {
                nuint descCount = memMapSize / descriptorSize;
                for (nuint i = 0; i < descCount; i++)
                {
                    EfiMemoryDescriptor* d = (EfiMemoryDescriptor*)(memMapBuffer + (i * descriptorSize));
                    if (d->NumberOfPages == 0UL || d->PhysicalStart >= maxMapLimit)
                    {
                        continue;
                    }
                    ulong dEnd = d->PhysicalStart + (d->NumberOfPages * PageTables.Page4K);
                    if (dEnd < d->PhysicalStart || dEnd > maxMapLimit)
                    {
                        dEnd = maxMapLimit;
                    }
                    if (dEnd <= directMapEnd)
                    {
                        continue;
                    }
                    ulong start2M = d->PhysicalStart & ~(PageTables.Page2M - 1UL);
                    ulong end2M = (dEnd + PageTables.Page2M - 1UL) & ~(PageTables.Page2M - 1UL);
                    ulong attrs = (d->Type == 11u || d->Type == 12u)
                        ? (PageTables.AttrDeviceMmio | PageTables.PteAf | PageTables.PtePxn | PageTables.PteUxn)
                        : kernelRwBlockAttrs;
                    for (ulong p = start2M; p < end2M; p += PageTables.Page2M)
                    {
                        PageTables.Map2M(PageTables.Pml4Physical, p, p, attrs);
                        PageTables.Map2M(PageTables.Pml4Physical, PageTables.HigherHalfBase + p, p, attrs);
                    }
                }
            }

            if (SerialPl011.UartBasePhys != 0UL)
            {
                PageTables.MapEarlyBootMmio4K(SerialPl011.UartBasePhys);
            }

            if (GopConsole.PhysicalBase != 0UL && GopConsole.FrameBufferSize != 0UL)
            {
                ulong fbStart = GopConsole.PhysicalBase & ~(PageTables.Page4K - 1UL);
                ulong fbEnd = (GopConsole.PhysicalBase + GopConsole.FrameBufferSize + PageTables.Page4K - 1UL) & ~(PageTables.Page4K - 1UL);
                ulong wcAttrs = PageTables.AttrNormalNc | PageTables.PteShInner | PageTables.PteAf | PageTables.PtePxn | PageTables.PteUxn;
                ulong cur = fbStart;
                while (cur < fbEnd)
                {
                    if ((cur & (PageTables.Page2M - 1UL)) == 0UL && (fbEnd - cur) >= PageTables.Page2M)
                    {
                        PageTables.Map2M(PageTables.Pml4Physical, cur, cur, wcAttrs);
                        PageTables.Map2M(PageTables.Pml4Physical, PageTables.HigherHalfBase + cur, cur, wcAttrs);
                        cur += PageTables.Page2M;
                    }
                    else
                    {
                        PageTables.Split2MAndSet4K(PageTables.Pml4Physical, cur, cur, wcAttrs);
                        PageTables.Split2MAndSet4K(PageTables.Pml4Physical, PageTables.HigherHalfBase + cur, cur, wcAttrs);
                        cur += PageTables.Page4K;
                    }
                }
            }

            ushort numSections = *(ushort*)(peHeader + 6);
            ushort optHeaderSize = *(ushort*)(peHeader + 20);
            byte* secTable = peHeader + 24 + optHeaderSize;

            ulong kernelRoAttrs = PageTables.AttrNormalWb | PageTables.PteApReadOnly | PageTables.PteShInner | PageTables.PteAf | PageTables.PtePxn | PageTables.PteUxn;
            ulong kernelRxAttrs = PageTables.AttrNormalWb | PageTables.PteApReadOnly | PageTables.PteShInner | PageTables.PteAf | PageTables.PteUxn;
            ulong kernelRwAttrs = PageTables.AttrNormalWb | PageTables.PteShInner | PageTables.PteAf | PageTables.PtePxn | PageTables.PteUxn;

            PageTables.Split2MAndSet4K(PageTables.Pml4Physical, imageBase, imageBase, kernelRoAttrs);

            for (int s = 0; s < numSections; s++)
            {
                byte* sec = secTable + (s * 40);
                uint virtSize = *(uint*)(sec + 8);
                uint virtAddr = *(uint*)(sec + 12);
                uint rawSize = *(uint*)(sec + 16);
                uint ch = *(uint*)(sec + 36);
                uint span = virtSize > rawSize ? virtSize : rawSize;
                if (span == 0u)
                {
                    continue;
                }

                bool isExec = (ch & 0x2000_0000u) != 0u;
                bool isWrite = (ch & 0x8000_0000u) != 0u;
                if (isExec && isWrite)
                {
                    SerialPl011.WriteLine("[FAIL] BOOTAA64.EFI contains W+X section");
                    return false;
                }

                ulong idAttrs = isExec ? kernelRxAttrs : (isWrite ? kernelRwAttrs : kernelRoAttrs);
                ulong startPhys = (imageBase + virtAddr) & ~0xFFFUL;
                ulong endPhys = (imageBase + virtAddr + span + PageTables.Page4K - 1UL) & ~0xFFFUL;
                for (ulong p = startPhys; p < endPhys; p += PageTables.Page4K)
                {
                    PageTables.Split2MAndSet4K(PageTables.Pml4Physical, p, p, idAttrs);
                    PageTables.Split2MAndSet4K(PageTables.Pml4Physical, PageTables.HigherHalfBase + p, p, kernelRwAttrs);
                }
            }

            ulong ips = Arm64CpuFloor.SupportedIpsCode;
            ulong tcr = 16UL
                | (1UL << 8)
                | (1UL << 10)
                | (3UL << 12)
                | (0UL << 14)
                | (16UL << 16)
                | (1UL << 24)
                | (1UL << 26)
                | (3UL << 28)
                | (2UL << 30)
                | (ips << 32)
                | (Arm64CpuFloor.Has16BitAsid ? (1UL << 36) : 0UL);

            ulong sctlr = (1UL << 0)
                | (1UL << 2)
                | (1UL << 3)
                | (1UL << 4)
                | (1UL << 11)
                | (1UL << 12)
                | (1UL << 14)
                | (1UL << 15)
                | (1UL << 20)
                | (1UL << 22)
                | (Arm64CpuFloor.HasPan ? 0UL : (1UL << 23))
                | (1UL << 26)
                | (1UL << 28)
                | (1UL << 29);

            ActiveTcrEl1 = tcr;
            ActiveSctlrEl1 = sctlr;

            CpuNative.DropToEl1AndActivatePaging(PageTables.MairEl1Value, tcr, PageTables.Pml4Physical, sctlr);
            PageTables.IsActive = true;

            byte* hhPeHeader = (byte*)(PageTables.HigherHalfBase + imageBase + peOffset);
            appliedRelocs = ApplyKernelHigherHalfRelocations(imageBase, hhPeHeader);
            AppliedRelocationCount = appliedRelocs;
            if (appliedRelocs == 0UL)
            {
                SerialPl011.WriteLine("[FAIL] BOOTAA64.EFI DIR64 relocation count is zero");
                return false;
            }

            PageTables.Split2MAndSet4K(PageTables.Pml4Physical, PageTables.HigherHalfBase + imageBase, imageBase, kernelRoAttrs);
            byte* hhSecTable = hhPeHeader + 24 + optHeaderSize;
            for (int s = 0; s < numSections; s++)
            {
                byte* sec = hhSecTable + (s * 40);
                uint virtSize = *(uint*)(sec + 8);
                uint virtAddr = *(uint*)(sec + 12);
                uint rawSize = *(uint*)(sec + 16);
                uint ch = *(uint*)(sec + 36);
                uint span = virtSize > rawSize ? virtSize : rawSize;
                if (span == 0u)
                {
                    continue;
                }

                bool isExec = (ch & 0x2000_0000u) != 0u;
                bool isWrite = (ch & 0x8000_0000u) != 0u;
                ulong secAttrs = isExec ? kernelRxAttrs : (isWrite ? kernelRwAttrs : kernelRoAttrs);
                ulong startPhys = (imageBase + virtAddr) & ~0xFFFUL;
                ulong endPhys = (imageBase + virtAddr + span + PageTables.Page4K - 1UL) & ~0xFFFUL;
                for (ulong p = startPhys; p < endPhys; p += PageTables.Page4K)
                {
                    PageTables.Split2MAndSet4K(PageTables.Pml4Physical, PageTables.HigherHalfBase + p, p, secAttrs);
                }
            }

            for (ulong p = imageBase; p < imageEnd; p += PageTables.Page4K)
            {
                CpuNative.SyncInstructionCachePage(PageTables.HigherHalfBase + p);
            }
            CpuNative.TlbiAllIs();

            ulong wxViolations = PageTables.AuditWxRecursive(PageTables.Pml4Physical, 4, out ulong leafCount);
            ulong supViolations = PageTables.AuditSupervisorBoundary(PageTables.Pml4Physical);
            Telemetry.Begin("early_boot", "pml4_wx", (wxViolations == 0UL && supViolations == 0UL) ? "pass" : "fail");
            Telemetry.FieldDec("rwx", wxViolations);
            Telemetry.FieldDec("sup", supViolations);
            Telemetry.FieldDec("leaves", leafCount);
            Telemetry.FieldDec("pt_frames", PageTables.KernelTableFrameCount);
            Telemetry.End();
            if (wxViolations != 0UL || supViolations != 0UL)
            {
                SerialPl011.WriteLine("[FAIL] Post-activation ARM64 W^X or supervisor boundary audit failed");
                return false;
            }

            return true;
        }

        /// <summary>Rebases all PE32+ IMAGE_REL_BASED_DIR64 entries in BOOTAA64.EFI through the higher-half direct map.</summary>
        /// <param name="imageBase">Physical load base of BOOTAA64.EFI.</param>
        /// <param name="peHeader">Higher-half pointer to the PE signature header.</param>
        /// <returns>Count of DIR64 relocations applied.</returns>
        private static ulong ApplyKernelHigherHalfRelocations(ulong imageBase, byte* peHeader)
        {
            uint numDataDirs = *(uint*)(peHeader + 24 + 108);
            if (numDataDirs <= 5u)
            {
                return 0UL;
            }
            uint relocRva = *(uint*)(peHeader + 24 + 112 + (5 * 8));
            uint relocSize = *(uint*)(peHeader + 24 + 112 + (5 * 8) + 4);
            if (relocRva == 0u || relocSize == 0u)
            {
                return 0UL;
            }

            ulong hhBase = PageTables.HigherHalfBase + imageBase;
            ulong count = 0UL;
            uint offset = 0u;
            byte* relocBase = (byte*)(hhBase + relocRva);
            while (offset + 8u <= relocSize)
            {
                uint pageRva = *(uint*)(relocBase + offset);
                uint blockSize = *(uint*)(relocBase + offset + 4u);
                if (blockSize < 8u || offset + blockSize > relocSize)
                {
                    break;
                }
                uint entryCount = (blockSize - 8u) / 2u;
                ushort* entries = (ushort*)(relocBase + offset + 8u);
                for (uint i = 0; i < entryCount; i++)
                {
                    ushort entry = entries[i];
                    ushort type = (ushort)(entry >> 12);
                    ushort relOff = (ushort)(entry & 0x0FFFu);
                    if (type == 10u)
                    {
                        ulong* target = (ulong*)(hhBase + pageRva + relOff);
                        *target += PageTables.HigherHalfBase;
                        count++;
                    }
                }
                offset += blockSize;
            }
            return count;
        }
    }
}
