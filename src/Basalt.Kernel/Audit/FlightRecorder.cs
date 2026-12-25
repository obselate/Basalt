using System.Runtime.InteropServices;
using Basalt.Kernel.Sync;

namespace Basalt.Kernel.Audit
{
    /// <summary>Fixed 32-byte structured boot and fault timeline record stored inside the 4 KB Ring-0 flight recorder ring.</summary>
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct FlightRecorderEntry
    {
        /// <summary>Monotonic processor cycle counter value when the event was recorded.</summary>
        internal ulong CycleStamp;

        /// <summary>4-byte ASCII stage identifier tag.</summary>
        internal uint StageTag;

        /// <summary>4-byte ASCII gate or milestone identifier tag.</summary>
        internal uint GateTag;

        /// <summary>Primary 64-bit diagnostic value or status word.</summary>
        internal ulong Value0;

        /// <summary>Secondary 64-bit diagnostic value or detail word.</summary>
        internal ulong Value1;
    }

    /// <summary>Fixed 4,096-byte black-box flight recorder image (magic BFLT0001, 64-entry structured ring, IEEE CRC-32, and ASCII summary plus QR payload).</summary>
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal unsafe struct FlightRecorderPage
    {
        /// <summary>Little-endian 8-byte ASCII magic header ("BFLT0001").</summary>
        internal const ulong ExpectedMagic = 0x31303030_544C4642UL;

        /// <summary>Fixed byte offset of the 64-entry structured ring inside the 4 KB page.</summary>
        internal const int RingByteOffset = 64;

        /// <summary>Maximum number of 32-byte entries held in the circular ring buffer.</summary>
        internal const int RingCapacity = 64;

        /// <summary>Fixed byte offset of the 1,984-byte ASCII summary and QR token tail.</summary>
        internal const int SummaryByteOffset = 2112;

        /// <summary>Total byte capacity of the ASCII summary and QR token tail.</summary>
        internal const int SummaryByteCapacity = 1984;

        /// <summary>Magic signature verifying BFLT0001 layout.</summary>
        internal ulong Magic;

        /// <summary>COFF PE machine code for the running kernel (0x8664 or 0xAA64).</summary>
        internal ushort ArchMachine;

        /// <summary>Active A/B boot slot index (0 for Slot A, 1 for Slot B).</summary>
        internal byte BootSlot;

        /// <summary>Bit 0 is SecureBootActive, bit 1 is SetupModeActive, bit 2 is HardwareCompat read-only mode.</summary>
        internal byte PlatformFlags;

        /// <summary>Count of online logical processors.</summary>
        internal uint OnlineCpus;

        /// <summary>Calibrated processor cycle counter frequency in Hertz.</summary>
        internal ulong CycleHz;

        /// <summary>Active IOMMU backend identifier (0=None, 1=VT-d, 2=AMD-Vi, 3=SMMUv3).</summary>
        internal byte IommuBackend;

        /// <summary>Number of discovered hardware IOMMU translation units.</summary>
        internal byte IommuUnits;

        /// <summary>Count of active discovered PCIe devices.</summary>
        internal ushort PcieDeviceCount;

        /// <summary>Most recent 4-byte ASCII stage code recorded.</summary>
        internal uint LastStageCode;

        /// <summary>Most recent primary 64-bit status or fault word.</summary>
        internal ulong LastStatusWord;

        /// <summary>Most recent secondary 64-bit detail word.</summary>
        internal ulong LastDetailWord;

        /// <summary>Monotonic total count of ring entries written (modulo 64 indexes the circular ring).</summary>
        internal uint RecordWriteSeq;

        /// <summary>IEEE CRC-32 computed over bytes 0x040..0xFFF on snapshot finalization.</summary>
        internal uint PayloadCrc32;

        /// <summary>Most recent faulting instruction pointer when a fatal fault occurred, or 0.</summary>
        internal ulong FaultRip;

        /// <summary>Raw storage for 64 x 32-byte <see cref="FlightRecorderEntry"/> records (2,048 bytes).</summary>
        internal fixed byte RingBytes[2048];

        /// <summary>Human-readable ASCII summary and compact BASALT1 QR diagnostic token (1,984 bytes).</summary>
        internal fixed byte SummaryAscii[1984];
    }

    /// <summary>Maintains a zero-allocation, static 4 KB Ring-0 flight recorder with IEEE CRC-32 integrity and compact QR diagnostic token generation.</summary>
    internal static unsafe class FlightRecorder
    {
        /// <summary>Fixed 4 KB flight recorder storage in static kernel BSS (zero frame allocations).</summary>
        private static FlightRecorderPage _page;

        /// <summary>Strict leaf FIFO ticket spinlock serializing flight recorder ring and summary mutations.</summary>
        private static TicketSpinLock _lock;

        /// <summary>Resets the 4 KB flight recorder page for a fresh boot and initializes its BFLT0001 header.</summary>
        /// <param name="archMachine">COFF PE machine code (0x8664 or 0xAA64).</param>
        internal static void Reset(ushort archMachine)
        {
            fixed (TicketSpinLock* lk = &_lock)
            fixed (FlightRecorderPage* p = &_page)
            {
                ulong savedFlags = IrqSpinLock.AcquireLeaf(lk);
                byte* raw = (byte*)p;
                for (int i = 0; i < 4096; i++)
                {
                    raw[i] = 0;
                }
                p->Magic = FlightRecorderPage.ExpectedMagic;
                p->ArchMachine = archMachine;
                p->OnlineCpus = 1u;
                IrqSpinLock.ReleaseLeaf(lk, savedFlags);
            }
        }

        /// <summary>Updates platform inventory metadata inside the flight recorder header.</summary>
        /// <param name="bootSlot">Active A/B boot slot (0 or 1).</param>
        /// <param name="secureBoot">Non-zero when UEFI Secure Boot is enabled.</param>
        /// <param name="setupMode">Non-zero when UEFI SetupMode is enabled.</param>
        /// <param name="hwCompat">Non-zero when read-only hardware compatibility profile is active.</param>
        /// <param name="onlineCpus">Online logical CPU count.</param>
        /// <param name="cycleHz">Calibrated cycle frequency in Hertz.</param>
        /// <param name="iommuBackend">Active IOMMU backend enum byte.</param>
        /// <param name="iommuUnits">Discovered IOMMU unit count.</param>
        /// <param name="pcieDevices">Discovered PCIe device count.</param>
        internal static void UpdatePlatformState(
            byte bootSlot,
            byte secureBoot,
            byte setupMode,
            byte hwCompat,
            uint onlineCpus,
            ulong cycleHz,
            byte iommuBackend,
            byte iommuUnits,
            ushort pcieDevices)
        {
            fixed (TicketSpinLock* lk = &_lock)
            fixed (FlightRecorderPage* p = &_page)
            {
                ulong savedFlags = IrqSpinLock.AcquireLeaf(lk);
                if (p->Magic != FlightRecorderPage.ExpectedMagic)
                {
                    p->Magic = FlightRecorderPage.ExpectedMagic;
                }
                p->BootSlot = bootSlot;
                p->PlatformFlags = (byte)((secureBoot & 1u) | ((uint)(setupMode & 1u) << 1) | ((uint)(hwCompat & 1u) << 2));
                if (onlineCpus > 0u)
                {
                    p->OnlineCpus = onlineCpus;
                }
                if (cycleHz > 0UL)
                {
                    p->CycleHz = cycleHz;
                }
                p->IommuBackend = iommuBackend;
                p->IommuUnits = iommuUnits;
                p->PcieDeviceCount = pcieDevices;
                IrqSpinLock.ReleaseLeaf(lk, savedFlags);
            }
        }

        /// <summary>Appends one 32-byte milestone or fault record to the circular flight recorder ring.</summary>
        /// <param name="cycleStamp">Monotonic cycle counter timestamp.</param>
        /// <param name="stageTag">4-byte ASCII stage identifier tag.</param>
        /// <param name="gateTag">4-byte ASCII gate identifier tag.</param>
        /// <param name="value0">Primary 64-bit diagnostic word.</param>
        /// <param name="value1">Secondary 64-bit diagnostic word.</param>
        internal static void Record(ulong cycleStamp, uint stageTag, uint gateTag, ulong value0, ulong value1)
        {
            fixed (TicketSpinLock* lk = &_lock)
            fixed (FlightRecorderPage* p = &_page)
            {
                ulong savedFlags = IrqSpinLock.AcquireLeaf(lk);
                RecordLocked(p, cycleStamp, stageTag, gateTag, value0, value1);
                IrqSpinLock.ReleaseLeaf(lk, savedFlags);
            }
        }

        /// <summary>Records a fatal fault RIP and status metadata into the flight recorder header and ring.</summary>
        /// <param name="cycleStamp">Monotonic cycle counter timestamp.</param>
        /// <param name="stageTag">4-byte ASCII fault stage tag.</param>
        /// <param name="statusWord">Primary fault status or vector word.</param>
        /// <param name="detailWord">Secondary fault error or address word.</param>
        /// <param name="faultRip">Faulting instruction pointer.</param>
        internal static void RecordFault(ulong cycleStamp, uint stageTag, ulong statusWord, ulong detailWord, ulong faultRip)
        {
            fixed (TicketSpinLock* lk = &_lock)
            fixed (FlightRecorderPage* p = &_page)
            {
                ulong savedFlags = IrqSpinLock.AcquireLeaf(lk);
                p->FaultRip = faultRip;
                RecordLocked(p, cycleStamp, stageTag, PackTag4('F', 'A', 'U', 'L'), statusWord, detailWord);
                IrqSpinLock.ReleaseLeaf(lk, savedFlags);
            }
        }

        /// <summary>Appends one entry while <see cref="_lock"/> is held.</summary>
        /// <param name="p">Flight recorder page pointer.</param>
        /// <param name="cycleStamp">Monotonic cycle counter timestamp.</param>
        /// <param name="stageTag">4-byte ASCII stage identifier tag.</param>
        /// <param name="gateTag">4-byte ASCII gate identifier tag.</param>
        /// <param name="value0">Primary 64-bit diagnostic word.</param>
        /// <param name="value1">Secondary 64-bit diagnostic word.</param>
        private static void RecordLocked(FlightRecorderPage* p, ulong cycleStamp, uint stageTag, uint gateTag, ulong value0, ulong value1)
        {
            if (p->Magic != FlightRecorderPage.ExpectedMagic)
            {
                p->Magic = FlightRecorderPage.ExpectedMagic;
            }
            uint seq = p->RecordWriteSeq;
            uint slot = seq & 63u;
            FlightRecorderEntry* entries = (FlightRecorderEntry*)p->RingBytes;
            entries[slot].CycleStamp = cycleStamp;
            entries[slot].StageTag = stageTag;
            entries[slot].GateTag = gateTag;
            entries[slot].Value0 = value0;
            entries[slot].Value1 = value1;
            p->RecordWriteSeq = seq + 1u;
            p->LastStageCode = stageTag;
            p->LastStatusWord = value0;
            p->LastDetailWord = value1;
        }

        /// <summary>Packs four uppercase ASCII bytes into a little-endian 32-bit identifier tag.</summary>
        /// <param name="c0">First ASCII character.</param>
        /// <param name="c1">Second ASCII character.</param>
        /// <param name="c2">Third ASCII character.</param>
        /// <param name="c3">Fourth ASCII character.</param>
        /// <returns>Packed 32-bit tag.</returns>
        internal static uint PackTag4(char c0, char c1, char c2, char c3)
        {
            return (uint)(byte)c0
                | ((uint)(byte)c1 << 8)
                | ((uint)(byte)c2 << 16)
                | ((uint)(byte)c3 << 24);
        }

        /// <summary>Formats the ASCII summary tail, computes the IEEE CRC-32 over bytes 0x040..0xFFF, and returns a pointer to the 4 KB page.</summary>
        /// <param name="stageLabel">Short uppercase ASCII stage label for the QR diagnostic token.</param>
        /// <param name="codeWord">Primary status word encoded into the QR diagnostic token.</param>
        /// <returns>Pointer to the finalized 4,096-byte <see cref="FlightRecorderPage"/>.</returns>
        internal static byte* FinalizeSnapshot(string stageLabel, ulong codeWord)
        {
            fixed (TicketSpinLock* lk = &_lock)
            fixed (FlightRecorderPage* p = &_page)
            {
                ulong savedFlags = IrqSpinLock.AcquireLeaf(lk);
                byte* raw = FinalizeSnapshotLocked(p, stageLabel, codeWord);
                IrqSpinLock.ReleaseLeaf(lk, savedFlags);
                return raw;
            }
        }

        /// <summary>Finalizes the ASCII summary and CRC-32 while <see cref="_lock"/> is held.</summary>
        /// <param name="p">Flight recorder page pointer.</param>
        /// <param name="stageLabel">Short uppercase ASCII stage label for the QR diagnostic token.</param>
        /// <param name="codeWord">Primary status word encoded into the QR diagnostic token.</param>
        /// <returns>Pointer to the finalized 4,096-byte <see cref="FlightRecorderPage"/>.</returns>
        private static byte* FinalizeSnapshotLocked(FlightRecorderPage* p, string stageLabel, ulong codeWord)
        {
            byte* raw = (byte*)p;
            for (int i = 0; i < FlightRecorderPage.SummaryByteCapacity; i++)
            {
                p->SummaryAscii[i] = 0;
            }

            uint ringCrc = ComputeCrc32(raw + FlightRecorderPage.RingByteOffset, 2048);
            int pos = 0;
            int qrLen = FormatQrPayloadInto(p->SummaryAscii, FlightRecorderPage.SummaryByteCapacity, p, stageLabel, codeWord, ringCrc);
            pos = qrLen;
            AppendAscii(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, "\r\nCPUS=");
            AppendDec(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, p->OnlineCpus);
            AppendAscii(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, " HZ=");
            AppendDec(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, p->CycleHz);
            AppendAscii(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, " IOMMU=");
            AppendIommuName(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, p->IommuBackend);
            AppendAscii(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, " PCI=");
            AppendDec(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, p->PcieDeviceCount);
            AppendAscii(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, " SEQ=");
            AppendDec(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, p->RecordWriteSeq);
            AppendAscii(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, " SLOT=");
            AppendDec(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, p->BootSlot);
            AppendAscii(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, " FLAGS=0x");
            AppendHex32(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, p->PlatformFlags);
            AppendAscii(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, " RIP=0x");
            AppendHex64(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, p->FaultRip);
            AppendAscii(p->SummaryAscii, ref pos, FlightRecorderPage.SummaryByteCapacity, "\r\n");

            p->PayloadCrc32 = ComputeCrc32(raw + FlightRecorderPage.RingByteOffset, 4096 - FlightRecorderPage.RingByteOffset);
            return raw;
        }

        /// <summary>Builds a compact ASCII diagnostic QR token (at most 78 bytes) in BASALT1|arch|stage|code|iommu|crc format.</summary>
        /// <param name="dst">Destination ASCII buffer.</param>
        /// <param name="dstCap">Capacity of <paramref name="dst"/> in bytes (at least 78).</param>
        /// <param name="stageLabel">Short uppercase ASCII stage label.</param>
        /// <param name="codeWord">Primary diagnostic status word.</param>
        /// <returns>Exact byte length written to <paramref name="dst"/> (0..78).</returns>
        internal static int BuildQrPayload(byte* dst, int dstCap, string stageLabel, ulong codeWord)
        {
            fixed (TicketSpinLock* lk = &_lock)
            fixed (FlightRecorderPage* p = &_page)
            {
                ulong savedFlags = IrqSpinLock.AcquireLeaf(lk);
                byte* raw = (byte*)p;
                uint ringCrc = ComputeCrc32(raw + FlightRecorderPage.RingByteOffset, 2048);
                int cap = dstCap < 78 ? dstCap : 78;
                int len = FormatQrPayloadInto(dst, cap, p, stageLabel, codeWord, ringCrc);
                IrqSpinLock.ReleaseLeaf(lk, savedFlags);
                return len;
            }
        }

        /// <summary>Verifies that a 4,096-byte flight recorder snapshot has valid BFLT0001 magic and matching IEEE CRC-32.</summary>
        /// <param name="pageBytes">Pointer to the 4,096-byte buffer.</param>
        /// <returns>True when magic and PayloadCrc32 are valid.</returns>
        internal static bool ValidateSnapshot(byte* pageBytes)
        {
            if (pageBytes == null)
            {
                return false;
            }
            FlightRecorderPage* p = (FlightRecorderPage*)pageBytes;
            if (p->Magic != FlightRecorderPage.ExpectedMagic)
            {
                return false;
            }
            uint expected = ComputeCrc32(pageBytes + FlightRecorderPage.RingByteOffset, 4096 - FlightRecorderPage.RingByteOffset);
            return p->PayloadCrc32 == expected;
        }

        /// <summary>Computes standard IEEE CRC-32 (polynomial 0xEDB88320) over <paramref name="length"/> bytes.</summary>
        /// <param name="data">Pointer to input bytes.</param>
        /// <param name="length">Byte length.</param>
        /// <returns>32-bit IEEE CRC-32 digest.</returns>
        internal static uint ComputeCrc32(byte* data, int length)
        {
            uint crc = 0xFFFF_FFFFu;
            for (int i = 0; i < length; i++)
            {
                crc ^= data[i];
                for (int b = 0; b < 8; b++)
                {
                    crc = (crc & 1u) != 0u ? ((crc >> 1) ^ 0xEDB8_8320u) : (crc >> 1);
                }
            }
            return ~crc;
        }

        /// <summary>Copies a finalized 4,096-byte flight recorder snapshot into <paramref name="dst4K"/> atomically under <see cref="_lock"/>.</summary>
        /// <param name="dst4K">Destination 4,096-byte buffer.</param>
        /// <param name="stageLabel">Stage label embedded into the QR token.</param>
        /// <param name="codeWord">Primary status word embedded into the QR token.</param>
        internal static void CopyFinalizedPage(byte* dst4K, string stageLabel, ulong codeWord)
        {
            _ = CopyFinalizedSnapshot(dst4K, stageLabel, codeWord);
        }

        /// <summary>Finalizes and copies a tear-free 4,096-byte flight recorder snapshot into <paramref name="dst4K"/> under <see cref="_lock"/>.</summary>
        /// <param name="dst4K">Destination 4,096-byte buffer.</param>
        /// <param name="stageLabel">Stage label embedded into the QR token.</param>
        /// <param name="codeWord">Primary status word embedded into the QR token.</param>
        /// <returns>True when <paramref name="dst4K"/> was non-null and populated with a CRC-valid snapshot.</returns>
        internal static bool CopyFinalizedSnapshot(byte* dst4K, string stageLabel, ulong codeWord)
        {
            if (dst4K == null)
            {
                return false;
            }
            fixed (TicketSpinLock* lk = &_lock)
            fixed (FlightRecorderPage* p = &_page)
            {
                ulong savedFlags = IrqSpinLock.AcquireLeaf(lk);
                byte* src = FinalizeSnapshotLocked(p, stageLabel, codeWord);
                for (int i = 0; i < 4096; i++)
                {
                    dst4K[i] = src[i];
                }
                IrqSpinLock.ReleaseLeaf(lk, savedFlags);
                return true;
            }
        }

        /// <summary>Formats the compact BASALT1 QR diagnostic payload string into <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination ASCII buffer.</param>
        /// <param name="cap">Maximum byte capacity.</param>
        /// <param name="p">Flight recorder page header.</param>
        /// <param name="stageLabel">Uppercase stage token.</param>
        /// <param name="codeWord">Status or fault code word.</param>
        /// <param name="crc">32-bit ring digest.</param>
        /// <returns>Number of bytes written.</returns>
        private static int FormatQrPayloadInto(byte* dst, int cap, FlightRecorderPage* p, string stageLabel, ulong codeWord, uint crc)
        {
            int pos = 0;
            AppendAscii(dst, ref pos, cap, "BASALT1|");
            AppendAscii(dst, ref pos, cap, p->ArchMachine == 0xAA64 ? "A64" : "X64");
            AppendAscii(dst, ref pos, cap, "|");
            if (stageLabel != null)
            {
                int lim = stageLabel.Length > 16 ? 16 : stageLabel.Length;
                fixed (char* s = stageLabel)
                {
                    for (int i = 0; i < lim && pos < cap; i++)
                    {
                        char c = s[i];
                        dst[pos++] = c >= 0x20 && c <= 0x7E ? (byte)c : (byte)'_';
                    }
                }
            }
            AppendAscii(dst, ref pos, cap, "|");
            AppendHex32(dst, ref pos, cap, (uint)(codeWord & 0xFFFF_FFFFUL));
            AppendAscii(dst, ref pos, cap, "|");
            AppendIommuName(dst, ref pos, cap, p->IommuBackend);
            AppendAscii(dst, ref pos, cap, "|C");
            AppendDec(dst, ref pos, cap, p->OnlineCpus);
            AppendAscii(dst, ref pos, cap, "|P");
            AppendDec(dst, ref pos, cap, p->PcieDeviceCount);
            AppendAscii(dst, ref pos, cap, "|");
            AppendHex32(dst, ref pos, cap, crc);
            return pos;
        }

        /// <summary>Appends a short IOMMU backend identifier token into <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination ASCII buffer.</param>
        /// <param name="pos">Running write cursor.</param>
        /// <param name="cap">Buffer byte capacity.</param>
        /// <param name="backend">IOMMU backend byte.</param>
        private static void AppendIommuName(byte* dst, ref int pos, int cap, byte backend)
        {
            string label = backend switch
            {
                1 => "VTD",
                2 => "AMDVI",
                3 => "SMMU3",
                _ => "NONE"
            };
            AppendAscii(dst, ref pos, cap, label);
        }

        /// <summary>Appends a literal ASCII string to <paramref name="dst"/> without overflowing <paramref name="cap"/>.</summary>
        /// <param name="dst">Destination ASCII buffer.</param>
        /// <param name="pos">Running write cursor.</param>
        /// <param name="cap">Buffer byte capacity.</param>
        /// <param name="text">ASCII literal string.</param>
        private static void AppendAscii(byte* dst, ref int pos, int cap, string text)
        {
            fixed (char* ptr = text)
            {
                int len = text.Length;
                for (int i = 0; i < len && pos < cap; i++)
                {
                    dst[pos++] = (byte)ptr[i];
                }
            }
        }

        /// <summary>Appends an unsigned 64-bit decimal integer to <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination ASCII buffer.</param>
        /// <param name="pos">Running write cursor.</param>
        /// <param name="cap">Buffer byte capacity.</param>
        /// <param name="val">Value to format.</param>
        private static void AppendDec(byte* dst, ref int pos, int cap, ulong val)
        {
            if (val == 0UL)
            {
                if (pos < cap)
                {
                    dst[pos++] = (byte)'0';
                }
                return;
            }
            byte* digits = stackalloc byte[24];
            int count = 0;
            while (val > 0UL && count < 24)
            {
                digits[count++] = (byte)('0' + (val % 10UL));
                val /= 10UL;
            }
            while (count > 0 && pos < cap)
            {
                dst[pos++] = digits[--count];
            }
        }

        /// <summary>Appends 8 uppercase hexadecimal digits for a 32-bit unsigned integer.</summary>
        /// <param name="dst">Destination ASCII buffer.</param>
        /// <param name="pos">Running write cursor.</param>
        /// <param name="cap">Buffer byte capacity.</param>
        /// <param name="val">32-bit value to format.</param>
        private static void AppendHex32(byte* dst, ref int pos, int cap, uint val)
        {
            for (int shift = 28; shift >= 0 && pos < cap; shift -= 4)
            {
                uint nib = (val >> shift) & 0xFu;
                dst[pos++] = nib < 10u ? (byte)('0' + nib) : (byte)('A' + (nib - 10u));
            }
        }

        /// <summary>Appends 16 uppercase hexadecimal digits for a 64-bit unsigned integer.</summary>
        /// <param name="dst">Destination ASCII buffer.</param>
        /// <param name="pos">Running write cursor.</param>
        /// <param name="cap">Buffer byte capacity.</param>
        /// <param name="val">64-bit value to format.</param>
        private static void AppendHex64(byte* dst, ref int pos, int cap, ulong val)
        {
            for (int shift = 60; shift >= 0 && pos < cap; shift -= 4)
            {
                uint nib = (uint)((val >> shift) & 0xFUL);
                dst[pos++] = nib < 10u ? (byte)('0' + nib) : (byte)('A' + (nib - 10u));
            }
        }
    }
}
