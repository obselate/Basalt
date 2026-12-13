using System;
using System.Buffers.Binary;
using System.IO;
using System.Text;

namespace Basalt.ImageBuilder
{
    /// <summary>Creates a UEFI-compliant 64 MiB GPT raw disk image containing one 1 MiB-aligned EFI System Partition.</summary>
    internal static class GptDiskFormatter
    {
        /// <summary>Total size of the 64 MiB disk image in 512-byte sectors.</summary>
        internal const ulong TotalSectors = 131072UL;

        /// <summary>Starting LBA of the EFI System Partition (1 MiB offset).</summary>
        internal const ulong EspStartLba = 2048UL;

        /// <summary>Inclusive ending LBA of the EFI System Partition.</summary>
        internal const ulong EspEndLba = TotalSectors - 2048UL - 1UL;

        /// <summary>Exact sector count of the EFI System Partition (126,976 sectors = 62 * 64 * 32).</summary>
        internal const ulong EspSectorCount = EspEndLba - EspStartLba + 1UL;

        /// <summary>UEFI EFI System Partition type GUID (C12A7328-F81F-11D2-BA4B-00A0C93EC93B) in mixed-endian GPT layout.</summary>
        private static readonly byte[] EspTypeGuid =
        [
            0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
            0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
        ];

        /// <summary>Deterministic disk GUID for reproducible ESP image headers.</summary>
        private static readonly byte[] DiskGuid =
        [
            0xB5, 0xA1, 0x70, 0x01, 0x00, 0x00, 0x40, 0x00,
            0x80, 0x00, 0xBA, 0x5A, 0x17, 0x00, 0x00, 0x01
        ];

        /// <summary>Deterministic partition GUID for the Basalt EFI System Partition entry.</summary>
        private static readonly byte[] PartitionGuid =
        [
            0xB5, 0xA1, 0x70, 0x02, 0x00, 0x00, 0x40, 0x00,
            0x80, 0x00, 0xBA, 0x5A, 0x17, 0x00, 0x00, 0x02
        ];

        /// <summary>Creates and truncates <paramref name="imagePath"/> to 64 MiB and writes protective MBR plus primary and backup GPT structures.</summary>
        /// <param name="imagePath">Destination raw disk image path.</param>
        internal static void InitializeEspDisk(string imagePath)
        {
            if (File.Exists(imagePath))
            {
                File.Delete(imagePath);
            }

            byte[] entries = BuildPartitionEntryArray();
            uint entriesCrc = ComputeCrc32(entries);
            byte[] protectiveMbr = BuildProtectiveMbr();
            byte[] primaryHeader = BuildGptHeader(1UL, TotalSectors - 1UL, 2UL, entriesCrc);
            byte[] backupHeader = BuildGptHeader(TotalSectors - 1UL, 1UL, TotalSectors - 33UL, entriesCrc);

            using var fs = new FileStream(imagePath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            fs.SetLength((long)(TotalSectors * 512UL));

            fs.Seek(0, SeekOrigin.Begin);
            fs.Write(protectiveMbr);

            fs.Seek(512, SeekOrigin.Begin);
            fs.Write(primaryHeader);

            fs.Seek(1024, SeekOrigin.Begin);
            fs.Write(entries);

            fs.Seek((long)((TotalSectors - 33UL) * 512UL), SeekOrigin.Begin);
            fs.Write(entries);

            fs.Seek((long)((TotalSectors - 1UL) * 512UL), SeekOrigin.Begin);
            fs.Write(backupHeader);
            fs.Flush(flushToDisk: false);
        }

        /// <summary>Constructs the 512-byte protective MBR sector containing a single 0xEE GPT guard partition.</summary>
        /// <returns>The initialized protective MBR sector.</returns>
        private static byte[] BuildProtectiveMbr()
        {
            byte[] mbr = new byte[512];
            int off = 0x1BE;
            mbr[off + 0] = 0x00;
            mbr[off + 1] = 0x00;
            mbr[off + 2] = 0x02;
            mbr[off + 3] = 0x00;
            mbr[off + 4] = 0xEE;
            mbr[off + 5] = 0xFF;
            mbr[off + 6] = 0xFF;
            mbr[off + 7] = 0xFF;
            BinaryPrimitives.WriteUInt32LittleEndian(mbr.AsSpan(off + 8, 4), 1u);
            BinaryPrimitives.WriteUInt32LittleEndian(mbr.AsSpan(off + 12, 4), (uint)(TotalSectors - 1UL));
            mbr[510] = 0x55;
            mbr[511] = 0xAA;
            return mbr;
        }

        /// <summary>Builds the 16 KiB (128 x 128-byte) GPT partition entry array with entry 0 describing the EFI System Partition.</summary>
        /// <returns>The 16,384-byte partition entry array.</returns>
        private static byte[] BuildPartitionEntryArray()
        {
            byte[] entries = new byte[128 * 128];
            EspTypeGuid.CopyTo(entries, 0);
            PartitionGuid.CopyTo(entries, 16);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(32, 8), EspStartLba);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(40, 8), EspEndLba);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(48, 8), 0UL);
            byte[] nameBytes = Encoding.Unicode.GetBytes("Basalt ESP");
            nameBytes.CopyTo(entries, 56);
            return entries;
        }

        /// <summary>Builds a 512-byte GPT header sector with a valid IEEE CRC-32 checksum over its 92-byte header body.</summary>
        /// <param name="myLba">LBA of this header sector.</param>
        /// <param name="alternateLba">LBA of the mirror GPT header sector.</param>
        /// <param name="partitionEntriesLba">Starting LBA of the 128-entry partition array.</param>
        /// <param name="entriesCrc32">IEEE CRC-32 digest of the 16 KiB partition entry array.</param>
        /// <returns>The checksummed 512-byte GPT header sector.</returns>
        private static byte[] BuildGptHeader(ulong myLba, ulong alternateLba, ulong partitionEntriesLba, uint entriesCrc32)
        {
            byte[] sector = new byte[512];
            Encoding.ASCII.GetBytes("EFI PART").CopyTo(sector, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(sector.AsSpan(8, 4), 0x00010000u);
            BinaryPrimitives.WriteUInt32LittleEndian(sector.AsSpan(12, 4), 92u);
            BinaryPrimitives.WriteUInt64LittleEndian(sector.AsSpan(24, 8), myLba);
            BinaryPrimitives.WriteUInt64LittleEndian(sector.AsSpan(32, 8), alternateLba);
            BinaryPrimitives.WriteUInt64LittleEndian(sector.AsSpan(40, 8), 34UL);
            BinaryPrimitives.WriteUInt64LittleEndian(sector.AsSpan(48, 8), TotalSectors - 34UL);
            DiskGuid.CopyTo(sector, 56);
            BinaryPrimitives.WriteUInt64LittleEndian(sector.AsSpan(72, 8), partitionEntriesLba);
            BinaryPrimitives.WriteUInt32LittleEndian(sector.AsSpan(80, 4), 128u);
            BinaryPrimitives.WriteUInt32LittleEndian(sector.AsSpan(84, 4), 128u);
            BinaryPrimitives.WriteUInt32LittleEndian(sector.AsSpan(88, 4), entriesCrc32);

            uint headerCrc = ComputeCrc32(sector.AsSpan(0, 92));
            BinaryPrimitives.WriteUInt32LittleEndian(sector.AsSpan(16, 4), headerCrc);
            return sector;
        }

        /// <summary>Computes the standard IEEE 802.3 CRC-32 checksum over <paramref name="data"/>.</summary>
        /// <param name="data">Input byte span to checksum.</param>
        /// <returns>The 32-bit CRC-32 digest.</returns>
        private static uint ComputeCrc32(ReadOnlySpan<byte> data)
        {
            uint crc = 0xFFFF_FFFFu;
            for (int i = 0; i < data.Length; i++)
            {
                crc ^= data[i];
                for (int bit = 0; bit < 8; bit++)
                {
                    crc = (crc & 1u) != 0 ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
                }
            }
            return ~crc;
        }
    }
}
