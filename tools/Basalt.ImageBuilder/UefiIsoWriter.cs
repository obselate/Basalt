using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace Basalt.ImageBuilder
{
    /// <summary>Builds deterministic hybrid UEFI ISO-9660 images with El Torito EFI boot catalog and GPT protective tables.</summary>
    internal static class UefiIsoWriter
    {
        /// <summary>ISO-9660 logical sector size in bytes.</summary>
        private const int IsoSectorBytes = 2048;

        /// <summary>Number of 512-byte disk sectors per ISO-9660 logical sector.</summary>
        private const uint Sectors512PerIso = 4u;

        /// <summary>Embedded FAT32 EFI System Partition length in 512-byte sectors (34 MB yielding >68,000 512-byte clusters).</summary>
        private const uint EspSectors512 = 69632u;

        /// <summary>Embedded FAT32 EFI System Partition length in 2048-byte ISO sectors.</summary>
        private const uint EspIsoSectors = EspSectors512 / Sectors512PerIso;

        /// <summary>FAT32 cluster size in 512-byte sectors for the embedded 34 MB EFI System Partition.</summary>
        private const uint EspSectorsPerCluster = 1u;

        /// <summary>Trailing ISO sectors reserved for backup GPT partition entries and backup GPT header (32 KB).</summary>
        private const uint BackupGptIsoSectors = 16u;

        /// <summary>Primary Volume Descriptor ISO sector index.</summary>
        private const uint PvdLba = 16u;

        /// <summary>El Torito Boot Record Volume Descriptor ISO sector index.</summary>
        private const uint BootRecordLba = 17u;

        /// <summary>Volume Descriptor Set Terminator ISO sector index.</summary>
        private const uint TerminatorLba = 18u;

        /// <summary>El Torito Boot Catalog ISO sector index.</summary>
        private const uint BootCatalogLba = 19u;

        /// <summary>Little-endian ISO-9660 Path Table (L-table) sector index.</summary>
        private const uint PathTableLLba = 20u;

        /// <summary>Big-endian ISO-9660 Path Table (M-table) sector index.</summary>
        private const uint PathTableMLba = 21u;

        /// <summary>ISO-9660 root directory extent sector index.</summary>
        private const uint RootDirLba = 22u;

        /// <summary>ISO-9660 /EFI directory extent sector index.</summary>
        private const uint EfiDirLba = 23u;

        /// <summary>ISO-9660 /EFI/BASALT directory extent sector index.</summary>
        private const uint BasaltDirLba = 24u;

        /// <summary>ISO-9660 /EFI/BOOT directory extent sector index.</summary>
        private const uint BootDirLba = 25u;

        /// <summary>First ISO sector used for ISO-9660 file payloads.</summary>
        private const uint FirstFileDataLba = 26u;

        /// <summary>Alignment granularity in ISO sectors for the embedded FAT32 ESP (1 MB).</summary>
        private const uint EspAlignIsoSectors = 512u;

        /// <summary>Fixed 17-byte ISO-9660 PVD timestamp for deterministic rebuilds (2026-01-01 00:00:00 UTC).</summary>
        private static readonly byte[] FixedPvdTimestamp = Encoding.ASCII.GetBytes("2026010100000000\0");

        /// <summary>Represents one staged file placed into the ISO-9660 tree with its assigned extent LBA.</summary>
        private readonly struct IsoFileExtent
        {
            /// <summary>Uppercase ISO-9660 filename without the version suffix.</summary>
            internal readonly string UpperName;

            /// <summary>Source host file path.</summary>
            internal readonly string SourcePath;

            /// <summary>Assigned 2048-byte ISO extent LBA.</summary>
            internal readonly uint ExtentLba;

            /// <summary>Exact file length in bytes.</summary>
            internal readonly uint ByteLength;

            /// <summary>Initializes an ISO file extent record.</summary>
            /// <param name="upperName">Uppercase ISO-9660 filename.</param>
            /// <param name="sourcePath">Source host file path.</param>
            /// <param name="extentLba">Assigned starting ISO sector LBA.</param>
            /// <param name="byteLength">Exact file length in bytes.</param>
            internal IsoFileExtent(string upperName, string sourcePath, uint extentLba, uint byteLength)
            {
                UpperName = upperName;
                SourcePath = sourcePath;
                ExtentLba = extentLba;
                ByteLength = byteLength;
            }
        }

        /// <summary>Writes a deterministic hybrid UEFI ISO-9660 image bootable as both optical CD-ROM (El Torito) and raw GPT disk.</summary>
        /// <param name="isoPath">Destination `.iso` file path.</param>
        /// <param name="volumeLabel">Uppercase ASCII ISO-9660 volume identifier (max 32 characters).</param>
        /// <param name="bootFiles">Files staged under `/EFI/BOOT/`.</param>
        /// <param name="basaltFiles">Files staged under `/EFI/BASALT/`.</param>
        internal static void WriteHybridUefiIso(
            string isoPath,
            string volumeLabel,
            IReadOnlyList<Fat32PartitionWriter.StagedFile> bootFiles,
            IReadOnlyList<Fat32PartitionWriter.StagedFile> basaltFiles)
        {
            if (File.Exists(isoPath))
            {
                File.Delete(isoPath);
            }

            List<Fat32PartitionWriter.StagedFile> sortedBoot = bootFiles
                .OrderBy(f => f.FileName.ToUpperInvariant(), StringComparer.Ordinal)
                .ToList();
            List<Fat32PartitionWriter.StagedFile> sortedBasalt = basaltFiles
                .OrderBy(f => f.FileName.ToUpperInvariant(), StringComparer.Ordinal)
                .ToList();

            uint cursorLba = FirstFileDataLba;
            List<IsoFileExtent> bootExtents = AllocateExtents(sortedBoot, ref cursorLba);
            List<IsoFileExtent> basaltExtents = AllocateExtents(sortedBasalt, ref cursorLba);

            uint espStartIsoSector = AlignUp(cursorLba, EspAlignIsoSectors);
            uint totalIsoSectors = espStartIsoSector + EspIsoSectors + BackupGptIsoSectors;
            ulong totalSectors512 = (ulong)totalIsoSectors * Sectors512PerIso;
            ulong espStartLba512 = (ulong)espStartIsoSector * Sectors512PerIso;

            byte[] pathTableL = BuildPathTable(bigEndian: false);
            byte[] pathTableM = BuildPathTable(bigEndian: true);
            byte[] pvd = BuildPrimaryVolumeDescriptor(volumeLabel, totalIsoSectors, (uint)pathTableL.Length);
            byte[] bootRecord = BuildElToritoBootRecord();
            byte[] terminator = BuildVolumeTerminator();
            byte[] bootCatalog = BuildElToritoBootCatalog(espStartIsoSector);
            byte[] rootDir = BuildRootDirectorySector(espStartIsoSector);
            byte[] efiDir = BuildEfiDirectorySector();
            byte[] basaltDir = BuildFileDirectorySector(BasaltDirLba, EfiDirLba, basaltExtents);
            byte[] bootDir = BuildFileDirectorySector(BootDirLba, EfiDirLba, bootExtents);

            using var fs = new FileStream(isoPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            fs.SetLength((long)totalIsoSectors * IsoSectorBytes);

            WriteIsoSector(fs, PvdLba, pvd);
            WriteIsoSector(fs, BootRecordLba, bootRecord);
            WriteIsoSector(fs, TerminatorLba, terminator);
            WriteIsoSector(fs, BootCatalogLba, bootCatalog);
            WriteIsoSector(fs, PathTableLLba, pathTableL);
            WriteIsoSector(fs, PathTableMLba, pathTableM);
            WriteIsoSector(fs, RootDirLba, rootDir);
            WriteIsoSector(fs, EfiDirLba, efiDir);
            WriteIsoSector(fs, BasaltDirLba, basaltDir);
            WriteIsoSector(fs, BootDirLba, bootDir);

            WriteFileExtents(fs, bootExtents);
            WriteFileExtents(fs, basaltExtents);

            Fat32PartitionWriter.WriteEspPartitionAt(
                fs,
                (long)espStartIsoSector * IsoSectorBytes,
                EspSectors512,
                EspSectorsPerCluster,
                (uint)espStartLba512,
                bootFiles,
                basaltFiles);

            GptDiskFormatter.WriteGptStructures(fs, totalSectors512, espStartLba512, EspSectors512);
            fs.Flush(flushToDisk: false);
        }

        /// <summary>Assigns contiguous 2048-byte ISO-9660 extents to a sorted list of staged files.</summary>
        /// <param name="files">Sorted staged file entries.</param>
        /// <param name="cursorLba">Next available ISO sector LBA updated in place.</param>
        /// <returns>Allocated ISO file extent records.</returns>
        private static List<IsoFileExtent> AllocateExtents(
            List<Fat32PartitionWriter.StagedFile> files,
            ref uint cursorLba)
        {
            var result = new List<IsoFileExtent>(files.Count);
            foreach (Fat32PartitionWriter.StagedFile f in files)
            {
                long len = new FileInfo(f.SourcePath).Length;
                if (len < 0 || len > uint.MaxValue)
                {
                    throw new InvalidOperationException($"File too large for ISO-9660 extent: {f.SourcePath}");
                }
                uint byteLen = (uint)len;
                uint blocks = (byteLen + (uint)IsoSectorBytes - 1u) / (uint)IsoSectorBytes;
                result.Add(new IsoFileExtent(f.FileName.ToUpperInvariant(), f.SourcePath, cursorLba, byteLen));
                cursorLba += blocks;
            }
            return result;
        }

        /// <summary>Copies each staged file payload into its assigned ISO-9660 extent.</summary>
        /// <param name="fs">Open writable ISO output stream.</param>
        /// <param name="extents">Assigned file extent records.</param>
        private static void WriteFileExtents(FileStream fs, List<IsoFileExtent> extents)
        {
            foreach (IsoFileExtent ext in extents)
            {
                byte[] bytes = File.ReadAllBytes(ext.SourcePath);
                fs.Seek((long)ext.ExtentLba * IsoSectorBytes, SeekOrigin.Begin);
                fs.Write(bytes);
            }
        }

        /// <summary>Writes a sector payload at ISO sector index <paramref name="lba"/>, zero-padding to 2048 bytes.</summary>
        /// <param name="fs">Open writable ISO output stream.</param>
        /// <param name="lba">Zero-based 2048-byte ISO sector index.</param>
        /// <param name="payload">Bytes to place at the start of the sector.</param>
        private static void WriteIsoSector(FileStream fs, uint lba, byte[] payload)
        {
            if (payload.Length > IsoSectorBytes)
            {
                throw new InvalidOperationException($"ISO sector payload exceeds {IsoSectorBytes} bytes");
            }
            fs.Seek((long)lba * IsoSectorBytes, SeekOrigin.Begin);
            fs.Write(payload);
        }

        /// <summary>Constructs the ISO-9660 Primary Volume Descriptor (sector 16).</summary>
        /// <param name="volumeLabel">Uppercase ASCII volume identifier.</param>
        /// <param name="totalIsoSectors">Total image length in 2048-byte blocks.</param>
        /// <param name="pathTableBytes">Byte length of the L/M path table.</param>
        /// <returns>The 2048-byte Primary Volume Descriptor sector.</returns>
        private static byte[] BuildPrimaryVolumeDescriptor(string volumeLabel, uint totalIsoSectors, uint pathTableBytes)
        {
            byte[] sec = new byte[IsoSectorBytes];
            sec[0] = 0x01;
            Encoding.ASCII.GetBytes("CD001").CopyTo(sec, 1);
            sec[6] = 0x01;
            WritePaddedAscii(sec, 8, 32, "BASALT OS");
            WritePaddedAscii(sec, 40, 32, volumeLabel.ToUpperInvariant());
            WriteBothEndianU32(sec, 80, totalIsoSectors);
            WriteBothEndianU16(sec, 120, 1);
            WriteBothEndianU16(sec, 124, 1);
            WriteBothEndianU16(sec, 128, (ushort)IsoSectorBytes);
            WriteBothEndianU32(sec, 132, pathTableBytes);
            BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(140, 4), PathTableLLba);
            BinaryPrimitives.WriteUInt32BigEndian(sec.AsSpan(148, 4), PathTableMLba);

            byte[] rootRec = BuildDirectoryRecord([0x00], RootDirLba, IsoSectorBytes, isDirectory: true);
            rootRec.CopyTo(sec, 156);

            WritePaddedAscii(sec, 190, 128, string.Empty);
            WritePaddedAscii(sec, 318, 128, "BASALT OS");
            WritePaddedAscii(sec, 446, 128, "BASALT IMAGEBUILDER");
            WritePaddedAscii(sec, 574, 128, "BASALT BASE OS");
            WritePaddedAscii(sec, 702, 37, string.Empty);
            WritePaddedAscii(sec, 739, 37, string.Empty);
            WritePaddedAscii(sec, 776, 37, string.Empty);
            FixedPvdTimestamp.CopyTo(sec, 813);
            FixedPvdTimestamp.CopyTo(sec, 830);
            Encoding.ASCII.GetBytes("0000000000000000\0").CopyTo(sec, 847);
            Encoding.ASCII.GetBytes("0000000000000000\0").CopyTo(sec, 864);
            sec[881] = 0x01;
            return sec;
        }

        /// <summary>Constructs the El Torito Boot Record Volume Descriptor (sector 17).</summary>
        /// <returns>The 2048-byte El Torito Boot Record sector.</returns>
        private static byte[] BuildElToritoBootRecord()
        {
            byte[] sec = new byte[IsoSectorBytes];
            sec[0] = 0x00;
            Encoding.ASCII.GetBytes("CD001").CopyTo(sec, 1);
            sec[6] = 0x01;
            Encoding.ASCII.GetBytes("EL TORITO SPECIFICATION").CopyTo(sec, 7);
            BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(71, 4), BootCatalogLba);
            return sec;
        }

        /// <summary>Constructs the ISO-9660 Volume Descriptor Set Terminator (sector 18).</summary>
        /// <returns>The 2048-byte terminator sector.</returns>
        private static byte[] BuildVolumeTerminator()
        {
            byte[] sec = new byte[IsoSectorBytes];
            sec[0] = 0xFF;
            Encoding.ASCII.GetBytes("CD001").CopyTo(sec, 1);
            sec[6] = 0x01;
            return sec;
        }

        /// <summary>Constructs the El Torito Boot Catalog containing a checksummed EFI Validation Entry and Default Boot Entry.</summary>
        /// <param name="espStartIsoSector">Starting 2048-byte ISO sector of the embedded FAT32 EFI System Partition.</param>
        /// <returns>The 2048-byte El Torito Boot Catalog sector.</returns>
        private static byte[] BuildElToritoBootCatalog(uint espStartIsoSector)
        {
            byte[] sec = new byte[IsoSectorBytes];
            sec[0] = 0x01;
            sec[1] = 0xEF;
            Encoding.ASCII.GetBytes("BASALT OS").CopyTo(sec, 4);
            sec[30] = 0x55;
            sec[31] = 0xAA;

            int sum = 0;
            for (int off = 0; off < 32; off += 2)
            {
                sum += BinaryPrimitives.ReadUInt16LittleEndian(sec.AsSpan(off, 2));
            }
            ushort checksum = (ushort)((-sum) & 0xFFFF);
            BinaryPrimitives.WriteUInt16LittleEndian(sec.AsSpan(28, 2), checksum);

            sec[32] = 0x88;
            sec[33] = 0x00;
            BinaryPrimitives.WriteUInt16LittleEndian(sec.AsSpan(38, 2), 0);
            BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(40, 4), espStartIsoSector);
            return sec;
        }

        /// <summary>Builds the ISO-9660 L-table or M-table covering root, `/EFI`, `/EFI/BASALT`, and `/EFI/BOOT`.</summary>
        /// <param name="bigEndian">True for the big-endian M-table, false for the little-endian L-table.</param>
        /// <returns>Serialized ISO-9660 path table bytes.</returns>
        private static byte[] BuildPathTable(bool bigEndian)
        {
            var buf = new List<byte>(64);
            AppendPathTableEntry(buf, [0x00], RootDirLba, 1, bigEndian);
            AppendPathTableEntry(buf, Encoding.ASCII.GetBytes("EFI"), EfiDirLba, 1, bigEndian);
            AppendPathTableEntry(buf, Encoding.ASCII.GetBytes("BASALT"), BasaltDirLba, 2, bigEndian);
            AppendPathTableEntry(buf, Encoding.ASCII.GetBytes("BOOT"), BootDirLba, 2, bigEndian);
            return buf.ToArray();
        }

        /// <summary>Appends one ISO-9660 path table record.</summary>
        /// <param name="dst">Destination byte list.</param>
        /// <param name="name">Directory identifier bytes.</param>
        /// <param name="extentLba">Directory extent ISO sector LBA.</param>
        /// <param name="parentIndex">One-based index of the parent directory in the path table.</param>
        /// <param name="bigEndian">True for big-endian encoding.</param>
        private static void AppendPathTableEntry(
            List<byte> dst,
            byte[] name,
            uint extentLba,
            ushort parentIndex,
            bool bigEndian)
        {
            dst.Add((byte)name.Length);
            dst.Add(0);
            byte[] lbaBytes = new byte[4];
            byte[] parBytes = new byte[2];
            if (bigEndian)
            {
                BinaryPrimitives.WriteUInt32BigEndian(lbaBytes, extentLba);
                BinaryPrimitives.WriteUInt16BigEndian(parBytes, parentIndex);
            }
            else
            {
                BinaryPrimitives.WriteUInt32LittleEndian(lbaBytes, extentLba);
                BinaryPrimitives.WriteUInt16LittleEndian(parBytes, parentIndex);
            }
            dst.AddRange(lbaBytes);
            dst.AddRange(parBytes);
            dst.AddRange(name);
            if ((name.Length & 1) != 0)
            {
                dst.Add(0);
            }
        }

        /// <summary>Builds the ISO-9660 root directory sector containing `.`, `..`, `EFI`, and `EFIBOOT.IMG`.</summary>
        /// <param name="espStartIsoSector">Starting ISO sector of the embedded FAT32 ESP exposed as `EFIBOOT.IMG`.</param>
        /// <returns>The 2048-byte root directory sector.</returns>
        private static byte[] BuildRootDirectorySector(uint espStartIsoSector)
        {
            byte[] sec = new byte[IsoSectorBytes];
            int off = 0;
            off += CopyRecord(sec, off, BuildDirectoryRecord([0x00], RootDirLba, IsoSectorBytes, isDirectory: true));
            off += CopyRecord(sec, off, BuildDirectoryRecord([0x01], RootDirLba, IsoSectorBytes, isDirectory: true));
            off += CopyRecord(sec, off, BuildDirectoryRecord(Encoding.ASCII.GetBytes("EFI"), EfiDirLba, IsoSectorBytes, isDirectory: true));
            _ = CopyRecord(
                sec,
                off,
                BuildDirectoryRecord(Encoding.ASCII.GetBytes("EFIBOOT.IMG;1"), espStartIsoSector, EspSectors512 * 512u, isDirectory: false));
            return sec;
        }

        /// <summary>Builds the ISO-9660 `/EFI` directory sector containing `.`, `..`, `BASALT`, and `BOOT`.</summary>
        /// <returns>The 2048-byte `/EFI` directory sector.</returns>
        private static byte[] BuildEfiDirectorySector()
        {
            byte[] sec = new byte[IsoSectorBytes];
            int off = 0;
            off += CopyRecord(sec, off, BuildDirectoryRecord([0x00], EfiDirLba, IsoSectorBytes, isDirectory: true));
            off += CopyRecord(sec, off, BuildDirectoryRecord([0x01], RootDirLba, IsoSectorBytes, isDirectory: true));
            off += CopyRecord(sec, off, BuildDirectoryRecord(Encoding.ASCII.GetBytes("BASALT"), BasaltDirLba, IsoSectorBytes, isDirectory: true));
            _ = CopyRecord(sec, off, BuildDirectoryRecord(Encoding.ASCII.GetBytes("BOOT"), BootDirLba, IsoSectorBytes, isDirectory: true));
            return sec;
        }

        /// <summary>Builds an ISO-9660 directory sector populated with file records.</summary>
        /// <param name="selfLba">Extent LBA of this directory.</param>
        /// <param name="parentLba">Extent LBA of the parent directory.</param>
        /// <param name="extents">Sorted file extents placed inside this directory.</param>
        /// <returns>The 2048-byte directory sector.</returns>
        private static byte[] BuildFileDirectorySector(uint selfLba, uint parentLba, List<IsoFileExtent> extents)
        {
            byte[] sec = new byte[IsoSectorBytes];
            int off = 0;
            off += CopyRecord(sec, off, BuildDirectoryRecord([0x00], selfLba, IsoSectorBytes, isDirectory: true));
            off += CopyRecord(sec, off, BuildDirectoryRecord([0x01], parentLba, IsoSectorBytes, isDirectory: true));
            foreach (IsoFileExtent ext in extents)
            {
                byte[] name = Encoding.ASCII.GetBytes(ext.UpperName + ";1");
                off += CopyRecord(sec, off, BuildDirectoryRecord(name, ext.ExtentLba, ext.ByteLength, isDirectory: false));
            }
            return sec;
        }

        /// <summary>Copies one directory record into <paramref name="sector"/> and verifies it fits within 2048 bytes.</summary>
        /// <param name="sector">Destination directory sector buffer.</param>
        /// <param name="offset">Byte offset within <paramref name="sector"/>.</param>
        /// <param name="record">Serialized directory record.</param>
        /// <returns>Exact byte length written.</returns>
        private static int CopyRecord(byte[] sector, int offset, byte[] record)
        {
            if (offset + record.Length > sector.Length)
            {
                throw new InvalidOperationException("ISO-9660 directory exceeds single 2048-byte sector");
            }
            Buffer.BlockCopy(record, 0, sector, offset, record.Length);
            return record.Length;
        }

        /// <summary>Builds a single ISO-9660 directory record with deterministic UTC timestamp.</summary>
        /// <param name="name">Directory or file identifier bytes.</param>
        /// <param name="extentLba">Starting 2048-byte ISO sector LBA.</param>
        /// <param name="dataLength">Extent length in bytes.</param>
        /// <param name="isDirectory">True when the entry represents a directory.</param>
        /// <returns>Even-length ISO-9660 directory record.</returns>
        private static byte[] BuildDirectoryRecord(byte[] name, uint extentLba, uint dataLength, bool isDirectory)
        {
            int pad = (name.Length & 1) == 0 ? 1 : 0;
            int totalLen = 33 + name.Length + pad;
            byte[] rec = new byte[totalLen];
            rec[0] = (byte)totalLen;
            WriteBothEndianU32(rec, 2, extentLba);
            WriteBothEndianU32(rec, 10, dataLength);
            rec[18] = 126;
            rec[19] = 1;
            rec[20] = 1;
            rec[25] = isDirectory ? (byte)0x02 : (byte)0x00;
            WriteBothEndianU16(rec, 28, 1);
            rec[32] = (byte)name.Length;
            Buffer.BlockCopy(name, 0, rec, 33, name.Length);
            return rec;
        }

        /// <summary>Writes a space-padded ASCII field into <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination sector buffer.</param>
        /// <param name="offset">Starting byte offset.</param>
        /// <param name="width">Fixed field width in bytes.</param>
        /// <param name="value">ASCII string value.</param>
        private static void WritePaddedAscii(byte[] dst, int offset, int width, string value)
        {
            for (int i = 0; i < width; i++)
            {
                dst[offset + i] = i < value.Length ? (byte)value[i] : (byte)' ';
            }
        }

        /// <summary>Writes an ISO-9660 both-endian 16-bit integer (LE followed by BE).</summary>
        /// <param name="dst">Destination buffer.</param>
        /// <param name="offset">Starting byte offset.</param>
        /// <param name="value">Unsigned 16-bit value.</param>
        private static void WriteBothEndianU16(byte[] dst, int offset, ushort value)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(dst.AsSpan(offset, 2), value);
            BinaryPrimitives.WriteUInt16BigEndian(dst.AsSpan(offset + 2, 2), value);
        }

        /// <summary>Writes an ISO-9660 both-endian 32-bit integer (LE followed by BE).</summary>
        /// <param name="dst">Destination buffer.</param>
        /// <param name="offset">Starting byte offset.</param>
        /// <param name="value">Unsigned 32-bit value.</param>
        private static void WriteBothEndianU32(byte[] dst, int offset, uint value)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(dst.AsSpan(offset, 4), value);
            BinaryPrimitives.WriteUInt32BigEndian(dst.AsSpan(offset + 4, 4), value);
        }

        /// <summary>Rounds <paramref name="value"/> upward to the next multiple of <paramref name="alignment"/>.</summary>
        /// <param name="value">Input value.</param>
        /// <param name="alignment">Power-of-two alignment boundary.</param>
        /// <returns>Aligned value.</returns>
        private static uint AlignUp(uint value, uint alignment)
        {
            uint mask = alignment - 1u;
            return (value + mask) & ~mask;
        }
    }
}
