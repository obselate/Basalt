using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Basalt.ImageBuilder
{
    /// <summary>Formats and populates a deterministic FAT32 EFI System Partition with VFAT LFN support directly in C#.</summary>
    internal static class Fat32PartitionWriter
    {
        /// <summary>Standard sector size in bytes.</summary>
        private const uint BytesPerSector = 512u;

        /// <summary>Sectors per cluster yielding 2 KB clusters and more than 129,000 data clusters on a 254 MB ESP.</summary>
        private const uint SectorsPerCluster = 4u;

        /// <summary>Cluster size in bytes.</summary>
        private const uint BytesPerCluster = BytesPerSector * SectorsPerCluster;

        /// <summary>Reserved FAT32 region size in sectors.</summary>
        private const uint ReservedSectorCount = 32u;

        /// <summary>Number of redundant File Allocation Tables.</summary>
        private const uint FatCount = 2u;

        /// <summary>Root directory starting cluster index.</summary>
        private const uint RootCluster = 2u;

        /// <summary>FAT32 end-of-cluster-chain marker.</summary>
        private const uint FatEoc = 0x0FFF_FFFFu;

        /// <summary>Deterministic FAT32 volume serial number.</summary>
        private const uint VolumeSerial = 0xBA5A_1701u;

        /// <summary>Deterministic DOS calendar date representing 2026-01-01.</summary>
        private const ushort FixedDosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;

        /// <summary>Deterministic DOS clock time representing 00:00:00.</summary>
        private const ushort FixedDosTime = 0;

        /// <summary>FAT directory entry attribute marking a volume label.</summary>
        private const byte AttrVolumeId = 0x08;

        /// <summary>FAT directory entry attribute marking a subdirectory.</summary>
        private const byte AttrDirectory = 0x10;

        /// <summary>FAT directory entry attribute marking a regular file.</summary>
        private const byte AttrArchive = 0x20;

        /// <summary>FAT directory entry attribute marking a VFAT long filename entry.</summary>
        private const byte AttrLongName = 0x0F;

        /// <summary>Represents one file staged into a FAT32 directory.</summary>
        internal readonly struct StagedFile
        {
            /// <summary>Target filename within the directory.</summary>
            internal readonly string FileName;

            /// <summary>Source host file path on disk.</summary>
            internal readonly string SourcePath;

            /// <summary>Initializes a staged file descriptor.</summary>
            /// <param name="fileName">Target filename in the FAT32 directory.</param>
            /// <param name="sourcePath">Host filesystem path to read bytes from.</param>
            internal StagedFile(string fileName, string sourcePath)
            {
                FileName = fileName;
                SourcePath = sourcePath;
            }
        }

        /// <summary>Formats the EFI System Partition inside <paramref name="diskImagePath"/> and writes /EFI/BOOT and /EFI/BASALT files.</summary>
        /// <param name="diskImagePath">Existing GPT-formatted raw disk image path.</param>
        /// <param name="bootFiles">Files to write under /EFI/BOOT.</param>
        /// <param name="basaltFiles">Files to write under /EFI/BASALT.</param>
        internal static void WriteEspPartition(
            string diskImagePath,
            IReadOnlyList<StagedFile> bootFiles,
            IReadOnlyList<StagedFile> basaltFiles)
        {
            using var fs = new FileStream(diskImagePath, FileMode.Open, FileAccess.Write, FileShare.None);
            WriteEspPartitionAt(
                fs,
                (long)(GptDiskFormatter.EspStartLba * BytesPerSector),
                (uint)GptDiskFormatter.EspSectorCount,
                SectorsPerCluster,
                (uint)GptDiskFormatter.EspStartLba,
                bootFiles,
                basaltFiles);
            fs.Flush(flushToDisk: false);
        }

        /// <summary>Formats a FAT32 EFI System Partition at <paramref name="partBase"/> inside an already-open stream and writes /EFI/BOOT and /EFI/BASALT files.</summary>
        /// <param name="fs">Open writable destination stream.</param>
        /// <param name="partBase">Byte offset of the first FAT32 sector within <paramref name="fs"/>.</param>
        /// <param name="totalSectors">Total 512-byte sector count of the partition.</param>
        /// <param name="sectorsPerCluster">FAT32 sectors per cluster.</param>
        /// <param name="hiddenSectors">Hidden sector count written into the BPB (partition starting LBA).</param>
        /// <param name="bootFiles">Files to write under /EFI/BOOT.</param>
        /// <param name="basaltFiles">Files to write under /EFI/BASALT.</param>
        internal static void WriteEspPartitionAt(
            FileStream fs,
            long partBase,
            uint totalSectors,
            uint sectorsPerCluster,
            uint hiddenSectors,
            IReadOnlyList<StagedFile> bootFiles,
            IReadOnlyList<StagedFile> basaltFiles)
        {
            uint bytesPerCluster = BytesPerSector * sectorsPerCluster;
            uint sectorsPerFat = ComputeSectorsPerFat(totalSectors, sectorsPerCluster);
            uint dataStartSector = ReservedSectorCount + (FatCount * sectorsPerFat);
            uint clusterCount = (totalSectors - dataStartSector) / sectorsPerCluster;
            if (clusterCount < 65525u)
            {
                throw new InvalidOperationException($"FAT32 requires >= 65525 clusters, got {clusterCount}");
            }

            uint[] fat = new uint[clusterCount + 2u];
            fat[0] = 0x0FFF_FFF8u;
            fat[1] = FatEoc;

            var clusterPayloads = new Dictionary<uint, byte[]>();
            uint nextCluster = RootCluster;

            uint AllocateClusterChain(byte[] payload)
            {
                if (payload.Length == 0)
                {
                    return 0u;
                }
                uint count = (uint)((payload.Length + (int)bytesPerCluster - 1) / (int)bytesPerCluster);
                if (nextCluster + count > clusterCount + 2u)
                {
                    throw new InvalidOperationException("FAT32 ESP partition out of data clusters");
                }
                uint first = nextCluster;
                for (uint i = 0; i < count; i++)
                {
                    uint cl = first + i;
                    fat[cl] = (i + 1u < count) ? (cl + 1u) : FatEoc;
                    byte[] block = new byte[bytesPerCluster];
                    int srcOff = (int)(i * bytesPerCluster);
                    int copyLen = Math.Min((int)bytesPerCluster, payload.Length - srcOff);
                    Buffer.BlockCopy(payload, srcOff, block, 0, copyLen);
                    clusterPayloads[cl] = block;
                }
                nextCluster += count;
                return first;
            }

            uint ReserveCluster()
            {
                if (nextCluster >= clusterCount + 2u)
                {
                    throw new InvalidOperationException("FAT32 ESP partition out of directory clusters");
                }
                uint cl = nextCluster++;
                fat[cl] = FatEoc;
                return cl;
            }

            uint rootCluster = ReserveCluster();
            uint efiCluster = ReserveCluster();
            uint bootCluster = ReserveCluster();
            uint basaltCluster = ReserveCluster();

            var rootEntries = new List<byte>();
            AppendVolumeLabelEntry(rootEntries, "BASALT ESP ");
            AppendDirectoryEntry(rootEntries, "EFI", AttrDirectory, efiCluster, 0u, new HashSet<string>(StringComparer.Ordinal), new Dictionary<string, int>(StringComparer.Ordinal));

            var efiEntries = new List<byte>();
            AppendDotEntries(efiEntries, efiCluster, 0u);
            var efiShortNames = new HashSet<string>(StringComparer.Ordinal);
            var efiAliasCounters = new Dictionary<string, int>(StringComparer.Ordinal);
            AppendDirectoryEntry(efiEntries, "BOOT", AttrDirectory, bootCluster, 0u, efiShortNames, efiAliasCounters);
            AppendDirectoryEntry(efiEntries, "BASALT", AttrDirectory, basaltCluster, 0u, efiShortNames, efiAliasCounters);

            var bootEntries = new List<byte>();
            AppendDotEntries(bootEntries, bootCluster, efiCluster);
            var bootShortNames = new HashSet<string>(StringComparer.Ordinal);
            var bootAliasCounters = new Dictionary<string, int>(StringComparer.Ordinal);
            for (int i = 0; i < bootFiles.Count; i++)
            {
                byte[] content = File.ReadAllBytes(bootFiles[i].SourcePath);
                uint firstCl = AllocateClusterChain(content);
                AppendDirectoryEntry(bootEntries, bootFiles[i].FileName, AttrArchive, firstCl, (uint)content.Length, bootShortNames, bootAliasCounters);
            }

            var basaltEntries = new List<byte>();
            AppendDotEntries(basaltEntries, basaltCluster, efiCluster);
            var basaltShortNames = new HashSet<string>(StringComparer.Ordinal);
            var basaltAliasCounters = new Dictionary<string, int>(StringComparer.Ordinal);
            for (int i = 0; i < basaltFiles.Count; i++)
            {
                byte[] content = File.ReadAllBytes(basaltFiles[i].SourcePath);
                uint firstCl = AllocateClusterChain(content);
                AppendDirectoryEntry(basaltEntries, basaltFiles[i].FileName, AttrArchive, firstCl, (uint)content.Length, basaltShortNames, basaltAliasCounters);
            }

            WriteDirectoryClusters(rootCluster, rootEntries.ToArray(), fat, clusterPayloads, ref nextCluster, clusterCount, bytesPerCluster);
            WriteDirectoryClusters(efiCluster, efiEntries.ToArray(), fat, clusterPayloads, ref nextCluster, clusterCount, bytesPerCluster);
            WriteDirectoryClusters(bootCluster, bootEntries.ToArray(), fat, clusterPayloads, ref nextCluster, clusterCount, bytesPerCluster);
            WriteDirectoryClusters(basaltCluster, basaltEntries.ToArray(), fat, clusterPayloads, ref nextCluster, clusterCount, bytesPerCluster);

            uint allocatedClusters = nextCluster - RootCluster;
            uint freeClusters = clusterCount - allocatedClusters;
            byte[] bootSector = BuildBootSector(totalSectors, sectorsPerFat, sectorsPerCluster, hiddenSectors);
            byte[] fsInfoSector = BuildFsInfoSector(freeClusters, nextCluster);
            byte[] fatBytes = BuildFatBytes(fat, sectorsPerFat);

            WriteAt(fs, partBase + (0L * BytesPerSector), bootSector);
            WriteAt(fs, partBase + (1L * BytesPerSector), fsInfoSector);
            WriteAt(fs, partBase + (6L * BytesPerSector), bootSector);
            WriteAt(fs, partBase + (7L * BytesPerSector), fsInfoSector);

            long fat1Offset = partBase + ((long)ReservedSectorCount * BytesPerSector);
            long fat2Offset = fat1Offset + ((long)sectorsPerFat * BytesPerSector);
            WriteAt(fs, fat1Offset, fatBytes);
            WriteAt(fs, fat2Offset, fatBytes);

            long dataBase = partBase + ((long)dataStartSector * BytesPerSector);
            foreach (KeyValuePair<uint, byte[]> kv in clusterPayloads)
            {
                long offset = dataBase + ((long)(kv.Key - RootCluster) * bytesPerCluster);
                WriteAt(fs, offset, kv.Value);
            }
        }

        /// <summary>Computes the FAT32 FAT size in sectors via fixed-point iteration.</summary>
        /// <param name="totalSectors">Total sector count of the partition.</param>
        /// <param name="sectorsPerCluster">FAT32 sectors per cluster.</param>
        /// <returns>Exact sector count of each FAT table.</returns>
        private static uint ComputeSectorsPerFat(uint totalSectors, uint sectorsPerCluster)
        {
            uint fatSize = 0u;
            for (int iter = 0; iter < 8; iter++)
            {
                uint dataSectors = totalSectors - ReservedSectorCount - (FatCount * fatSize);
                uint clusters = dataSectors / sectorsPerCluster;
                uint bytesNeeded = (clusters + 2u) * 4u;
                uint nextFatSize = (bytesNeeded + BytesPerSector - 1u) / BytesPerSector;
                if (nextFatSize == fatSize)
                {
                    break;
                }
                fatSize = nextFatSize;
            }
            return fatSize;
        }

        /// <summary>Stores a serialized directory byte buffer starting at <paramref name="firstCluster"/>, allocating continuation clusters when needed.</summary>
        /// <param name="firstCluster">Pre-reserved starting cluster of the directory.</param>
        /// <param name="dirBytes">Serialized 32-byte FAT directory entry stream.</param>
        /// <param name="fat">FAT cluster chain array.</param>
        /// <param name="clusterPayloads">Cluster payload map.</param>
        /// <param name="nextCluster">Next free cluster cursor.</param>
        /// <param name="clusterCount">Total addressable data cluster count.</param>
        /// <param name="bytesPerCluster">Byte length of one FAT32 cluster.</param>
        private static void WriteDirectoryClusters(
            uint firstCluster,
            byte[] dirBytes,
            uint[] fat,
            Dictionary<uint, byte[]> clusterPayloads,
            ref uint nextCluster,
            uint clusterCount,
            uint bytesPerCluster)
        {
            int chunks = Math.Max(1, (dirBytes.Length + (int)bytesPerCluster - 1) / (int)bytesPerCluster);
            uint current = firstCluster;
            for (int i = 0; i < chunks; i++)
            {
                byte[] block = new byte[bytesPerCluster];
                int srcOff = i * (int)bytesPerCluster;
                int copyLen = Math.Min((int)bytesPerCluster, Math.Max(0, dirBytes.Length - srcOff));
                if (copyLen > 0)
                {
                    Buffer.BlockCopy(dirBytes, srcOff, block, 0, copyLen);
                }
                clusterPayloads[current] = block;
                if (i + 1 < chunks)
                {
                    if (nextCluster >= clusterCount + 2u)
                    {
                        throw new InvalidOperationException("FAT32 ESP partition out of directory continuation clusters");
                    }
                    uint next = nextCluster++;
                    fat[current] = next;
                    fat[next] = FatEoc;
                    current = next;
                }
                else
                {
                    fat[current] = FatEoc;
                }
            }
        }

        /// <summary>Appends a 32-byte FAT32 root volume label entry.</summary>
        /// <param name="dir">Destination directory byte buffer.</param>
        /// <param name="label11">11-byte space-padded ASCII volume label.</param>
        private static void AppendVolumeLabelEntry(List<byte> dir, string label11)
        {
            byte[] entry = new byte[32];
            Encoding.ASCII.GetBytes(label11).CopyTo(entry, 0);
            entry[11] = AttrVolumeId;
            BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(22, 2), FixedDosTime);
            BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(24, 2), FixedDosDate);
            dir.AddRange(entry);
        }

        /// <summary>Appends mandatory '.' and '..' entries at the beginning of a FAT32 subdirectory.</summary>
        /// <param name="dir">Destination directory byte buffer.</param>
        /// <param name="selfCluster">Starting cluster of this subdirectory.</param>
        /// <param name="parentCluster">Starting cluster of parent directory, or 0 when parent is root.</param>
        private static void AppendDotEntries(List<byte> dir, uint selfCluster, uint parentCluster)
        {
            dir.AddRange(BuildShortEntry(Encoding.ASCII.GetBytes(".          "), AttrDirectory, selfCluster, 0u));
            dir.AddRange(BuildShortEntry(Encoding.ASCII.GetBytes("..         "), AttrDirectory, parentCluster, 0u));
        }

        /// <summary>Appends an optional VFAT LFN sequence plus its 32-byte 8.3 short entry to a directory buffer.</summary>
        /// <param name="dir">Destination directory byte buffer.</param>
        /// <param name="name">Target file or subdirectory name.</param>
        /// <param name="attributes">FAT attribute byte.</param>
        /// <param name="firstCluster">Starting cluster number.</param>
        /// <param name="fileSize">File size in bytes, or 0 for directories.</param>
        /// <param name="usedShortNames">Set of already allocated 11-byte short names in this directory.</param>
        /// <param name="aliasCounters">Per-prefix cache of the next numeric alias suffix to probe.</param>
        private static void AppendDirectoryEntry(
            List<byte> dir,
            string name,
            byte attributes,
            uint firstCluster,
            uint fileSize,
            HashSet<string> usedShortNames,
            Dictionary<string, int> aliasCounters)
        {
            if (name.Length > 255)
            {
                throw new ArgumentOutOfRangeException(nameof(name), "VFAT filename exceeds 255 characters");
            }
            bool needsLfn = !TryFormatPureShortName(name, out byte[] shortName11);
            if (needsLfn)
            {
                shortName11 = GenerateShortAlias(name, usedShortNames, aliasCounters);
                byte checksum = ComputeShortNameChecksum(shortName11);
                int lfnCount = (name.Length + 12) / 13;
                for (int seq = lfnCount; seq >= 1; seq--)
                {
                    byte order = (byte)(seq == lfnCount ? (seq | 0x40) : seq);
                    dir.AddRange(BuildLfnEntry(name, (seq - 1) * 13, order, checksum));
                }
            }
            else
            {
                usedShortNames.Add(Encoding.ASCII.GetString(shortName11));
            }

            dir.AddRange(BuildShortEntry(shortName11, attributes, firstCluster, fileSize));
        }

        /// <summary>Attempts to encode <paramref name="name"/> directly as an 11-byte uppercase 8.3 name without requiring LFN entries.</summary>
        /// <param name="name">Candidate filename.</param>
        /// <param name="shortName11">11-byte space-padded 8.3 output when valid.</param>
        /// <returns>True when <paramref name="name"/> fits strictly within uppercase 8.3 rules.</returns>
        private static bool TryFormatPureShortName(string name, out byte[] shortName11)
        {
            shortName11 = new byte[11];
            Array.Fill(shortName11, (byte)' ');
            if (string.IsNullOrEmpty(name))
            {
                return false;
            }

            int dot = name.IndexOf('.');
            if (dot >= 0 && name.IndexOf('.', dot + 1) >= 0)
            {
                return false;
            }

            string basePart = dot >= 0 ? name.Substring(0, dot) : name;
            string extPart = dot >= 0 ? name.Substring(dot + 1) : string.Empty;
            if (basePart.Length == 0 || basePart.Length > 8 || extPart.Length > 3)
            {
                return false;
            }

            for (int i = 0; i < basePart.Length; i++)
            {
                char c = basePart[i];
                if (!IsValidShortUpperChar(c))
                {
                    return false;
                }
                shortName11[i] = (byte)c;
            }
            for (int i = 0; i < extPart.Length; i++)
            {
                char c = extPart[i];
                if (!IsValidShortUpperChar(c))
                {
                    return false;
                }
                shortName11[8 + i] = (byte)c;
            }
            return true;
        }

        /// <summary>Generates a unique 11-byte numeric-tail 8.3 alias for a long filename.</summary>
        /// <param name="name">Original long filename.</param>
        /// <param name="usedShortNames">Set of allocated 11-byte short names in the same directory.</param>
        /// <param name="aliasCounters">Per-prefix cache of the next numeric alias suffix to probe.</param>
        /// <returns>The unique 11-byte short name.</returns>
        private static byte[] GenerateShortAlias(string name, HashSet<string> usedShortNames, Dictionary<string, int> aliasCounters)
        {
            int lastDot = name.LastIndexOf('.');
            string rawBase = lastDot > 0 ? name.Substring(0, lastDot) : name;
            string rawExt = lastDot > 0 ? name.Substring(lastDot + 1) : string.Empty;

            var baseChars = new StringBuilder();
            for (int i = 0; i < rawBase.Length; i++)
            {
                char u = char.ToUpperInvariant(rawBase[i]);
                if (IsValidShortUpperChar(u))
                {
                    baseChars.Append(u);
                }
            }
            if (baseChars.Length == 0)
            {
                baseChars.Append('F');
            }

            var extChars = new StringBuilder();
            for (int i = 0; i < rawExt.Length && extChars.Length < 3; i++)
            {
                char u = char.ToUpperInvariant(rawExt[i]);
                if (IsValidShortUpperChar(u))
                {
                    extChars.Append(u);
                }
            }

            string stemPrefix = baseChars.ToString(0, Math.Min(6, baseChars.Length));
            string counterKey = stemPrefix + "\0" + extChars.ToString();
            int start = aliasCounters.TryGetValue(counterKey, out int cached) ? cached : 1;

            for (int n = start; n <= 999999; n++)
            {
                string suffix = "~" + n.ToString(System.Globalization.CultureInfo.InvariantCulture);
                int prefixLen = Math.Min(8 - suffix.Length, baseChars.Length);
                string stem = baseChars.ToString(0, prefixLen) + suffix;
                byte[] candidate = new byte[11];
                Array.Fill(candidate, (byte)' ');
                for (int i = 0; i < stem.Length; i++)
                {
                    candidate[i] = (byte)stem[i];
                }
                for (int i = 0; i < extChars.Length; i++)
                {
                    candidate[8 + i] = (byte)extChars[i];
                }
                string key = Encoding.ASCII.GetString(candidate);
                if (usedShortNames.Add(key))
                {
                    aliasCounters[counterKey] = n + 1;
                    return candidate;
                }
            }

            throw new InvalidOperationException($"Unable to generate unique 8.3 alias for {name}");
        }

        /// <summary>Checks whether <paramref name="c"/> is an allowed uppercase FAT 8.3 character.</summary>
        /// <param name="c">Character to validate.</param>
        /// <returns>True when valid in an 8.3 directory entry without LFN.</returns>
        private static bool IsValidShortUpperChar(char c)
        {
            return (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') ||
                c == '_' ||
                c == '-';
        }

        /// <summary>Computes the standard VFAT 8-bit checksum over an 11-byte short filename.</summary>
        /// <param name="shortName11">11-byte space-padded short filename.</param>
        /// <returns>The 8-bit VFAT checksum.</returns>
        private static byte ComputeShortNameChecksum(byte[] shortName11)
        {
            byte sum = 0;
            for (int i = 0; i < 11; i++)
            {
                sum = (byte)(((sum & 1) != 0 ? 0x80 : 0) + (sum >> 1) + shortName11[i]);
            }
            return sum;
        }

        /// <summary>Builds one 32-byte VFAT LFN directory entry holding up to 13 UTF-16 code units.</summary>
        /// <param name="name">Full filename.</param>
        /// <param name="startIndex">Starting character index within <paramref name="name"/>.</param>
        /// <param name="order">1-based sequence byte with 0x40 set on the last chunk.</param>
        /// <param name="checksum">Checksum of the associated 8.3 short name.</param>
        /// <returns>The 32-byte LFN directory entry.</returns>
        private static byte[] BuildLfnEntry(string name, int startIndex, byte order, byte checksum)
        {
            byte[] entry = new byte[32];
            entry[0] = order;
            entry[11] = AttrLongName;
            entry[12] = 0;
            entry[13] = checksum;

            int[] offsets = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
            for (int i = 0; i < 13; i++)
            {
                int idx = startIndex + i;
                ushort codeUnit = idx < name.Length
                    ? name[idx]
                    : (idx == name.Length ? (ushort)0x0000 : (ushort)0xFFFF);
                BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(offsets[i], 2), codeUnit);
            }
            return entry;
        }

        /// <summary>Builds a standard 32-byte FAT32 8.3 directory entry with deterministic timestamps.</summary>
        /// <param name="shortName11">11-byte space-padded short name.</param>
        /// <param name="attributes">FAT attribute mask.</param>
        /// <param name="firstCluster">Starting cluster number.</param>
        /// <param name="fileSize">File length in bytes.</param>
        /// <returns>The 32-byte directory entry.</returns>
        private static byte[] BuildShortEntry(byte[] shortName11, byte attributes, uint firstCluster, uint fileSize)
        {
            byte[] entry = new byte[32];
            Buffer.BlockCopy(shortName11, 0, entry, 0, 11);
            entry[11] = attributes;
            BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(14, 2), FixedDosTime);
            BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(16, 2), FixedDosDate);
            BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(18, 2), FixedDosDate);
            BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(20, 2), (ushort)(firstCluster >> 16));
            BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(22, 2), FixedDosTime);
            BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(24, 2), FixedDosDate);
            BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(26, 2), (ushort)(firstCluster & 0xFFFFu));
            BinaryPrimitives.WriteUInt32LittleEndian(entry.AsSpan(28, 4), fileSize);
            return entry;
        }

        /// <summary>Constructs the 512-byte FAT32 Volume Boot Record with BPB and EBPB fields.</summary>
        /// <param name="totalSectors">Total partition sector count.</param>
        /// <param name="sectorsPerFat">Sector count per FAT copy.</param>
        /// <param name="sectorsPerCluster">FAT32 sectors per cluster.</param>
        /// <param name="hiddenSectors">Partition starting LBA written to BPB hidden sectors.</param>
        /// <returns>The 512-byte boot sector.</returns>
        private static byte[] BuildBootSector(uint totalSectors, uint sectorsPerFat, uint sectorsPerCluster, uint hiddenSectors)
        {
            byte[] sec = new byte[BytesPerSector];
            sec[0] = 0xEB;
            sec[1] = 0x58;
            sec[2] = 0x90;
            Encoding.ASCII.GetBytes("BASALT  ").CopyTo(sec, 3);
            BinaryPrimitives.WriteUInt16LittleEndian(sec.AsSpan(11, 2), (ushort)BytesPerSector);
            sec[13] = (byte)sectorsPerCluster;
            BinaryPrimitives.WriteUInt16LittleEndian(sec.AsSpan(14, 2), (ushort)ReservedSectorCount);
            sec[16] = (byte)FatCount;
            BinaryPrimitives.WriteUInt16LittleEndian(sec.AsSpan(17, 2), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(sec.AsSpan(19, 2), 0);
            sec[21] = 0xF8;
            BinaryPrimitives.WriteUInt16LittleEndian(sec.AsSpan(22, 2), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(sec.AsSpan(24, 2), 32);
            BinaryPrimitives.WriteUInt16LittleEndian(sec.AsSpan(26, 2), 64);
            BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(28, 4), hiddenSectors);
            BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(32, 4), totalSectors);
            BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(36, 4), sectorsPerFat);
            BinaryPrimitives.WriteUInt16LittleEndian(sec.AsSpan(40, 2), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(sec.AsSpan(42, 2), 0);
            BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(44, 4), RootCluster);
            BinaryPrimitives.WriteUInt16LittleEndian(sec.AsSpan(48, 2), 1);
            BinaryPrimitives.WriteUInt16LittleEndian(sec.AsSpan(50, 2), 6);
            sec[64] = 0x80;
            sec[66] = 0x29;
            BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(67, 4), VolumeSerial);
            Encoding.ASCII.GetBytes("BASALT ESP ").CopyTo(sec, 71);
            Encoding.ASCII.GetBytes("FAT32   ").CopyTo(sec, 82);
            sec[510] = 0x55;
            sec[511] = 0xAA;
            return sec;
        }

        /// <summary>Constructs the 512-byte FAT32 FSInfo sector.</summary>
        /// <param name="freeClusters">Number of unallocated clusters.</param>
        /// <param name="nextFreeCluster">Hint for next free cluster search.</param>
        /// <returns>The 512-byte FSInfo sector.</returns>
        private static byte[] BuildFsInfoSector(uint freeClusters, uint nextFreeCluster)
        {
            byte[] sec = new byte[BytesPerSector];
            BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(0, 4), 0x4161_5252u);
            BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(484, 4), 0x6141_7272u);
            BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(488, 4), freeClusters);
            BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(492, 4), nextFreeCluster);
            BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(508, 4), 0xAA55_0000u);
            return sec;
        }

        /// <summary>Serializes the FAT32 cluster table into a little-endian sector-aligned byte array.</summary>
        /// <param name="fat">Cluster table entries.</param>
        /// <param name="sectorsPerFat">Allocated sector count per FAT copy.</param>
        /// <returns>Serialized FAT byte buffer.</returns>
        private static byte[] BuildFatBytes(uint[] fat, uint sectorsPerFat)
        {
            byte[] bytes = new byte[sectorsPerFat * BytesPerSector];
            for (int i = 0; i < fat.Length; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(i * 4, 4), fat[i] & 0x0FFF_FFFFu);
            }
            return bytes;
        }

        /// <summary>Seeks to <paramref name="offset"/> and writes <paramref name="data"/> into <paramref name="stream"/>.</summary>
        /// <param name="stream">Target file stream.</param>
        /// <param name="offset">Absolute byte offset within the disk image.</param>
        /// <param name="data">Buffer to write.</param>
        private static void WriteAt(FileStream stream, long offset, byte[] data)
        {
            stream.Seek(offset, SeekOrigin.Begin);
            stream.Write(data, 0, data.Length);
        }
    }
}
