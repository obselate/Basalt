using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Basalt.Verify
{
    /// <summary>Constructs deterministic GPT/FAT32 USB installer, dual-boot target, and Secure Boot enrollment disk images and validates non-destructive preservation.</summary>
    internal static class DualBootInstallerDiskHelper
    {
        /// <summary>Starting LBA of the 48 MB pre-existing dual-boot FAT32 EFI System Partition.</summary>
        internal const ulong TargetEspFirstLba = 2048UL;

        /// <summary>Sector count of the 48 MB pre-existing dual-boot FAT32 EFI System Partition (98,304 sectors).</summary>
        internal const ulong TargetEspSectorCount = 98304UL;

        /// <summary>Starting LBA of the 32 MB foreign Windows Basic Data canary partition.</summary>
        internal const ulong TargetForeignFirstLba = TargetEspFirstLba + TargetEspSectorCount;

        /// <summary>Sector count of the 32 MB foreign Windows Basic Data canary partition (65,536 sectors).</summary>
        internal const ulong TargetForeignSectorCount = 65536UL;

        /// <summary>Total 512-byte sectors in the 256 MB dual-boot target disk image.</summary>
        internal const ulong TargetDiskTotalSectors = 524288UL;

        /// <summary>Total 512-byte sectors in the 320 MB live USB installer image (254 MB ESP + 64 MB BasaltFS partition).</summary>
        internal const ulong UsbInstallerTotalSectors = 655360UL;

        /// <summary>UEFI EFI System Partition type GUID (C12A7328-F81F-11D2-BA4B-00A0C93EC93B) in mixed-endian GPT layout.</summary>
        private static readonly byte[] EspTypeGuid =
        [
            0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
            0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
        ];

        /// <summary>Microsoft Basic Data partition type GUID (EBD0A0A2-B9E5-4433-87C0-68B6B72699C7) in mixed-endian GPT layout.</summary>
        private static readonly byte[] BasicDataTypeGuid =
        [
            0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
            0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7
        ];

        /// <summary>Starting LBA of the single GPT BasaltFS partition created by <see cref="BuildBasaltFsDataDisk"/> (1 MB).</summary>
        internal const ulong BasaltDataPartitionFirstLba = 2048UL;

        /// <summary>Dedicated BasaltFS GPT partition type GUID matching SipServiceProtocol.BasaltFsPartitionGuidLow/High.</summary>
        private static readonly byte[] BasaltFsTypeGuid =
        [
            0x01, 0x17, 0x5A, 0xBA, 0x53, 0x46, 0x53, 0x4F,
            0x80, 0x00, 0x42, 0x41, 0x53, 0x41, 0x4C, 0x54
        ];

        /// <summary>Deterministic 4,096-byte canary stored in \EFI\Microsoft\Boot\bootmgfw.efi on the dual-boot target ESP.</summary>
        private static readonly byte[] BootMgfwCanary = BuildBootMgfwCanary();

        /// <summary>Deterministic 2,200,000-byte foreign fallback EFI loader canary exceeding the installer's 2 MB staging buffer.</summary>
        private static readonly byte[] ForeignFallbackLoaderCanary = BuildForeignFallbackLoaderCanary();

        /// <summary>Builds a 320 MB GPT live USB installer disk wrapping the signed 254 MB Base OS ESP plus a 64 MB BasaltFS partition.</summary>
        /// <param name="baseEspPath">Existing signed 256 MB Base OS ESP raw disk image path.</param>
        /// <param name="usbDiskPath">Destination 320 MB live USB disk image path.</param>
        internal static void BuildUsbInstallerDisk(string baseEspPath, string usbDiskPath)
        {
            if (File.Exists(usbDiskPath))
            {
                File.Delete(usbDiskPath);
            }
            File.Copy(baseEspPath, usbDiskPath, overwrite: true);

            using var fs = new FileStream(usbDiskPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            fs.SetLength((long)(UsbInstallerTotalSectors * 512UL));

            byte[] hdr = new byte[512];
            byte[] entries = new byte[16384];
            ReadAt(fs, 512L, hdr);
            ReadAt(fs, 1024L, entries);

            ulong basaltStart = 524288UL;
            ulong basaltEnd = UsbInstallerTotalSectors - 40UL;
            int entOff = 128;
            BasaltFsTypeGuid.CopyTo(entries, entOff);
            byte[] uniqGuid =
            [
                0xB5, 0xA1, 0x70, 0x55, 0x00, 0x00, 0x40, 0x00,
                0x80, 0x00, 0xBA, 0x5A, 0x17, 0x00, 0x00, 0x55
            ];
            uniqGuid.CopyTo(entries, entOff + 16);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(entOff + 32, 8), basaltStart);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(entOff + 40, 8), basaltEnd);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(entOff + 48, 8), 0UL);
            Encoding.Unicode.GetBytes("BasaltUSB").CopyTo(entries, entOff + 56);

            uint entriesCrc = ComputeCrc32(entries);
            ulong lastUsable = UsbInstallerTotalSectors - 34UL;
            byte[] mbr = BuildProtectiveMbr(UsbInstallerTotalSectors);
            byte[] diskGuid = new byte[16];
            Buffer.BlockCopy(hdr, 56, diskGuid, 0, 16);
            byte[] primaryHdr = BuildGptHeader(1UL, UsbInstallerTotalSectors - 1UL, 2UL, lastUsable, diskGuid, entriesCrc);
            byte[] backupHdr = BuildGptHeader(UsbInstallerTotalSectors - 1UL, 1UL, UsbInstallerTotalSectors - 33UL, lastUsable, diskGuid, entriesCrc);

            WriteAt(fs, 0L, mbr);
            WriteAt(fs, 512L, primaryHdr);
            WriteAt(fs, 1024L, entries);
            WriteAt(fs, (long)((UsbInstallerTotalSectors - 33UL) * 512UL), entries);
            WriteAt(fs, (long)((UsbInstallerTotalSectors - 1UL) * 512UL), backupHdr);
            fs.Flush(flushToDisk: false);
        }

        /// <summary>Builds a sparse GPT disk image of <paramref name="totalBytes"/> containing one empty 8-sector-aligned BasaltFS partition starting at LBA 2048.</summary>
        /// <param name="diskPath">Destination raw disk image path.</param>
        /// <param name="totalBytes">Total disk size in bytes (must be at least 32 MB and a multiple of 512 bytes).</param>
        internal static void BuildBasaltFsDataDisk(string diskPath, ulong totalBytes)
        {
            if (totalBytes < 32UL * 1024UL * 1024UL || (totalBytes & 511UL) != 0UL)
            {
                throw new ArgumentOutOfRangeException(nameof(totalBytes), "BasaltFS data disk must be at least 32 MB and 512-byte aligned");
            }
            if (File.Exists(diskPath))
            {
                File.Delete(diskPath);
            }
            ulong totalSectors = totalBytes / 512UL;
            ulong lastUsable = totalSectors - 34UL;
            ulong partSectors = ((lastUsable - BasaltDataPartitionFirstLba) + 1UL) & ~7UL;
            ulong partLast = BasaltDataPartitionFirstLba + partSectors - 1UL;

            byte[] entries = new byte[16384];
            BasaltFsTypeGuid.CopyTo(entries, 0);
            byte[] uniqGuid =
            [
                0xB5, 0xA1, 0x70, 0xD1, 0x00, 0x00, 0x40, 0x00,
                0x80, 0x00, 0xBA, 0x5A, 0x17, 0x00, 0x00, 0xD1
            ];
            uniqGuid.CopyTo(entries, 16);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(32, 8), BasaltDataPartitionFirstLba);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(40, 8), partLast);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(48, 8), 0UL);
            Encoding.Unicode.GetBytes("BasaltFS").CopyTo(entries, 56);

            byte[] diskGuid =
            [
                0xD1, 0x00, 0x00, 0x17, 0x5A, 0xBA, 0x40, 0x00,
                0x80, 0x00, 0x42, 0x41, 0x53, 0x41, 0x4C, 0x54
            ];
            uint entriesCrc = ComputeCrc32(entries);
            byte[] mbr = BuildProtectiveMbr(totalSectors);
            byte[] primaryHdr = BuildGptHeader(1UL, totalSectors - 1UL, 2UL, lastUsable, diskGuid, entriesCrc);
            byte[] backupHdr = BuildGptHeader(totalSectors - 1UL, 1UL, totalSectors - 33UL, lastUsable, diskGuid, entriesCrc);

            using var fs = new FileStream(diskPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
            fs.SetLength((long)totalBytes);
            WriteAt(fs, 0L, mbr);
            WriteAt(fs, 512L, primaryHdr);
            WriteAt(fs, 1024L, entries);
            WriteAt(fs, (long)((totalSectors - 33UL) * 512UL), entries);
            WriteAt(fs, (long)((totalSectors - 1UL) * 512UL), backupHdr);
            fs.Flush(flushToDisk: false);
        }

        /// <summary>Reads at most <paramref name="maxBytes"/> starting at the GPT BasaltFS partition offset (<see cref="BasaltDataPartitionFirstLba"/>).</summary>
        /// <param name="diskPath">Raw GPT disk image path created by <see cref="BuildBasaltFsDataDisk"/>.</param>
        /// <param name="maxBytes">Maximum leading partition bytes to read.</param>
        /// <returns>Byte array holding the leading slice of the BasaltFS partition.</returns>
        internal static byte[] ReadBasaltPartitionPrefixBytes(string diskPath, int maxBytes)
        {
            using var fs = new FileStream(diskPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            long startOff = (long)(BasaltDataPartitionFirstLba * 512UL);
            if (fs.Length <= startOff)
            {
                return [];
            }
            fs.Seek(startOff, SeekOrigin.Begin);
            int toRead = (int)Math.Min(fs.Length - startOff, maxBytes);
            byte[] buf = new byte[toRead];
            int total = 0;
            while (total < toRead)
            {
                int n = fs.Read(buf, total, toRead - total);
                if (n <= 0)
                {
                    break;
                }
                total += n;
            }
            return buf;
        }

        /// <summary>Builds a 64 MB MBR disk containing a foreign Linux partition and a stale BasaltFS superblock magic at LBA 8 to verify whole-disk write refusal.</summary>
        /// <param name="diskPath">Destination 64 MB disk image path.</param>
        /// <param name="diskSha256">Receives the full-disk SHA-256 digest before boot.</param>
        internal static void BuildMbrWithStaleLba8BasaltDisk(string diskPath, out byte[] diskSha256)
        {
            if (File.Exists(diskPath))
            {
                File.Delete(diskPath);
            }
            const ulong totalSectors = 131072UL;
            byte[] mbr = new byte[512];
            mbr[0x1BE + 4] = 0x83;
            BinaryPrimitives.WriteUInt32LittleEndian(mbr.AsSpan(0x1BE + 8, 4), 2048u);
            BinaryPrimitives.WriteUInt32LittleEndian(mbr.AsSpan(0x1BE + 12, 4), (uint)(totalSectors - 2048UL));
            mbr[510] = 0x55;
            mbr[511] = 0xAA;

            byte[] staleSb = new byte[512];
            BinaryPrimitives.WriteUInt64LittleEndian(staleSb.AsSpan(0, 8), 0xBA5A174653563031UL);
            BinaryPrimitives.WriteUInt64LittleEndian(staleSb.AsSpan(8, 8), 7UL);

            byte[] canary = new byte[4096];
            Encoding.ASCII.GetBytes("FOREIGN_MBR_DATA_STALE_LBA8_CANARY").CopyTo(canary, 0);

            using (var fs = new FileStream(diskPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                fs.SetLength((long)(totalSectors * 512UL));
                WriteAt(fs, 0L, mbr);
                WriteAt(fs, 8L * 512L, staleSb);
                WriteAt(fs, 2048L * 512L, canary);
                fs.Flush(flushToDisk: false);
            }
            diskSha256 = ComputeFileSha256(diskPath);
        }

        /// <summary>Builds a 256 MB dual-boot GPT target disk containing a 48 MB FAT32 ESP with \EFI\Microsoft\Boot\bootmgfw.efi and a >2 MB foreign fallback loader, a 32 MB foreign Basic Data partition canary, and ~174 MB unallocated space.</summary>
        /// <param name="diskPath">Destination 256 MB target raw disk image path.</param>
        /// <param name="foreignCanarySha256">Receives the SHA-256 digest of the entire 32 MB foreign Basic Data partition.</param>
        /// <param name="isArm64">True to populate \EFI\BOOT\BOOTAA64.EFI, false for \EFI\BOOT\BOOTX64.EFI.</param>
        internal static void BuildDualBootTargetDisk(string diskPath, out byte[] foreignCanarySha256, bool isArm64 = false)
        {
            if (File.Exists(diskPath))
            {
                File.Delete(diskPath);
            }

            byte[] entries = new byte[16384];
            EspTypeGuid.CopyTo(entries, 0);
            byte[] espUniq =
            [
                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x77,
                0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01
            ];
            espUniq.CopyTo(entries, 16);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(32, 8), TargetEspFirstLba);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(40, 8), TargetEspFirstLba + TargetEspSectorCount - 1UL);
            Encoding.Unicode.GetBytes("EFI System").CopyTo(entries, 56);

            BasicDataTypeGuid.CopyTo(entries, 128);
            byte[] winUniq =
            [
                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x77,
                0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02
            ];
            winUniq.CopyTo(entries, 128 + 16);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(128 + 32, 8), TargetForeignFirstLba);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(128 + 40, 8), TargetForeignFirstLba + TargetForeignSectorCount - 1UL);
            Encoding.Unicode.GetBytes("Windows OS").CopyTo(entries, 128 + 56);

            byte[] diskGuid =
            [
                0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x41, 0x11,
                0x80, 0x01, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60
            ];
            uint entriesCrc = ComputeCrc32(entries);
            ulong lastUsable = TargetDiskTotalSectors - 34UL;
            byte[] mbr = BuildProtectiveMbr(TargetDiskTotalSectors);
            byte[] primaryHdr = BuildGptHeader(1UL, TargetDiskTotalSectors - 1UL, 2UL, lastUsable, diskGuid, entriesCrc);
            byte[] backupHdr = BuildGptHeader(TargetDiskTotalSectors - 1UL, 1UL, TargetDiskTotalSectors - 33UL, lastUsable, diskGuid, entriesCrc);

            using var fs = new FileStream(diskPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
            fs.SetLength((long)(TargetDiskTotalSectors * 512UL));

            WriteAt(fs, 0L, mbr);
            WriteAt(fs, 512L, primaryHdr);
            WriteAt(fs, 1024L, entries);
            WriteAt(fs, (long)((TargetDiskTotalSectors - 33UL) * 512UL), entries);
            WriteAt(fs, (long)((TargetDiskTotalSectors - 1UL) * 512UL), backupHdr);

            string fallbackRel = isArm64 ? "EFI/BOOT/BOOTAA64.EFI" : "EFI/BOOT/BOOTX64.EFI";
            FormatFat32PartitionWithFiles(
                fs,
                TargetEspFirstLba,
                (uint)TargetEspSectorCount,
                [
                    ("EFI/MICROSOFT/BOOT/BOOTMGFW.EFI", BootMgfwCanary),
                    (fallbackRel, ForeignFallbackLoaderCanary)
                ]);

            byte[] foreignBytes = new byte[TargetForeignSectorCount * 512UL];
            ulong rng = 0x57494E313143414EUL;
            for (int i = 0; i < foreignBytes.Length; i += 8)
            {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                BinaryPrimitives.WriteUInt64LittleEndian(foreignBytes.AsSpan(i, 8), rng);
            }
            foreignCanarySha256 = SHA256.HashData(foreignBytes);
            WriteAt(fs, (long)(TargetForeignFirstLba * 512UL), foreignBytes);
            fs.Flush(flushToDisk: false);
        }

        /// <summary>Creates a 64 MB FAT32 ESP containing SECENROL.EFI as \EFI\BOOT\BOOTX64.EFI alongside DB.AUTH, KEK.AUTH, and PK.AUTH.</summary>
        /// <param name="repoRoot">Repository root containing artifacts/obj/SECENROL.EFI and default artifacts/secboot/*.auth.</param>
        /// <param name="enrolEspPath">Destination 64 MB raw GPT disk path.</param>
        /// <param name="secBootDir">Optional directory containing `db.auth`, `KEK.auth`, and `PK.auth` (defaults to artifacts/secboot).</param>
        internal static void BuildSecBootEnrollmentEsp(string repoRoot, string enrolEspPath, string? secBootDir = null)
        {
            if (File.Exists(enrolEspPath))
            {
                File.Delete(enrolEspPath);
            }
            const ulong totalSec = 135168UL;
            const ulong espStart = 2048UL;
            const uint espCount = 131072u;

            byte[] entries = new byte[16384];
            EspTypeGuid.CopyTo(entries, 0);
            entries[16] = 0xE1;
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(32, 8), espStart);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(40, 8), espStart + espCount - 1UL);
            Encoding.Unicode.GetBytes("SecEnroll").CopyTo(entries, 56);

            byte[] diskGuid = new byte[16];
            diskGuid[0] = 0xE0;
            uint entriesCrc = ComputeCrc32(entries);
            byte[] mbr = BuildProtectiveMbr(totalSec);
            byte[] primaryHdr = BuildGptHeader(1UL, totalSec - 1UL, 2UL, totalSec - 34UL, diskGuid, entriesCrc);
            byte[] backupHdr = BuildGptHeader(totalSec - 1UL, 1UL, totalSec - 33UL, totalSec - 34UL, diskGuid, entriesCrc);

            using var fs = new FileStream(enrolEspPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
            fs.SetLength((long)(totalSec * 512UL));
            WriteAt(fs, 0L, mbr);
            WriteAt(fs, 512L, primaryHdr);
            WriteAt(fs, 1024L, entries);
            WriteAt(fs, (long)((totalSec - 33UL) * 512UL), entries);
            WriteAt(fs, (long)((totalSec - 1UL) * 512UL), backupHdr);

            string authDir = string.IsNullOrEmpty(secBootDir)
                ? Path.Combine(repoRoot, "artifacts", "secboot")
                : secBootDir;
            byte[] secEnrol = File.ReadAllBytes(Path.Combine(repoRoot, "artifacts", "obj", "SECENROL.EFI"));
            byte[] dbAuth = File.ReadAllBytes(Path.Combine(authDir, "db.auth"));
            byte[] kekAuth = File.ReadAllBytes(Path.Combine(authDir, "KEK.auth"));
            byte[] pkAuth = File.ReadAllBytes(Path.Combine(authDir, "PK.auth"));

            FormatFat32PartitionWithFiles(
                fs,
                espStart,
                espCount,
                [
                    ("EFI/BOOT/BOOTX64.EFI", secEnrol),
                    ("EFI/BASALT/DB.AUTH", dbAuth),
                    ("EFI/BASALT/KEK.AUTH", kekAuth),
                    ("EFI/BASALT/PK.AUTH", pkAuth)
                ]);
            fs.Flush(flushToDisk: false);
        }

        /// <summary>Copies <paramref name="baseEspPath"/> and flips 1 byte in the .text section of \EFI\BOOT\BOOTX64.EFI to test UEFI Secure Boot tamper rejection.</summary>
        /// <param name="baseEspPath">Signed Base OS ESP raw disk image path.</param>
        /// <param name="tamperedEspPath">Destination tampered ESP disk image path.</param>
        internal static void BuildTamperedBootEfiEsp(string baseEspPath, string tamperedEspPath)
        {
            File.Copy(baseEspPath, tamperedEspPath, overwrite: true);
            using var fs = new FileStream(tamperedEspPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            Fat32Context fat = OpenFat32Partition(fs, 2048UL);
            if (!TryFindPath(fs, fat, "EFI/BOOT/BOOTX64.EFI", out uint firstCl, out uint fileSize, out _, out _))
            {
                throw new InvalidOperationException("Failed to locate EFI/BOOT/BOOTX64.EFI for tamper check");
            }
            if (fileSize < 8192u)
            {
                throw new InvalidOperationException("Unexpectedly small BOOTX64.EFI on ESP");
            }
            uint targetCl = AdvanceCluster(fs, fat, firstCl, 2u);
            long bytePos = (long)((fat.PartStartLba + fat.DataStartSec + ((ulong)(targetCl - 2u) * fat.SecPerClus)) * 512UL) + 64L;
            fs.Seek(bytePos, SeekOrigin.Begin);
            int orig = fs.ReadByte();
            fs.Seek(bytePos, SeekOrigin.Begin);
            fs.WriteByte((byte)(orig ^ 0x01));
            fs.Flush(flushToDisk: false);
        }

        /// <summary>Verifies dual-boot non-destructive preservation (foreign Basic Data SHA-256, bootmgfw.efi canary, carved BasaltFS GPT partition, and installed A/B ESP binaries).</summary>
        /// <param name="diskPath">Installed 256 MB target disk image path.</param>
        /// <param name="expectedForeignSha256">SHA-256 of the 32 MB foreign Basic Data partition recorded prior to install.</param>
        /// <param name="isArm64">True for BOOTAA64.EFI, false for BOOTX64.EFI.</param>
        internal static void VerifyDualBootPreservationAndInstall(string diskPath, byte[] expectedForeignSha256, bool isArm64)
        {
            using var fs = new FileStream(diskPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            byte[] hdr = new byte[512];
            byte[] entries = new byte[16384];
            ReadAt(fs, 512L, hdr);
            ReadAt(fs, 1024L, entries);

            if (BinaryPrimitives.ReadUInt64LittleEndian(hdr.AsSpan(0, 8)) != 0x5452415020494645UL)
            {
                throw new InvalidOperationException("Installed target disk missing primary GPT header");
            }
            uint recordedEntriesCrc = BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(88, 4));
            if (ComputeCrc32(entries) != recordedEntriesCrc)
            {
                throw new InvalidOperationException("Installed target disk GPT partition entry array CRC-32 mismatch");
            }

            if (!entries.AsSpan(0, 16).SequenceEqual(EspTypeGuid) ||
                BinaryPrimitives.ReadUInt64LittleEndian(entries.AsSpan(32, 8)) != TargetEspFirstLba ||
                BinaryPrimitives.ReadUInt64LittleEndian(entries.AsSpan(40, 8)) != TargetEspFirstLba + TargetEspSectorCount - 1UL)
            {
                throw new InvalidOperationException("Installed target disk modified pre-existing Partition 1 ESP entry");
            }
            if (!entries.AsSpan(128, 16).SequenceEqual(BasicDataTypeGuid) ||
                BinaryPrimitives.ReadUInt64LittleEndian(entries.AsSpan(128 + 32, 8)) != TargetForeignFirstLba ||
                BinaryPrimitives.ReadUInt64LittleEndian(entries.AsSpan(128 + 40, 8)) != TargetForeignFirstLba + TargetForeignSectorCount - 1UL)
            {
                throw new InvalidOperationException("Installed target disk modified pre-existing Partition 2 foreign OS entry");
            }

            bool foundBasalt = false;
            for (int i = 2; i < 128; i++)
            {
                int off = i * 128;
                if (entries.AsSpan(off, 16).SequenceEqual(BasaltFsTypeGuid))
                {
                    ulong bFirst = BinaryPrimitives.ReadUInt64LittleEndian(entries.AsSpan(off + 32, 8));
                    ulong bLast = BinaryPrimitives.ReadUInt64LittleEndian(entries.AsSpan(off + 40, 8));
                    if (bFirst >= TargetForeignFirstLba + TargetForeignSectorCount && bLast < TargetDiskTotalSectors - 33UL)
                    {
                        foundBasalt = true;
                        break;
                    }
                }
            }
            if (!foundBasalt)
            {
                throw new InvalidOperationException("Installed target disk missing newly carved non-overlapping BasaltFS GPT partition");
            }

            byte[] actualForeign = new byte[TargetForeignSectorCount * 512UL];
            ReadAt(fs, (long)(TargetForeignFirstLba * 512UL), actualForeign);
            byte[] actualForeignSha = SHA256.HashData(actualForeign);
            if (!actualForeignSha.AsSpan().SequenceEqual(expectedForeignSha256))
            {
                throw new InvalidOperationException("NON-DESTRUCTIVE VIOLATION: pre-existing foreign Windows Basic Data partition bytes were modified");
            }

            Fat32Context fat = OpenFat32Partition(fs, TargetEspFirstLba);
            byte[] bootMgfw = ReadFileBytes(fs, fat, "EFI/MICROSOFT/BOOT/BOOTMGFW.EFI");
            if (!bootMgfw.AsSpan().SequenceEqual(BootMgfwCanary))
            {
                throw new InvalidOperationException("NON-DESTRUCTIVE VIOLATION: pre-existing \\EFI\\Microsoft\\Boot\\bootmgfw.efi was modified or lost");
            }

            string kernName = isArm64 ? "BOOTAA64.EFI" : "BOOTX64.EFI";
            string backupRel = isArm64 ? "EFI/BOOT/BOOTAA64.OLD" : "EFI/BOOT/BOOTX64.OLD";
            byte[] backupBytes = ReadFileBytes(fs, fat, backupRel);
            if (!backupBytes.AsSpan().SequenceEqual(ForeignFallbackLoaderCanary))
            {
                throw new InvalidOperationException($"NON-DESTRUCTIVE VIOLATION: {backupRel} did not preserve the original >2 MB foreign fallback loader byte-for-byte");
            }

            string[] expectedFiles =
            [
                $"EFI/BOOT/{kernName}",
                backupRel,
                "EFI/BOOT/BASALT.SLOT",
                $"EFI/BASALT/{kernName}",
                "EFI/BASALT/BOOT.CFG",
                "EFI/BASALT/NVRAM.REQ",
                "EFI/BASALT/SUPERVISOR.EXE",
                "EFI/BASALT/NVME.EXE",
                "EFI/BASALT/FS.EXE",
                "EFI/BASALT/CONSOLE.EXE",
                "EFI/BASALT.PREV/SUPERVISOR.EXE",
                "EFI/BASALT.PREV/BOOT.CFG",
                $"EFI/BASALT.NEXT/{kernName}",
                "EFI/BASALT.NEXT/SUPERVISOR.EXE",
                "EFI/BASALT.NEXT/BOOT.CFG"
            ];
            foreach (string relPath in expectedFiles)
            {
                if (!TryFindPath(fs, fat, relPath, out _, out uint sz, out _, out _) || sz == 0u)
                {
                    throw new InvalidOperationException($"Installed target ESP missing required file '{relPath}'");
                }
            }
        }

        /// <summary>Verifies that the preserved foreign fallback backup (`BOOTX64.OLD` or `BOOTAA64.OLD`) on the dual-boot ESP still matches the original 2.2 MB foreign loader byte-for-byte.</summary>
        /// <param name="diskPath">Target raw GPT disk image path.</param>
        /// <param name="isArm64">True for BOOTAA64.OLD, false for BOOTX64.OLD.</param>
        internal static void VerifyForeignFallbackBackupIntact(string diskPath, bool isArm64)
        {
            using var fs = new FileStream(diskPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            Fat32Context fat = OpenFat32Partition(fs, TargetEspFirstLba);
            string backupRel = isArm64 ? "EFI/BOOT/BOOTAA64.OLD" : "EFI/BOOT/BOOTX64.OLD";
            byte[] backupBytes = ReadFileBytes(fs, fat, backupRel);
            if (!backupBytes.AsSpan().SequenceEqual(ForeignFallbackLoaderCanary))
            {
                throw new InvalidOperationException($"Foreign fallback backup '{backupRel}' was modified or lost");
            }
        }

        /// <summary>Verifies that <paramref name="relPath"/> is absent from the FAT32 ESP starting at <paramref name="espFirstLba"/>.</summary>
        /// <param name="diskPath">Target raw GPT disk image path.</param>
        /// <param name="espFirstLba">Starting LBA of the FAT32 ESP partition.</param>
        /// <param name="relPath">Slash-delimited relative path expected to be absent.</param>
        internal static void VerifyEspFileAbsent(string diskPath, ulong espFirstLba, string relPath)
        {
            using var fs = new FileStream(diskPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            Fat32Context fat = OpenFat32Partition(fs, espFirstLba);
            if (TryFindPath(fs, fat, relPath, out _, out _, out _, out _))
            {
                throw new InvalidOperationException($"Expected ESP file '{relPath}' to be absent, but it exists");
            }
        }

        /// <summary>Flips one byte inside the trailing Authenticode signature region of <paramref name="relPath"/> so signature verification fails while the rest of the PE image stays identical.</summary>
        /// <param name="diskPath">Target raw GPT disk image path.</param>
        /// <param name="espFirstLba">Starting LBA of the FAT32 ESP partition.</param>
        /// <param name="relPath">Slash-delimited relative path on the ESP.</param>
        internal static void TamperEspFileTailByte(string diskPath, ulong espFirstLba, string relPath)
        {
            using var fs = new FileStream(diskPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            Fat32Context fat = OpenFat32Partition(fs, espFirstLba);
            if (!TryFindPath(fs, fat, relPath, out uint firstCl, out uint fileSize, out _, out _) || fileSize < 1024u)
            {
                throw new InvalidOperationException($"Cannot locate sufficiently large ESP file '{relPath}' for tail tamper");
            }
            uint clBytes = fat.SecPerClus * 512u;
            uint targetByte = fileSize - 32u;
            uint clSteps = targetByte / clBytes;
            uint inClOff = targetByte % clBytes;
            uint targetCl = AdvanceCluster(fs, fat, firstCl, clSteps);
            long bytePos = (long)((fat.PartStartLba + fat.DataStartSec + ((ulong)(targetCl - 2u) * fat.SecPerClus)) * 512UL) + inClOff;
            fs.Seek(bytePos, SeekOrigin.Begin);
            int orig = fs.ReadByte();
            fs.Seek(bytePos, SeekOrigin.Begin);
            fs.WriteByte((byte)(orig ^ 0x40));
            fs.Flush(flushToDisk: false);
        }

        /// <summary>Builds a 256 MB MBR-partitioned disk containing a foreign partition and canary bytes to test installer MBR refusal and erase override.</summary>
        /// <param name="diskPath">Destination raw disk image path.</param>
        /// <param name="diskSha256">Receives the full-disk SHA-256 digest before boot.</param>
        internal static void BuildMbrDisk(string diskPath, out byte[] diskSha256)
        {
            if (File.Exists(diskPath))
            {
                File.Delete(diskPath);
            }
            const ulong totalSectors = 524288UL;
            byte[] mbr = new byte[512];
            mbr[0x1BE + 4] = 0x83;
            BinaryPrimitives.WriteUInt32LittleEndian(mbr.AsSpan(0x1BE + 8, 4), 2048u);
            BinaryPrimitives.WriteUInt32LittleEndian(mbr.AsSpan(0x1BE + 12, 4), (uint)(totalSectors - 2048UL));
            mbr[510] = 0x55;
            mbr[511] = 0xAA;

            byte[] payload = new byte[4096];
            Encoding.ASCII.GetBytes("FOREIGN_MBR_USER_DATA_CANARY_V1").CopyTo(payload, 0);

            using (var fs = new FileStream(diskPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                fs.SetLength((long)(totalSectors * 512UL));
                WriteAt(fs, 0L, mbr);
                WriteAt(fs, 2048L * 512L, payload);
                fs.Flush(flushToDisk: false);
            }
            diskSha256 = ComputeFileSha256(diskPath);
        }

        /// <summary>Builds a 256 MB raw unpartitioned disk containing an ext4 superblock magic (0xEF53 at byte 1080) to test non-empty data refusal.</summary>
        /// <param name="diskPath">Destination raw disk image path.</param>
        /// <param name="diskSha256">Receives the full-disk SHA-256 digest before boot.</param>
        internal static void BuildRawFilesystemDisk(string diskPath, out byte[] diskSha256)
        {
            if (File.Exists(diskPath))
            {
                File.Delete(diskPath);
            }
            const ulong totalSectors = 524288UL;
            byte[] ext4Sb = new byte[2048];
            BinaryPrimitives.WriteUInt16LittleEndian(ext4Sb.AsSpan(1080, 2), 0xEF53);
            Encoding.ASCII.GetBytes("RAW_EXT4_FILESYSTEM_CANARY").CopyTo(ext4Sb, 1144);

            using (var fs = new FileStream(diskPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                fs.SetLength((long)(totalSectors * 512UL));
                WriteAt(fs, 0L, ext4Sb);
                fs.Flush(flushToDisk: false);
            }
            diskSha256 = ComputeFileSha256(diskPath);
        }

        /// <summary>Builds a 256 MB GPT disk with a corrupted primary GPT header CRC-32 to test damaged-GPT refusal.</summary>
        /// <param name="diskPath">Destination raw disk image path.</param>
        /// <param name="diskSha256">Receives the full-disk SHA-256 digest before boot.</param>
        internal static void BuildDamagedGptDisk(string diskPath, out byte[] diskSha256)
        {
            if (File.Exists(diskPath))
            {
                File.Delete(diskPath);
            }
            const ulong totalSectors = 524288UL;
            byte[] entries = new byte[16384];
            BasicDataTypeGuid.CopyTo(entries, 0);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(32, 8), 2048UL);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(40, 8), 65535UL);

            byte[] diskGuid = [0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
            uint entCrc = ComputeCrc32(entries);
            byte[] mbr = BuildProtectiveMbr(totalSectors);
            byte[] primaryHdr = BuildGptHeader(1UL, totalSectors - 1UL, 2UL, totalSectors - 34UL, diskGuid, entCrc);
            primaryHdr[16] ^= 0xFF;
            byte[] backupHdr = BuildGptHeader(totalSectors - 1UL, 1UL, totalSectors - 33UL, totalSectors - 34UL, diskGuid, entCrc);
            backupHdr[16] ^= 0xFF;

            using (var fs = new FileStream(diskPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                fs.SetLength((long)(totalSectors * 512UL));
                WriteAt(fs, 0L, mbr);
                WriteAt(fs, 512L, primaryHdr);
                WriteAt(fs, 1024L, entries);
                WriteAt(fs, (long)((totalSectors - 33UL) * 512UL), entries);
                WriteAt(fs, (long)((totalSectors - 1UL) * 512UL), backupHdr);
                fs.Flush(flushToDisk: false);
            }
            diskSha256 = ComputeFileSha256(diskPath);
        }

        /// <summary>Builds a 256 MB disk whose LBA 0..33 are all zero while the final LBA still holds a surviving backup GPT header signature.</summary>
        /// <param name="diskPath">Destination raw disk image path.</param>
        /// <param name="diskSha256">Receives the full-disk SHA-256 digest before boot.</param>
        internal static void BuildBackupOnlyGptDisk(string diskPath, out byte[] diskSha256)
        {
            if (File.Exists(diskPath))
            {
                File.Delete(diskPath);
            }
            const ulong totalSectors = 524288UL;
            byte[] entries = new byte[16384];
            byte[] diskGuid = [0x10, 0x20, 0x30, 0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
            uint entCrc = ComputeCrc32(entries);
            byte[] backupHdr = BuildGptHeader(totalSectors - 1UL, 1UL, totalSectors - 33UL, totalSectors - 34UL, diskGuid, entCrc);

            using (var fs = new FileStream(diskPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                fs.SetLength((long)(totalSectors * 512UL));
                WriteAt(fs, (long)((totalSectors - 33UL) * 512UL), entries);
                WriteAt(fs, (long)((totalSectors - 1UL) * 512UL), backupHdr);
                fs.Flush(flushToDisk: false);
            }
            diskSha256 = ComputeFileSha256(diskPath);
        }

        /// <summary>Builds a 256 MB disk with a valid GPT whose AlternateLBA points to 192 MB (sector 393215), with either non-zero tail metadata (refused as gpt-bad) or zeroed trailing 33 sectors (accepted as grown VM disk).</summary>
        /// <param name="diskPath">Destination 256 MB raw disk image path.</param>
        /// <param name="zeroTrailing33">True to leave the final 33 sectors all zero (grown virtual disk), false to place non-zero RAID metadata at the end.</param>
        /// <param name="diskSha256">Receives the full-disk SHA-256 digest before boot.</param>
        internal static void BuildBadAlternateLbaGptDisk(string diskPath, bool zeroTrailing33, out byte[] diskSha256)
        {
            if (File.Exists(diskPath))
            {
                File.Delete(diskPath);
            }
            const ulong totalSectors = 524288UL;
            const ulong oldTotalSectors = 393216UL;
            byte[] entries = new byte[16384];
            BasicDataTypeGuid.CopyTo(entries, 0);
            entries[16] = 0x51;
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(32, 8), 2048UL);
            BinaryPrimitives.WriteUInt64LittleEndian(entries.AsSpan(40, 8), 65535UL);
            Encoding.Unicode.GetBytes("OldData").CopyTo(entries, 56);

            byte[] diskGuid = [0x33, 0x44, 0x55, 0x66, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
            uint entCrc = ComputeCrc32(entries);
            byte[] mbr = BuildProtectiveMbr(oldTotalSectors);
            byte[] primaryHdr = BuildGptHeader(1UL, oldTotalSectors - 1UL, 2UL, oldTotalSectors - 34UL, diskGuid, entCrc);
            byte[] oldBackupHdr = BuildGptHeader(oldTotalSectors - 1UL, 1UL, oldTotalSectors - 33UL, oldTotalSectors - 34UL, diskGuid, entCrc);

            using (var fs = new FileStream(diskPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                fs.SetLength((long)(totalSectors * 512UL));
                WriteAt(fs, 0L, mbr);
                WriteAt(fs, 512L, primaryHdr);
                WriteAt(fs, 1024L, entries);
                WriteAt(fs, (long)((oldTotalSectors - 33UL) * 512UL), entries);
                WriteAt(fs, (long)((oldTotalSectors - 1UL) * 512UL), oldBackupHdr);
                if (!zeroTrailing33)
                {
                    byte[] raidTail = new byte[512];
                    Encoding.ASCII.GetBytes("MDRAID_TAIL_METADATA_CANARY").CopyTo(raidTail, 0);
                    WriteAt(fs, (long)((totalSectors - 4UL) * 512UL), raidTail);
                }
                fs.Flush(flushToDisk: false);
            }
            diskSha256 = ComputeFileSha256(diskPath);
        }

        /// <summary>Finds the starting LBA and sector count of the first GPT BasaltFS partition on <paramref name="diskPath"/>.</summary>
        /// <param name="diskPath">Raw GPT disk image path.</param>
        /// <param name="firstLba">Receives the BasaltFS partition starting 512-byte LBA.</param>
        /// <param name="sectorCount">Receives the BasaltFS partition length in 512-byte sectors.</param>
        internal static void FindBasaltPartitionBounds(string diskPath, out ulong firstLba, out ulong sectorCount)
        {
            using var fs = new FileStream(diskPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            byte[] entries = new byte[16384];
            ReadAt(fs, 1024L, entries);
            for (int i = 0; i < 128; i++)
            {
                int off = i * 128;
                if (entries.AsSpan(off, 16).SequenceEqual(BasaltFsTypeGuid))
                {
                    ulong f = BinaryPrimitives.ReadUInt64LittleEndian(entries.AsSpan(off + 32, 8));
                    ulong l = BinaryPrimitives.ReadUInt64LittleEndian(entries.AsSpan(off + 40, 8));
                    if (l >= f)
                    {
                        firstLba = f;
                        sectorCount = (l - f) + 1UL;
                        return;
                    }
                }
            }
            throw new InvalidOperationException($"No GPT BasaltFS partition found in '{diskPath}'");
        }

        /// <summary>Computes the streaming SHA-256 digest of a contiguous sector range inside <paramref name="diskPath"/>.</summary>
        /// <param name="diskPath">Raw disk image path.</param>
        /// <param name="firstLba">Starting 512-byte LBA.</param>
        /// <param name="sectorCount">Number of 512-byte sectors to hash.</param>
        /// <returns>32-byte SHA-256 digest.</returns>
        internal static byte[] ComputeRangeSha256(string diskPath, ulong firstLba, ulong sectorCount)
        {
            using var fs = new FileStream(diskPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            fs.Seek((long)(firstLba * 512UL), SeekOrigin.Begin);
            ulong remaining = sectorCount * 512UL;
            byte[] buf = new byte[65536];
            while (remaining > 0UL)
            {
                int want = (int)Math.Min((ulong)buf.Length, remaining);
                int n = fs.Read(buf, 0, want);
                if (n <= 0)
                {
                    throw new EndOfStreamException("Unexpected EOF while hashing sector range");
                }
                sha.AppendData(buf, 0, n);
                remaining -= (ulong)n;
            }
            return sha.GetHashAndReset();
        }

        /// <summary>Replaces both BasaltFS superblock magics inside the GPT BasaltFS partition with the unrecognized pre-release value 0xBA5A174653563032 and returns the resulting partition bounds and SHA-256 digest.</summary>
        /// <param name="diskPath">Installed GPT disk image path.</param>
        /// <param name="firstLba">Receives the BasaltFS partition starting 512-byte LBA.</param>
        /// <param name="sectorCount">Receives the BasaltFS partition length in 512-byte sectors.</param>
        /// <param name="partitionSha256">Receives the SHA-256 digest of the entire BasaltFS partition after mutation.</param>
        internal static void CorruptBasaltSuperblocks(string diskPath, out ulong firstLba, out ulong sectorCount, out byte[] partitionSha256)
        {
            FindBasaltPartitionBounds(diskPath, out firstLba, out sectorCount);
            byte[] magic = new byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(magic, 0xBA5A174653563032UL);
            using (var fs = new FileStream(diskPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                long pBase = (long)(firstLba * 512UL);
                WriteAt(fs, pBase + 0L, magic);
                WriteAt(fs, pBase + 4096L, magic);
                fs.Flush(flushToDisk: false);
            }
            partitionSha256 = ComputeRangeSha256(diskPath, firstLba, sectorCount);
        }

        /// <summary>Creates a test-only 64 MB superfloppy FAT32 disk image containing `TESTCA.DER` for isolated QEMU HTTPS tests.</summary>
        /// <param name="diskPath">Destination raw FAT32 disk image path.</param>
        /// <param name="caCertDer">DER-encoded test Root CA certificate bytes.</param>
        internal static void BuildTestCaDisk(string diskPath, byte[] caCertDer) =>
            BuildFat32FilesDisk(diskPath, [("TESTCA.DER", caCertDer)]);

        /// <summary>Creates a 64 MB superfloppy FAT32 disk image containing the supplied root-level files.</summary>
        /// <param name="diskPath">Destination raw FAT32 disk path.</param>
        /// <param name="files">Ordered root-level 8.3 file names and contents.</param>
        internal static void BuildFat32FilesDisk(string diskPath, (string Name, byte[] Data)[] files)
        {
            if (File.Exists(diskPath))
            {
                File.Delete(diskPath);
            }
            const uint totalSec = 131072u;
            using var fs = new FileStream(diskPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
            fs.SetLength((long)totalSec * 512L);
            FormatFat32PartitionWithFiles(fs, 0UL, totalSec, files);
            fs.Flush(flushToDisk: false);
        }

        /// <summary>Reads the `# version=...` field from a slot's `BOOT.CFG` on the specified FAT32 ESP.</summary>
        /// <param name="diskPath">Target raw GPT disk image path.</param>
        /// <param name="espFirstLba">Starting LBA of the FAT32 ESP partition.</param>
        /// <param name="bootCfgRelPath">Relative path such as `EFI/BASALT/BOOT.CFG`.</param>
        /// <returns>The trimmed version string, or empty if absent.</returns>
        internal static string ReadEspBootCfgVersion(string diskPath, ulong espFirstLba, string bootCfgRelPath)
        {
            using var fs = new FileStream(diskPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            Fat32Context fat = OpenFat32Partition(fs, espFirstLba);
            byte[] bytes = ReadFileBytes(fs, fat, bootCfgRelPath);
            string text = Encoding.ASCII.GetString(bytes);
            foreach (string rawLine in text.Split('\n'))
            {
                string line = rawLine.Trim();
                if (line.StartsWith("# version=", StringComparison.Ordinal))
                {
                    return line.Substring("# version=".Length).Trim();
                }
            }
            return string.Empty;
        }

        /// <summary>Reads the complete bytes of one file from a FAT32 ESP starting at <paramref name="espFirstLba"/>.</summary>
        /// <param name="diskPath">Raw GPT disk or hybrid ISO path.</param>
        /// <param name="espFirstLba">Starting 512-byte LBA of the FAT32 ESP partition.</param>
        /// <param name="relPath">Slash-delimited relative path inside the ESP.</param>
        /// <returns>File payload bytes.</returns>
        internal static byte[] ReadEspFileBytes(string diskPath, ulong espFirstLba, string relPath)
        {
            using var fs = new FileStream(diskPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            Fat32Context fat = OpenFat32Partition(fs, espFirstLba);
            return ReadFileBytes(fs, fat, relPath);
        }

        /// <summary>Locates the starting 512-byte LBA of the embedded FAT32 ESP inside a GPT hybrid ISO or raw ESP disk image.</summary>
        /// <param name="imagePath">Raw GPT disk or hybrid ISO image path.</param>
        /// <param name="espFirstLba">Receives the ESP starting 512-byte LBA on success.</param>
        /// <returns>True when a valid GPT EFI System Partition entry was found.</returns>
        internal static bool TryFindEspStartLba(string imagePath, out ulong espFirstLba)
        {
            espFirstLba = 0UL;
            using var fs = new FileStream(imagePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length < 34L * 512L)
            {
                return false;
            }
            byte[] hdr = new byte[512];
            byte[] entries = new byte[16384];
            ReadAt(fs, 512L, hdr);
            if (BinaryPrimitives.ReadUInt64LittleEndian(hdr.AsSpan(0, 8)) != 0x5452415020494645UL)
            {
                return false;
            }
            ReadAt(fs, 1024L, entries);
            for (int i = 0; i < 128; i++)
            {
                int off = i * 128;
                if (entries.AsSpan(off, 16).SequenceEqual(EspTypeGuid))
                {
                    ulong f = BinaryPrimitives.ReadUInt64LittleEndian(entries.AsSpan(off + 32, 8));
                    ulong l = BinaryPrimitives.ReadUInt64LittleEndian(entries.AsSpan(off + 40, 8));
                    if (f >= 34UL && l > f)
                    {
                        espFirstLba = f;
                        return true;
                    }
                }
            }
            return false;
        }

        /// <summary>Verifies that a shippable Base OS FAT32 ESP contains the exact EFI/BOOT and EFI/BASALT file inventory and matching PE32+ machine types.</summary>
        /// <param name="imagePath">Raw ESP disk or hybrid ISO path.</param>
        /// <param name="espFirstLba">Starting 512-byte LBA of the FAT32 ESP partition.</param>
        /// <param name="isArm64">True for ARM64 (0xAA64 / BOOTAA64.EFI), false for x64 (0x8664 / BOOTX64.EFI).</param>
        /// <param name="label">Diagnostic media label used in error messages.</param>
        internal static void VerifyBaseEspInventoryAndMachines(string imagePath, ulong espFirstLba, bool isArm64, string label)
        {
            string expectedBoot = isArm64 ? "BOOTAA64.EFI" : "BOOTX64.EFI";
            ushort expectedMachine = isArm64 ? (ushort)0xAA64 : (ushort)0x8664;
            string[] expectedBasalt =
            [
                "AHCI.EXE",
                "BOOT.CFG",
                "CONSOLE.EXE",
                "FS.EXE",
                "NET.EXE",
                "NVME.EXE",
                "SUPERVISOR.EXE",
                "XHCI.EXE"
            ];

            using var fs = new FileStream(imagePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            Fat32Context fat = OpenFat32Partition(fs, espFirstLba);

            List<string> bootList = ListFatDirFileNames(fs, fat, "EFI/BOOT");
            if (bootList.Count != 1 || !string.Equals(bootList[0], expectedBoot, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"{label}: EFI/BOOT inventory mismatch (found: {string.Join(", ", bootList)})");
            }

            List<string> basaltList = ListFatDirFileNames(fs, fat, "EFI/BASALT");
            basaltList.Sort(StringComparer.OrdinalIgnoreCase);
            if (basaltList.Count != expectedBasalt.Length)
            {
                throw new InvalidOperationException($"{label}: EFI/BASALT inventory count mismatch (expected {expectedBasalt.Length}, found {basaltList.Count}: {string.Join(", ", basaltList)})");
            }
            for (int i = 0; i < expectedBasalt.Length; i++)
            {
                if (!string.Equals(basaltList[i], expectedBasalt[i], StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException($"{label}: EFI/BASALT inventory mismatch (expected {expectedBasalt[i]}, found {basaltList[i]})");
                }
            }

            VerifyEmbeddedPeMachine(ReadFileBytes(fs, fat, $"EFI/BOOT/{expectedBoot}"), expectedMachine, $"{label}:EFI/BOOT/{expectedBoot}");
            foreach (string name in expectedBasalt)
            {
                if (name.EndsWith(".EXE", StringComparison.OrdinalIgnoreCase))
                {
                    VerifyEmbeddedPeMachine(ReadFileBytes(fs, fat, $"EFI/BASALT/{name}"), expectedMachine, $"{label}:EFI/BASALT/{name}");
                }
            }
        }

        /// <summary>Lists all non-directory filenames inside a FAT32 directory path.</summary>
        /// <param name="fs">Open raw disk stream.</param>
        /// <param name="fat">Parsed FAT32 partition geometry.</param>
        /// <param name="dirRelPath">Slash-delimited relative directory path.</param>
        /// <returns>List of discovered uppercase filenames.</returns>
        private static List<string> ListFatDirFileNames(FileStream fs, Fat32Context fat, string dirRelPath)
        {
            if (!TryFindPath(fs, fat, dirRelPath, out uint dirCl, out _, out _, out _) || dirCl < 2u)
            {
                throw new InvalidOperationException($"Missing FAT32 directory '{dirRelPath}'");
            }
            var names = new List<string>();
            int clBytes = (int)(fat.SecPerClus * 512u);
            byte[] buf = new byte[clBytes];
            char[] lfnChars = new char[130];
            bool lfnActive = false;
            byte lfnChk = 0;
            uint cur = dirCl;
            for (int hops = 0; hops < 64 && cur >= 2u && cur < 0x0FFF_FFF8u; hops++)
            {
                long clPos = (long)((fat.PartStartLba + fat.DataStartSec + ((ulong)(cur - 2u) * fat.SecPerClus)) * 512UL);
                ReadAt(fs, clPos, buf);
                for (int off = 0; off < clBytes; off += 32)
                {
                    byte b0 = buf[off];
                    if (b0 == 0x00)
                    {
                        return names;
                    }
                    if (b0 == 0xE5)
                    {
                        lfnActive = false;
                        continue;
                    }
                    byte attr = buf[off + 11];
                    if (attr == 0x0F)
                    {
                        int seq = b0 & 0x1F;
                        if ((b0 & 0x40) != 0)
                        {
                            Array.Fill(lfnChars, '\0');
                            lfnActive = true;
                            lfnChk = buf[off + 13];
                        }
                        else if (buf[off + 13] != lfnChk)
                        {
                            lfnActive = false;
                        }
                        if (lfnActive && seq >= 1 && seq <= 10)
                        {
                            int[] offs = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
                            int baseIdx = (seq - 1) * 13;
                            for (int i = 0; i < 13; i++)
                            {
                                ushort u = BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(off + offs[i], 2));
                                lfnChars[baseIdx + i] = (u == 0x0000 || u == 0xFFFF) ? '\0' : (char)u;
                            }
                        }
                        continue;
                    }
                    if ((attr & 0x08) != 0 || (attr & 0x10) != 0)
                    {
                        lfnActive = false;
                        continue;
                    }
                    byte[] s11 = new byte[11];
                    Buffer.BlockCopy(buf, off, s11, 0, 11);
                    string resolved;
                    if (lfnActive && ComputeShortChecksum(s11) == lfnChk)
                    {
                        int len = Array.IndexOf(lfnChars, '\0');
                        resolved = new string(lfnChars, 0, len < 0 ? lfnChars.Length : len);
                    }
                    else
                    {
                        string baseP = Encoding.ASCII.GetString(s11, 0, 8).TrimEnd(' ');
                        string extP = Encoding.ASCII.GetString(s11, 8, 3).TrimEnd(' ');
                        resolved = extP.Length > 0 ? $"{baseP}.{extP}" : baseP;
                    }
                    lfnActive = false;
                    names.Add(resolved.ToUpperInvariant());
                }
                cur = ReadFatEntry(fs, fat, cur);
            }
            return names;
        }

        /// <summary>Verifies that <paramref name="peBytes"/> starts with a valid PE32+ header matching <paramref name="expectedMachine"/>.</summary>
        /// <param name="peBytes">Raw PE32+ executable bytes.</param>
        /// <param name="expectedMachine">Expected COFF machine identifier (0x8664 or 0xAA64).</param>
        /// <param name="label">Diagnostic image identifier.</param>
        private static void VerifyEmbeddedPeMachine(byte[] peBytes, ushort expectedMachine, string label)
        {
            if (peBytes.Length < 0x100 || peBytes[0] != (byte)'M' || peBytes[1] != (byte)'Z')
            {
                throw new InvalidOperationException($"{label}: invalid DOS MZ header");
            }
            int peOff = BinaryPrimitives.ReadInt32LittleEndian(peBytes.AsSpan(0x3C, 4));
            if (peOff < 0x40 || peOff + 26 > peBytes.Length ||
                peBytes[peOff] != (byte)'P' || peBytes[peOff + 1] != (byte)'E' || peBytes[peOff + 2] != 0 || peBytes[peOff + 3] != 0)
            {
                throw new InvalidOperationException($"{label}: invalid PE signature");
            }
            ushort machine = BinaryPrimitives.ReadUInt16LittleEndian(peBytes.AsSpan(peOff + 4, 2));
            ushort optMagic = BinaryPrimitives.ReadUInt16LittleEndian(peBytes.AsSpan(peOff + 24, 2));
            if (machine != expectedMachine || optMagic != 0x020B)
            {
                throw new InvalidOperationException($"{label}: PE32+ machine mismatch (expected 0x{expectedMachine:X4}/0x020B, got 0x{machine:X4}/0x{optMagic:X4})");
            }
        }

        /// <summary>Reads and CRC-32-validates `\EFI\BOOT\BASALT.SLOT` from Partition 1 of <paramref name="diskPath"/>.</summary>
        /// <param name="diskPath">Target raw GPT disk image path.</param>
        /// <param name="espFirstLba">Starting LBA of the FAT32 ESP partition.</param>
        /// <param name="state">Receives lifecycle state code (0=Confirmed, 1=TrialPending, 2=TrialBooting, 3=RolledBack, 4=Promoting).</param>
        /// <param name="seq">Receives monotonic transition sequence number.</param>
        /// <param name="attempts">Receives remaining trial attempts.</param>
        /// <param name="pendingStamp">Receives pending OTA timestamp.</param>
        /// <param name="confirmedStamp">Receives confirmed OTA anti-rollback floor timestamp.</param>
        internal static void ReadEspSlotState(
            string diskPath,
            ulong espFirstLba,
            out uint state,
            out ulong seq,
            out uint attempts,
            out ulong pendingStamp,
            out ulong confirmedStamp)
        {
            using var fs = new FileStream(diskPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            Fat32Context fat = OpenFat32Partition(fs, espFirstLba);
            byte[] buf = ReadFileBytes(fs, fat, "EFI/BOOT/BASALT.SLOT");
            if (buf.Length != 512)
            {
                throw new InvalidOperationException($"Unexpected BASALT.SLOT size: {buf.Length}");
            }
            uint storedCrc = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(508, 4));
            uint actualCrc = ComputeCrc32(buf.AsSpan(0, 508));
            ulong magic = BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan(0, 8));
            if (storedCrc != actualCrc || magic != 0x3154_4C53_544C_5342UL)
            {
                throw new InvalidOperationException("Invalid BASALT.SLOT magic or CRC-32");
            }
            state = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(12, 4));
            seq = BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan(16, 8));
            attempts = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(24, 4));
            pendingStamp = BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan(32, 8));
            confirmedStamp = BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan(40, 8));
        }

        /// <summary>Overwrites `\EFI\BOOT\BASALT.SLOT` in place on <paramref name="diskPath"/> with a CRC-32-valid 512-byte state record for fault-injection testing.</summary>
        /// <param name="diskPath">Target raw GPT disk image path.</param>
        /// <param name="espFirstLba">Starting LBA of the FAT32 ESP partition.</param>
        /// <param name="state">Lifecycle state code to write.</param>
        /// <param name="seq">Monotonic sequence number to write.</param>
        /// <param name="attempts">Remaining trial attempts to write.</param>
        /// <param name="pendingStamp">Pending OTA timestamp to write.</param>
        /// <param name="confirmedStamp">Confirmed OTA anti-rollback floor timestamp to write.</param>
        internal static void WriteEspSlotState(
            string diskPath,
            ulong espFirstLba,
            uint state,
            ulong seq,
            uint attempts,
            ulong pendingStamp,
            ulong confirmedStamp)
        {
            using var fs = new FileStream(diskPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            Fat32Context fat = OpenFat32Partition(fs, espFirstLba);
            if (!TryFindPath(fs, fat, "EFI/BOOT/BASALT.SLOT", out uint firstCl, out uint sz, out _, out _) || firstCl < 2u || sz != 512u)
            {
                throw new InvalidOperationException("Cannot locate valid 512-byte EFI/BOOT/BASALT.SLOT on ESP");
            }
            byte[] buf = new byte[512];
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(0, 8), 0x3154_4C53_544C_5342UL);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(8, 4), 1u);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(12, 4), state);
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(16, 8), seq);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(24, 4), attempts);
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(32, 8), pendingStamp);
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(40, 8), confirmedStamp);
            uint crc = ComputeCrc32(buf.AsSpan(0, 508));
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(508, 4), crc);
            long bytePos = (long)((fat.PartStartLba + fat.DataStartSec + ((ulong)(firstCl - 2u) * fat.SecPerClus)) * 512UL);
            WriteAt(fs, bytePos, buf);
            fs.Flush(flushToDisk: false);
        }

        /// <summary>Deletes \EFI\BASALT\SUPERVISOR.EXE from Partition 1 of <paramref name="diskPath"/> while preserving \EFI\BASALT.PREV\ to exercise A/B Slot B fallback.</summary>
        /// <param name="diskPath">Installed 256 MB target disk image path.</param>
        internal static void DeleteSlotASupervisorOnEsp(string diskPath)
        {
            DeleteEspFile(diskPath, TargetEspFirstLba, "EFI/BASALT/SUPERVISOR.EXE");
        }

        /// <summary>Marks the FAT32 directory entry (and preceding LFN slots) for <paramref name="relPath"/> as deleted.</summary>
        /// <param name="diskPath">Target raw GPT disk image path.</param>
        /// <param name="espFirstLba">Starting LBA of the FAT32 ESP partition.</param>
        /// <param name="relPath">Slash-delimited uppercase path relative to the ESP root.</param>
        internal static void DeleteEspFile(string diskPath, ulong espFirstLba, string relPath)
        {
            using var fs = new FileStream(diskPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            Fat32Context fat = OpenFat32Partition(fs, espFirstLba);
            if (!TryFindPath(fs, fat, relPath, out _, out _, out long entryBytePos, out int lfnSlotsBefore))
            {
                throw new InvalidOperationException($"Cannot locate {relPath} on ESP to delete");
            }
            for (int k = lfnSlotsBefore; k >= 0; k--)
            {
                long pos = entryBytePos - (k * 32L);
                fs.Seek(pos, SeekOrigin.Begin);
                fs.WriteByte(0xE5);
            }
            fs.Flush(flushToDisk: false);
        }

        /// <summary>Flips one bit in the body of <paramref name="relPath"/> on the target FAT32 ESP to verify pre-execution tamper rejection.</summary>
        /// <param name="diskPath">Target raw GPT disk image path.</param>
        /// <param name="espFirstLba">Starting LBA of the FAT32 ESP partition.</param>
        /// <param name="relPath">Slash-delimited uppercase path relative to the ESP root.</param>
        internal static void TamperEspFileByte(string diskPath, ulong espFirstLba, string relPath)
        {
            using var fs = new FileStream(diskPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            Fat32Context fat = OpenFat32Partition(fs, espFirstLba);
            if (!TryFindPath(fs, fat, relPath, out uint firstCl, out uint fileSize, out _, out _))
            {
                throw new InvalidOperationException($"Cannot locate {relPath} on ESP to tamper");
            }
            if (fileSize < 512u)
            {
                throw new InvalidOperationException($"File {relPath} too small ({fileSize} bytes) for tamper test");
            }
            long bytePos = (long)((fat.PartStartLba + fat.DataStartSec + ((ulong)(firstCl - 2u) * fat.SecPerClus)) * 512UL) + 256L;
            fs.Seek(bytePos, SeekOrigin.Begin);
            int orig = fs.ReadByte();
            fs.Seek(bytePos, SeekOrigin.Begin);
            fs.WriteByte((byte)(orig ^ 0x01));
            fs.Flush(flushToDisk: false);
        }

        /// <summary>Copies <paramref name="baseEspPath"/>, overwrites \EFI\BASALT\BOOT.CFG with <paramref name="bootCfgText"/>, and computes the resulting ESP SHA-256 digest.</summary>
        /// <param name="baseEspPath">Source Base OS ESP disk image path.</param>
        /// <param name="dstEspPath">Destination ESP disk image path.</param>
        /// <param name="bootCfgText">ASCII boot configuration text (up to one FAT32 cluster).</param>
        /// <param name="espSha256">Receives the full-file SHA-256 digest of the generated ESP disk image.</param>
        internal static void BuildCustomBootCfgEsp(string baseEspPath, string dstEspPath, string bootCfgText, out byte[] espSha256)
        {
            byte[] cfgBytes = Encoding.ASCII.GetBytes(bootCfgText);
            if (cfgBytes.Length == 0)
            {
                throw new InvalidOperationException("Custom BOOT.CFG text must be non-empty ASCII");
            }
            File.Copy(baseEspPath, dstEspPath, overwrite: true);
            using (var fs = new FileStream(dstEspPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                Fat32Context fat = OpenFat32Partition(fs, 2048UL);
                int clusterBytes = (int)(fat.SecPerClus * 512u);
                if (cfgBytes.Length > clusterBytes)
                {
                    throw new InvalidOperationException($"Custom BOOT.CFG text ({cfgBytes.Length} bytes) exceeds FAT32 cluster size ({clusterBytes} bytes)");
                }
                if (!TryFindPath(fs, fat, "EFI/BASALT/BOOT.CFG", out uint firstCl, out _, out long entryBytePos, out _) || firstCl < 2u)
                {
                    throw new InvalidOperationException("Failed to locate EFI/BASALT/BOOT.CFG inside Base OS ESP");
                }
                byte[] padded = new byte[clusterBytes];
                Buffer.BlockCopy(cfgBytes, 0, padded, 0, cfgBytes.Length);
                long dataPos = (long)((fat.PartStartLba + fat.DataStartSec + ((ulong)(firstCl - 2u) * fat.SecPerClus)) * 512UL);
                WriteAt(fs, dataPos, padded);
                byte[] szBuf = new byte[4];
                BinaryPrimitives.WriteUInt32LittleEndian(szBuf, (uint)cfgBytes.Length);
                WriteAt(fs, entryBytePos + 28L, szBuf);
                fs.Flush(flushToDisk: false);
            }
            espSha256 = ComputeFileSha256(dstEspPath);
        }

        /// <summary>Builds a tampered ESP copy that alters one Base SIP and appends its replacement SHA-256 line after `# sig_rsa2048=` in `BOOT.CFG` to test trailing-line bypass rejection.</summary>
        /// <param name="baseEspPath">Source Base OS ESP disk image path.</param>
        /// <param name="dstEspPath">Destination ESP disk image path.</param>
        /// <param name="sipName">Canonical Base SIP filename such as `CONSOLE.EXE`.</param>
        internal static void BuildAppendedSipHashBypassEsp(string baseEspPath, string dstEspPath, string sipName)
        {
            string tempEsp = dstEspPath + ".stage.tmp";
            File.Copy(baseEspPath, tempEsp, overwrite: true);
            try
            {
                string relSip = $"EFI/BASALT/{sipName}";
                TamperEspFileByte(tempEsp, 2048UL, relSip);
                string origCfg;
                string tamperedHex;
                using (var fs = new FileStream(tempEsp, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    Fat32Context fat = OpenFat32Partition(fs, 2048UL);
                    byte[] sipBytes = ReadFileBytes(fs, fat, relSip);
                    tamperedHex = Convert.ToHexString(SHA256.HashData(sipBytes)).ToLowerInvariant();
                    origCfg = Encoding.ASCII.GetString(ReadFileBytes(fs, fat, "EFI/BASALT/BOOT.CFG"));
                }
                string appendedCfg = origCfg.EndsWith('\n')
                    ? $"{origCfg}# sip.{sipName}={tamperedHex}\n"
                    : $"{origCfg}\n# sip.{sipName}={tamperedHex}\n";
                BuildCustomBootCfgEsp(tempEsp, dstEspPath, appendedCfg, out _);
            }
            finally
            {
                if (File.Exists(tempEsp))
                {
                    File.Delete(tempEsp);
                }
            }
        }

        /// <summary>Builds an ESP copy whose `BOOT.CFG` strips the signed manifest marker and adds one extra non-Base EXE inside `\EFI\BASALT` to test strict release enforcement without Secure Boot.</summary>
        /// <param name="baseEspPath">Source release-signed Base OS ESP disk image path.</param>
        /// <param name="dstEspPath">Destination ESP disk image path.</param>
        internal static void BuildStrippedMarkerExtraExeEsp(string baseEspPath, string dstEspPath)
        {
            BuildCustomBootCfgEsp(baseEspPath, dstEspPath, "root=SUPERVISOR profile=default auto_halt=0\n", out _);
            using var fs = new FileStream(dstEspPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            Fat32Context fat = OpenFat32Partition(fs, 2048UL);
            if (!TryFindPath(fs, fat, "EFI/BASALT", out uint dirCl, out _, out _, out _) || dirCl < 2u)
            {
                throw new InvalidOperationException("Failed to locate EFI/BASALT directory on ESP");
            }
            if (!TryFindPath(fs, fat, "EFI/BASALT/NET.EXE", out uint netCl, out uint netSize, out _, out _) || netCl < 2u)
            {
                throw new InvalidOperationException("Failed to locate EFI/BASALT/NET.EXE on ESP");
            }
            int clBytes = (int)(fat.SecPerClus * 512u);
            byte[] buf = new byte[clBytes];
            uint cur = dirCl;
            for (int hops = 0; hops < 64 && cur >= 2u && cur < 0x0FFF_FFF8u; hops++)
            {
                long clPos = (long)((fat.PartStartLba + fat.DataStartSec + ((ulong)(cur - 2u) * fat.SecPerClus)) * 512UL);
                ReadAt(fs, clPos, buf);
                for (int off = 0; off < clBytes; off += 32)
                {
                    if (buf[off] == 0x00 || buf[off] == 0xE5)
                    {
                        byte[] entry = BuildShortEntry(Encoding.ASCII.GetBytes("EXTRA   EXE"), 0x20, netCl, netSize);
                        WriteAt(fs, clPos + off, entry);
                        fs.Flush(flushToDisk: false);
                        return;
                    }
                }
                cur = ReadFatEntry(fs, fat, cur);
            }
            throw new InvalidOperationException("No free directory slot in EFI/BASALT to insert EXTRA.EXE");
        }

        /// <summary>Creates a deterministic PRNG-filled raw canary disk image of <paramref name="sizeMB"/> MB and returns its SHA-256 digest.</summary>
        /// <param name="diskPath">Destination raw disk path.</param>
        /// <param name="sizeMB">Disk size in MB.</param>
        /// <param name="diskSha256">Receives the full-file SHA-256 digest of the canary disk.</param>
        internal static void BuildCanaryRawDisk(string diskPath, int sizeMB, out byte[] diskSha256)
        {
            if (File.Exists(diskPath))
            {
                File.Delete(diskPath);
            }
            byte[] chunk = new byte[1024 * 1024];
            ulong rng = 0x48574348_45434B31UL;
            using (var fs = new FileStream(diskPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                for (int m = 0; m < sizeMB; m++)
                {
                    for (int i = 0; i < chunk.Length; i += 8)
                    {
                        rng ^= rng << 13;
                        rng ^= rng >> 7;
                        rng ^= rng << 17;
                        BinaryPrimitives.WriteUInt64LittleEndian(chunk.AsSpan(i, 8), rng);
                    }
                    fs.Write(chunk, 0, chunk.Length);
                }
                fs.Flush(flushToDisk: false);
            }
            diskSha256 = ComputeFileSha256(diskPath);
        }

        /// <summary>Computes the streaming SHA-256 digest of a file on disk.</summary>
        /// <param name="filePath">Path to file.</param>
        /// <returns>32-byte SHA-256 digest.</returns>
        internal static byte[] ComputeFileSha256(string filePath)
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return SHA256.HashData(fs);
        }

        /// <summary>Holds parsed BPB geometry for reading or mutating a FAT32 partition inside a raw disk image.</summary>
        private readonly struct Fat32Context
        {
            /// <summary>Starting LBA of the FAT32 partition.</summary>
            internal readonly ulong PartStartLba;

            /// <summary>Sectors per cluster.</summary>
            internal readonly uint SecPerClus;

            /// <summary>Reserved sector count before FAT1.</summary>
            internal readonly uint RsvdSecCnt;

            /// <summary>Number of FAT copies.</summary>
            internal readonly uint NumFats;

            /// <summary>Sectors per FAT copy.</summary>
            internal readonly uint FatSz32;

            /// <summary>Root directory starting cluster.</summary>
            internal readonly uint RootClus;

            /// <summary>Starting sector offset of cluster 2 relative to <see cref="PartStartLba"/>.</summary>
            internal readonly ulong DataStartSec;

            /// <summary>Initializes parsed FAT32 geometry.</summary>
            /// <param name="partStartLba">Partition starting LBA.</param>
            /// <param name="secPerClus">Sectors per cluster.</param>
            /// <param name="rsvdSecCnt">Reserved sector count.</param>
            /// <param name="numFats">Number of FAT tables.</param>
            /// <param name="fatSz32">Sectors per FAT table.</param>
            /// <param name="rootClus">Root cluster index.</param>
            internal Fat32Context(ulong partStartLba, uint secPerClus, uint rsvdSecCnt, uint numFats, uint fatSz32, uint rootClus)
            {
                PartStartLba = partStartLba;
                SecPerClus = secPerClus;
                RsvdSecCnt = rsvdSecCnt;
                NumFats = numFats;
                FatSz32 = fatSz32;
                RootClus = rootClus;
                DataStartSec = rsvdSecCnt + ((ulong)numFats * fatSz32);
            }
        }

        /// <summary>Parses a FAT32 BPB at <paramref name="partStartLba"/> inside <paramref name="fs"/>.</summary>
        /// <param name="fs">Open raw disk stream.</param>
        /// <param name="partStartLba">Starting LBA of the FAT32 partition.</param>
        /// <returns>Parsed <see cref="Fat32Context"/>.</returns>
        private static Fat32Context OpenFat32Partition(FileStream fs, ulong partStartLba)
        {
            byte[] bpb = new byte[512];
            ReadAt(fs, (long)(partStartLba * 512UL), bpb);
            uint secPerClus = bpb[13];
            uint rsvdSec = BinaryPrimitives.ReadUInt16LittleEndian(bpb.AsSpan(14, 2));
            uint numFats = bpb[16];
            uint fatSz32 = BinaryPrimitives.ReadUInt32LittleEndian(bpb.AsSpan(36, 4));
            uint rootClus = BinaryPrimitives.ReadUInt32LittleEndian(bpb.AsSpan(44, 4));
            return new Fat32Context(partStartLba, secPerClus, rsvdSec, numFats, fatSz32, rootClus);
        }

        /// <summary>Formats a fresh FAT32 partition with 1 sector per cluster and writes the specified nested relative paths.</summary>
        /// <param name="fs">Open raw disk stream.</param>
        /// <param name="partStartLba">Starting LBA of the FAT32 partition.</param>
        /// <param name="totalSectors">Total 512-byte sectors in the partition.</param>
        /// <param name="files">List of slash-delimited relative paths and payloads.</param>
        private static void FormatFat32PartitionWithFiles(
            FileStream fs,
            ulong partStartLba,
            uint totalSectors,
            IReadOnlyList<(string RelPath, byte[] Content)> files)
        {
            const uint secPerClus = 1u;
            const uint rsvdSec = 32u;
            const uint numFats = 2u;
            uint denom = (128u * secPerClus) + numFats;
            uint numer = (totalSectors - rsvdSec) + (2u * secPerClus);
            uint fatSz = (numer + denom - 1u) / denom;
            uint dataStart = rsvdSec + (numFats * fatSz);
            uint clusterCount = (totalSectors - dataStart) / secPerClus;
            if (clusterCount < 65525u)
            {
                throw new InvalidOperationException($"FAT32 partition requires >= 65525 clusters, got {clusterCount}");
            }

            uint[] fat = new uint[clusterCount + 2u];
            fat[0] = 0x0FFF_FFF8u;
            fat[1] = 0x0FFF_FFFFu;
            var clusters = new Dictionary<uint, byte[]>();
            uint nextCl = 2u;

            uint AllocDirCluster()
            {
                uint cl = nextCl++;
                fat[cl] = 0x0FFF_FFFFu;
                clusters[cl] = new byte[512];
                return cl;
            }

            uint AllocFileChain(byte[] data)
            {
                if (data.Length == 0)
                {
                    return 0u;
                }
                uint cnt = (uint)((data.Length + 511) / 512);
                uint first = nextCl;
                for (uint i = 0; i < cnt; i++)
                {
                    uint c = first + i;
                    fat[c] = i + 1u < cnt ? (c + 1u) : 0x0FFF_FFFFu;
                    byte[] sec = new byte[512];
                    int off = (int)(i * 512u);
                    Buffer.BlockCopy(data, off, sec, 0, Math.Min(512, data.Length - off));
                    clusters[c] = sec;
                }
                nextCl += cnt;
                return first;
            }

            uint rootCl = AllocDirCluster();
            var dirClusters = new Dictionary<string, uint>(StringComparer.OrdinalIgnoreCase) { [""] = rootCl };
            var dirStreams = new Dictionary<uint, List<byte>> { [rootCl] = new List<byte>() };

            byte[] volLabel = new byte[32];
            Encoding.ASCII.GetBytes("WINDOWS ESP").CopyTo(volLabel, 0);
            volLabel[11] = 0x08;
            dirStreams[rootCl].AddRange(volLabel);

            uint EnsureDir(string dirPath)
            {
                string normalized = string.Join('/', dirPath.Split('/', StringSplitOptions.RemoveEmptyEntries));
                if (dirClusters.TryGetValue(normalized, out uint existing))
                {
                    return existing;
                }
                int slash = normalized.LastIndexOf('/');
                string parentPath = slash >= 0 ? normalized.Substring(0, slash) : string.Empty;
                string leaf = slash >= 0 ? normalized.Substring(slash + 1) : normalized;
                uint parentCl = EnsureDir(parentPath);
                uint newCl = AllocDirCluster();
                dirClusters[normalized] = newCl;
                var stream = new List<byte>();
                stream.AddRange(BuildShortEntry(Encoding.ASCII.GetBytes(".          "), 0x10, newCl, 0u));
                stream.AddRange(BuildShortEntry(Encoding.ASCII.GetBytes("..         "), 0x10, parentCl == rootCl ? 0u : parentCl, 0u));
                dirStreams[newCl] = stream;
                AppendNameEntry(dirStreams[parentCl], leaf, 0x10, newCl, 0u);
                return newCl;
            }

            foreach ((string relPath, byte[] content) in files)
            {
                int slash = relPath.LastIndexOf('/');
                string dirPath = slash >= 0 ? relPath.Substring(0, slash) : string.Empty;
                string fileName = slash >= 0 ? relPath.Substring(slash + 1) : relPath;
                uint parentCl = EnsureDir(dirPath);
                uint firstCl = AllocFileChain(content);
                AppendNameEntry(dirStreams[parentCl], fileName, 0x20, firstCl, (uint)content.Length);
            }

            foreach (KeyValuePair<uint, List<byte>> kv in dirStreams)
            {
                byte[] bytes = kv.Value.ToArray();
                int chunks = Math.Max(1, (bytes.Length + 511) / 512);
                uint cur = kv.Key;
                for (int i = 0; i < chunks; i++)
                {
                    byte[] sec = new byte[512];
                    int off = i * 512;
                    int len = Math.Min(512, Math.Max(0, bytes.Length - off));
                    if (len > 0)
                    {
                        Buffer.BlockCopy(bytes, off, sec, 0, len);
                    }
                    clusters[cur] = sec;
                    if (i + 1 < chunks)
                    {
                        uint nxt = nextCl++;
                        fat[cur] = nxt;
                        fat[nxt] = 0x0FFF_FFFFu;
                        cur = nxt;
                    }
                }
            }

            byte[] bpb = new byte[512];
            bpb[0] = 0xEB;
            bpb[1] = 0x58;
            bpb[2] = 0x90;
            Encoding.ASCII.GetBytes("MSDOS5.0").CopyTo(bpb, 3);
            BinaryPrimitives.WriteUInt16LittleEndian(bpb.AsSpan(11, 2), 512);
            bpb[13] = (byte)secPerClus;
            BinaryPrimitives.WriteUInt16LittleEndian(bpb.AsSpan(14, 2), (ushort)rsvdSec);
            bpb[16] = (byte)numFats;
            bpb[21] = 0xF8;
            BinaryPrimitives.WriteUInt16LittleEndian(bpb.AsSpan(24, 2), 32);
            BinaryPrimitives.WriteUInt16LittleEndian(bpb.AsSpan(26, 2), 64);
            BinaryPrimitives.WriteUInt32LittleEndian(bpb.AsSpan(28, 4), (uint)partStartLba);
            BinaryPrimitives.WriteUInt32LittleEndian(bpb.AsSpan(32, 4), totalSectors);
            BinaryPrimitives.WriteUInt32LittleEndian(bpb.AsSpan(36, 4), fatSz);
            BinaryPrimitives.WriteUInt32LittleEndian(bpb.AsSpan(44, 4), 2u);
            BinaryPrimitives.WriteUInt16LittleEndian(bpb.AsSpan(48, 2), 1);
            BinaryPrimitives.WriteUInt16LittleEndian(bpb.AsSpan(50, 2), 6);
            bpb[64] = 0x80;
            bpb[66] = 0x29;
            BinaryPrimitives.WriteUInt32LittleEndian(bpb.AsSpan(67, 4), 0x12345678u);
            Encoding.ASCII.GetBytes("WINDOWS ESP").CopyTo(bpb, 71);
            Encoding.ASCII.GetBytes("FAT32   ").CopyTo(bpb, 82);
            bpb[510] = 0x55;
            bpb[511] = 0xAA;

            byte[] fsInfo = new byte[512];
            BinaryPrimitives.WriteUInt32LittleEndian(fsInfo.AsSpan(0, 4), 0x4161_5252u);
            BinaryPrimitives.WriteUInt32LittleEndian(fsInfo.AsSpan(484, 4), 0x6141_7272u);
            BinaryPrimitives.WriteUInt32LittleEndian(fsInfo.AsSpan(488, 4), clusterCount - (nextCl - 2u));
            BinaryPrimitives.WriteUInt32LittleEndian(fsInfo.AsSpan(492, 4), nextCl);
            BinaryPrimitives.WriteUInt32LittleEndian(fsInfo.AsSpan(508, 4), 0xAA55_0000u);

            byte[] fatBytes = new byte[fatSz * 512u];
            for (int i = 0; i < fat.Length; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(fatBytes.AsSpan(i * 4, 4), fat[i] & 0x0FFF_FFFFu);
            }

            long pBase = (long)(partStartLba * 512UL);
            WriteAt(fs, pBase + (0L * 512L), bpb);
            WriteAt(fs, pBase + (1L * 512L), fsInfo);
            WriteAt(fs, pBase + (6L * 512L), bpb);
            WriteAt(fs, pBase + (7L * 512L), fsInfo);
            WriteAt(fs, pBase + ((long)rsvdSec * 512L), fatBytes);
            WriteAt(fs, pBase + ((long)(rsvdSec + fatSz) * 512L), fatBytes);

            long dataBase = pBase + ((long)dataStart * 512L);
            foreach (KeyValuePair<uint, byte[]> kv in clusters)
            {
                WriteAt(fs, dataBase + ((long)(kv.Key - 2u) * 512L), kv.Value);
            }
        }

        /// <summary>Walks a slash-delimited FAT32 path and returns its starting cluster, size, and on-disk 8.3 entry byte offset.</summary>
        /// <param name="fs">Open raw disk stream.</param>
        /// <param name="fat">Parsed FAT32 partition geometry.</param>
        /// <param name="relPath">Slash-delimited relative path.</param>
        /// <param name="firstCluster">Receives starting data cluster.</param>
        /// <param name="fileSize">Receives byte length.</param>
        /// <param name="entryBytePos">Receives absolute byte offset of the 8.3 directory entry inside <paramref name="fs"/>.</param>
        /// <param name="lfnSlotsBefore">Receives number of contiguous VFAT LFN entries immediately preceding the 8.3 entry.</param>
        /// <returns>True when the path was found.</returns>
        private static bool TryFindPath(
            FileStream fs,
            Fat32Context fat,
            string relPath,
            out uint firstCluster,
            out uint fileSize,
            out long entryBytePos,
            out int lfnSlotsBefore)
        {
            firstCluster = 0u;
            fileSize = 0u;
            entryBytePos = 0L;
            lfnSlotsBefore = 0;

            string[] parts = relPath.Split('/', StringSplitOptions.RemoveEmptyEntries);
            uint curDir = fat.RootClus;
            for (int p = 0; p < parts.Length; p++)
            {
                if (!TryFindInDir(fs, fat, curDir, parts[p], out uint childCl, out uint childSz, out bool isDir, out long entPos, out int lfnCnt))
                {
                    return false;
                }
                if (p + 1 < parts.Length)
                {
                    if (!isDir || childCl < 2u)
                    {
                        return false;
                    }
                    curDir = childCl;
                }
                else
                {
                    firstCluster = childCl;
                    fileSize = childSz;
                    entryBytePos = entPos;
                    lfnSlotsBefore = lfnCnt;
                    return true;
                }
            }
            return false;
        }

        /// <summary>Finds one child entry by case-insensitive LFN or 8.3 name inside <paramref name="dirCluster"/>.</summary>
        /// <param name="fs">Open raw disk stream.</param>
        /// <param name="fat">Parsed FAT32 partition geometry.</param>
        /// <param name="dirCluster">Starting cluster of the directory.</param>
        /// <param name="target">Target entry name.</param>
        /// <param name="firstCl">Receives entry starting cluster.</param>
        /// <param name="fileSize">Receives entry file size.</param>
        /// <param name="isDir">Receives true when the entry is a directory.</param>
        /// <param name="entryBytePos">Receives absolute disk byte offset of the 8.3 entry.</param>
        /// <param name="lfnSlotsBefore">Receives count of preceding LFN slots.</param>
        /// <returns>True when found.</returns>
        private static bool TryFindInDir(
            FileStream fs,
            Fat32Context fat,
            uint dirCluster,
            string target,
            out uint firstCl,
            out uint fileSize,
            out bool isDir,
            out long entryBytePos,
            out int lfnSlotsBefore)
        {
            firstCl = 0u;
            fileSize = 0u;
            isDir = false;
            entryBytePos = 0L;
            lfnSlotsBefore = 0;

            int clBytes = (int)(fat.SecPerClus * 512u);
            byte[] buf = new byte[clBytes];
            char[] lfnChars = new char[130];
            bool lfnActive = false;
            byte lfnChk = 0;
            int lfnCount = 0;

            uint cur = dirCluster;
            for (int hops = 0; hops < 64 && cur >= 2u && cur < 0x0FFF_FFF8u; hops++)
            {
                long clPos = (long)((fat.PartStartLba + fat.DataStartSec + ((ulong)(cur - 2u) * fat.SecPerClus)) * 512UL);
                ReadAt(fs, clPos, buf);
                for (int off = 0; off < clBytes; off += 32)
                {
                    byte b0 = buf[off];
                    if (b0 == 0x00)
                    {
                        return false;
                    }
                    if (b0 == 0xE5)
                    {
                        lfnActive = false;
                        lfnCount = 0;
                        continue;
                    }
                    byte attr = buf[off + 11];
                    if (attr == 0x0F)
                    {
                        int seq = b0 & 0x1F;
                        if ((b0 & 0x40) != 0)
                        {
                            Array.Fill(lfnChars, '\0');
                            lfnActive = true;
                            lfnChk = buf[off + 13];
                            lfnCount = 1;
                        }
                        else if (buf[off + 13] == lfnChk)
                        {
                            lfnCount++;
                        }
                        else
                        {
                            lfnActive = false;
                            lfnCount = 0;
                        }
                        if (lfnActive && seq >= 1 && seq <= 10)
                        {
                            int[] offs = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
                            int baseIdx = (seq - 1) * 13;
                            for (int i = 0; i < 13; i++)
                            {
                                ushort u = BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(off + offs[i], 2));
                                lfnChars[baseIdx + i] = (u == 0x0000 || u == 0xFFFF) ? '\0' : (char)u;
                            }
                        }
                        continue;
                    }
                    if ((attr & 0x08) != 0)
                    {
                        lfnActive = false;
                        lfnCount = 0;
                        continue;
                    }

                    byte[] s11 = new byte[11];
                    Buffer.BlockCopy(buf, off, s11, 0, 11);
                    bool matched = false;
                    if (lfnActive && ComputeShortChecksum(s11) == lfnChk)
                    {
                        int len = Array.IndexOf(lfnChars, '\0');
                        string lfnName = new string(lfnChars, 0, len < 0 ? lfnChars.Length : len);
                        if (string.Equals(lfnName, target, StringComparison.OrdinalIgnoreCase))
                        {
                            matched = true;
                        }
                    }
                    if (!matched)
                    {
                        string baseP = Encoding.ASCII.GetString(s11, 0, 8).TrimEnd(' ');
                        string extP = Encoding.ASCII.GetString(s11, 8, 3).TrimEnd(' ');
                        string shortName = extP.Length > 0 ? $"{baseP}.{extP}" : baseP;
                        if (string.Equals(shortName, target, StringComparison.OrdinalIgnoreCase))
                        {
                            matched = true;
                        }
                    }
                    int curLfnCount = lfnActive ? lfnCount : 0;
                    lfnActive = false;
                    lfnCount = 0;
                    if (matched)
                    {
                        uint hi = BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(off + 20, 2));
                        uint lo = BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(off + 26, 2));
                        firstCl = (hi << 16) | lo;
                        fileSize = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(off + 28, 4));
                        isDir = (attr & 0x10) != 0;
                        entryBytePos = clPos + off;
                        lfnSlotsBefore = curLfnCount;
                        return true;
                    }
                }
                cur = ReadFatEntry(fs, fat, cur);
            }
            return false;
        }

        /// <summary>Reads the complete byte contents of a FAT32 file at <paramref name="relPath"/>.</summary>
        /// <param name="fs">Open raw disk stream.</param>
        /// <param name="fat">Parsed FAT32 partition geometry.</param>
        /// <param name="relPath">Slash-delimited relative path.</param>
        /// <returns>File payload bytes.</returns>
        private static byte[] ReadFileBytes(FileStream fs, Fat32Context fat, string relPath)
        {
            if (!TryFindPath(fs, fat, relPath, out uint firstCl, out uint fileSize, out _, out _))
            {
                throw new InvalidOperationException($"Missing FAT32 file '{relPath}'");
            }
            byte[] data = new byte[fileSize];
            int clBytes = (int)(fat.SecPerClus * 512u);
            byte[] buf = new byte[clBytes];
            int rem = (int)fileSize;
            int dstOff = 0;
            uint cur = firstCl;
            while (rem > 0)
            {
                long clPos = (long)((fat.PartStartLba + fat.DataStartSec + ((ulong)(cur - 2u) * fat.SecPerClus)) * 512UL);
                ReadAt(fs, clPos, buf);
                int copy = Math.Min(rem, clBytes);
                Buffer.BlockCopy(buf, 0, data, dstOff, copy);
                rem -= copy;
                dstOff += copy;
                if (rem > 0)
                {
                    cur = ReadFatEntry(fs, fat, cur);
                }
            }
            return data;
        }

        /// <summary>Advances <paramref name="steps"/> links along a FAT32 cluster chain.</summary>
        /// <param name="fs">Open raw disk stream.</param>
        /// <param name="fat">Parsed FAT32 partition geometry.</param>
        /// <param name="startCl">Starting cluster.</param>
        /// <param name="steps">Cluster hops to advance.</param>
        /// <returns>Cluster index after advancing.</returns>
        private static uint AdvanceCluster(FileStream fs, Fat32Context fat, uint startCl, uint steps)
        {
            uint cur = startCl;
            for (uint i = 0; i < steps; i++)
            {
                cur = ReadFatEntry(fs, fat, cur);
            }
            return cur;
        }

        /// <summary>Reads one 28-bit FAT32 cluster entry from FAT1.</summary>
        /// <param name="fs">Open raw disk stream.</param>
        /// <param name="fat">Parsed FAT32 partition geometry.</param>
        /// <param name="cluster">Cluster index.</param>
        /// <returns>28-bit next-cluster value.</returns>
        private static uint ReadFatEntry(FileStream fs, Fat32Context fat, uint cluster)
        {
            byte[] word = new byte[4];
            long pos = (long)((fat.PartStartLba + fat.RsvdSecCnt) * 512UL) + ((long)cluster * 4L);
            ReadAt(fs, pos, word);
            return BinaryPrimitives.ReadUInt32LittleEndian(word) & 0x0FFF_FFFFu;
        }

        /// <summary>Appends a VFAT LFN + 8.3 entry (or pure 8.3 entry) to a directory byte stream.</summary>
        /// <param name="dir">Destination directory stream.</param>
        /// <param name="name">Entry name.</param>
        /// <param name="attr">FAT attribute byte.</param>
        /// <param name="firstCl">Starting cluster.</param>
        /// <param name="size">File size in bytes.</param>
        private static void AppendNameEntry(List<byte> dir, string name, byte attr, uint firstCl, uint size)
        {
            string upper = name.ToUpperInvariant();
            int dot = upper.IndexOf('.');
            string bPart = dot >= 0 ? upper.Substring(0, dot) : upper;
            string ePart = dot >= 0 ? upper.Substring(dot + 1) : string.Empty;
            bool pure83 = bPart.Length >= 1 && bPart.Length <= 8 && ePart.Length <= 3 && !ePart.Contains('.');
            byte[] short11 = new byte[11];
            Array.Fill(short11, (byte)' ');
            if (pure83)
            {
                Encoding.ASCII.GetBytes(bPart).CopyTo(short11, 0);
                Encoding.ASCII.GetBytes(ePart).CopyTo(short11, 8);
            }
            else
            {
                string stem = (bPart.Length > 6 ? bPart.Substring(0, 6) : bPart) + "~1";
                Encoding.ASCII.GetBytes(stem).CopyTo(short11, 0);
                Encoding.ASCII.GetBytes(ePart.Length > 3 ? ePart.Substring(0, 3) : ePart).CopyTo(short11, 8);
                byte chk = ComputeShortChecksum(short11);
                int lfnCnt = (name.Length + 12) / 13;
                int[] offs = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
                for (int seq = lfnCnt; seq >= 1; seq--)
                {
                    byte[] lfn = new byte[32];
                    lfn[0] = (byte)(seq == lfnCnt ? (seq | 0x40) : seq);
                    lfn[11] = 0x0F;
                    lfn[13] = chk;
                    int startIdx = (seq - 1) * 13;
                    for (int i = 0; i < 13; i++)
                    {
                        int idx = startIdx + i;
                        ushort ch = idx < name.Length ? name[idx] : (idx == name.Length ? (ushort)0x0000 : (ushort)0xFFFF);
                        BinaryPrimitives.WriteUInt16LittleEndian(lfn.AsSpan(offs[i], 2), ch);
                    }
                    dir.AddRange(lfn);
                }
            }
            dir.AddRange(BuildShortEntry(short11, attr, firstCl, size));
        }

        /// <summary>Builds a 32-byte FAT32 8.3 directory entry.</summary>
        /// <param name="short11">11-byte uppercase 8.3 filename.</param>
        /// <param name="attr">FAT attribute mask.</param>
        /// <param name="firstCl">Starting cluster.</param>
        /// <param name="size">File size in bytes.</param>
        /// <returns>32-byte directory entry.</returns>
        private static byte[] BuildShortEntry(byte[] short11, byte attr, uint firstCl, uint size)
        {
            byte[] e = new byte[32];
            Buffer.BlockCopy(short11, 0, e, 0, 11);
            e[11] = attr;
            BinaryPrimitives.WriteUInt16LittleEndian(e.AsSpan(20, 2), (ushort)(firstCl >> 16));
            BinaryPrimitives.WriteUInt16LittleEndian(e.AsSpan(26, 2), (ushort)(firstCl & 0xFFFFu));
            BinaryPrimitives.WriteUInt32LittleEndian(e.AsSpan(28, 4), size);
            return e;
        }

        /// <summary>Computes the 8-bit VFAT short-name checksum.</summary>
        /// <param name="short11">11-byte short filename.</param>
        /// <returns>8-bit VFAT checksum.</returns>
        private static byte ComputeShortChecksum(byte[] short11)
        {
            byte sum = 0;
            for (int i = 0; i < 11; i++)
            {
                sum = (byte)(((sum & 1) != 0 ? 0x80 : 0) + (sum >> 1) + short11[i]);
            }
            return sum;
        }

        /// <summary>Builds a 512-byte protective MBR for <paramref name="totalSectors"/> sectors.</summary>
        /// <param name="totalSectors">Total disk sector count.</param>
        /// <returns>512-byte protective MBR sector.</returns>
        private static byte[] BuildProtectiveMbr(ulong totalSectors)
        {
            byte[] mbr = new byte[512];
            int off = 0x1BE;
            mbr[off + 2] = 0x02;
            mbr[off + 4] = 0xEE;
            mbr[off + 5] = 0xFF;
            mbr[off + 6] = 0xFF;
            mbr[off + 7] = 0xFF;
            BinaryPrimitives.WriteUInt32LittleEndian(mbr.AsSpan(off + 8, 4), 1u);
            BinaryPrimitives.WriteUInt32LittleEndian(mbr.AsSpan(off + 12, 4), (uint)Math.Min(totalSectors - 1UL, uint.MaxValue));
            mbr[510] = 0x55;
            mbr[511] = 0xAA;
            return mbr;
        }

        /// <summary>Builds a checksummed 512-byte GPT header sector.</summary>
        /// <param name="myLba">LBA of this header.</param>
        /// <param name="altLba">LBA of mirror header.</param>
        /// <param name="entriesLba">Starting LBA of the 128-entry partition array.</param>
        /// <param name="lastUsable">Last usable LBA on the disk.</param>
        /// <param name="diskGuid">16-byte disk GUID.</param>
        /// <param name="entriesCrc">IEEE CRC-32 of the 16 KB partition entry array.</param>
        /// <returns>Checksummed 512-byte GPT header sector.</returns>
        private static byte[] BuildGptHeader(ulong myLba, ulong altLba, ulong entriesLba, ulong lastUsable, byte[] diskGuid, uint entriesCrc)
        {
            byte[] hdr = new byte[512];
            Encoding.ASCII.GetBytes("EFI PART").CopyTo(hdr, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(8, 4), 0x0001_0000u);
            BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(12, 4), 92u);
            BinaryPrimitives.WriteUInt64LittleEndian(hdr.AsSpan(24, 8), myLba);
            BinaryPrimitives.WriteUInt64LittleEndian(hdr.AsSpan(32, 8), altLba);
            BinaryPrimitives.WriteUInt64LittleEndian(hdr.AsSpan(40, 8), 34UL);
            BinaryPrimitives.WriteUInt64LittleEndian(hdr.AsSpan(48, 8), lastUsable);
            Buffer.BlockCopy(diskGuid, 0, hdr, 56, 16);
            BinaryPrimitives.WriteUInt64LittleEndian(hdr.AsSpan(72, 8), entriesLba);
            BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(80, 4), 128u);
            BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(84, 4), 128u);
            BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(88, 4), entriesCrc);
            BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(16, 4), ComputeCrc32(hdr.AsSpan(0, 92)));
            return hdr;
        }

        /// <summary>Builds the deterministic 4,096-byte canary payload stored in \EFI\Microsoft\Boot\bootmgfw.efi.</summary>
        /// <returns>4,096-byte deterministic canary buffer.</returns>
        private static byte[] BuildBootMgfwCanary()
        {
            byte[] pat = Encoding.ASCII.GetBytes("MICROSOFT_BOOTMGFW_CANARY_V1____");
            byte[] buf = new byte[4096];
            for (int i = 0; i < buf.Length; i += pat.Length)
            {
                Buffer.BlockCopy(pat, 0, buf, i, pat.Length);
            }
            return buf;
        }

        /// <summary>Builds a deterministic 2,200,000-byte foreign fallback EFI loader exceeding the 2 MB installer staging buffer to verify zero-copy cluster-chain backup preservation.</summary>
        /// <returns>2,200,000-byte deterministic canary buffer.</returns>
        private static byte[] BuildForeignFallbackLoaderCanary()
        {
            byte[] buf = new byte[2200000];
            ulong rng = 0x464F524549474E4CUL;
            for (int i = 0; i < buf.Length; i += 8)
            {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(i, 8), rng);
            }
            buf[0] = (byte)'M';
            buf[1] = (byte)'Z';
            return buf;
        }

        /// <summary>Computes IEEE CRC-32 over <paramref name="data"/>.</summary>
        /// <param name="data">Input byte span.</param>
        /// <returns>32-bit IEEE CRC-32 digest.</returns>
        private static uint ComputeCrc32(ReadOnlySpan<byte> data)
        {
            uint crc = 0xFFFF_FFFFu;
            for (int i = 0; i < data.Length; i++)
            {
                crc ^= data[i];
                for (int b = 0; b < 8; b++)
                {
                    crc = (crc & 1u) != 0 ? ((crc >> 1) ^ 0xEDB8_8320u) : (crc >> 1);
                }
            }
            return ~crc;
        }

        /// <summary>Reads <paramref name="buf"/> bytes starting at absolute <paramref name="offset"/> in <paramref name="fs"/>.</summary>
        /// <param name="fs">Open raw disk stream.</param>
        /// <param name="offset">Absolute file byte offset.</param>
        /// <param name="buf">Destination buffer.</param>
        private static void ReadAt(FileStream fs, long offset, byte[] buf)
        {
            fs.Seek(offset, SeekOrigin.Begin);
            int total = 0;
            while (total < buf.Length)
            {
                int n = fs.Read(buf, total, buf.Length - total);
                if (n <= 0)
                {
                    throw new EndOfStreamException($"Short read at offset {offset}");
                }
                total += n;
            }
        }

        /// <summary>Writes <paramref name="buf"/> bytes starting at absolute <paramref name="offset"/> in <paramref name="fs"/>.</summary>
        /// <param name="fs">Open raw disk stream.</param>
        /// <param name="offset">Absolute file byte offset.</param>
        /// <param name="buf">Source buffer.</param>
        private static void WriteAt(FileStream fs, long offset, byte[] buf)
        {
            fs.Seek(offset, SeekOrigin.Begin);
            fs.Write(buf, 0, buf.Length);
        }
    }
}
