namespace Basalt.Sip.Common
{
    /// <summary>Shared image tags, control ring offsets, and auxiliary constants for Wave 3D Drawbridge Pico-process sandboxes.</summary>
    public static class PicoLauncherProtocol
    {
        /// <summary>8-byte little-endian ASCII image tag for PICOHOST.EXE.</summary>
        public const ulong ImageTagPicoHost = 0x54534F484F434950UL;

        /// <summary>8-byte little-endian ASCII image tag for APPELF.ELF.</summary>
        public const ulong ImageTagAppElf = 0x0000464C45505041UL;

        /// <summary>8-byte little-endian ASCII image tag for APPPE.EXE.</summary>
        public const ulong ImageTagAppPe = 0x0000004550505041UL;

        /// <summary>8-byte little-endian ASCII image tag for APPRUST.ELF.</summary>
        public const ulong ImageTagAppRust = 0x0054535552505041UL;

        /// <summary>8-byte little-endian ASCII image tag for APPCELF.ELF.</summary>
        public const ulong ImageTagAppCElf = 0x00464C4543505041UL;

        /// <summary>8-byte little-endian ASCII image tag for APPCWIN.EXE.</summary>
        public const ulong ImageTagAppCWin = 0x004E495743505041UL;

        /// <summary>8-byte little-endian ASCII image tag for SCENEDLL.DLL.</summary>
        public const ulong ImageTagSceneDll = 0x4C4C44454E454353UL;

        /// <summary>8-byte little-endian ASCII image tag for QOICONV.ELF.</summary>
        public const ulong ImageTagQoiconv = 0x00564E4F43494F51UL;

        /// <summary>8-byte little-endian ASCII image tag for BROTLI.ELF.</summary>
        public const ulong ImageTagBrotli = 0x0000494C544F5242UL;

        /// <summary>8-byte little-endian ASCII image tag for LDBASALT.SO.</summary>
        public const ulong ImageTagLdBasalt = 0x544C41534142444CUL;

        /// <summary>8-byte little-endian ASCII image tag for LIBCPP.SO.</summary>
        public const ulong ImageTagLibCpp = 0x000050504342494CUL;

        /// <summary>8-byte little-endian ASCII image tag for APPCPP.ELF.</summary>
        public const ulong ImageTagAppCpp = 0x0000505043505041UL;

        /// <summary>8-byte little-endian ASCII image tag for MATHCP.DLL.</summary>
        public const ulong ImageTagMathCp = 0x000050434854414DUL;

        /// <summary>8-byte little-endian ASCII image tag for ENGINECP.DLL.</summary>
        public const ulong ImageTagEngineCp = 0x5043454E49474E45UL;

        /// <summary>8-byte little-endian ASCII image tag for ADDONCP.DLL.</summary>
        public const ulong ImageTagAddonCp = 0x0050434E4F444441UL;

        /// <summary>8-byte little-endian ASCII image tag for APPDX12.EXE.</summary>
        public const ulong ImageTagAppDx12 = 0x0032315844505041UL;

        /// <summary>Magic signature validating a Wave 3D Pico sandbox control VMO.</summary>
        public const ulong PicoCtrlMagic = 0xBA5A173D5049434FUL;

        /// <summary>Guest personality selector for unmodified 64-bit Linux ELF64 binaries.</summary>
        public const ulong GuestKindLinuxElf64 = 1UL;

        /// <summary>Guest personality selector for unmodified 64-bit Windows PE32+ GameCore binaries.</summary>
        public const ulong GuestKindWin64Pe = 2UL;

        /// <summary>Auxiliary vector tag supplying the System V AMD64 dlsym entry point to Linux ELF64 guests.</summary>
        public const ulong AuxvBasaltDlsym = 0xBA5AUL;

        /// <summary>Control VMO byte offset storing live lifecycle status.</summary>
        public const ulong OffStatus = 0x00UL;

        /// <summary>Control VMO byte offset storing the guest personality selector.</summary>
        public const ulong OffGuestKind = 0x08UL;

        /// <summary>Control VMO byte offset storing calibrated platform TSC frequency in Hz.</summary>
        public const ulong OffTscHz = 0x10UL;

        /// <summary>Control VMO byte offset storing exact byte length of the raw guest executable VMO.</summary>
        public const ulong OffGuestImageBytes = 0x18UL;

        /// <summary>Control VMO byte offset storing the capability-scoped BasaltFS v2 directory inode identifier.</summary>
        public const ulong OffScopedFsRootInode = 0x20UL;

        /// <summary>Control VMO byte offset storing packed default window origin ((y &lt;&lt; 32) | x).</summary>
        public const ulong OffWinXY = 0x28UL;

        /// <summary>Control VMO byte offset storing packed default window dimensions ((h &lt;&lt; 32) | w).</summary>
        public const ulong OffWinWH = 0x30UL;

        /// <summary>Control VMO byte offset storing compositor window Z-order priority.</summary>
        public const ulong OffWinZOrder = 0x38UL;

        /// <summary>Control VMO byte offset storing the launcher quit gate.</summary>
        public const ulong OffQuitGate = 0x40UL;

        /// <summary>Control VMO byte offset storing the guest exit code from exit_group or ExitProcess.</summary>
        public const ulong OffGuestExitCode = 0x48UL;

        /// <summary>Control VMO byte offset storing cumulative reflected SYSCALL trap count across all guest threads.</summary>
        public const ulong OffReflectedSyscalls = 0x50UL;

        /// <summary>Control VMO byte offset storing count of multi-threaded guest worker threads spawned via clone or CreateThread.</summary>
        public const ulong OffSpawnedThreads = 0x58UL;

        /// <summary>Control VMO byte offset storing first 8-byte stdout completion digest word.</summary>
        public const ulong OffDigestLo = 0x60UL;

        /// <summary>Control VMO byte offset storing second 8-byte stdout completion digest word.</summary>
        public const ulong OffDigestHi = 0x68UL;

        /// <summary>Control VMO byte offset storing number of Vulkan frames presented via vkQueuePresentKHR.</summary>
        public const ulong OffPresentedFrames = 0x70UL;

        /// <summary>Control VMO byte offset storing verified count of denied path-traversal attempts.</summary>
        public const ulong OffTraversalDenied = 0x78UL;

        /// <summary>Control VMO byte offset storing first 8-byte inline ASCII window title chunk.</summary>
        public const ulong OffTitle0 = 0x80UL;

        /// <summary>Control VMO byte offset storing second 8-byte inline ASCII window title chunk.</summary>
        public const ulong OffTitle1 = 0x88UL;

        /// <summary>Control VMO byte offset storing magic signature for bootstrap verification.</summary>
        public const ulong OffMagic = 0x90UL;

        /// <summary>Control VMO byte offset storing count of writable files persisted to BasaltFS v2 by the sandbox.</summary>
        public const ulong OffWrittenFiles = 0x98UL;

        /// <summary>Control VMO byte offset storing the System V CLI argument count.</summary>
        public const ulong OffArgc = 0xA0UL;

        /// <summary>Control VMO byte offset storing captured plain-text guest stdout and stderr byte count.</summary>
        public const ulong OffStdoutLen = 0xA8UL;

        /// <summary>Control VMO byte offset storing consecutive null-terminated ASCII CLI argument strings.</summary>
        public const ulong OffArgvBlob = 0x100UL;

        /// <summary>Maximum byte size of the null-terminated CLI argument blob in the control VMO.</summary>
        public const ulong MaxArgvBlobBytes = 512UL;

        /// <summary>Control VMO byte offset storing captured plain-text guest stdout and stderr output bytes.</summary>
        public const ulong OffStdoutBlob = 0x400UL;

        /// <summary>Maximum byte capacity of the captured guest stdout and stderr buffer inside the 4 KB control VMO.</summary>
        public const ulong MaxStdoutBlobBytes = 2048UL;

        /// <summary>Expected 8-byte ASCII completion tag emitted by APPELF.ELF ("LINUX_VK").</summary>
        public const ulong TagLinuxVk = 0x4B565F58554E494CUL;

        /// <summary>Expected 8-byte ASCII completion tag emitted by APPPE.EXE ("WIN64_VK").</summary>
        public const ulong TagWin64Vk = 0x4B565F34364E4957UL;

        /// <summary>Expected 8-byte ASCII completion tag emitted by APPRUST.ELF ("RUST_STD").</summary>
        public const ulong TagRustStd = 0x4454535F54535552UL;

        /// <summary>Expected 8-byte ASCII completion tag emitted by APPCELF.ELF ("CLANG_C").</summary>
        public const ulong TagClangC = 0x00435F474E414C43UL;

        /// <summary>Expected 8-byte ASCII completion tag emitted by APPCWIN.EXE ("WIN64_C").</summary>
        public const ulong TagWin64C = 0x00435F34364E4957UL;

        /// <summary>Expected 8-byte ASCII completion tag emitted by APPCPP.ELF ("CPP_DYN").</summary>
        public const ulong TagCppElf = 0x004E59445F505043UL;

        /// <summary>Expected 8-byte ASCII completion tag emitted by APPDX12.EXE ("DX12_CPP").</summary>
        public const ulong TagDx12Win = 0x5050435F32315844UL;
    }
}
