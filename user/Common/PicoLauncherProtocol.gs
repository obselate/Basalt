package Basalt.Sip.Common

/// Shared image tags, control ring offsets, and auxiliary constants for Wave 3D Drawbridge Pico-process sandboxes.
public shared class PicoLauncherProtocol {
    /// 8-byte little-endian ASCII image tag for PICOHOST.EXE.
    public const ImageTagPicoHost uint64 = 0x54534F484F434950UL

    /// 8-byte little-endian ASCII image tag for APPELF.ELF.
    public const ImageTagAppElf uint64 = 0x0000464C45505041UL

    /// 8-byte little-endian ASCII image tag for APPPE.EXE.
    public const ImageTagAppPe uint64 = 0x0000004550505041UL

    /// 8-byte little-endian ASCII image tag for APPRUST.ELF.
    public const ImageTagAppRust uint64 = 0x0054535552505041UL

    /// 8-byte little-endian ASCII image tag for APPCELF.ELF.
    public const ImageTagAppCElf uint64 = 0x00464C4543505041UL

    /// 8-byte little-endian ASCII image tag for APPCWIN.EXE.
    public const ImageTagAppCWin uint64 = 0x004E495743505041UL

    /// 8-byte little-endian ASCII image tag for SCENEDLL.DLL.
    public const ImageTagSceneDll uint64 = 0x4C4C44454E454353UL

    /// 8-byte little-endian ASCII image tag for QOICONV.ELF.
    public const ImageTagQoiconv uint64 = 0x00564E4F43494F51UL

    /// 8-byte little-endian ASCII image tag for BROTLI.ELF.
    public const ImageTagBrotli uint64 = 0x0000494C544F5242UL

    /// 8-byte little-endian ASCII image tag for LDBASALT.SO.
    public const ImageTagLdBasalt uint64 = 0x544C41534142444CUL

    /// 8-byte little-endian ASCII image tag for LIBCPP.SO.
    public const ImageTagLibCpp uint64 = 0x000050504342494CUL

    /// 8-byte little-endian ASCII image tag for APPCPP.ELF.
    public const ImageTagAppCpp uint64 = 0x0000505043505041UL

    /// 8-byte little-endian ASCII image tag for MATHCP.DLL.
    public const ImageTagMathCp uint64 = 0x000050434854414DUL

    /// 8-byte little-endian ASCII image tag for ENGINECP.DLL.
    public const ImageTagEngineCp uint64 = 0x5043454E49474E45UL

    /// 8-byte little-endian ASCII image tag for ADDONCP.DLL.
    public const ImageTagAddonCp uint64 = 0x0050434E4F444441UL

    /// 8-byte little-endian ASCII image tag for APPDX12.EXE.
    public const ImageTagAppDx12 uint64 = 0x0032315844505041UL

    /// Magic signature validating a Wave 3D Pico sandbox control VMO.
    public const PicoCtrlMagic uint64 = 0xBA5A173D5049434FUL

    /// Guest personality selector for unmodified 64-bit Linux ELF64 binaries.
    public const GuestKindLinuxElf64 uint64 = 1UL

    /// Guest personality selector for unmodified 64-bit Windows PE32+ GameCore binaries.
    public const GuestKindWin64Pe uint64 = 2UL

    /// Auxiliary vector tag supplying the System V AMD64 dlsym entry point to Linux ELF64 guests.
    public const AuxvBasaltDlsym uint64 = 0xBA5AUL

    /// Control VMO byte offset storing live lifecycle status (0=booting, 1=presented, 2=exited, or 0xDEAD3Dxx).
    public const OffStatus uint64 = 0x00UL

    /// Control VMO byte offset storing the guest personality selector (1=ELF64, 2=PE32+).
    public const OffGuestKind uint64 = 0x08UL

    /// Control VMO byte offset storing calibrated platform TSC frequency in Hz.
    public const OffTscHz uint64 = 0x10UL

    /// Control VMO byte offset storing exact byte length of the raw guest executable VMO.
    public const OffGuestImageBytes uint64 = 0x18UL

    /// Control VMO byte offset storing the capability-scoped BasaltFS v1 directory inode identifier.
    public const OffScopedFsRootInode uint64 = 0x20UL

    /// Control VMO byte offset storing packed default window origin ((y << 32) | x).
    public const OffWinXY uint64 = 0x28UL

    /// Control VMO byte offset storing packed default window dimensions ((h << 32) | w).
    public const OffWinWH uint64 = 0x30UL

    /// Control VMO byte offset storing compositor window Z-order priority.
    public const OffWinZOrder uint64 = 0x38UL

    /// Control VMO byte offset storing the launcher quit gate (set to 1 to release guest stdin wait).
    public const OffQuitGate uint64 = 0x40UL

    /// Control VMO byte offset storing the guest exit code from exit_group or ExitProcess.
    public const OffGuestExitCode uint64 = 0x48UL

    /// Control VMO byte offset storing cumulative reflected SYSCALL trap count across all guest threads.
    public const OffReflectedSyscalls uint64 = 0x50UL

    /// Control VMO byte offset storing count of multi-threaded guest worker threads spawned via clone or CreateThread.
    public const OffSpawnedThreads uint64 = 0x58UL

    /// Control VMO byte offset storing first 8-byte stdout completion digest word.
    public const OffDigestLo uint64 = 0x60UL

    /// Control VMO byte offset storing second 8-byte stdout completion digest word.
    public const OffDigestHi uint64 = 0x68UL

    /// Control VMO byte offset storing number of Vulkan frames presented via vkQueuePresentKHR.
    public const OffPresentedFrames uint64 = 0x70UL

    /// Control VMO byte offset storing verified count of denied path-traversal attempts.
    public const OffTraversalDenied uint64 = 0x78UL

    /// Control VMO byte offset storing first 8-byte inline ASCII window title chunk.
    public const OffTitle0 uint64 = 0x80UL

    /// Control VMO byte offset storing second 8-byte inline ASCII window title chunk.
    public const OffTitle1 uint64 = 0x88UL

    /// Control VMO byte offset storing magic signature for bootstrap verification.
    public const OffMagic uint64 = 0x90UL

    /// Control VMO byte offset storing count of writable files persisted to BasaltFS v1 by the sandbox.
    public const OffWrittenFiles uint64 = 0x98UL

    /// Control VMO byte offset storing the System V CLI argument count (0 defaults to argc=1, argv=["/bin/app"]).
    public const OffArgc uint64 = 0xA0UL

    /// Control VMO byte offset storing captured plain-text guest stdout and stderr byte count.
    public const OffStdoutLen uint64 = 0xA8UL

    /// Control VMO byte offset storing consecutive null-terminated ASCII CLI argument strings.
    public const OffArgvBlob uint64 = 0x100UL

    /// Maximum byte size of the null-terminated CLI argument blob in the control VMO.
    public const MaxArgvBlobBytes uint64 = 512UL

    /// Control VMO byte offset storing captured plain-text guest stdout and stderr output bytes.
    public const OffStdoutBlob uint64 = 0x400UL

    /// Maximum byte capacity of the captured guest stdout and stderr buffer inside the 4 KiB control VMO.
    public const MaxStdoutBlobBytes uint64 = 2048UL

    /// Expected 8-byte ASCII completion tag emitted by APPELF.ELF ("LINUX_VK").
    public const TagLinuxVk uint64 = 0x4B565F58554E494CUL

    /// Expected 8-byte ASCII completion tag emitted by APPPE.EXE ("WIN64_VK").
    public const TagWin64Vk uint64 = 0x4B565F34364E4957UL

    /// Expected 8-byte ASCII completion tag emitted by APPRUST.ELF ("RUST_STD").
    public const TagRustStd uint64 = 0x4454535F54535552UL

    /// Expected 8-byte ASCII completion tag emitted by APPCELF.ELF ("CLANG_C").
    public const TagClangC uint64 = 0x00435F474E414C43UL

    /// Expected 8-byte ASCII completion tag emitted by APPCWIN.EXE ("WIN64_C").
    public const TagWin64C uint64 = 0x00435F34364E4957UL

    /// Expected 8-byte ASCII completion tag emitted by APPCPP.ELF ("CPP_DYN").
    public const TagCppElf uint64 = 0x004E59445F505043UL

    /// Expected 8-byte ASCII completion tag emitted by APPDX12.EXE ("DX12_CPP").
    public const TagDx12Win uint64 = 0x5050435F32315844UL
}
