using System.Runtime.InteropServices;

namespace Basalt.Kernel.Uefi
{
    /// <summary>Represents a 128-bit UEFI protocol or configuration table GUID.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct EfiGuid
    {
        /// <summary>First 32-bit GUID component.</summary>
        internal uint Data1;

        /// <summary>Second 16-bit GUID component.</summary>
        internal ushort Data2;

        /// <summary>Third 16-bit GUID component.</summary>
        internal ushort Data3;

        /// <summary>Byte 0 of the 8-byte GUID node sequence.</summary>
        internal byte D0;

        /// <summary>Byte 1 of the 8-byte GUID node sequence.</summary>
        internal byte D1;

        /// <summary>Byte 2 of the 8-byte GUID node sequence.</summary>
        internal byte D2;

        /// <summary>Byte 3 of the 8-byte GUID node sequence.</summary>
        internal byte D3;

        /// <summary>Byte 4 of the 8-byte GUID node sequence.</summary>
        internal byte D4;

        /// <summary>Byte 5 of the 8-byte GUID node sequence.</summary>
        internal byte D5;

        /// <summary>Byte 6 of the 8-byte GUID node sequence.</summary>
        internal byte D6;

        /// <summary>Byte 7 of the 8-byte GUID node sequence.</summary>
        internal byte D7;

        /// <summary>Compares this GUID with another GUID for exact byte equality.</summary>
        /// <param name="other">The GUID to compare against.</param>
        /// <returns>True when all 16 bytes match.</returns>
        internal bool EqualsGuid(in EfiGuid other)
        {
            return Data1 == other.Data1 &&
                   Data2 == other.Data2 &&
                   Data3 == other.Data3 &&
                   D0 == other.D0 &&
                   D1 == other.D1 &&
                   D2 == other.D2 &&
                   D3 == other.D3 &&
                   D4 == other.D4 &&
                   D5 == other.D5 &&
                   D6 == other.D6 &&
                   D7 == other.D7;
        }
    }

    /// <summary>Represents one entry in the UEFI System Table configuration array.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct EfiConfigurationTable
    {
        /// <summary>GUID identifying the vendor table format.</summary>
        internal EfiGuid VendorGuid;

        /// <summary>Physical pointer to the vendor table payload.</summary>
        internal void* VendorTable;
    }

    /// <summary>Minimal projection of the UEFI 2.x EFI_SYSTEM_TABLE structure.</summary>
    [StructLayout(LayoutKind.Explicit)]
    internal unsafe struct EfiSystemTable
    {
        /// <summary>UEFI table header signature ("IBI SYST").</summary>
        [FieldOffset(0)]
        internal ulong Signature;

        /// <summary>UEFI specification revision encoded as (Major &lt;&lt; 16) | Minor.</summary>
        [FieldOffset(8)]
        internal uint Revision;

        /// <summary>Firmware handle associated with the active console output device.</summary>
        [FieldOffset(56)]
        internal void* ConsoleOutHandle;

        /// <summary>Pointer to the UEFI Runtime Services dispatch table.</summary>
        [FieldOffset(88)]
        internal EfiRuntimeServices* RuntimeServices;

        /// <summary>Pointer to the UEFI Boot Services dispatch table.</summary>
        [FieldOffset(96)]
        internal EfiBootServices* BootServices;

        /// <summary>Number of entries in <see cref="ConfigurationTable"/>.</summary>
        [FieldOffset(104)]
        internal nuint NumberOfTableEntries;

        /// <summary>Pointer to the array of firmware configuration tables.</summary>
        [FieldOffset(112)]
        internal EfiConfigurationTable* ConfigurationTable;
    }

    /// <summary>Represents the 16-byte UEFI EFI_TIME calendar timestamp returned by EFI_RUNTIME_SERVICES.GetTime.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct EfiTime
    {
        /// <summary>Gregorian year in the range 1900 to 9999.</summary>
        internal ushort Year;

        /// <summary>Month of the year in the range 1 to 12.</summary>
        internal byte Month;

        /// <summary>Day of the month in the range 1 to 31.</summary>
        internal byte Day;

        /// <summary>Hour of the day in the range 0 to 23.</summary>
        internal byte Hour;

        /// <summary>Minute of the hour in the range 0 to 59.</summary>
        internal byte Minute;

        /// <summary>Second of the minute in the range 0 to 59 (or 60 for a leap second).</summary>
        internal byte Second;

        /// <summary>Firmware alignment padding byte 1.</summary>
        internal byte Pad1;

        /// <summary>Fractional nanoseconds in the range 0 to 999,999,999.</summary>
        internal uint Nanosecond;

        /// <summary>Offset in minutes from UTC (-1440 to 1440), or 0x07FF when unspecified.</summary>
        internal short TimeZone;

        /// <summary>UEFI daylight saving time flags.</summary>
        internal byte Daylight;

        /// <summary>Firmware alignment padding byte 2.</summary>
        internal byte Pad2;
    }

    /// <summary>Minimal projection of the UEFI 2.x EFI_RNG_PROTOCOL interface for pre-ExitBootServices hardware entropy capture.</summary>
    [StructLayout(LayoutKind.Explicit)]
    internal unsafe struct EfiRngProtocol
    {
        /// <summary>Opaque function pointer for EFI_RNG_PROTOCOL.GetInfo.</summary>
        [FieldOffset(0)]
        internal void* GetInfo;

        /// <summary>Function pointer for EFI_RNG_PROTOCOL.GetRNG filling a caller buffer with hardware random bytes.</summary>
        [FieldOffset(8)]
        internal delegate* unmanaged<EfiRngProtocol*, EfiGuid*, nuint, byte*, ulong> GetRng;
    }

    /// <summary>Minimal projection of the UEFI 2.x EFI_RUNTIME_SERVICES dispatch table used strictly prior to ExitBootServices.</summary>
    [StructLayout(LayoutKind.Explicit)]
    internal unsafe struct EfiRuntimeServices
    {
        /// <summary>Function pointer for EFI_RUNTIME_SERVICES.GetTime reading the platform hardware RTC prior to ExitBootServices.</summary>
        [FieldOffset(24)]
        internal delegate* unmanaged<EfiTime*, void*, ulong> GetTime;

        /// <summary>Function pointer for EFI_RUNTIME_SERVICES.GetVariable.</summary>
        [FieldOffset(72)]
        internal delegate* unmanaged<char*, EfiGuid*, uint*, nuint*, void*, ulong> GetVariable;

        /// <summary>Function pointer for EFI_RUNTIME_SERVICES.SetVariable.</summary>
        [FieldOffset(88)]
        internal delegate* unmanaged<char*, EfiGuid*, uint, nuint, void*, ulong> SetVariable;
    }

    /// <summary>Minimal projection of the UEFI 2.x EFI_BOOT_SERVICES dispatch table.</summary>
    [StructLayout(LayoutKind.Explicit)]
    internal unsafe struct EfiBootServices
    {
        /// <summary>Function pointer for EFI_BOOT_SERVICES.AllocatePages.</summary>
        [FieldOffset(40)]
        internal delegate* unmanaged<uint, uint, nuint, ulong*, ulong> AllocatePages;

        /// <summary>Function pointer for EFI_BOOT_SERVICES.FreePages.</summary>
        [FieldOffset(48)]
        internal delegate* unmanaged<ulong, nuint, ulong> FreePages;

        /// <summary>Function pointer for EFI_BOOT_SERVICES.GetMemoryMap.</summary>
        [FieldOffset(56)]
        internal delegate* unmanaged<nuint*, void*, nuint*, nuint*, uint*, ulong> GetMemoryMap;

        /// <summary>Function pointer for EFI_BOOT_SERVICES.AllocatePool.</summary>
        [FieldOffset(64)]
        internal delegate* unmanaged<uint, nuint, void**, ulong> AllocatePool;

        /// <summary>Function pointer for EFI_BOOT_SERVICES.FreePool.</summary>
        [FieldOffset(72)]
        internal delegate* unmanaged<void*, ulong> FreePool;

        /// <summary>Function pointer for EFI_BOOT_SERVICES.HandleProtocol.</summary>
        [FieldOffset(152)]
        internal delegate* unmanaged<void*, EfiGuid*, void**, ulong> HandleProtocol;

        /// <summary>Function pointer for EFI_BOOT_SERVICES.LoadImage loading a PE32+ EFI image from buffer or device path.</summary>
        [FieldOffset(200)]
        internal delegate* unmanaged<byte, void*, void*, void*, nuint, void**, ulong> LoadImage;

        /// <summary>Function pointer for EFI_BOOT_SERVICES.StartImage transferring UEFI execution to a loaded image handle.</summary>
        [FieldOffset(208)]
        internal delegate* unmanaged<void*, nuint*, char**, ulong> StartImage;

        /// <summary>Function pointer for EFI_BOOT_SERVICES.UnloadImage releasing a loaded UEFI image handle.</summary>
        [FieldOffset(224)]
        internal delegate* unmanaged<void*, ulong> UnloadImage;

        /// <summary>Function pointer for EFI_BOOT_SERVICES.ExitBootServices.</summary>
        [FieldOffset(232)]
        internal delegate* unmanaged<void*, nuint, ulong> ExitBootServices;

        /// <summary>Function pointer for EFI_BOOT_SERVICES.LocateProtocol.</summary>
        [FieldOffset(320)]
        internal delegate* unmanaged<EfiGuid*, void*, void**, ulong> LocateProtocol;
    }

    /// <summary>Minimal projection of UEFI EFI_LOADED_IMAGE_PROTOCOL exposing device handle and LoadOptions.</summary>
    [StructLayout(LayoutKind.Explicit)]
    internal unsafe struct EfiLoadedImageProtocol
    {
        /// <summary>Device handle of the volume from which the EFI image was loaded.</summary>
        [FieldOffset(24)]
        internal void* DeviceHandle;

        /// <summary>Byte size of the <see cref="LoadOptions"/> buffer.</summary>
        [FieldOffset(48)]
        internal uint LoadOptionsSize;

        /// <summary>Pointer to firmware-supplied UTF-16 load options.</summary>
        [FieldOffset(56)]
        internal void* LoadOptions;
    }

    /// <summary>Minimal projection of UEFI EFI_SIMPLE_FILE_SYSTEM_PROTOCOL.</summary>
    [StructLayout(LayoutKind.Explicit)]
    internal unsafe struct EfiSimpleFileSystemProtocol
    {
        /// <summary>Protocol revision number.</summary>
        [FieldOffset(0)]
        internal ulong Revision;

        /// <summary>Function pointer that opens the root directory handle of the ESP volume.</summary>
        [FieldOffset(8)]
        internal delegate* unmanaged<EfiSimpleFileSystemProtocol*, EfiFileProtocol**, ulong> OpenVolume;
    }

    /// <summary>Minimal projection of UEFI EFI_FILE_PROTOCOL supporting read-only file access.</summary>
    [StructLayout(LayoutKind.Explicit)]
    internal unsafe struct EfiFileProtocol
    {
        /// <summary>Protocol revision number.</summary>
        [FieldOffset(0)]
        internal ulong Revision;

        /// <summary>Function pointer that opens a file relative to this directory handle.</summary>
        [FieldOffset(8)]
        internal delegate* unmanaged<EfiFileProtocol*, EfiFileProtocol**, char*, ulong, ulong, ulong> Open;

        /// <summary>Function pointer that closes this file handle.</summary>
        [FieldOffset(16)]
        internal delegate* unmanaged<EfiFileProtocol*, ulong> Close;

        /// <summary>Function pointer that deletes and closes this open file handle.</summary>
        [FieldOffset(24)]
        internal delegate* unmanaged<EfiFileProtocol*, ulong> Delete;

        /// <summary>Function pointer that reads bytes from this file handle into a caller buffer.</summary>
        [FieldOffset(32)]
        internal delegate* unmanaged<EfiFileProtocol*, nuint*, void*, ulong> Read;

        /// <summary>Function pointer that writes bytes from a caller buffer into this open file handle.</summary>
        [FieldOffset(40)]
        internal delegate* unmanaged<EfiFileProtocol*, nuint*, void*, ulong> Write;

        /// <summary>Function pointer that sets the current byte position of a file or resets a directory iterator to 0.</summary>
        [FieldOffset(56)]
        internal delegate* unmanaged<EfiFileProtocol*, ulong, ulong> SetPosition;

        /// <summary>Function pointer that flushes buffered data and metadata associated with this file handle.</summary>
        [FieldOffset(80)]
        internal delegate* unmanaged<EfiFileProtocol*, ulong> Flush;
    }

    /// <summary>Represents a physical memory map entry returned by UEFI GetMemoryMap.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct EfiMemoryDescriptor
    {
        /// <summary>UEFI memory type enumeration value.</summary>
        internal uint Type;

        /// <summary>Structure alignment padding.</summary>
        internal uint Pad;

        /// <summary>Starting 4 KB-aligned physical address of the region.</summary>
        internal ulong PhysicalStart;

        /// <summary>Virtual address assigned by firmware, if any.</summary>
        internal ulong VirtualStart;

        /// <summary>Length of the memory region in 4 KB pages.</summary>
        internal ulong NumberOfPages;

        /// <summary>UEFI cacheability and protection attribute bitmask.</summary>
        internal ulong Attribute;
    }

    /// <summary>Describes pixel geometry for a UEFI Graphics Output Protocol mode.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct EfiGraphicsOutputModeInfo
    {
        /// <summary>Structure version number.</summary>
        internal uint Version;

        /// <summary>Visible horizontal resolution in pixels.</summary>
        internal uint HorizontalResolution;

        /// <summary>Visible vertical resolution in pixels.</summary>
        internal uint VerticalResolution;

        /// <summary>UEFI pixel format enumeration.</summary>
        internal uint PixelFormat;

        /// <summary>Red channel bitmask for bitmask pixel formats.</summary>
        internal uint RedMask;

        /// <summary>Green channel bitmask for bitmask pixel formats.</summary>
        internal uint GreenMask;

        /// <summary>Blue channel bitmask for bitmask pixel formats.</summary>
        internal uint BlueMask;

        /// <summary>Reserved channel bitmask.</summary>
        internal uint ReservedMask;

        /// <summary>Total pixels per scan line including pitch padding.</summary>
        internal uint PixelsPerScanLine;
    }

    /// <summary>Describes the active framebuffer base and mode information for UEFI GOP.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct EfiGraphicsOutputProtocolMode
    {
        /// <summary>Number of graphics modes supported by firmware.</summary>
        internal uint MaxMode;

        /// <summary>Currently active graphics mode index.</summary>
        internal uint Mode;

        /// <summary>Pointer to geometry metadata for the active mode.</summary>
        internal EfiGraphicsOutputModeInfo* Info;

        /// <summary>Byte size of the <see cref="Info"/> structure.</summary>
        internal nuint SizeOfInfo;

        /// <summary>Physical base address of the linear framebuffer.</summary>
        internal ulong FrameBufferBase;

        /// <summary>Total size of the linear framebuffer in bytes.</summary>
        internal nuint FrameBufferSize;
    }

    /// <summary>Represents the UEFI Graphics Output Protocol interface table.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct EfiGraphicsOutputProtocol
    {
        /// <summary>Opaque pointer to EFI_GRAPHICS_OUTPUT_PROTOCOL.QueryMode.</summary>
        internal void* QueryMode;

        /// <summary>Opaque pointer to EFI_GRAPHICS_OUTPUT_PROTOCOL.SetMode.</summary>
        internal void* SetMode;

        /// <summary>Opaque pointer to EFI_GRAPHICS_OUTPUT_PROTOCOL.Blt.</summary>
        internal void* Blt;

        /// <summary>Pointer to the active GOP mode state.</summary>
        internal EfiGraphicsOutputProtocolMode* Mode;
    }

    /// <summary>Represents the ACPI 2.0+ Root System Description Pointer structure.</summary>
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal unsafe struct AcpiRsdp20
    {
        /// <summary>8-byte ASCII signature equal to "RSD PTR ".</summary>
        internal ulong Signature;

        /// <summary>ACPI 1.0 header checksum byte.</summary>
        internal byte Checksum;

        /// <summary>6-byte OEM identifier string.</summary>
        internal fixed byte OemId[6];

        /// <summary>ACPI specification revision (2 or greater for XSDT).</summary>
        internal byte Revision;

        /// <summary>32-bit legacy RSDT physical address.</summary>
        internal uint RsdtAddress;

        /// <summary>Total structure length in bytes.</summary>
        internal uint Length;

        /// <summary>64-bit physical address of the Extended System Description Table.</summary>
        internal ulong XsdtAddress;

        /// <summary>Extended ACPI 2.0+ checksum byte.</summary>
        internal byte ExtendedChecksum;

        /// <summary>Reserved 3-byte trailer.</summary>
        internal fixed byte Reserved[3];
    }

    /// <summary>Defines constant UEFI GUID values required during early kernel boot.</summary>
    internal static class EfiGuids
    {
        /// <summary>Gets the ACPI 1.0 legacy configuration table GUID for firmware lacking an ACPI 2.0+ table entry.</summary>
        internal static EfiGuid Acpi10Table => new EfiGuid
        {
            Data1 = 0xEB9D2D30,
            Data2 = 0x2D88,
            Data3 = 0x11D3,
            D0 = 0x9A, D1 = 0x16, D2 = 0x00, D3 = 0x90,
            D4 = 0x27, D5 = 0x3F, D6 = 0xC1, D7 = 0x4D
        };

        /// <summary>Gets the ACPI 2.0+ configuration table GUID.</summary>
        internal static EfiGuid Acpi20Table => new EfiGuid
        {
            Data1 = 0x8868E871,
            Data2 = 0xE4F1,
            Data3 = 0x11D3,
            D0 = 0xBC, D1 = 0x22, D2 = 0x00, D3 = 0x80,
            D4 = 0xC7, D5 = 0x3C, D6 = 0x88, D7 = 0x81
        };

        /// <summary>Gets the UEFI Graphics Output Protocol GUID.</summary>
        internal static EfiGuid GraphicsOutputProtocol => new EfiGuid
        {
            Data1 = 0x9042A9DE,
            Data2 = 0x23DC,
            Data3 = 0x4A38,
            D0 = 0x96, D1 = 0xFB, D2 = 0x7A, D3 = 0xDE,
            D4 = 0xD0, D5 = 0x80, D6 = 0x51, D7 = 0x6A
        };

        /// <summary>Gets the UEFI Loaded Image Protocol GUID.</summary>
        internal static EfiGuid LoadedImageProtocol => new EfiGuid
        {
            Data1 = 0x5B1B31A1,
            Data2 = 0x9562,
            Data3 = 0x11D2,
            D0 = 0x8E, D1 = 0x3F, D2 = 0x00, D3 = 0xA0,
            D4 = 0xC9, D5 = 0x69, D6 = 0x72, D7 = 0x3B
        };

        /// <summary>Gets the UEFI Global Variable namespace GUID (8BE4DF61-93CA-11D2-AA0D-00E098032B8C).</summary>
        internal static EfiGuid GlobalVariable => new EfiGuid
        {
            Data1 = 0x8BE4DF61,
            Data2 = 0x93CA,
            Data3 = 0x11D2,
            D0 = 0xAA, D1 = 0x0D, D2 = 0x00, D3 = 0xE0,
            D4 = 0x98, D5 = 0x03, D6 = 0x2B, D7 = 0x8C
        };

        /// <summary>Gets the UEFI Simple File System Protocol GUID.</summary>
        internal static EfiGuid SimpleFileSystemProtocol => new EfiGuid
        {
            Data1 = 0x964E5B22,
            Data2 = 0x6459,
            Data3 = 0x11D2,
            D0 = 0x8E, D1 = 0x39, D2 = 0x00, D3 = 0xA0,
            D4 = 0xC9, D5 = 0x69, D6 = 0x72, D7 = 0x3B
        };

        /// <summary>Gets the Basalt OS UEFI vendor variable namespace GUID (BA5A1701-F116-4F53-8000-424153414C54).</summary>
        internal static EfiGuid BasaltVendor => new EfiGuid
        {
            Data1 = 0xBA5A1701,
            Data2 = 0xF116,
            Data3 = 0x4F53,
            D0 = 0x80, D1 = 0x00, D2 = 0x42, D3 = 0x41,
            D4 = 0x53, D5 = 0x41, D6 = 0x4C, D7 = 0x54
        };

        /// <summary>Gets the UEFI Device Path Protocol GUID (09576E91-6D3F-11D2-8E39-00A0C969723B).</summary>
        internal static EfiGuid DevicePathProtocol => new EfiGuid
        {
            Data1 = 0x09576E91,
            Data2 = 0x6D3F,
            Data3 = 0x11D2,
            D0 = 0x8E, D1 = 0x39, D2 = 0x00, D3 = 0xA0,
            D4 = 0xC9, D5 = 0x69, D6 = 0x72, D7 = 0x3B
        };

        /// <summary>Gets the UEFI Random Number Generator Protocol GUID (3152BCA5-EADE-433D-862E-C01CDC291F44).</summary>
        internal static EfiGuid RngProtocol => new EfiGuid
        {
            Data1 = 0x3152BCA5,
            Data2 = 0xEADE,
            Data3 = 0x433D,
            D0 = 0x86, D1 = 0x2E, D2 = 0xC0, D3 = 0x1C,
            D4 = 0xDC, D5 = 0x29, D6 = 0x1F, D7 = 0x44
        };
    }
}
