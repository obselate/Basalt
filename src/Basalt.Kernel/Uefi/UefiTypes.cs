using System.Runtime.InteropServices;

namespace Basalt.Kernel.Uefi
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct EfiGuid
    {
        internal uint Data1;
        internal ushort Data2;
        internal ushort Data3;
        internal byte D0;
        internal byte D1;
        internal byte D2;
        internal byte D3;
        internal byte D4;
        internal byte D5;
        internal byte D6;
        internal byte D7;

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

    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct EfiConfigurationTable
    {
        internal EfiGuid VendorGuid;
        internal void* VendorTable;
    }

    [StructLayout(LayoutKind.Explicit)]
    internal unsafe struct EfiSystemTable
    {
        [FieldOffset(96)]
        internal EfiBootServices* BootServices;

        [FieldOffset(104)]
        internal nuint NumberOfTableEntries;

        [FieldOffset(112)]
        internal EfiConfigurationTable* ConfigurationTable;
    }

    [StructLayout(LayoutKind.Explicit)]
    internal unsafe struct EfiBootServices
    {
        [FieldOffset(56)]
        internal delegate* unmanaged<nuint*, void*, nuint*, nuint*, uint*, ulong> GetMemoryMap;

        [FieldOffset(232)]
        internal delegate* unmanaged<void*, nuint, ulong> ExitBootServices;

        [FieldOffset(320)]
        internal delegate* unmanaged<EfiGuid*, void*, void**, ulong> LocateProtocol;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EfiMemoryDescriptor
    {
        internal uint Type;
        internal uint Pad;
        internal ulong PhysicalStart;
        internal ulong VirtualStart;
        internal ulong NumberOfPages;
        internal ulong Attribute;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EfiGraphicsOutputModeInfo
    {
        internal uint Version;
        internal uint HorizontalResolution;
        internal uint VerticalResolution;
        internal uint PixelFormat;
        internal uint RedMask;
        internal uint GreenMask;
        internal uint BlueMask;
        internal uint ReservedMask;
        internal uint PixelsPerScanLine;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct EfiGraphicsOutputProtocolMode
    {
        internal uint MaxMode;
        internal uint Mode;
        internal EfiGraphicsOutputModeInfo* Info;
        internal nuint SizeOfInfo;
        internal ulong FrameBufferBase;
        internal nuint FrameBufferSize;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct EfiGraphicsOutputProtocol
    {
        internal void* QueryMode;
        internal void* SetMode;
        internal void* Blt;
        internal EfiGraphicsOutputProtocolMode* Mode;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal unsafe struct AcpiRsdp20
    {
        internal ulong Signature;
        internal byte Checksum;
        internal fixed byte OemId[6];
        internal byte Revision;
        internal uint RsdtAddress;
        internal uint Length;
        internal ulong XsdtAddress;
        internal byte ExtendedChecksum;
        internal fixed byte Reserved[3];
    }

    internal static class EfiGuids
    {
        internal static EfiGuid Acpi20Table => new EfiGuid
        {
            Data1 = 0x8868E871,
            Data2 = 0xE4F1,
            Data3 = 0x11D3,
            D0 = 0xBC, D1 = 0x22, D2 = 0x00, D3 = 0x80,
            D4 = 0xC7, D5 = 0x3C, D6 = 0x88, D7 = 0x81
        };

        internal static EfiGuid GraphicsOutputProtocol => new EfiGuid
        {
            Data1 = 0x9042A9DE,
            Data2 = 0x23DC,
            Data3 = 0x4A38,
            D0 = 0x96, D1 = 0xFB, D2 = 0x7A, D3 = 0xDE,
            D4 = 0xD0, D5 = 0x80, D6 = 0x51, D7 = 0x6A
        };
    }
}
