using System;
using System.Runtime.InteropServices;

namespace Basalt.Kernel.Capabilities
{
    internal enum KernelStatus : int
    {
        Ok = 0,
        InvalidArgument = -1,
        InvalidHandle = -2,
        AccessDenied = -3,
        WxViolation = -4,
        OutOfMemory = -5,
        InvalidSyscallOrigin = -6,
        Revoked = -7,
        IommuRequired = -8
    }

    internal enum ObjectKind : byte
    {
        None = 0,
        Vmo = 1,
        Channel = 2,
        Task = 3,
        Thread = 4,
        IrqEvent = 5,
        DeviceCap = 6
    }

    [Flags]
    internal enum RightsMask : byte
    {
        None = 0,
        Read = 1 << 0,
        Write = 1 << 1,
        Execute = 1 << 2,
        Map = 1 << 3,
        Grant = 1 << 4,
        Transfer = 1 << 5,
        Manage = 1 << 6,
        AllVmo = Read | Write | Execute | Map | Grant | Transfer | Manage,
        AllTask = Map | Manage | Transfer | Grant
    }

    [Flags]
    internal enum MapProt : uint
    {
        None = 0,
        Read = 1 << 0,
        Write = 1 << 1,
        Execute = 1 << 2
    }

    [Flags]
    internal enum TaskFlags : uint
    {
        None = 0,
        FreezeOnFault = 1 << 0
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct CapabilitySlot
    {
        internal uint Generation;
        internal uint ObjectId;
        internal ObjectKind Kind;
        internal RightsMask Rights;
        internal byte IsDerivedGrant;
        internal byte Reserved;
        internal uint Padding;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FaultRecord
    {
        internal ulong FaultingTask;
        internal uint FaultKind;
        internal uint ExtraCode;
        internal ulong FaultRip;
        internal ulong FaultAddress;
        internal ulong FrozenStateHandle;
    }

    internal static class HandleCodec
    {
        internal static ulong Pack(uint generation, RightsMask rights, ObjectKind kind, uint slotIndex)
        {
            return ((ulong)generation << 32)
                 | ((ulong)(byte)rights << 24)
                 | (((ulong)(byte)kind & 0xFUL) << 20)
                 | ((ulong)slotIndex & 0xFFFFFUL);
        }

        internal static uint GetGeneration(ulong handle) => (uint)(handle >> 32);
        internal static RightsMask GetRights(ulong handle) => (RightsMask)(byte)((handle >> 24) & 0xFFUL);
        internal static ObjectKind GetKind(ulong handle) => (ObjectKind)(byte)((handle >> 20) & 0xFUL);
        internal static uint GetSlotIndex(ulong handle) => (uint)(handle & 0xFFFFFUL);
    }
}
