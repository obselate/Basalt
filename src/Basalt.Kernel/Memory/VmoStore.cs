using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Memory
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct VmoMappingEntry
    {
        internal uint Active;
        internal uint TaskId;
        internal ulong UserVirt;
        internal uint PageCount;
        internal byte IsDerivedGrant;
        internal byte Pad0;
        internal ushort Pad1;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct VmoDerivedHandleEntry
    {
        internal uint Active;
        internal uint TaskId;
        internal uint SlotIndex;
        internal uint Pad;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct VmoObject
    {
        internal uint Active;
        internal uint OwnerTaskId;
        internal ulong ByteSize;
        internal uint PageCount;
        internal uint Revoked;
        internal ulong FrameListPhys;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct VmoTableStorage
    {
        internal fixed byte Bytes[64 * 32];
    }

    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct VmoMappingStorage
    {
        internal fixed byte Bytes[64 * 16 * 24];
    }

    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct VmoDerivedStorage
    {
        internal fixed byte Bytes[64 * 16 * 16];
    }

    internal static unsafe class VmoStore
    {
        private const int MaxVmos = 64;
        private const int MaxMappingsPerVmo = 16;
        private const int MaxDerivedPerVmo = 16;
        private const ulong Page4K = 0x1000UL;
        private const uint MaxPagesPerVmo = 512;

        internal static VmoTableStorage Vmos;
        internal static VmoMappingStorage Mappings;
        internal static VmoDerivedStorage DerivedHandles;

        private static VmoObject* GetVmoPtr(uint vmoId)
        {
            fixed (VmoTableStorage* storage = &Vmos)
            {
                return ((VmoObject*)storage->Bytes) + vmoId;
            }
        }

        private static VmoMappingEntry* GetMappingsPtr(uint vmoId)
        {
            fixed (VmoMappingStorage* storage = &Mappings)
            {
                return ((VmoMappingEntry*)storage->Bytes) + (vmoId * MaxMappingsPerVmo);
            }
        }

        private static VmoDerivedHandleEntry* GetDerivedPtr(uint vmoId)
        {
            fixed (VmoDerivedStorage* storage = &DerivedHandles)
            {
                return ((VmoDerivedHandleEntry*)storage->Bytes) + (vmoId * MaxDerivedPerVmo);
            }
        }

        internal static void Reset()
        {
            fixed (VmoTableStorage* s = &Vmos)
            {
                for (int i = 0; i < MaxVmos * sizeof(VmoObject); i++)
                {
                    s->Bytes[i] = 0;
                }
            }
            fixed (VmoMappingStorage* s = &Mappings)
            {
                for (int i = 0; i < MaxVmos * MaxMappingsPerVmo * sizeof(VmoMappingEntry); i++)
                {
                    s->Bytes[i] = 0;
                }
            }
            fixed (VmoDerivedStorage* s = &DerivedHandles)
            {
                for (int i = 0; i < MaxVmos * MaxDerivedPerVmo * sizeof(VmoDerivedHandleEntry); i++)
                {
                    s->Bytes[i] = 0;
                }
            }
        }

        internal static KernelStatus Create(TaskControlBlock* caller, ulong byteLength, ulong flags, out ulong outHandle)
        {
            outHandle = 0;
            if (byteLength == 0 || flags != 0 || byteLength > (MaxPagesPerVmo * Page4K))
            {
                return KernelStatus.InvalidArgument;
            }

            uint pageCount = (uint)((byteLength + Page4K - 1) >> 12);
            if (pageCount == 0 || pageCount > MaxPagesPerVmo)
            {
                return KernelStatus.InvalidArgument;
            }

            int freeId = -1;
            for (int i = 0; i < MaxVmos; i++)
            {
                if (GetVmoPtr((uint)i)->Active == 0)
                {
                    freeId = i;
                    break;
                }
            }
            if (freeId < 0)
            {
                return KernelStatus.OutOfMemory;
            }

            ulong frameListPhys = PhysicalAllocator.AllocZeroFrame4K();
            if (frameListPhys == 0)
            {
                return KernelStatus.OutOfMemory;
            }

            ulong* frameList = (ulong*)PhysicalAllocator.PhysToVirt(frameListPhys);
            for (uint p = 0; p < pageCount; p++)
            {
                ulong frame = PhysicalAllocator.AllocZeroFrame4K();
                if (frame == 0)
                {
                    for (uint k = 0; k < p; k++)
                    {
                        PhysicalAllocator.FreeFrame4K(frameList[k]);
                    }
                    PhysicalAllocator.FreeFrame4K(frameListPhys);
                    return KernelStatus.OutOfMemory;
                }
                frameList[p] = frame;
            }

            if (!TaskManager.TryInsertHandle(caller, ObjectKind.Vmo, RightsMask.AllVmo, (uint)freeId, 0, out ulong handle, out _))
            {
                for (uint p = 0; p < pageCount; p++)
                {
                    PhysicalAllocator.FreeFrame4K(frameList[p]);
                }
                PhysicalAllocator.FreeFrame4K(frameListPhys);
                return KernelStatus.OutOfMemory;
            }

            VmoObject* vmo = GetVmoPtr((uint)freeId);
            vmo->Active = 1;
            vmo->OwnerTaskId = caller->TaskId;
            vmo->ByteSize = (ulong)pageCount * Page4K;
            vmo->PageCount = pageCount;
            vmo->Revoked = 0;
            vmo->FrameListPhys = frameListPhys;

            outHandle = handle;
            return KernelStatus.Ok;
        }

        internal static KernelStatus Map(
            TaskControlBlock* caller,
            ulong taskHandle,
            ulong vmoHandle,
            ulong vaddrHint,
            ulong offset,
            ulong length,
            MapProt prot,
            out ulong outMappedVaddr)
        {
            outMappedVaddr = 0;

            bool wantWrite = (prot & MapProt.Write) != 0;
            bool wantExec = (prot & MapProt.Execute) != 0;
            bool wantRead = (prot & MapProt.Read) != 0;

            if (wantWrite && wantExec)
            {
                return KernelStatus.WxViolation;
            }
            if (!wantRead && !wantWrite && !wantExec)
            {
                return KernelStatus.InvalidArgument;
            }

            TaskControlBlock* targetTask;
            if (taskHandle == 0)
            {
                targetTask = caller;
            }
            else
            {
                if (!TaskManager.TryResolveHandle(caller, taskHandle, ObjectKind.Task, out CapabilitySlot* taskSlot))
                {
                    return KernelStatus.InvalidHandle;
                }
                if ((taskSlot->Rights & RightsMask.Map) == 0)
                {
                    return KernelStatus.AccessDenied;
                }
                targetTask = TaskManager.GetTaskById(taskSlot->ObjectId);
                if (targetTask == null || targetTask->State == TaskState.Free || targetTask->State == TaskState.Killed)
                {
                    return KernelStatus.InvalidHandle;
                }
            }

            if (!TaskManager.TryResolveHandle(caller, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* vmoSlot))
            {
                return KernelStatus.InvalidHandle;
            }

            if ((vmoSlot->Rights & RightsMask.Map) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            if (wantRead && (vmoSlot->Rights & RightsMask.Read) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            if (wantWrite && (vmoSlot->Rights & RightsMask.Write) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            if (wantExec && (vmoSlot->Rights & RightsMask.Execute) == 0)
            {
                return KernelStatus.AccessDenied;
            }

            VmoObject* vmo = GetVmoPtr(vmoSlot->ObjectId);
            if (vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            if (vmo->Revoked != 0 && vmoSlot->IsDerivedGrant != 0)
            {
                return KernelStatus.Revoked;
            }

            if ((vaddrHint & (Page4K - 1)) != 0 || (offset & (Page4K - 1)) != 0 || (length & (Page4K - 1)) != 0 || length == 0)
            {
                return KernelStatus.InvalidArgument;
            }
            if (offset > vmo->ByteSize || length > vmo->ByteSize - offset)
            {
                return KernelStatus.InvalidArgument;
            }
            if (vaddrHint < PageTables.UserVirtMin || vaddrHint + length > 0x0000_7FFF_0000_0000UL || vaddrHint + length < vaddrHint)
            {
                return KernelStatus.InvalidArgument;
            }

            uint startPage = (uint)(offset >> 12);
            uint pageCount = (uint)(length >> 12);
            ulong* frameList = (ulong*)PhysicalAllocator.PhysToVirt(vmo->FrameListPhys);

            VmoMappingEntry* mappings = GetMappingsPtr(vmoSlot->ObjectId);
            int mapIdx = -1;
            for (int i = 0; i < MaxMappingsPerVmo; i++)
            {
                if (mappings[i].Active == 0)
                {
                    mapIdx = i;
                    break;
                }
            }
            if (mapIdx < 0)
            {
                return KernelStatus.OutOfMemory;
            }

            for (uint p = 0; p < pageCount; p++)
            {
                ulong vaddr = vaddrHint + ((ulong)p * Page4K);
                if (!PageTables.MapUser4K(targetTask->Pml4Physical, vaddr, frameList[startPage + p], wantWrite, wantExec))
                {
                    for (uint k = 0; k < p; k++)
                    {
                        PageTables.UnmapUser4K(targetTask->Pml4Physical, vaddrHint + ((ulong)k * Page4K));
                    }
                    return KernelStatus.OutOfMemory;
                }
            }

            mappings[mapIdx].Active = 1;
            mappings[mapIdx].TaskId = targetTask->TaskId;
            mappings[mapIdx].UserVirt = vaddrHint;
            mappings[mapIdx].PageCount = pageCount;
            mappings[mapIdx].IsDerivedGrant = vmoSlot->IsDerivedGrant;

            outMappedVaddr = vaddrHint;
            return KernelStatus.Ok;
        }

        internal static KernelStatus Grant(TaskControlBlock* caller, ulong vmoHandle, RightsMask restrictedRights, out ulong outDerivedHandle)
        {
            outDerivedHandle = 0;
            if (!TaskManager.TryResolveHandle(caller, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* sourceSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((sourceSlot->Rights & RightsMask.Grant) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            if (((byte)restrictedRights & ~(byte)sourceSlot->Rights) != 0)
            {
                return KernelStatus.AccessDenied;
            }

            uint vmoId = sourceSlot->ObjectId;
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }

            VmoDerivedHandleEntry* derived = GetDerivedPtr(vmoId);
            int dIdx = -1;
            for (int i = 0; i < MaxDerivedPerVmo; i++)
            {
                if (derived[i].Active == 0)
                {
                    dIdx = i;
                    break;
                }
            }
            if (dIdx < 0)
            {
                return KernelStatus.OutOfMemory;
            }

            if (!TaskManager.TryInsertHandle(caller, ObjectKind.Vmo, restrictedRights, vmoId, 1, out ulong newHandle, out uint newSlotIndex))
            {
                return KernelStatus.OutOfMemory;
            }

            derived[dIdx].Active = 1;
            derived[dIdx].TaskId = caller->TaskId;
            derived[dIdx].SlotIndex = newSlotIndex;

            outDerivedHandle = newHandle;
            return KernelStatus.Ok;
        }

        internal static KernelStatus Revoke(TaskControlBlock* caller, ulong vmoHandle)
        {
            if (!TaskManager.TryResolveHandle(caller, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* slot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((slot->Rights & RightsMask.Manage) == 0 || slot->IsDerivedGrant != 0)
            {
                return KernelStatus.AccessDenied;
            }

            uint vmoId = slot->ObjectId;
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }

            vmo->Revoked = 1;

            VmoMappingEntry* mappings = GetMappingsPtr(vmoId);
            for (int i = 0; i < MaxMappingsPerVmo; i++)
            {
                if (mappings[i].Active == 0 || mappings[i].IsDerivedGrant == 0)
                {
                    continue;
                }
                TaskControlBlock* targetTask = TaskManager.GetTaskById(mappings[i].TaskId);
                if (targetTask != null && targetTask->Pml4Physical != 0)
                {
                    for (uint p = 0; p < mappings[i].PageCount; p++)
                    {
                        PageTables.UnmapUser4K(targetTask->Pml4Physical, mappings[i].UserVirt + ((ulong)p * Page4K));
                    }
                }
                mappings[i].Active = 0;
            }

            VmoDerivedHandleEntry* derived = GetDerivedPtr(vmoId);
            for (int i = 0; i < MaxDerivedPerVmo; i++)
            {
                if (derived[i].Active == 0)
                {
                    continue;
                }
                TaskControlBlock* holder = TaskManager.GetTaskById(derived[i].TaskId);
                if (holder != null)
                {
                    TaskManager.InvalidateHandleSlot(holder, derived[i].SlotIndex);
                }
                derived[i].Active = 0;
            }

            CpuNative.WriteCr3(CpuNative.ReadCr3());
            return KernelStatus.Ok;
        }

        internal static void RemoveTaskReferences(uint taskId)
        {
            for (uint v = 0; v < MaxVmos; v++)
            {
                VmoObject* vmo = GetVmoPtr(v);
                if (vmo->Active == 0)
                {
                    continue;
                }
                VmoMappingEntry* mappings = GetMappingsPtr(v);
                for (int i = 0; i < MaxMappingsPerVmo; i++)
                {
                    if (mappings[i].Active != 0 && mappings[i].TaskId == taskId)
                    {
                        mappings[i].Active = 0;
                    }
                }
                VmoDerivedHandleEntry* derived = GetDerivedPtr(v);
                for (int i = 0; i < MaxDerivedPerVmo; i++)
                {
                    if (derived[i].Active != 0 && derived[i].TaskId == taskId)
                    {
                        derived[i].Active = 0;
                    }
                }
            }
        }

        internal static void DestroyOwnedByTask(uint ownerTaskId)
        {
            for (uint v = 0; v < MaxVmos; v++)
            {
                VmoObject* vmo = GetVmoPtr(v);
                if (vmo->Active == 0 || vmo->OwnerTaskId != ownerTaskId)
                {
                    continue;
                }

                VmoMappingEntry* mappings = GetMappingsPtr(v);
                for (int i = 0; i < MaxMappingsPerVmo; i++)
                {
                    if (mappings[i].Active == 0)
                    {
                        continue;
                    }
                    TaskControlBlock* targetTask = TaskManager.GetTaskById(mappings[i].TaskId);
                    if (targetTask != null && targetTask->Pml4Physical != 0)
                    {
                        for (uint p = 0; p < mappings[i].PageCount; p++)
                        {
                            PageTables.UnmapUser4K(targetTask->Pml4Physical, mappings[i].UserVirt + ((ulong)p * Page4K));
                        }
                    }
                    mappings[i].Active = 0;
                }

                VmoDerivedHandleEntry* derived = GetDerivedPtr(v);
                for (int i = 0; i < MaxDerivedPerVmo; i++)
                {
                    if (derived[i].Active == 0)
                    {
                        continue;
                    }
                    TaskControlBlock* holder = TaskManager.GetTaskById(derived[i].TaskId);
                    if (holder != null)
                    {
                        TaskManager.InvalidateHandleSlot(holder, derived[i].SlotIndex);
                    }
                    derived[i].Active = 0;
                }

                if (vmo->FrameListPhys != 0)
                {
                    ulong* frameList = (ulong*)PhysicalAllocator.PhysToVirt(vmo->FrameListPhys);
                    for (uint p = 0; p < vmo->PageCount; p++)
                    {
                        if (frameList[p] != 0)
                        {
                            PhysicalAllocator.FreeFrame4K(frameList[p]);
                        }
                    }
                    PhysicalAllocator.FreeFrame4K(vmo->FrameListPhys);
                }

                vmo->Active = 0;
                vmo->OwnerTaskId = 0;
                vmo->ByteSize = 0;
                vmo->PageCount = 0;
                vmo->Revoked = 0;
                vmo->FrameListPhys = 0;
            }
        }
    }
}
