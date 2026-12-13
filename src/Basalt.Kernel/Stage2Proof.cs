using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel
{
    internal static unsafe class Stage2Proof
    {
        private const ulong SharedReadVirt = 0x0000_0080_0020_0000UL;

        internal static bool Run()
        {
            TaskManager.Initialize();

            ulong baselineFrames = PhysicalAllocator.FreeFrameCount;

            ulong block2M = PhysicalAllocator.AllocZeroFrame2M();
            if (block2M == 0 || (block2M & 0x1F_FFFFUL) != 0)
            {
                SerialCom1.WriteLine("[FAIL] 2MiB frame allocation failed");
                return false;
            }
            ulong* block2MVirt = (ulong*)PhysicalAllocator.PhysToVirt(block2M);
            if (block2MVirt[0] != 0 || block2MVirt[(0x20_0000 / 8) - 1] != 0)
            {
                SerialCom1.WriteLine("[FAIL] 2MiB frame not zeroed");
                return false;
            }
            PhysicalAllocator.FreeFrame2M(block2M);
            if (PhysicalAllocator.FreeFrameCount != baselineFrames)
            {
                SerialCom1.WriteLine("[FAIL] 2MiB free accounting mismatch");
                return false;
            }
            SerialCom1.WriteLine("[BASALT] 2MiB frame alloc/free verified");

            TaskControlBlock* taskA = TaskManager.CreateRing3Task(
                TaskFlags.None,
                CpuNative.GetTaskAPayloadStart(),
                CpuNative.GetTaskAPayloadEnd() - CpuNative.GetTaskAPayloadStart());

            TaskControlBlock* taskB1 = TaskManager.CreateRing3Task(
                TaskFlags.None,
                CpuNative.GetTaskBWritePayloadStart(),
                CpuNative.GetTaskBWritePayloadEnd() - CpuNative.GetTaskBWritePayloadStart());

            TaskControlBlock* taskB2 = TaskManager.CreateRing3Task(
                TaskFlags.None,
                CpuNative.GetTaskBRevokePayloadStart(),
                CpuNative.GetTaskBRevokePayloadEnd() - CpuNative.GetTaskBRevokePayloadStart());

            TaskControlBlock* taskB3 = TaskManager.CreateRing3Task(
                TaskFlags.FreezeOnFault,
                CpuNative.GetTaskBRevokePayloadStart(),
                CpuNative.GetTaskBRevokePayloadEnd() - CpuNative.GetTaskBRevokePayloadStart());

            if (taskA == null || taskB1 == null || taskB2 == null || taskB3 == null)
            {
                SerialCom1.WriteLine("[FAIL] Failed to allocate Ring-3 Stage 2 tasks");
                return false;
            }

            if (!TaskManager.TryInsertHandle(taskA, ObjectKind.Task, RightsMask.AllTask, taskB1->TaskId, 0, out ulong capB1, out _) ||
                !TaskManager.TryInsertHandle(taskA, ObjectKind.Task, RightsMask.AllTask, taskB2->TaskId, 0, out ulong capB2, out _) ||
                !TaskManager.TryInsertHandle(taskA, ObjectKind.Task, RightsMask.AllTask, taskB3->TaskId, 0, out ulong capB3, out _))
            {
                SerialCom1.WriteLine("[FAIL] Failed to seed Task A handles");
                return false;
            }

            taskA->Context.Rdi = capB1;
            taskA->Context.Rsi = capB2;
            taskA->Context.R14 = capB3;

            TaskRunOutcome outA1 = TaskManager.RunTask(taskA);
            if (outA1 != TaskRunOutcome.Yielded)
            {
                SerialCom1.WriteLine("[FAIL] Task A phase 1 did not yield cleanly");
                return false;
            }
            SerialCom1.WriteLine("[BASALT] Ring-3 Task A VMO write + W^X/attenuation/trampoline checks ok");

            TaskRunOutcome outB1 = TaskManager.RunTask(taskB1);
            if (outB1 != TaskRunOutcome.KilledOnFault ||
                TaskManager.LastFault.FaultKind != 14 ||
                (TaskManager.LastFault.ExtraCode & 0x7u) != 0x7u ||
                TaskManager.LastFault.FaultAddress != SharedReadVirt ||
                TaskManager.LastFault.FrozenStateHandle != 0 ||
                taskB1->State != TaskState.Free)
            {
                SerialCom1.WriteLine("[FAIL] Task B1 read-only write #PF -> KillAndNotify check failed");
                return false;
            }
            SerialCom1.WriteLine("[BASALT] Ring-3 Task B1 zero-copy read + RO write #PF -> KillAndNotify");

            if (TaskManager.RunTask(taskB2) != TaskRunOutcome.Yielded ||
                TaskManager.RunTask(taskB3) != TaskRunOutcome.Yielded)
            {
                SerialCom1.WriteLine("[FAIL] Task B2/B3 pre-revoke zero-copy read failed");
                return false;
            }

            if (TaskManager.RunTask(taskA) != TaskRunOutcome.Yielded)
            {
                SerialCom1.WriteLine("[FAIL] Task A phase 2 VmoRevoke failed");
                return false;
            }

            TaskRunOutcome outB2 = TaskManager.RunTask(taskB2);
            if (outB2 != TaskRunOutcome.KilledOnFault ||
                TaskManager.LastFault.FaultKind != 14 ||
                (TaskManager.LastFault.ExtraCode & 0x7u) != 0x4u ||
                TaskManager.LastFault.FaultAddress != SharedReadVirt ||
                TaskManager.LastFault.FrozenStateHandle != 0 ||
                taskB2->State != TaskState.Free)
            {
                SerialCom1.WriteLine("[FAIL] Task B2 post-VmoRevoke #PF -> KillAndNotify failed");
                return false;
            }
            SerialCom1.WriteLine("[BASALT] Ring-3 Task B2 post-VmoRevoke read #PF -> KillAndNotify");

            ulong expectedFaultRip = TaskManager.UserCodeVirtAddr + CpuNative.GetTaskBRevokeFaultOffset();
            TaskRunOutcome outB3 = TaskManager.RunTask(taskB3);
            if (outB3 != TaskRunOutcome.FrozenOnFault ||
                taskB3->State != TaskState.Frozen ||
                TaskManager.LastFault.FrozenStateHandle == 0 ||
                TaskManager.LastFault.FaultKind != 14 ||
                TaskManager.LastFault.FaultAddress != SharedReadVirt ||
                TaskManager.LastFault.FaultRip != expectedFaultRip ||
                taskB3->FrozenTrapFrame.Rip != expectedFaultRip)
            {
                SerialCom1.WriteLine("[FAIL] Task B3 FreezeOnFault verification failed");
                return false;
            }

            SerialCom1.Write("[BASALT] Ring-3 Task B3 FreezeOnFault suspended at rip=");
            SerialCom1.WriteHex(taskB3->FrozenTrapFrame.Rip);
            SerialCom1.Write(" token=");
            SerialCom1.WriteHex(TaskManager.LastFault.FrozenStateHandle);
            SerialCom1.WriteLine("");

            TaskManager.DestroyTask(taskB3);
            TaskManager.DestroyTask(taskA);

            ulong leaked = baselineFrames > PhysicalAllocator.FreeFrameCount
                ? (baselineFrames - PhysicalAllocator.FreeFrameCount)
                : (PhysicalAllocator.FreeFrameCount - baselineFrames);

            if (leaked != 0)
            {
                SerialCom1.Write("[FAIL] Stage 2 frame leak detected: ");
                SerialCom1.WriteDec(leaked);
                SerialCom1.WriteLine(" frames");
                return false;
            }

            SerialCom1.WriteLine("[BASALT] Stage 2 frame accounting exact (leaked=0)");
            return true;
        }
    }
}
