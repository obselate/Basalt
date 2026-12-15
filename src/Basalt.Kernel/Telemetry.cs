using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Sync;

namespace Basalt.Kernel
{
    /// <summary>Emits atomic machine-parseable key-value telemetry records over COM1 serial output.</summary>
    internal static unsafe class Telemetry
    {
        /// <summary>Lock token held between <see cref="Begin"/> and <see cref="End"/> for atomic line output.</summary>
        private static SpinLockToken _activeToken;

        /// <summary>True while <see cref="SerialCom1.SerialLock"/> is held for the current telemetry line.</summary>
        private static bool _activeLocked;

        /// <summary>Acquires <see cref="SerialCom1.SerialLock"/> and starts a structured telemetry line.</summary>
        /// <param name="stage">Logical stage identifier such as boot, stage1, or stage2.</param>
        /// <param name="gate">Specific verification gate or checkpoint name.</param>
        /// <param name="status">Outcome tag, normally pass or fail.</param>
        internal static void Begin(string stage, string gate, string status)
        {
            if (!SerialCom1.IsPresent)
            {
                _activeLocked = false;
                return;
            }
            fixed (TicketSpinLock* lk = &SerialCom1.SerialLock)
            {
                _activeToken = IrqSpinLock.Acquire(lk, LockRank.SerialTelemetry);
            }
            _activeLocked = true;
            SerialCom1.WriteUnlocked("@EVENT stage=");
            SerialCom1.WriteUnlocked(stage);
            SerialCom1.WriteUnlocked(" gate=");
            SerialCom1.WriteUnlocked(gate);
            SerialCom1.WriteUnlocked(" status=");
            SerialCom1.WriteUnlocked(status);
        }

        /// <summary>Appends a decimal key-value field to the currently locked telemetry line.</summary>
        /// <param name="key">Field name.</param>
        /// <param name="value">Unsigned 64-bit decimal value.</param>
        internal static void FieldDec(string key, ulong value)
        {
            if (!_activeLocked)
            {
                return;
            }
            SerialCom1.WriteUnlocked(" ");
            SerialCom1.WriteUnlocked(key);
            SerialCom1.WriteUnlocked("=");
            SerialCom1.WriteDecUnlocked(value);
        }

        /// <summary>Appends a hexadecimal key-value field to the currently locked telemetry line.</summary>
        /// <param name="key">Field name.</param>
        /// <param name="value">Unsigned 64-bit hexadecimal value.</param>
        internal static void FieldHex(string key, ulong value)
        {
            if (!_activeLocked)
            {
                return;
            }
            SerialCom1.WriteUnlocked(" ");
            SerialCom1.WriteUnlocked(key);
            SerialCom1.WriteUnlocked("=");
            SerialCom1.WriteHexUnlocked(value);
        }

        /// <summary>Appends a string key-value field to the currently locked telemetry line.</summary>
        /// <param name="key">Field name.</param>
        /// <param name="value">String field value without spaces.</param>
        internal static void FieldStr(string key, string value)
        {
            if (!_activeLocked)
            {
                return;
            }
            SerialCom1.WriteUnlocked(" ");
            SerialCom1.WriteUnlocked(key);
            SerialCom1.WriteUnlocked("=");
            SerialCom1.WriteUnlocked(value);
        }

        /// <summary>Terminates the telemetry line with CRLF and releases <see cref="SerialCom1.SerialLock"/>.</summary>
        internal static void End()
        {
            if (!_activeLocked)
            {
                return;
            }
            SerialCom1.WriteByteUnlocked((byte)'\r');
            SerialCom1.WriteByteUnlocked((byte)'\n');
            _activeLocked = false;
            fixed (TicketSpinLock* lk = &SerialCom1.SerialLock)
            {
                IrqSpinLock.Release(lk, _activeToken);
            }
        }

        /// <summary>Emits a complete structured event for a double-entry kernel audit report.</summary>
        /// <param name="stage">Logical stage name.</param>
        /// <param name="gate">Audit checkpoint name.</param>
        /// <param name="report">Audit report produced by <see cref="KernelAudit.VerifyAll"/>.</param>
        internal static void EmitAudit(string stage, string gate, in AuditReport report)
        {
            Begin(stage, gate, report.Passed ? "pass" : "fail");
            FieldDec("total", report.TotalFrames);
            FieldDec("free", report.FreeReported);
            FieldDec("popcount", report.FreeBitmapPopcount);
            FieldDec("ktables", report.KernelTableFrames);
            FieldDec("cpu", report.CpuFrames);
            FieldDec("tasks", report.TaskFrames);
            FieldDec("threads", report.ThreadFrames);
            FieldDec("vmos", report.VmoFrames);
            FieldDec("iommu", report.IommuFrames);
            FieldDec("rwx", report.RwxViolations);
            FieldDec("sup", report.SupervisorBoundaryViolations);
            FieldDec("handles", report.HandleIntegrityViolations);
            FieldDec("delta", report.FrameAccountingDelta);
            End();
        }
    }
}
