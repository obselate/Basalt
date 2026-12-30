using Basalt.Kernel.Arch;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Sync;

namespace Basalt.Kernel
{
    /// <summary>Emits atomic machine-parseable key-value telemetry records over the active architecture serial UART.</summary>
    internal static unsafe class Telemetry
    {
        /// <summary>Lock token held between <see cref="Begin"/> and <see cref="End"/> for atomic line output.</summary>
        private static SpinLockToken _activeToken;

        /// <summary>True while the serial telemetry spinlock is held for the current telemetry line.</summary>
        private static bool _activeLocked;

        /// <summary>Acquires the serial telemetry spinlock and starts a structured telemetry line.</summary>
        /// <param name="stage">Logical stage identifier such as boot, early_boot, or memory_caps.</param>
        /// <param name="gate">Specific verification gate or checkpoint name.</param>
        /// <param name="status">Outcome tag, normally pass or fail.</param>
        internal static void Begin(string stage, string gate, string status)
        {
            if (!ArchHal.SerialIsPresent)
            {
                _activeLocked = false;
                return;
            }
            _activeToken = IrqSpinLock.Acquire(ArchHal.GetSerialLock(), LockRank.SerialTelemetry);
            _activeLocked = true;
            ArchHal.SerialWriteUnlocked("@EVENT stage=");
            ArchHal.SerialWriteUnlocked(stage);
            ArchHal.SerialWriteUnlocked(" gate=");
            ArchHal.SerialWriteUnlocked(gate);
            ArchHal.SerialWriteUnlocked(" status=");
            ArchHal.SerialWriteUnlocked(status);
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
            ArchHal.SerialWriteUnlocked(" ");
            ArchHal.SerialWriteUnlocked(key);
            ArchHal.SerialWriteUnlocked("=");
            ArchHal.SerialWriteDecUnlocked(value);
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
            ArchHal.SerialWriteUnlocked(" ");
            ArchHal.SerialWriteUnlocked(key);
            ArchHal.SerialWriteUnlocked("=");
            ArchHal.SerialWriteHexUnlocked(value);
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
            ArchHal.SerialWriteUnlocked(" ");
            ArchHal.SerialWriteUnlocked(key);
            ArchHal.SerialWriteUnlocked("=");
            ArchHal.SerialWriteUnlocked(value);
        }

        /// <summary>Terminates the telemetry line with CRLF and releases the serial telemetry spinlock.</summary>
        internal static void End()
        {
            if (!_activeLocked)
            {
                return;
            }
            ArchHal.SerialWriteByteUnlocked((byte)'\r');
            ArchHal.SerialWriteByteUnlocked((byte)'\n');
            _activeLocked = false;
            IrqSpinLock.Release(ArchHal.GetSerialLock(), _activeToken);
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
            FieldDec("ktables", report.KernelTableFrames + report.IpcFrames);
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
