using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;

namespace Basalt.Kernel
{
    /// <summary>Emits machine-parseable key-value telemetry records over COM1 serial output.</summary>
    internal static class Telemetry
    {
        /// <summary>Starts a structured telemetry line with mandatory stage, gate, and status fields.</summary>
        /// <param name="stage">Logical stage identifier such as boot, stage1, or stage2.</param>
        /// <param name="gate">Specific verification gate or checkpoint name.</param>
        /// <param name="status">Outcome tag, normally pass or fail.</param>
        internal static void Begin(string stage, string gate, string status)
        {
            SerialCom1.Write("@EVENT stage=");
            SerialCom1.Write(stage);
            SerialCom1.Write(" gate=");
            SerialCom1.Write(gate);
            SerialCom1.Write(" status=");
            SerialCom1.Write(status);
        }

        /// <summary>Appends a decimal key-value field to the current telemetry line.</summary>
        /// <param name="key">Field name.</param>
        /// <param name="value">Unsigned 64-bit decimal value.</param>
        internal static void FieldDec(string key, ulong value)
        {
            SerialCom1.Write(" ");
            SerialCom1.Write(key);
            SerialCom1.Write("=");
            SerialCom1.WriteDec(value);
        }

        /// <summary>Appends a hexadecimal key-value field to the current telemetry line.</summary>
        /// <param name="key">Field name.</param>
        /// <param name="value">Unsigned 64-bit hexadecimal value.</param>
        internal static void FieldHex(string key, ulong value)
        {
            SerialCom1.Write(" ");
            SerialCom1.Write(key);
            SerialCom1.Write("=");
            SerialCom1.WriteHex(value);
        }

        /// <summary>Appends a string key-value field to the current telemetry line.</summary>
        /// <param name="key">Field name.</param>
        /// <param name="value">String field value without spaces.</param>
        internal static void FieldStr(string key, string value)
        {
            SerialCom1.Write(" ");
            SerialCom1.Write(key);
            SerialCom1.Write("=");
            SerialCom1.Write(value);
        }

        /// <summary>Terminates the current telemetry line with CRLF.</summary>
        internal static void End()
        {
            SerialCom1.WriteByte((byte)'\r');
            SerialCom1.WriteByte((byte)'\n');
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
            FieldDec("tasks", report.TaskFrames);
            FieldDec("vmos", report.VmoFrames);
            FieldDec("rwx", report.RwxViolations);
            FieldDec("sup", report.SupervisorBoundaryViolations);
            FieldDec("handles", report.HandleIntegrityViolations);
            FieldDec("delta", report.FrameAccountingDelta);
            End();
        }
    }
}
