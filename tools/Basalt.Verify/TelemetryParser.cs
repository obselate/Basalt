using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;

namespace Basalt.Verify
{
    /// <summary>Represents one parsed @EVENT key-value telemetry record emitted over COM1.</summary>
    internal sealed class TelemetryEvent
    {
        /// <summary>Initializes a new <see cref="TelemetryEvent"/> with its parsed key-value fields.</summary>
        /// <param name="fields">Case-sensitive dictionary of parsed key-value tokens.</param>
        internal TelemetryEvent(Dictionary<string, string> fields)
        {
            Fields = fields;
        }

        /// <summary>Gets the dictionary of key-value pairs parsed from the telemetry line.</summary>
        internal Dictionary<string, string> Fields { get; }

        /// <summary>Gets the stage field value, or an empty string if absent.</summary>
        internal string Stage => Fields.TryGetValue("stage", out string? val) ? val : string.Empty;

        /// <summary>Gets the gate field value, or an empty string if absent.</summary>
        internal string Gate => Fields.TryGetValue("gate", out string? val) ? val : string.Empty;

        /// <summary>Gets the status field value, or an empty string if absent.</summary>
        internal string Status => Fields.TryGetValue("status", out string? val) ? val : string.Empty;

        /// <summary>Parses a required unsigned 64-bit decimal or hexadecimal field value.</summary>
        /// <param name="key">Telemetry field key.</param>
        /// <returns>The parsed 64-bit unsigned integer.</returns>
        internal ulong GetUInt64(string key)
        {
            if (!Fields.TryGetValue(key, out string? raw))
            {
                throw new InvalidOperationException($"Missing field '{key}' in @EVENT {Stage}/{Gate}");
            }
            if (raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                return ulong.Parse(raw.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            }
            return ulong.Parse(raw, CultureInfo.InvariantCulture);
        }

        /// <summary>Retrieves a required string field value.</summary>
        /// <param name="key">Telemetry field key.</param>
        /// <returns>The raw string value.</returns>
        internal string GetString(string key)
        {
            if (!Fields.TryGetValue(key, out string? raw))
            {
                throw new InvalidOperationException($"Missing field '{key}' in @EVENT {Stage}/{Gate}");
            }
            return raw;
        }
    }

    /// <summary>Parses @EVENT lines from COM1 serial logs and resolves required telemetry records.</summary>
    internal static class TelemetryParser
    {
        /// <summary>Parses all @EVENT lines from serial output into structured <see cref="TelemetryEvent"/> objects.</summary>
        /// <param name="serialOutput">Complete serial log text.</param>
        /// <returns>List of parsed telemetry events in emission order.</returns>
        internal static List<TelemetryEvent> Parse(string serialOutput)
        {
            var result = new List<TelemetryEvent>();
            var seenEvents = new HashSet<string>(StringComparer.Ordinal);
            using var reader = new StringReader(serialOutput);
            string? line;
            while ((line = reader.ReadLine()) != null)
            {
                string trimmed = line.Trim();
                if (!trimmed.StartsWith("@EVENT ", StringComparison.Ordinal))
                {
                    continue;
                }
                var fields = new Dictionary<string, string>(StringComparer.Ordinal);
                string[] parts = trimmed.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                for (int i = 1; i < parts.Length; i++)
                {
                    int eq = parts[i].IndexOf('=');
                    if (eq > 0 && eq < parts[i].Length - 1)
                    {
                        string key = parts[i].Substring(0, eq);
                        string val = parts[i].Substring(eq + 1);
                        if (!fields.TryAdd(key, val))
                        {
                            throw new InvalidOperationException($"Duplicate telemetry key '{key}' in line: {trimmed}");
                        }
                    }
                }
                var ev = new TelemetryEvent(fields);
                string eventId = $"{ev.Stage}/{ev.Gate}";
                if (!seenEvents.Add(eventId))
                {
                    throw new InvalidOperationException($"Duplicate @EVENT record detected for {eventId}");
                }
                result.Add(ev);
            }
            return result;
        }

        /// <summary>Finds the first telemetry event matching stage and gate, or null if absent.</summary>
        /// <param name="events">Parsed event list.</param>
        /// <param name="stage">Stage field value.</param>
        /// <param name="gate">Gate field value.</param>
        /// <returns>The matching <see cref="TelemetryEvent"/> or null.</returns>
        internal static TelemetryEvent? Find(List<TelemetryEvent> events, string stage, string gate)
        {
            for (int i = 0; i < events.Count; i++)
            {
                if (events[i].Stage == stage && events[i].Gate == gate)
                {
                    return events[i];
                }
            }
            return null;
        }

        /// <summary>Finds a required telemetry event and asserts that its status equals pass.</summary>
        /// <param name="events">Parsed event list.</param>
        /// <param name="stage">Required stage value.</param>
        /// <param name="gate">Required gate value.</param>
        /// <returns>The validated passing <see cref="TelemetryEvent"/>.</returns>
        internal static TelemetryEvent RequirePass(List<TelemetryEvent> events, string stage, string gate)
        {
            TelemetryEvent ev = Find(events, stage, gate)
                ?? throw new InvalidOperationException($"Missing required @EVENT stage={stage} gate={gate}");
            if (ev.Status != "pass")
            {
                throw new InvalidOperationException($"@EVENT stage={stage} gate={gate} reported status={ev.Status}");
            }
            return ev;
        }
    }
}
