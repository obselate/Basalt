using System.Runtime.InteropServices;

namespace Basalt.Kernel.Uefi
{
    /// <summary>Defines durable A/B Base OS boot-slot lifecycle states persisted in `\EFI\BOOT\BASALT.SLOT`.</summary>
    internal enum BootSlotLifecycleState : uint
    {
        /// <summary>Primary `\EFI\BASALT` slot is confirmed healthy and active.</summary>
        Confirmed = 0u,

        /// <summary>A verified update is staged in `\EFI\BASALT.NEXT` awaiting its first trial boot.</summary>
        TrialPending = 1u,

        /// <summary>A trial boot of `\EFI\BASALT.NEXT` is currently in progress prior to health confirmation.</summary>
        TrialBooting = 2u,

        /// <summary>A trial boot failed authentication, chainload, or health confirmation and reverted to `\EFI\BASALT`.</summary>
        RolledBack = 3u,

        /// <summary>A verified `\EFI\BASALT.NEXT` slot is being promoted atomically into `\EFI\BASALT`.</summary>
        Promoting = 4u
    }

    /// <summary>Defines the pre-execution boot-slot selection action computed from `\EFI\BOOT\BASALT.SLOT` and volatile handoff state.</summary>
    internal enum BootSlotAction : byte
    {
        /// <summary>Authenticate and boot primary `\EFI\BASALT`, falling back to `\EFI\BASALT.PREV`.</summary>
        BootPrimaryFallbackPrev = 0,

        /// <summary>Authenticate `\EFI\BASALT.NEXT`, decrement attempts, persist `TrialBooting`, and chainload it.</summary>
        ChainloadNextAsTrial = 1,

        /// <summary>Execute inside the already chainloaded `\EFI\BASALT.NEXT` trial or promoting kernel.</summary>
        BootNextSlotDirectly = 2,

        /// <summary>Persist `RolledBack`, then authenticate and boot primary `\EFI\BASALT` (or `\EFI\BASALT.PREV`).</summary>
        RollbackFailedTrial = 3,

        /// <summary>Authenticate `\EFI\BASALT.NEXT`, advance sequence while keeping `Promoting`, and chainload it to finish promotion.</summary>
        ChainloadNextForPromotion = 4
    }

    /// <summary>Represents the 512-byte CRC-32-protected A/B boot-slot state record stored in `\EFI\BOOT\BASALT.SLOT`.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct BasaltSlotRecord
    {
        /// <summary>Signature magic equal to <see cref="BasaltSlotState.ExpectedMagic"/> (`BSLTSLT1`).</summary>
        internal ulong Magic;

        /// <summary>On-disk format version (currently 1).</summary>
        internal uint Version;

        /// <summary>Current durable <see cref="BootSlotLifecycleState"/> value.</summary>
        internal BootSlotLifecycleState State;

        /// <summary>Monotonically incremented state-transition sequence number.</summary>
        internal ulong Sequence;

        /// <summary>Remaining trial boot attempts before automatic rollback.</summary>
        internal uint AttemptsRemaining;

        /// <summary>Reserved flags field (must be 0 in version 1).</summary>
        internal uint ReservedFlags;

        /// <summary>UNIX timestamp of the staged pending OTA update, or 0 for local updates.</summary>
        internal ulong PendingOtaStampSec;

        /// <summary>Highest confirmed Base OS OTA anti-rollback UNIX timestamp in seconds.</summary>
        internal ulong ConfirmedOtaStampSec;

        /// <summary>IEEE 802.3 CRC-32 checksum over bytes 0..507.</summary>
        internal uint Crc32;
    }

    /// <summary>Pure zero-allocation parser, serializer, and transition engine for `\EFI\BOOT\BASALT.SLOT`.</summary>
    internal static unsafe class BasaltSlotState
    {
        /// <summary>Exact byte length of the `\EFI\BOOT\BASALT.SLOT` state record.</summary>
        internal const int SlotRecordBytes = 512;

        /// <summary>Byte offset of the trailing IEEE 802.3 CRC-32 field.</summary>
        internal const int CrcOffset = 508;

        /// <summary>Expected 8-byte ASCII magic signature (`BSLTSLT1`).</summary>
        internal const ulong ExpectedMagic = 0x3154_4C53_544C_5342UL;

        /// <summary>Supported on-disk record format version.</summary>
        internal const uint ExpectedVersion = 1u;

        /// <summary>Computes the IEEE 802.3 CRC-32 (`0xEDB88320`) over <paramref name="byteLen"/> bytes at <paramref name="data"/>.</summary>
        /// <param name="data">Pointer to input bytes.</param>
        /// <param name="byteLen">Exact byte count.</param>
        /// <returns>Computed 32-bit CRC-32 value.</returns>
        internal static uint ComputeCrc32(byte* data, int byteLen)
        {
            uint crc = 0xFFFFFFFFu;
            if (data == null || byteLen <= 0)
            {
                return ~crc;
            }
            for (int i = 0; i < byteLen; i++)
            {
                crc ^= data[i];
                for (int bit = 0; bit < 8; bit++)
                {
                    uint mask = (uint)-(int)(crc & 1u);
                    crc = (crc >> 1) ^ (0xEDB88320u & mask);
                }
            }
            return ~crc;
        }

        /// <summary>Parses and validates a 512-byte `\EFI\BOOT\BASALT.SLOT` buffer.</summary>
        /// <param name="buf">Pointer to raw file bytes.</param>
        /// <param name="byteLen">Exact byte count read from disk.</param>
        /// <param name="record">Receives the validated slot record on success.</param>
        /// <returns>True when length, magic, version, lifecycle state, and CRC-32 are all valid.</returns>
        internal static bool TryParse(byte* buf, int byteLen, out BasaltSlotRecord record)
        {
            record = default;
            if (buf == null || byteLen != SlotRecordBytes)
            {
                return false;
            }
            uint storedCrc = ReadU32Le(buf + CrcOffset);
            uint actualCrc = ComputeCrc32(buf, CrcOffset);
            if (storedCrc != actualCrc)
            {
                return false;
            }
            ulong magic = ReadU64Le(buf + 0x00);
            uint version = ReadU32Le(buf + 0x08);
            uint stateRaw = ReadU32Le(buf + 0x0C);
            uint reservedFlags = ReadU32Le(buf + 0x1C);
            if (magic != ExpectedMagic || version != ExpectedVersion || stateRaw > (uint)BootSlotLifecycleState.Promoting || reservedFlags != 0u)
            {
                return false;
            }
            record.Magic = magic;
            record.Version = version;
            record.State = (BootSlotLifecycleState)stateRaw;
            record.Sequence = ReadU64Le(buf + 0x10);
            record.AttemptsRemaining = ReadU32Le(buf + 0x18);
            record.ReservedFlags = reservedFlags;
            record.PendingOtaStampSec = ReadU64Le(buf + 0x20);
            record.ConfirmedOtaStampSec = ReadU64Le(buf + 0x28);
            record.Crc32 = storedCrc;
            return true;
        }

        /// <summary>Serializes <paramref name="record"/> into a zero-padded 512-byte buffer with refreshed CRC-32.</summary>
        /// <param name="record">Source slot record fields.</param>
        /// <param name="dst512">Destination buffer of at least 512 bytes.</param>
        internal static void Serialize(in BasaltSlotRecord record, byte* dst512)
        {
            if (dst512 == null)
            {
                return;
            }
            for (int i = 0; i < SlotRecordBytes; i++)
            {
                dst512[i] = 0;
            }
            WriteU64Le(dst512 + 0x00, ExpectedMagic);
            WriteU32Le(dst512 + 0x08, ExpectedVersion);
            WriteU32Le(dst512 + 0x0C, (uint)record.State);
            WriteU64Le(dst512 + 0x10, record.Sequence);
            WriteU32Le(dst512 + 0x18, record.AttemptsRemaining);
            WriteU32Le(dst512 + 0x1C, record.ReservedFlags);
            WriteU64Le(dst512 + 0x20, record.PendingOtaStampSec);
            WriteU64Le(dst512 + 0x28, record.ConfirmedOtaStampSec);
            uint crc = ComputeCrc32(dst512, CrcOffset);
            WriteU32Le(dst512 + CrcOffset, crc);
        }

        /// <summary>Evaluates the pre-execution boot action and next durable slot record without side effects.</summary>
        /// <param name="hasSlotFile">True when `\EFI\BOOT\BASALT.SLOT` parsed cleanly.</param>
        /// <param name="current">Current parsed slot record (ignored when <paramref name="hasSlotFile"/> is false).</param>
        /// <param name="hasMatchingVolatileHandoff">True when UEFI BS-only `BasaltTrialHandoff` matched <see cref="BasaltSlotRecord.Sequence"/>.</param>
        /// <param name="action">Receives the required pre-execution boot action.</param>
        /// <param name="nextRecord">Receives the updated durable slot record when a state transition is required.</param>
        internal static void EvaluateBootAction(
            bool hasSlotFile,
            in BasaltSlotRecord current,
            bool hasMatchingVolatileHandoff,
            out BootSlotAction action,
            out BasaltSlotRecord nextRecord)
        {
            nextRecord = current;
            if (!hasSlotFile)
            {
                action = BootSlotAction.BootPrimaryFallbackPrev;
                return;
            }
            if (current.State == BootSlotLifecycleState.Confirmed || current.State == BootSlotLifecycleState.RolledBack)
            {
                action = BootSlotAction.BootPrimaryFallbackPrev;
                return;
            }
            if (current.State == BootSlotLifecycleState.TrialPending)
            {
                if (current.AttemptsRemaining > 0u)
                {
                    nextRecord.Magic = ExpectedMagic;
                    nextRecord.Version = ExpectedVersion;
                    nextRecord.State = BootSlotLifecycleState.TrialBooting;
                    nextRecord.AttemptsRemaining = current.AttemptsRemaining - 1u;
                    nextRecord.Sequence = current.Sequence + 1UL;
                    action = BootSlotAction.ChainloadNextAsTrial;
                    return;
                }
                nextRecord.Magic = ExpectedMagic;
                nextRecord.Version = ExpectedVersion;
                nextRecord.State = BootSlotLifecycleState.RolledBack;
                nextRecord.AttemptsRemaining = 0u;
                nextRecord.PendingOtaStampSec = 0UL;
                nextRecord.Sequence = current.Sequence + 1UL;
                action = BootSlotAction.RollbackFailedTrial;
                return;
            }
            if (current.State == BootSlotLifecycleState.TrialBooting)
            {
                if (hasMatchingVolatileHandoff)
                {
                    action = BootSlotAction.BootNextSlotDirectly;
                    return;
                }
                nextRecord.Magic = ExpectedMagic;
                nextRecord.Version = ExpectedVersion;
                nextRecord.State = BootSlotLifecycleState.RolledBack;
                nextRecord.AttemptsRemaining = 0u;
                nextRecord.PendingOtaStampSec = 0UL;
                nextRecord.Sequence = current.Sequence + 1UL;
                action = BootSlotAction.RollbackFailedTrial;
                return;
            }
            if (current.State == BootSlotLifecycleState.Promoting)
            {
                if (hasMatchingVolatileHandoff)
                {
                    action = BootSlotAction.BootNextSlotDirectly;
                    return;
                }
                nextRecord.Magic = ExpectedMagic;
                nextRecord.Version = ExpectedVersion;
                nextRecord.State = BootSlotLifecycleState.Promoting;
                nextRecord.Sequence = current.Sequence + 1UL;
                action = BootSlotAction.ChainloadNextForPromotion;
                return;
            }
            action = BootSlotAction.BootPrimaryFallbackPrev;
        }

        /// <summary>Creates a `RolledBack` successor record preserving the confirmed anti-rollback timestamp.</summary>
        /// <param name="current">Current slot record.</param>
        /// <returns>Updated record marked `RolledBack`.</returns>
        internal static BasaltSlotRecord CreateRolledBackRecord(in BasaltSlotRecord current)
        {
            BasaltSlotRecord next = current;
            next.Magic = ExpectedMagic;
            next.Version = ExpectedVersion;
            next.State = BootSlotLifecycleState.RolledBack;
            next.AttemptsRemaining = 0u;
            next.PendingOtaStampSec = 0UL;
            next.Sequence = current.Sequence + 1UL;
            return next;
        }

        /// <summary>Reads a little-endian 32-bit unsigned integer from <paramref name="ptr"/>.</summary>
        /// <param name="ptr">Readable byte pointer.</param>
        /// <returns>Decoded 32-bit unsigned value.</returns>
        private static uint ReadU32Le(byte* ptr)
        {
            return (uint)ptr[0] |
                   ((uint)ptr[1] << 8) |
                   ((uint)ptr[2] << 16) |
                   ((uint)ptr[3] << 24);
        }

        /// <summary>Reads a little-endian 64-bit unsigned integer from <paramref name="ptr"/>.</summary>
        /// <param name="ptr">Readable byte pointer.</param>
        /// <returns>Decoded 64-bit unsigned value.</returns>
        private static ulong ReadU64Le(byte* ptr)
        {
            return (ulong)ReadU32Le(ptr) | ((ulong)ReadU32Le(ptr + 4) << 32);
        }

        /// <summary>Writes a little-endian 32-bit unsigned integer to <paramref name="ptr"/>.</summary>
        /// <param name="ptr">Writable byte pointer.</param>
        /// <param name="value">Value to encode.</param>
        private static void WriteU32Le(byte* ptr, uint value)
        {
            ptr[0] = (byte)(value & 0xFFu);
            ptr[1] = (byte)((value >> 8) & 0xFFu);
            ptr[2] = (byte)((value >> 16) & 0xFFu);
            ptr[3] = (byte)((value >> 24) & 0xFFu);
        }

        /// <summary>Writes a little-endian 64-bit unsigned integer to <paramref name="ptr"/>.</summary>
        /// <param name="ptr">Writable byte pointer.</param>
        /// <param name="value">Value to encode.</param>
        private static void WriteU64Le(byte* ptr, ulong value)
        {
            WriteU32Le(ptr, (uint)(value & 0xFFFFFFFFu));
            WriteU32Le(ptr + 4, (uint)(value >> 32));
        }
    }
}
