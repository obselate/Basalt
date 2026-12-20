using System;
using Basalt.Sdk.Abi;

namespace Basalt.Sdk
{
    /// <summary>Safe Ring-3 tickless multi-handle wait helper wrapping Call 9 <see cref="BasaltAbi.WaitSetWait"/> and its 4 KB handle-array VMO.</summary>
    public sealed class WaitLoop : IDisposable
    {
        /// <summary>Maximum simultaneous capability handles permitted in one Ring-0 wait set.</summary>
        public const int MaxHandles = 16;

        /// <summary>4 KB VMO backing the Ring-0 wait-set handle array.</summary>
        private VmoBuffer _arrayVmo;

        /// <summary>Current count of handles queued in the active wait set.</summary>
        private int _count;

        /// <summary>Initializes a new wait loop backed by <paramref name="arrayVmo"/>.</summary>
        /// <param name="arrayVmo">Mapped 4 KB handle-array VMO.</param>
        private WaitLoop(VmoBuffer arrayVmo)
        {
            _arrayVmo = arrayVmo;
            _count = 0;
        }

        /// <summary>Gets the current number of handles registered in this wait set (0..16).</summary>
        public int Count => _count;

        /// <summary>Creates a new <see cref="WaitLoop"/> mapping its 4 KB handle-array VMO at <paramref name="virtualAddressHint"/>.</summary>
        /// <param name="virtualAddressHint">4 KB-aligned Ring-3 virtual address for the wait-set handle array.</param>
        /// <param name="loop">Receives the created <see cref="WaitLoop"/> on success, or null on failure.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        public static BasaltStatus Create(ulong virtualAddressHint, out WaitLoop loop)
        {
            loop = null;
            BasaltStatus st = VmoBuffer.CreateAndMap(4096UL, virtualAddressHint, MapProt.ReadWrite, out VmoBuffer vmo);
            if (st != BasaltStatus.Ok)
            {
                return st;
            }
            loop = new WaitLoop(vmo);
            return BasaltStatus.Ok;
        }

        /// <summary>Clears all handles registered in the active wait set.</summary>
        public void Clear()
        {
            _count = 0;
        }

        /// <summary>Appends a capability handle (Channel, IrqEvent, or Thread) to the active wait set. Use <see cref="EventPort"/> for more than 16 handles.</summary>
        /// <param name="handle">Non-zero waitable capability handle.</param>
        /// <returns>Zero-based index in the wait set, or -1 if invalid or full.</returns>
        public int AddHandle(ulong handle)
        {
            return TryAddHandle(handle, out int idx) ? idx : -1;
        }

        /// <summary>Attempts to append a capability handle to the active wait set without silently overflowing past <see cref="MaxHandles"/>.</summary>
        /// <param name="handle">Non-zero waitable capability handle.</param>
        /// <param name="index">Receives the zero-based slot index on success, or -1 on failure.</param>
        /// <returns>True when the handle was added, or false if invalid or full (use <see cref="EventPort"/> for larger sets).</returns>
        public bool TryAddHandle(ulong handle, out int index)
        {
            index = -1;
            if (_arrayVmo == null || handle == 0UL || _count >= MaxHandles)
            {
                return false;
            }
            int idx = _count;
            _arrayVmo.WriteUInt64((ulong)idx * 8UL, handle);
            _count = idx + 1;
            index = idx;
            return true;
        }

        /// <summary>Blocks ticklessly until any registered handle signals or <paramref name="timeoutTicks"/> elapses.</summary>
        /// <param name="timeoutTicks">Relative TSC tick timeout, 0 to poll, or <see cref="BasaltAbi.NoDeadline"/> to wait indefinitely.</param>
        /// <param name="signaledIndex">Receives the zero-based satisfied handle index when <see cref="BasaltStatus.Ok"/> is returned.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> returned by Call 9.</returns>
        public BasaltStatus WaitAny(ulong timeoutTicks, out int signaledIndex)
            => WaitInternal(WaitMode.Any, timeoutTicks, out signaledIndex);

        /// <summary>Blocks ticklessly until every registered handle is simultaneously signaled or <paramref name="timeoutTicks"/> elapses.</summary>
        /// <param name="timeoutTicks">Relative TSC tick timeout, 0 to poll, or <see cref="BasaltAbi.NoDeadline"/> to wait indefinitely.</param>
        /// <param name="signaledIndex">Receives 0 when all handles are satisfied.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> returned by Call 9.</returns>
        public BasaltStatus WaitAll(ulong timeoutTicks, out int signaledIndex)
            => WaitInternal(WaitMode.All, timeoutTicks, out signaledIndex);

        /// <summary>Sleeps the calling thread ticklessly for <paramref name="ticks"/> hardware counter ticks.</summary>
        /// <param name="ticks">Relative hardware tick duration.</param>
        public static void SleepTicks(ulong ticks)
        {
            if (ticks == 0UL)
            {
                return;
            }
            _ = BasaltAbi.WaitSetWait(0UL, 0UL, 0UL, WaitMode.Any, ticks, out _);
        }

        /// <summary>Sleeps the calling thread ticklessly for <paramref name="milliseconds"/> using <paramref name="tscHz"/>.</summary>
        /// <param name="milliseconds">Sleep duration in milliseconds.</param>
        /// <param name="tscHz">Calibrated platform TSC frequency in Hertz.</param>
        public static void SleepMilliseconds(ulong milliseconds, ulong tscHz)
        {
            if (milliseconds == 0UL)
            {
                return;
            }
            ulong hz = tscHz >= 1000UL ? tscHz : 2000000000UL;
            SleepTicks((hz / 1000UL) * milliseconds);
        }

        /// <summary>Unmaps and revokes the backing 4 KB wait-set handle-array VMO.</summary>
        public void Dispose()
        {
            if (_arrayVmo != null)
            {
                _arrayVmo.Dispose();
                _arrayVmo = null;
            }
            _count = 0;
        }

        /// <summary>Executes Call 9 WaitSetWait with the active handle set.</summary>
        /// <param name="mode">WaitAny or WaitAll mode.</param>
        /// <param name="timeoutTicks">Relative tick timeout or NoDeadline.</param>
        /// <param name="signaledIndex">Receives the zero-based satisfied handle index.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        private BasaltStatus WaitInternal(WaitMode mode, ulong timeoutTicks, out int signaledIndex)
        {
            signaledIndex = -1;
            if (_arrayVmo == null)
            {
                return BasaltStatus.InvalidHandle;
            }
            if (_count == 0)
            {
                return BasaltAbi.WaitSetWait(0UL, 0UL, 0UL, mode, timeoutTicks, out _);
            }
            BasaltAbi.MemoryFence();
            BasaltStatus st = BasaltAbi.WaitSetWait(_arrayVmo.Handle, 0UL, (ulong)_count, mode, timeoutTicks, out ulong rawIdx);
            if (st == BasaltStatus.Ok)
            {
                signaledIndex = (int)rawIdx;
            }
            return st;
        }
    }
}
