using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Basalt.Sip.Common
{
    /// <summary>Managed object recycling bridge for Ring-3 G# SIPs backed by the per-SIP VMO heap.</summary>
    public static class SipHeap
    {
        /// <summary>Direct P/Invoke to the raw heap release export in Basalt.Sip.Runtime.</summary>
        /// <param name="addr">Raw object header address.</param>
        [DllImport("sip_abi", EntryPoint = "SipHeapReleaseRaw")]
        [SuppressGCTransition]
        private static extern void ReleaseRaw(ulong addr);

        /// <summary>Recycles a managed object or array allocated on the per-SIP heap back to its segregated free list.</summary>
        /// <param name="obj">Managed object or array reference to recycle.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Release(object obj)
        {
            if (obj == null)
            {
                return;
            }
            object local = obj;
            ulong addr = Unsafe.As<object, ulong>(ref local);
            ReleaseRaw(addr);
        }
    }
}
