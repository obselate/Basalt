namespace Basalt.Kernel.Platform
{
    /// <summary>Computes bare-metal x86_64 Hardware P-States (HWP) MSR payloads with strict EPP capability gating and firmware range clamping.</summary>
    internal static class HwpPowerPolicy
    {
        /// <summary>Model-Specific Register index enabling autonomous Hardware P-States (IA32_PM_ENABLE).</summary>
        internal const uint MsrPmEnable = 0x0000_0770u;

        /// <summary>Model-Specific Register index reporting hardware performance bounds (IA32_HWP_CAPABILITIES).</summary>
        internal const uint MsrHwpCapabilities = 0x0000_0771u;

        /// <summary>Model-Specific Register index programming autonomous performance limits and preference (IA32_HWP_REQUEST).</summary>
        internal const uint MsrHwpRequest = 0x0000_0774u;

        /// <summary>Balanced Energy-Performance Preference value programmed into bits [31:24] when HWP_EPP is advertised.</summary>
        internal const byte BalancedEnergyPerformancePreference = 0x80;

        /// <summary>Determines whether the current logical processor should program bare-metal HWP MSRs.</summary>
        /// <param name="hasHwp">True when CPUID leaf 0x06 EAX[7] advertises Hardware P-States.</param>
        /// <param name="isHypervisorPresent">True when CPUID leaf 0x01 ECX[31] reports execution inside a hypervisor.</param>
        /// <returns>True only on bare-metal processors advertising HWP.</returns>
        internal static bool ShouldConfigureBareMetalHwp(bool hasHwp, bool isHypervisorPresent)
        {
            return hasHwp && !isHypervisorPresent;
        }

        /// <summary>Builds a safe IA32_HWP_REQUEST value from existing firmware state and IA32_HWP_CAPABILITIES bounds.</summary>
        /// <param name="currentRequest">Existing 64-bit IA32_HWP_REQUEST value read from the logical processor.</param>
        /// <param name="capabilities">64-bit IA32_HWP_CAPABILITIES value reporting highest and lowest performance levels.</param>
        /// <param name="hasHwpEpp">True when CPUID leaf 0x06 EAX[10] advertises Energy-Performance Preference support.</param>
        /// <returns>Sanitized IA32_HWP_REQUEST value selecting autonomous hardware frequency scaling without writing unsupported EPP bits.</returns>
        internal static ulong ComputeAutonomousHwpRequest(ulong currentRequest, ulong capabilities, bool hasHwpEpp)
        {
            uint highest = (uint)(capabilities & 0xFFUL);
            uint lowest = (uint)((capabilities >> 24) & 0xFFUL);
            if (lowest == 0u || lowest > 0xFFu)
            {
                lowest = 1u;
            }
            if (highest == 0u || highest > 0xFFu || highest < lowest)
            {
                highest = 0xFFu;
            }
            if (lowest > highest)
            {
                lowest = highest;
            }

            ulong low24 = (ulong)lowest | ((ulong)highest << 8);
            if (hasHwpEpp)
            {
                return (currentRequest & ~0xFFFF_FFFFUL) | low24 | ((ulong)BalancedEnergyPerformancePreference << 24);
            }
            return (currentRequest & ~0x00FF_FFFFUL) | low24;
        }
    }
}
