using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Identifies the hardware or firmware source that calibrated the Time Stamp Counter frequency.</summary>
    internal enum ClockCalibrationSource : uint
    {
        /// <summary>Fallback constant used only when all CPUID and ACPI PM Timer calibration probes fail.</summary>
        FallbackConstant = 0,

        /// <summary>Hypervisor timing leaf CPUID 0x40000010.</summary>
        HypervisorCpuid = 1,

        /// <summary>Intel architectural crystal ratio leaf CPUID 0x15.</summary>
        CpuidLeaf15 = 2,

        /// <summary>Processor base frequency leaf CPUID 0x16.</summary>
        CpuidLeaf16 = 3,

        /// <summary>Measured directly against the 3.579545 MHz ACPI FADT PM Timer.</summary>
        AcpiPmTimer = 4
    }

    /// <summary>Drives per-core Local x2APIC (with MMIO xAPIC fallback), IPI delivery, and tickless one-shot deadline timers.</summary>
    internal static unsafe class LocalApic
    {
        /// <summary>IDT vector assigned to the Local APIC one-shot deadline timer.</summary>
        internal const byte VectorTimer = 0xE0;

        /// <summary>IDT vector assigned to synchronous cross-core TLB shootdown IPIs.</summary>
        internal const byte VectorTlbShootdown = 0xE1;

        /// <summary>IDT vector assigned to cross-core scheduler wakeup and preemption IPIs.</summary>
        internal const byte VectorReschedule = 0xE2;

        /// <summary>IDT vector assigned to hardware IOMMU DMA and interrupt-remapping fault events.</summary>
        internal const byte VectorIommuFault = 0xE3;

        /// <summary>IDT vector assigned to multi-core halt IPIs sent during kernel panic, reboot, or shutdown.</summary>
        internal const byte VectorHaltCpu = 0xEF;

        /// <summary>IDT vector assigned to Local APIC spurious interrupts (never receives EOI).</summary>
        internal const byte VectorSpurious = 0xFF;

        /// <summary>Model-Specific Register address for IA32_APIC_BASE.</summary>
        private const uint MsrApicBase = 0x1Bu;

        /// <summary>Model-Specific Register address for IA32_TSC_DEADLINE.</summary>
        private const uint MsrTscDeadline = 0x6E0u;

        /// <summary>x2APIC MSR address for Local APIC ID.</summary>
        private const uint MsrX2ApicId = 0x802u;

        /// <summary>x2APIC MSR address for Local APIC Version Register.</summary>
        private const uint MsrX2ApicVersion = 0x803u;

        /// <summary>x2APIC MSR address for End Of Interrupt.</summary>
        private const uint MsrX2ApicEoi = 0x80Bu;

        /// <summary>x2APIC MSR address for Spurious Interrupt Vector Register.</summary>
        private const uint MsrX2ApicSvr = 0x80Fu;

        /// <summary>x2APIC MSR address for Error Status Register.</summary>
        private const uint MsrX2ApicEsr = 0x828u;

        /// <summary>x2APIC MSR address for Interrupt Command Register (64-bit).</summary>
        private const uint MsrX2ApicIcr = 0x830u;

        /// <summary>x2APIC MSR address for LVT Timer Register.</summary>
        private const uint MsrX2ApicLvtTimer = 0x832u;

        /// <summary>x2APIC MSR address for LVT Thermal Monitor Register.</summary>
        private const uint MsrX2ApicLvtThermal = 0x833u;

        /// <summary>x2APIC MSR address for LVT Performance Counter Register.</summary>
        private const uint MsrX2ApicLvtPerf = 0x834u;

        /// <summary>x2APIC MSR address for LVT LINT0 Register.</summary>
        private const uint MsrX2ApicLvtLint0 = 0x835u;

        /// <summary>x2APIC MSR address for LVT LINT1 Register.</summary>
        private const uint MsrX2ApicLvtLint1 = 0x836u;

        /// <summary>x2APIC MSR address for LVT Error Register.</summary>
        private const uint MsrX2ApicLvtError = 0x837u;

        /// <summary>x2APIC MSR address for Timer Initial Count Register.</summary>
        private const uint MsrX2ApicTimerInit = 0x838u;

        /// <summary>x2APIC MSR address for Timer Current Count Register.</summary>
        private const uint MsrX2ApicTimerCurr = 0x839u;

        /// <summary>x2APIC MSR address for Timer Divide Configuration Register.</summary>
        private const uint MsrX2ApicTimerDiv = 0x83Eu;

        /// <summary>LVT Timer mask bit (bit 16).</summary>
        private const uint LvtMasked = 1u << 16;

        /// <summary>LVT Timer TSC-Deadline mode bits (bits 18:17 = 10b).</summary>
        private const uint LvtModeTscDeadline = 2u << 17;

        /// <summary>ACPI PM Timer crystal frequency in Hz (3.579545 MHz).</summary>
        private const ulong AcpiPmTimerHz = 3_579_545UL;

        /// <summary>True when Local APIC operates in x2APIC MSR mode rather than MMIO xAPIC fallback.</summary>
        internal static bool UseX2Apic;

        /// <summary>True when the Local APIC timer operates in one-shot TSC-Deadline mode.</summary>
        internal static bool UseTscDeadline;

        /// <summary>Higher-half virtual address of the MMIO xAPIC register page when <see cref="UseX2Apic"/> is false.</summary>
        internal static ulong MmioVirtBase;

        /// <summary>Calibrated Time Stamp Counter frequency in Hz.</summary>
        internal static ulong TscHz;

        /// <summary>Calibrated Local APIC timer tick rate (at divide-by-16) in Hz for non-TSC-deadline fallback.</summary>
        internal static ulong ApicTimerDiv16Hz;

        /// <summary>Authoritative hardware or firmware source that calibrated <see cref="TscHz"/>.</summary>
        internal static ClockCalibrationSource CalibrationSource;

        /// <summary>Reads a 32-bit MMIO xAPIC register.</summary>
        /// <param name="offset">Byte offset inside the 4 KB xAPIC register page.</param>
        /// <returns>The 32-bit register value.</returns>
        private static uint ReadMmio(uint offset)
        {
            return CpuNative.VolatileReadU32((uint*)(MmioVirtBase + offset));
        }

        /// <summary>Writes a 32-bit MMIO xAPIC register.</summary>
        /// <param name="offset">Byte offset inside the 4 KB xAPIC register page.</param>
        /// <param name="value">32-bit value to write.</param>
        private static void WriteMmio(uint offset, uint value)
        {
            CpuNative.VolatileWriteU32((uint*)(MmioVirtBase + offset), value);
        }

        /// <summary>Reads a Local APIC register using x2APIC MSR or MMIO xAPIC.</summary>
        /// <param name="x2Msr">x2APIC MSR address.</param>
        /// <param name="mmioOffset">xAPIC MMIO byte offset.</param>
        /// <returns>Low 32 bits of the register value.</returns>
        private static uint ReadReg(uint x2Msr, uint mmioOffset)
        {
            return UseX2Apic ? (uint)CpuNative.ReadMsr(x2Msr) : ReadMmio(mmioOffset);
        }

        /// <summary>Writes a Local APIC register using x2APIC MSR or MMIO xAPIC.</summary>
        /// <param name="x2Msr">x2APIC MSR address.</param>
        /// <param name="mmioOffset">xAPIC MMIO byte offset.</param>
        /// <param name="value">32-bit value to write.</param>
        private static void WriteReg(uint x2Msr, uint mmioOffset, uint value)
        {
            if (UseX2Apic)
            {
                CpuNative.WriteMsr(x2Msr, value);
            }
            else
            {
                WriteMmio(mmioOffset, value);
            }
        }

        /// <summary>Initializes the BSP Local APIC (x2APIC or uncacheable MMIO xAPIC) and calibrates TSC and APIC clocks without PIT/CMOS.</summary>
        /// <param name="lapicPhys">Physical base address of the Local APIC from ACPI MADT.</param>
        /// <param name="pmTimerPort">Optional ACPI FADT PM Timer I/O port, or 0 if unavailable.</param>
        /// <param name="pmTimer32Bit">True when the ACPI PM Timer is 32-bit wide.</param>
        internal static void InitializeBsp(ulong lapicPhys, ushort pmTimerPort, bool pmTimer32Bit)
        {
            UseX2Apic = CpuIdFloor.HasX2Apic;
            UseTscDeadline = CpuIdFloor.HasTscDeadline;
            MmioVirtBase = 0;

            if (!UseX2Apic)
            {
                ulong phys = lapicPhys != 0 ? lapicPhys : 0xFEE0_0000UL;
                PageTables.MapKernelMmio4K(phys);
                MmioVirtBase = PageTables.HigherHalfBase + (phys & PageTables.AddrMask);
            }

            EnableCurrentCore();
            CalibrateClocks(pmTimerPort, pmTimer32Bit);
            DisarmTimer();
        }

        /// <summary>Enables the Local APIC on the currently executing processor in x2APIC or xAPIC mode with timer disarmed.</summary>
        internal static void EnableCurrentCore()
        {
            ulong apicBase = CpuNative.ReadMsr(MsrApicBase);
            if ((apicBase & (1UL << 11)) == 0)
            {
                apicBase |= 1UL << 11;
                CpuNative.WriteMsr(MsrApicBase, apicBase);
            }
            if (UseX2Apic && (apicBase & (1UL << 10)) == 0)
            {
                apicBase |= 1UL << 10;
                CpuNative.WriteMsr(MsrApicBase, apicBase);
            }

            WriteReg(MsrX2ApicSvr, 0x0F0u, 0x100u | VectorSpurious);
            WriteReg(MsrX2ApicEsr, 0x280u, 0u);
            WriteReg(MsrX2ApicTimerDiv, 0x3E0u, 0x03u);

            uint maxLvt = (ReadReg(MsrX2ApicVersion, 0x030u) >> 16) & 0xFFu;
            WriteReg(MsrX2ApicLvtLint0, 0x350u, LvtMasked);
            WriteReg(MsrX2ApicLvtLint1, 0x360u, LvtMasked);
            WriteReg(MsrX2ApicLvtError, 0x370u, LvtMasked);
            if (maxLvt >= 4u)
            {
                WriteReg(MsrX2ApicLvtPerf, 0x340u, LvtMasked);
            }
            if (maxLvt >= 5u)
            {
                WriteReg(MsrX2ApicLvtThermal, 0x330u, LvtMasked);
            }

            if (UseTscDeadline)
            {
                WriteReg(MsrX2ApicLvtTimer, 0x320u, LvtModeTscDeadline | VectorTimer);
                CpuNative.WriteMsr(MsrTscDeadline, 0UL);
            }
            else
            {
                WriteReg(MsrX2ApicLvtTimer, 0x320u, LvtMasked | VectorTimer);
                WriteReg(MsrX2ApicTimerInit, 0x380u, 0u);
            }
            if (CpuLocal.IsInitialized)
            {
                CpuLocal.Current()->ArmedTimerDeadline = 0UL;
            }

            SendEoi();
        }

        /// <summary>Calibrates <see cref="TscHz"/> and <see cref="ApicTimerDiv16Hz"/> using CPUID leaves and optional ACPI PM Timer.</summary>
        /// <param name="pmTimerPort">ACPI FADT PM Timer I/O port, or 0 if absent.</param>
        /// <param name="pmTimer32Bit">True if the PM Timer counter is 32-bit wide.</param>
        private static void CalibrateClocks(ushort pmTimerPort, bool pmTimer32Bit)
        {
            TscHz = 0;
            ApicTimerDiv16Hz = 0;
            CalibrationSource = ClockCalibrationSource.FallbackConstant;
            uint* regs = stackalloc uint[4];

            CpuNative.CpuId(0x40000000u, 0u, regs);
            if (regs[0] >= 0x40000010u)
            {
                CpuNative.CpuId(0x40000010u, 0u, regs);
                if (regs[0] != 0)
                {
                    TscHz = (ulong)regs[0] * 1000UL;
                    CalibrationSource = ClockCalibrationSource.HypervisorCpuid;
                }
                if (regs[1] != 0)
                {
                    ApicTimerDiv16Hz = ((ulong)regs[1] * 1000UL) >> 4;
                }
            }

            if (TscHz == 0)
            {
                CpuNative.CpuId(0u, 0u, regs);
                uint maxBasic = regs[0];
                uint leaf15Den = 0u;
                uint leaf15Num = 0u;
                if (maxBasic >= 0x15u)
                {
                    CpuNative.CpuId(0x15u, 0u, regs);
                    leaf15Den = regs[0];
                    leaf15Num = regs[1];
                    if (leaf15Den != 0 && leaf15Num != 0 && regs[2] != 0)
                    {
                        TscHz = ((ulong)regs[2] * leaf15Num) / leaf15Den;
                        CalibrationSource = ClockCalibrationSource.CpuidLeaf15;
                        if (ApicTimerDiv16Hz == 0)
                        {
                            ApicTimerDiv16Hz = (ulong)regs[2] >> 4;
                        }
                    }
                }
                if (TscHz == 0 && maxBasic >= 0x16u)
                {
                    CpuNative.CpuId(0x16u, 0u, regs);
                    uint baseMhz = regs[0] & 0xFFFFu;
                    if (baseMhz != 0)
                    {
                        TscHz = (ulong)baseMhz * 1_000_000UL;
                        CalibrationSource = ClockCalibrationSource.CpuidLeaf16;
                        if (ApicTimerDiv16Hz == 0 && leaf15Den != 0 && leaf15Num != 0)
                        {
                            ulong crystalHz = (TscHz * leaf15Den) / leaf15Num;
                            ApicTimerDiv16Hz = crystalHz >> 4;
                        }
                    }
                }
            }

            if ((TscHz == 0 || (!UseTscDeadline && ApicTimerDiv16Hz == 0)) && pmTimerPort != 0)
            {
                bool hadTsc = TscHz != 0;
                CalibrateWithAcpiPmTimer(pmTimerPort, pmTimer32Bit);
                if (!hadTsc && TscHz >= 10_000_000UL)
                {
                    CalibrationSource = ClockCalibrationSource.AcpiPmTimer;
                }
            }

            if (TscHz < 10_000_000UL)
            {
                TscHz = 2_000_000_000UL;
                CalibrationSource = ClockCalibrationSource.FallbackConstant;
            }
            if (ApicTimerDiv16Hz < 100_000UL)
            {
                ApicTimerDiv16Hz = 62_500_000UL;
            }
        }

        /// <summary>Measures TSC and Local APIC divide-by-16 timer rates across ~5 ms of the ACPI FADT PM Timer.</summary>
        /// <param name="pmTimerPort">ACPI PM Timer I/O port.</param>
        /// <param name="pmTimer32Bit">True when the PM Timer is 32-bit wide.</param>
        private static void CalibrateWithAcpiPmTimer(ushort pmTimerPort, bool pmTimer32Bit)
        {
            uint mask = pmTimer32Bit ? 0xFFFF_FFFFu : 0x00FF_FFFFu;
            const uint TargetPmTicks = 17898u;

            WriteReg(MsrX2ApicTimerDiv, 0x3E0u, 0x03u);
            WriteReg(MsrX2ApicLvtTimer, 0x320u, LvtMasked | VectorTimer);
            WriteReg(MsrX2ApicTimerInit, 0x380u, 0xFFFF_FFFFu);

            uint startPm = CpuNative.InDword(pmTimerPort) & mask;
            ulong startTsc = CpuNative.Rdtsc();
            uint startApic = ReadReg(MsrX2ApicTimerCurr, 0x390u);

            uint elapsedPm = 0;
            uint guard = 0;
            while (elapsedPm < TargetPmTicks && guard < 50_000_000u)
            {
                uint nowPm = CpuNative.InDword(pmTimerPort) & mask;
                elapsedPm = (nowPm - startPm) & mask;
                guard++;
            }

            ulong endTsc = CpuNative.Rdtsc();
            uint endApic = ReadReg(MsrX2ApicTimerCurr, 0x390u);

            WriteReg(MsrX2ApicTimerInit, 0x380u, 0u);
            if (UseTscDeadline)
            {
                WriteReg(MsrX2ApicLvtTimer, 0x320u, LvtModeTscDeadline | VectorTimer);
                CpuNative.WriteMsr(MsrTscDeadline, 0UL);
            }

            if (elapsedPm >= 1000u && endTsc > startTsc)
            {
                if (TscHz == 0)
                {
                    TscHz = ((endTsc - startTsc) * AcpiPmTimerHz) / elapsedPm;
                }
                if (startApic > endApic && ApicTimerDiv16Hz == 0)
                {
                    ulong apicDelta = startApic - endApic;
                    ApicTimerDiv16Hz = (apicDelta * AcpiPmTimerHz) / elapsedPm;
                }
            }
        }

        /// <summary>Reads the executing core's hardware Local APIC identifier.</summary>
        /// <returns>Hardware APIC ID (32-bit in x2APIC mode, 8-bit in xAPIC mode).</returns>
        internal static uint ReadId()
        {
            uint raw = ReadReg(MsrX2ApicId, 0x020u);
            return UseX2Apic ? raw : (raw >> 24);
        }

        /// <summary>Acknowledges a serviced Local APIC interrupt by writing 0 to EOI.</summary>
        internal static void SendEoi()
        {
            WriteReg(MsrX2ApicEoi, 0x0B0u, 0u);
        }

        /// <summary>Sends a halt IPI (<see cref="VectorHaltCpu"/>) to every other online logical processor before halting or rebooting.</summary>
        internal static void HaltOtherCpus()
        {
            if (!CpuLocal.IsInitialized || CpuLocal.OnlineCpuCount <= 1u)
            {
                return;
            }
            if (!UseX2Apic && MmioVirtBase == 0UL)
            {
                return;
            }
            uint selfCpu = CpuLocal.Current()->CpuId;
            uint online = CpuLocal.OnlineCpuCount;
            for (uint c = 0; c < online; c++)
            {
                if (c != selfCpu)
                {
                    SendIpi(CpuLocal.GetCpuSlot(c)->ApicId, VectorHaltCpu);
                }
            }
        }

        /// <summary>Computes a clamped 32-bit Local APIC divide-by-16 initial count from <paramref name="deltaTsc"/> without 64-bit multiplication overflow.</summary>
        /// <param name="deltaTsc">Positive TSC tick delta until the desired deadline.</param>
        /// <param name="tscHz">Calibrated Time Stamp Counter frequency in Hz.</param>
        /// <param name="apicDiv16Hz">Calibrated Local APIC divide-by-16 timer rate in Hz.</param>
        /// <returns>Clamped Local APIC initial count in [16, 0xFFFFFFFF].</returns>
        internal static uint ComputeFallbackApicCount(ulong deltaTsc, ulong tscHz, ulong apicDiv16Hz)
        {
            ulong safeTscHz = tscHz != 0 ? tscHz : 2_000_000_000UL;
            ulong safeApicHz = apicDiv16Hz != 0 ? apicDiv16Hz : 62_500_000UL;
            ulong wholeSec = deltaTsc / safeTscHz;
            ulong remTicks = deltaTsc % safeTscHz;
            ulong maxWholeSec = 0xFFFF_FFFFUL / safeApicHz;
            if (wholeSec > maxWholeSec)
            {
                return 0xFFFF_FFFFu;
            }
            ulong fromWhole = wholeSec * safeApicHz;
            ulong fromRem = remTicks <= (0xFFFF_FFFF_FFFF_FFFFUL / safeApicHz)
                ? ((remTicks * safeApicHz) / safeTscHz)
                : (((remTicks >> 16) * safeApicHz) / (safeTscHz >> 16));
            ulong apicCount = fromWhole + fromRem;
            if (apicCount < 16UL)
            {
                return 16u;
            }
            if (apicCount > 0xFFFF_FFFFUL)
            {
                return 0xFFFF_FFFFu;
            }
            return (uint)apicCount;
        }

        /// <summary>Arms a one-shot Local APIC timer interrupt at absolute TSC value <paramref name="deadlineTsc"/>.</summary>
        /// <param name="deadlineTsc">Absolute 64-bit TSC deadline at which to raise <see cref="VectorTimer"/>.</param>
        internal static void ArmOneShotTscDeadline(ulong deadlineTsc)
        {
            ulong target = deadlineTsc == 0 ? 1UL : deadlineTsc;
            if (CpuLocal.IsInitialized && CpuLocal.Current()->ArmedTimerDeadline == target)
            {
                return;
            }
            if (UseTscDeadline)
            {
                CpuNative.WriteMsr(MsrTscDeadline, target);
                if (CpuLocal.IsInitialized)
                {
                    CpuLocal.Current()->ArmedTimerDeadline = target;
                }
                return;
            }

            ulong now = CpuNative.Rdtsc();
            ulong deltaTsc = target > now ? (target - now) : 1000UL;
            uint apicCount = ComputeFallbackApicCount(deltaTsc, TscHz, ApicTimerDiv16Hz);

            WriteReg(MsrX2ApicLvtTimer, 0x320u, VectorTimer);
            WriteReg(MsrX2ApicTimerInit, 0x380u, apicCount);
            if (CpuLocal.IsInitialized)
            {
                CpuLocal.Current()->ArmedTimerDeadline = target;
            }
        }

        /// <summary>Disarms the Local APIC one-shot timer so idle or uncontended cores incur zero periodic interrupts.</summary>
        internal static void DisarmTimer()
        {
            if (CpuLocal.IsInitialized && CpuLocal.Current()->ArmedTimerDeadline == 0UL)
            {
                return;
            }
            if (UseTscDeadline)
            {
                CpuNative.WriteMsr(MsrTscDeadline, 0UL);
            }
            else
            {
                WriteReg(MsrX2ApicLvtTimer, 0x320u, LvtMasked | VectorTimer);
                WriteReg(MsrX2ApicTimerInit, 0x380u, 0u);
            }
            if (CpuLocal.IsInitialized)
            {
                CpuLocal.Current()->ArmedTimerDeadline = 0UL;
            }
        }

        /// <summary>Sends a raw ICR command to destination processor <paramref name="destApicId"/>.</summary>
        /// <param name="destApicId">Target hardware Local APIC identifier.</param>
        /// <param name="icrLow">Low 32-bit ICR delivery mode, level, and vector flags.</param>
        private static void WriteIcr(uint destApicId, uint icrLow)
        {
            if (UseX2Apic)
            {
                ulong value = ((ulong)destApicId << 32) | icrLow;
                CpuNative.WriteMsr(MsrX2ApicIcr, value);
                return;
            }

            while ((ReadMmio(0x300u) & (1u << 12)) != 0)
            {
                CpuNative.SpinPause();
            }
            WriteMmio(0x310u, destApicId << 24);
            WriteMmio(0x300u, icrLow);
            while ((ReadMmio(0x300u) & (1u << 12)) != 0)
            {
                CpuNative.SpinPause();
            }
        }

        /// <summary>Sends a fixed-delivery Inter-Processor Interrupt to <paramref name="destApicId"/>.</summary>
        /// <param name="destApicId">Destination hardware Local APIC ID.</param>
        /// <param name="vector">Target IDT interrupt vector.</param>
        internal static void SendIpi(uint destApicId, byte vector)
        {
            WriteIcr(destApicId, 0x0000_4000u | vector);
        }

        /// <summary>Broadcasts a fixed-delivery Inter-Processor Interrupt to all online processors except the caller using ICR shorthand 11b.</summary>
        /// <param name="vector">Target IDT interrupt vector.</param>
        internal static void SendIpiAllExcludingSelf(byte vector)
        {
            WriteIcr(0u, 0x000C_4000u | vector);
        }

        /// <summary>Sends an edge-triggered INIT assert IPI to reset Application Processor <paramref name="destApicId"/>.</summary>
        /// <param name="destApicId">Target AP hardware Local APIC ID.</param>
        internal static void SendInitIpi(uint destApicId)
        {
            WriteIcr(destApicId, 0x0000_4500u);
        }

        /// <summary>Sends a Startup IPI (SIPI) launching Application Processor <paramref name="destApicId"/> at real-mode page <paramref name="vectorPage"/>.</summary>
        /// <param name="destApicId">Target AP hardware Local APIC ID.</param>
        /// <param name="vectorPage">4 KB real-mode startup page number (physical address &gt;&gt; 12).</param>
        internal static void SendStartupIpi(uint destApicId, byte vectorPage)
        {
            WriteIcr(destApicId, 0x0000_4600u | vectorPage);
        }

        /// <summary>Busy-waits for approximately <paramref name="microseconds"/> using the calibrated Time Stamp Counter.</summary>
        /// <param name="microseconds">Delay duration in microseconds.</param>
        internal static void DelayMicroseconds(ulong microseconds)
        {
            ulong hz = TscHz != 0 ? TscHz : 2_000_000_000UL;
            ulong ticks = (hz / 1_000_000UL) * microseconds;
            if (ticks == 0)
            {
                ticks = 1000UL;
            }
            ulong start = CpuNative.Rdtsc();
            while ((CpuNative.Rdtsc() - start) < ticks)
            {
                CpuNative.SpinPause();
            }
        }
    }
}
