using System.Runtime.InteropServices;

namespace Basalt.Kernel.Arch
{
    /// <summary>Declares direct native imports resolved against the ARM64 boot_trap_arm64.S assembly object.</summary>
    internal static unsafe class CpuNative
    {
        /// <summary>Reads the physical address of the active EL0 translation table root (TTBR0_EL1).</summary>
        /// <returns>Current TTBR0_EL1 physical base address.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmReadTtbr0")]
        internal static extern ulong ReadCr3();

        /// <summary>Loads <paramref name="ttbr0Phys"/> into TTBR0_EL1 with full synchronization and local TLB invalidation.</summary>
        /// <param name="ttbr0Phys">4 KB-aligned physical address of the translation table root.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmWriteTtbr0")]
        internal static extern void WriteCr3(ulong ttbr0Phys);

        /// <summary>Invalidates a single virtual page translation across the Inner Shareable domain via TLBI VALE1IS.</summary>
        /// <param name="virtAddr">4 KB-aligned virtual address to invalidate.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmTlbiPage")]
        internal static extern void Invlpg(ulong virtAddr);

        /// <summary>Invalidates all EL1 and EL0 TLB entries across the Inner Shareable domain via TLBI VMALLE1IS.</summary>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmTlbiAllIs")]
        internal static extern void TlbiAllIs();

        /// <summary>Invalidates all EL1 and EL0 TLB entries matching the ASID in bits [63:48] on the local PE via TLBI ASIDE1.</summary>
        /// <param name="asidShifted48">ASID value pre-shifted into bits [63:48].</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmTlbiAsidLocal")]
        internal static extern void TlbiAsidLocal(ulong asidShifted48);

        /// <summary>Invalidates all EL1 and EL0 TLB entries matching the ASID in bits [63:48] across the Inner Shareable domain via TLBI ASIDE1IS.</summary>
        /// <param name="asidShifted48">ASID value pre-shifted into bits [63:48].</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmTlbiAsidIs")]
        internal static extern void TlbiAsidIs(ulong asidShifted48);

        /// <summary>Cleans a 4 KB page to the Point of Unification and invalidates the instruction cache across all cores.</summary>
        /// <param name="virtAddr">4 KB-aligned virtual address of the executable page.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmSyncInstructionCachePage")]
        internal static extern void SyncInstructionCachePage(ulong virtAddr);

        /// <summary>Cleans and invalidates one cache line to the Point of Coherency via DC CIVAC.</summary>
        /// <param name="virtAddr">Virtual address inside the target cache line.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmCleanInvalidateCacheLine")]
        internal static extern void CleanInvalidateCacheLine(ulong virtAddr);

        /// <summary>Drops from EL2 to EL1h if needed, configures MAIR_EL1, TCR_EL1, TTBR0_EL1, TTBR1_EL1, and activates SCTLR_EL1.</summary>
        /// <param name="mair">MAIR_EL1 attribute table value.</param>
        /// <param name="tcr">TCR_EL1 translation control value.</param>
        /// <param name="rootPhys">4 KB physical address of the kernel root translation table.</param>
        /// <param name="sctlr">Target SCTLR_EL1 value with MMU and caches enabled.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmDropToEl1AndActivatePaging")]
        internal static extern void DropToEl1AndActivatePaging(ulong mair, ulong tcr, ulong rootPhys, ulong sctlr);

        /// <summary>Installs the ARM64 EL1 exception vector table address in VBAR_EL1.</summary>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmLoadVbarEl1")]
        internal static extern void LoadVbarEl1();

        /// <summary>Reads the current processor's per-CPU pointer from TPIDR_EL1.</summary>
        /// <returns>Higher-half pointer to <see cref="CpuLocalData"/>.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmReadTpidrEl1")]
        internal static extern ulong ReadTpidrEl1();

        /// <summary>Writes the current processor's per-CPU pointer into TPIDR_EL1.</summary>
        /// <param name="value">Higher-half pointer to <see cref="CpuLocalData"/>.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmWriteTpidrEl1")]
        internal static extern void WriteTpidrEl1(ulong value);

        /// <summary>Reads the current EL0 thread pointer register TPIDR_EL0.</summary>
        /// <returns>Current 64-bit TPIDR_EL0 value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmReadTpidrEl0")]
        internal static extern ulong ReadTpidrEl0();

        /// <summary>Writes the EL0 thread pointer register TPIDR_EL0.</summary>
        /// <param name="value">64-bit value to load into TPIDR_EL0.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmWriteTpidrEl0")]
        internal static extern void WriteTpidrEl0(ulong value);

        /// <summary>Reads the read-only EL0 thread pointer register TPIDRRO_EL0.</summary>
        /// <returns>Current 64-bit TPIDRRO_EL0 value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmReadTpidrRoEl0")]
        internal static extern ulong ReadTpidrRoEl0();

        /// <summary>Writes the read-only EL0 thread pointer register TPIDRRO_EL0.</summary>
        /// <param name="value">64-bit value to load into TPIDRRO_EL0.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmWriteTpidrRoEl0")]
        internal static extern void WriteTpidrRoEl0(ulong value);

        /// <summary>Reads the architectural memory model feature register ID_AA64MMFR0_EL1.</summary>
        /// <returns>Raw ID_AA64MMFR0_EL1 register value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmReadIdAa64Mmfr0")]
        internal static extern ulong ReadIdAa64Mmfr0();

        /// <summary>Reads the architectural memory model feature register ID_AA64MMFR1_EL1 to detect FEAT_PAN support.</summary>
        /// <returns>Raw ID_AA64MMFR1_EL1 register value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmReadIdAa64Mmfr1")]
        internal static extern ulong ReadIdAa64Mmfr1();

        /// <summary>Reads the architectural processor feature register ID_AA64PFR0_EL1.</summary>
        /// <returns>Raw ID_AA64PFR0_EL1 register value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmReadIdAa64Pfr0")]
        internal static extern ulong ReadIdAa64Pfr0();

        /// <summary>Reads the architectural instruction set attribute register ID_AA64ISAR0_EL1.</summary>
        /// <returns>Raw ID_AA64ISAR0_EL1 register value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmReadIdAa64Isar0")]
        internal static extern ulong ReadIdAa64Isar0();

        /// <summary>Attempts to read one 64-bit hardware random value via ARMv8.5-RNG RNDR when FEAT_RNG is present.</summary>
        /// <param name="outValue">Pointer receiving the 64-bit hardware random word on success.</param>
        /// <returns>Non-zero when RNDR succeeded, or 0 on retry exhaustion.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmTryRndr64")]
        internal static extern uint TryRndr64(ulong* outValue);

        /// <summary>Reads the current processor's MPIDR_EL1 affinity identifier.</summary>
        /// <returns>Raw MPIDR_EL1 value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmReadMpidr")]
        internal static extern ulong ReadMpidr();

        /// <summary>Reads the monotonic ARM Generic Timer physical counter CNTPCT_EL0.</summary>
        /// <returns>Current 64-bit counter tick value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmReadCntpct")]
        internal static extern ulong Rdtsc();

        /// <summary>Reads the ARM Generic Timer frequency register CNTFRQ_EL0 in Hertz.</summary>
        /// <returns>Counter frequency in Hertz.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmReadCntfrq")]
        internal static extern ulong ReadCntfrq();

        /// <summary>Programs the EL1 physical timer compare register CNTP_CVAL_EL0 and control register CNTP_CTL_EL0.</summary>
        /// <param name="cval">Absolute counter deadline written to CNTP_CVAL_EL0.</param>
        /// <param name="ctl">Control flags written to CNTP_CTL_EL0 (1 = enable unmasked, 2 = masked/disabled).</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmWriteCntpTimer")]
        internal static extern void WriteCntpTimer(ulong cval, ulong ctl);

        /// <summary>Configures GICv3 CPU system register interface (ICC_SRE_EL1, ICC_PMR_EL1, ICC_BPR1_EL1, ICC_IGRPEN1_EL1).</summary>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmInitGicV3CpuInterface")]
        internal static extern void InitGicV3CpuInterface();

        /// <summary>Acknowledges the highest-priority pending GICv3 Group-1 interrupt by reading ICC_IAR1_EL1.</summary>
        /// <returns>Raw 32-bit GIC interrupt identifier (1023 indicates spurious).</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmReadIccIar1")]
        internal static extern uint ReadIccIar1();

        /// <summary>Signals end-of-interrupt to the GICv3 CPU interface by writing ICC_EOIR1_EL1.</summary>
        /// <param name="intId">Interrupt identifier previously returned by <see cref="ReadIccIar1"/>.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmWriteIccEoir1")]
        internal static extern void WriteIccEoir1(uint intId);

        /// <summary>Generates a GICv3 Group-1 Software Generated Interrupt by writing ICC_SGI1R_EL1.</summary>
        /// <param name="sgiValue">Encoded ICC_SGI1R_EL1 routing and INTID word.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmWriteIccSgi1r")]
        internal static extern void WriteIccSgi1r(ulong sgiValue);

        /// <summary>Invokes a PSCI firmware call via HVC #0 or SMC #0.</summary>
        /// <param name="useHvc">Non-zero to execute HVC #0, or 0 to execute SMC #0.</param>
        /// <param name="funcId">PSCI function identifier in X0.</param>
        /// <param name="arg1">First PSCI argument in X1.</param>
        /// <param name="arg2">Second PSCI argument in X2.</param>
        /// <param name="arg3">Third PSCI argument in X3.</param>
        /// <returns>Signed PSCI return status from X0.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmPsciCall")]
        internal static extern long PsciCall(uint useHvc, ulong funcId, ulong arg1, ulong arg2, ulong arg3);

        /// <summary>Returns the physical link address of the secondary-CPU PSCI entry trampoline inside BOOTAA64.EFI.</summary>
        /// <returns>Physical entry address passed to PSCI CPU_ON.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmGetApEntryPhys")]
        internal static extern ulong GetApEntryPhys();

        /// <summary>Returns the virtual address of the 64-byte secondary-CPU bring-up handoff block read by AsmApEntry.</summary>
        /// <returns>Pointer to the secondary-CPU handoff block.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmGetApHandoffBlock")]
        internal static extern ulong* GetApHandoffBlock();

        /// <summary>Saves all 32 128-bit FP/SIMD registers Q0..Q31, FPCR, and FPSR into <paramref name="area"/>.</summary>
        /// <param name="area">Pointer to a 16-byte-aligned 4 KB per-thread state page.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmSaveFpSimd")]
        internal static extern void SaveFpSimd(void* area);

        /// <summary>Restores all 32 128-bit FP/SIMD registers Q0..Q31, FPCR, and FPSR from <paramref name="area"/>.</summary>
        /// <param name="area">Pointer to a 16-byte-aligned 4 KB per-thread state page.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmRestoreFpSimd")]
        internal static extern void RestoreFpSimd(void* area);

        /// <summary>Returns the current stack pointer SP.</summary>
        /// <returns>Current 64-bit SP value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmReadSp")]
        internal static extern ulong ReadRsp();

        /// <summary>Returns the current program counter PC.</summary>
        /// <returns>Current 64-bit PC value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmGetCurrentPc")]
        internal static extern ulong GetCurrentRip();

        /// <summary>Returns the PE32+ image base address of BOOTAA64.EFI via __ImageBase.</summary>
        /// <returns>Virtual or physical load base of BOOTAA64.EFI.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmGetImageBase")]
        internal static extern ulong GetImageBase();

        /// <summary>Returns the start address of the sealed Ring-3 ARM64 SVC trampoline code.</summary>
        /// <returns>Start address of AsmCapTrampolineStart.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmGetCapTrampolineStart")]
        internal static extern ulong GetCapTrampolineStart();

        /// <summary>Returns the exclusive end address of the sealed Ring-3 ARM64 SVC trampoline code.</summary>
        /// <returns>End address of AsmCapTrampolineEnd.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmGetCapTrampolineEnd")]
        internal static extern ulong GetCapTrampolineEnd();

        /// <summary>Switches SP permanently to <paramref name="newSp"/> and branches to <paramref name="continuation"/>.</summary>
        /// <param name="newSp">16-byte-aligned higher-half kernel stack top.</param>
        /// <param name="continuation">Higher-half entry point address.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmJumpToHigherHalf")]
        internal static extern void JumpToHigherHalf(ulong newSp, ulong continuation);

        /// <summary>Dispatches a Ring-3 thread by switching TTBR0_EL1 to <paramref name="taskRootPhys"/> and executing ERET to EL0.</summary>
        /// <param name="frame">Pointer to the thread's saved <see cref="TrapFrame"/>.</param>
        /// <param name="taskRootPhys">Physical address of the task's EL0 root translation table.</param>
        /// <returns>Integer <c>ThreadRunOutcome</c> returned via <see cref="ReturnToCpuScheduler"/>.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmDispatchThread")]
        internal static extern int DispatchThread(TrapFrame* frame, ulong taskRootPhys);

        /// <summary>Switches TTBR0_EL1 back to <paramref name="kernelRootPhys"/> and unwinds directly to <see cref="DispatchThread"/>.</summary>
        /// <param name="outcome">Integer <c>ThreadRunOutcome</c> returned to the scheduler.</param>
        /// <param name="kernelRootPhys">Physical address of the kernel root translation table.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmReturnToCpuScheduler")]
        internal static extern void ReturnToCpuScheduler(int outcome, ulong kernelRootPhys);

        /// <summary>Saves current DAIF interrupt mask and masks IRQ/FIQ on the current processor.</summary>
        /// <returns>Previous DAIF register value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmSaveAndDisableIrqs")]
        internal static extern ulong SaveAndDisableIrqs();

        /// <summary>Restores DAIF interrupt mask state from <paramref name="savedDaif"/>.</summary>
        /// <param name="savedDaif">Previously saved DAIF value.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmRestoreIrqs")]
        internal static extern void RestoreIrqs(ulong savedDaif);

        /// <summary>Unmasks IRQ on the current processor (MSR DAIFCLR, #2).</summary>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmEnableIrqs")]
        internal static extern void EnableIrqs();

        /// <summary>Unmasks IRQ, waits for one interrupt via WFI, and re-masks IRQ before returning.</summary>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmEnableIrqsAndHaltOnce")]
        internal static extern void EnableIrqsAndHaltOnce();

        /// <summary>Disables interrupts and halts forever in a WFI loop.</summary>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmHaltLoop")]
        internal static extern void HaltLoop();

        /// <summary>Emits an ARM64 YIELD hint inside spin-wait loops.</summary>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmSpinPause")]
        internal static extern void SpinPause();

        /// <summary>Returns the count of trailing zero bits (0..63) in <paramref name="value"/> using RBIT + CLZ.</summary>
        /// <param name="value">Non-zero 64-bit value.</param>
        /// <returns>Zero-based index of the lowest set bit.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmTzcnt64")]
        internal static extern int Tzcnt64(ulong value);

        /// <summary>Zeroes a 4 KB page at <paramref name="virtAddr"/> using paired 16-byte STP stores.</summary>
        /// <param name="virtAddr">4 KB-aligned writable virtual address.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmZeroPage4K")]
        internal static extern void ZeroPage4K(ulong virtAddr);

        /// <summary>Atomically adds <paramref name="value"/> to <paramref name="target"/> using LDXR/STLXR and returns the prior value.</summary>
        /// <param name="target">Pointer to the 32-bit target.</param>
        /// <param name="value">Addend.</param>
        /// <returns>Previous 32-bit value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmAtomicFetchAddU32")]
        internal static extern uint AtomicFetchAddU32(uint* target, uint value);

        /// <summary>Atomically adds <paramref name="value"/> to <paramref name="target"/> using LDXR/STLXR and returns the prior 64-bit value.</summary>
        /// <param name="target">Pointer to the 64-bit target.</param>
        /// <param name="value">Addend.</param>
        /// <returns>Previous 64-bit value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmAtomicFetchAddU64")]
        internal static extern ulong AtomicFetchAddU64(ulong* target, ulong value);

        /// <summary>Atomically compares and exchanges a 32-bit value using LDAXR/STLXR.</summary>
        /// <param name="target">Pointer to the 32-bit target.</param>
        /// <param name="newValue">Replacement value.</param>
        /// <param name="expected">Expected original value.</param>
        /// <returns>Original 32-bit value observed.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmAtomicCompareExchangeU32")]
        internal static extern uint AtomicCompareExchangeU32(uint* target, uint newValue, uint expected);

        /// <summary>Atomically ORs <paramref name="mask"/> into a 64-bit word using LDAXR/STLXR.</summary>
        /// <param name="target">Pointer to the 64-bit target.</param>
        /// <param name="mask">Bitmask to set.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmAtomicOrU64")]
        internal static extern void AtomicOrU64(ulong* target, ulong mask);

        /// <summary>Atomically ANDs <paramref name="mask"/> into a 64-bit word using LDAXR/STLXR.</summary>
        /// <param name="target">Pointer to the 64-bit target.</param>
        /// <param name="mask">Bitmask to preserve.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmAtomicAndU64")]
        internal static extern void AtomicAndU64(ulong* target, ulong mask);

        /// <summary>Performs a volatile 8-bit load with acquire ordering (LDARB).</summary>
        /// <param name="addr">Byte pointer.</param>
        /// <returns>Loaded byte.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmVolatileReadU8")]
        internal static extern byte VolatileReadU8(byte* addr);

        /// <summary>Performs a volatile 16-bit load with acquire ordering (LDARH).</summary>
        /// <param name="addr">16-bit pointer.</param>
        /// <returns>Loaded 16-bit value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmVolatileReadU16")]
        internal static extern ushort VolatileReadU16(ushort* addr);

        /// <summary>Performs a volatile 32-bit load with acquire ordering (LDAR).</summary>
        /// <param name="addr">32-bit pointer.</param>
        /// <returns>Loaded 32-bit value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmVolatileReadU32")]
        internal static extern uint VolatileReadU32(uint* addr);

        /// <summary>Performs a volatile 64-bit load with acquire ordering (LDAR).</summary>
        /// <param name="addr">64-bit pointer.</param>
        /// <returns>Loaded 64-bit value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmVolatileReadU64")]
        internal static extern ulong VolatileReadU64(ulong* addr);

        /// <summary>Performs a volatile 8-bit store with release ordering (STLRB).</summary>
        /// <param name="addr">Byte pointer.</param>
        /// <param name="value">Byte value to store.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmVolatileWriteU8")]
        internal static extern void VolatileWriteU8(byte* addr, byte value);

        /// <summary>Performs a volatile 16-bit store with release ordering (STLRH).</summary>
        /// <param name="addr">16-bit pointer.</param>
        /// <param name="value">16-bit value to store.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmVolatileWriteU16")]
        internal static extern void VolatileWriteU16(ushort* addr, ushort value);

        /// <summary>Performs a volatile 32-bit store with release ordering (STLR).</summary>
        /// <param name="addr">32-bit pointer.</param>
        /// <param name="value">32-bit value to store.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmVolatileWriteU32")]
        internal static extern void VolatileWriteU32(uint* addr, uint value);

        /// <summary>Performs a volatile 64-bit store with release ordering (STLR).</summary>
        /// <param name="addr">64-bit pointer.</param>
        /// <param name="value">64-bit value to store.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap_arm64", EntryPoint = "AsmVolatileWriteU64")]
        internal static extern void VolatileWriteU64(ulong* addr, ulong value);
    }
}
