package Basalt.Sip.KernelChecks

import System.Runtime.InteropServices

/// Native P/Invoke address accessors for raw Ring-3 verification micro-payloads assembled in check_payloads.S.
public shared class CheckPayloadBindings {
    /// Returns the starting virtual address of ChkTaskAPayloadStart.
    /// @returns Starting address of the Task A capability-grant and revoke payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetTaskAPayloadStart")
    public func GetTaskAPayloadStart() uint64;

    /// Returns the exclusive ending virtual address of ChkTaskAPayloadEnd.
    /// @returns Exclusive ending address of the Task A payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetTaskAPayloadEnd")
    public func GetTaskAPayloadEnd() uint64;

    /// Returns the starting virtual address of ChkTaskBWritePayloadStart.
    /// @returns Starting address of the Task B1 read-only write-fault payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetTaskBWritePayloadStart")
    public func GetTaskBWritePayloadStart() uint64;

    /// Returns the exclusive ending virtual address of ChkTaskBWritePayloadEnd.
    /// @returns Exclusive ending address of the Task B1 payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetTaskBWritePayloadEnd")
    public func GetTaskBWritePayloadEnd() uint64;

    /// Returns the starting virtual address of ChkTaskBRevokePayloadStart.
    /// @returns Starting address of the Task B2/B3 revoke-fault payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetTaskBRevokePayloadStart")
    public func GetTaskBRevokePayloadStart() uint64;

    /// Returns the exclusive ending virtual address of ChkTaskBRevokePayloadEnd.
    /// @returns Exclusive ending address of the Task B2/B3 payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetTaskBRevokePayloadEnd")
    public func GetTaskBRevokePayloadEnd() uint64;

    /// Returns the byte offset of the faulting load instruction inside ChkTaskBRevokePayloadStart.
    /// @returns Offset in bytes from payload start to ChkTaskBRevokeFaultInstr.
    @DllImport("sip_abi", EntryPoint = "ChkGetTaskBRevokeFaultOffset")
    public func GetTaskBRevokeFaultOffset() uint64;

    /// Returns the starting virtual address of ChkPeTestCodeStart.
    /// @returns Starting address of the PML4[0] PE section and stack-guard check payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetPeTestCodeStart")
    public func GetPeTestCodeStart() uint64;

    /// Returns the exclusive ending virtual address of ChkPeTestCodeEnd.
    /// @returns Exclusive ending address of the PE check payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetPeTestCodeEnd")
    public func GetPeTestCodeEnd() uint64;

    /// Returns the starting virtual address of ChkSmpAvx2CodeStart.
    /// @returns Starting address of the 16-thread AVX2 preemption contention payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetSmpAvx2CodeStart")
    public func GetSmpAvx2CodeStart() uint64;

    /// Returns the exclusive ending virtual address of ChkSmpAvx2CodeEnd.
    /// @returns Exclusive ending address of the AVX2 contention payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetSmpAvx2CodeEnd")
    public func GetSmpAvx2CodeEnd() uint64;

    /// Returns the starting virtual address of ChkSmpTlbCodeStart.
    /// @returns Starting address of the remote-core IPI TLB shootdown payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetSmpTlbCodeStart")
    public func GetSmpTlbCodeStart() uint64;

    /// Returns the exclusive ending virtual address of ChkSmpTlbCodeEnd.
    /// @returns Exclusive ending address of the IPI TLB shootdown payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetSmpTlbCodeEnd")
    public func GetSmpTlbCodeEnd() uint64;

    /// Returns the starting virtual address of ChkVectorTlsCodeStart.
    /// @returns Starting address of the 16-YMM and FS/GS base preservation payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetVectorTlsCodeStart")
    public func GetVectorTlsCodeStart() uint64;

    /// Returns the exclusive ending virtual address of ChkVectorTlsCodeEnd.
    /// @returns Exclusive ending address of the vector/TLS payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetVectorTlsCodeEnd")
    public func GetVectorTlsCodeEnd() uint64;

    /// Returns the starting virtual address of ChkPicoAdvCodeStart.
    /// @returns Starting address of the Pico adversarial containment payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetPicoAdvCodeStart")
    public func GetPicoAdvCodeStart() uint64;

    /// Returns the exclusive ending virtual address of ChkPicoAdvCodeEnd.
    /// @returns Exclusive ending address of the Pico adversarial containment payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetPicoAdvCodeEnd")
    public func GetPicoAdvCodeEnd() uint64;

    /// Returns the starting virtual address of ChkIommuAccessCodeStart.
    /// @returns Starting address of the IOMMU fail-closed and MSI-X fault check payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetIommuAccessCodeStart")
    public func GetIommuAccessCodeStart() uint64;

    /// Returns the exclusive ending virtual address of ChkIommuAccessCodeEnd.
    /// @returns Exclusive ending address of the IOMMU check payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetIommuAccessCodeEnd")
    public func GetIommuAccessCodeEnd() uint64;

    /// Reports whether the active x86_64 processor advertises the x86-64-v3 feature set required by historical ABIV1.EXE.
    /// @returns 1 when x86-64-v3 instructions are supported, or 0 on baseline x86-64-v1/v2 or non-x86 processors.
    @DllImport("sip_abi", EntryPoint = "ChkCpuSupportsX86V3")
    public func CpuSupportsX86V3() uint64;

    /// Returns the COFF PE32+ machine identifier for the active target architecture (0x8664 on x86_64, 0xAA64 on ARM64).
    /// @returns Architectural COFF machine constant.
    @DllImport("sip_abi", EntryPoint = "ChkGetTargetArchId")
    public func GetTargetArchId() uint64;

    /// Returns the Ring-3 virtual address of ChkQuotaWorkerStub for spawning G# worker threads inside KERNCHK.EXE.
    /// @returns User-executable instruction pointer of the quota and fairness worker trampoline.
    @DllImport("sip_abi", EntryPoint = "ChkGetQuotaWorkerStubAddr")
    public func GetQuotaWorkerStubAddr() uint64;

    /// Returns the starting virtual address of ChkSleepRevokeCodeStart.
    /// @returns Starting address of the sleeping-task cross-core revoke #PF verification payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetSleepRevokeCodeStart")
    public func GetSleepRevokeCodeStart() uint64;

    /// Returns the exclusive ending virtual address of ChkSleepRevokeCodeEnd.
    /// @returns Exclusive ending address of the sleeping-task cross-core revoke #PF verification payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetSleepRevokeCodeEnd")
    public func GetSleepRevokeCodeEnd() uint64;

    /// Returns the starting virtual address of ChkAdvTrapCodeStart.
    /// @returns Starting address of the Ring-0 adversarial trap, RFLAGS, and exception containment payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetAdvTrapCodeStart")
    public func GetAdvTrapCodeStart() uint64;

    /// Returns the exclusive ending virtual address of ChkAdvTrapCodeEnd.
    /// @returns Exclusive ending address of the Ring-0 adversarial trap payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetAdvTrapCodeEnd")
    public func GetAdvTrapCodeEnd() uint64;

    /// Returns the starting virtual address of ChkAdvHandoffCodeStart.
    /// @returns Starting address of the Ring-0 cross-task direct-handoff vector isolation payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetAdvHandoffCodeStart")
    public func GetAdvHandoffCodeStart() uint64;

    /// Returns the exclusive ending virtual address of ChkAdvHandoffCodeEnd.
    /// @returns Exclusive ending address of the Ring-0 cross-task direct-handoff payload.
    @DllImport("sip_abi", EntryPoint = "ChkGetAdvHandoffCodeEnd")
    public func GetAdvHandoffCodeEnd() uint64;

    /// Returns the Ring-3 virtual address of ChkAdvWorkerStub for spawning G# SMP race worker threads.
    /// @returns User-executable instruction pointer of the Ring-0 adversarial SMP worker trampoline.
    @DllImport("sip_abi", EntryPoint = "ChkGetAdvWorkerStubAddr")
    public func GetAdvWorkerStubAddr() uint64;
}
