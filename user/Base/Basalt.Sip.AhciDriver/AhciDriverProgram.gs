package Basalt.Sip.AhciDriver

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 G# PCIe AHCI 1.3.1 SATA zero-copy block-I/O service multiplexing up to 15 concurrent client sessions over IOMMU PRDT DMA.
public shared class AhciDriverProgram {
    /// Virtual base address for the 4 KB Supervisor control session ring.
    private const CtrlRingBase uint64 = 0x0000008002000000UL

    /// Single-page scratch virtual address for verifying client-registered DMA buffer VMO bounds.
    private const BufProbeVaddr uint64 = 0x0000008002600000UL

    /// Virtual base address for the 4 KB WaitSetWait handle-array VMO.
    private const WaitArrayVaddr uint64 = 0x0000008002700000UL

    /// Virtual base address for mapped client 4 KB SPSC block session rings.
    private const ClientRingBase uint64 = 0x0000008002800000UL

    /// Non-identity 12 GB IOVA base aperture for client-registered DMA buffer VMOs.
    private const ClientDmaIovaBase uint64 = 0x0000000300000000UL

    /// Maximum concurrent client sessions supported by the AHCI block service.
    private const MaxClients int32 = 15

    /// Maximum registered DMA buffer VMOs per client session.
    private const MaxBufsPerClient int32 = 8

    /// Maximum 4 KB pages allowed per registered client DMA buffer (2 MB).
    private const MaxPagesPerBuffer uint64 = 512UL

    /// Entry point invoked by SipStart with the Supervisor bootstrap control channel handle in slot 0.
    /// @param childBootEp Packed bootstrap channel endpoint handle connected to Supervisor.
    /// @param reserved Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(childBootEp uint64, reserved uint64) void {
        let _ = reserved
        var devCap uint64 = 0UL
        var ctrlRingVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(childBootEp, out devCap) || !SipServiceProtocol.RecvHandleBlocking(
            childBootEp,
            out ctrlRingVmo
        ) {
            if devCap != 0UL {
                let _ = SipAbi.CapRevoke(devCap, 0UL)
            }
            if ctrlRingVmo != 0UL {
                let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
            }
            let _ = SipAbi.RingSignal(childBootEp)
            return
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ctrlRingVmo, CtrlRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(devCap, 0UL)
            let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
            let _ = SipAbi.RingSignal(childBootEp)
            return
        }

        let abarIndex = SipAbi.ReadU64(CtrlRingBase + 0x08UL)
        let rawTscHz = SipAbi.ReadU64(CtrlRingBase + 0x18UL)
        let readOnlyCompat = SipAbi.ReadU64(CtrlRingBase + 0x20UL) == 2UL
        let tscHz = if rawTscHz >= 1000000UL {
            rawTscHz
        } else {
            2000000000UL
        }

        var abarVirt uint64 = 0UL
        var workVmo uint64 = 0UL
        var hbaIrq uint64 = 0UL
        var portBase uint64 = 0UL
        var portBit uint32 = 0U
        var totalSectors uint64 = 0UL
        var partBaseLba uint64 = 0UL
        var visibleBlocks uint64 = 0UL
        var serialWord uint64 = 0UL
        var hasWriteCache = false
        var isReadOnlyFat32 = false
        let provGuard = DiskProvisionGuard()

        let initSt = AhciController.Initialize(
            devCap,
            abarIndex,
            tscHz,
            provGuard,
            out abarVirt,
            out workVmo,
            out hbaIrq,
            out portBase,
            out portBit,
            out totalSectors,
            out partBaseLba,
            out visibleBlocks,
            out serialWord,
            out hasWriteCache,
            out isReadOnlyFat32
        )
        if initSt != 1 {
            let code = if initSt == 2 {
                2UL
            } else {
                0xDEAD6301UL
            }
            SipServiceProtocol.InitSessionRing(CtrlRingBase, 1U)
            SipAbi.WriteU64(CtrlRingBase + 0x20UL, code)
            SipAbi.MemoryFence()
            let _ = SipAbi.RingSignal(childBootEp)
            let _ = SipAbi.CapRevoke(devCap, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, CtrlRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
            return
        }

        var waitVmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out waitVmo) != 0L || SipAbi.VmoMap(
            0UL,
            waitVmo,
            WaitArrayVaddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            AhciController.StopPort(portBase, tscHz)
            AhciController.CleanupHardware(devCap, workVmo, hbaIrq)
            if waitVmo != 0UL {
                let _ = SipAbi.CapRevoke(waitVmo, 1UL)
            }
            SipServiceProtocol.InitSessionRing(CtrlRingBase, 1U)
            SipAbi.WriteU64(CtrlRingBase + 0x20UL, 0xDEAD6302UL)
            SipAbi.MemoryFence()
            let _ = SipAbi.RingSignal(childBootEp)
            let _ = SipAbi.CapRevoke(devCap, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, CtrlRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
            return
        }

        if readOnlyCompat {
            partBaseLba = 0UL
            visibleBlocks = 0UL
        }

        SipServiceProtocol.InitSessionRing(CtrlRingBase, 1U)
        SipAbi.WriteU64(CtrlRingBase + 0x20UL, 1UL)
        SipAbi.WriteU64(CtrlRingBase + 0x28UL, visibleBlocks)
        SipAbi.WriteU64(CtrlRingBase + 0x30UL, 512UL)
        SipAbi.WriteU64(CtrlRingBase + 0x38UL, serialWord)
        SipAbi.WriteU64(
            CtrlRingBase + 0x40UL,
            if isReadOnlyFat32 {
                1UL
            } else {
                0UL
            }
        )
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(childBootEp)

        let clientEp = [15]uint64{}
        let clientRingVmo = [15]uint64{}
        let clientIsAdmin = [15]uint8{}
        let bufVmo = [120]uint64{}
        let bufPages = [120]uint64{}
        let bufIova = [120]uint64{}
        let bufRights = [120]uint64{}

        var running = true
        while running {
            var didWork = false
            var opCode uint32 = 0U
            var flags uint32 = 0U
            var reqId uint64 = 0UL
            var arg0 uint64 = 0UL
            var arg1 uint64 = 0UL
            var arg2 uint64 = 0UL
            var arg3 uint64 = 0UL
            var name0 uint64 = 0UL
            var name1 uint64 = 0UL

            while SipServiceProtocol.TryPopRequest(
                CtrlRingBase,
                out opCode,
                out flags,
                out reqId,
                out arg0,
                out arg1,
                out arg2,
                out arg3,
                out name0,
                out name1
            ) {
                didWork = true
                if opCode == SipServiceProtocol.CtrlOpAcceptClient {
                    let isAdmin = (flags & SipServiceProtocol.CtrlFlagAdminProvision) != 0U
                    let st = AcceptClientSession(childBootEp, isAdmin, clientEp, clientRingVmo, clientIsAdmin)
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        childBootEp,
                        CtrlRingBase,
                        st,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else if opCode == SipServiceProtocol.CtrlOpShutdown {
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        childBootEp,
                        CtrlRingBase,
                        SipServiceProtocol.RpcOk,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                    running = false
                    break
                } else {
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        childBootEp,
                        CtrlRingBase,
                        SipServiceProtocol.RpcErrInvalid,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                }
            }

            if !running {
                break
            }

            var s int32 = 0
            while s < MaxClients {
                if clientEp[s] != 0UL {
                    if SipAbi.FastChannelPoll(clientEp[s]) == -10L {
                        clientIsAdmin[s] = 0U
                        CloseClientSession(devCap, s, clientEp, clientRingVmo, bufVmo, bufPages, bufIova, bufRights)
                        didWork = true
                    } else {
                        let ringAddr = ClientRingBase + (uint64(s) * 4096UL)
                        while SipServiceProtocol.TryPopRequest(
                            ringAddr,
                            out opCode,
                            out flags,
                            out reqId,
                            out arg0,
                            out arg1,
                            out arg2,
                            out arg3,
                            out name0,
                            out name1
                        ) {
                            didWork = true
                            var r0 uint64 = 0UL
                            var r1 uint64 = 0UL
                            var r2 uint64 = 0UL
                            var r3 uint64 = 0UL
                            let st = HandleClientRequest(
                                devCap,
                                abarVirt,
                                portBase,
                                portBit,
                                hbaIrq,
                                tscHz,
                                totalSectors,
                                provGuard,
                                ref partBaseLba,
                                ref visibleBlocks,
                                serialWord,
                                hasWriteCache,
                                s,
                                clientIsAdmin[s] != 0U,
                                readOnlyCompat || isReadOnlyFat32,
                                clientEp[s],
                                opCode,
                                arg0,
                                arg1,
                                arg2,
                                arg3,
                                bufVmo,
                                bufPages,
                                bufIova,
                                bufRights,
                                out r0,
                                out r1,
                                out r2,
                                out r3
                            )
                            let _ = SipServiceProtocol.PushResponseAndSignal(
                                clientEp[s],
                                ringAddr,
                                st,
                                reqId,
                                r0,
                                r1,
                                r2,
                                r3
                            )
                        }
                    }
                }
                s = s + 1
            }

            if !didWork {
                if SipAbi.FastChannelPoll(childBootEp) == -10L {
                    break
                }
                var waitCount uint64 = 0UL
                SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), childBootEp)
                waitCount = waitCount + 1UL
                s = 0
                while s < MaxClients {
                    if clientEp[s] != 0UL {
                        SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), clientEp[s])
                        waitCount = waitCount + 1UL
                    }
                    s = s + 1
                }
                SipAbi.MemoryFence()
                var waitIdx uint64 = 0UL
                let wSt = SipAbi.WaitSetWait(waitVmo, 0UL, waitCount, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
                if wSt == -10L {
                    if SipAbi.FastChannelPoll(childBootEp) == -10L {
                        break
                    }
                    s = 0
                    while s < MaxClients {
                        if clientEp[s] != 0UL && SipAbi.FastChannelPoll(clientEp[s]) == -10L {
                            clientIsAdmin[s] = 0U
                            CloseClientSession(devCap, s, clientEp, clientRingVmo, bufVmo, bufPages, bufIova, bufRights)
                        }
                        s = s + 1
                    }
                } else if wSt != 0L {
                    break
                }
            }
        }

        var c int32 = 0
        while c < MaxClients {
            if clientEp[c] != 0UL {
                CloseClientSession(devCap, c, clientEp, clientRingVmo, bufVmo, bufPages, bufIova, bufRights)
            }
            c = c + 1
        }
        AhciController.StopPort(portBase, tscHz)
        AhciController.CleanupHardware(devCap, workVmo, hbaIrq)
        let _ = SipAbi.VmoUnmap(0UL, waitVmo, WaitArrayVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(waitVmo, 1UL)
        let _ = SipAbi.CapRevoke(devCap, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, CtrlRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
    }

    /// Receives a linearly transferred client session endpoint and ring VMO grant from Supervisor into a free client slot.
    /// @param ctrlEp Supervisor control channel endpoint.
    /// @param isAdmin True when Supervisor authorized admin disk provisioning RPCs on this session.
    /// @param clientEp Active client endpoint table.
    /// @param clientRingVmo Active client session ring VMO grant table.
    /// @param clientIsAdmin Active per-client admin authorization flag table.
    /// @returns RpcOk on success, or a negative RPC error code.
    private func AcceptClientSession(
        ctrlEp uint64,
        isAdmin bool,
        clientEp[]uint64,
        clientRingVmo[]uint64,
        clientIsAdmin[]uint8
    ) int32 {
        var ep uint64 = 0UL
        var ringVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ep) || !SipServiceProtocol.RecvHandleBlocking(
            ctrlEp,
            out ringVmo
        ) {
            if ep != 0UL {
                let _ = SipAbi.CapRevoke(ep, 0UL)
            }
            if ringVmo != 0UL {
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return SipServiceProtocol.RpcErrInvalid
        }

        var slot int32 = -1
        var i int32 = 0
        while i < MaxClients {
            if clientEp[i] == 0UL {
                slot = i
                break
            }
            i = i + 1
        }
        if slot < 0 {
            let _ = SipAbi.CapRevoke(ep, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrNoSpace
        }

        let targetAddr = ClientRingBase + (uint64(slot) * 4096UL)
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ringVmo, targetAddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(ep, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrIo
        }

        clientEp[slot] = ep
        clientRingVmo[slot] = ringVmo
        clientIsAdmin[slot] = if isAdmin {
            1U
        } else {
            0U
        }
        return SipServiceProtocol.RpcOk
    }

    /// Dispatches one block-I/O or admin provisioning request for client session <paramref name="sessionSlot"/>.
    /// @param devCap Leased AHCI DeviceCap capability handle.
    /// @param abarVirt Mapped ABAR virtual base address.
    /// @param portBase Mapped active SATA port register base address.
    /// @param portBit Single-bit port mask for HBA.IS clearing.
    /// @param hbaIrq Bound MSI or MSI-X IrqEvent handle.
    /// @param tscHz Calibrated platform TSC frequency in Hz.
    /// @param totalSectors Total physical 512-byte sectors reported by ATA IDENTIFY.
    /// @param provGuard Non-destructive GPT provisioning guard protecting pre-existing foreign partitions.
    /// @param partBaseLba Starting 512-byte sector LBA of the authorized BasaltFS extent.
    /// @param visibleBlocks Total authorized BasaltFS 512-byte sectors exposed to normal clients.
    /// @param serialWord Unswapped 8-byte ASCII serial prefix.
    /// @param hasWriteCache True when the SATA drive advertises an enabled volatile write cache.
    /// @param sessionSlot Zero-based client session slot (0..14).
    /// @param isAdmin True when Supervisor authorized admin disk provisioning RPCs for this session.
    /// @param readOnlyCompat True when profile=hwcheck read-only lockout forbids all physical disk writes.
    /// @param ep Client session channel endpoint handle.
    /// @param opCode Block-I/O operation code.
    /// @param arg0 First request argument word.
    /// @param arg1 Second request argument word.
    /// @param arg2 Third request argument word.
    /// @param arg3 Fourth request argument word.
    /// @param bufVmo Flat 120-entry table of registered client DMA VMO handles.
    /// @param bufPages Flat 120-entry table of registered DMA buffer page counts.
    /// @param bufIova Flat 120-entry table of bound non-identity IOVAs.
    /// @param bufRights Flat 120-entry table of registered DMA buffer direction rights.
    /// @param outR0 Receives response Res0.
    /// @param outR1 Receives response Res1.
    /// @param outR2 Receives response Res2.
    /// @param outR3 Receives response Res3.
    /// @returns Signed RPC status code.
    private func HandleClientRequest(
        devCap uint64,
        abarVirt uint64,
        portBase uint64,
        portBit uint32,
        hbaIrq uint64,
        tscHz uint64,
        totalSectors uint64,
        provGuard DiskProvisionGuard,
        ref partBaseLba uint64,
        ref visibleBlocks uint64,
        serialWord uint64,
        hasWriteCache bool,
        sessionSlot int32,
        isAdmin bool,
        readOnlyCompat bool,
        ep uint64,
        opCode uint32,
        arg0 uint64,
        arg1 uint64,
        arg2 uint64,
        arg3 uint64,
        bufVmo[]uint64,
        bufPages[]uint64,
        bufIova[]uint64,
        bufRights[]uint64,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL

        if opCode == SipServiceProtocol.BlkOpQueryGeometry {
            outR0 = visibleBlocks
            outR1 = 512UL
            outR2 = MaxPagesPerBuffer
            outR3 = serialWord
            return SipServiceProtocol.RpcOk
        }

        if opCode == SipServiceProtocol.BlkOpQueryDiskLayout {
            if !isAdmin {
                return SipServiceProtocol.RpcErrDenied
            }
            outR0 = totalSectors
            outR1 = 512UL |
            (uint64(provGuard.ForeignCount & 0xFFFF) << 32) |
            (uint64(provGuard.LayoutState & 0xFFU) << 48)
            outR2 = visibleBlocks
            outR3 = serialWord
            return SipServiceProtocol.RpcOk
        }

        if opCode == SipServiceProtocol.BlkOpAuthorizeErase {
            if !isAdmin ||
                readOnlyCompat ||
                visibleBlocks > 0UL ||
                provGuard.LayoutState == SipServiceProtocol.DiskLayoutUnreadable {
                return SipServiceProtocol.RpcErrDenied
            }
            if arg0 != SipServiceProtocol.EraseDiskConfirmMagic || arg1 != totalSectors {
                return SipServiceProtocol.RpcErrInvalid
            }
            provGuard.AuthorizeErase()
            outR0 = 1UL
            return SipServiceProtocol.RpcOk
        }

        if opCode == SipServiceProtocol.BlkOpRebindBasaltPartition {
            if !isAdmin || readOnlyCompat {
                return SipServiceProtocol.RpcErrDenied
            }
            var newBase uint64 = 0UL
            var newVis uint64 = 0UL
            var newRoFat = false
            if AhciController.InspectPartitionSafety(
                abarVirt,
                portBase,
                portBit,
                hbaIrq,
                tscHz,
                totalSectors,
                provGuard,
                out newBase,
                out newVis,
                out newRoFat
            ) {
                partBaseLba = newBase
                visibleBlocks = newVis
            } else {
                partBaseLba = 0UL
                visibleBlocks = 0UL
            }
            outR0 = partBaseLba
            outR1 = visibleBlocks
            outR2 = provGuard.EspFirst
            outR3 = if provGuard.EspFirst >= 34UL && provGuard.EspLast >= provGuard.EspFirst {
                provGuard.EspLast - provGuard.EspFirst + 1UL
            } else {
                0UL
            }
            return SipServiceProtocol.RpcOk
        }

        if opCode == SipServiceProtocol.BlkOpRegisterBuffer {
            var vmoHandle uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out vmoHandle) {
                return SipServiceProtocol.RpcErrInvalid
            }
            let pageCount = (arg0 + 4095UL) >> 12
            let dmaRights = if arg1 == 0UL {
                SipAbi.DmaReadWrite
            } else {
                arg1
            }
            if pageCount == 0UL || pageCount > MaxPagesPerBuffer || (dmaRights & 3UL) == 0UL {
                let _ = SipAbi.CapRevoke(vmoHandle, 1UL)
                return SipServiceProtocol.RpcErrInvalid
            }

            let baseSlot = sessionSlot * MaxBufsPerClient
            var freeIdx int32 = -1
            var b int32 = 0
            while b < MaxBufsPerClient {
                if bufVmo[baseSlot + b] == 0UL {
                    freeIdx = b
                    break
                }
                b = b + 1
            }
            if freeIdx < 0 {
                let _ = SipAbi.CapRevoke(vmoHandle, 1UL)
                return SipServiceProtocol.RpcErrNoSpace
            }

            let mapProt = if (dmaRights & SipAbi.DmaWrite) != 0UL {
                SipAbi.ProtReadWrite
            } else {
                SipAbi.ProtRead
            }
            var probeMapped uint64 = 0UL
            let lastPageOff = (pageCount - 1UL) * 4096UL
            if SipAbi.VmoMap(0UL, vmoHandle, BufProbeVaddr, lastPageOff, 4096UL, mapProt, out probeMapped) != 0L {
                let _ = SipAbi.CapRevoke(vmoHandle, 1UL)
                return SipServiceProtocol.RpcErrInvalid
            }
            let _ = SipAbi.VmoUnmap(0UL, vmoHandle, BufProbeVaddr, lastPageOff, 4096UL)
            if SipAbi.VmoMap(0UL, vmoHandle, BufProbeVaddr, 0x200000UL, 4096UL, mapProt, out probeMapped) == 0L {
                let _ = SipAbi.VmoUnmap(0UL, vmoHandle, BufProbeVaddr, 0x200000UL, 4096UL)
                let _ = SipAbi.CapRevoke(vmoHandle, 1UL)
                return SipServiceProtocol.RpcErrInvalid
            }

            let iova = ClientDmaIovaBase + (uint64(sessionSlot) * 0x10000000UL) + (uint64(freeIdx) * 0x200000UL)
            if SipAbi.IommuBindVmo(devCap, vmoHandle, iova, dmaRights) != 0L {
                let _ = SipAbi.CapRevoke(vmoHandle, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }

            bufVmo[baseSlot + freeIdx] = vmoHandle
            bufPages[baseSlot + freeIdx] = pageCount
            bufIova[baseSlot + freeIdx] = iova
            bufRights[baseSlot + freeIdx] = dmaRights
            outR0 = uint64(freeIdx)
            outR1 = iova
            return SipServiceProtocol.RpcOk
        }

        if opCode == SipServiceProtocol.BlkOpUnregisterBuffer {
            if arg0 >= uint64(MaxBufsPerClient) {
                return SipServiceProtocol.RpcErrInvalid
            }
            let flat = (sessionSlot * MaxBufsPerClient) + int32(arg0)
            if bufVmo[flat] == 0UL {
                return SipServiceProtocol.RpcErrNotFound
            }
            let _ = SipAbi.IommuUnbindVmo(devCap, bufVmo[flat], bufIova[flat])
            let _ = SipAbi.CapRevoke(bufVmo[flat], 1UL)
            bufVmo[flat] = 0UL
            bufPages[flat] = 0UL
            bufIova[flat] = 0UL
            bufRights[flat] = 0UL
            return SipServiceProtocol.RpcOk
        }

        let isRawRead = opCode == SipServiceProtocol.BlkOpReadDiskRaw
        let isRawWrite = opCode == SipServiceProtocol.BlkOpWriteDiskProvision
        if opCode == SipServiceProtocol.BlkOpReadBlocks ||
            opCode == SipServiceProtocol.BlkOpWriteBlocks ||
            isRawRead ||
            isRawWrite {
            if (isRawRead || isRawWrite) && !isAdmin {
                return SipServiceProtocol.RpcErrDenied
            }
            if readOnlyCompat && (opCode == SipServiceProtocol.BlkOpWriteBlocks || isRawWrite) {
                return SipServiceProtocol.RpcErrDenied
            }
            let maxSectorsPerRpc = MaxPagesPerBuffer * 8UL
            let limitBlocks = if isRawRead || isRawWrite {
                totalSectors
            } else {
                visibleBlocks
            }
            if arg0 >= uint64(MaxBufsPerClient) ||
                arg3 == 0UL ||
                arg3 > maxSectorsPerRpc ||
                arg2 >= limitBlocks ||
                arg3 > (limitBlocks - arg2) {
                return SipServiceProtocol.RpcErrInvalid
            }
            if isRawWrite && !provGuard.IsWriteRangeAllowed(arg2, arg3, totalSectors) {
                return SipServiceProtocol.RpcErrDenied
            }
            let flat = (sessionSlot * MaxBufsPerClient) + int32(arg0)
            if bufVmo[flat] == 0UL {
                return SipServiceProtocol.RpcErrNotFound
            }
            let pagesNeeded = (arg3 + 7UL) >> 3
            if arg1 > bufPages[flat] || pagesNeeded > (bufPages[flat] - arg1) {
                return SipServiceProtocol.RpcErrInvalid
            }

            let isWrite = opCode == SipServiceProtocol.BlkOpWriteBlocks || isRawWrite
            if isWrite && (bufRights[flat] & SipAbi.DmaRead) == 0UL {
                return SipServiceProtocol.RpcErrDenied
            }
            if !isWrite && (bufRights[flat] & SipAbi.DmaWrite) == 0UL {
                return SipServiceProtocol.RpcErrDenied
            }
            let maxSectorsPerCmd = AhciController.MaxPrdtPages * 8UL
            var remBlocks = arg3
            var curLba = if isRawRead || isRawWrite {
                arg2
            } else {
                partBaseLba + arg2
            }
            var curPage = arg1
            while remBlocks > 0UL {
                let chunkSectors = if remBlocks > maxSectorsPerCmd {
                    maxSectorsPerCmd
                } else {
                    remBlocks
                }
                let chunkPages = (chunkSectors + 7UL) >> 3
                let baseIova = bufIova[flat] + (curPage * 4096UL)
                if !AhciController.SubmitDmaExt(
                    abarVirt,
                    portBase,
                    portBit,
                    hbaIrq,
                    tscHz,
                    isWrite,
                    curLba,
                    chunkSectors,
                    baseIova
                ) {
                    return SipServiceProtocol.RpcErrIo
                }
                remBlocks = remBlocks - chunkSectors
                curLba = curLba + chunkSectors
                curPage = curPage + chunkPages
            }
            outR0 = arg3
            return SipServiceProtocol.RpcOk
        }

        if opCode == SipServiceProtocol.BlkOpFlush || opCode == SipServiceProtocol.BlkOpFlushDiskRaw {
            if readOnlyCompat || (opCode == SipServiceProtocol.BlkOpFlushDiskRaw && !isAdmin) {
                return SipServiceProtocol.RpcErrDenied
            }
            if !hasWriteCache {
                return SipServiceProtocol.RpcOk
            }
            return if AhciController.SubmitFlushExt(abarVirt, portBase, portBit, hbaIrq, tscHz) {
                SipServiceProtocol.RpcOk
            } else {
                SipServiceProtocol.RpcErrIo
            }
        }

        if opCode == SipServiceProtocol.BlkOpInjectCrashForTest && arg0 == SipServiceProtocol.CrashInjectMagic {
            let _ = SipAbi.ReadU64(0x0000000000000FE0UL)
        }

        return SipServiceProtocol.RpcErrInvalid
    }

    /// Unbinds all IOMMU DMA buffers and closes the session endpoint and ring VMO for <paramref name="slot"/>.
    /// @param devCap Leased AHCI DeviceCap handle.
    /// @param slot Zero-based client session slot.
    /// @param clientEp Active client endpoint table.
    /// @param clientRingVmo Active client ring VMO table.
    /// @param bufVmo Flat registered DMA buffer VMO table.
    /// @param bufPages Flat registered DMA buffer page count table.
    /// @param bufIova Flat registered DMA buffer IOVA table.
    /// @param bufRights Flat registered DMA buffer direction rights table.
    private func CloseClientSession(
        devCap uint64,
        slot int32,
        clientEp[]uint64,
        clientRingVmo[]uint64,
        bufVmo[]uint64,
        bufPages[]uint64,
        bufIova[]uint64,
        bufRights[]uint64
    ) void {
        let baseSlot = slot * MaxBufsPerClient
        var b int32 = 0
        while b < MaxBufsPerClient {
            let flat = baseSlot + b
            if bufVmo[flat] != 0UL {
                let _ = SipAbi.IommuUnbindVmo(devCap, bufVmo[flat], bufIova[flat])
                let _ = SipAbi.CapRevoke(bufVmo[flat], 1UL)
                bufVmo[flat] = 0UL
                bufPages[flat] = 0UL
                bufIova[flat] = 0UL
                bufRights[flat] = 0UL
            }
            b = b + 1
        }
        if clientEp[slot] != 0UL {
            let _ = SipAbi.CapRevoke(clientEp[slot], 0UL)
            clientEp[slot] = 0UL
        }
        if clientRingVmo[slot] != 0UL {
            let ringAddr = ClientRingBase + (uint64(slot) * 4096UL)
            let _ = SipAbi.VmoUnmap(0UL, clientRingVmo[slot], ringAddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(clientRingVmo[slot], 1UL)
            clientRingVmo[slot] = 0UL
        }
    }
}
