package Basalt.Sip.NvmeDriver

import Basalt.Sip.Common

/// Production Ring-3 NVMe zero-copy block-I/O service multiplexing up to 15 concurrent client sessions over multi-page PRP-list VT-d DMA and MSI-X.
public shared class NvmeBlockService {
    /// Single-page scratch virtual address for verifying client-registered DMA buffer VMO bounds.
    private const BufProbeVaddr uint64 = 0x0000008002600000UL

    /// Virtual base address for the 4 KB WaitSetWait handle-array VMO.
    private const WaitArrayVaddr uint64 = 0x0000008002700000UL

    /// Virtual base address for mapped client 4 KB SPSC block session rings.
    private const ClientRingBase uint64 = 0x0000008002800000UL

    /// Virtual base address where the supervisor-backed persistent 64 MB RAM-disk VMO is mapped.
    private const RamDiskVaddr uint64 = 0x0000008010000000UL

    /// Virtual base aperture for client-registered buffer VMOs in RAM-disk mode (2 MB per flat slot).
    private const RamClientBufBase uint64 = 0x0000008020000000UL

    /// Non-identity 12 GB IOVA base aperture for client-registered DMA buffer VMOs.
    private const ClientDmaIovaBase uint64 = 0x0000000300000000UL

    /// Byte size of the persistent service queue VMO (5 pages: ASQ, ACQ, IOSQ, IOCQ, and 4 KB PRP list page).
    private const ServiceQueueVmoBytes uint64 = 20480UL

    /// Byte offset inside the service queue VMO holding the 4 KB NVMe PRP list page.
    private const PrpListPageOffset uint64 = 0x4000UL

    /// Maximum concurrent client sessions supported by the block service.
    private const MaxClients int32 = 15

    /// Maximum registered DMA buffer VMOs per client session.
    private const MaxBufsPerClient int32 = 8

    /// Maximum 4 KB pages allowed per registered client DMA buffer (2 MB).
    private const MaxPagesPerBuffer uint64 = 512UL

    /// Maximum 4 KB pages submitted in a single multi-page NVMe PRP-list command (512 KB).
    private const MaxPagesPerNvmeCommand uint64 = 128UL

    /// Executes the persistent multi-client NVMe zero-copy block-I/O service loop until CtrlOpShutdown or control-channel closure.
    /// @param devCap Leased DeviceCap capability handle for the PCIe NVMe controller.
    /// @param msixVectors Available hardware interrupt vector count (1 for legacy MSI or >= 2 for MSI-X).
    /// @param ctrlEp Supervisor control channel endpoint handle (slot 0).
    /// @param ctrlRingVmo Derived VMO handle backing <paramref name="ctrlRingVaddr"/>.
    /// @param ctrlRingVaddr Mapped 4 KB virtual address of the supervisor control ring.
    public func Run(devCap uint64, msixVectors uint64, ctrlEp uint64, ctrlRingVmo uint64, ctrlRingVaddr uint64) void {
        var barVirt uint64 = 0UL
        var queueVmo uint64 = 0UL
        var idVmo uint64 = 0UL
        var waitVmo uint64 = 0UL
        var queueMapped uint64 = 0UL
        var idMapped uint64 = 0UL
        var waitMapped uint64 = 0UL
        var adminIrq uint64 = 0UL
        var ioIrq uint64 = 0UL
        let sharedIrq = msixVectors < 2UL
        let readOnlyCompat = SipAbi.ReadU64(ctrlRingVaddr + 0x20UL) == 2UL

        var initOk bool = SipAbi.MmioMapBar(devCap, 0UL, NvmeDriverProgram.Bar0Base, out barVirt) == 0L
        if initOk {
            initOk = SipAbi.VmoCreate(ServiceQueueVmoBytes, out queueVmo) == 0L
        }
        if initOk {
            initOk = SipAbi.VmoMap(
                0UL,
                queueVmo,
                NvmeDriverProgram.QueueVaddr,
                0UL,
                ServiceQueueVmoBytes,
                SipAbi.ProtReadWrite,
                out queueMapped
            ) == 0L
        }
        if initOk {
            initOk = SipAbi.IommuBindVmo(devCap, queueVmo, NvmeDriverProgram.QueueIova, SipAbi.DmaReadWrite) == 0L
        }
        if initOk {
            initOk = SipAbi.VmoCreate(4096UL, out idVmo) == 0L
        }
        if initOk {
            initOk = SipAbi.VmoMap(
                0UL,
                idVmo,
                NvmeDriverProgram.DataVaddr,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out idMapped
            ) == 0L
        }
        if initOk {
            initOk = SipAbi.IommuBindVmo(devCap, idVmo, NvmeDriverProgram.DataIova, SipAbi.DmaReadWrite) == 0L
        }
        if initOk {
            initOk = SipAbi.VmoCreate(4096UL, out waitVmo) == 0L
        }
        if initOk {
            initOk = SipAbi.VmoMap(
                0UL,
                waitVmo,
                WaitArrayVaddr,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out waitMapped
            ) == 0L
        }
        if initOk {
            initOk = SipAbi.IrqBindEvent(devCap, 0UL, out adminIrq) == 0L
        }
        if initOk {
            if sharedIrq {
                ioIrq = adminIrq
            } else {
                initOk = SipAbi.IrqBindEvent(devCap, 1UL, out ioIrq) == 0L
            }
        }
        if !initOk {
            CleanupHardware(
                devCap,
                queueVmo,
                idVmo,
                waitVmo,
                adminIrq,
                ioIrq,
                ctrlRingVmo,
                ctrlRingVaddr,
                ctrlEp,
                0xDEAD3B01UL
            )
            return
        }

        let cap = SipAbi.ReadU64(barVirt + 0x00UL)
        let dstrdBytes = 4UL << int32((cap >> 32) & 0xFUL)
        let mpsMin = (cap >> 48) & 0xFUL
        if mpsMin != 0UL {
            FallbackToRamDisk(
                devCap,
                0UL,
                queueVmo,
                idVmo,
                waitVmo,
                adminIrq,
                ioIrq,
                0UL,
                ctrlEp,
                ctrlRingVmo,
                ctrlRingVaddr
            )
            return
        }

        let ccCur = SipAbi.ReadU32(barVirt + 0x14UL)
        if (ccCur & 1U) != 0U {
            SipAbi.WriteU32(barVirt + 0x14UL, ccCur & 0xFFFFFFFEU)
            if !NvmeDriverProgram.WaitControllerReady(barVirt, false) {
                FallbackToRamDisk(
                    devCap,
                    0UL,
                    queueVmo,
                    idVmo,
                    waitVmo,
                    adminIrq,
                    ioIrq,
                    0UL,
                    ctrlEp,
                    ctrlRingVmo,
                    ctrlRingVaddr
                )
                return
            }
        }

        SipAbi.WriteU32(barVirt + 0x24UL, 0x000F000FU)
        SipAbi.WriteU32(barVirt + 0x28UL, uint32(NvmeDriverProgram.QueueIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(barVirt + 0x2CUL, uint32(NvmeDriverProgram.QueueIova >> 32))
        let acqIova = NvmeDriverProgram.QueueIova + 0x1000UL
        SipAbi.WriteU32(barVirt + 0x30UL, uint32(acqIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(barVirt + 0x34UL, uint32(acqIova >> 32))
        SipAbi.MemoryFence()
        SipAbi.WriteU32(barVirt + 0x14UL, 0x00460001U)
        if !NvmeDriverProgram.WaitControllerReady(barVirt, true) {
            FallbackToRamDisk(
                devCap,
                barVirt,
                queueVmo,
                idVmo,
                waitVmo,
                adminIrq,
                ioIrq,
                0UL,
                ctrlEp,
                ctrlRingVmo,
                ctrlRingVaddr
            )
            return
        }

        var adminSqTail uint32 = 0U
        var adminCqHead uint32 = 0U
        var adminPhase uint32 = 1U
        var adminIrqs uint64 = 0UL
        var nextCid uint32 = 1U

        if !NvmeDriverProgram.SubmitAndAwait(
            barVirt,
            dstrdBytes,
            0UL,
            NvmeDriverProgram.QueueVaddr + 0x0000UL,
            NvmeDriverProgram.QueueVaddr + 0x1000UL,
            adminIrq,
            0x06U,
            nextCid,
            0U,
            NvmeDriverProgram.DataIova,
            1U,
            0U,
            0U,
            ref adminSqTail,
            ref adminCqHead,
            ref adminPhase,
            ref adminIrqs
        ) {
            FallbackToRamDisk(
                devCap,
                barVirt,
                queueVmo,
                idVmo,
                waitVmo,
                adminIrq,
                ioIrq,
                0UL,
                ctrlEp,
                ctrlRingVmo,
                ctrlRingVaddr
            )
            return
        }
        nextCid = nextCid + 1U

        let serialWord = SipAbi.ReadU64(NvmeDriverProgram.DataVaddr + 4UL)
        let mdtsRaw = SipAbi.ReadU8(NvmeDriverProgram.DataVaddr + 77UL)
        var maxPagesPerCmd uint64 = MaxPagesPerNvmeCommand
        if mdtsRaw > 0U && mdtsRaw < 7U {
            maxPagesPerCmd = 1UL << int32(mdtsRaw)
        }
        let hasVwc = (SipAbi.ReadU8(NvmeDriverProgram.DataVaddr + 525UL) & 1U) != 0U

        if !NvmeDriverProgram.SubmitAndAwait(
            barVirt,
            dstrdBytes,
            0UL,
            NvmeDriverProgram.QueueVaddr + 0x0000UL,
            NvmeDriverProgram.QueueVaddr + 0x1000UL,
            adminIrq,
            0x06U,
            nextCid,
            1U,
            NvmeDriverProgram.DataIova,
            0U,
            0U,
            0U,
            ref adminSqTail,
            ref adminCqHead,
            ref adminPhase,
            ref adminIrqs
        ) {
            FallbackToRamDisk(
                devCap,
                barVirt,
                queueVmo,
                idVmo,
                waitVmo,
                adminIrq,
                ioIrq,
                serialWord,
                ctrlEp,
                ctrlRingVmo,
                ctrlRingVaddr
            )
            return
        }
        nextCid = nextCid + 1U
        let nsBlocks = SipAbi.ReadU64(NvmeDriverProgram.DataVaddr + 0x00UL)
        let flbas = uint64(SipAbi.ReadU8(NvmeDriverProgram.DataVaddr + 26UL) & 0x0FU)
        let lbaf = SipAbi.ReadU32(NvmeDriverProgram.DataVaddr + 128UL + (flbas * 4UL))
        let lbads = (lbaf >> 16) & 0xFFU
        let sectorSizeOk = lbads == 9U

        let ioCqCdw11 = if sharedIrq {
            0x00000003U
        } else {
            0x00010003U
        }
        if !NvmeDriverProgram.SubmitAndAwait(
            barVirt,
            dstrdBytes,
            0UL,
            NvmeDriverProgram.QueueVaddr + 0x0000UL,
            NvmeDriverProgram.QueueVaddr + 0x1000UL,
            adminIrq,
            0x05U,
            nextCid,
            0U,
            NvmeDriverProgram.QueueIova + 0x3000UL,
            0x000F0001U,
            ioCqCdw11,
            0U,
            ref adminSqTail,
            ref adminCqHead,
            ref adminPhase,
            ref adminIrqs
        ) {
            FallbackToRamDisk(
                devCap,
                barVirt,
                queueVmo,
                idVmo,
                waitVmo,
                adminIrq,
                ioIrq,
                serialWord,
                ctrlEp,
                ctrlRingVmo,
                ctrlRingVaddr
            )
            return
        }
        nextCid = nextCid + 1U

        if !NvmeDriverProgram.SubmitAndAwait(
            barVirt,
            dstrdBytes,
            0UL,
            NvmeDriverProgram.QueueVaddr + 0x0000UL,
            NvmeDriverProgram.QueueVaddr + 0x1000UL,
            adminIrq,
            0x01U,
            nextCid,
            0U,
            NvmeDriverProgram.QueueIova + 0x2000UL,
            0x000F0001U,
            0x00010001U,
            0U,
            ref adminSqTail,
            ref adminCqHead,
            ref adminPhase,
            ref adminIrqs
        ) {
            FallbackToRamDisk(
                devCap,
                barVirt,
                queueVmo,
                idVmo,
                waitVmo,
                adminIrq,
                ioIrq,
                serialWord,
                ctrlEp,
                ctrlRingVmo,
                ctrlRingVaddr
            )
            return
        }
        nextCid = nextCid + 1U

        var ioSqTail uint32 = 0U
        var ioCqHead uint32 = 0U
        var ioPhase uint32 = 1U
        var ioIrqs uint64 = 0UL

        var partitionBaseLba uint64 = 0UL
        var visibleBlocks uint64 = nsBlocks
        let provGuard = DiskProvisionGuard()
        provGuard.SectorSizeOk = sectorSizeOk
        let inspectedSafe = InspectNamespaceWriteSafety(
            barVirt,
            dstrdBytes,
            ioIrq,
            nsBlocks,
            provGuard,
            ref nextCid,
            ref ioSqTail,
            ref ioCqHead,
            ref ioPhase,
            ref ioIrqs,
            out partitionBaseLba,
            out visibleBlocks
        )
        let allowHwWrite = inspectedSafe && !readOnlyCompat
        var ramOverlayVmo uint64 = 0UL
        var ramOverlayBlocks uint64 = 0UL
        if !allowHwWrite {
            if nsBlocks < 64UL {
                FallbackToRamDisk(
                    devCap,
                    barVirt,
                    queueVmo,
                    idVmo,
                    waitVmo,
                    adminIrq,
                    ioIrq,
                    serialWord,
                    ctrlEp,
                    ctrlRingVmo,
                    ctrlRingVaddr
                )
                return
            }
            partitionBaseLba = 0UL
            visibleBlocks = 0UL
            SipServiceProtocol.InitSessionRing(ctrlRingVaddr, 1U)
            SipAbi.WriteU64(ctrlRingVaddr + 0x20UL, 3UL)
            SipAbi.WriteU64(ctrlRingVaddr + 0x28UL, nsBlocks)
            SipAbi.WriteU64(ctrlRingVaddr + 0x30UL, 512UL)
            SipAbi.WriteU64(ctrlRingVaddr + 0x38UL, serialWord)
            SipAbi.MemoryFence()
            let _ = SipAbi.RingSignal(ctrlEp)

            var supReply = SipAbi.ReadU64(ctrlRingVaddr + 0x20UL)
            while supReply == 3UL {
                var supWaitIdx uint64 = 0UL
                if SipAbi.WaitSetWait(0UL, ctrlEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out supWaitIdx) != 0L {
                    CleanupHardware(
                        devCap,
                        queueVmo,
                        idVmo,
                        waitVmo,
                        adminIrq,
                        ioIrq,
                        ctrlRingVmo,
                        ctrlRingVaddr,
                        0UL,
                        0UL
                    )
                    return
                }
                SipAbi.MemoryFence()
                supReply = SipAbi.ReadU64(ctrlRingVaddr + 0x20UL)
            }
            if supReply == 5UL {
                var ramMapped uint64 = 0UL
                if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ramOverlayVmo) || SipAbi.VmoMap(
                    0UL,
                    ramOverlayVmo,
                    RamDiskVaddr,
                    0UL,
                    SipServiceProtocol.RamDiskBytes,
                    SipAbi.ProtReadWrite,
                    out ramMapped
                ) != 0L {
                    if ramOverlayVmo != 0UL {
                        let _ = SipAbi.CapRevoke(ramOverlayVmo, 1UL)
                    }
                    CleanupHardware(
                        devCap,
                        queueVmo,
                        idVmo,
                        waitVmo,
                        adminIrq,
                        ioIrq,
                        ctrlRingVmo,
                        ctrlRingVaddr,
                        ctrlEp,
                        0xDEAD3B82UL
                    )
                    return
                }
                ramOverlayBlocks = SipServiceProtocol.RamDiskBytes >> 9
            }
        }

        SipServiceProtocol.InitSessionRing(ctrlRingVaddr, 1U)
        SipAbi.WriteU64(ctrlRingVaddr + 0x20UL, 1UL)
        SipAbi.WriteU64(
            ctrlRingVaddr + 0x28UL,
            if ramOverlayBlocks > 0UL {
                ramOverlayBlocks
            } else {
                visibleBlocks
            }
        )
        SipAbi.WriteU64(ctrlRingVaddr + 0x30UL, 512UL)
        SipAbi.WriteU64(
            ctrlRingVaddr + 0x38UL,
            if ramOverlayBlocks > 0UL {
                SipServiceProtocol.RamDiskSerialMagic
            } else {
                serialWord
            }
        )
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(ctrlEp)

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
                ctrlRingVaddr,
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
                    let st = AcceptClientSession(ctrlEp, isAdmin, clientEp, clientRingVmo, clientIsAdmin)
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        ctrlEp,
                        ctrlRingVaddr,
                        st,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else if opCode == SipServiceProtocol.CtrlOpShutdown {
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        ctrlEp,
                        ctrlRingVaddr,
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
                        ctrlEp,
                        ctrlRingVaddr,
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
                        CloseHardwareOrOverlayClientSession(
                            devCap,
                            s,
                            ramOverlayVmo != 0UL && clientIsAdmin[s] == 0U,
                            clientEp,
                            clientRingVmo,
                            clientIsAdmin,
                            bufVmo,
                            bufPages,
                            bufIova,
                            bufRights
                        )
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
                            let useOverlay = ramOverlayVmo != 0UL && clientIsAdmin[s] == 0U
                            let st = if useOverlay {
                                HandleRamDiskClientRequest(
                                    ramOverlayBlocks,
                                    SipServiceProtocol.RamDiskSerialMagic,
                                    s,
                                    clientEp[s],
                                    opCode,
                                    arg0,
                                    arg1,
                                    arg2,
                                    arg3,
                                    bufVmo,
                                    bufPages,
                                    bufRights,
                                    out r0,
                                    out r1,
                                    out r2,
                                    out r3
                                )
                            } else {
                                HandleClientRequest(
                                    devCap,
                                    barVirt,
                                    dstrdBytes,
                                    ioIrq,
                                    nsBlocks,
                                    provGuard,
                                    ref partitionBaseLba,
                                    ref visibleBlocks,
                                    serialWord,
                                    maxPagesPerCmd,
                                    hasVwc,
                                    s,
                                    clientIsAdmin[s] != 0U,
                                    readOnlyCompat,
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
                                    ref nextCid,
                                    ref ioSqTail,
                                    ref ioCqHead,
                                    ref ioPhase,
                                    ref ioIrqs,
                                    out r0,
                                    out r1,
                                    out r2,
                                    out r3
                                )
                            }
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
                if SipAbi.FastChannelPoll(ctrlEp) == -10L {
                    break
                }
                var waitCount uint64 = 0UL
                SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), ctrlEp)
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
                    if SipAbi.FastChannelPoll(ctrlEp) == -10L {
                        break
                    }
                    s = 0
                    while s < MaxClients {
                        if clientEp[s] != 0UL && SipAbi.FastChannelPoll(clientEp[s]) == -10L {
                            CloseHardwareOrOverlayClientSession(
                                devCap,
                                s,
                                ramOverlayVmo != 0UL && clientIsAdmin[s] == 0U,
                                clientEp,
                                clientRingVmo,
                                clientIsAdmin,
                                bufVmo,
                                bufPages,
                                bufIova,
                                bufRights
                            )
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
                CloseHardwareOrOverlayClientSession(
                    devCap,
                    c,
                    ramOverlayVmo != 0UL && clientIsAdmin[c] == 0U,
                    clientEp,
                    clientRingVmo,
                    clientIsAdmin,
                    bufVmo,
                    bufPages,
                    bufIova,
                    bufRights
                )
            }
            c = c + 1
        }
        if ramOverlayVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, ramOverlayVmo, RamDiskVaddr, 0UL, SipServiceProtocol.RamDiskBytes)
            let _ = SipAbi.CapRevoke(ramOverlayVmo, 1UL)
        }
        CleanupHardware(devCap, queueVmo, idVmo, waitVmo, adminIrq, ioIrq, ctrlRingVmo, ctrlRingVaddr, 0UL, 0UL)
    }

    /// Receives a linearly transferred client session endpoint and ring VMO grant from Supervisor into a free client slot.
    /// @param ctrlEp Supervisor control channel endpoint.
    /// @param isAdmin True when Supervisor authorized admin disk provisioning RPCs on this session.
    /// @param clientEp Active client endpoint table.
    /// @param clientRingVmo Active client session ring VMO grant table.
    /// @param clientIsAdmin Active per-client admin authorization flag table.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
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
    /// @param devCap Leased NVMe DeviceCap capability handle.
    /// @param barVirt Mapped BAR0 Ring-3 virtual base address.
    /// @param dstrdBytes NVMe doorbell stride in bytes.
    /// @param ioIrq Bound I/O MSI-X IrqEvent capability handle.
    /// @param nsBlocks Total physical 512-byte sectors reported by NVMe Namespace 1.
    /// @param provGuard Non-destructive GPT provisioning guard protecting pre-existing foreign partitions.
    /// @param partitionBaseLba First physical 512-byte sector of the authorized BasaltFS extent.
    /// @param visibleBlocks Total authorized BasaltFS 512-byte sectors exposed to normal clients.
    /// @param serialWord First 8 bytes of the NVMe controller serial number.
    /// @param maxPagesPerCmd Maximum 4 KB pages allowed in a single NVMe PRP-list command per controller MDTS.
    /// @param hasVwc True when NVMe Identify Controller advertises a volatile write cache.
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
    /// @param nextCid Running NVMe command identifier.
    /// @param ioSqTail Running I/O SQ1 tail index.
    /// @param ioCqHead Running I/O CQ1 head index.
    /// @param ioPhase Expected I/O CQ1 phase bit.
    /// @param ioIrqs Cumulative I/O MSI-X interrupt count.
    /// @param outR0 Receives response Res0.
    /// @param outR1 Receives response Res1.
    /// @param outR2 Receives response Res2.
    /// @param outR3 Receives response Res3.
    /// @returns Signed RPC status code.
    private func HandleClientRequest(
        devCap uint64,
        barVirt uint64,
        dstrdBytes uint64,
        ioIrq uint64,
        nsBlocks uint64,
        provGuard DiskProvisionGuard,
        ref partitionBaseLba uint64,
        ref visibleBlocks uint64,
        serialWord uint64,
        maxPagesPerCmd uint64,
        hasVwc bool,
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
        ref nextCid uint32,
        ref ioSqTail uint32,
        ref ioCqHead uint32,
        ref ioPhase uint32,
        ref ioIrqs uint64,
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
            outR0 = nsBlocks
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
            if arg0 != SipServiceProtocol.EraseDiskConfirmMagic || arg1 != nsBlocks {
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
            if InspectNamespaceWriteSafety(
                barVirt,
                dstrdBytes,
                ioIrq,
                nsBlocks,
                provGuard,
                ref nextCid,
                ref ioSqTail,
                ref ioCqHead,
                ref ioPhase,
                ref ioIrqs,
                out newBase,
                out newVis
            ) {
                partitionBaseLba = newBase
                visibleBlocks = newVis
            } else {
                partitionBaseLba = 0UL
                visibleBlocks = 0UL
            }
            outR0 = partitionBaseLba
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
                nsBlocks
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
            if isRawWrite && !provGuard.IsWriteRangeAllowed(arg2, arg3, nsBlocks) {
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

            let isWriteOp = opCode == SipServiceProtocol.BlkOpWriteBlocks || isRawWrite
            if isWriteOp && (bufRights[flat] & SipAbi.DmaRead) == 0UL {
                return SipServiceProtocol.RpcErrDenied
            }
            if !isWriteOp && (bufRights[flat] & SipAbi.DmaWrite) == 0UL {
                return SipServiceProtocol.RpcErrDenied
            }

            let nvmeOp = if isWriteOp {
                0x01U
            } else {
                0x02U
            }
            let maxSectorsPerCmd = maxPagesPerCmd * 8UL
            let prpListVaddr = NvmeDriverProgram.QueueVaddr + PrpListPageOffset
            let prpListIova = NvmeDriverProgram.QueueIova + PrpListPageOffset
            var remBlocks = arg3
            var curLba = if isRawRead || isRawWrite {
                arg2
            } else {
                partitionBaseLba + arg2
            }
            var curPage = arg1
            while remBlocks > 0UL {
                let chunkSectors = if remBlocks > maxSectorsPerCmd {
                    maxSectorsPerCmd
                } else {
                    remBlocks
                }
                let chunkPages = (chunkSectors + 7UL) >> 3
                let prp1 = bufIova[flat] + (curPage * 4096UL)
                var prp2 uint64 = 0UL
                if chunkPages == 2UL {
                    prp2 = prp1 + 4096UL
                } else if chunkPages > 2UL {
                    var p uint64 = 1UL
                    while p < chunkPages {
                        SipAbi.WriteU64(prpListVaddr + ((p - 1UL) * 8UL), prp1 + (p * 4096UL))
                        p = p + 1UL
                    }
                    prp2 = prpListIova
                }
                let lbaLow = uint32(curLba & 0xFFFFFFFFUL)
                let lbaHigh = uint32(curLba >> 32)
                let nlb = uint32(chunkSectors - 1UL)
                if !NvmeDriverProgram.SubmitAndAwaitPrp(
                    barVirt,
                    dstrdBytes,
                    1UL,
                    NvmeDriverProgram.QueueVaddr + 0x2000UL,
                    NvmeDriverProgram.QueueVaddr + 0x3000UL,
                    ioIrq,
                    nvmeOp,
                    nextCid,
                    1U,
                    prp1,
                    prp2,
                    lbaLow,
                    lbaHigh,
                    nlb,
                    ref ioSqTail,
                    ref ioCqHead,
                    ref ioPhase,
                    ref ioIrqs
                ) {
                    return SipServiceProtocol.RpcErrIo
                }
                nextCid = nextCid + 1U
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
            if hasVwc {
                if !NvmeDriverProgram.SubmitAndAwait(
                    barVirt,
                    dstrdBytes,
                    1UL,
                    NvmeDriverProgram.QueueVaddr + 0x2000UL,
                    NvmeDriverProgram.QueueVaddr + 0x3000UL,
                    ioIrq,
                    0x00U,
                    nextCid,
                    1U,
                    0UL,
                    0U,
                    0U,
                    0U,
                    ref ioSqTail,
                    ref ioCqHead,
                    ref ioPhase,
                    ref ioIrqs
                ) {
                    return SipServiceProtocol.RpcErrIo
                }
                nextCid = nextCid + 1U
            }
            return SipServiceProtocol.RpcOk
        }

        if opCode == SipServiceProtocol.BlkOpInjectCrashForTest && arg0 == SipServiceProtocol.CrashInjectMagic {
            let _ = SipAbi.ReadU64(0x0000000000000FE0UL)
        }

        return SipServiceProtocol.RpcErrInvalid
    }

    /// Unbinds all registered DMA or overlay buffers and releases ring and endpoint handles for one closed client session.
    /// @param devCap Leased NVMe DeviceCap capability handle.
    /// @param sessionSlot Zero-based client session slot (0..14).
    /// @param usedRamOverlay True when this session mapped client buffers for RAM-disk overlay access instead of IOMMU DMA.
    /// @param clientEp Active client endpoint table.
    /// @param clientRingVmo Active client session ring VMO grant table.
    /// @param clientIsAdmin Active per-client admin flag table.
    /// @param bufVmo Flat 120-entry registered DMA buffer VMO handle table.
    /// @param bufPages Flat 120-entry registered DMA buffer page count table.
    /// @param bufIova Flat 120-entry registered DMA buffer IOVA table.
    /// @param bufRights Flat 120-entry registered buffer rights table for RAM-disk overlay clients.
    private func CloseHardwareOrOverlayClientSession(
        devCap uint64,
        sessionSlot int32,
        usedRamOverlay bool,
        clientEp[]uint64,
        clientRingVmo[]uint64,
        clientIsAdmin[]uint8,
        bufVmo[]uint64,
        bufPages[]uint64,
        bufIova[]uint64,
        bufRights[]uint64
    ) void {
        clientIsAdmin[sessionSlot] = 0U
        if usedRamOverlay {
            CloseRamDiskClientSession(sessionSlot, clientEp, clientRingVmo, bufVmo, bufPages, bufRights)
            return
        }
        CloseClientSession(devCap, sessionSlot, clientEp, clientRingVmo, bufVmo, bufPages, bufIova, bufRights)
    }

    /// Unbinds all registered DMA buffers and releases ring and endpoint handles for one closed client session.
    /// @param devCap Leased NVMe DeviceCap capability handle.
    /// @param sessionSlot Zero-based client session slot (0..14).
    /// @param clientEp Active client endpoint table.
    /// @param clientRingVmo Active client session ring VMO grant table.
    /// @param bufVmo Flat 120-entry registered DMA buffer VMO handle table.
    /// @param bufPages Flat 120-entry registered DMA buffer page count table.
    /// @param bufIova Flat 120-entry registered DMA buffer IOVA table.
    /// @param bufRights Flat 120-entry registered DMA buffer direction rights table.
    private func CloseClientSession(
        devCap uint64,
        sessionSlot int32,
        clientEp[]uint64,
        clientRingVmo[]uint64,
        bufVmo[]uint64,
        bufPages[]uint64,
        bufIova[]uint64,
        bufRights[]uint64
    ) void {
        let baseSlot = sessionSlot * MaxBufsPerClient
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

        let ringAddr = ClientRingBase + (uint64(sessionSlot) * 4096UL)
        if clientRingVmo[sessionSlot] != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, clientRingVmo[sessionSlot], ringAddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(clientRingVmo[sessionSlot], 1UL)
            clientRingVmo[sessionSlot] = 0UL
        }
        if clientEp[sessionSlot] != 0UL {
            let _ = SipAbi.CapRevoke(clientEp[sessionSlot], 0UL)
            clientEp[sessionSlot] = 0UL
        }
    }

    /// Releases hardware NVMe DMA, IRQ, and DeviceCap resources and hands control to the supervisor-backed persistent 64 MB RAM-disk block service.
    /// @param devCap Leased NVMe DeviceCap capability handle.
    /// @param barVirt Mapped BAR0 virtual base address to disable CC.EN on, or 0 to skip MMIO disable.
    /// @param queueVmo 20 KB Admin and I/O queue VMO handle.
    /// @param idVmo 4 KB Identify scratch VMO handle.
    /// @param waitVmo 4 KB WaitSetWait handle-array VMO handle.
    /// @param adminIrq Admin IrqEvent capability handle.
    /// @param ioIrq I/O IrqEvent capability handle.
    /// @param serialWord First 8 bytes of the NVMe serial number, or 0 if unavailable.
    /// @param ctrlEp Supervisor control channel endpoint handle.
    /// @param ctrlRingVmo Derived control ring VMO grant handle.
    /// @param ctrlRingVaddr Mapped virtual base address of the control ring.
    private func FallbackToRamDisk(
        devCap uint64,
        barVirt uint64,
        queueVmo uint64,
        idVmo uint64,
        waitVmo uint64,
        adminIrq uint64,
        ioIrq uint64,
        serialWord uint64,
        ctrlEp uint64,
        ctrlRingVmo uint64,
        ctrlRingVaddr uint64
    ) void {
        if barVirt != 0UL {
            let ccNow = SipAbi.ReadU32(barVirt + 0x14UL)
            if (ccNow & 1U) != 0U {
                SipAbi.WriteU32(barVirt + 0x14UL, ccNow & 0xFFFFFFFEU)
                let _ = NvmeDriverProgram.WaitControllerReady(barVirt, false)
            }
        }
        if ioIrq != 0UL && ioIrq != adminIrq {
            let _ = SipAbi.CapRevoke(ioIrq, 0UL)
        }
        if adminIrq != 0UL {
            let _ = SipAbi.CapRevoke(adminIrq, 0UL)
        }
        let _ = SipAbi.IommuUnbindVmo(devCap, queueVmo, NvmeDriverProgram.QueueIova)
        let _ = SipAbi.VmoUnmap(0UL, queueVmo, NvmeDriverProgram.QueueVaddr, 0UL, ServiceQueueVmoBytes)
        let _ = SipAbi.CapRevoke(queueVmo, 1UL)
        let _ = SipAbi.IommuUnbindVmo(devCap, idVmo, NvmeDriverProgram.DataIova)
        let _ = SipAbi.VmoUnmap(0UL, idVmo, NvmeDriverProgram.DataVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(idVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, waitVmo, WaitArrayVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(waitVmo, 1UL)
        let _ = SipAbi.CapRevoke(devCap, 0UL)

        SipAbi.WriteU64(ctrlRingVaddr + 0x20UL, 2UL)
        SipAbi.WriteU64(ctrlRingVaddr + 0x38UL, serialWord)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(ctrlEp)

        var ramDiskVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ramDiskVmo) {
            let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, ctrlRingVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
            return
        }
        RunRamDisk(ramDiskVmo, SipServiceProtocol.RamDiskBytes, serialWord, ctrlEp, ctrlRingVmo, ctrlRingVaddr)
    }

    /// Unbinds driver DMA queues, closes IRQ and VMO handles, and optionally writes a startup failure code before exiting.
    /// @param devCap Leased NVMe DeviceCap capability handle.
    /// @param queueVmo 16 KB Admin and I/O queue VMO handle, or 0.
    /// @param idVmo 4 KB Identify scratch VMO handle, or 0.
    /// @param waitVmo 4 KB WaitSetWait handle-array VMO handle, or 0.
    /// @param adminIrq Admin MSI-X IrqEvent handle, or 0.
    /// @param ioIrq I/O MSI-X IrqEvent handle, or 0.
    /// @param ctrlRingVmo Derived control ring VMO grant handle, or 0.
    /// @param ctrlRingVaddr Mapped virtual base address of the control ring.
    /// @param failSignalEp Non-zero control endpoint to signal on startup failure, or 0 on orderly shutdown.
    /// @param failCode Diagnostic failure code written to ctrlRingVaddr + 0x20 when <paramref name="failSignalEp"/> is non-zero.
    private func CleanupHardware(
        devCap uint64,
        queueVmo uint64,
        idVmo uint64,
        waitVmo uint64,
        adminIrq uint64,
        ioIrq uint64,
        ctrlRingVmo uint64,
        ctrlRingVaddr uint64,
        failSignalEp uint64,
        failCode uint64
    ) void {
        if failSignalEp != 0UL {
            SipAbi.WriteU64(ctrlRingVaddr + 0x20UL, failCode)
            SipAbi.MemoryFence()
            let _ = SipAbi.RingSignal(failSignalEp)
        }
        if ioIrq != 0UL && ioIrq != adminIrq {
            let _ = SipAbi.CapRevoke(ioIrq, 0UL)
        }
        if adminIrq != 0UL {
            let _ = SipAbi.CapRevoke(adminIrq, 0UL)
        }
        if queueVmo != 0UL {
            let _ = SipAbi.IommuUnbindVmo(devCap, queueVmo, NvmeDriverProgram.QueueIova)
            let _ = SipAbi.VmoUnmap(0UL, queueVmo, NvmeDriverProgram.QueueVaddr, 0UL, ServiceQueueVmoBytes)
            let _ = SipAbi.CapRevoke(queueVmo, 1UL)
        }
        if idVmo != 0UL {
            let _ = SipAbi.IommuUnbindVmo(devCap, idVmo, NvmeDriverProgram.DataIova)
            let _ = SipAbi.VmoUnmap(0UL, idVmo, NvmeDriverProgram.DataVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(idVmo, 1UL)
        }
        if waitVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, waitVmo, WaitArrayVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(waitVmo, 1UL)
        }
        if ctrlRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, ctrlRingVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
        }
    }

    /// Reads NVMe Namespace 1 metadata strictly read-only to populate <paramref name="provGuard"/> and locate an authorized whole-disk or GPT BasaltFS extent while protecting foreign OS partitions.
    /// @param barVirt Mapped BAR0 Ring-3 virtual base address.
    /// @param dstrdBytes NVMe doorbell stride in bytes.
    /// @param ioIrq Bound I/O interrupt event handle.
    /// @param nsBlocks Total 512-byte sectors reported by Namespace 1.
    /// @param provGuard Non-destructive GPT provisioning guard populated with foreign, ESP, and BasaltFS extents.
    /// @param nextCid Running NVMe command identifier.
    /// @param ioSqTail Running I/O SQ1 tail index.
    /// @param ioCqHead Running I/O CQ1 head index.
    /// @param ioPhase Expected I/O CQ1 phase bit.
    /// @param ioIrqs Cumulative I/O interrupt count.
    /// @param outBaseLba Receives the authorized starting physical LBA (0 for whole disk or GPT FirstLba).
    /// @param outVisibleBlocks Receives the authorized visible 512-byte sector count.
    /// @returns True when hardware read/write access is authorized on the returned BasaltFS extent, or false for foreign OS disks without a BasaltFS partition.
    private func InspectNamespaceWriteSafety(
        barVirt uint64,
        dstrdBytes uint64,
        ioIrq uint64,
        nsBlocks uint64,
        provGuard DiskProvisionGuard,
        ref nextCid uint32,
        ref ioSqTail uint32,
        ref ioCqHead uint32,
        ref ioPhase uint32,
        ref ioIrqs uint64,
        out outBaseLba uint64,
        out outVisibleBlocks uint64
    ) bool {
        provGuard.BeginScan()
        outBaseLba = 0UL
        outVisibleBlocks = 0UL
        if !provGuard.SectorSizeOk || nsBlocks < 68UL {
            let _ = provGuard.ClassifyLayout(
                provGuard.SectorSizeOk,
                false,
                nsBlocks,
                false,
                false,
                false,
                false,
                false,
                0UL,
                false,
                false,
                false
            )
            provGuard.LockForeignIntervals()
            return false
        }

        if !ReadInspect8Sectors(
            barVirt,
            dstrdBytes,
            ioIrq,
            0UL,
            ref nextCid,
            ref ioSqTail,
            ref ioCqHead,
            ref ioPhase,
            ref ioIrqs
        ) {
            let _ = provGuard.ClassifyLayout(
                true,
                false,
                nsBlocks,
                false,
                false,
                false,
                false,
                false,
                0UL,
                false,
                false,
                false
            )
            provGuard.LockForeignIntervals()
            return false
        }
        if SipAbi.ReadU64(NvmeDriverProgram.DataVaddr) == SipServiceProtocol.BasaltFsSuperblockMagic {
            let _ = provGuard.ClassifyLayout(
                true,
                true,
                nsBlocks,
                true,
                false,
                false,
                false,
                false,
                0UL,
                false,
                false,
                false
            )
            outBaseLba = 0UL
            outVisibleBlocks = nsBlocks
            provGuard.LockForeignIntervals()
            return true
        }

        var block0NonZero uint64 = 0UL
        var zOff uint64 = 0UL
        while zOff < 4096UL {
            block0NonZero = block0NonZero | SipAbi.ReadU64(NvmeDriverProgram.DataVaddr + zOff)
            zOff = zOff + 8UL
        }

        var hasMbrSig = false
        var hasEe = false
        provGuard.InspectMbr(NvmeDriverProgram.DataVaddr, out hasMbrSig, out hasEe)
        let hasPrimaryGptSig = SipAbi.ReadU64(NvmeDriverProgram.DataVaddr + 512UL) == SipServiceProtocol.GptHeaderMagic
        var altLba uint64 = 0UL
        var firstUsable uint64 = 0UL
        var lastUsable uint64 = 0UL
        var expectedEntCrc uint32 = 0U
        let primaryHdrOk = provGuard.VerifyPrimaryGptHeader(
            NvmeDriverProgram.DataVaddr + 512UL,
            nsBlocks,
            out altLba,
            out firstUsable,
            out lastUsable,
            out expectedEntCrc
        )

        if block0NonZero == 0UL &&
            ReadInspect8Sectors(
            barVirt,
            dstrdBytes,
            ioIrq,
            8UL,
            ref nextCid,
            ref ioSqTail,
            ref ioCqHead,
            ref ioPhase,
            ref ioIrqs
        ) {
            if SipAbi.ReadU64(NvmeDriverProgram.DataVaddr) == SipServiceProtocol.BasaltFsSuperblockMagic {
                let _ = provGuard.ClassifyLayout(
                    true,
                    true,
                    nsBlocks,
                    true,
                    false,
                    false,
                    false,
                    false,
                    0UL,
                    false,
                    false,
                    false
                )
                outBaseLba = 0UL
                outVisibleBlocks = nsBlocks
                provGuard.LockForeignIntervals()
                return true
            }
        }

        var readOk = true
        var primaryGptValid = false
        var trailing33Zero = false
        if primaryHdrOk {
            var entCrc = provGuard.Crc32Init()
            var entriesInRange = true
            var chunk uint64 = 0UL
            while chunk < 4UL {
                let curLba = 2UL + (chunk * 8UL)
                if !ReadInspect8Sectors(
                    barVirt,
                    dstrdBytes,
                    ioIrq,
                    curLba,
                    ref nextCid,
                    ref ioSqTail,
                    ref ioCqHead,
                    ref ioPhase,
                    ref ioIrqs
                ) {
                    readOk = false
                    break
                }
                entCrc = provGuard.Crc32Update(entCrc, NvmeDriverProgram.DataVaddr, 4096UL)
                var slot uint64 = 0UL
                while slot < 32UL {
                    let ent = NvmeDriverProgram.DataVaddr + (slot * 128UL)
                    let typeLow = SipAbi.ReadU64(ent + 0UL)
                    let typeHigh = SipAbi.ReadU64(ent + 8UL)
                    let firstLba = SipAbi.ReadU64(ent + 32UL)
                    let lastLba = SipAbi.ReadU64(ent + 40UL)
                    if typeLow != 0UL || typeHigh != 0UL {
                        if firstLba < firstUsable || lastLba < firstLba || lastLba > lastUsable {
                            entriesInRange = false
                        }
                    }
                    provGuard.RecordPartitionEntry(typeLow, typeHigh, firstLba, lastLba, nsBlocks)
                    slot = slot + 1UL
                }
                chunk = chunk + 1UL
            }
            if readOk && entriesInRange && provGuard.Crc32Finish(entCrc) == expectedEntCrc {
                primaryGptValid = true
                if altLba != (nsBlocks - 1UL) {
                    trailing33Zero = CheckRangeAllZeroNvme(
                        barVirt,
                        dstrdBytes,
                        ioIrq,
                        nsBlocks - 33UL,
                        33UL,
                        ref nextCid,
                        ref ioSqTail,
                        ref ioCqHead,
                        ref ioPhase,
                        ref ioIrqs,
                        out readOk
                    )
                }
            }
        }

        var hasBackupGptSig = false
        var headAndTailZero = false
        if readOk && !hasMbrSig && !hasEe && !hasPrimaryGptSig {
            if !ReadInspect8Sectors(
                barVirt,
                dstrdBytes,
                ioIrq,
                nsBlocks - 8UL,
                ref nextCid,
                ref ioSqTail,
                ref ioCqHead,
                ref ioPhase,
                ref ioIrqs
            ) {
                readOk = false
            } else {
                hasBackupGptSig = SipAbi.ReadU64(NvmeDriverProgram.DataVaddr + (7UL * 512UL)) ==
                SipServiceProtocol.GptHeaderMagic
                if !hasBackupGptSig && block0NonZero == 0UL {
                    let scanSec = if nsBlocks < 2048UL {
                        nsBlocks
                    } else {
                        2048UL
                    }
                    let headZero = CheckRangeAllZeroNvme(
                        barVirt,
                        dstrdBytes,
                        ioIrq,
                        8UL,
                        scanSec - 8UL,
                        ref nextCid,
                        ref ioSqTail,
                        ref ioCqHead,
                        ref ioPhase,
                        ref ioIrqs,
                        out readOk
                    )
                    if readOk && headZero {
                        headAndTailZero = CheckRangeAllZeroNvme(
                            barVirt,
                            dstrdBytes,
                            ioIrq,
                            nsBlocks - scanSec,
                            scanSec,
                            ref nextCid,
                            ref ioSqTail,
                            ref ioCqHead,
                            ref ioPhase,
                            ref ioIrqs,
                            out readOk
                        )
                    }
                }
            }
        }

        let state = provGuard.ClassifyLayout(
            true,
            readOk,
            nsBlocks,
            false,
            hasMbrSig,
            hasEe,
            hasPrimaryGptSig,
            primaryGptValid,
            altLba,
            trailing33Zero,
            hasBackupGptSig,
            headAndTailZero
        )
        provGuard.LockForeignIntervals()
        if state == SipServiceProtocol.DiskLayoutGpt &&
            provGuard.BasaltFirst >= 34UL &&
            provGuard.BasaltLast >= provGuard.BasaltFirst &&
            provGuard.BasaltLast < nsBlocks &&
            (provGuard.BasaltLast - provGuard.BasaltFirst + 1UL) >= 32768UL {
            outBaseLba = provGuard.BasaltFirst
            outVisibleBlocks = provGuard.BasaltLast - provGuard.BasaltFirst + 1UL
            return true
        }
        outBaseLba = 0UL
        outVisibleBlocks = 0UL
        return false
    }

    /// Scans <paramref name="sectorCount"/> 512-byte sectors starting at <paramref name="startLba"/> read-only and returns true only if every byte is zero.
    /// @param barVirt Mapped BAR0 Ring-3 virtual base address.
    /// @param dstrdBytes NVMe doorbell stride in bytes.
    /// @param ioIrq Bound I/O interrupt event handle.
    /// @param startLba Starting physical 512-byte LBA.
    /// @param sectorCount Number of 512-byte sectors to check.
    /// @param nextCid Running NVMe command identifier.
    /// @param ioSqTail Running I/O SQ1 tail index.
    /// @param ioCqHead Running I/O CQ1 head index.
    /// @param ioPhase Expected I/O CQ1 phase bit.
    /// @param ioIrqs Cumulative I/O interrupt count.
    /// @param outReadOk Receives false if any read failed.
    /// @returns True when all reads succeeded and every byte in the range was zero.
    private func CheckRangeAllZeroNvme(
        barVirt uint64,
        dstrdBytes uint64,
        ioIrq uint64,
        startLba uint64,
        sectorCount uint64,
        ref nextCid uint32,
        ref ioSqTail uint32,
        ref ioCqHead uint32,
        ref ioPhase uint32,
        ref ioIrqs uint64,
        out outReadOk bool
    ) bool {
        outReadOk = true
        var rem = sectorCount
        var curLba = startLba
        while rem > 0UL {
            let chunk = if rem >= 8UL {
                8UL
            } else {
                rem
            }
            let readBase = if chunk == 8UL {
                curLba
            } else {
                curLba + chunk - 8UL
            }
            let byteSkip = if chunk == 8UL {
                0UL
            } else {
                (8UL - chunk) * 512UL
            }
            if !ReadInspect8Sectors(
                barVirt,
                dstrdBytes,
                ioIrq,
                readBase,
                ref nextCid,
                ref ioSqTail,
                ref ioCqHead,
                ref ioPhase,
                ref ioIrqs
            ) {
                outReadOk = false
                return false
            }
            var off = byteSkip
            while off < 4096UL {
                if SipAbi.ReadU64(NvmeDriverProgram.DataVaddr + off) != 0UL {
                    return false
                }
                off = off + 8UL
            }
            curLba = curLba + chunk
            rem = rem - chunk
        }
        return true
    }

    /// Reads 8 contiguous 512-byte sectors into DataVaddr strictly read-only during namespace safety inspection.
    /// @param barVirt Mapped BAR0 Ring-3 virtual base address.
    /// @param dstrdBytes NVMe doorbell stride in bytes.
    /// @param ioIrq Bound I/O interrupt event handle.
    /// @param startLba Starting 512-byte logical block address.
    /// @param nextCid Running NVMe command identifier.
    /// @param ioSqTail Running I/O SQ1 tail index.
    /// @param ioCqHead Running I/O CQ1 head index.
    /// @param ioPhase Expected I/O CQ1 phase bit.
    /// @param ioIrqs Cumulative I/O interrupt count.
    /// @returns True when the 4 KB read completed without error.
    private func ReadInspect8Sectors(
        barVirt uint64,
        dstrdBytes uint64,
        ioIrq uint64,
        startLba uint64,
        ref nextCid uint32,
        ref ioSqTail uint32,
        ref ioCqHead uint32,
        ref ioPhase uint32,
        ref ioIrqs uint64
    ) bool {
        let lbaLow = uint32(startLba & 0xFFFFFFFFUL)
        let lbaHigh = uint32(startLba >> 32)
        let ok = NvmeDriverProgram.SubmitAndAwaitPrp(
            barVirt,
            dstrdBytes,
            1UL,
            NvmeDriverProgram.QueueVaddr + 0x2000UL,
            NvmeDriverProgram.QueueVaddr + 0x3000UL,
            ioIrq,
            0x02U,
            nextCid,
            1U,
            NvmeDriverProgram.DataIova,
            0UL,
            lbaLow,
            lbaHigh,
            7U,
            ref ioSqTail,
            ref ioCqHead,
            ref ioPhase,
            ref ioIrqs
        )
        nextCid = nextCid + 1U
        return ok
    }

    /// Runs the persistent multi-client BLK.NVME block service backed by a supervisor-owned RAM-disk VMO when no writable Basalt NVMe partition is present.
    /// @param ramDiskVmo Derived read-write VMO handle backing the persistent RAM-disk volume.
    /// @param ramDiskBytes Exact byte length of <paramref name="ramDiskVmo"/> (must be >= 16 MB and page-aligned).
    /// @param serialWord 8-byte ASCII serial identifier reported by BlkOpQueryGeometry.
    /// @param ctrlEp Supervisor control channel endpoint handle (slot 0).
    /// @param ctrlRingVmo Derived VMO handle backing <paramref name="ctrlRingVaddr"/>.
    /// @param ctrlRingVaddr Mapped 4 KB virtual address of the supervisor control ring.
    public func RunRamDisk(
        ramDiskVmo uint64,
        ramDiskBytes uint64,
        serialWord uint64,
        ctrlEp uint64,
        ctrlRingVmo uint64,
        ctrlRingVaddr uint64
    ) void {
        let effBytes = if ramDiskBytes >= 16777216UL && (ramDiskBytes & 4095UL) == 0UL {
            ramDiskBytes
        } else {
            SipServiceProtocol.RamDiskBytes
        }
        let effSerial = if serialWord != 0UL {
            serialWord
        } else {
            SipServiceProtocol.RamDiskSerialMagic
        }
        let nsBlocks = effBytes >> 9

        var ramMapped uint64 = 0UL
        var waitVmo uint64 = 0UL
        var waitMapped uint64 = 0UL
        var initOk bool = ramDiskVmo != 0UL && SipAbi.VmoMap(
            0UL,
            ramDiskVmo,
            RamDiskVaddr,
            0UL,
            effBytes,
            SipAbi.ProtReadWrite,
            out ramMapped
        ) == 0L
        if initOk {
            initOk = SipAbi.VmoCreate(4096UL, out waitVmo) == 0L && SipAbi.VmoMap(
                0UL,
                waitVmo,
                WaitArrayVaddr,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out waitMapped
            ) == 0L
        }
        if !initOk {
            SipAbi.WriteU64(ctrlRingVaddr + 0x20UL, 0xDEAD3B81UL)
            SipAbi.MemoryFence()
            let _ = SipAbi.RingSignal(ctrlEp)
            if waitVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, waitVmo, WaitArrayVaddr, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(waitVmo, 1UL)
            }
            if ramDiskVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, ramDiskVmo, RamDiskVaddr, 0UL, effBytes)
                let _ = SipAbi.CapRevoke(ramDiskVmo, 1UL)
            }
            let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, ctrlRingVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
            return
        }

        SipServiceProtocol.InitSessionRing(ctrlRingVaddr, 1U)
        SipAbi.WriteU64(ctrlRingVaddr + 0x20UL, 1UL)
        SipAbi.WriteU64(ctrlRingVaddr + 0x28UL, nsBlocks)
        SipAbi.WriteU64(ctrlRingVaddr + 0x30UL, 512UL)
        SipAbi.WriteU64(ctrlRingVaddr + 0x38UL, effSerial)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(ctrlEp)

        let clientEp = [15]uint64{}
        let clientRingVmo = [15]uint64{}
        let clientIsAdmin = [15]uint8{}
        let bufVmo = [120]uint64{}
        let bufPages = [120]uint64{}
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
                ctrlRingVaddr,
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
                    let st = AcceptClientSession(ctrlEp, false, clientEp, clientRingVmo, clientIsAdmin)
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        ctrlEp,
                        ctrlRingVaddr,
                        st,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else if opCode == SipServiceProtocol.CtrlOpShutdown {
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        ctrlEp,
                        ctrlRingVaddr,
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
                        ctrlEp,
                        ctrlRingVaddr,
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
                        CloseRamDiskClientSession(s, clientEp, clientRingVmo, bufVmo, bufPages, bufRights)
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
                            let st = HandleRamDiskClientRequest(
                                nsBlocks,
                                effSerial,
                                s,
                                clientEp[s],
                                opCode,
                                arg0,
                                arg1,
                                arg2,
                                arg3,
                                bufVmo,
                                bufPages,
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
                if SipAbi.FastChannelPoll(ctrlEp) == -10L {
                    break
                }
                var waitCount uint64 = 0UL
                SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), ctrlEp)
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
                    if SipAbi.FastChannelPoll(ctrlEp) == -10L {
                        break
                    }
                    s = 0
                    while s < MaxClients {
                        if clientEp[s] != 0UL && SipAbi.FastChannelPoll(clientEp[s]) == -10L {
                            CloseRamDiskClientSession(s, clientEp, clientRingVmo, bufVmo, bufPages, bufRights)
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
                CloseRamDiskClientSession(c, clientEp, clientRingVmo, bufVmo, bufPages, bufRights)
            }
            c = c + 1
        }
        let _ = SipAbi.VmoUnmap(0UL, waitVmo, WaitArrayVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(waitVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, ramDiskVmo, RamDiskVaddr, 0UL, effBytes)
        let _ = SipAbi.CapRevoke(ramDiskVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, ctrlRingVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
    }

    /// Dispatches one BLK.NVME request against the persistent RAM-disk backing VMO.
    /// @param nsBlocks Total 512-byte sectors in the RAM-disk volume.
    /// @param serialWord 8-byte serial identifier reported by BlkOpQueryGeometry.
    /// @param sessionSlot Zero-based client session slot (0..14).
    /// @param ep Client session channel endpoint handle.
    /// @param opCode Block-I/O operation code.
    /// @param arg0 First request argument word.
    /// @param arg1 Second request argument word.
    /// @param arg2 Third request argument word.
    /// @param arg3 Fourth request argument word.
    /// @param bufVmo Flat 120-entry table of registered client buffer VMO handles.
    /// @param bufPages Flat 120-entry table of registered client buffer page counts.
    /// @param bufRights Flat 120-entry table of client buffer DMA direction rights.
    /// @param outR0 Receives response Res0.
    /// @param outR1 Receives response Res1.
    /// @param outR2 Receives response Res2.
    /// @param outR3 Receives response Res3.
    /// @returns Signed RPC status code.
    private func HandleRamDiskClientRequest(
        nsBlocks uint64,
        serialWord uint64,
        sessionSlot int32,
        ep uint64,
        opCode uint32,
        arg0 uint64,
        arg1 uint64,
        arg2 uint64,
        arg3 uint64,
        bufVmo[]uint64,
        bufPages[]uint64,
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
            outR0 = nsBlocks
            outR1 = 512UL
            outR2 = MaxPagesPerBuffer
            outR3 = serialWord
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

            let flat = baseSlot + freeIdx
            let vaddr = RamClientBufBase + (uint64(flat) * 0x200000UL)
            let mapProt = if (dmaRights & SipAbi.DmaWrite) != 0UL {
                SipAbi.ProtReadWrite
            } else {
                SipAbi.ProtRead
            }
            var mapped uint64 = 0UL
            if SipAbi.VmoMap(0UL, vmoHandle, vaddr, 0UL, pageCount * 4096UL, mapProt, out mapped) != 0L {
                let _ = SipAbi.CapRevoke(vmoHandle, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }

            bufVmo[flat] = vmoHandle
            bufPages[flat] = pageCount
            bufRights[flat] = dmaRights
            outR0 = uint64(freeIdx)
            outR1 = vaddr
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
            let vaddr = RamClientBufBase + (uint64(flat) * 0x200000UL)
            let _ = SipAbi.VmoUnmap(0UL, bufVmo[flat], vaddr, 0UL, bufPages[flat] * 4096UL)
            let _ = SipAbi.CapRevoke(bufVmo[flat], 1UL)
            bufVmo[flat] = 0UL
            bufPages[flat] = 0UL
            bufRights[flat] = 0UL
            return SipServiceProtocol.RpcOk
        }

        if opCode == SipServiceProtocol.BlkOpReadBlocks || opCode == SipServiceProtocol.BlkOpWriteBlocks {
            let maxSectorsPerRpc = MaxPagesPerBuffer * 8UL
            if arg0 >= uint64(MaxBufsPerClient) ||
                arg3 == 0UL ||
                arg3 > maxSectorsPerRpc ||
                arg2 >= nsBlocks ||
                arg3 > (nsBlocks - arg2) {
                return SipServiceProtocol.RpcErrInvalid
            }
            let flat = (sessionSlot * MaxBufsPerClient) + int32(arg0)
            if bufVmo[flat] == 0UL {
                return SipServiceProtocol.RpcErrNotFound
            }
            let pagesNeeded = (arg3 + 7UL) >> 3
            if arg1 > bufPages[flat] || pagesNeeded > (bufPages[flat] - arg1) {
                return SipServiceProtocol.RpcErrInvalid
            }
            let byteCount = arg3 * 512UL
            let diskAddr = RamDiskVaddr + (arg2 * 512UL)
            let bufAddr = RamClientBufBase + (uint64(flat) * 0x200000UL) + (arg1 * 4096UL)
            if opCode == SipServiceProtocol.BlkOpReadBlocks {
                if (bufRights[flat] & SipAbi.DmaWrite) == 0UL {
                    return SipServiceProtocol.RpcErrDenied
                }
                SipAbi.MemCopy(bufAddr, diskAddr, byteCount)
            } else {
                if (bufRights[flat] & SipAbi.DmaRead) == 0UL {
                    return SipServiceProtocol.RpcErrDenied
                }
                SipAbi.MemCopy(diskAddr, bufAddr, byteCount)
            }
            outR0 = arg3
            return SipServiceProtocol.RpcOk
        }

        if opCode == SipServiceProtocol.BlkOpQueryDiskLayout ||
            opCode == SipServiceProtocol.BlkOpReadDiskRaw ||
            opCode == SipServiceProtocol.BlkOpWriteDiskProvision ||
            opCode == SipServiceProtocol.BlkOpFlushDiskRaw ||
            opCode == SipServiceProtocol.BlkOpRebindBasaltPartition ||
            opCode == SipServiceProtocol.BlkOpAuthorizeErase {
            return SipServiceProtocol.RpcErrDenied
        }

        if opCode == SipServiceProtocol.BlkOpFlush {
            SipAbi.MemoryFence()
            return SipServiceProtocol.RpcOk
        }

        if opCode == SipServiceProtocol.BlkOpInjectCrashForTest && arg0 == SipServiceProtocol.CrashInjectMagic {
            let _ = SipAbi.ReadU64(0x0000000000000FE0UL)
        }

        return SipServiceProtocol.RpcErrInvalid
    }

    /// Unmaps all registered client buffer VMOs and closes ring and endpoint handles for one closed RAM-disk client session.
    /// @param sessionSlot Zero-based client session slot (0..14).
    /// @param clientEp Active client endpoint table.
    /// @param clientRingVmo Active client session ring VMO grant table.
    /// @param bufVmo Flat 120-entry registered client buffer VMO handle table.
    /// @param bufPages Flat 120-entry registered client buffer page count table.
    /// @param bufRights Flat 120-entry registered client buffer DMA rights table.
    private func CloseRamDiskClientSession(
        sessionSlot int32,
        clientEp[]uint64,
        clientRingVmo[]uint64,
        bufVmo[]uint64,
        bufPages[]uint64,
        bufRights[]uint64
    ) void {
        let baseSlot = sessionSlot * MaxBufsPerClient
        var b int32 = 0
        while b < MaxBufsPerClient {
            let flat = baseSlot + b
            if bufVmo[flat] != 0UL {
                let vaddr = RamClientBufBase + (uint64(flat) * 0x200000UL)
                let _ = SipAbi.VmoUnmap(0UL, bufVmo[flat], vaddr, 0UL, bufPages[flat] * 4096UL)
                let _ = SipAbi.CapRevoke(bufVmo[flat], 1UL)
                bufVmo[flat] = 0UL
                bufPages[flat] = 0UL
                bufRights[flat] = 0UL
            }
            b = b + 1
        }

        let ringAddr = ClientRingBase + (uint64(sessionSlot) * 4096UL)
        if clientRingVmo[sessionSlot] != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, clientRingVmo[sessionSlot], ringAddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(clientRingVmo[sessionSlot], 1UL)
            clientRingVmo[sessionSlot] = 0UL
        }
        if clientEp[sessionSlot] != 0UL {
            let _ = SipAbi.CapRevoke(clientEp[sessionSlot], 0UL)
            clientEp[sessionSlot] = 0UL
        }
    }
}
