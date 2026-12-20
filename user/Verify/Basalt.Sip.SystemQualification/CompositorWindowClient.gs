package Basalt.Sip.SystemQualification

import Basalt.Sip.Common
import Basalt.Sip.Heap
import Basalt.Sip.Shell

/// Connects to GPU.VK and UI.COMP, renders two native Vulkan windows, exercises GPU driver crash recovery, and verifies GOP scanout parity.
public shared class CompositorWindowClient {
    /// Virtual mapping base for the client-owned 4 KB GPU.VK session ring.
    private const GpuRingBase uint64 = 0x0000008005000000UL

    /// Virtual mapping base for the client-owned 4 KB UI.COMP session ring.
    private const CompRingBase uint64 = 0x0000008005010000UL

    /// Virtual mapping base for the 16 KB client Vulkan command buffer VMO.
    private const CmdBufBase uint64 = 0x0000008005100000UL

    /// Virtual mapping base for the 4 KB client Vulkan timeline semaphore VMO.
    private const TimelineBase uint64 = 0x0000008005110000UL

    /// Virtual mapping base for read-only UEFI GOP write-combining verification mapping.
    private const GopVerifyBase uint64 = 0x0000008006000000UL

    /// Byte length of the client Vulkan command buffer VMO (16 KB).
    private const CmdBufBytes uint64 = 16384UL

    /// Page-aligned byte length for Window A (320 x 200 x 4 = 256,000 B -> 63 pages = 258,048 B).
    private const WinABytes uint64 = 258048UL

    /// Page-aligned byte length for Window B (280 x 180 x 4 = 201,600 B -> 50 pages = 204,800 B).
    private const WinBBytes uint64 = 204800UL

    /// Maximum UEFI GOP bytes mapped read-only for scanline verification (16 MB for HiDPI pitches).
    private const MaxGopVerifyBytes uint64 = 16777216UL

    /// Inline 8-byte ASCII chunk 0 for Window A title "BASALT.HUD".
    private const TitleA0 uint64 = 0x482E544C41534142UL

    /// Inline 8-byte ASCII chunk 1 for Window A title "BASALT.HUD".
    private const TitleA1 uint64 = 0x0000000000004455UL

    /// Inline 8-byte ASCII chunk 0 for Window B title "BASALT.TERM".
    private const TitleB0 uint64 = 0x542E544C41534142UL

    /// Inline 8-byte ASCII chunk 1 for Window B title "BASALT.TERM".
    private const TitleB1 uint64 = 0x00000000004D5245UL

    /// Runs the complete Wave 3C Vulkan + Compositor + GPU crash recovery + GOP verification pipeline.
    /// @param ctx Active shell execution context.
    /// @param gopRoVmo Optional read-only derived UEFI GOP VMO grant, or 0.
    /// @param gopByteLen Total byte length of the GOP framebuffer VMO.
    /// @param gopWidth Visible GOP horizontal resolution in pixels.
    /// @param gopHeight Visible GOP vertical resolution in pixels.
    /// @param gopStride GOP scanline stride in 32-bit pixels.
    /// @param gopFormat UEFI GOP pixel format (0=RGBX, 1=BGRX).
    /// @param outGpuVkOk Receives 1UL on pass or a diagnostic 0xDEAD4Cxx code on failure.
    /// @param outVkCompOk Receives 1UL when compositor and crash recovery checks pass.
    /// @param outFrameHash Receives the verified 64-bit FNV-1a desktop scanout frame digest.
    /// @returns True when all Wave 3C graphics and compositor assertions succeeded.
    public func ExecuteAndVerify(
        ctx ShellContext,
        gopRoVmo uint64,
        gopByteLen uint64,
        gopWidth uint32,
        gopHeight uint32,
        gopStride uint32,
        gopFormat uint32,
        out outGpuVkOk uint64,
        out outVkCompOk uint64,
        out outFrameHash uint64
    ) bool {
        outGpuVkOk = 0UL
        outVkCompOk = 0UL
        outFrameHash = 0UL

        var gpuEp uint64 = 0UL
        var gpuRingVmo uint64 = 0UL
        var compEp uint64 = 0UL
        var compRingVmo uint64 = 0UL
        var cmdVmo uint64 = 0UL
        var tlVmo uint64 = 0UL
        var winAVmo uint64 = 0UL
        var winBVmo uint64 = 0UL

        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            VulkanCapsuleProtocol.ServiceTagGpuVk,
            GpuRingBase,
            ctx.AllocReqId(),
            out gpuEp,
            out gpuRingVmo
        ) {
            outGpuVkOk = 0xDEAD4C01UL
            return false
        }
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            VulkanCapsuleProtocol.ServiceTagUiComp,
            CompRingBase,
            ctx.AllocReqId(),
            out compEp,
            out compRingVmo
        ) {
            CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
            outGpuVkOk = 0xDEAD4C02UL
            return false
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let qSt = SipServiceProtocol.CallSessionBlocking(
            gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpQueryPhysicalDevice,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let vendorId = uint32(r0 & 0xFFFFUL)
        let deviceId = uint32((r0 >> 16) & 0xFFFFUL)
        let backendKind = uint32(r1 & 0xFFFFFFFFUL)
        let featWord1 = uint32(r1 >> 32)
        let isVirtioGpu = vendorId == 0x1AF4U &&
            deviceId == 0x1050U &&
            backendKind == VulkanCapsuleProtocol.GpuBackendVirtioVtd &&
            featWord1 == 3U
        let isVendorGpu = backendKind == VulkanCapsuleProtocol.GpuBackendVendorPcie &&
            (
            vendorId == uint32(VulkanCapsuleProtocol.PciVendorAmd) ||
                vendorId == uint32(VulkanCapsuleProtocol.PciVendorIntel) ||
                vendorId == uint32(VulkanCapsuleProtocol.PciVendorNvidia)
        ) &&
            deviceId != 0U
        if qSt != SipServiceProtocol.RpcOk || (!isVirtioGpu && !isVendorGpu) {
            CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
            outGpuVkOk = 0xDEAD4C03UL
            return false
        }

        var mapped uint64 = 0UL
        var allocOk bool = SipAbi.VmoCreate(CmdBufBytes, out cmdVmo) == 0L
        if allocOk {
            allocOk = SipAbi.VmoMap(0UL, cmdVmo, CmdBufBase, 0UL, CmdBufBytes, SipAbi.ProtReadWrite, out mapped) == 0L
        }
        if allocOk {
            allocOk = SipAbi.VmoCreate(4096UL, out tlVmo) == 0L
        }
        if allocOk {
            allocOk = SipAbi.VmoMap(0UL, tlVmo, TimelineBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L
        }
        if allocOk {
            allocOk = SipAbi.VmoCreate(WinABytes, out winAVmo) == 0L
        }
        if allocOk {
            allocOk = SipAbi.VmoCreate(WinBBytes, out winBVmo) == 0L
        }
        if !allocOk {
            CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
            outGpuVkOk = 0xDEAD4C04UL
            return false
        }

        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        let roGrantRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsGrant | SipAbi.RightsTransfer

        var cmdGrant uint64 = 0UL
        var tlGrant uint64 = 0UL
        var imgAGrant uint64 = 0UL
        var imgBGrant uint64 = 0UL
        var regOk bool = SipAbi.VmoGrant(cmdVmo, roRights, out cmdGrant) == 0L
        if regOk {
            regOk = SipServiceProtocol.SendHandleBlocking(gpuEp, cmdGrant)
        }
        if regOk {
            regOk = SipServiceProtocol.CallSessionBlocking(
                gpuEp,
                GpuRingBase,
                VulkanCapsuleProtocol.VkOpRegisterCommandVmo,
                0U,
                ctx.AllocReqId(),
                CmdBufBytes,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            ) == SipServiceProtocol.RpcOk
        }
        if regOk {
            regOk = SipAbi.VmoGrant(tlVmo, rwRights, out tlGrant) == 0L
        }
        if regOk {
            regOk = SipServiceProtocol.SendHandleBlocking(gpuEp, tlGrant)
        }
        var tlId uint32 = 0U
        if regOk {
            regOk = SipServiceProtocol.CallSessionBlocking(
                gpuEp,
                GpuRingBase,
                VulkanCapsuleProtocol.VkOpCreateTimelineSemaphore,
                0U,
                ctx.AllocReqId(),
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            ) == SipServiceProtocol.RpcOk
            tlId = uint32(r0 & 0xFFFFFFFFUL)
        }

        var imgAId uint32 = 0U
        var imgBId uint32 = 0U
        if regOk {
            regOk = SipAbi.VmoGrant(winAVmo, rwRights, out imgAGrant) == 0L
        }
        if regOk {
            regOk = SipServiceProtocol.SendHandleBlocking(gpuEp, imgAGrant)
        }
        if regOk {
            regOk = SipServiceProtocol.CallSessionBlocking(
                gpuEp,
                GpuRingBase,
                VulkanCapsuleProtocol.VkOpRegisterImageVmo,
                0U,
                ctx.AllocReqId(),
                (200UL << 32) | 320UL,
                (uint64(VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm) << 32) | 1280UL,
                WinABytes,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            ) == SipServiceProtocol.RpcOk
            imgAId = uint32(r0 & 0xFFFFFFFFUL)
        }
        if regOk {
            regOk = SipAbi.VmoGrant(winBVmo, rwRights, out imgBGrant) == 0L
        }
        if regOk {
            regOk = SipServiceProtocol.SendHandleBlocking(gpuEp, imgBGrant)
        }
        if regOk {
            regOk = SipServiceProtocol.CallSessionBlocking(
                gpuEp,
                GpuRingBase,
                VulkanCapsuleProtocol.VkOpRegisterImageVmo,
                0U,
                ctx.AllocReqId(),
                (180UL << 32) | 280UL,
                (uint64(VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm) << 32) | 1120UL,
                WinBBytes,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            ) == SipServiceProtocol.RpcOk
            imgBId = uint32(r0 & 0xFFFFFFFFUL)
        }
        if !regOk || tlId == 0U || imgAId == 0U || imgBId == 0U {
            CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
            outGpuVkOk = 0xDEAD4C05UL
            return false
        }

        var cA uint64 = 0UL
        cA = VulkanCapsuleProtocol.WriteCmdBeginRendering(CmdBufBase, cA, imgAId, 1U, 0xFF1B2432U)
        cA = VulkanCapsuleProtocol.WriteCmdComputeXorPattern(CmdBufBase, cA, 16U, 16U, 128U, 128U, 0x3CU)
        cA = VulkanCapsuleProtocol.WriteCmdPipelineBarrier(CmdBufBase, cA, 1U, 2U)
        cA = VulkanCapsuleProtocol.WriteCmdDrawGradientTriangle(
            CmdBufBase,
            cA,
            160,
            24,
            0xFFFF3B6BU,
            296,
            176,
            0xFF38BDF8U,
            152,
            176,
            0xFF34D399U
        )
        cA = VulkanCapsuleProtocol.WriteCmdEndRendering(CmdBufBase, cA, 0U)
        SipAbi.MemoryFence()

        let waitSig = (uint64(tlId) << 32) | uint64(tlId)
        let subASt = SipServiceProtocol.CallSessionBlocking(
            gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpSubmitCommandBuffer,
            0U,
            ctx.AllocReqId(),
            cA << 32,
            waitSig,
            0UL,
            1UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        SipAbi.MemoryFence()
        if subASt != SipServiceProtocol.RpcOk || r0 != 5UL || SipAbi.ReadU64(TimelineBase + 0x00UL) != 1UL {
            CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
            outGpuVkOk = 0xDEAD4C06UL
            return false
        }

        var cB uint64 = 0UL
        cB = VulkanCapsuleProtocol.WriteCmdBeginRendering(CmdBufBase, cB, imgBId, 1U, 0xFF111827U)
        cB = VulkanCapsuleProtocol.WriteCmdClearColorRect(CmdBufBase, cB, 12U, 12U, 256U, 28U, 0xFF1F2937U)
        cB = VulkanCapsuleProtocol.WriteCmdDrawGradientTriangle(
            CmdBufBase,
            cB,
            140,
            52,
            0xFFF59E0BU,
            244,
            160,
            0xFF8B5CF6U,
            36,
            160,
            0xFF06B6D4U
        )
        cB = VulkanCapsuleProtocol.WriteCmdEndRendering(CmdBufBase, cB, 0U)
        SipAbi.MemoryFence()

        let subBSt = SipServiceProtocol.CallSessionBlocking(
            gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpSubmitCommandBuffer,
            0U,
            ctx.AllocReqId(),
            cB << 32,
            waitSig,
            1UL,
            2UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        SipAbi.MemoryFence()
        if subBSt != SipServiceProtocol.RpcOk || r0 != 4UL || SipAbi.ReadU64(TimelineBase + 0x00UL) != 2UL {
            CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
            outGpuVkOk = 0xDEAD4C07UL
            return false
        }

        let _ = SipServiceProtocol.CallSessionBlocking(
            gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpUnregisterImageVmo,
            0U,
            ctx.AllocReqId(),
            uint64(imgAId),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipServiceProtocol.CallSessionBlocking(
            gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpUnregisterImageVmo,
            0U,
            ctx.AllocReqId(),
            uint64(imgBId),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipServiceProtocol.CallSessionBlocking(
            gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpDestroyTimelineSemaphore,
            0U,
            ctx.AllocReqId(),
            uint64(tlId),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )

        var winAId uint32 = 0U
        var winBId uint32 = 0U
        var compOk bool = SipServiceProtocol.CallSessionBlocking(
            compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpCreateWindow,
            0U,
            ctx.AllocReqId(),
            (48UL << 32) | 32UL,
            (200UL << 32) | 320UL,
            1UL,
            0UL,
            TitleA0,
            TitleA1,
            out r0,
            out r1,
            out r2,
            out r3
        ) == SipServiceProtocol.RpcOk
        winAId = uint32(r0 & 0xFFFFFFFFUL)
        if compOk {
            compOk = SipServiceProtocol.CallSessionBlocking(
                compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpCreateWindow,
                0U,
                ctx.AllocReqId(),
                (140UL << 32) | 240UL,
                (180UL << 32) | 280UL,
                2UL,
                0UL,
                TitleB0,
                TitleB1,
                out r0,
                out r1,
                out r2,
                out r3
            ) == SipServiceProtocol.RpcOk
            winBId = uint32(r0 & 0xFFFFFFFFUL)
        }

        var winACompGrant uint64 = 0UL
        var winBCompGrant uint64 = 0UL
        if compOk {
            compOk = SipAbi.VmoGrant(winAVmo, roGrantRights, out winACompGrant) == 0L
        }
        if compOk {
            compOk = SipServiceProtocol.SendHandleBlocking(compEp, winACompGrant)
        }
        if compOk {
            compOk = SipServiceProtocol.CallSessionBlocking(
                compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpAttachSwapchainVmo,
                0U,
                ctx.AllocReqId(),
                uint64(winAId),
                1280UL,
                WinABytes,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            ) == SipServiceProtocol.RpcOk
        }
        if compOk {
            compOk = SipAbi.VmoGrant(winBVmo, roGrantRights, out winBCompGrant) == 0L
        }
        if compOk {
            compOk = SipServiceProtocol.SendHandleBlocking(compEp, winBCompGrant)
        }
        if compOk {
            compOk = SipServiceProtocol.CallSessionBlocking(
                compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpAttachSwapchainVmo,
                0U,
                ctx.AllocReqId(),
                uint64(winBId),
                1120UL,
                WinBBytes,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            ) == SipServiceProtocol.RpcOk
        }
        if !compOk || winAId == 0U || winBId == 0U {
            CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
            outGpuVkOk = 0xDEAD4C08UL
            return false
        }

        let p0St = SipServiceProtocol.CallSessionBlocking(
            compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpPresentWindow,
            VulkanCapsuleProtocol.PresentFlagMirrorGop,
            ctx.AllocReqId(),
            uint64(winAId),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let hash0 = r1
        let dma0 = r2
        let tl0 = r3
        if p0St != SipServiceProtocol.RpcOk || hash0 == 0UL || dma0 == 0UL || tl0 < 2UL {
            CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
            outGpuVkOk = 0xDEAD4C09UL
            return false
        }

        let p1St = SipServiceProtocol.CallSessionBlocking(
            compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpPresentWindow,
            VulkanCapsuleProtocol.PresentFlagMirrorGop,
            ctx.AllocReqId(),
            uint64(winBId),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let hash1 = r1
        if p1St != SipServiceProtocol.RpcOk || hash1 != hash0 || r2 <= dma0 || r3 < 4UL {
            CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
            outGpuVkOk = 0xDEAD4C0AUL
            return false
        }

        let pGopSt = SipServiceProtocol.CallSessionBlocking(
            compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpPresentWindow,
            VulkanCapsuleProtocol.PresentFlagForceGopOnly,
            ctx.AllocReqId(),
            uint64(winBId),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if pGopSt != SipServiceProtocol.RpcOk || r1 != hash0 {
            CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
            outGpuVkOk = 0xDEAD4C0BUL
            return false
        }

        let crashSt = SipServiceProtocol.CallSessionBlocking(
            gpuEp,
            GpuRingBase,
            VulkanCapsuleProtocol.VkOpInjectCrashForTest,
            0U,
            ctx.AllocReqId(),
            SipServiceProtocol.CrashInjectMagic,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(gpuEp, 0UL)
        gpuEp = 0UL
        let _ = SipAbi.VmoUnmap(0UL, gpuRingVmo, GpuRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(gpuRingVmo, 1UL)
        gpuRingVmo = 0UL
        if crashSt != SipServiceProtocol.RpcErrPeerClosed {
            CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
            outGpuVkOk = 0xDEAD4C0CUL
            return false
        }

        if !WaitForGpuRespawned(ctx) {
            CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
            outGpuVkOk = 0xDEAD4C0DUL
            return false
        }

        let p2St = SipServiceProtocol.CallSessionBlocking(
            compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpPresentWindow,
            VulkanCapsuleProtocol.PresentFlagMirrorGop,
            ctx.AllocReqId(),
            uint64(winBId),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let hash2 = r1
        if p2St != SipServiceProtocol.RpcOk || hash2 != hash0 || r2 == 0UL {
            CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
            outGpuVkOk = 0xDEAD4C0EUL
            return false
        }

        let statSt = SipServiceProtocol.CallSessionBlocking(
            compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpQueryStats,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let reconnects = uint32(r3 >> 32)
        if statSt != SipServiceProtocol.RpcOk || r0 != 2UL || r2 != hash0 || reconnects != 1U {
            CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
            outGpuVkOk = 0xDEAD4C0FUL
            return false
        }

        if !VerifyGopScanoutReadback(gopRoVmo, gopByteLen, gopWidth, gopHeight, gopStride, gopFormat) {
            CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
            outGpuVkOk = 0xDEAD4C10UL
            return false
        }

        let _ = SipServiceProtocol.CallSessionBlocking(
            compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpDestroyWindow,
            0U,
            ctx.AllocReqId(),
            uint64(winAId),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipServiceProtocol.CallSessionBlocking(
            compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpDestroyWindow,
            0U,
            ctx.AllocReqId(),
            uint64(winBId),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )

        CleanupAll(gpuEp, gpuRingVmo, compEp, compRingVmo, cmdVmo, tlVmo, winAVmo, winBVmo)
        outGpuVkOk = 1UL
        outVkCompOk = 1UL
        outFrameHash = hash2
        return true
    }

    /// Polls SUP.DIR via SvcListStage | WhereHealthyServiceStage until GPU.VK reports RestartCount == 1 and healthy.
    /// @param ctx Active shell execution context.
    /// @returns True when GPU.VK respawned cleanly.
    private func WaitForGpuRespawned(ctx ShellContext) bool {
        let outBuf = [32]ShellObject{}
        var outCount int32 = 0
        var poll int32 = 0
        var ok = false
        while poll < 128 {
            let pCheck = [2]IShellStage{}
            let s1 = SvcListStage()
            let s2 = WhereHealthyServiceStage()
            pCheck[0] = s1
            pCheck[1] = s2
            let chk = ShellPipeline.RunChain(ctx, pCheck, 2, outBuf, out outCount)
            SipHeap.Release(s1)
            SipHeap.Release(s2)
            SipHeap.Release(pCheck)
            if chk {
                var i int32 = 0
                while i < outCount {
                    let obj = outBuf[i]
                    if obj is ServiceRecordObject {
                        if obj.ServiceTag == VulkanCapsuleProtocol.ServiceTagGpuVk &&
                            obj.IsHealthy &&
                            obj.RestartCount == 1U {
                            ok = true
                            break
                        }
                    }
                    i = i + 1
                }
            }
            ShellPipeline.ReleaseItems(outBuf, outCount)
            if ok {
                break
            }
            let _ = SipAbi.ThreadYield()
            poll = poll + 1
        }
        SipHeap.Release(outBuf)
        return ok
    }

    /// Verifies read-only WC enforcement and direct GOP framebuffer pixel parity across desktop bar, background, Window A, and Z-occluding Window B.
    /// @param gopRoVmo Read-only derived GOP VMO grant handle.
    /// @param gopByteLen Total byte length of the GOP VMO.
    /// @param gopWidth Visible GOP horizontal resolution.
    /// @param gopHeight Visible GOP vertical resolution.
    /// @param gopStride GOP scanline stride in 32-bit pixels.
    /// @param gopFormat UEFI GOP pixel format (0=RGBX, 1=BGRX).
    /// @returns True when read-only enforcement and all four sampled pixels match expected values.
    private func VerifyGopScanoutReadback(
        gopRoVmo uint64,
        gopByteLen uint64,
        gopWidth uint32,
        gopHeight uint32,
        gopStride uint32,
        gopFormat uint32
    ) bool {
        if gopRoVmo == 0UL || gopByteLen < 4096UL || gopWidth < 300U || gopHeight < 200U || gopStride < gopWidth {
            return false
        }
        let mapLen = if gopByteLen > MaxGopVerifyBytes {
            MaxGopVerifyBytes
        } else {
            gopByteLen
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, gopRoVmo, GopVerifyBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != -3L {
            return false
        }
        if SipAbi.VmoMap(0UL, gopRoVmo, GopVerifyBase, 0UL, mapLen, SipAbi.ProtRead, out mapped) != 0L {
            return false
        }
        SipAbi.MemoryFence()

        let pxTopBar = ReadGopPixelBgra24(8U, 8U, gopStride, gopFormat)
        let pxBg = ReadGopPixelBgra24(8U, 40U, gopStride, gopFormat)
        let pxWinA = ReadGopPixelBgra24(56U, 72U, gopStride, gopFormat)
        let pxWinBOcclude = ReadGopPixelBgra24(256U, 156U, gopStride, gopFormat)

        let _ = SipAbi.VmoUnmap(0UL, gopRoVmo, GopVerifyBase, 0UL, mapLen)
        return pxTopBar == 0x001E293BU && pxBg == 0x00141A24U && pxWinA == 0x003C342CU && pxWinBOcclude == 0x001F2937U
    }

    /// Reads one pixel from the mapped GOP framebuffer and normalizes its 24-bit RGB channels into 0x00RRGGBB format.
    /// @param x Pixel X coordinate.
    /// @param y Pixel Y coordinate.
    /// @param gopStride Scanline stride in 32-bit pixels.
    /// @param gopFormat UEFI GOP pixel format (0=RGBX, 1=BGRX).
    /// @returns Normalized 24-bit 0x00RRGGBB color value.
    private func ReadGopPixelBgra24(x uint32, y uint32, gopStride uint32, gopFormat uint32) uint32 {
        let off = ((uint64(y) * uint64(gopStride)) + uint64(x)) * 4UL
        let raw = SipAbi.ReadU32(GopVerifyBase + off)
        if gopFormat == 1U {
            return raw & 0x00FFFFFFU
        }
        let r = raw & 0xFFU
        let g = (raw >> 8) & 0xFFU
        let b = (raw >> 16) & 0xFFU
        return (r << 16) | (g << 8) | b
    }

    /// Releases all client GPU.VK, UI.COMP, command, timeline, and window swapchain handles and mappings cleanly.
    /// @param gpuEp GPU.VK client session endpoint, or 0.
    /// @param gpuRingVmo GPU.VK client session ring VMO, or 0.
    /// @param compEp UI.COMP client session endpoint, or 0.
    /// @param compRingVmo UI.COMP client session ring VMO, or 0.
    /// @param cmdVmo Client 16 KB command buffer VMO, or 0.
    /// @param tlVmo Client 4 KB timeline semaphore VMO, or 0.
    /// @param winAVmo Window A root swapchain VMO, or 0.
    /// @param winBVmo Window B root swapchain VMO, or 0.
    private func CleanupAll(
        gpuEp uint64,
        gpuRingVmo uint64,
        compEp uint64,
        compRingVmo uint64,
        cmdVmo uint64,
        tlVmo uint64,
        winAVmo uint64,
        winBVmo uint64
    ) void {
        if gpuEp != 0UL {
            let _ = SipAbi.CapRevoke(gpuEp, 0UL)
        }
        if gpuRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, gpuRingVmo, GpuRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(gpuRingVmo, 1UL)
        }
        if compEp != 0UL {
            let _ = SipAbi.CapRevoke(compEp, 0UL)
        }
        if compRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, compRingVmo, CompRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(compRingVmo, 1UL)
        }
        if cmdVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, cmdVmo, CmdBufBase, 0UL, CmdBufBytes)
            let _ = SipAbi.CapRevoke(cmdVmo, 1UL)
        }
        if tlVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, tlVmo, TimelineBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(tlVmo, 1UL)
        }
        if winAVmo != 0UL {
            let _ = SipAbi.CapRevoke(winAVmo, 1UL)
        }
        if winBVmo != 0UL {
            let _ = SipAbi.CapRevoke(winBVmo, 1UL)
        }
    }
}
