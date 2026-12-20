package Basalt.Sip.SystemQualification

import Basalt.Sip.Common
import Basalt.Sip.Heap
import Basalt.Sip.Shell

/// Exercises scaled BasaltFS (>64 inodes, 256 KB multi-page NVMe PRP-list DMA cold remount), 16 concurrent compositor windows, and 240 consecutive damage-tracked frames with p50, p99, and p100 microsecond pacing telemetry.
public shared class SystemPacingRunner {
    /// Virtual mapping base for the pacing client's 4 KB UI.COMP session ring.
    private const CompRingBase uint64 = 0x0000008020000000UL

    /// Virtual mapping base for the pacing client's 4 KB GPU.VK query session ring.
    private const GpuRingBase uint64 = 0x0000008020010000UL

    /// Virtual mapping base for temporary filesystem payload staging (up to 256 KB).
    private const FsScratchBase uint64 = 0x0000008020100000UL

    /// Virtual mapping base for 16 concurrent 120x80 compositor window swapchain surfaces (64 KB stride each).
    private const SurfaceMapBase uint64 = 0x0000008020200000UL

    /// Per-window virtual mapping stride for swapchain surfaces (64 KB).
    private const SurfaceMapStride uint64 = 0x00010000UL

    /// Page-aligned byte length for one 120x80 B8G8R8A8 window surface (10 pages = 40,960 bytes).
    private const WindowSurfaceBytes uint64 = 40960UL

    /// Width of each pacing benchmark compositor window in pixels.
    private const WindowWidth uint32 = 120U

    /// Height of each pacing benchmark compositor window in pixels.
    private const WindowHeight uint32 = 80U

    /// Row stride of each pacing benchmark compositor window in bytes (120 * 4).
    private const WindowStrideBytes uint32 = 480U

    /// Number of concurrent compositor windows created during the scaling check (2x old 8-window limit).
    private const WindowCount int32 = 16

    /// Number of consecutive damage-tracked frames timed in the zero-hitch pacing loop.
    private const FrameSampleCount int32 = 240

    /// Number of temporary scaling files created under /scale to exceed the old 64-inode filesystem ceiling.
    private const ScaleFileCount int32 = 80

    /// Exact byte length of the multi-page NVMe PRP-list streaming file (256 KB = 64 pages).
    private const StreamFileBytes uint64 = 262144UL

    /// Inline 8-byte ASCII name for directory "scale".
    private const DirScale0 uint64 = 0x000000656C616373UL

    /// Inline 8-byte ASCII chunk 0 for file "stream256k.bin".
    private const FileStream0 uint64 = 0x35326D6165727473UL

    /// Inline 8-byte ASCII chunk 1 for file "stream256k.bin".
    private const FileStream1 uint64 = 0x00006E69622E6B36UL

    /// Inline 8-byte ASCII chunk 0 for window title prefix "PACE.W".
    private const WinTitleBase0 uint64 = 0x0000572E45434150UL

    /// Runs live storage scaling, multi-page NVMe PRP-list cold remount, 16-window compositing, and 240-frame damage-tracked pacing verification.
    /// @param ctx Active shell execution context.
    /// @param tscHz Hardware-calibrated TSC frequency in ticks per second.
    /// @param seed Deterministic 64-bit boot seed.
    /// @param outScalePacingOk Receives 1UL on pass or a diagnostic 0xDEAD9xxx code on failure.
    /// @param outP50Us Receives median frame presentation latency in microseconds.
    /// @param outP99Us Receives 99th-percentile frame presentation latency in microseconds.
    /// @param outP100Us Receives worst-case (100th-percentile) frame presentation latency in microseconds.
    /// @returns True when all scaling, remount integrity, RV100 VRAM parity, and frame pacing checks pass.
    public func ExecuteAndVerify(
        ctx ShellContext,
        tscHz uint64,
        seed uint64,
        out outScalePacingOk uint64,
        out outP50Us uint64,
        out outP99Us uint64,
        out outP100Us uint64
    ) bool {
        outScalePacingOk = 0UL
        outP50Us = 0UL
        outP99Us = 0UL
        outP100Us = 0UL

        var scaleDir uint32 = 0U
        var streamHash uint64 = 0UL
        let fsDiag = VerifyScaledStorageAndPrpRemount(ctx, seed, out scaleDir, out streamHash)
        if fsDiag != 1UL {
            outScalePacingOk = fsDiag
            return false
        }

        let paceDiag = VerifySixteenWindowDamagePacing(
            ctx,
            tscHz,
            scaleDir,
            streamHash,
            out outP50Us,
            out outP99Us,
            out outP100Us
        )
        CleanupScaleFiles(ctx, scaleDir)
        if paceDiag != 1UL {
            outScalePacingOk = paceDiag
            return false
        }

        let fsV2Diag = FsScalabilityRunner.ExecuteAndVerify(ctx, seed)
        if fsV2Diag != 1UL {
            outScalePacingOk = fsV2Diag
            return false
        }

        outScalePacingOk = 1UL
        return true
    }

    /// Creates 80 files plus one 256 KB multi-page PRP-list asset in BasaltFS, forces a cold NVMe remount, and verifies byte-exact digests.
    /// @param ctx Active shell execution context.
    /// @param seed Deterministic 64-bit boot seed.
    /// @param outScaleDir Receives the created /scale directory inode identifier.
    /// @param outStreamHash Receives the verified 64-bit FNV-1a digest of stream256k.bin.
    /// @returns 1UL on pass or a diagnostic 0xDEAD91xx code on failure.
    private func VerifyScaledStorageAndPrpRemount(
        ctx ShellContext,
        seed uint64,
        out outScaleDir uint32,
        out outStreamHash uint64
    ) uint64 {
        outScaleDir = 0U
        outStreamHash = 0UL

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let mkSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpMkdir,
            0U,
            ctx.AllocReqId(),
            1UL,
            0UL,
            0UL,
            0UL,
            DirScale0,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if mkSt != SipServiceProtocol.RpcOk || r0 == 0UL {
            return 0xDEAD9101UL
        }
        let scaleDir = uint32(r0 & 0xFFFFFFFFUL)
        outScaleDir = scaleDir

        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        var smallVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out smallVmo) != 0L || SipAbi.VmoMap(
            0UL,
            smallVmo,
            FsScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if smallVmo != 0UL {
                let _ = SipAbi.CapRevoke(smallVmo, 1UL)
            }
            return 0xDEAD9102UL
        }

        var idx int32 = 0
        while idx < ScaleFileCount {
            let tagWord = seed ^ (0x5CA1E00000000000UL | uint64(idx))
            SipAbi.WriteU64(FsScratchBase + 0x00UL, tagWord)
            SipAbi.WriteU64(FsScratchBase + 0x08UL, uint64(idx) * 0x9E3779B97F4A7C15UL)
            var grant uint64 = 0UL
            if SipAbi.VmoGrant(smallVmo, roRights, out grant) != 0L || !SipServiceProtocol.SendHandleBlocking(
                ctx.FsEp,
                grant
            ) {
                if grant != 0UL {
                    let _ = SipAbi.CapRevoke(grant, 1UL)
                }
                let _ = SipAbi.VmoUnmap(0UL, smallVmo, FsScratchBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(smallVmo, 1UL)
                return 0xDEAD9103UL
            }
            let fName = MakeScaleFileName0(idx)
            let wSt = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpWriteFile,
                0U,
                ctx.AllocReqId(),
                uint64(scaleDir),
                4096UL,
                0UL,
                0UL,
                fName,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if wSt != SipServiceProtocol.RpcOk || r0 == 0UL {
                let _ = SipAbi.VmoUnmap(0UL, smallVmo, FsScratchBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(smallVmo, 1UL)
                return 0xDEAD9104UL
            }
            idx = idx + 1
        }
        let _ = SipAbi.VmoUnmap(0UL, smallVmo, FsScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(smallVmo, 1UL)

        var streamVmo uint64 = 0UL
        if SipAbi.VmoCreate(StreamFileBytes, out streamVmo) != 0L || SipAbi.VmoMap(
            0UL,
            streamVmo,
            FsScratchBase,
            0UL,
            StreamFileBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if streamVmo != 0UL {
                let _ = SipAbi.CapRevoke(streamVmo, 1UL)
            }
            return 0xDEAD9105UL
        }

        var w uint64 = 0UL
        let wordCount = StreamFileBytes >> 3
        while w < wordCount {
            SipAbi.WriteU64(FsScratchBase + (w * 8UL), (seed ^ 0x5CA1E25600000000UL) + (w * 0x9E3779B97F4A7C15UL))
            w = w + 1UL
        }
        let expectedHash = SipServiceProtocol.ComputeFnv1a64(FsScratchBase, StreamFileBytes)
        let _ = SipAbi.VmoUnmap(0UL, streamVmo, FsScratchBase, 0UL, StreamFileBytes)

        var streamGrant uint64 = 0UL
        if SipAbi.VmoGrant(streamVmo, roRights, out streamGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(
            ctx.FsEp,
            streamGrant
        ) {
            if streamGrant != 0UL {
                let _ = SipAbi.CapRevoke(streamGrant, 1UL)
            }
            let _ = SipAbi.CapRevoke(streamVmo, 1UL)
            return 0xDEAD9106UL
        }
        let swSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpWriteFile,
            0U,
            ctx.AllocReqId(),
            uint64(scaleDir),
            StreamFileBytes,
            0UL,
            0UL,
            FileStream0,
            FileStream1,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(streamVmo, 1UL)
        if swSt != SipServiceProtocol.RpcOk || r2 != expectedHash {
            return 0xDEAD9107UL
        }

        let statSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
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
        if statSt != SipServiceProtocol.RpcOk || r0 < 16384UL || r2 < 85UL {
            return 0xDEAD9108UL
        }

        let remSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRemountFromDisk,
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
        if remSt != SipServiceProtocol.RpcOk || r2 < 85UL {
            return 0xDEAD9109UL
        }

        let openSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpReadFileRoVmo,
            0U,
            ctx.AllocReqId(),
            uint64(scaleDir),
            0UL,
            0UL,
            0UL,
            FileStream0,
            FileStream1,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if openSt != SipServiceProtocol.RpcOk || r1 != StreamFileBytes || r2 != expectedHash {
            return 0xDEAD910AUL
        }
        var readVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctx.FsEp, out readVmo) {
            return 0xDEAD910BUL
        }
        if SipAbi.VmoMap(0UL, readVmo, FsScratchBase, 0UL, StreamFileBytes, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(readVmo, 1UL)
            return 0xDEAD910CUL
        }
        let actualHash = SipServiceProtocol.ComputeFnv1a64(FsScratchBase, StreamFileBytes)
        let _ = SipAbi.VmoUnmap(0UL, readVmo, FsScratchBase, 0UL, StreamFileBytes)
        let _ = SipAbi.CapRevoke(readVmo, 1UL)
        if actualHash != expectedHash {
            return 0xDEAD910DUL
        }

        if !VerifySmallFileAfterRemount(ctx, scaleDir, 0, seed) ||
            !VerifySmallFileAfterRemount(ctx, scaleDir, 45, seed) ||
            !VerifySmallFileAfterRemount(ctx, scaleDir, 79, seed) {
            return 0xDEAD910EUL
        }

        outStreamHash = expectedHash
        return 1UL
    }

    /// Opens one small scaling file after cold remount and verifies its seeded word-0 payload.
    /// @param ctx Active shell execution context.
    /// @param scaleDir Parent /scale directory inode identifier.
    /// @param idx Zero-based scaling file index (0..79).
    /// @param seed Deterministic 64-bit boot seed.
    /// @returns True when the file opened and matched its expected payload word.
    private func VerifySmallFileAfterRemount(ctx ShellContext, scaleDir uint32, idx int32, seed uint64) bool {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpReadFileRoVmo,
            0U,
            ctx.AllocReqId(),
            uint64(scaleDir),
            0UL,
            0UL,
            0UL,
            MakeScaleFileName0(idx),
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk || r1 != 4096UL {
            return false
        }
        var roVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctx.FsEp, out roVmo) {
            return false
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, roVmo, FsScratchBase, 0UL, 4096UL, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(roVmo, 1UL)
            return false
        }
        let word0 = SipAbi.ReadU64(FsScratchBase + 0x00UL)
        let _ = SipAbi.VmoUnmap(0UL, roVmo, FsScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(roVmo, 1UL)
        let expectedWord0 = seed ^ (0x5CA1E00000000000UL | uint64(idx))
        return word0 == expectedWord0
    }

    /// Creates 16 concurrent compositor windows, runs 240 damage-tracked animated frames interleaved with BasaltFS reads, checks RV100 VRAM parity, and computes p50, p99, and p100 frame times.
    /// @param ctx Active shell execution context.
    /// @param tscHz Hardware-calibrated TSC frequency in ticks per second.
    /// @param scaleDir Parent /scale directory inode holding stream256k.bin.
    /// @param expectedStreamHash Verified 64-bit FNV-1a digest of stream256k.bin.
    /// @param outP50Us Receives median frame presentation latency in microseconds.
    /// @param outP99Us Receives 99th-percentile frame presentation latency in microseconds.
    /// @param outP100Us Receives worst-case frame presentation latency in microseconds.
    /// @returns 1UL on pass or a diagnostic 0xDEAD92xx code on failure.
    private func VerifySixteenWindowDamagePacing(
        ctx ShellContext,
        tscHz uint64,
        scaleDir uint32,
        expectedStreamHash uint64,
        out outP50Us uint64,
        out outP99Us uint64,
        out outP100Us uint64
    ) uint64 {
        outP50Us = 0UL
        outP99Us = 0UL
        outP100Us = 0UL

        var compEp uint64 = 0UL
        var compRingVmo uint64 = 0UL
        var gpuEp uint64 = 0UL
        var gpuRingVmo uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            VulkanCapsuleProtocol.ServiceTagUiComp,
            CompRingBase,
            ctx.AllocReqId(),
            out compEp,
            out compRingVmo
        ) {
            return 0xDEAD9201UL
        }
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            VulkanCapsuleProtocol.ServiceTagGpuVk,
            GpuRingBase,
            ctx.AllocReqId(),
            out gpuEp,
            out gpuRingVmo
        ) {
            CloseService(compEp, compRingVmo, CompRingBase)
            return 0xDEAD9202UL
        }

        let winIds = [16]uint32{}
        let surfVmos = [16]uint64{}
        let frameTicks = [240]uint64{}
        let roGrantRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsGrant | SipAbi.RightsTransfer

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        var ok = true
        var failDiag uint64 = 0UL

        var i int32 = 0
        while i < WindowCount {
            let col = uint32(i & 3)
            let row = uint32(i >> 2)
            let wx = 20U + (col * 150U)
            let wy = 48U + (row * 108U)
            let zOrder = 10U + uint32(i)

            let cSt = SipServiceProtocol.CallSessionBlocking(
                compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpCreateWindow,
                0U,
                ctx.AllocReqId(),
                (uint64(wy) << 32) | uint64(wx),
                (uint64(WindowHeight) << 32) | uint64(WindowWidth),
                uint64(zOrder),
                0UL,
                WinTitleBase0 | (uint64(48 + (i / 10)) << 48) | (uint64(48 + (i % 10)) << 56),
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if cSt != SipServiceProtocol.RpcOk || r0 == 0UL {
                ok = false
                failDiag = 0xDEAD9203UL
                break
            }
            winIds[i] = uint32(r0 & 0xFFFFFFFFUL)

            var vmo uint64 = 0UL
            var mapped uint64 = 0UL
            let surfVirt = SurfaceMapBase + (uint64(i) * SurfaceMapStride)
            if SipAbi.VmoCreate(WindowSurfaceBytes, out vmo) != 0L || SipAbi.VmoMap(
                0UL,
                vmo,
                surfVirt,
                0UL,
                WindowSurfaceBytes,
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L {
                if vmo != 0UL {
                    let _ = SipAbi.CapRevoke(vmo, 1UL)
                }
                ok = false
                failDiag = 0xDEAD9204UL
                break
            }
            surfVmos[i] = vmo

            let baseColor = 0xFF000000U | (uint32(32 + (i * 12)) << 16) | (uint32(48 + ((i * 7) & 0x7F)) << 8) |
            uint32(96 + ((i * 9) & 0x7F))
            SipAbi.FillU32(surfVirt, baseColor, uint64(WindowWidth) * uint64(WindowHeight))

            var surfGrant uint64 = 0UL
            if SipAbi.VmoGrant(vmo, roGrantRights, out surfGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(
                compEp,
                surfGrant
            ) {
                if surfGrant != 0UL {
                    let _ = SipAbi.CapRevoke(surfGrant, 1UL)
                }
                ok = false
                failDiag = 0xDEAD9205UL
                break
            }
            let aSt = SipServiceProtocol.CallSessionBlocking(
                compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpAttachSwapchainVmo,
                0U,
                ctx.AllocReqId(),
                uint64(winIds[i]),
                uint64(WindowStrideBytes),
                WindowSurfaceBytes,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if aSt != SipServiceProtocol.RpcOk {
                ok = false
                failDiag = 0xDEAD9206UL
                break
            }
            i = i + 1
        }

        if ok {
            var warm int32 = 0
            while warm < 2 {
                let wSt = SipServiceProtocol.CallSessionBlocking(
                    compEp,
                    CompRingBase,
                    VulkanCapsuleProtocol.CompOpPresentWindow,
                    VulkanCapsuleProtocol.PresentFlagMirrorGop,
                    ctx.AllocReqId(),
                    uint64(winIds[0]),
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
                if wSt != SipServiceProtocol.RpcOk || r1 == 0UL {
                    ok = false
                    failDiag = 0xDEAD9207UL
                    break
                }
                warm = warm + 1
            }
        }

        var baseFrames uint64 = 0UL
        var basePartial uint64 = 0UL
        if ok {
            let pSt = SipServiceProtocol.CallSessionBlocking(
                compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpQueryPacingStats,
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
            if pSt != SipServiceProtocol.RpcOk {
                ok = false
                failDiag = 0xDEAD9208UL
            } else {
                baseFrames = r0
                basePartial = r1
            }
        }

        if ok {
            let animFlags = VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash
            let dirtyXY = (8UL << 32) | 8UL
            let dirtyWH = (48UL << 32) | 64UL
            var f int32 = 0
            while f < FrameSampleCount {
                let wIdx = f & 15
                let surfVirt = SurfaceMapBase + (uint64(wIdx) * SurfaceMapStride)
                let tileColor = 0xFF000000U | (uint32((f * 5) & 0xFF) << 16) | (uint32((f * 9) & 0xFF) << 8) |
                uint32((64 + (f * 3)) & 0xFF)
                var py uint32 = 8U
                while py < 56U {
                    SipAbi.FillU32(surfVirt + (uint64(py) * uint64(WindowStrideBytes)) + 32UL, tileColor, 64UL)
                    py = py + 1U
                }

                if (f & 15) == 0 {
                    let fsSt = SipServiceProtocol.CallSessionBlocking(
                        ctx.FsEp,
                        ctx.FsRingVaddr,
                        SipServiceProtocol.FsOpReadFileRoVmo,
                        0U,
                        ctx.AllocReqId(),
                        uint64(scaleDir),
                        0UL,
                        0UL,
                        0UL,
                        FileStream0,
                        FileStream1,
                        out r0,
                        out r1,
                        out r2,
                        out r3
                    )
                    if fsSt != SipServiceProtocol.RpcOk || r2 != expectedStreamHash {
                        ok = false
                        failDiag = 0xDEAD9209UL
                        break
                    }
                    var bgVmo uint64 = 0UL
                    if !SipServiceProtocol.RecvHandleBlocking(ctx.FsEp, out bgVmo) {
                        ok = false
                        failDiag = 0xDEAD920AUL
                        break
                    }
                    let _ = SipAbi.CapRevoke(bgVmo, 1UL)
                }

                let t0 = SipAbi.ReadTsc()
                let presSt = SipServiceProtocol.CallSessionBlocking(
                    compEp,
                    CompRingBase,
                    VulkanCapsuleProtocol.CompOpPresentWindow,
                    animFlags,
                    ctx.AllocReqId(),
                    uint64(winIds[wIdx]),
                    dirtyXY,
                    dirtyWH,
                    0UL,
                    0UL,
                    0UL,
                    out r0,
                    out r1,
                    out r2,
                    out r3
                )
                let t1 = SipAbi.ReadTsc()
                if presSt != SipServiceProtocol.RpcOk {
                    ok = false
                    failDiag = 0xDEAD920BUL
                    break
                }
                frameTicks[f] = t1 - t0
                f = f + 1
            }
        }

        var finalHash uint64 = 0UL
        if ok {
            let finSt = SipServiceProtocol.CallSessionBlocking(
                compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpPresentWindow,
                VulkanCapsuleProtocol.PresentFlagMirrorGop,
                ctx.AllocReqId(),
                uint64(winIds[0]),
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
            if finSt != SipServiceProtocol.RpcOk || r1 == 0UL {
                ok = false
                failDiag = 0xDEAD920CUL
            } else {
                finalHash = r1
            }
        }

        if ok {
            let pSt2 = SipServiceProtocol.CallSessionBlocking(
                compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpQueryPacingStats,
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
            if pSt2 != SipServiceProtocol.RpcOk || (r0 - baseFrames) != 241UL || (r1 - basePartial) < 240UL {
                ok = false
                failDiag = 0xDEAD920DUL
            }
        }

        if ok {
            let vSt = SipServiceProtocol.CallSessionBlocking(
                gpuEp,
                GpuRingBase,
                VulkanCapsuleProtocol.VkOpQueryVendorGpu,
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
            if vSt != SipServiceProtocol.RpcOk || r3 != finalHash {
                ok = false
                failDiag = 0xDEAD920EUL
            }
        }

        i = 0
        while i < WindowCount {
            if winIds[i] != 0U {
                let _ = SipServiceProtocol.CallSessionBlocking(
                    compEp,
                    CompRingBase,
                    VulkanCapsuleProtocol.CompOpDestroyWindow,
                    0U,
                    ctx.AllocReqId(),
                    uint64(winIds[i]),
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
            }
            if surfVmos[i] != 0UL {
                let surfVirt = SurfaceMapBase + (uint64(i) * SurfaceMapStride)
                let _ = SipAbi.VmoUnmap(0UL, surfVmos[i], surfVirt, 0UL, WindowSurfaceBytes)
                let _ = SipAbi.CapRevoke(surfVmos[i], 1UL)
            }
            i = i + 1
        }
        CloseService(gpuEp, gpuRingVmo, GpuRingBase)
        CloseService(compEp, compRingVmo, CompRingBase)

        if ok {
            SortTicksAscending(frameTicks, FrameSampleCount)
            let safeHz = if tscHz != 0UL {
                tscHz
            } else {
                2000000000UL
            }
            outP50Us = TicksToMicrosAtLeastOne(frameTicks[120], safeHz)
            outP99Us = TicksToMicrosAtLeastOne(frameTicks[237], safeHz)
            outP100Us = TicksToMicrosAtLeastOne(frameTicks[239], safeHz)
        }

        SipHeap.Release(winIds)
        SipHeap.Release(surfVmos)
        SipHeap.Release(frameTicks)
        if !ok {
            return failDiag
        }
        return 1UL
    }

    /// Unlinks temporary scaling files under <paramref name="scaleDir"/> to leave disk extents clean.
    /// @param ctx Active shell execution context.
    /// @param scaleDir Parent /scale directory inode identifier.
    private func CleanupScaleFiles(ctx ShellContext, scaleDir uint32) void {
        if scaleDir == 0U {
            return
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpUnlink,
            0U,
            ctx.AllocReqId(),
            uint64(scaleDir),
            0UL,
            0UL,
            0UL,
            FileStream0,
            FileStream1,
            out r0,
            out r1,
            out r2,
            out r3
        )
        var idx int32 = 0
        while idx < ScaleFileCount {
            let _ = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpUnlink,
                0U,
                ctx.AllocReqId(),
                uint64(scaleDir),
                0UL,
                0UL,
                0UL,
                MakeScaleFileName0(idx),
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            idx = idx + 1
        }
    }

    /// Encodes an inline 8-byte little-endian ASCII filename "fXX.bin" for index <paramref name="idx"/> (0..99).
    /// @param idx Two-digit file index.
    /// @returns Packed 8-byte inline ASCII name word.
    private func MakeScaleFileName0(idx int32) uint64 {
        let d0 = uint64(48 + (idx / 10))
        let d1 = uint64(48 + (idx % 10))
        return 0x66UL | (d0 << 8) | (d1 << 16) | (0x2EUL << 24) | (0x62UL << 32) | (0x69UL << 40) | (0x6EUL << 48)
    }

    /// Insertion-sorts <paramref name="samples"/> in ascending order for exact p50, p99, and p100 extraction.
    /// @param samples Array of TSC tick durations to sort in place.
    /// @param count Number of elements in <paramref name="samples"/>.
    private func SortTicksAscending(samples[]uint64, count int32) void {
        var i int32 = 1
        while i < count {
            let key = samples[i]
            var j = i - 1
            while j >= 0 && samples[j] > key {
                samples[j + 1] = samples[j]
                j = j - 1
            }
            samples[j + 1] = key
            i = i + 1
        }
    }

    /// Converts a TSC tick duration to integer microseconds with a lower bound of 1 microsecond for non-zero timings.
    /// @param ticks Elapsed TSC tick count.
    /// @param tscHz Hardware-calibrated TSC frequency in Hz.
    /// @returns Elapsed microseconds (at least 1).
    private func TicksToMicrosAtLeastOne(ticks uint64, tscHz uint64) uint64 {
        let us = (ticks * 1000000UL) / tscHz
        return if us == 0UL {
            1UL
        } else {
            us
        }
    }

    /// Closes a connected Ring-3 service endpoint and unmaps/destroys its 4 KB client session ring VMO.
    /// @param ep Client channel endpoint handle.
    /// @param ringVmo Client-owned 4 KB session ring VMO handle.
    /// @param ringVaddr Virtual address where <paramref name="ringVmo"/> was mapped.
    private func CloseService(ep uint64, ringVmo uint64, ringVaddr uint64) void {
        if ep != 0UL {
            let _ = SipAbi.CapRevoke(ep, 0UL)
        }
        if ringVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, ringVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
        }
    }
}
