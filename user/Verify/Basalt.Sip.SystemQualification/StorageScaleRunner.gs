package Basalt.Sip.SystemQualification

import Basalt.ConsoleCore
import Basalt.Sip.Common

/// Exercises scaled BasaltFS (>64 inodes and 256 KB multi-page NVMe PRP-list DMA cold remount) with clean teardown.
public shared class StorageScaleRunner {
    /// Virtual mapping base for temporary filesystem payload staging (up to 256 KB).
    private const FsScratchBase uint64 = 0x0000008020100000UL

    /// Number of temporary scaling files created under /scale to exceed the 64-inode directory boundary.
    private const ScaleFileCount int32 = 80

    /// Exact byte length of the multi-page NVMe PRP-list streaming file (256 KB = 64 pages).
    private const StreamFileBytes uint64 = 262144UL

    /// Inline 8-byte ASCII name for directory "scale".
    private const DirScale0 uint64 = 0x000000656C616373UL

    /// Inline 8-byte ASCII chunk 0 for file "stream256k.bin".
    private const FileStream0 uint64 = 0x35326D6165727473UL

    /// Inline 8-byte ASCII chunk 1 for file "stream256k.bin".
    private const FileStream1 uint64 = 0x00006E69622E6B36UL

    /// Runs live storage scaling and multi-page NVMe PRP-list cold remount verification and unlinks temporary files.
    /// @param ctx Active shell execution context.
    /// @param seed Deterministic 64-bit boot seed.
    /// @returns 1UL on pass or a diagnostic 0xDEAD91xx code on failure.
    public func ExecuteAndVerify(ctx ShellContext, seed uint64) uint64 {
        var scaleDir uint32 = 0U
        var streamHash uint64 = 0UL
        let fsDiag = VerifyScaledStorageAndPrpRemount(ctx, seed, out scaleDir, out streamHash)
        CleanupScaleFiles(ctx, scaleDir)
        let _ = streamHash
        return fsDiag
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
}
