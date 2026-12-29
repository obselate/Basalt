package Basalt.Sip.Common

import Basalt.Sip.Heap

/// Per-call mutable staging buffers for thread-safe `.bpkg` validation, signature verification, manifest parsing, and local dev packing.
public class BpkgWork {
    /// Per-call Keccak sponge state for streaming SHAKE256 digests.
    public var Sponge ShakeSpongeState = ShakeSpongeState()

    /// Sorted index table for canonical `PayloadRootShake256` computation (up to 64 files).
    public var SortIdx[]int32 = [64]int32{}

    /// 104-byte directory-hash record staging buffer (`Path[64] || Len[8] || Shake256[32]`).
    public var RootRec[]uint8 = [104]uint8{}

    /// 64-byte primary SHAKE256 digest buffer.
    public var HashTmp[]uint8 = [64]uint8{}

    /// 64-byte secondary SHAKE256 digest buffer.
    public var HashTmp2[]uint8 = [64]uint8{}

    /// 4,096-byte `manifest.json` text staging buffer.
    public var ManifestBuf[]uint8 = [4096]uint8{}

    /// 2,649-byte signer hybrid public key staging buffer (`Ed448[57] || MlDsa87[2592]`).
    public var SignerPub[]uint8 = [2649]uint8{}

    /// 2,649-byte delegating or rotating hybrid public key staging buffer.
    public var CertPub[]uint8 = [2649]uint8{}

    /// 114-byte Ed448 signature staging buffer.
    public var EdSig[]uint8 = [114]uint8{}

    /// 4,627-byte ML-DSA-87 signature staging buffer.
    public var MlSig[]uint8 = [4627]uint8{}

    /// 2,752-byte signed message staging buffer for package, delegation, and rotation messages.
    public var SigMsg[]uint8 = [2752]uint8{}

    /// 64-byte Tier-1 Offline Root SHAKE256-512 anchor buffer.
    public var RootAnchor[]uint8 = [64]uint8{}

    /// 64-byte path comparison buffer A.
    public var PathA[]uint8 = [64]uint8{}

    /// 64-byte path comparison buffer B.
    public var PathB[]uint8 = [64]uint8{}

    /// 64-byte JSON token key/value staging buffer.
    public var TokBuf[]uint8 = [64]uint8{}

    /// Initializes a fresh per-call `.bpkg` working state buffer set.
    public init() { }

    /// Releases all heap arrays owned by this working state.
    public func Release() void {
        Sponge.Release()
        SipHeap.Release(Sponge)
        SipHeap.Release(SortIdx)
        SipHeap.Release(RootRec)
        SipHeap.Release(HashTmp)
        SipHeap.Release(HashTmp2)
        SipHeap.Release(ManifestBuf)
        SipHeap.Release(SignerPub)
        SipHeap.Release(CertPub)
        SipHeap.Release(EdSig)
        SipHeap.Release(MlSig)
        SipHeap.Release(SigMsg)
        SipHeap.Release(RootAnchor)
        SipHeap.Release(PathA)
        SipHeap.Release(PathB)
        SipHeap.Release(TokBuf)
    }
}

/// Parsed metadata and signature header fields extracted from a validated `.bpkg` archive.
public class BpkgParsedManifest {
    /// Initializes an empty parsed `.bpkg` manifest container.
    public init() { }

    /// Normalized lowercase ASCII package identifier (`<publisher>.<name>`).
    public var Id[]uint8 = [48]uint8{}

    /// Valid byte length of <see cref="Id"/>.
    public var IdLen int32 = 0

    /// Normalized lowercase ASCII publisher prefix extracted before the dot in <see cref="Id"/>.
    public var Publisher[]uint8 = [32]uint8{}

    /// Valid byte length of <see cref="Publisher"/>.
    public var PublisherLen int32 = 0

    /// Semantic version string (`major.minor.patch`).
    public var Version[]uint8 = [24]uint8{}

    /// Valid byte length of <see cref="Version"/>.
    public var VersionLen int32 = 0

    /// Package kind code (`KindService`, `KindApp`, or `KindFsDriver`).
    public var Kind uint32 = 0U

    /// 8-byte little-endian ASCII service tag when <see cref="Kind"/> == `KindService`, else 0.
    public var ServiceTag uint64 = 0UL

    /// Non-zero when the package requests automatic activation on boot and install.
    public var AutoStart uint32 = 0U

    /// Static capability bitmask (`BpkgProtocol.Cap*`).
    public var Capabilities uint32 = 0U

    /// Relative path inside the bundle for the x86_64 PE32+ executable.
    public var EntryX64[]uint8 = [64]uint8{}

    /// Valid byte length of <see cref="EntryX64"/>.
    public var EntryX64Len int32 = 0

    /// Relative path inside the bundle for the ARM64 PE32+ executable.
    public var EntryArm64[]uint8 = [64]uint8{}

    /// Valid byte length of <see cref="EntryArm64"/>.
    public var EntryArm64Len int32 = 0

    /// Up to 4 declared `FileFormatInspector` format codes handled by this package.
    public var MediaFormats[]uint32 = [4]uint32{}

    /// Number of valid entries in <see cref="MediaFormats"/>.
    public var MediaFormatCount int32 = 0

    /// Packed normalized ASCII package IDs listed in `requires[]` (up to 4 entries, 48-byte stride).
    public var RequiresIds[]uint8 = [192]uint8{}

    /// Valid byte lengths for each entry in <see cref="RequiresIds"/>.
    public var RequiresLens[]int32 = [4]int32{}

    /// Number of valid required dependency entries parsed from `requires[]`.
    public var RequiresCount int32 = 0

    /// Number of isolated components parsed from `components[]` (0 for single-component packages, 1..4 for bundles).
    public var ComponentCount int32 = 0

    /// Per-component kind codes (`KindService`, `KindApp`, or `KindFsDriver`).
    public var CompKinds[]uint32 = [4]uint32{}

    /// Per-component 8-byte ASCII service tags (0 for non-service components).
    public var CompServiceTags[]uint64 = [4]uint64{}

    /// Per-component auto-start flags (0 or 1).
    public var CompAutoStarts[]uint32 = [4]uint32{}

    /// Per-component static capability bitmasks (`BpkgProtocol.Cap*`).
    public var CompCaps[]uint32 = [4]uint32{}

    /// Per-component x86_64 relative PE32+ entry paths (4 * 64-byte stride).
    public var CompEntryX64[]uint8 = [256]uint8{}

    /// Valid byte lengths for each entry in <see cref="CompEntryX64"/>.
    public var CompEntryX64Lens[]int32 = [4]int32{}

    /// Per-component ARM64 relative PE32+ entry paths (4 * 64-byte stride).
    public var CompEntryArm64[]uint8 = [256]uint8{}

    /// Valid byte lengths for each entry in <see cref="CompEntryArm64"/>.
    public var CompEntryArm64Lens[]int32 = [4]int32{}

    /// Signing tier parsed from `signature.sig` (`1`, `2`, or `3`).
    public var Tier uint32 = 0U

    /// Signature header flags parsed from `signature.sig`.
    public var SigFlags uint32 = 0U

    /// Build or release snapshot UNIX timestamp parsed from `signature.sig`.
    public var TimestampUnixSec uint64 = 0UL

    /// Tier-1 release key expiration UNIX timestamp parsed from `signature.sig`.
    public var CertExpiresUnixSec uint64 = 0UL

    /// Number of files in the `.bpkg` archive directory.
    public var FileCount uint32 = 0U

    /// Directory entry index of `manifest.json`, or -1.
    public var ManifestEntryIdx int32 = -1

    /// Directory entry index of `signature.sig`, or -1.
    public var SigEntryIdx int32 = -1

    /// Data byte offset of `signature.sig` inside the archive.
    public var SigFileOffset uint64 = 0UL

    /// 64-bit truncated SHAKE256 fingerprint of the signer's combined 2,649-byte hybrid public key.
    public var SignerFingerprint64 uint64 = 0UL

    /// 64-byte verified `PayloadRootShake256` read from the archive header.
    public var PayloadRootHash[]uint8 = [64]uint8{}

    /// Resets all parsed manifest fields to zero/empty defaults.
    public func Reset() void {
        IdLen = 0
        PublisherLen = 0
        VersionLen = 0
        Kind = 0U
        ServiceTag = 0UL
        AutoStart = 0U
        Capabilities = 0U
        EntryX64Len = 0
        EntryArm64Len = 0
        MediaFormatCount = 0
        RequiresCount = 0
        ComponentCount = 0
        Tier = 0U
        SigFlags = 0U
        TimestampUnixSec = 0UL
        CertExpiresUnixSec = 0UL
        FileCount = 0U
        ManifestEntryIdx = -1
        SigEntryIdx = -1
        SigFileOffset = 0UL
        SignerFingerprint64 = 0UL
        var i int32 = 0
        while i < 4 {
            MediaFormats[i] = 0U
            RequiresLens[i] = 0
            CompKinds[i] = 0U
            CompServiceTags[i] = 0UL
            CompAutoStarts[i] = 0U
            CompCaps[i] = 0U
            CompEntryX64Lens[i] = 0
            CompEntryArm64Lens[i] = 0
            i = i + 1
        }
        i = 0
        while i < 64 {
            PayloadRootHash[i] = 0U
            i = i + 1
        }
    }
}

/// Zero-recursion `.bpkg` archive validator, strict fixed-schema `manifest.json` parser, hybrid cofactored Ed448 + ML-DSA-87 (`BSLTSIG1`) verifier, and local dev bundle packer.
public shared class BpkgArchiveAndManifest {
    /// True once underlying SHAKE256/Ed448/ML-DSA-87 tables have been prewarmed.
    private var _ready bool = false

    /// Initializes underlying SHAKE256/Ed448/ML-DSA-87 tables and prewarms peak per-call working buffers before baseline audits.
    public func Prewarm() void {
        if _ready {
            return
        }
        Shake256AndCrypto.EnsureTables()
        Ed448.Prewarm()
        MlDsa87.Prewarm()
        let bw = BpkgWork()
        let ew = Ed448Work()
        let mw = MlDsa87Work(true)
        mw.Release()
        SipHeap.Release(mw)
        ew.Release()
        SipHeap.Release(ew)
        bw.Release()
        SipHeap.Release(bw)
        SipAbi.MemoryFence()
        _ready = true
    }

    /// Validates a mapped `.bpkg` archive's header, paths, non-overlapping bounds, per-file SHAKE256 digests, canonical 64-byte root digest, and `manifest.json`.
    /// @param baseAddr Mapped readable virtual base address of the `.bpkg` VMO.
    /// @param totalBytes Exact valid byte length of the `.bpkg` archive.
    /// @param parsed Destination <see cref="BpkgParsedManifest"/> populated on success.
    /// @returns RpcOk on valid archive and manifest, or an explicit negative `RpcErrPkg*` error code.
    public func ValidateArchiveAndManifest(baseAddr uint64, totalBytes uint64, parsed BpkgParsedManifest) int32 {
        Prewarm()
        let w = BpkgWork()
        let st = ValidateArchiveAndManifestWithWork(w, baseAddr, totalBytes, parsed)
        w.Release()
        SipHeap.Release(w)
        return st
    }

    /// Validates a mapped `.bpkg` v2 archive using caller-owned working state <paramref name="w"/>.
    /// @param w Per-call staging buffers.
    /// @param baseAddr Mapped readable virtual base address of the `.bpkg` VMO.
    /// @param totalBytes Exact valid byte length of the `.bpkg` archive.
    /// @param parsed Destination <see cref="BpkgParsedManifest"/> populated on success.
    /// @returns RpcOk on valid archive and manifest, or an explicit negative `RpcErrPkg*` error code.
    private func ValidateArchiveAndManifestWithWork(
        w BpkgWork,
        baseAddr uint64,
        totalBytes uint64,
        parsed BpkgParsedManifest
    ) int32 {
        parsed.Reset()
        if totalBytes < BpkgProtocol.HeaderBytes || totalBytes > BpkgProtocol.MaxArchiveBytes {
            return BpkgProtocol.RpcErrPkgBadArchive
        }
        if SipAbi.ReadU64(baseAddr + 0x00UL) != BpkgProtocol.ArchiveMagic || SipAbi.ReadU32(
            baseAddr + 0x08UL
        ) != BpkgProtocol.ArchiveVersion {
            return BpkgProtocol.RpcErrPkgBadArchive
        }
        let fileCount = SipAbi.ReadU32(baseAddr + 0x0CUL)
        let hdrTotal = SipAbi.ReadU64(baseAddr + 0x10UL)
        let dirOff = SipAbi.ReadU64(baseAddr + 0x18UL)
        if fileCount < 2U ||
            fileCount > BpkgProtocol.MaxArchiveFiles ||
            hdrTotal != totalBytes ||
            dirOff != BpkgProtocol.HeaderBytes {
            return BpkgProtocol.RpcErrPkgBadArchive
        }
        let dirEnd = dirOff + (uint64(fileCount) * BpkgProtocol.DirEntryBytes)
        if dirEnd > totalBytes {
            return BpkgProtocol.RpcErrPkgBadArchive
        }

        parsed.FileCount = fileCount
        var b int32 = 0
        while b < 64 {
            parsed.PayloadRootHash[b] = SipAbi.ReadU8(baseAddr + 0x20UL + uint64(b))
            b = b + 1
        }

        var nonSigCount int32 = 0
        var i int32 = 0
        while i < int32(fileCount) {
            let ent = baseAddr + dirOff + (uint64(i) * BpkgProtocol.DirEntryBytes)
            let dOff = SipAbi.ReadU64(ent + 0x00UL)
            let dLen = SipAbi.ReadU64(ent + 0x08UL)
            let pLen = int32(SipAbi.ReadU16(ent + 0x30UL))
            if dOff < dirEnd || dOff > totalBytes || dLen > (totalBytes - dOff) {
                return BpkgProtocol.RpcErrPkgBadArchive
            }
            if !ValidateNormalizedEntryPath(ent + 0x40UL, pLen) {
                return BpkgProtocol.RpcErrPkgBadArchive
            }

            var prev int32 = 0
            while prev < i {
                let pEnt = baseAddr + dirOff + (uint64(prev) * BpkgProtocol.DirEntryBytes)
                let pOff = SipAbi.ReadU64(pEnt + 0x00UL)
                let pBytes = SipAbi.ReadU64(pEnt + 0x08UL)
                if dLen > 0UL && pBytes > 0UL && dOff < (pOff + pBytes) && pOff < (dOff + dLen) {
                    return BpkgProtocol.RpcErrPkgBadArchive
                }
                if CompareEntryPaths(ent + 0x40UL, pEnt + 0x40UL) == 0 {
                    return BpkgProtocol.RpcErrPkgBadArchive
                }
                prev = prev + 1
            }

            Shake256AndCrypto.Shake256MappedOnce(baseAddr + dOff, dLen, w.HashTmp, 0, 32)
            var h int32 = 0
            while h < 32 {
                if w.HashTmp[h] != SipAbi.ReadU8(ent + 0x10UL + uint64(h)) {
                    return BpkgProtocol.RpcErrPkgBadArchive
                }
                h = h + 1
            }

            if EntryPathEqualsLiteral(ent + 0x40UL, pLen, "signature.sig") {
                if dLen != BpkgProtocol.SignatureFileBytes {
                    return BpkgProtocol.RpcErrPkgBadArchive
                }
                parsed.SigEntryIdx = i
                parsed.SigFileOffset = dOff
            } else {
                if EntryPathEqualsLiteral(ent + 0x40UL, pLen, "manifest.json") {
                    parsed.ManifestEntryIdx = i
                }
                w.SortIdx[nonSigCount] = i
                nonSigCount = nonSigCount + 1
            }
            i = i + 1
        }

        if parsed.ManifestEntryIdx < 0 || parsed.SigEntryIdx < 0 || nonSigCount == 0 {
            return BpkgProtocol.RpcErrPkgBadArchive
        }

        var s int32 = 1
        while s < nonSigCount {
            let key = w.SortIdx[s]
            let keyPath = baseAddr + dirOff + (uint64(key) * BpkgProtocol.DirEntryBytes) + 0x40UL
            var j = s - 1
            while j >= 0 {
                let curPath = baseAddr + dirOff + (uint64(w.SortIdx[j]) * BpkgProtocol.DirEntryBytes) + 0x40UL
                if CompareEntryPaths(curPath, keyPath) <= 0 {
                    break
                }
                w.SortIdx[j + 1] = w.SortIdx[j]
                j = j - 1
            }
            w.SortIdx[j + 1] = key
            s = s + 1
        }

        Shake256AndCrypto.InitState(w.Sponge, Shake256AndCrypto.Shake256Rate)
        var k int32 = 0
        while k < nonSigCount {
            let ent = baseAddr + dirOff + (uint64(w.SortIdx[k]) * BpkgProtocol.DirEntryBytes)
            var p int32 = 0
            while p < 64 {
                w.RootRec[p] = SipAbi.ReadU8(ent + 0x40UL + uint64(p))
                p = p + 1
            }
            BpkgProtocol.WriteU64Le(w.RootRec, 64, SipAbi.ReadU64(ent + 0x08UL))
            p = 0
            while p < 32 {
                w.RootRec[72 + p] = SipAbi.ReadU8(ent + 0x10UL + uint64(p))
                p = p + 1
            }
            Shake256AndCrypto.AbsorbState(w.Sponge, w.RootRec, 0, 104)
            k = k + 1
        }
        Shake256AndCrypto.FinalizeState(w.Sponge)
        Shake256AndCrypto.SqueezeState(w.Sponge, w.HashTmp, 0, 64)
        Shake256AndCrypto.ZeroState(w.Sponge)
        if !Shake256AndCrypto.ConstantTimeEquals(w.HashTmp, 0, parsed.PayloadRootHash, 0, 64) {
            return BpkgProtocol.RpcErrPkgBadArchive
        }

        let sigBase = baseAddr + parsed.SigFileOffset
        if SipAbi.ReadU64(sigBase + 0x00UL) != BpkgProtocol.SignatureMagic {
            return BpkgProtocol.RpcErrPkgBadSignature
        }
        parsed.Tier = SipAbi.ReadU32(sigBase + 0x08UL)
        parsed.SigFlags = SipAbi.ReadU32(sigBase + 0x0CUL)
        parsed.TimestampUnixSec = SipAbi.ReadU64(sigBase + 0x10UL)
        parsed.CertExpiresUnixSec = SipAbi.ReadU64(sigBase + 0x18UL)

        let manEnt = baseAddr + dirOff + (uint64(parsed.ManifestEntryIdx) * BpkgProtocol.DirEntryBytes)
        let manOff = SipAbi.ReadU64(manEnt + 0x00UL)
        let manLen = SipAbi.ReadU64(manEnt + 0x08UL)
        if manLen < 16UL || manLen > 4096UL {
            return BpkgProtocol.RpcErrPkgInvalidManifest
        }
        var m int32 = 0
        while m < int32(manLen) {
            w.ManifestBuf[m] = SipAbi.ReadU8(baseAddr + manOff + uint64(m))
            m = m + 1
        }
        let parseSt = ParseManifestJson(w, w.ManifestBuf, int32(manLen), parsed)
        if parseSt != SipServiceProtocol.RpcOk {
            return parseSt
        }

        if parsed.Kind == BpkgProtocol.KindBundle {
            var ci int32 = 0
            while ci < parsed.ComponentCount {
                let xLen = parsed.CompEntryX64Lens[ci]
                let aLen = parsed.CompEntryArm64Lens[ci]
                if xLen == 0 && aLen == 0 {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                let baseOff = ci * 64
                if xLen > 0 {
                    var k int32 = 0
                    while k < xLen {
                        w.PathA[k] = parsed.CompEntryX64[baseOff + k]
                        k = k + 1
                    }
                    if FindEntryByPath(baseAddr, fileCount, w.PathA, xLen) < 0 {
                        return BpkgProtocol.RpcErrPkgInvalidManifest
                    }
                }
                if aLen > 0 {
                    var k int32 = 0
                    while k < aLen {
                        w.PathA[k] = parsed.CompEntryArm64[baseOff + k]
                        k = k + 1
                    }
                    if FindEntryByPath(baseAddr, fileCount, w.PathA, aLen) < 0 {
                        return BpkgProtocol.RpcErrPkgInvalidManifest
                    }
                }
                ci = ci + 1
            }
        } else {
            if parsed.EntryX64Len > 0 && FindEntryByPath(baseAddr, fileCount, parsed.EntryX64, parsed.EntryX64Len) < 0 {
                return BpkgProtocol.RpcErrPkgInvalidManifest
            }
            if parsed.EntryArm64Len > 0 &&
                FindEntryByPath(baseAddr, fileCount, parsed.EntryArm64, parsed.EntryArm64Len) < 0 {
                return BpkgProtocol.RpcErrPkgInvalidManifest
            }
            if parsed.EntryX64Len == 0 && parsed.EntryArm64Len == 0 {
                return BpkgProtocol.RpcErrPkgInvalidManifest
            }
        }

        return SipServiceProtocol.RpcOk
    }

    /// Verifies BOTH cofactored Ed448 and ML-DSA-87 (`BSLTSIG1`) signatures plus namespace, Tier-1 root delegation/rollback, Tier-2 publisher pinning/rotation, or Tier-3 local-dev key match.
    /// @param baseAddr Mapped readable virtual base address of the validated `.bpkg` archive.
    /// @param parsed Validated <see cref="BpkgParsedManifest"/> populated by <see cref="ValidateArchiveAndManifest"/>.
    /// @param minTier1Stamp Stored minimum Tier-1 anti-rollback timestamp from `/system/keys/tier1-<id>.stamp` (or OTA/catalog stamp).
    /// @param hasPinnedPub True when a 2,649-byte pinned publisher key exists in `/system/keys/pub-<publisher>.key`.
    /// @param pinnedPub2649 Pinned 2,649-byte publisher hybrid public key (when <paramref name="hasPinnedPub"/> is true).
    /// @param hasLocalDevPub True when this machine's 2,649-byte local-dev public key is available.
    /// @param localDevPub2649 Local-dev 2,649-byte hybrid public key (when <paramref name="hasLocalDevPub"/> is true).
    /// @param outRotatedPub Receives true when a valid Tier-2 key rotation certificate authorized updating the pinned publisher key.
    /// @returns RpcOk when both Ed448 and ML-DSA-87 trust chains verified, or an explicit negative `RpcErrPkg*` error code.
    public func VerifyHybridSignature(
        baseAddr uint64,
        parsed BpkgParsedManifest,
        minTier1Stamp uint64,
        hasPinnedPub bool,
        pinnedPub2649[]uint8,
        hasLocalDevPub bool,
        localDevPub2649[]uint8,
        out outRotatedPub bool
    ) int32 {
        Prewarm()
        let w = BpkgWork()
        let st = VerifyHybridSignatureWithWork(
            w,
            baseAddr,
            parsed,
            minTier1Stamp,
            hasPinnedPub,
            pinnedPub2649,
            hasLocalDevPub,
            localDevPub2649,
            out outRotatedPub
        )
        w.Release()
        SipHeap.Release(w)
        return st
    }

    /// Performs hybrid signature verification inside caller-owned working state <paramref name="w"/>.
    /// @param w Per-call staging buffers.
    /// @param baseAddr Mapped readable virtual base address of the validated `.bpkg` archive.
    /// @param parsed Validated <see cref="BpkgParsedManifest"/>.
    /// @param minTier1Stamp Stored minimum Tier-1 anti-rollback timestamp.
    /// @param hasPinnedPub True when a pinned publisher key is supplied.
    /// @param pinnedPub2649 Pinned 2,649-byte publisher hybrid public key.
    /// @param hasLocalDevPub True when a local-dev key is supplied.
    /// @param localDevPub2649 Local-dev 2,649-byte hybrid public key.
    /// @param outRotatedPub Receives true when a Tier-2 key rotation occurred.
    /// @returns RpcOk or an explicit negative `RpcErrPkg*` error code.
    private func VerifyHybridSignatureWithWork(
        w BpkgWork,
        baseAddr uint64,
        parsed BpkgParsedManifest,
        minTier1Stamp uint64,
        hasPinnedPub bool,
        pinnedPub2649[]uint8,
        hasLocalDevPub bool,
        localDevPub2649[]uint8,
        out outRotatedPub bool
    ) int32 {
        outRotatedPub = false
        let sigBase = baseAddr + parsed.SigFileOffset
        BpkgProtocol.WriteTier1RootAnchor(w.RootAnchor)

        ReadHybridPubFromSig(sigBase, BpkgProtocol.SigOffSignerEdPub, BpkgProtocol.SigOffSignerMlDsaPub, w.SignerPub)
        ReadMemBytes(sigBase + BpkgProtocol.SigOffPkgEdSig, w.EdSig, 0, BpkgProtocol.Ed448SigBytes)
        ReadMemBytes(sigBase + BpkgProtocol.SigOffPkgMlDsaSig, w.MlSig, 0, MlDsa87.SignatureBytes)

        Shake256AndCrypto.Shake256Once(w.SignerPub, 0, BpkgProtocol.HybridPubKeyBytes, w.HashTmp, 0, 32)
        parsed.SignerFingerprint64 = BpkgProtocol.ReadU64Le(w.HashTmp, 0)

        let isBasaltNs = SliceEqualsLiteral(parsed.Publisher, 0, parsed.PublisherLen, "basalt")
        let isLocalNs = SliceEqualsLiteral(parsed.Publisher, 0, parsed.PublisherLen, "local")
        if isBasaltNs && parsed.Tier != BpkgProtocol.TierOfficialRelease {
            return BpkgProtocol.RpcErrPkgNamespaceReserved
        }
        if isLocalNs && parsed.Tier != BpkgProtocol.TierLocalDev {
            return BpkgProtocol.RpcErrPkgNamespaceReserved
        }
        if !isBasaltNs && !isLocalNs && parsed.Tier != BpkgProtocol.TierPublisher {
            return BpkgProtocol.RpcErrPkgNamespaceReserved
        }

        let pkgMsgLen = BuildPackageSignMessage(parsed.Tier, parsed.TimestampUnixSec, parsed.PayloadRootHash, w.SigMsg)
        if !Ed448.Verify(w.SignerPub, 0, w.SigMsg, 0, pkgMsgLen, w.EdSig, 0) {
            return BpkgProtocol.RpcErrPkgBadSignature
        }
        if !MlDsa87.Verify(w.SignerPub, BpkgProtocol.Ed448KeyBytes, w.SigMsg, 0, pkgMsgLen, w.MlSig, 0) {
            return BpkgProtocol.RpcErrPkgBadSignature
        }

        if parsed.Tier == BpkgProtocol.TierOfficialRelease {
            if parsed.TimestampUnixSec == 0UL ||
                parsed.CertExpiresUnixSec < parsed.TimestampUnixSec ||
                parsed.TimestampUnixSec < minTier1Stamp {
                return BpkgProtocol.RpcErrPkgRollback
            }
            ReadHybridPubFromSig(sigBase, BpkgProtocol.SigOffCertEdPub, BpkgProtocol.SigOffCertMlDsaPub, w.CertPub)
            Shake256AndCrypto.Shake256Once(w.CertPub, 0, BpkgProtocol.HybridPubKeyBytes, w.HashTmp2, 0, 64)
            if !Shake256AndCrypto.ConstantTimeEquals(w.HashTmp2, 0, w.RootAnchor, 0, 64) {
                return BpkgProtocol.RpcErrPkgBadSignature
            }
            ReadMemBytes(sigBase + BpkgProtocol.SigOffCertEdSig, w.EdSig, 0, BpkgProtocol.Ed448SigBytes)
            ReadMemBytes(sigBase + BpkgProtocol.SigOffCertMlDsaSig, w.MlSig, 0, MlDsa87.SignatureBytes)
            let certMsgLen = BuildTier1CertMessage(parsed.CertExpiresUnixSec, w.SignerPub, w.SigMsg)
            if !Ed448.Verify(w.CertPub, 0, w.SigMsg, 0, certMsgLen, w.EdSig, 0) {
                return BpkgProtocol.RpcErrPkgBadSignature
            }
            if !MlDsa87.Verify(w.CertPub, BpkgProtocol.Ed448KeyBytes, w.SigMsg, 0, certMsgLen, w.MlSig, 0) {
                return BpkgProtocol.RpcErrPkgBadSignature
            }
            return SipServiceProtocol.RpcOk
        }

        if parsed.Tier == BpkgProtocol.TierLocalDev {
            if !hasLocalDevPub || !Shake256AndCrypto.ConstantTimeEquals(
                w.SignerPub,
                0,
                localDevPub2649,
                0,
                BpkgProtocol.HybridPubKeyBytes
            ) {
                return BpkgProtocol.RpcErrPkgBadSignature
            }
            return SipServiceProtocol.RpcOk
        }

        if hasPinnedPub {
            if Shake256AndCrypto.ConstantTimeEquals(w.SignerPub, 0, pinnedPub2649, 0, BpkgProtocol.HybridPubKeyBytes) {
                return SipServiceProtocol.RpcOk
            }
            if (parsed.SigFlags & BpkgProtocol.SigFlagHasRotationCert) == 0U {
                return BpkgProtocol.RpcErrPkgPublisherPinMismatch
            }
            ReadHybridPubFromSig(sigBase, BpkgProtocol.SigOffCertEdPub, BpkgProtocol.SigOffCertMlDsaPub, w.CertPub)
            if !Shake256AndCrypto.ConstantTimeEquals(w.CertPub, 0, pinnedPub2649, 0, BpkgProtocol.HybridPubKeyBytes) {
                return BpkgProtocol.RpcErrPkgPublisherPinMismatch
            }
            ReadMemBytes(sigBase + BpkgProtocol.SigOffCertEdSig, w.EdSig, 0, BpkgProtocol.Ed448SigBytes)
            ReadMemBytes(sigBase + BpkgProtocol.SigOffCertMlDsaSig, w.MlSig, 0, MlDsa87.SignatureBytes)
            let rotMsgLen = BuildTier2RotateMessage(parsed.Publisher, parsed.PublisherLen, w.SignerPub, w.SigMsg)
            if !Ed448.Verify(w.CertPub, 0, w.SigMsg, 0, rotMsgLen, w.EdSig, 0) {
                return BpkgProtocol.RpcErrPkgPublisherPinMismatch
            }
            if !MlDsa87.Verify(w.CertPub, BpkgProtocol.Ed448KeyBytes, w.SigMsg, 0, rotMsgLen, w.MlSig, 0) {
                return BpkgProtocol.RpcErrPkgPublisherPinMismatch
            }
            outRotatedPub = true
        }
        return SipServiceProtocol.RpcOk
    }

    /// Copies the 2,649-byte signer hybrid public key (`Ed448[57] || MlDsa87[2592]`) from a validated `.bpkg` archive into <paramref name="dst2649"/>.
    /// @param baseAddr Mapped readable virtual base address of the `.bpkg` archive.
    /// @param sigFileOffset Byte offset of `signature.sig` inside the archive.
    /// @param dst2649 Destination 2,649-byte buffer.
    public func CopySignerHybridPub(baseAddr uint64, sigFileOffset uint64, dst2649[]uint8) void {
        ReadHybridPubFromSig(
            baseAddr + sigFileOffset,
            BpkgProtocol.SigOffSignerEdPub,
            BpkgProtocol.SigOffSignerMlDsaPub,
            dst2649
        )
    }

    /// Packs and signs a local developer PE32+ executable into a deterministic Tier-3 `.bpkg` archive in <paramref name="outBaseAddr"/>.
    /// @param exeBaseAddr Mapped readable virtual address of the input PE32+ executable.
    /// @param exeBytes Exact byte length of the input PE32+ executable.
    /// @param hostMachine PE32+ machine code (`0x8664` for x64, `0xAA64` for ARM64).
    /// @param pkgId Normalized `local.<name>` ASCII buffer.
    /// @param pkgIdLen Byte length of <paramref name="pkgId"/>.
    /// @param kind Package kind (`KindService` or `KindApp`).
    /// @param serviceTag Optional 8-byte ASCII service tag when <paramref name="kind"/> == `KindService`.
    /// @param capsMask Requested static capability bitmask.
    /// @param edSeed57 57-byte local-dev Ed448 private seed.
    /// @param mlSeed32 32-byte local-dev ML-DSA-87 private seed.
    /// @param localPub2649 Precomputed 2,649-byte local-dev hybrid public key.
    /// @param timestampSec Build UNIX timestamp recorded in `signature.sig`.
    /// @param outBaseAddr Mapped writable destination buffer for the output `.bpkg` archive (at least 4 MB).
    /// @param outMaxBytes Maximum writable bytes at <paramref name="outBaseAddr"/>.
    /// @param outTotalBytes Receives the exact byte length of the generated `.bpkg` archive.
    /// @returns RpcOk on success, or an explicit negative `RpcErrPkg*` error code.
    public func BuildLocalDevArchive(
        exeBaseAddr uint64,
        exeBytes uint64,
        hostMachine uint16,
        pkgId[]uint8,
        pkgIdLen int32,
        kind uint32,
        serviceTag uint64,
        capsMask uint32,
        edSeed57[]uint8,
        mlSeed32[]uint8,
        localPub2649[]uint8,
        timestampSec uint64,
        outBaseAddr uint64,
        outMaxBytes uint64,
        out outTotalBytes uint64
    ) int32 {
        Prewarm()
        let w = BpkgWork()
        let st = BuildLocalDevArchiveWithWork(
            w,
            exeBaseAddr,
            exeBytes,
            hostMachine,
            pkgId,
            pkgIdLen,
            kind,
            serviceTag,
            capsMask,
            edSeed57,
            mlSeed32,
            localPub2649,
            timestampSec,
            outBaseAddr,
            outMaxBytes,
            out outTotalBytes
        )
        w.Release()
        SipHeap.Release(w)
        return st
    }

    /// Packs and signs a local developer PE32+ executable using caller-owned working state <paramref name="w"/>.
    /// @param w Per-call staging buffers.
    /// @param exeBaseAddr Mapped readable virtual address of the input PE32+ executable.
    /// @param exeBytes Exact byte length of the input PE32+ executable.
    /// @param hostMachine PE32+ machine code (`0x8664` for x64, `0xAA64` for ARM64).
    /// @param pkgId Normalized `local.<name>` ASCII buffer.
    /// @param pkgIdLen Byte length of <paramref name="pkgId"/>.
    /// @param kind Package kind (`KindService` or `KindApp`).
    /// @param serviceTag Optional 8-byte ASCII service tag.
    /// @param capsMask Requested static capability bitmask.
    /// @param edSeed57 57-byte local-dev Ed448 private seed.
    /// @param mlSeed32 32-byte local-dev ML-DSA-87 private seed.
    /// @param localPub2649 Precomputed 2,649-byte local-dev hybrid public key.
    /// @param timestampSec Build UNIX timestamp.
    /// @param outBaseAddr Mapped writable destination buffer.
    /// @param outMaxBytes Maximum writable bytes.
    /// @param outTotalBytes Receives generated archive byte length.
    /// @returns RpcOk or an explicit negative `RpcErrPkg*` error code.
    private func BuildLocalDevArchiveWithWork(
        w BpkgWork,
        exeBaseAddr uint64,
        exeBytes uint64,
        hostMachine uint16,
        pkgId[]uint8,
        pkgIdLen int32,
        kind uint32,
        serviceTag uint64,
        capsMask uint32,
        edSeed57[]uint8,
        mlSeed32[]uint8,
        localPub2649[]uint8,
        timestampSec uint64,
        outBaseAddr uint64,
        outMaxBytes uint64,
        out outTotalBytes uint64
    ) int32 {
        outTotalBytes = 0UL
        if exeBytes < 128UL || pkgIdLen < 7 || pkgIdLen > 47 {
            return BpkgProtocol.RpcErrPkgInvalidManifest
        }
        if exeBytes > BpkgProtocol.MaxArchiveBytes {
            return BpkgProtocol.RpcErrPkgBadArchive
        }
        if !SliceStartsWithLiteral(pkgId, pkgIdLen, "local.") {
            return BpkgProtocol.RpcErrPkgNamespaceReserved
        }
        if kind == BpkgProtocol.KindService && (serviceTag == 0UL || BpkgProtocol.IsReservedServiceTag(serviceTag)) {
            return BpkgProtocol.RpcErrPkgInvalidManifest
        }

        let isArm64 = hostMachine == 0xAA64U
        let entryPathLit = if isArm64 {
            "bin/arm64/LOCAL.EXE"
        } else {
            "bin/x64/LOCAL.EXE"
        }

        var manLen int32 = 0
        AppendJsonLiteral(w.ManifestBuf, ref manLen, "{\"id\":\"")
        AppendJsonSlice(w.ManifestBuf, ref manLen, pkgId, 0, pkgIdLen)
        AppendJsonLiteral(w.ManifestBuf, ref manLen, "\",\"version\":\"1.0.0\",\"kind\":\"")
        if kind == BpkgProtocol.KindService {
            AppendJsonLiteral(w.ManifestBuf, ref manLen, "service")
        } else {
            AppendJsonLiteral(w.ManifestBuf, ref manLen, "app")
        }
        AppendJsonLiteral(w.ManifestBuf, ref manLen, "\"")
        if kind == BpkgProtocol.KindService {
            AppendJsonLiteral(w.ManifestBuf, ref manLen, ",\"service_tag\":\"")
            AppendTag8(w.ManifestBuf, ref manLen, serviceTag)
            AppendJsonLiteral(w.ManifestBuf, ref manLen, "\",\"auto_start\":true")
        } else {
            AppendJsonLiteral(w.ManifestBuf, ref manLen, ",\"auto_start\":false")
        }
        if isArm64 {
            AppendJsonLiteral(w.ManifestBuf, ref manLen, ",\"entry_arm64\":\"")
        } else {
            AppendJsonLiteral(w.ManifestBuf, ref manLen, ",\"entry_x64\":\"")
        }
        AppendJsonLiteral(w.ManifestBuf, ref manLen, entryPathLit)
        AppendJsonLiteral(w.ManifestBuf, ref manLen, "\",\"capabilities\":[")
        AppendCapsJsonArray(w.ManifestBuf, ref manLen, capsMask)
        AppendJsonLiteral(w.ManifestBuf, ref manLen, "]}")

        let dirOff = BpkgProtocol.HeaderBytes
        let dataStart = dirOff + (3UL * BpkgProtocol.DirEntryBytes)
        let exeOff = dataStart
        if exeBytes > (BpkgProtocol.MaxArchiveBytes - exeOff) {
            return BpkgProtocol.RpcErrPkgBadArchive
        }
        let manOff = (exeOff + exeBytes + 15UL) & 0xFFFFFFFFFFFFFFF0UL
        if manOff > BpkgProtocol.MaxArchiveBytes || uint64(manLen) > (BpkgProtocol.MaxArchiveBytes - manOff) {
            return BpkgProtocol.RpcErrPkgBadArchive
        }
        let sigOff = (manOff + uint64(manLen) + 15UL) & 0xFFFFFFFFFFFFFFF0UL
        if sigOff > BpkgProtocol.MaxArchiveBytes ||
            BpkgProtocol.SignatureFileBytes > (BpkgProtocol.MaxArchiveBytes - sigOff) {
            return BpkgProtocol.RpcErrPkgBadArchive
        }
        let total = sigOff + BpkgProtocol.SignatureFileBytes
        if total > outMaxBytes || total > BpkgProtocol.MaxArchiveBytes {
            return BpkgProtocol.RpcErrPkgBadArchive
        }

        SipAbi.MemZero(outBaseAddr, total)
        SipAbi.MemCopy(outBaseAddr + exeOff, exeBaseAddr, exeBytes)
        var i int32 = 0
        while i < manLen {
            SipAbi.WriteU8(outBaseAddr + manOff + uint64(i), w.ManifestBuf[i])
            i = i + 1
        }

        Shake256AndCrypto.Shake256MappedOnce(outBaseAddr + exeOff, exeBytes, w.HashTmp, 0, 32)
        WriteDirEntry(
            outBaseAddr + dirOff + (0UL * BpkgProtocol.DirEntryBytes),
            exeOff,
            exeBytes,
            w.HashTmp,
            entryPathLit,
            BpkgProtocol.EntryFlagExecutable
        )

        Shake256AndCrypto.Shake256Once(w.ManifestBuf, 0, manLen, w.HashTmp2, 0, 32)
        WriteDirEntry(
            outBaseAddr + dirOff + (1UL * BpkgProtocol.DirEntryBytes),
            manOff,
            uint64(manLen),
            w.HashTmp2,
            "manifest.json",
            0U
        )

        Shake256AndCrypto.InitState(w.Sponge, Shake256AndCrypto.Shake256Rate)
        HashDirEntryForRoot(w, outBaseAddr + dirOff + (0UL * BpkgProtocol.DirEntryBytes))
        HashDirEntryForRoot(w, outBaseAddr + dirOff + (1UL * BpkgProtocol.DirEntryBytes))
        Shake256AndCrypto.FinalizeState(w.Sponge)
        Shake256AndCrypto.SqueezeState(w.Sponge, w.HashTmp2, 0, 64)
        Shake256AndCrypto.ZeroState(w.Sponge)

        let msgLen = BuildPackageSignMessage(BpkgProtocol.TierLocalDev, timestampSec, w.HashTmp2, w.SigMsg)
        if !Ed448.SignWithSeed(edSeed57, 0, w.SigMsg, 0, msgLen, w.EdSig, 0) {
            return BpkgProtocol.RpcErrPkgBadSignature
        }
        if !MlDsa87.SignFromSeed(mlSeed32, 0, w.SigMsg, 0, msgLen, w.MlSig, 0) {
            return BpkgProtocol.RpcErrPkgBadSignature
        }

        let sAddr = outBaseAddr + sigOff
        SipAbi.WriteU64(sAddr + 0x00UL, BpkgProtocol.SignatureMagic)
        SipAbi.WriteU32(sAddr + 0x08UL, BpkgProtocol.TierLocalDev)
        SipAbi.WriteU32(sAddr + 0x0CUL, 0U)
        SipAbi.WriteU64(sAddr + 0x10UL, timestampSec)
        SipAbi.WriteU64(sAddr + 0x18UL, 0UL)
        WriteMemBytes(sAddr + BpkgProtocol.SigOffSignerEdPub, localPub2649, 0, BpkgProtocol.Ed448KeyBytes)
        WriteMemBytes(
            sAddr + BpkgProtocol.SigOffSignerMlDsaPub,
            localPub2649,
            BpkgProtocol.Ed448KeyBytes,
            MlDsa87.PublicKeyBytes
        )
        WriteMemBytes(sAddr + BpkgProtocol.SigOffPkgEdSig, w.EdSig, 0, BpkgProtocol.Ed448SigBytes)
        WriteMemBytes(sAddr + BpkgProtocol.SigOffPkgMlDsaSig, w.MlSig, 0, MlDsa87.SignatureBytes)

        Shake256AndCrypto.Shake256MappedOnce(sAddr, BpkgProtocol.SignatureFileBytes, w.HashTmp, 0, 32)
        WriteDirEntry(
            outBaseAddr + dirOff + (2UL * BpkgProtocol.DirEntryBytes),
            sigOff,
            BpkgProtocol.SignatureFileBytes,
            w.HashTmp,
            "signature.sig",
            BpkgProtocol.EntryFlagSignature
        )

        SipAbi.WriteU64(outBaseAddr + 0x00UL, BpkgProtocol.ArchiveMagic)
        SipAbi.WriteU32(outBaseAddr + 0x08UL, BpkgProtocol.ArchiveVersion)
        SipAbi.WriteU32(outBaseAddr + 0x0CUL, 3U)
        SipAbi.WriteU64(outBaseAddr + 0x10UL, total)
        SipAbi.WriteU64(outBaseAddr + 0x18UL, dirOff)
        WriteMemBytes(outBaseAddr + 0x20UL, w.HashTmp2, 0, 64)
        outTotalBytes = total
        return SipServiceProtocol.RpcOk
    }

    /// Finds a directory entry index matching <paramref name="path"/> inside a validated `.bpkg` archive, or returns -1.
    /// @param baseAddr Mapped readable virtual base address of the `.bpkg` archive.
    /// @param fileCount Number of entries in the archive directory.
    /// @param path Relative path bytes to search for.
    /// @param pathLen Byte length of <paramref name="path"/>.
    /// @returns Matching directory entry index, or -1 if absent.
    public func FindEntryByPath(baseAddr uint64, fileCount uint32, path[]uint8, pathLen int32) int32 {
        var i int32 = 0
        while i < int32(fileCount) {
            let ent = baseAddr + BpkgProtocol.HeaderBytes + (uint64(i) * BpkgProtocol.DirEntryBytes)
            let pLen = int32(SipAbi.ReadU16(ent + 0x30UL))
            if pLen == pathLen {
                var ok = true
                var j int32 = 0
                while j < pathLen {
                    if SipAbi.ReadU8(ent + 0x40UL + uint64(j)) != path[j] {
                        ok = false
                        break
                    }
                    j = j + 1
                }
                if ok {
                    return i
                }
            }
            i = i + 1
        }
        return -1
    }

    /// Formats a capability bitmask as a comma-separated ASCII list into <paramref name="dst"/>.
    /// @param capsMask Static capability bitmask (`BpkgProtocol.Cap*`).
    /// @param dst Destination ASCII byte buffer.
    /// @param len Current length updated in place.
    /// @param maxLen Maximum capacity of <paramref name="dst"/>.
    public func FormatCapabilitiesCsv(capsMask uint32, dst[]uint8, ref len int32, maxLen int32) void {
        var first = true
        if (capsMask & BpkgProtocol.CapStorageApp) != 0U {
            AppendCsvItem(dst, ref len, maxLen, ref first, "storage.app")
        }
        if (capsMask & BpkgProtocol.CapNetClient) != 0U {
            AppendCsvItem(dst, ref len, maxLen, ref first, "net.client")
        }
        if (capsMask & BpkgProtocol.CapUiWindow) != 0U {
            AppendCsvItem(dst, ref len, maxLen, ref first, "ui.window")
        }
        if (capsMask & BpkgProtocol.CapUsbHid) != 0U {
            AppendCsvItem(dst, ref len, maxLen, ref first, "usb.hid")
        }
        if (capsMask & BpkgProtocol.CapUsbBlock) != 0U {
            AppendCsvItem(dst, ref len, maxLen, ref first, "usb.block")
        }
        if (capsMask & BpkgProtocol.CapFsDriver) != 0U {
            AppendCsvItem(dst, ref len, maxLen, ref first, "fs.driver")
        }
        if (capsMask & BpkgProtocol.CapCodegenWx) != 0U {
            AppendCsvItem(dst, ref len, maxLen, ref first, "codegen.wx")
        }
        if (capsMask & BpkgProtocol.CapPciDisplay) != 0U {
            AppendCsvItem(dst, ref len, maxLen, ref first, "pci.display")
        }
        if (capsMask & BpkgProtocol.CapPciNetwork) != 0U {
            AppendCsvItem(dst, ref len, maxLen, ref first, "pci.network")
        }
        if (capsMask & BpkgProtocol.CapPciComms) != 0U {
            AppendCsvItem(dst, ref len, maxLen, ref first, "pci.comms")
        }
        if (capsMask & BpkgProtocol.CapSysShell) != 0U {
            AppendCsvItem(dst, ref len, maxLen, ref first, "sys.shell")
        }
        if first {
            AppendLiteralBounded(dst, ref len, maxLen, "none")
        }
    }

    /// Parses a capability name token into its `BpkgProtocol.Cap*` bitmask flag, or 0 when unrecognized.
    /// @param buf Source ASCII buffer.
    /// @param off Starting offset of capability name.
    /// @param len Byte length of capability name.
    /// @returns Single capability bit flag, or 0 when unknown.
    public func ParseCapabilityFlag(buf[]uint8, off int32, len int32) uint32 {
        if SliceEqualsLiteral(buf, off, len, "storage.app") {
            return BpkgProtocol.CapStorageApp
        }
        if SliceEqualsLiteral(buf, off, len, "net.client") {
            return BpkgProtocol.CapNetClient
        }
        if SliceEqualsLiteral(buf, off, len, "ui.window") {
            return BpkgProtocol.CapUiWindow
        }
        if SliceEqualsLiteral(buf, off, len, "usb.hid") {
            return BpkgProtocol.CapUsbHid
        }
        if SliceEqualsLiteral(buf, off, len, "usb.block") {
            return BpkgProtocol.CapUsbBlock
        }
        if SliceEqualsLiteral(buf, off, len, "fs.driver") {
            return BpkgProtocol.CapFsDriver
        }
        if SliceEqualsLiteral(buf, off, len, "codegen.wx") {
            return BpkgProtocol.CapCodegenWx
        }
        if SliceEqualsLiteral(buf, off, len, "pci.display") {
            return BpkgProtocol.CapPciDisplay
        }
        if SliceEqualsLiteral(buf, off, len, "pci.network") {
            return BpkgProtocol.CapPciNetwork
        }
        if SliceEqualsLiteral(buf, off, len, "pci.comms") {
            return BpkgProtocol.CapPciComms
        }
        if SliceEqualsLiteral(buf, off, len, "sys.shell") {
            return BpkgProtocol.CapSysShell
        }
        return 0U
    }

    /// Parses a MIME media-type string into its `FileFormatInspector` format code, or 0 when unrecognized.
    /// @param buf Source ASCII buffer.
    /// @param off Starting offset of media type.
    /// @param len Byte length of media type.
    /// @returns Format code (1=text/plain, 9=image/png, 10=image/jpeg, 11=image/qoi, 12=application/pdf), or 0.
    public func ParseMediaTypeCode(buf[]uint8, off int32, len int32) uint32 {
        if SliceEqualsLiteral(buf, off, len, "text/plain") {
            return 1U
        }
        if SliceEqualsLiteral(buf, off, len, "image/png") {
            return 9U
        }
        if SliceEqualsLiteral(buf, off, len, "image/jpeg") {
            return 10U
        }
        if SliceEqualsLiteral(buf, off, len, "image/qoi") {
            return 11U
        }
        if SliceEqualsLiteral(buf, off, len, "application/pdf") {
            return 12U
        }
        return 0U
    }

    /// Parses a standalone UTF-8 `manifest.json` buffer (such as an installed `/pkgs/<id>/manifest.json`) into <paramref name="parsed"/>.
    /// @param json Raw UTF-8 JSON bytes.
    /// @param len Byte length of <paramref name="json"/>.
    /// @param parsed Destination <see cref="BpkgParsedManifest"/> reset and populated on success.
    /// @returns RpcOk when valid, or `RpcErrPkgInvalidManifest`.
    public func ParseManifestBytes(json[]uint8, len int32, parsed BpkgParsedManifest) int32 {
        Prewarm()
        parsed.Reset()
        let w = BpkgWork()
        let st = ParseManifestJson(w, json, len, parsed)
        w.Release()
        SipHeap.Release(w)
        return st
    }

    /// Validates a fixed-schema `manifest.json` buffer and populates <paramref name="parsed"/>.
    /// @param w Per-call staging buffers.
    /// @param json Raw UTF-8 JSON bytes.
    /// @param len Byte length of <paramref name="json"/>.
    /// @param parsed Destination <see cref="BpkgParsedManifest"/>.
    /// @returns RpcOk when the manifest is well-formed and complete, or `RpcErrPkgInvalidManifest`.
    private func ParseManifestJson(w BpkgWork, json[]uint8, len int32, parsed BpkgParsedManifest) int32 {
        var pos int32 = 0
        SkipWs(json, len, ref pos)
        if pos >= len || json[pos] != 123U {
            return BpkgProtocol.RpcErrPkgInvalidManifest
        }
        pos = pos + 1

        var seenId = false
        var seenVer = false
        var seenKind = false
        var seenKeys uint32 = 0U
        while pos < len {
            SkipWs(json, len, ref pos)
            if pos >= len {
                return BpkgProtocol.RpcErrPkgInvalidManifest
            }
            if json[pos] == 125U {
                pos = pos + 1
                break
            }
            var keyLen int32 = 0
            if !ReadJsonString(json, len, ref pos, w.TokBuf, 64, out keyLen) {
                return BpkgProtocol.RpcErrPkgInvalidManifest
            }
            SkipWs(json, len, ref pos)
            if pos >= len || json[pos] != 58U {
                return BpkgProtocol.RpcErrPkgInvalidManifest
            }
            pos = pos + 1
            SkipWs(json, len, ref pos)

            if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "id") {
                if (seenKeys & 0x001U) != 0U {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                seenKeys = seenKeys | 0x001U
                var vLen int32 = 0
                if !ReadJsonString(json, len, ref pos, parsed.Id, 48, out vLen) ||
                    !ValidateAndSplitPackageId(parsed.Id, vLen, parsed.Publisher, out parsed.PublisherLen) {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                parsed.IdLen = vLen
                seenId = true
            } else if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "version") {
                if (seenKeys & 0x002U) != 0U {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                seenKeys = seenKeys | 0x002U
                var vLen int32 = 0
                if !ReadJsonString(json, len, ref pos, parsed.Version, 24, out vLen) || vLen < 1 || vLen > 23 {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                parsed.VersionLen = vLen
                seenVer = true
            } else if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "kind") {
                if (seenKeys & 0x004U) != 0U {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                seenKeys = seenKeys | 0x004U
                var vLen int32 = 0
                if !ReadJsonString(json, len, ref pos, w.PathA, 64, out vLen) {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                if SliceEqualsLiteral(w.PathA, 0, vLen, "service") {
                    parsed.Kind = BpkgProtocol.KindService
                } else if SliceEqualsLiteral(w.PathA, 0, vLen, "app") {
                    parsed.Kind = BpkgProtocol.KindApp
                } else if SliceEqualsLiteral(w.PathA, 0, vLen, "fs") {
                    parsed.Kind = BpkgProtocol.KindFsDriver
                } else if SliceEqualsLiteral(w.PathA, 0, vLen, "bundle") {
                    parsed.Kind = BpkgProtocol.KindBundle
                } else {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                seenKind = true
            } else if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "service_tag") {
                if (seenKeys & 0x008U) != 0U {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                seenKeys = seenKeys | 0x008U
                var vLen int32 = 0
                if !ReadJsonString(json, len, ref pos, w.PathA, 64, out vLen) || vLen > 8 {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                parsed.ServiceTag = PackTag8(w.PathA, vLen)
            } else if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "entry_x64") {
                if (seenKeys & 0x010U) != 0U {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                seenKeys = seenKeys | 0x010U
                var vLen int32 = 0
                if !ReadJsonString(json, len, ref pos, parsed.EntryX64, 64, out vLen) {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                parsed.EntryX64Len = vLen
            } else if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "entry_arm64") {
                if (seenKeys & 0x020U) != 0U {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                seenKeys = seenKeys | 0x020U
                var vLen int32 = 0
                if !ReadJsonString(json, len, ref pos, parsed.EntryArm64, 64, out vLen) {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                parsed.EntryArm64Len = vLen
            } else if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "auto_start") {
                if (seenKeys & 0x040U) != 0U {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                seenKeys = seenKeys | 0x040U
                var bVal bool = false
                if !ReadJsonBool(json, len, ref pos, out bVal) {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                parsed.AutoStart = if bVal {
                    1U
                } else {
                    0U
                }
            } else if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "capabilities") {
                if (seenKeys & 0x080U) != 0U {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                seenKeys = seenKeys | 0x080U
                if !ReadCapabilitiesArray(w, json, len, ref pos, out parsed.Capabilities) {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
            } else if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "media_types") {
                if (seenKeys & 0x100U) != 0U {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                seenKeys = seenKeys | 0x100U
                if !ReadMediaTypesArray(w, json, len, ref pos, parsed.MediaFormats, out parsed.MediaFormatCount) {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
            } else if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "requires") {
                if (seenKeys & 0x200U) != 0U {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                seenKeys = seenKeys | 0x200U
                if !ReadRequiresArray(w, json, len, ref pos, parsed) {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
            } else if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "components") {
                if (seenKeys & 0x400U) != 0U {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                seenKeys = seenKeys | 0x400U
                if !ReadComponentsArray(w, json, len, ref pos, parsed) {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
            } else {
                if !SkipJsonScalar(json, len, ref pos) {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
            }

            SkipWs(json, len, ref pos)
            if pos < len && json[pos] == 44U {
                pos = pos + 1
            } else if pos < len && json[pos] == 125U {
                pos = pos + 1
                break
            } else {
                return BpkgProtocol.RpcErrPkgInvalidManifest
            }
        }

        SkipWs(json, len, ref pos)
        if pos != len || !seenId || !seenVer || !seenKind {
            return BpkgProtocol.RpcErrPkgInvalidManifest
        }
        var ri int32 = 0
        while ri < parsed.RequiresCount {
            let rLen = parsed.RequiresLens[ri]
            let rOff = ri * 48
            if rLen == parsed.IdLen && SlicesEqual(parsed.RequiresIds, rOff, parsed.Id, 0, rLen) {
                return BpkgProtocol.RpcErrPkgInvalidManifest
            }
            var rj int32 = ri + 1
            while rj < parsed.RequiresCount {
                if rLen == parsed.RequiresLens[rj] &&
                    SlicesEqual(parsed.RequiresIds, rOff, parsed.RequiresIds, rj * 48, rLen) {
                    return BpkgProtocol.RpcErrPkgInvalidManifest
                }
                rj = rj + 1
            }
            ri = ri + 1
        }
        let isBasaltPub = SliceEqualsLiteral(parsed.Publisher, 0, parsed.PublisherLen, "basalt")
        if parsed.Kind == BpkgProtocol.KindService {
            if parsed.ServiceTag == 0UL || BpkgProtocol.IsBaseReservedServiceTag(parsed.ServiceTag) {
                return BpkgProtocol.RpcErrPkgInvalidManifest
            }
            if !isBasaltPub && BpkgProtocol.IsReservedServiceTag(parsed.ServiceTag) {
                return BpkgProtocol.RpcErrPkgInvalidManifest
            }
        } else if parsed.Kind == BpkgProtocol.KindBundle {
            if parsed.ComponentCount < 1 || parsed.ComponentCount > BpkgProtocol.MaxBundleComponents {
                return BpkgProtocol.RpcErrPkgInvalidManifest
            }
            var c int32 = 0
            while c < parsed.ComponentCount {
                if parsed.CompKinds[c] == BpkgProtocol.KindService {
                    let cTag = parsed.CompServiceTags[c]
                    if cTag == 0UL || BpkgProtocol.IsBaseReservedServiceTag(cTag) {
                        return BpkgProtocol.RpcErrPkgInvalidManifest
                    }
                    if !isBasaltPub && BpkgProtocol.IsReservedServiceTag(cTag) {
                        return BpkgProtocol.RpcErrPkgInvalidManifest
                    }
                    var cPrev int32 = 0
                    while cPrev < c {
                        if parsed.CompKinds[cPrev] == BpkgProtocol.KindService &&
                            parsed.CompServiceTags[cPrev] == cTag {
                            return BpkgProtocol.RpcErrPkgInvalidManifest
                        }
                        cPrev = cPrev + 1
                    }
                }
                parsed.Capabilities = parsed.Capabilities | parsed.CompCaps[c]
                if parsed.CompAutoStarts[c] != 0U {
                    parsed.AutoStart = 1U
                }
                c = c + 1
            }
            if parsed.ServiceTag == 0UL {
                parsed.ServiceTag = parsed.CompServiceTags[0]
            }
            if parsed.EntryX64Len == 0 && parsed.CompEntryX64Lens[0] > 0 {
                parsed.EntryX64Len = parsed.CompEntryX64Lens[0]
                var k int32 = 0
                while k < parsed.EntryX64Len {
                    parsed.EntryX64[k] = parsed.CompEntryX64[k]
                    k = k + 1
                }
            }
            if parsed.EntryArm64Len == 0 && parsed.CompEntryArm64Lens[0] > 0 {
                parsed.EntryArm64Len = parsed.CompEntryArm64Lens[0]
                var k int32 = 0
                while k < parsed.EntryArm64Len {
                    parsed.EntryArm64[k] = parsed.CompEntryArm64[k]
                    k = k + 1
                }
            }
        }
        return SipServiceProtocol.RpcOk
    }

    /// Validates a normalized `<publisher>.<name>` package ID (lowercase `[a-z0-9-]`, single dot) and extracts the publisher prefix.
    /// @param id Package ID byte array.
    /// @param idLen Byte length of <paramref name="id"/>.
    /// @param outPub Destination publisher prefix buffer (32 bytes).
    /// @param outPubLen Receives publisher byte length.
    /// @returns True when the package ID is valid.
    public func ValidateAndSplitPackageId(id[]uint8, idLen int32, outPub[]uint8, out outPubLen int32) bool {
        outPubLen = 0
        if idLen < 3 || idLen > 47 {
            return false
        }
        var dotPos int32 = -1
        var i int32 = 0
        while i < idLen {
            let ch = id[i]
            if ch == 46U {
                if dotPos >= 0 {
                    return false
                }
                dotPos = i
            } else {
                let isLower = ch >= 97U && ch <= 122U
                let isDigit = ch >= 48U && ch <= 57U
                let isDash = ch == 45U
                if !isLower && !isDigit && !isDash {
                    return false
                }
            }
            i = i + 1
        }
        if dotPos <= 0 || dotPos >= (idLen - 1) || dotPos > 31 {
            return false
        }
        if id[0] == 45U || id[dotPos - 1] == 45U || id[dotPos + 1] == 45U || id[idLen - 1] == 45U {
            return false
        }
        i = 0
        while i < dotPos {
            outPub[i] = id[i]
            i = i + 1
        }
        outPubLen = dotPos
        return true
    }

    /// Validates one `.bpkg` directory entry's 64-byte NUL-padded normalized relative UTF-8 path against traversal and malformed syntax.
    /// @param pathAddr Mapped readable virtual address of the 64-byte path slot.
    /// @param pathLen Declared path byte length (1..63).
    /// @returns True when the path is strictly normalized and traversal-free.
    private func ValidateNormalizedEntryPath(pathAddr uint64, pathLen int32) bool {
        if pathLen <= 0 || pathLen > BpkgProtocol.MaxPathBytes {
            return false
        }
        var segStart int32 = 0
        var i int32 = 0
        while i < pathLen {
            let ch = SipAbi.ReadU8(pathAddr + uint64(i))
            if ch < 32U || ch == 92U || ch == 127U {
                return false
            }
            if ch == 47U {
                if i == 0 || i == (pathLen - 1) || i == segStart {
                    return false
                }
                if IsDotSegment(pathAddr, segStart, i - segStart) {
                    return false
                }
                segStart = i + 1
            }
            i = i + 1
        }
        if IsDotSegment(pathAddr, segStart, pathLen - segStart) {
            return false
        }
        var pad = pathLen
        while pad < 64 {
            if SipAbi.ReadU8(pathAddr + uint64(pad)) != 0U {
                return false
            }
            pad = pad + 1
        }
        return true
    }

    /// Returns true when segment `[off..off+len)` equals `.` or `..`.
    /// @param pathAddr Base address of the path slot.
    /// @param off Segment starting offset.
    /// @param len Segment byte length.
    /// @returns True for `.` or `..`.
    private func IsDotSegment(pathAddr uint64, off int32, len int32) bool {
        if len == 1 && SipAbi.ReadU8(pathAddr + uint64(off)) == 46U {
            return true
        }
        if len == 2 && SipAbi.ReadU8(pathAddr + uint64(off)) == 46U && SipAbi.ReadU8(
            pathAddr + uint64(off + 1)
        ) == 46U {
            return true
        }
        return false
    }

    /// Compares two 64-byte NUL-padded `.bpkg` directory entry paths lexicographically by unsigned byte order.
    /// @param aAddr Mapped address of first 64-byte path.
    /// @param bAddr Mapped address of second 64-byte path.
    /// @returns Negative if a < b, 0 if equal, positive if a > b.
    private func CompareEntryPaths(aAddr uint64, bAddr uint64) int32 {
        var i int32 = 0
        while i < 64 {
            let a = int32(SipAbi.ReadU8(aAddr + uint64(i)))
            let b = int32(SipAbi.ReadU8(bAddr + uint64(i)))
            if a != b {
                return a - b
            }
            i = i + 1
        }
        return 0
    }

    /// Returns true when a mapped directory entry path equals ASCII literal <paramref name="lit"/>.
    /// @param pathAddr Mapped address of path bytes.
    /// @param pathLen Declared path byte length.
    /// @param lit ASCII literal string.
    /// @returns True when lengths and bytes match exactly.
    private func EntryPathEqualsLiteral(pathAddr uint64, pathLen int32, lit string) bool {
        if pathLen != lit.Length {
            return false
        }
        var i int32 = 0
        while i < pathLen {
            if SipAbi.ReadU8(pathAddr + uint64(i)) != uint8(lit[i]) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Builds the canonical 95-byte package signing payload `"Basalt-BPKG-Sig-v1\0" || Tier[4] || Timestamp[8] || PayloadRootHash[64]`.
    /// @param tier Signing tier code.
    /// @param timestampSec Snapshot or build UNIX timestamp.
    /// @param rootHash64 64-byte `PayloadRootShake256`.
    /// @param dst Destination message buffer.
    /// @returns Exact byte length (95).
    private func BuildPackageSignMessage(tier uint32, timestampSec uint64, rootHash64[]uint8, dst[]uint8) int32 {
        let dom = "Basalt-BPKG-Sig-v1"
        var pos int32 = 0
        while pos < dom.Length {
            dst[pos] = uint8(dom[pos])
            pos = pos + 1
        }
        dst[pos] = 0U
        pos = pos + 1
        dst[pos + 0] = uint8(tier & 0xFFU)
        dst[pos + 1] = uint8((tier >> 8) & 0xFFU)
        dst[pos + 2] = uint8((tier >> 16) & 0xFFU)
        dst[pos + 3] = uint8((tier >> 24) & 0xFFU)
        pos = pos + 4
        BpkgProtocol.WriteU64Le(dst, pos, timestampSec)
        pos = pos + 8
        var i int32 = 0
        while i < 64 {
            dst[pos + i] = rootHash64[i]
            i = i + 1
        }
        return pos + 64
    }

    /// Builds the canonical 2,681-byte Tier-1 Offline Root delegation message over the release key and expiry timestamp.
    /// @param certExpiresSec Release certificate expiry UNIX timestamp.
    /// @param releasePub2649 2,649-byte release hybrid public key.
    /// @param dst Destination message buffer.
    /// @returns Exact byte length (2,681).
    private func BuildTier1CertMessage(certExpiresSec uint64, releasePub2649[]uint8, dst[]uint8) int32 {
        let dom = "Basalt-Tier1-RelCert-v1"
        var pos int32 = 0
        while pos < dom.Length {
            dst[pos] = uint8(dom[pos])
            pos = pos + 1
        }
        dst[pos] = 0U
        pos = pos + 1
        BpkgProtocol.WriteU64Le(dst, pos, certExpiresSec)
        pos = pos + 8
        var i int32 = 0
        while i < BpkgProtocol.HybridPubKeyBytes {
            dst[pos + i] = releasePub2649[i]
            i = i + 1
        }
        return pos + BpkgProtocol.HybridPubKeyBytes
    }

    /// Builds the canonical 2,705-byte Tier-2 publisher key rotation message signed by the previous pinned key.
    /// @param publisher Publisher ASCII byte buffer.
    /// @param pubLen Byte length of <paramref name="publisher"/>.
    /// @param newPub2649 2,649-byte replacement hybrid public key.
    /// @param dst Destination message buffer.
    /// @returns Exact byte length (2,705).
    private func BuildTier2RotateMessage(publisher[]uint8, pubLen int32, newPub2649[]uint8, dst[]uint8) int32 {
        let dom = "Basalt-Tier2-Rotate-v1"
        var pos int32 = 0
        while pos < dom.Length {
            dst[pos] = uint8(dom[pos])
            pos = pos + 1
        }
        dst[pos] = 0U
        dst[pos + 1] = 0U
        pos = pos + 2
        var i int32 = 0
        while i < 32 {
            dst[pos + i] = if i < pubLen {
                publisher[i]
            } else {
                0U
            }
            i = i + 1
        }
        pos = pos + 32
        i = 0
        while i < BpkgProtocol.HybridPubKeyBytes {
            dst[pos + i] = newPub2649[i]
            i = i + 1
        }
        return pos + BpkgProtocol.HybridPubKeyBytes
    }

    /// Writes one 128-byte `.bpkg` directory entry into mapped memory at <paramref name="entAddr"/>.
    /// @param entAddr Destination virtual address of the 128-byte directory entry.
    /// @param dataOff Byte offset of file data inside the archive.
    /// @param dataLen Byte length of file data.
    /// @param hash32 32-byte SHAKE256 digest of file data.
    /// @param pathLit Normalized ASCII path literal.
    /// @param flags Directory entry flags.
    private func WriteDirEntry(
        entAddr uint64,
        dataOff uint64,
        dataLen uint64,
        hash32[]uint8,
        pathLit string,
        flags uint16
    ) void {
        SipAbi.WriteU64(entAddr + 0x00UL, dataOff)
        SipAbi.WriteU64(entAddr + 0x08UL, dataLen)
        WriteMemBytes(entAddr + 0x10UL, hash32, 0, 32)
        SipAbi.WriteU16(entAddr + 0x30UL, uint16(pathLit.Length))
        SipAbi.WriteU16(entAddr + 0x32UL, flags)
        var i int32 = 0
        while i < pathLit.Length {
            SipAbi.WriteU8(entAddr + 0x40UL + uint64(i), uint8(pathLit[i]))
            i = i + 1
        }
    }

    /// Absorbs one mapped `.bpkg` directory entry into the active streaming SHAKE256 payload-root digest.
    /// @param w Per-call staging buffers.
    /// @param entAddr Mapped address of the 128-byte directory entry.
    private func HashDirEntryForRoot(w BpkgWork, entAddr uint64) void {
        var i int32 = 0
        while i < 64 {
            w.RootRec[i] = SipAbi.ReadU8(entAddr + 0x40UL + uint64(i))
            i = i + 1
        }
        BpkgProtocol.WriteU64Le(w.RootRec, 64, SipAbi.ReadU64(entAddr + 0x08UL))
        i = 0
        while i < 32 {
            w.RootRec[72 + i] = SipAbi.ReadU8(entAddr + 0x10UL + uint64(i))
            i = i + 1
        }
        Shake256AndCrypto.AbsorbState(w.Sponge, w.RootRec, 0, 104)
    }

    /// Reads an 8-byte-aligned Ed448 + ML-DSA-87 hybrid public key pair from mapped `signature.sig` into a contiguous 2,649-byte buffer.
    /// @param sigBase Mapped virtual base address of `signature.sig`.
    /// @param edOff Byte offset of the 57-byte Ed448 public key inside `signature.sig`.
    /// @param mlOff Byte offset of the 2,592-byte ML-DSA-87 public key inside `signature.sig`.
    /// @param dst2649 Destination 2,649-byte hybrid public key buffer.
    public func ReadHybridPubFromSig(sigBase uint64, edOff uint64, mlOff uint64, dst2649[]uint8) void {
        ReadMemBytes(sigBase + edOff, dst2649, 0, BpkgProtocol.Ed448KeyBytes)
        ReadMemBytes(sigBase + mlOff, dst2649, BpkgProtocol.Ed448KeyBytes, MlDsa87.PublicKeyBytes)
    }

    /// Advances <paramref name="pos"/> past JSON whitespace bytes.
    /// @param json JSON byte buffer.
    /// @param len Total length of <paramref name="json"/>.
    /// @param pos Cursor offset updated in place.
    private func SkipWs(json[]uint8, len int32, ref pos int32) void {
        while pos < len {
            let c = json[pos]
            if c == 32U || c == 9U || c == 10U || c == 13U {
                pos = pos + 1
            } else {
                break
            }
        }
    }

    /// Reads a bounded plain ASCII/UTF-8 JSON string token without control characters into <paramref name="dst"/>.
    /// @param json JSON byte buffer.
    /// @param len Total length of <paramref name="json"/>.
    /// @param pos Cursor offset updated past closing quote.
    /// @param dst Destination byte buffer.
    /// @param maxLen Maximum bytes writable to <paramref name="dst"/>.
    /// @param outLen Receives decoded string byte length.
    /// @returns True when a valid JSON string was read.
    private func ReadJsonString(
        json[]uint8,
        len int32,
        ref pos int32,
        dst[]uint8,
        maxLen int32,
        out outLen int32
    ) bool {
        outLen = 0
        if pos >= len || json[pos] != 34U {
            return false
        }
        pos = pos + 1
        while pos < len {
            let ch = json[pos]
            pos = pos + 1
            if ch == 34U {
                return true
            }
            if ch < 32U || ch == 92U {
                return false
            }
            if outLen >= maxLen {
                return false
            }
            dst[outLen] = ch
            outLen = outLen + 1
        }
        return false
    }

    /// Reads a JSON boolean literal (`true` or `false`).
    /// @param json JSON byte buffer.
    /// @param len Total length of <paramref name="json"/>.
    /// @param pos Cursor offset updated past literal.
    /// @param outVal Receives parsed boolean value.
    /// @returns True when `true` or `false` was matched.
    private func ReadJsonBool(json[]uint8, len int32, ref pos int32, out outVal bool) bool {
        outVal = false
        if (pos + 4) <= len && SliceEqualsLiteral(json, pos, 4, "true") {
            pos = pos + 4
            outVal = true
            return true
        }
        if (pos + 5) <= len && SliceEqualsLiteral(json, pos, 5, "false") {
            pos = pos + 5
            outVal = false
            return true
        }
        return false
    }

    /// Parses a JSON string array of static capability names into a bitmask, rejecting any unknown capability name.
    /// @param w Per-call staging buffers.
    /// @param json JSON byte buffer.
    /// @param len Total length of <paramref name="json"/>.
    /// @param pos Cursor offset updated past closing bracket.
    /// @param outMask Receives OR-combined capability bitmask.
    /// @returns True when the array syntax and every capability string were valid.
    private func ReadCapabilitiesArray(w BpkgWork, json[]uint8, len int32, ref pos int32, out outMask uint32) bool {
        outMask = 0U
        if pos >= len || json[pos] != 91U {
            return false
        }
        pos = pos + 1
        SkipWs(json, len, ref pos)
        if pos < len && json[pos] == 93U {
            pos = pos + 1
            return true
        }
        var count int32 = 0
        while pos < len && count < 16 {
            SkipWs(json, len, ref pos)
            var sLen int32 = 0
            if !ReadJsonString(json, len, ref pos, w.PathB, 64, out sLen) {
                return false
            }
            let flag = ParseCapabilityFlag(w.PathB, 0, sLen)
            if flag == 0U {
                return false
            }
            outMask = outMask | flag
            count = count + 1
            SkipWs(json, len, ref pos)
            if pos < len && json[pos] == 44U {
                pos = pos + 1
            } else if pos < len && json[pos] == 93U {
                pos = pos + 1
                return true
            } else {
                return false
            }
        }
        return false
    }

    /// Parses a JSON string array of up to 4 handled MIME media types into `FileFormatInspector` format codes, failing closed when more than 4 recognized entries appear.
    /// @param w Per-call staging buffers.
    /// @param json JSON byte buffer.
    /// @param len Total length of <paramref name="json"/>.
    /// @param pos Cursor offset updated past closing bracket.
    /// @param outFmts Destination 4-element format code array.
    /// @param outCount Receives number of recognized media types parsed.
    /// @returns True when the array syntax was valid and at most 4 recognized media types were declared.
    private func ReadMediaTypesArray(
        w BpkgWork,
        json[]uint8,
        len int32,
        ref pos int32,
        outFmts[]uint32,
        out outCount int32
    ) bool {
        outCount = 0
        if pos >= len || json[pos] != 91U {
            return false
        }
        pos = pos + 1
        SkipWs(json, len, ref pos)
        if pos < len && json[pos] == 93U {
            pos = pos + 1
            return true
        }
        while pos < len {
            SkipWs(json, len, ref pos)
            var sLen int32 = 0
            if !ReadJsonString(json, len, ref pos, w.PathB, 64, out sLen) {
                return false
            }
            let code = ParseMediaTypeCode(w.PathB, 0, sLen)
            if code != 0U {
                var dup = false
                var mi int32 = 0
                while mi < outCount {
                    if outFmts[mi] == code {
                        dup = true
                        break
                    }
                    mi = mi + 1
                }
                if !dup {
                    if outCount >= 4 {
                        return false
                    }
                    outFmts[outCount] = code
                    outCount = outCount + 1
                }
            }
            SkipWs(json, len, ref pos)
            if pos < len && json[pos] == 44U {
                pos = pos + 1
            } else if pos < len && json[pos] == 93U {
                pos = pos + 1
                return true
            } else {
                return false
            }
        }
        return false
    }

    /// Parses a JSON string array of up to 4 required `<publisher>.<name>` package identifiers into <paramref name="parsed"/>.
    /// @param w Per-call staging buffers.
    /// @param json JSON byte buffer.
    /// @param len Total length of <paramref name="json"/>.
    /// @param pos Cursor offset updated past closing bracket.
    /// @param parsed Destination <see cref="BpkgParsedManifest"/>.
    /// @returns True when the array syntax and every package ID were valid.
    private func ReadRequiresArray(w BpkgWork, json[]uint8, len int32, ref pos int32, parsed BpkgParsedManifest) bool {
        parsed.RequiresCount = 0
        if pos >= len || json[pos] != 91U {
            return false
        }
        pos = pos + 1
        SkipWs(json, len, ref pos)
        if pos < len && json[pos] == 93U {
            pos = pos + 1
            return true
        }
        while pos < len && parsed.RequiresCount < BpkgProtocol.MaxPackageRequires {
            SkipWs(json, len, ref pos)
            var sLen int32 = 0
            if !ReadJsonString(json, len, ref pos, w.PathB, 48, out sLen) {
                return false
            }
            var dummyPubLen int32 = 0
            if !ValidateAndSplitPackageId(w.PathB, sLen, w.PathA, out dummyPubLen) {
                return false
            }
            let idx = parsed.RequiresCount
            let baseOff = idx * 48
            var k int32 = 0
            while k < sLen {
                parsed.RequiresIds[baseOff + k] = w.PathB[k]
                k = k + 1
            }
            parsed.RequiresLens[idx] = sLen
            parsed.RequiresCount = idx + 1
            SkipWs(json, len, ref pos)
            if pos < len && json[pos] == 44U {
                pos = pos + 1
            } else if pos < len && json[pos] == 93U {
                pos = pos + 1
                return true
            } else {
                return false
            }
        }
        return false
    }

    /// Parses a JSON array of up to 4 isolated component objects inside a multi-component bundle manifest.
    /// @param w Per-call staging buffers.
    /// @param json JSON byte buffer.
    /// @param len Total length of <paramref name="json"/>.
    /// @param pos Cursor offset updated past closing bracket.
    /// @param parsed Destination <see cref="BpkgParsedManifest"/>.
    /// @returns True when every component object was valid.
    private func ReadComponentsArray(
        w BpkgWork,
        json[]uint8,
        len int32,
        ref pos int32,
        parsed BpkgParsedManifest
    ) bool {
        parsed.ComponentCount = 0
        if pos >= len || json[pos] != 91U {
            return false
        }
        pos = pos + 1
        SkipWs(json, len, ref pos)
        if pos < len && json[pos] == 93U {
            pos = pos + 1
            return true
        }
        while pos < len && parsed.ComponentCount < BpkgProtocol.MaxBundleComponents {
            SkipWs(json, len, ref pos)
            let idx = parsed.ComponentCount
            if !ReadSingleComponentObject(w, json, len, ref pos, parsed, idx) {
                return false
            }
            parsed.ComponentCount = idx + 1
            SkipWs(json, len, ref pos)
            if pos < len && json[pos] == 44U {
                pos = pos + 1
            } else if pos < len && json[pos] == 93U {
                pos = pos + 1
                return true
            } else {
                return false
            }
        }
        return false
    }

    /// Parses one JSON object describing a single isolated component inside `components[]`.
    /// @param w Per-call staging buffers.
    /// @param json JSON byte buffer.
    /// @param len Total length of <paramref name="json"/>.
    /// @param pos Cursor offset updated past closing brace.
    /// @param parsed Destination <see cref="BpkgParsedManifest"/>.
    /// @param idx Zero-based component index (0..3).
    /// @returns True when the component object was well-formed.
    private func ReadSingleComponentObject(
        w BpkgWork,
        json[]uint8,
        len int32,
        ref pos int32,
        parsed BpkgParsedManifest,
        idx int32
    ) bool {
        if pos >= len || json[pos] != 123U {
            return false
        }
        pos = pos + 1
        var seenKind = false
        var seenCompKeys uint32 = 0U
        while pos < len {
            SkipWs(json, len, ref pos)
            if pos >= len {
                return false
            }
            if json[pos] == 125U {
                pos = pos + 1
                break
            }
            var keyLen int32 = 0
            if !ReadJsonString(json, len, ref pos, w.TokBuf, 64, out keyLen) {
                return false
            }
            SkipWs(json, len, ref pos)
            if pos >= len || json[pos] != 58U {
                return false
            }
            pos = pos + 1
            SkipWs(json, len, ref pos)

            if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "kind") {
                if (seenCompKeys & 0x01U) != 0U {
                    return false
                }
                seenCompKeys = seenCompKeys | 0x01U
                var vLen int32 = 0
                if !ReadJsonString(json, len, ref pos, w.PathA, 64, out vLen) {
                    return false
                }
                if SliceEqualsLiteral(w.PathA, 0, vLen, "service") {
                    parsed.CompKinds[idx] = BpkgProtocol.KindService
                } else if SliceEqualsLiteral(w.PathA, 0, vLen, "app") {
                    parsed.CompKinds[idx] = BpkgProtocol.KindApp
                } else if SliceEqualsLiteral(w.PathA, 0, vLen, "fs") {
                    parsed.CompKinds[idx] = BpkgProtocol.KindFsDriver
                } else {
                    return false
                }
                seenKind = true
            } else if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "service_tag") {
                if (seenCompKeys & 0x02U) != 0U {
                    return false
                }
                seenCompKeys = seenCompKeys | 0x02U
                var vLen int32 = 0
                if !ReadJsonString(json, len, ref pos, w.PathA, 64, out vLen) || vLen > 8 {
                    return false
                }
                parsed.CompServiceTags[idx] = PackTag8(w.PathA, vLen)
            } else if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "auto_start") {
                if (seenCompKeys & 0x04U) != 0U {
                    return false
                }
                seenCompKeys = seenCompKeys | 0x04U
                var bVal bool = false
                if !ReadJsonBool(json, len, ref pos, out bVal) {
                    return false
                }
                parsed.CompAutoStarts[idx] = if bVal {
                    1U
                } else {
                    0U
                }
            } else if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "entry_x64") {
                if (seenCompKeys & 0x08U) != 0U {
                    return false
                }
                seenCompKeys = seenCompKeys | 0x08U
                var vLen int32 = 0
                if !ReadJsonString(json, len, ref pos, w.PathA, 64, out vLen) {
                    return false
                }
                let baseOff = idx * 64
                var k int32 = 0
                while k < vLen {
                    parsed.CompEntryX64[baseOff + k] = w.PathA[k]
                    k = k + 1
                }
                parsed.CompEntryX64Lens[idx] = vLen
            } else if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "entry_arm64") {
                if (seenCompKeys & 0x10U) != 0U {
                    return false
                }
                seenCompKeys = seenCompKeys | 0x10U
                var vLen int32 = 0
                if !ReadJsonString(json, len, ref pos, w.PathA, 64, out vLen) {
                    return false
                }
                let baseOff = idx * 64
                var k int32 = 0
                while k < vLen {
                    parsed.CompEntryArm64[baseOff + k] = w.PathA[k]
                    k = k + 1
                }
                parsed.CompEntryArm64Lens[idx] = vLen
            } else if SliceEqualsLiteral(w.TokBuf, 0, keyLen, "capabilities") {
                if (seenCompKeys & 0x20U) != 0U {
                    return false
                }
                seenCompKeys = seenCompKeys | 0x20U
                var mask uint32 = 0U
                if !ReadCapabilitiesArray(w, json, len, ref pos, out mask) {
                    return false
                }
                parsed.CompCaps[idx] = mask
            } else {
                if !SkipJsonScalar(json, len, ref pos) {
                    return false
                }
            }

            SkipWs(json, len, ref pos)
            if pos < len && json[pos] == 44U {
                pos = pos + 1
            } else if pos < len && json[pos] == 125U {
                pos = pos + 1
                break
            } else {
                return false
            }
        }
        if !seenKind {
            return false
        }
        if parsed.CompKinds[idx] == BpkgProtocol.KindService {
            if parsed.CompServiceTags[idx] == 0UL || BpkgProtocol.IsBaseReservedServiceTag(
                parsed.CompServiceTags[idx]
            ) {
                return false
            }
        }
        return true
    }

    /// Streams past an arbitrary-length plain JSON string without buffering into a fixed-size array.
    /// @param json JSON byte buffer.
    /// @param len Total length of <paramref name="json"/>.
    /// @param pos Cursor offset updated past closing quote.
    /// @returns True when a properly terminated string without raw control characters or escapes was skipped.
    private func SkipJsonString(json[]uint8, len int32, ref pos int32) bool {
        if pos >= len || json[pos] != 34U {
            return false
        }
        pos = pos + 1
        while pos < len {
            let ch = json[pos]
            pos = pos + 1
            if ch == 34U {
                return true
            }
            if ch < 32U || ch == 92U {
                return false
            }
        }
        return false
    }

    /// Skips one unknown scalar JSON value (arbitrary-length string, boolean, number, or null) during forward-compatible manifest parsing.
    /// @param json JSON byte buffer.
    /// @param len Total length of <paramref name="json"/>.
    /// @param pos Cursor offset updated past scalar.
    /// @returns True when a scalar was skipped cleanly.
    private func SkipJsonScalar(json[]uint8, len int32, ref pos int32) bool {
        if pos >= len {
            return false
        }
        if json[pos] == 34U {
            return SkipJsonString(json, len, ref pos)
        }
        while pos < len {
            let c = json[pos]
            if c == 44U || c == 125U || c == 32U || c == 10U || c == 13U || c == 9U {
                return true
            }
            pos = pos + 1
        }
        return true
    }

    /// Packs up to 8 ASCII bytes into a little-endian 64-bit service tag.
    /// @param src Source ASCII buffer.
    /// @param len Byte length (0..8).
    /// @returns Packed 64-bit tag.
    private func PackTag8(src[]uint8, len int32) uint64 {
        var tag uint64 = 0UL
        var i int32 = 0
        while i < len && i < 8 {
            tag = tag | (uint64(src[i]) << (i * 8))
            i = i + 1
        }
        return tag
    }

    /// Copies <paramref name="len"/> bytes from mapped virtual memory into a managed byte array.
    /// @param srcAddr Mapped readable virtual address.
    /// @param dst Destination byte array.
    /// @param dstOff Starting offset in <paramref name="dst"/>.
    /// @param len Byte count to copy.
    private func ReadMemBytes(srcAddr uint64, dst[]uint8, dstOff int32, len int32) void {
        var i int32 = 0
        while i < len {
            dst[dstOff + i] = SipAbi.ReadU8(srcAddr + uint64(i))
            i = i + 1
        }
    }

    /// Copies <paramref name="len"/> bytes from a managed byte array into mapped virtual memory.
    /// @param dstAddr Mapped writable virtual address.
    /// @param src Source byte array.
    /// @param srcOff Starting offset in <paramref name="src"/>.
    /// @param len Byte count to copy.
    private func WriteMemBytes(dstAddr uint64, src[]uint8, srcOff int32, len int32) void {
        var i int32 = 0
        while i < len {
            SipAbi.WriteU8(dstAddr + uint64(i), src[srcOff + i])
            i = i + 1
        }
    }

    /// Compares two byte array slices of identical length <paramref name="len"/>.
    /// @param a First byte buffer.
    /// @param aOff Starting offset in <paramref name="a"/>.
    /// @param b Second byte buffer.
    /// @param bOff Starting offset in <paramref name="b"/>.
    /// @param len Byte length to compare.
    /// @returns True when all <paramref name="len"/> bytes match.
    private func SlicesEqual(a[]uint8, aOff int32, b[]uint8, bOff int32, len int32) bool {
        var i int32 = 0
        while i < len {
            if a[aOff + i] != b[bOff + i] {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Compares a byte array slice with an ASCII string literal.
    /// @param buf Source byte array.
    /// @param off Starting offset.
    /// @param len Slice byte length.
    /// @param lit ASCII literal to match.
    /// @returns True when lengths and bytes match exactly.
    public func SliceEqualsLiteral(buf[]uint8, off int32, len int32, lit string) bool {
        if len != lit.Length {
            return false
        }
        var i int32 = 0
        while i < len {
            if buf[off + i] != uint8(lit[i]) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Returns true when <paramref name="buf"/> starts with ASCII prefix <paramref name="lit"/>.
    /// @param buf Source byte array.
    /// @param len Valid length of <paramref name="buf"/>.
    /// @param lit ASCII prefix literal.
    /// @returns True when <paramref name="buf"/> begins with <paramref name="lit"/>.
    private func SliceStartsWithLiteral(buf[]uint8, len int32, lit string) bool {
        if len < lit.Length {
            return false
        }
        return SliceEqualsLiteral(buf, 0, lit.Length, lit)
    }

    /// Appends an ASCII literal into a 4 KB JSON staging buffer.
    /// @param dst Destination buffer.
    /// @param pos Current byte length updated in place.
    /// @param lit ASCII literal to append.
    private func AppendJsonLiteral(dst[]uint8, ref pos int32, lit string) void {
        var i int32 = 0
        while i < lit.Length && pos < 4096 {
            dst[pos] = uint8(lit[i])
            pos = pos + 1
            i = i + 1
        }
    }

    /// Appends a byte slice into a 4 KB JSON staging buffer.
    /// @param dst Destination buffer.
    /// @param pos Current byte length updated in place.
    /// @param src Source byte array.
    /// @param off Starting offset in <paramref name="src"/>.
    /// @param len Byte length to append.
    private func AppendJsonSlice(dst[]uint8, ref pos int32, src[]uint8, off int32, len int32) void {
        var i int32 = 0
        while i < len && pos < 4096 {
            dst[pos] = src[off + i]
            pos = pos + 1
            i = i + 1
        }
    }

    /// Appends an 8-byte little-endian ASCII service tag into a JSON staging buffer.
    /// @param dst Destination buffer.
    /// @param pos Current byte length updated in place.
    /// @param tag 8-byte ASCII service tag.
    private func AppendTag8(dst[]uint8, ref pos int32, tag uint64) void {
        var i int32 = 0
        while i < 8 && pos < 4096 {
            let b = uint8((tag >> (i * 8)) & 0xFFUL)
            if b == 0U {
                break
            }
            dst[pos] = b
            pos = pos + 1
            i = i + 1
        }
    }

    /// Appends quoted JSON capability entries for every set bit in <paramref name="capsMask"/>.
    /// @param dst Destination JSON buffer.
    /// @param pos Current byte length updated in place.
    /// @param capsMask Static capability bitmask.
    private func AppendCapsJsonArray(dst[]uint8, ref pos int32, capsMask uint32) void {
        var first = true
        if (capsMask & BpkgProtocol.CapStorageApp) != 0U {
            AppendJsonCapItem(dst, ref pos, ref first, "storage.app")
        }
        if (capsMask & BpkgProtocol.CapNetClient) != 0U {
            AppendJsonCapItem(dst, ref pos, ref first, "net.client")
        }
        if (capsMask & BpkgProtocol.CapUiWindow) != 0U {
            AppendJsonCapItem(dst, ref pos, ref first, "ui.window")
        }
        if (capsMask & BpkgProtocol.CapUsbHid) != 0U {
            AppendJsonCapItem(dst, ref pos, ref first, "usb.hid")
        }
        if (capsMask & BpkgProtocol.CapUsbBlock) != 0U {
            AppendJsonCapItem(dst, ref pos, ref first, "usb.block")
        }
        if (capsMask & BpkgProtocol.CapFsDriver) != 0U {
            AppendJsonCapItem(dst, ref pos, ref first, "fs.driver")
        }
        if (capsMask & BpkgProtocol.CapCodegenWx) != 0U {
            AppendJsonCapItem(dst, ref pos, ref first, "codegen.wx")
        }
        if (capsMask & BpkgProtocol.CapPciDisplay) != 0U {
            AppendJsonCapItem(dst, ref pos, ref first, "pci.display")
        }
        if (capsMask & BpkgProtocol.CapPciNetwork) != 0U {
            AppendJsonCapItem(dst, ref pos, ref first, "pci.network")
        }
        if (capsMask & BpkgProtocol.CapPciComms) != 0U {
            AppendJsonCapItem(dst, ref pos, ref first, "pci.comms")
        }
        if (capsMask & BpkgProtocol.CapSysShell) != 0U {
            AppendJsonCapItem(dst, ref pos, ref first, "sys.shell")
        }
    }

    /// Appends one quoted JSON array element separated by a comma when not first.
    /// @param dst Destination JSON buffer.
    /// @param pos Current byte length updated in place.
    /// @param first First-item flag updated to false.
    /// @param name Capability name literal.
    private func AppendJsonCapItem(dst[]uint8, ref pos int32, ref first bool, name string) void {
        if !first {
            AppendJsonLiteral(dst, ref pos, ",")
        }
        first = false
        AppendJsonLiteral(dst, ref pos, "\"")
        AppendJsonLiteral(dst, ref pos, name)
        AppendJsonLiteral(dst, ref pos, "\"")
    }

    /// Appends one comma-separated capability name into a bounded ASCII buffer.
    /// @param dst Destination ASCII buffer.
    /// @param len Current byte length updated in place.
    /// @param maxLen Maximum byte capacity of <paramref name="dst"/>.
    /// @param first First-item flag updated to false.
    /// @param name Capability name literal.
    private func AppendCsvItem(dst[]uint8, ref len int32, maxLen int32, ref first bool, name string) void {
        if !first {
            AppendLiteralBounded(dst, ref len, maxLen, ",")
        }
        first = false
        AppendLiteralBounded(dst, ref len, maxLen, name)
    }

    /// Appends an ASCII literal into a bounded buffer.
    /// @param dst Destination byte array.
    /// @param len Current length updated in place.
    /// @param maxLen Maximum buffer capacity.
    /// @param lit ASCII literal to append.
    private func AppendLiteralBounded(dst[]uint8, ref len int32, maxLen int32, lit string) void {
        var i int32 = 0
        while i < lit.Length && len < maxLen {
            dst[len] = uint8(lit[i])
            len = len + 1
            i = i + 1
        }
    }
}
