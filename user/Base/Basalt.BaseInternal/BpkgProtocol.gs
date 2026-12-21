package Basalt.Sip.Common

/// Shared `.bpkg` v2 container constants, hybrid cofactored Ed448 + ML-DSA-87 (`BSLTSIG2`) trust anchor, capability flags, and SUP.DIR package RPC opcodes.
public shared class BpkgProtocol {
    /// Leading 8-byte ASCII magic identifying a Basalt `.bpkg` archive ("BSLTBPKG").
    public const ArchiveMagic uint64 = 0x474B5042544C5342UL

    /// Current `.bpkg` container format version (v2, zero BSLTSIG1 fallback).
    public const ArchiveVersion uint32 = 2U

    /// Byte length of the fixed `.bpkg` v2 binary header (96 bytes including 64-byte SHAKE256-512 root).
    public const HeaderBytes uint64 = 96UL

    /// Byte length of one `.bpkg` v2 directory entry record.
    public const DirEntryBytes uint64 = 128UL

    /// Maximum number of file entries permitted inside a single `.bpkg` archive.
    public const MaxArchiveFiles uint32 = 64U

    /// Maximum total `.bpkg` archive byte length supported for streamed verification and extraction (32 MB).
    public const MaxArchiveBytes uint64 = 33554432UL

    /// Maximum signed remote package catalog `.bpkg` byte length (256 KB).
    public const MaxCatalogBytes uint64 = 262144UL

    /// Maximum signed Tier-1 Base OS OTA `.bpkg` release bundle byte length (16 MB).
    public const MaxOtaBundleBytes uint64 = 16777216UL

    /// Maximum normalized relative UTF-8 path byte length inside a `.bpkg` directory entry.
    public const MaxPathBytes int32 = 63

    /// Directory entry flag marking an executable PE32+ image file.
    public const EntryFlagExecutable uint16 = 1U

    /// Directory entry flag marking the mandatory `signature.sig` trailer file.
    public const EntryFlagSignature uint16 = 2U

    /// Leading 8-byte ASCII magic identifying a Basalt hybrid v2 signature block ("BSLTSIG2").
    public const SignatureMagic uint64 = 0x32474953544C5342UL

    /// Fixed byte length of `signature.sig` (14,848 bytes).
    public const SignatureFileBytes uint64 = 14848UL

    /// Leading 8-byte ASCII magic identifying a persisted `/system/services/<id>.grant` record ("PKGGRNT1").
    public const GrantRecordMagic uint64 = 0x31544E5247474B50UL

    /// Fixed byte length of one `/system/services/<id>.grant` metadata record.
    public const GrantRecordBytes uint64 = 256UL

    /// Byte length of one `DirOpPkgList` summary record returned in the caller output VMO.
    public const PkgListRecordBytes uint64 = 128UL

    /// Signing tier 1: official `basalt.*` package signed by a release key certified by the offline root key.
    public const TierOfficialRelease uint32 = 1U

    /// Signing tier 2: decentralized third-party publisher key pinned in `/system/keys/pub-<publisher>.key`.
    public const TierPublisher uint32 = 2U

    /// Signing tier 3: local machine developer key persisted in `/system/keys/local-dev.*` for `local.*` packages.
    public const TierLocalDev uint32 = 3U

    /// Signature header flag indicating the delegation block carries a signed publisher key rotation certificate.
    public const SigFlagHasRotationCert uint32 = 1U

    /// Package kind code for a supervised Ring-3 background service.
    public const KindService uint32 = 1U

    /// Package kind code for a user application or media-type handler.
    public const KindApp uint32 = 2U

    /// Package kind code for an unprivileged Ring-3 filesystem driver.
    public const KindFsDriver uint32 = 3U

    /// Package kind code for a multi-component bundle whose components launch in isolated Ring-3 tasks.
    public const KindBundle uint32 = 4U

    /// Maximum isolated components permitted inside one multi-component `.bpkg` bundle.
    public const MaxBundleComponents int32 = 4

    /// Maximum declared package dependencies permitted in `requires[]`.
    public const MaxPackageRequires int32 = 4

    /// Capability bit granting scoped ReadWrite access exclusively to `/apps/<publisher>.<name>/`.
    public const CapStorageApp uint32 = 1U

    /// Capability bit granting brokered client sessions to `NET.IP`.
    public const CapNetClient uint32 = 2U

    /// Capability bit granting brokered client sessions to `UI.COMP`.
    public const CapUiWindow uint32 = 4U

    /// Capability bit granting brokered client sessions to `HID.IN`.
    public const CapUsbHid uint32 = 8U

    /// Capability bit granting brokered client sessions to `BLK.USB`.
    public const CapUsbBlock uint32 = 16U

    /// Capability bit marking a Ring-3 pluggable filesystem driver package.
    public const CapFsDriver uint32 = 32U

    /// Capability bit gating strict W^X RW-to-RX JIT code generation transitions.
    public const CapCodegenWx uint32 = 64U

    /// Capability bit granting brokered display GPU capsule access (`GPU.VK`).
    public const CapPciDisplay uint32 = 128U

    /// Capability bit granting PCI network controller class access.
    public const CapPciNetwork uint32 = 256U

    /// Capability bit granting unclaimed PCI communication and serial-bus controller access (classes 0x07 and non-xHCI 0x0C).
    public const CapPciComms uint32 = 512U

    /// Capability bit granting desktop shell access to package listing, app launch, service listing, and power control via SUP.DIR.
    public const CapSysShell uint32 = 1024U

    /// SUP.DIR opcode verifying and installing or upgrading a caller-transferred `.bpkg` VMO grant.
    public const DirOpPkgInstall uint32 = 5U

    /// SUP.DIR opcode stopping, revoking, and removing an installed package by ID in the ring path buffer.
    public const DirOpPkgRemove uint32 = 6U

    /// SUP.DIR opcode listing installed packages into a caller-transferred 4 KB output VMO grant.
    public const DirOpPkgList uint32 = 7U

    /// SUP.DIR opcode retrieving detailed grant and runtime telemetry for one package ID into a caller output VMO grant.
    public const DirOpPkgInfo uint32 = 8U

    /// SUP.DIR opcode signing and packing a local executable VMO into a Tier-3 `.bpkg` using `/system/keys/local-dev.seed`.
    public const DirOpPkgPackLocal uint32 = 9U

    /// SUP.DIR opcode resolving an installed declarative media-type handler package for a `FileFormatInspector` format code.
    public const DirOpPkgResolveHandler uint32 = 10U

    /// Filtered SUP.DIR opcode opening a read-only subtree-locked FS.ROOT session rooted at the calling package's own `/pkgs/<id>/` directory.
    public const DirOpOpenPkgRoot uint32 = 11U

    /// Filtered SUP.DIR opcode leasing an unclaimed PCIe DeviceCap matching the caller's granted `pci.*` capability and class or vendor filter.
    public const DirOpAcquirePciDevice uint32 = 12U

    /// Filtered SUP.DIR opcode attaching a 128 KB shared-memory L2 Ethernet packet-ring bridge on NET.EXE for an authorized `pci.network` package.
    public const DirOpAttachNetLink uint32 = 13U

    /// SUP.DIR opcode launching an installed foreground native `KindApp` PE32+ package with an 8 KB stdio VMO, resource quota, and filtered capabilities.
    public const DirOpPkgRunApp uint32 = 14U

    /// Filtered SUP.DIR opcode returning all six BAR sizes, prefetchable mask, physical bases, and MSI-X metadata for a leased PCIe device.
    public const DirOpQueryPciDeviceBars uint32 = 15U

    /// Filtered SUP.DIR opcode leasing an attenuated RW+Map+Transfer handle to the UEFI GOP framebuffer for `pci.display` or privileged callers.
    public const DirOpAcquireGopFramebuffer uint32 = 16U

    /// Bit 31 in `CtrlOpAcceptClient` arg0 indicating a trusted Supervisor or privileged Base OS caller.
    public const CallerCapPrivileged uint32 = 0x80000000U

    /// Flag on `DirOpPkgInstall` explicitly approving newly added capabilities during an upgrade.
    public const PkgFlagApproveCapDiff uint32 = 1U

    /// Flag on `DirOpPkgRemove` requesting removal of `/apps/<id>/` mutable app data in addition to `/pkgs/<id>/`.
    public const PkgFlagPurgeAppData uint32 = 2U

    /// Flag on `DirOpPkgInstall` permitting staged installation before declared `requires[]` packages are present.
    public const PkgFlagAllowMissingDeps uint32 = 4U

    /// RPC error code indicating a malformed `.bpkg` header, path traversal, duplicate entry, or SHAKE256 digest mismatch.
    public const RpcErrPkgBadArchive int32 = -19

    /// RPC error code indicating an invalid Ed448 or ML-DSA-87 signature, unsupported legacy format, or delegation certificate error.
    public const RpcErrPkgBadSignature int32 = -20

    /// RPC error code indicating a Tier-2 publisher key mismatch without a valid signed key rotation certificate.
    public const RpcErrPkgPublisherPinMismatch int32 = -21

    /// RPC error code indicating a package upgrade requested new capabilities not approved by `PkgFlagApproveCapDiff`.
    public const RpcErrPkgCapEscalation int32 = -22

    /// RPC error code indicating an unauthorized package attempted to claim a reserved namespace (`basalt.*` or `local.*`).
    public const RpcErrPkgNamespaceReserved int32 = -23

    /// RPC error code indicating a Tier-1 official package timestamp is older than `/system/keys/tier1.stamp` or past certificate expiry.
    public const RpcErrPkgRollback int32 = -24

    /// RPC error code indicating an invalid `manifest.json` schema, unknown capability, or missing host architecture binary.
    public const RpcErrPkgInvalidManifest int32 = -25

    /// RPC error code indicating one or more required packages listed in `requires[]` are not currently installed.
    public const RpcErrPkgMissingDep int32 = -28

    /// 8-byte little-endian ASCII service tag for the sample packaged key-value service (`SVC.KV`).
    public const ServiceTagSvcKv uint64 = 0x0000564B2E435653UL

    /// Sample `SVC.KV` RPC opcode returning service version, scoped storage readiness, and write count.
    public const KvOpQueryInfo uint32 = 1U

    /// Sample `SVC.KV` RPC opcode persisting an 8-byte key and 8-byte value into scoped `/apps/<id>/data/kv.bin`.
    public const KvOpPutRecord uint32 = 2U

    /// Sample `SVC.KV` RPC opcode reading back the persisted 8-byte key and 8-byte value from scoped `/apps/<id>/data/kv.bin`.
    public const KvOpGetRecord uint32 = 3U

    /// Sample `SVC.KV` RPC opcode attempting a brokered `NET.IP` connection through Supervisor to test capability enforcement.
    public const KvOpCheckNetConnect uint32 = 4U

    /// Sample `SVC.KV` RPC opcode triggering a controlled page fault when `arg0 == 0xFA017UL` to verify live respawn from BasaltFS.
    public const KvOpInjectFault uint32 = 5U

    /// Sample `SVC.KV` RPC opcode verifying read-only `DirOpOpenPkgRoot` access to `assets/kv-asset.txt` and write denial.
    public const KvOpCheckPkgRootRead uint32 = 6U

    /// Sample `SVC.KV` RPC opcode exercising filtered `DirOpAcquirePciDevice` capability gating and optional live DeviceCap lease holding.
    public const KvOpCheckPciLease uint32 = 7U

    /// Sample `SVC.KV` RPC opcode exercising filtered `DirOpAttachNetLink` capability gating and external L2 Ethernet ring attachment on NET.EXE.
    public const KvOpCheckNetLinkAttach uint32 = 8U

    /// Controlled guard magic for `KvOpInjectFault`.
    public const KvFaultGuardMagic uint64 = 0xFA017UL

    /// Byte length of an RFC 8032 Ed448 private seed or compressed public key (57 bytes).
    public const Ed448KeyBytes int32 = 57

    /// Byte length of an RFC 8032 Ed448 signature (114 bytes).
    public const Ed448SigBytes int32 = 114

    /// Byte length of the persisted local-dev combined private seed (`Ed448Seed[57] || MlDsa87Seed[32]`).
    public const LocalDevSeedBytes int32 = 89

    /// Byte length of the 64-byte SHAKE256-512 payload root and Tier-1 Offline Root anchor.
    public const RootAnchorBytes int32 = 64

    /// Byte offset inside `signature.sig` of the 57-byte signer Ed448 public key.
    public const SigOffSignerEdPub uint64 = 0x0020UL

    /// Byte offset inside `signature.sig` of the 2,592-byte signer ML-DSA-87 public key.
    public const SigOffSignerMlDsaPub uint64 = 0x0060UL

    /// Byte offset inside `signature.sig` of the 114-byte package Ed448 signature.
    public const SigOffPkgEdSig uint64 = 0x0A80UL

    /// Byte offset inside `signature.sig` of the 4,627-byte package ML-DSA-87 signature.
    public const SigOffPkgMlDsaSig uint64 = 0x0AF8UL

    /// Byte offset inside `signature.sig` of the 57-byte delegating or rotating Ed448 public key.
    public const SigOffCertEdPub uint64 = 0x1D10UL

    /// Byte offset inside `signature.sig` of the 2,592-byte delegating or rotating ML-DSA-87 public key.
    public const SigOffCertMlDsaPub uint64 = 0x1D50UL

    /// Byte offset inside `signature.sig` of the 114-byte delegation or rotation Ed448 signature.
    public const SigOffCertEdSig uint64 = 0x2770UL

    /// Byte offset inside `signature.sig` of the 4,627-byte delegation or rotation ML-DSA-87 signature.
    public const SigOffCertMlDsaSig uint64 = 0x27E8UL

    /// Combined byte length of a hybrid public key pair (57-byte Ed448 + 2,592-byte ML-DSA-87 = 2,649 bytes).
    public const HybridPubKeyBytes int32 = 2649

    /// Word 0 (bytes 0..7) of the pinned SHAKE256-512 trust anchor over Tier-1 Offline Root `Ed448Pub[57] || MlDsa87Pub[2592]`.
    public const Tier1RootAnchor0 uint64 = 0x18948B8624B8C9DAUL

    /// Word 1 (bytes 8..15) of the pinned SHAKE256-512 trust anchor over Tier-1 Offline Root `Ed448Pub[57] || MlDsa87Pub[2592]`.
    public const Tier1RootAnchor1 uint64 = 0xEA4AA55ECEEB778FUL

    /// Word 2 (bytes 16..23) of the pinned SHAKE256-512 trust anchor over Tier-1 Offline Root `Ed448Pub[57] || MlDsa87Pub[2592]`.
    public const Tier1RootAnchor2 uint64 = 0x67554FBF9EA1F789UL

    /// Word 3 (bytes 24..31) of the pinned SHAKE256-512 trust anchor over Tier-1 Offline Root `Ed448Pub[57] || MlDsa87Pub[2592]`.
    public const Tier1RootAnchor3 uint64 = 0x16D21023B561D442UL

    /// Word 4 (bytes 32..39) of the pinned SHAKE256-512 trust anchor over Tier-1 Offline Root `Ed448Pub[57] || MlDsa87Pub[2592]`.
    public const Tier1RootAnchor4 uint64 = 0x11DDE8E8B0DFADE0UL

    /// Word 5 (bytes 40..47) of the pinned SHAKE256-512 trust anchor over Tier-1 Offline Root `Ed448Pub[57] || MlDsa87Pub[2592]`.
    public const Tier1RootAnchor5 uint64 = 0xE4E7083E18996003UL

    /// Word 6 (bytes 48..55) of the pinned SHAKE256-512 trust anchor over Tier-1 Offline Root `Ed448Pub[57] || MlDsa87Pub[2592]`.
    public const Tier1RootAnchor6 uint64 = 0x70E66B838CEFDC77UL

    /// Word 7 (bytes 56..63) of the pinned SHAKE256-512 trust anchor over Tier-1 Offline Root `Ed448Pub[57] || MlDsa87Pub[2592]`.
    public const Tier1RootAnchor7 uint64 = 0x6707BE1FBCFE558DUL

    /// Writes the 64-byte Tier-1 Offline Root SHAKE256-512 trust anchor into <paramref name="dst"/>.
    /// @param dst Destination byte array with at least 64 bytes.
    public func WriteTier1RootAnchor(dst[]uint8) void {
        WriteU64Le(dst, 0, Tier1RootAnchor0)
        WriteU64Le(dst, 8, Tier1RootAnchor1)
        WriteU64Le(dst, 16, Tier1RootAnchor2)
        WriteU64Le(dst, 24, Tier1RootAnchor3)
        WriteU64Le(dst, 32, Tier1RootAnchor4)
        WriteU64Le(dst, 40, Tier1RootAnchor5)
        WriteU64Le(dst, 48, Tier1RootAnchor6)
        WriteU64Le(dst, 56, Tier1RootAnchor7)
    }

    /// Writes a 64-bit unsigned integer in little-endian byte order into <paramref name="dst"/> at <paramref name="off"/>.
    /// @param dst Destination byte array.
    /// @param off Starting byte offset.
    /// @param v 64-bit unsigned value.
    public func WriteU64Le(dst[]uint8, off int32, v uint64) void {
        dst[off + 0] = uint8(v & 0xFFUL)
        dst[off + 1] = uint8((v >> 8) & 0xFFUL)
        dst[off + 2] = uint8((v >> 16) & 0xFFUL)
        dst[off + 3] = uint8((v >> 24) & 0xFFUL)
        dst[off + 4] = uint8((v >> 32) & 0xFFUL)
        dst[off + 5] = uint8((v >> 40) & 0xFFUL)
        dst[off + 6] = uint8((v >> 48) & 0xFFUL)
        dst[off + 7] = uint8((v >> 56) & 0xFFUL)
    }

    /// Reads a 64-bit unsigned integer in little-endian byte order from <paramref name="src"/> at <paramref name="off"/>.
    /// @param src Source byte array.
    /// @param off Starting byte offset.
    /// @returns Decoded 64-bit unsigned value.
    public func ReadU64Le(src[]uint8, off int32) uint64 -> uint64(src[off + 0]) | (uint64(src[off + 1]) << 8) |
    (uint64(src[off + 2]) << 16) | (uint64(src[off + 3]) << 24) | (uint64(src[off + 4]) << 32) |
    (uint64(src[off + 5]) << 40) | (uint64(src[off + 6]) << 48) | (uint64(src[off + 7]) << 56)

    /// Returns true when <paramref name="serviceTag"/> collides with a non-delegable Base OS service tag.
    /// @param serviceTag 8-byte little-endian ASCII service tag.
    /// @returns True when the tag belongs to a Base OS service.
    public func IsBaseReservedServiceTag(serviceTag uint64) bool -> serviceTag == SipServiceProtocol.ServiceTagSupDir ||
        serviceTag == SipServiceProtocol.ServiceTagBlockNvme ||
        serviceTag == SipServiceProtocol.ServiceTagBlockAhci ||
        serviceTag == SipServiceProtocol.ServiceTagBlockUsb ||
        serviceTag == SipServiceProtocol.ServiceTagNetUsb ||
        serviceTag == SipServiceProtocol.ServiceTagFsRoot ||
        serviceTag == InputNetworkProtocol.ServiceTagHidIn ||
        serviceTag == InputNetworkProtocol.ServiceTagNetIp

    /// Returns true when <paramref name="serviceTag"/> collides with a reserved Base OS or official platform service tag.
    /// @param serviceTag 8-byte little-endian ASCII service tag.
    /// @returns True when the tag is reserved by the Base OS or official desktop stack.
    public func IsReservedServiceTag(serviceTag uint64) bool -> IsBaseReservedServiceTag(serviceTag) ||
        serviceTag == VulkanCapsuleProtocol.ServiceTagGpuVk ||
        serviceTag == VulkanCapsuleProtocol.ServiceTagUiComp
}
