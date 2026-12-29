package Basalt.ConsoleCore

import Basalt.Sip.Common

/// Executes the Basalt Console `pkg` noun (`list`, `info`, `install`, `upgrade`, `remove`, `verify`, `pack`, `keys`, `run`) against Supervisor's signed `.bpkg` service host.
public shared class PkgCommandHandler {
    /// Ephemeral 4 KB NET.IP session ring virtual base for `pkg install|upgrade|sync https://...`.
    private const PkgNetRingVaddr uint64 = 0x0000008010700000UL

    /// Temporary 32 KB scratch window for reading `DirOpPkgList` (up to 256 packages) and `DirOpPkgInfo` output VMOs.
    private const PkgScratchVaddr uint64 = 0x0000008010800000UL

    /// Temporary 8 KB scratch window for mapping `KindApp` shared stdio VMOs during `pkg run`.
    private const PkgStdioMapBase uint64 = 0x0000008010810000UL

    /// Temporary 256 KB streaming chunk VMO window for `NetOpHttpsStreamRead`.
    private const PkgStreamChunkBase uint64 = 0x0000008010900000UL

    /// Streaming HTTPS chunk byte size (256 KB).
    private const StreamChunkBytes uint64 = 262144UL

    /// Temporary 32 MB window for mapping `.bpkg` archives during `pkg verify` and `pkg sync`.
    private const PkgVerifyMapBase uint64 = 0x0000008016000000UL

    /// Temporary 32 MB destination window for assembling streamed HTTPS `.bpkg` downloads.
    private const PkgDlDestMapBase uint64 = 0x0000008018000000UL

    /// Maximum local developer `.bpkg` pack buffer size (2 MB, matching `PackageServiceHost.HandlePkgPackLocal`).
    private const MaxLocalPackBytes uint64 = 2097152UL

    /// Maximum HTTPS `.bpkg` download size in the interactive console (32 MB, matching `BpkgProtocol.MaxArchiveBytes`).
    private const MaxHttpsBpkgBytes uint64 = 33554432UL

    /// Reusable parsed manifest container for `pkg verify`.
    private var _verifyParsed BpkgParsedManifest = BpkgParsedManifest()

    /// Reusable empty 2,649-byte key buffer for standalone archive signature inspection.
    private var _emptyPub[]uint8 = [2649]uint8{}

    /// Executes the `pkg` noun (`list`, `info`, `install`, `upgrade`, `remove`, `verify`, `pack`, `keys`, `run`).
    /// @param exec Owning CommandExecutor providing SUP.DIR, FS.ROOT, and path resolution helpers.
    /// @param line Input ASCII command line buffer.
    /// @param st Parsed command stage.
    /// @param result Reusable output table populated with structured package metadata or diagnostics.
    public func Execute(exec CommandExecutor, line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        let hasVerb = st.VerbTok >= 0
        let vOff = if hasVerb {
            st.TokOffs[st.VerbTok]
        } else {
            0
        }
        let vLen = if hasVerb {
            st.TokLens[st.VerbTok]
        } else {
            0
        }

        if !hasVerb || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "list") {
            ExecuteList(exec, result)
            return
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "info") {
            ExecuteInfo(exec, line, st, result)
            return
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "install") || TextBuf.EqualsIgnoreCase(
            line,
            vOff,
            vLen,
            "upgrade"
        ) {
            ExecuteInstallOrUpgrade(exec, line, st, result)
            return
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "remove") {
            ExecuteRemove(exec, line, st, result)
            return
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "verify") {
            ExecuteVerify(exec, line, st, result)
            return
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "pack") {
            ExecutePack(exec, line, st, result)
            return
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "keys") {
            ExecuteKeys(exec, result)
            return
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "run") {
            ExecuteRun(exec, line, st, result)
            return
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "sync") {
            ExecuteSync(exec, line, st, result)
            return
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "search") {
            ExecuteSearch(exec, line, st, result)
            return
        }

        result.SetError(
            "Unknown pkg verb. Try: list, info, sync, search, install, upgrade, remove, verify, pack, keys, run"
        )
    }

    /// Executes `pkg run <publisher.name> [args...]` launching an installed foreground native `KindApp` with an 8 KB stdio VMO.
    /// @param exec Owning CommandExecutor.
    /// @param line Input command line buffer.
    /// @param st Parsed command stage carrying the package ID and trailing CLI arguments.
    /// @param result Output text or error result populated with captured stdout or fault diagnostics.
    private func ExecuteRun(exec CommandExecutor, line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        if st.TargetTok < 0 {
            result.SetError("Usage: pkg run <publisher.name> [args...]")
            return
        }
        let tOff = st.TokOffs[st.TargetTok]
        let tLen = st.TokLens[st.TargetTok]
        if tLen < 3 || tLen > 47 || !SipServiceProtocol.WriteRingPathSlice(exec.Ctx.DirRingVaddr, line, tOff, tLen) {
            result.SetError("Invalid package identifier")
            return
        }

        var stdioVmo uint64 = 0UL
        var stdioGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        let createSt = SipAbi.VmoCreate(KindAppStdio.StdioVmoBytes, out stdioVmo)
        if createSt != 0L {
            result.SetError("Failed to allocate KindApp stdio VMO")
            return
        }
        let mapRwSt = SipAbi.VmoMap(
            0UL,
            stdioVmo,
            PkgStdioMapBase,
            0UL,
            KindAppStdio.StdioVmoBytes,
            SipAbi.ProtReadWrite,
            out mapped
        )
        if mapRwSt != 0L {
            let _ = SipAbi.CapRevoke(stdioVmo, 1UL)
            result.SetError("Failed to map KindApp stdio VMO")
            return
        }

        KindAppStdio.InitBuffer(PkgStdioMapBase)
        var tokIdx = st.TargetTok + 1
        while tokIdx < st.TokenCount {
            let _ = KindAppStdio.AppendArgSlice(PkgStdioMapBase, line, st.TokOffs[tokIdx], st.TokLens[tokIdx])
            tokIdx = tokIdx + 1
        }
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, stdioVmo, PkgStdioMapBase, 0UL, KindAppStdio.StdioVmoBytes)

        let grantSt = SipAbi.VmoGrant(stdioVmo, rwGrant, out stdioGrant)
        if grantSt != 0L || !SipServiceProtocol.SendHandleBlocking(exec.Ctx.DirEp, stdioGrant) {
            if stdioGrant != 0UL {
                let _ = SipAbi.CapRevoke(stdioGrant, 1UL)
            }
            let _ = SipAbi.CapRevoke(stdioVmo, 1UL)
            result.SetError("SUP.DIR KindApp stdio transfer failed")
            return
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let rpcSt = SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.DirEp,
            exec.Ctx.DirRingVaddr,
            BpkgProtocol.DirOpPkgRunApp,
            0U,
            exec.Ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(tLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if rpcSt != SipServiceProtocol.RpcOk {
            let _ = SipAbi.CapRevoke(stdioVmo, 1UL)
            if rpcSt == SipServiceProtocol.RpcErrNotFound {
                result.SetError("Package not installed")
            } else if rpcSt == SipServiceProtocol.RpcErrDenied {
                result.SetError("Package is not a runnable KindApp")
            } else {
                result.SetError("KindApp execution failed")
            }
            return
        }

        let mapRoSt = SipAbi.VmoMap(
            0UL,
            stdioVmo,
            PkgStdioMapBase,
            0UL,
            KindAppStdio.StdioVmoBytes,
            SipAbi.ProtRead,
            out mapped
        )
        if mapRoSt != 0L {
            let _ = SipAbi.CapRevoke(stdioVmo, 1UL)
            result.SetError("Failed to read KindApp output VMO")
            return
        }

        if r2 != 0UL {
            result.Reset(ConsoleTable.KindError)
            if r2 == 0xDEAD071EUL {
                TextBuf.AppendLiteral(result.TextPool, ref result.TextLen, 4096, "KindApp timed out after 5s")
            } else {
                TextBuf.AppendLiteral(result.TextPool, ref result.TextLen, 4096, "KindApp faulted kind=0x")
                TextBuf.AppendHexFixed(result.TextPool, ref result.TextLen, 4096, r2, 8)
                TextBuf.AppendLiteral(result.TextPool, ref result.TextLen, 4096, " addr=0x")
                TextBuf.AppendHexFixed(result.TextPool, ref result.TextLen, 4096, r3, 16)
            }
        } else if r0 != 0UL {
            result.Reset(ConsoleTable.KindError)
            TextBuf.AppendLiteral(result.TextPool, ref result.TextLen, 4096, "KindApp exited with code ")
            TextBuf.AppendU64(result.TextPool, ref result.TextLen, 4096, r0)
            if r1 > 0UL {
                TextBuf.AppendLiteral(result.TextPool, ref result.TextLen, 4096, ": ")
                let copyErr = if r1 > 2048UL {
                    2048
                } else {
                    int32(r1)
                }
                var ei int32 = 0
                while ei < copyErr && result.TextLen < 4096 {
                    let b = SipAbi.ReadU8(PkgStdioMapBase + KindAppStdio.StdoutOffset + uint64(ei))
                    if b != 10U && b != 13U {
                        result.TextPool[result.TextLen] = b
                        result.TextLen = result.TextLen + 1
                    }
                    ei = ei + 1
                }
            }
        } else {
            result.Reset(ConsoleTable.KindText)
            var copyLen = if r1 > 4096UL {
                4096
            } else {
                int32(r1)
            }
            if copyLen > 0 && SipAbi.ReadU8(PkgStdioMapBase + KindAppStdio.StdoutOffset + uint64(copyLen - 1)) == 10U {
                copyLen = copyLen - 1
            }
            var i int32 = 0
            while i < copyLen {
                result.TextPool[i] = SipAbi.ReadU8(PkgStdioMapBase + KindAppStdio.StdoutOffset + uint64(i))
                i = i + 1
            }
            result.TextLen = copyLen
        }

        let _ = SipAbi.VmoUnmap(0UL, stdioVmo, PkgStdioMapBase, 0UL, KindAppStdio.StdioVmoBytes)
        let _ = SipAbi.CapRevoke(stdioVmo, 1UL)
    }

    /// Executes `pkg list` querying Supervisor's installed package registry via `DirOpPkgList`.
    /// @param exec Owning CommandExecutor.
    /// @param result Output structured table.
    private func ExecuteList(exec CommandExecutor, result ConsoleTable) void {
        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("id", false)
        let _ = result.AddColumn("version", false)
        let _ = result.AddColumn("kind", false)
        let _ = result.AddColumn("tier", false)
        let _ = result.AddColumn("service", false)
        let _ = result.AddColumn("caps", false)

        let listVmoBytes uint64 = 32768UL
        var outVmo uint64 = 0UL
        var outGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(listVmoBytes, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, rwGrant, out outGrant) != 0L {
            if outVmo != 0UL {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
            }
            result.SetError("Failed to allocate package list VMO")
            return
        }
        if !SipServiceProtocol.SendHandleBlocking(exec.Ctx.DirEp, outGrant) {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            result.SetError("SUP.DIR handle transfer failed")
            return
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.DirEp,
            exec.Ctx.DirRingVaddr,
            BpkgProtocol.DirOpPkgList,
            0U,
            exec.Ctx.AllocReqId(),
            listVmoBytes,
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
        var mapped uint64 = 0UL
        if st != SipServiceProtocol.RpcOk || SipAbi.VmoMap(
            0UL,
            outVmo,
            PkgScratchVaddr,
            0UL,
            listVmoBytes,
            SipAbi.ProtRead,
            out mapped
        ) != 0L {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            result.SetError("Package listing failed")
            return
        }

        let tmp = [128]uint8{}
        var i uint64 = 0UL
        while i < r0 && i < 256UL {
            let rec = PkgScratchVaddr + (i * BpkgProtocol.PkgListRecordBytes)
            let tier = SipAbi.ReadU32(rec + 0x00UL)
            let kind = SipAbi.ReadU32(rec + 0x04UL)
            let svcTag = SipAbi.ReadU64(rec + 0x08UL)
            let caps = SipAbi.ReadU32(rec + 0x10UL)
            let idLen = int32(SipAbi.ReadU16(rec + 0x20UL))
            let verLen = int32(SipAbi.ReadU16(rec + 0x22UL))
            let row = result.AddRow()
            if row >= 0 {
                ReadMemSlice(rec + 0x28UL, tmp, idLen, 48)
                result.SetCellSlice(row, 0, tmp, 0, idLen, 0UL)
                ReadMemSlice(rec + 0x58UL, tmp, verLen, 24)
                result.SetCellSlice(row, 1, tmp, 0, verLen, 0UL)
                result.SetCellLiteral(row, 2, KindLabel(kind), uint64(kind))
                result.SetCellLiteral(row, 3, TierLabel(tier), uint64(tier))
                if svcTag != 0UL {
                    var tLen int32 = 0
                    TextBuf.AppendTag8(tmp, ref tLen, 128, svcTag)
                    result.SetCellSlice(row, 4, tmp, 0, tLen, svcTag)
                } else {
                    result.SetCellLiteral(row, 4, "-", 0UL)
                }
                var cLen int32 = 0
                BpkgArchiveAndManifest.FormatCapabilitiesCsv(caps, tmp, ref cLen, 128)
                result.SetCellSlice(row, 5, tmp, 0, cLen, uint64(caps))
            }
            i = i + 1UL
        }

        let _ = SipAbi.VmoUnmap(0UL, outVmo, PkgScratchVaddr, 0UL, listVmoBytes)
        let _ = SipAbi.CapRevoke(outVmo, 1UL)
    }

    /// Executes `pkg info <id>` displaying grant metadata, hybrid signer fingerprint, capabilities, and active service telemetry.
    /// @param exec Owning CommandExecutor.
    /// @param line Input command line buffer.
    /// @param st Parsed command stage.
    /// @param result Output key-value table.
    private func ExecuteInfo(exec CommandExecutor, line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        if st.TargetTok < 0 {
            result.SetError("Usage: pkg info <publisher.name>")
            return
        }
        let tOff = st.TokOffs[st.TargetTok]
        let tLen = st.TokLens[st.TargetTok]
        if tLen < 3 || tLen > 47 || !SipServiceProtocol.WriteRingPathSlice(exec.Ctx.DirRingVaddr, line, tOff, tLen) {
            result.SetError("Invalid package identifier")
            return
        }
        var outVmo uint64 = 0UL
        var outGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, rwGrant, out outGrant) != 0L {
            if outVmo != 0UL {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
            }
            result.SetError("Failed to allocate pkg info VMO")
            return
        }
        if !SipServiceProtocol.SendHandleBlocking(exec.Ctx.DirEp, outGrant) {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            result.SetError("SUP.DIR transfer failed")
            return
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let rpcSt = SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.DirEp,
            exec.Ctx.DirRingVaddr,
            BpkgProtocol.DirOpPkgInfo,
            0U,
            exec.Ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(tLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        var mapped uint64 = 0UL
        if rpcSt != SipServiceProtocol.RpcOk || SipAbi.VmoMap(
            0UL,
            outVmo,
            PkgScratchVaddr,
            0UL,
            4096UL,
            SipAbi.ProtRead,
            out mapped
        ) != 0L {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            result.SetError("Package not installed")
            return
        }

        let tier = SipAbi.ReadU32(PkgScratchVaddr + 0x08UL)
        let kind = SipAbi.ReadU32(PkgScratchVaddr + 0x0CUL)
        let svcTag = SipAbi.ReadU64(PkgScratchVaddr + 0x10UL)
        let autoStart = SipAbi.ReadU32(PkgScratchVaddr + 0x18UL)
        let caps = SipAbi.ReadU32(PkgScratchVaddr + 0x1CUL)
        let signerFp = SipAbi.ReadU64(PkgScratchVaddr + 0x20UL)
        let idLen = int32(SipAbi.ReadU16(PkgScratchVaddr + 0x28UL))
        let verLen = int32(SipAbi.ReadU16(PkgScratchVaddr + 0x2CUL))

        let tmp = [128]uint8{}
        result.Reset(ConsoleTable.KindKeyValue)
        let _ = result.AddColumn("field", false)
        let _ = result.AddColumn("value", false)

        ReadMemSlice(PkgScratchVaddr + 0x40UL, tmp, idLen, 48)
        AddKvSlice(result, "id", tmp, 0, idLen)
        ReadMemSlice(PkgScratchVaddr + 0x88UL, tmp, verLen, 24)
        AddKvSlice(result, "version", tmp, 0, verLen)
        AddKvLiteral(result, "kind", KindLabel(kind))
        AddKvLiteral(result, "tier", TierLabel(tier))
        AddKvHex(result, "signer_fp", signerFp, 16)
        if svcTag != 0UL {
            var tagLen int32 = 0
            TextBuf.AppendTag8(tmp, ref tagLen, 128, svcTag)
            AddKvSlice(result, "service_tag", tmp, 0, tagLen)
            let svcOnline = r0 & 0xFFFFFFFFUL
            let svcRestarts = r0 >> 32
            AddKvLiteral(
                result,
                "service_state",
                if svcOnline != 0UL {
                    "online"
                } else {
                    "stopped"
                }
            )
            AddKvU64(result, "restarts", svcRestarts)
            AddKvU64(result, "sessions", r1)
        }
        AddKvLiteral(
            result,
            "auto_start",
            if autoStart != 0U {
                "true"
            } else {
                "false"
            }
        )
        var capLen int32 = 0
        BpkgArchiveAndManifest.FormatCapabilitiesCsv(caps, tmp, ref capLen, 128)
        AddKvSlice(result, "capabilities", tmp, 0, capLen)

        let _ = SipAbi.VmoUnmap(0UL, outVmo, PkgScratchVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(outVmo, 1UL)
    }

    /// Executes `pkg install|upgrade <path|https://url|gh:owner/repo[@tag][/asset]> [approve:caps]`, fetching over TLS 1.3 when given an HTTPS or GitHub release specifier and installing via `DirOpPkgInstall`.
    /// @param exec Owning CommandExecutor.
    /// @param line Input command line buffer.
    /// @param st Parsed command stage.
    /// @param result Output key-value table or explicit verification error.
    private func ExecuteInstallOrUpgrade(
        exec CommandExecutor,
        line[]uint8,
        st ParsedCommandStage,
        result ConsoleTable
    ) void {
        if st.TargetTok < 0 {
            result.SetError("Usage: pkg install|upgrade <path|https://url|gh:owner/repo[@tag][/asset]> [approve:caps]")
            return
        }
        let tOff = st.TokOffs[st.TargetTok]
        let tLen = st.TokLens[st.TargetTok]

        var flags uint32 = 0U
        var appOff int32 = 0
        var appLen int32 = 0
        if st.TryGetOption(line, "approve", out appOff, out appLen) {
            if TextBuf.EqualsIgnoreCase(line, appOff, appLen, "caps") || TextBuf.EqualsIgnoreCase(
                line,
                appOff,
                appLen,
                "yes"
            ) {
                flags = flags | BpkgProtocol.PkgFlagApproveCapDiff
            }
        }

        var bpkgVmo uint64 = 0UL
        var bpkgBytes uint64 = 0UL
        let isHttps = tLen > 8 && TextBuf.EqualsIgnoreCase(line, tOff, 8, "https://")
        let isGhShort = (tLen > 3 && TextBuf.EqualsIgnoreCase(line, tOff, 3, "gh:")) ||
            (tLen > 7 && TextBuf.EqualsIgnoreCase(line, tOff, 7, "github:"))
        if isHttps {
            if !DownloadHttpsBpkg(exec, line, tOff, tLen, result, out bpkgVmo, out bpkgBytes) {
                return
            }
        } else if isGhShort {
            let ghUrlBuf = [512]uint8{}
            var ghUrlLen int32 = 0
            if !TryResolveGitHubPackageUrl(line, tOff, tLen, ghUrlBuf, out ghUrlLen) {
                result.SetError("Invalid GitHub package reference (expected gh:owner/repo[@tag][/asset.bpkg])")
                return
            }
            if !DownloadHttpsBpkg(exec, ghUrlBuf, 0, ghUrlLen, result, out bpkgVmo, out bpkgBytes) {
                return
            }
        } else {
            var pIno uint32 = 0U
            var ino uint32 = 0U
            var k uint32 = 0U
            var fLen uint64 = 0UL
            var lOff int32 = 0
            var lLen int32 = 0
            if exec.ResolvePathUtf8(line, tOff, tLen, out pIno, out ino, out k, out fLen, out lOff, out lLen) &&
                ino != 0U &&
                k == 2U {
                if !FsRootClient.FsReadRoVmo(exec.Ctx, ino, out bpkgVmo, out bpkgBytes) || bpkgVmo == 0UL {
                    result.SetError("Failed to open package archive VMO from FS.ROOT")
                    return
                }
            } else {
                let urlBuf = [256]uint8{}
                var urlLen int32 = 0
                if ResolveCatalogPackageUrl(exec, line, tOff, tLen, urlBuf, out urlLen) {
                    if !DownloadHttpsBpkg(exec, urlBuf, 0, urlLen, result, out bpkgVmo, out bpkgBytes) {
                        return
                    }
                } else {
                    result.SetError("Package archive file not found on BasaltFS or synced catalog")
                    return
                }
            }
        }

        var roGrant uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(bpkgVmo, roRights, out roGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(
            exec.Ctx.DirEp,
            roGrant
        ) {
            if roGrant != 0UL {
                let _ = SipAbi.CapRevoke(roGrant, 1UL)
            }
            let _ = SipAbi.CapRevoke(bpkgVmo, 1UL)
            result.SetError("Failed to transfer package archive VMO to Supervisor")
            return
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let rpcSt = SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.DirEp,
            exec.Ctx.DirRingVaddr,
            BpkgProtocol.DirOpPkgInstall,
            flags,
            exec.Ctx.AllocReqId(),
            bpkgBytes,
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
        let _ = SipAbi.CapRevoke(bpkgVmo, 1UL)

        if rpcSt != SipServiceProtocol.RpcOk {
            FormatInstallError(rpcSt, uint32(r0), result)
            return
        }

        exec.RefreshStatusTelemetry()
        let tmp = [128]uint8{}
        result.Reset(ConsoleTable.KindKeyValue)
        let _ = result.AddColumn("field", false)
        let _ = result.AddColumn("value", false)
        AddKvLiteral(result, "status", "installed")
        AddKvLiteral(result, "tier", TierLabel(uint32(r0)))
        AddKvLiteral(result, "kind", KindLabel(uint32(r1)))
        AddKvU64(result, "archive_bytes", bpkgBytes)
        if r2 != 0UL {
            var tagLen int32 = 0
            TextBuf.AppendTag8(tmp, ref tagLen, 128, r2)
            AddKvSlice(result, "service_tag", tmp, 0, tagLen)
        }
        var cLen int32 = 0
        BpkgArchiveAndManifest.FormatCapabilitiesCsv(uint32(r3), tmp, ref cLen, 128)
        AddKvSlice(result, "capabilities", tmp, 0, cLen)
    }

    /// Executes `pkg remove <id> [purge:data]` stopping and removing the installed package via `DirOpPkgRemove`.
    /// @param exec Owning CommandExecutor.
    /// @param line Input command line buffer.
    /// @param st Parsed command stage.
    /// @param result Output text or error.
    private func ExecuteRemove(exec CommandExecutor, line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        if st.TargetTok < 0 {
            result.SetError("Usage: pkg remove <publisher.name> [purge:data]")
            return
        }
        let tOff = st.TokOffs[st.TargetTok]
        let tLen = st.TokLens[st.TargetTok]
        if tLen < 3 || tLen > 47 || !SipServiceProtocol.WriteRingPathSlice(exec.Ctx.DirRingVaddr, line, tOff, tLen) {
            result.SetError("Invalid package identifier")
            return
        }
        var flags uint32 = 0U
        var pOff int32 = 0
        var pLen int32 = 0
        if st.TryGetOption(line, "purge", out pOff, out pLen) {
            if TextBuf.EqualsIgnoreCase(line, pOff, pLen, "data") || TextBuf.EqualsIgnoreCase(line, pOff, pLen, "yes") {
                flags = flags | BpkgProtocol.PkgFlagPurgeAppData
            }
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let rpcSt = SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.DirEp,
            exec.Ctx.DirRingVaddr,
            BpkgProtocol.DirOpPkgRemove,
            flags,
            exec.Ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(tLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if rpcSt != SipServiceProtocol.RpcOk {
            result.SetError("Package not installed or removal failed")
            return
        }
        exec.RefreshStatusTelemetry()
        result.SetText("Package stopped and removed cleanly")
    }

    /// Executes `pkg verify <path>` checking `.bpkg` archive SHAKE256 digests, manifest schema, and hybrid Ed448 + ML-DSA-87 (`BSLTSIG1`) signatures without installing.
    /// @param exec Owning CommandExecutor.
    /// @param line Input command line buffer.
    /// @param st Parsed command stage.
    /// @param result Output key-value verification report.
    private func ExecuteVerify(exec CommandExecutor, line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        if st.TargetTok < 0 {
            result.SetError("Usage: pkg verify <bpkg-path>")
            return
        }
        var pIno uint32 = 0U
        var ino uint32 = 0U
        var k uint32 = 0U
        var fLen uint64 = 0UL
        var lOff int32 = 0
        var lLen int32 = 0
        if !exec.ResolvePathUtf8(
            line,
            st.TokOffs[st.TargetTok],
            st.TokLens[st.TargetTok],
            out pIno,
            out ino,
            out k,
            out fLen,
            out lOff,
            out lLen
        ) ||
            ino == 0U ||
            k != 2U {
            result.SetError("Package archive file not found")
            return
        }
        var roVmo uint64 = 0UL
        var bLen uint64 = 0UL
        if !FsRootClient.FsReadRoVmo(exec.Ctx, ino, out roVmo, out bLen) || roVmo == 0UL || bLen > MaxHttpsBpkgBytes {
            if roVmo != 0UL {
                let _ = SipAbi.CapRevoke(roVmo, 1UL)
            }
            result.SetError("Failed to read package archive VMO")
            return
        }
        let mapBytes = (bLen + 4095UL) & 0xFFFFFFFFFFFFF000UL
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, roVmo, PkgVerifyMapBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(roVmo, 1UL)
            result.SetError("Failed to map package archive")
            return
        }

        let archSt = BpkgArchiveAndManifest.ValidateArchiveAndManifest(PkgVerifyMapBase, bLen, _verifyParsed)
        var sigSt = archSt
        if archSt == SipServiceProtocol.RpcOk {
            var rotated = false
            sigSt = BpkgArchiveAndManifest.VerifyHybridSignature(
                PkgVerifyMapBase,
                _verifyParsed,
                0UL,
                false,
                _emptyPub,
                false,
                _emptyPub,
                out rotated
            )
        }
        let _ = SipAbi.VmoUnmap(0UL, roVmo, PkgVerifyMapBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(roVmo, 1UL)

        if sigSt != SipServiceProtocol.RpcOk {
            FormatInstallError(sigSt, 0U, result)
            return
        }
        let tmp = [128]uint8{}
        result.Reset(ConsoleTable.KindKeyValue)
        let _ = result.AddColumn("field", false)
        let _ = result.AddColumn("value", false)
        AddKvLiteral(result, "verified", "ed448+ml-dsa-87")
        AddKvSlice(result, "id", _verifyParsed.Id, 0, _verifyParsed.IdLen)
        AddKvSlice(result, "version", _verifyParsed.Version, 0, _verifyParsed.VersionLen)
        AddKvLiteral(result, "tier", TierLabel(_verifyParsed.Tier))
        AddKvU64(result, "files", uint64(_verifyParsed.FileCount))
        AddKvHex(result, "signer_fp", _verifyParsed.SignerFingerprint64, 16)
        var cLen int32 = 0
        BpkgArchiveAndManifest.FormatCapabilitiesCsv(_verifyParsed.Capabilities, tmp, ref cLen, 128)
        AddKvSlice(result, "capabilities", tmp, 0, cLen)
    }

    /// Executes `pkg pack <exe-path> id:<local.name> [kind:app|service] [tag:SVC.TAG] [caps:storage.app] out:<bpkg-path>` using Supervisor's local developer key.
    /// @param exec Owning CommandExecutor.
    /// @param line Input command line buffer.
    /// @param st Parsed command stage.
    /// @param result Output key-value table.
    private func ExecutePack(exec CommandExecutor, line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        var idOff int32 = 0
        var idLen int32 = 0
        var outOff int32 = 0
        var outLen int32 = 0
        if st.TargetTok < 0 || !st.TryGetOption(line, "id", out idOff, out idLen) || !st.TryGetOption(
            line,
            "out",
            out outOff,
            out outLen
        ) {
            result.SetError(
                "Usage: pkg pack <exe-path> id:local.<name> out:<bpkg-path> [kind:app|service] [tag:SVC.TAG]"
            )
            return
        }
        var pIno uint32 = 0U
        var exeIno uint32 = 0U
        var k uint32 = 0U
        var fLen uint64 = 0UL
        var lOff int32 = 0
        var lLen int32 = 0
        if !exec.ResolvePathUtf8(
            line,
            st.TokOffs[st.TargetTok],
            st.TokLens[st.TargetTok],
            out pIno,
            out exeIno,
            out k,
            out fLen,
            out lOff,
            out lLen
        ) ||
            exeIno == 0U ||
            k != 2U {
            result.SetError("Source executable not found")
            return
        }
        var exeVmo uint64 = 0UL
        var exeBytes uint64 = 0UL
        if !FsRootClient.FsReadRoVmo(exec.Ctx, exeIno, out exeVmo, out exeBytes) || exeVmo == 0UL {
            result.SetError("Failed to open source executable VMO")
            return
        }

        var kind uint32 = BpkgProtocol.KindApp
        var kOff int32 = 0
        var kLen int32 = 0
        if st.TryGetOption(line, "kind", out kOff, out kLen) && TextBuf.EqualsIgnoreCase(line, kOff, kLen, "service") {
            kind = BpkgProtocol.KindService
        }
        var svcTag uint64 = 0UL
        var tagOff int32 = 0
        var tagLen int32 = 0
        if st.TryGetOption(line, "tag", out tagOff, out tagLen) && tagLen > 0 && tagLen <= 8 {
            var b int32 = 0
            while b < tagLen {
                svcTag = svcTag | (uint64(line[tagOff + b]) << (b * 8))
                b = b + 1
            }
        }
        var caps uint32 = BpkgProtocol.CapStorageApp
        var cOff int32 = 0
        var cLen int32 = 0
        if st.TryGetOption(line, "caps", out cOff, out cLen) {
            let parsedFlag = BpkgArchiveAndManifest.ParseCapabilityFlag(line, cOff, cLen)
            if parsedFlag != 0U {
                caps = parsedFlag
            }
        }

        var outVmo uint64 = 0UL
        var outGrant uint64 = 0UL
        var exeGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        let roGrant = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(MaxLocalPackBytes, out outVmo) != 0L || SipAbi.VmoGrant(
            outVmo,
            rwGrant,
            out outGrant
        ) != 0L ||
            SipAbi.VmoGrant(exeVmo, roGrant, out exeGrant) != 0L {
            if outGrant != 0UL {
                let _ = SipAbi.CapRevoke(outGrant, 1UL)
            }
            if exeGrant != 0UL {
                let _ = SipAbi.CapRevoke(exeGrant, 1UL)
            }
            if outVmo != 0UL {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
            }
            let _ = SipAbi.CapRevoke(exeVmo, 1UL)
            result.SetError("Failed to allocate pack VMOs")
            return
        }
        var transferOk = SipServiceProtocol.WriteRingPathSlice(exec.Ctx.DirRingVaddr, line, idOff, idLen)
        if transferOk {
            transferOk = SipServiceProtocol.SendHandleBlocking(exec.Ctx.DirEp, exeGrant)
            if transferOk {
                exeGrant = 0UL
                transferOk = SipServiceProtocol.SendHandleBlocking(exec.Ctx.DirEp, outGrant)
                if transferOk {
                    outGrant = 0UL
                }
            }
        }
        if !transferOk {
            if exeGrant != 0UL {
                let _ = SipAbi.CapRevoke(exeGrant, 1UL)
            }
            if outGrant != 0UL {
                let _ = SipAbi.CapRevoke(outGrant, 1UL)
            }
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            let _ = SipAbi.CapRevoke(exeVmo, 1UL)
            result.SetError("SUP.DIR pack transfer failed")
            return
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let rpcSt = SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.DirEp,
            exec.Ctx.DirRingVaddr,
            BpkgProtocol.DirOpPkgPackLocal,
            0U,
            exec.Ctx.AllocReqId(),
            exeBytes,
            uint64(kind) | (uint64(caps) << 32),
            svcTag,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(idLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(exeVmo, 1UL)
        if rpcSt != SipServiceProtocol.RpcOk || r0 == 0UL {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            FormatInstallError(rpcSt, 0U, result)
            return
        }

        var dstP uint32 = 0U
        var dstI uint32 = 0U
        var dstK uint32 = 0U
        var dstB uint64 = 0UL
        var dOff int32 = 0
        var dLen int32 = 0
        var saved = false
        if exec.ResolvePathUtf8(line, outOff, outLen, out dstP, out dstI, out dstK, out dstB, out dOff, out dLen) &&
            dstP != 0U &&
            dLen > 0 {
            saved = exec.WriteExistingVmoUtf8(dstP, line, outOff + dOff, dLen, outVmo, r0)
        }
        let _ = SipAbi.CapRevoke(outVmo, 1UL)
        if !saved {
            result.SetError("Packed .bpkg succeeded but saving output file failed")
            return
        }

        result.Reset(ConsoleTable.KindKeyValue)
        let _ = result.AddColumn("field", false)
        let _ = result.AddColumn("value", false)
        AddKvSlice(result, "id", line, idOff, idLen)
        AddKvLiteral(result, "tier", "local-dev")
        AddKvU64(result, "bytes", r0)
        AddKvSlice(result, "out", line, outOff, outLen)
    }

    /// Executes `pkg sync [https://...]` downloading a Tier-1 signed `catalog.bpkg` over TLS 1.3, verifying `BSLTSIG1` Ed448 + ML-DSA-87 and anti-rollback stamp, and persisting `/system/catalog/index.tsv`.
    /// @param exec Owning CommandExecutor.
    /// @param line Input command line buffer.
    /// @param st Parsed command stage.
    /// @param result Output key-value sync summary or error.
    private func ExecuteSync(exec CommandExecutor, line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        let urlBuf = [256]uint8{}
        var urlLen int32 = 0
        if st.TargetTok >= 0 {
            let tOff = st.TokOffs[st.TargetTok]
            let tLen = st.TokLens[st.TargetTok]
            if tLen <= 8 || tLen > 255 || !TextBuf.EqualsIgnoreCase(line, tOff, 8, "https://") {
                result.SetError("Usage: pkg sync [https://<host>[:port]/path]")
                return
            }
            var i int32 = 0
            while i < tLen {
                urlBuf[i] = line[tOff + i]
                i = i + 1
            }
            urlLen = tLen
        } else {
            TextBuf.AppendLiteral(urlBuf, ref urlLen, 256, "https://pkg.basalt.os/v1/catalog.bpkg")
        }

        var catVmo uint64 = 0UL
        var catBytes uint64 = 0UL
        if !DownloadHttpsBpkg(exec, urlBuf, 0, urlLen, result, out catVmo, out catBytes) {
            return
        }
        if catBytes > BpkgProtocol.MaxCatalogBytes {
            let _ = SipAbi.CapRevoke(catVmo, 1UL)
            result.SetError("Catalog archive exceeds maximum catalog size")
            return
        }

        let mapBytes = (catBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, catVmo, PkgVerifyMapBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(catVmo, 1UL)
            result.SetError("Failed to map downloaded catalog archive")
            return
        }

        let archSt = BpkgArchiveAndManifest.ValidateArchiveAndManifest(PkgVerifyMapBase, catBytes, _verifyParsed)
        var sigSt = archSt
        if archSt == SipServiceProtocol.RpcOk {
            let stampSec = ReadCatalogStampSec(exec)
            var rotated = false
            sigSt = BpkgArchiveAndManifest.VerifyHybridSignature(
                PkgVerifyMapBase,
                _verifyParsed,
                stampSec,
                false,
                _emptyPub,
                false,
                _emptyPub,
                out rotated
            )
        }
        if sigSt == SipServiceProtocol.RpcOk {
            if _verifyParsed.Tier != BpkgProtocol.TierOfficialRelease || !TextBuf.EqualsIgnoreCase(
                _verifyParsed.Id,
                0,
                _verifyParsed.IdLen,
                "basalt.catalog"
            ) {
                sigSt = BpkgProtocol.RpcErrPkgBadSignature
            }
        }
        if sigSt != SipServiceProtocol.RpcOk {
            let _ = SipAbi.VmoUnmap(0UL, catVmo, PkgVerifyMapBase, 0UL, mapBytes)
            let _ = SipAbi.CapRevoke(catVmo, 1UL)
            FormatInstallError(sigSt, 0U, result)
            return
        }

        let tsvPath = [24]uint8{}
        var tsvPathLen int32 = 0
        TextBuf.AppendLiteral(tsvPath, ref tsvPathLen, 24, "assets/catalog.tsv")
        let tsvIdx = BpkgArchiveAndManifest.FindEntryByPath(
            PkgVerifyMapBase,
            _verifyParsed.FileCount,
            tsvPath,
            tsvPathLen
        )
        if tsvIdx < 0 {
            let _ = SipAbi.VmoUnmap(0UL, catVmo, PkgVerifyMapBase, 0UL, mapBytes)
            let _ = SipAbi.CapRevoke(catVmo, 1UL)
            result.SetError("Catalog archive missing assets/catalog.tsv")
            return
        }
        let ent = PkgVerifyMapBase + BpkgProtocol.HeaderBytes + (uint64(tsvIdx) * BpkgProtocol.DirEntryBytes)
        let tsvOff = SipAbi.ReadU64(ent + 0x00UL)
        let tsvLen = SipAbi.ReadU64(ent + 0x08UL)
        if tsvLen == 0UL || tsvLen > 65536UL {
            let _ = SipAbi.VmoUnmap(0UL, catVmo, PkgVerifyMapBase, 0UL, mapBytes)
            let _ = SipAbi.CapRevoke(catVmo, 1UL)
            result.SetError("Catalog index empty or oversized")
            return
        }

        var entryCount uint64 = 0UL
        var ti uint64 = 0UL
        while ti < tsvLen {
            if SipAbi.ReadU8(PkgVerifyMapBase + tsvOff + ti) == 10U {
                entryCount = entryCount + 1UL
            }
            ti = ti + 1UL
        }

        let saved = PersistCatalogIndexAndStamp(exec, PkgVerifyMapBase + tsvOff, tsvLen, _verifyParsed.TimestampUnixSec)
        let _ = SipAbi.VmoUnmap(0UL, catVmo, PkgVerifyMapBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(catVmo, 1UL)
        if !saved {
            result.SetError("Verified catalog but failed to save /system/catalog/index.tsv")
            return
        }

        result.Reset(ConsoleTable.KindKeyValue)
        let _ = result.AddColumn("field", false)
        let _ = result.AddColumn("value", false)
        AddKvLiteral(result, "status", "synced")
        AddKvLiteral(result, "verified", "tier1-ed448+ml-dsa-87")
        AddKvU64(result, "entries", entryCount)
        AddKvU64(result, "timestamp", _verifyParsed.TimestampUnixSec)
    }

    /// Executes `pkg search [query]` querying the verified local catalog cache `/system/catalog/index.tsv`.
    /// @param exec Owning CommandExecutor.
    /// @param line Input command line buffer.
    /// @param st Parsed command stage.
    /// @param result Output structured search result table.
    private func ExecuteSearch(exec CommandExecutor, line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        var catVmo uint64 = 0UL
        var catLen uint64 = 0UL
        if !ReadCatalogIndexVmo(exec, out catVmo, out catLen) {
            result.SetError("Catalog not synced. Run: pkg sync")
            return
        }
        let mapBytes = (catLen + 4095UL) & 0xFFFFFFFFFFFFF000UL
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, catVmo, PkgVerifyMapBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(catVmo, 1UL)
            result.SetError("Failed to map catalog index")
            return
        }

        let hasQuery = st.TargetTok >= 0
        let qOff = if hasQuery {
            st.TokOffs[st.TargetTok]
        } else {
            0
        }
        let qLen = if hasQuery {
            st.TokLens[st.TargetTok]
        } else {
            0
        }

        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("id", false)
        let _ = result.AddColumn("version", false)
        let _ = result.AddColumn("tier", false)
        let _ = result.AddColumn("kind", false)
        let _ = result.AddColumn("description", false)

        let rowBuf = [256]uint8{}
        var pos uint64 = 0UL
        while pos < catLen {
            var lineLen int32 = 0
            while pos < catLen && lineLen < 255 {
                let ch = SipAbi.ReadU8(PkgVerifyMapBase + pos)
                pos = pos + 1UL
                if ch == 10U {
                    break
                }
                if ch != 13U {
                    rowBuf[lineLen] = ch
                    lineLen = lineLen + 1
                }
            }
            if lineLen < 5 {
                continue
            }
            let fOff = [6]int32{}
            let fLen = [6]int32{}
            if ParseCatalogTsvLine(rowBuf, lineLen, fOff, fLen) < 6 {
                continue
            }
            if hasQuery &&
                !SliceContainsIgnoreCase(rowBuf, fOff[0], fLen[0], line, qOff, qLen) &&
                !SliceContainsIgnoreCase(rowBuf, fOff[5], fLen[5], line, qOff, qLen) {
                continue
            }
            let row = result.AddRow()
            if row >= 0 {
                result.SetCellSlice(row, 0, rowBuf, fOff[0], fLen[0], 0UL)
                result.SetCellSlice(row, 1, rowBuf, fOff[1], fLen[1], 0UL)
                result.SetCellSlice(row, 2, rowBuf, fOff[2], fLen[2], 0UL)
                result.SetCellSlice(row, 3, rowBuf, fOff[3], fLen[3], 0UL)
                result.SetCellSlice(row, 4, rowBuf, fOff[5], fLen[5], 0UL)
            }
        }

        let _ = SipAbi.VmoUnmap(0UL, catVmo, PkgVerifyMapBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(catVmo, 1UL)
    }

    /// Resolves a `<publisher>.<name>` package ID against `/system/catalog/index.tsv` into a full `https://pkg.basalt.os/...` URL.
    /// @param exec Owning CommandExecutor.
    /// @param idBuf Source buffer containing the package ID.
    /// @param idOff Starting offset of package ID.
    /// @param idLen Byte length of package ID.
    /// @param outUrlBuf Destination buffer receiving the resolved `https://` URL.
    /// @param outUrlLen Receives resolved URL byte length.
    /// @returns True when the package ID was found in the synced catalog.
    private func ResolveCatalogPackageUrl(
        exec CommandExecutor,
        idBuf[]uint8,
        idOff int32,
        idLen int32,
        outUrlBuf[]uint8,
        out outUrlLen int32
    ) bool {
        outUrlLen = 0
        var catVmo uint64 = 0UL
        var catLen uint64 = 0UL
        if !ReadCatalogIndexVmo(exec, out catVmo, out catLen) {
            return false
        }
        let mapBytes = (catLen + 4095UL) & 0xFFFFFFFFFFFFF000UL
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, catVmo, PkgVerifyMapBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(catVmo, 1UL)
            return false
        }

        let rowBuf = [256]uint8{}
        var found = false
        var pos uint64 = 0UL
        while pos < catLen && !found {
            var lineLen int32 = 0
            while pos < catLen && lineLen < 255 {
                let ch = SipAbi.ReadU8(PkgVerifyMapBase + pos)
                pos = pos + 1UL
                if ch == 10U {
                    break
                }
                if ch != 13U {
                    rowBuf[lineLen] = ch
                    lineLen = lineLen + 1
                }
            }
            let fOff = [6]int32{}
            let fLen = [6]int32{}
            if ParseCatalogTsvLine(rowBuf, lineLen, fOff, fLen) >= 5 &&
                SlicesEqualIgnoreCase(rowBuf, fOff[0], fLen[0], idBuf, idOff, idLen) {
                var uLen int32 = 0
                if fLen[4] > 8 && TextBuf.EqualsIgnoreCase(rowBuf, fOff[4], 8, "https://") {
                    TextBuf.AppendSlice(outUrlBuf, ref uLen, 256, rowBuf, fOff[4], fLen[4])
                } else {
                    TextBuf.AppendLiteral(outUrlBuf, ref uLen, 256, "https://pkg.basalt.os")
                    TextBuf.AppendSlice(outUrlBuf, ref uLen, 256, rowBuf, fOff[4], fLen[4])
                }
                outUrlLen = uLen
                found = true
            }
        }

        let _ = SipAbi.VmoUnmap(0UL, catVmo, PkgVerifyMapBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(catVmo, 1UL)
        return found
    }

    /// Reads the monotonic 8-byte catalog anti-rollback timestamp from `/system/keys/catalog.stamp` (returns 0 if absent).
    /// @param exec Owning CommandExecutor.
    /// @returns Persisted UNIX timestamp in seconds, or 0.
    private func ReadCatalogStampSec(exec CommandExecutor) uint64 {
        RecoverPendingCatalogTransaction(exec)
        let pBuf = [32]uint8{}
        var pLen int32 = 0
        TextBuf.AppendLiteral(pBuf, ref pLen, 32, "/system/keys/catalog.stamp")
        var pIno uint32 = 0U
        var ino uint32 = 0U
        var k uint32 = 0U
        var b uint64 = 0UL
        var lOff int32 = 0
        var lLen int32 = 0
        if !exec.ResolvePathUtf8(pBuf, 0, pLen, out pIno, out ino, out k, out b, out lOff, out lLen) ||
            ino == 0U ||
            k != 2U ||
            b != 8UL {
            return 0UL
        }
        var roVmo uint64 = 0UL
        var fBytes uint64 = 0UL
        if !FsRootClient.FsReadRoVmo(exec.Ctx, ino, out roVmo, out fBytes) || roVmo == 0UL || fBytes != 8UL {
            if roVmo != 0UL {
                let _ = SipAbi.CapRevoke(roVmo, 1UL)
            }
            return 0UL
        }
        var mapped uint64 = 0UL
        var ts uint64 = 0UL
        if SipAbi.VmoMap(0UL, roVmo, PkgScratchVaddr, 0UL, 4096UL, SipAbi.ProtRead, out mapped) == 0L {
            ts = SipAbi.ReadU64(PkgScratchVaddr)
            let _ = SipAbi.VmoUnmap(0UL, roVmo, PkgScratchVaddr, 0UL, 4096UL)
        }
        let _ = SipAbi.CapRevoke(roVmo, 1UL)
        return ts
    }

    /// Persists verified catalog TSV bytes to `/system/catalog/index.tsv` and `/system/keys/catalog.stamp` via a CRC-32-protected transaction journal.
    /// @param exec Owning CommandExecutor.
    /// @param tsvAddr Mapped readable address of `assets/catalog.tsv`.
    /// @param tsvLen Exact byte length of `assets/catalog.tsv`.
    /// @param stampSec Verified Tier-1 snapshot UNIX timestamp.
    /// @returns True when both files and the transaction commit completed durably.
    private func PersistCatalogIndexAndStamp(
        exec CommandExecutor,
        tsvAddr uint64,
        tsvLen uint64,
        stampSec uint64
    ) bool {
        let sysDir = LookupOrMkdirPath(exec, 1U, "system")
        if sysDir == 0U {
            return false
        }
        let catDir = LookupOrMkdirPath(exec, sysDir, "catalog")
        let keysDir = LookupOrMkdirPath(exec, sysDir, "keys")
        if catDir == 0U || keysDir == 0U {
            return false
        }

        let vmoBytes = (tsvLen + 4095UL) & 0xFFFFFFFFFFFFF000UL
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(vmoBytes, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            PkgScratchVaddr,
            0UL,
            vmoBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return false
        }
        SipAbi.MemCopy(PkgScratchVaddr, tsvAddr, tsvLen)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, vmo, PkgScratchVaddr, 0UL, vmoBytes)
        let idxTmp = [24]uint8{}
        var idxTmpLen int32 = 0
        TextBuf.AppendLiteral(idxTmp, ref idxTmpLen, 24, "index.tsv.tmp")
        let okIdx = exec.WriteExistingVmoUtf8(catDir, idxTmp, 0, idxTmpLen, vmo, tsvLen)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        if !okIdx {
            let _ = FsUnlinkChild(exec, catDir, "index.tsv.tmp")
            return false
        }

        var stVmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out stVmo) != 0L || SipAbi.VmoMap(
            0UL,
            stVmo,
            PkgScratchVaddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if stVmo != 0UL {
                let _ = SipAbi.CapRevoke(stVmo, 1UL)
            }
            let _ = FsUnlinkChild(exec, catDir, "index.tsv.tmp")
            return false
        }
        SipAbi.WriteU64(PkgScratchVaddr, stampSec)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, stVmo, PkgScratchVaddr, 0UL, 4096UL)
        let stTmp = [24]uint8{}
        var stTmpLen int32 = 0
        TextBuf.AppendLiteral(stTmp, ref stTmpLen, 24, "catalog.stamp.tmp")
        let okStamp = exec.WriteExistingVmoUtf8(keysDir, stTmp, 0, stTmpLen, stVmo, 8UL)
        let _ = SipAbi.CapRevoke(stVmo, 1UL)
        if !okStamp || !FsSyncVolume(exec) {
            let _ = FsUnlinkChild(exec, catDir, "index.tsv.tmp")
            let _ = FsUnlinkChild(exec, keysDir, "catalog.stamp.tmp")
            let _ = FsSyncVolume(exec)
            return false
        }

        var txVmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out txVmo) != 0L || SipAbi.VmoMap(
            0UL,
            txVmo,
            PkgScratchVaddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if txVmo != 0UL {
                let _ = SipAbi.CapRevoke(txVmo, 1UL)
            }
            let _ = FsUnlinkChild(exec, catDir, "index.tsv.tmp")
            let _ = FsUnlinkChild(exec, keysDir, "catalog.stamp.tmp")
            let _ = FsSyncVolume(exec)
            return false
        }
        let txBytes = [32]uint8{}
        BpkgProtocol.WriteU64Le(txBytes, 0, 0x3130305854544143UL)
        BpkgProtocol.WriteU64Le(txBytes, 8, stampSec)
        BpkgProtocol.WriteU64Le(txBytes, 16, tsvLen)
        let txCrc = ComputeCatalogCrc32(txBytes, 24)
        SipAbi.WriteU64(PkgScratchVaddr + 0UL, BpkgProtocol.ReadU64Le(txBytes, 0))
        SipAbi.WriteU64(PkgScratchVaddr + 8UL, stampSec)
        SipAbi.WriteU64(PkgScratchVaddr + 16UL, tsvLen)
        SipAbi.WriteU32(PkgScratchVaddr + 24UL, txCrc)
        SipAbi.WriteU32(PkgScratchVaddr + 28UL, 0U)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, txVmo, PkgScratchVaddr, 0UL, 4096UL)
        let txTmp = [16]uint8{}
        var txTmpLen int32 = 0
        TextBuf.AppendLiteral(txTmp, ref txTmpLen, 16, ".cattx.tmp")
        let okTxWrite = exec.WriteExistingVmoUtf8(catDir, txTmp, 0, txTmpLen, txVmo, 32UL)
        let _ = SipAbi.CapRevoke(txVmo, 1UL)
        if !okTxWrite ||
            !FsSyncVolume(exec) ||
            !FsRenameChildByName(exec, catDir, ".cattx.tmp", ".cattx.bin") ||
            !FsSyncVolume(exec) {
            let _ = FsUnlinkChild(exec, catDir, ".cattx.tmp")
            let _ = FsUnlinkChild(exec, catDir, "index.tsv.tmp")
            let _ = FsUnlinkChild(exec, keysDir, "catalog.stamp.tmp")
            let _ = FsSyncVolume(exec)
            return false
        }

        return ApplyPendingCatalogTransaction(exec, catDir, keysDir)
    }

    /// Applies a committed catalog transaction by atomically renaming `index.tsv.tmp` and `catalog.stamp.tmp` and clearing `.cattx.bin`.
    /// @param exec Owning CommandExecutor.
    /// @param catDir Inode ID of `/system/catalog`.
    /// @param keysDir Inode ID of `/system/keys`.
    /// @returns True when both files were promoted and synced cleanly.
    private func ApplyPendingCatalogTransaction(exec CommandExecutor, catDir uint32, keysDir uint32) bool {
        if LookupChildInode(exec, catDir, "index.tsv.tmp") != 0U {
            if !FsRenameChildByName(exec, catDir, "index.tsv.tmp", "index.tsv") {
                return false
            }
        }
        if LookupChildInode(exec, keysDir, "catalog.stamp.tmp") != 0U {
            if !FsRenameChildByName(exec, keysDir, "catalog.stamp.tmp", "catalog.stamp") {
                return false
            }
        }
        if !FsSyncVolume(exec) {
            return false
        }
        let _ = FsUnlinkChild(exec, catDir, ".cattx.bin")
        return FsSyncVolume(exec)
    }

    /// Replays a committed `/system/catalog/.cattx.bin` record or removes stray pre-commit catalog `.tmp` files.
    /// @param exec Owning CommandExecutor.
    private func RecoverPendingCatalogTransaction(exec CommandExecutor) void {
        let catPath = [24]uint8{}
        var cLen int32 = 0
        TextBuf.AppendLiteral(catPath, ref cLen, 24, "/system/catalog")
        var pIno uint32 = 0U
        var catDir uint32 = 0U
        var k uint32 = 0U
        var b uint64 = 0UL
        var lOff int32 = 0
        var lLen int32 = 0
        if !exec.ResolvePathUtf8(catPath, 0, cLen, out pIno, out catDir, out k, out b, out lOff, out lLen) ||
            catDir == 0U ||
            k != 1U {
            return
        }
        let keysPath = [16]uint8{}
        var kLen int32 = 0
        TextBuf.AppendLiteral(keysPath, ref kLen, 16, "/system/keys")
        var keysDir uint32 = 0U
        if !exec.ResolvePathUtf8(keysPath, 0, kLen, out pIno, out keysDir, out k, out b, out lOff, out lLen) ||
            keysDir == 0U ||
            k != 1U {
            return
        }
        let txIno = LookupChildInode(exec, catDir, ".cattx.bin")
        if txIno != 0U {
            var roVmo uint64 = 0UL
            var fBytes uint64 = 0UL
            var valid = false
            if FsRootClient.FsReadRoVmo(exec.Ctx, txIno, out roVmo, out fBytes) && roVmo != 0UL && fBytes == 32UL {
                var mapped uint64 = 0UL
                if SipAbi.VmoMap(0UL, roVmo, PkgScratchVaddr, 0UL, 4096UL, SipAbi.ProtRead, out mapped) == 0L {
                    let txBytes = [24]uint8{}
                    var i int32 = 0
                    while i < 24 {
                        txBytes[i] = SipAbi.ReadU8(PkgScratchVaddr + uint64(i))
                        i = i + 1
                    }
                    let magic = SipAbi.ReadU64(PkgScratchVaddr + 0UL)
                    let storedCrc = SipAbi.ReadU32(PkgScratchVaddr + 24UL)
                    if magic == 0x3130305854544143UL && storedCrc == ComputeCatalogCrc32(txBytes, 24) {
                        valid = true
                    }
                    let _ = SipAbi.VmoUnmap(0UL, roVmo, PkgScratchVaddr, 0UL, 4096UL)
                }
            }
            if roVmo != 0UL {
                let _ = SipAbi.CapRevoke(roVmo, 1UL)
            }
            if valid {
                let _ = ApplyPendingCatalogTransaction(exec, catDir, keysDir)
                return
            }
            let _ = FsUnlinkChild(exec, catDir, ".cattx.bin")
        }
        let _ = FsUnlinkChild(exec, catDir, ".cattx.tmp")
        let _ = FsUnlinkChild(exec, catDir, "index.tsv.tmp")
        let _ = FsUnlinkChild(exec, keysDir, "catalog.stamp.tmp")
        let _ = FsSyncVolume(exec)
    }

    /// Computes IEEE 802.3 CRC-32 over <paramref name="len"/> bytes in <paramref name="buf"/>.
    /// @param buf Source byte array.
    /// @param len Exact byte length to checksum.
    /// @returns Computed 32-bit CRC-32 value.
    private func ComputeCatalogCrc32(buf[]uint8, len int32) uint32 {
        var crc uint32 = 0xFFFFFFFFU
        var i int32 = 0
        while i < len {
            crc = crc ^ uint32(buf[i])
            var bit int32 = 0
            while bit < 8 {
                if (crc & 1U) != 0U {
                    crc = (crc >> 1) ^ 0xEDB88320U
                } else {
                    crc = crc >> 1
                }
                bit = bit + 1
            }
            i = i + 1
        }
        return ~crc
    }

    /// Looks up a child entry inode inside <paramref name="parentIno"/> without creating it.
    /// @param exec Owning CommandExecutor.
    /// @param parentIno Parent directory inode ID.
    /// @param name Child filename literal.
    /// @returns Inode ID when present, or 0.
    private func LookupChildInode(exec CommandExecutor, parentIno uint32, name string) uint32 {
        let nameBuf = [32]uint8{}
        var nLen int32 = 0
        TextBuf.AppendLiteral(nameBuf, ref nLen, 32, name)
        if !SipServiceProtocol.WriteRingPathSlice(exec.Ctx.FsRingVaddr, nameBuf, 0, nLen) {
            return 0U
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.FsEp,
            exec.Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpLookupPath,
            SipServiceProtocol.FsFlagRingPath,
            exec.Ctx.AllocReqId(),
            uint64(parentIno),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        return if st == SipServiceProtocol.RpcOk {
            uint32(r0)
        } else {
            0U
        }
    }

    /// Atomically renames <paramref name="srcName"/> to <paramref name="dstName"/> inside <paramref name="dirIno"/> replacing any existing regular file.
    /// @param exec Owning CommandExecutor.
    /// @param dirIno Parent directory inode ID.
    /// @param srcName Existing source filename.
    /// @param dstName Destination filename.
    /// @returns True on success.
    private func FsRenameChildByName(exec CommandExecutor, dirIno uint32, srcName string, dstName string) bool {
        let srcIno = LookupChildInode(exec, dirIno, srcName)
        if srcIno == 0U {
            return false
        }
        let dstBuf = [32]uint8{}
        var dLen int32 = 0
        TextBuf.AppendLiteral(dstBuf, ref dLen, 32, dstName)
        if !SipServiceProtocol.WriteRingPathSlice(exec.Ctx.FsRingVaddr, dstBuf, 0, dLen) {
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        return SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.FsEp,
            exec.Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRename,
            SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagReplaceExisting | SipServiceProtocol.FsFlagNoSync,
            exec.Ctx.AllocReqId(),
            uint64(srcIno),
            uint64(dirIno),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(dLen),
            out r0,
            out r1,
            out r2,
            out r3
        ) == SipServiceProtocol.RpcOk
    }

    /// Unlinks <paramref name="name"/> under <paramref name="dirIno"/> if present.
    /// @param exec Owning CommandExecutor.
    /// @param dirIno Parent directory inode ID.
    /// @param name Filename literal to remove.
    /// @returns True on success.
    private func FsUnlinkChild(exec CommandExecutor, dirIno uint32, name string) bool {
        let nameBuf = [32]uint8{}
        var nLen int32 = 0
        TextBuf.AppendLiteral(nameBuf, ref nLen, 32, name)
        if !SipServiceProtocol.WriteRingPathSlice(exec.Ctx.FsRingVaddr, nameBuf, 0, nLen) {
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        return SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.FsEp,
            exec.Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpUnlink,
            SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagNoSync,
            exec.Ctx.AllocReqId(),
            uint64(dirIno),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        ) == SipServiceProtocol.RpcOk
    }

    /// Flushes BasaltFS pending transactions cleanly to disk.
    /// @param exec Owning CommandExecutor.
    /// @returns True when FsOpSyncVolume succeeded.
    private func FsSyncVolume(exec CommandExecutor) bool {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        return SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.FsEp,
            exec.Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSyncVolume,
            0U,
            exec.Ctx.AllocReqId(),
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
    }

    /// Looks up or creates a child subdirectory named <paramref name="name"/> under <paramref name="parentIno"/>.
    /// @param exec Owning CommandExecutor.
    /// @param parentIno Parent directory inode.
    /// @param name Subdirectory name literal.
    /// @returns Directory inode ID, or 0 on error.
    private func LookupOrMkdirPath(exec CommandExecutor, parentIno uint32, name string) uint32 {
        let nameBuf = [32]uint8{}
        var nLen int32 = 0
        TextBuf.AppendLiteral(nameBuf, ref nLen, 32, name)
        if !SipServiceProtocol.WriteRingPathSlice(exec.Ctx.FsRingVaddr, nameBuf, 0, nLen) {
            return 0U
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let lSt = SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.FsEp,
            exec.Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpLookupPath,
            SipServiceProtocol.FsFlagRingPath,
            exec.Ctx.AllocReqId(),
            uint64(parentIno),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if lSt == SipServiceProtocol.RpcOk && r0 != 0UL {
            return uint32(r0)
        }
        let mSt = SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.FsEp,
            exec.Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpMkdir,
            SipServiceProtocol.FsFlagRingPath,
            exec.Ctx.AllocReqId(),
            uint64(parentIno),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if mSt == SipServiceProtocol.RpcOk && r0 != 0UL {
            return uint32(r0)
        }
        return 0U
    }

    /// Opens `/system/catalog/index.tsv` as a read-only VMO handle from FS.ROOT.
    /// @param exec Owning CommandExecutor.
    /// @param outVmo Receives read-only VMO handle.
    /// @param outBytes Receives exact file byte length.
    /// @returns True when present and readable.
    private func ReadCatalogIndexVmo(exec CommandExecutor, out outVmo uint64, out outBytes uint64) bool {
        RecoverPendingCatalogTransaction(exec)
        outVmo = 0UL
        outBytes = 0UL
        let pBuf = [32]uint8{}
        var pLen int32 = 0
        TextBuf.AppendLiteral(pBuf, ref pLen, 32, "/system/catalog/index.tsv")
        var pIno uint32 = 0U
        var ino uint32 = 0U
        var k uint32 = 0U
        var b uint64 = 0UL
        var lOff int32 = 0
        var lLen int32 = 0
        if !exec.ResolvePathUtf8(pBuf, 0, pLen, out pIno, out ino, out k, out b, out lOff, out lLen) ||
            ino == 0U ||
            k != 2U ||
            b == 0UL ||
            b > 65536UL {
            return false
        }
        return FsRootClient.FsReadRoVmo(exec.Ctx, ino, out outVmo, out outBytes) && outVmo != 0UL && outBytes > 0UL
    }

    /// Splits a tab-separated catalog TSV line into up to 6 field offset/length pairs.
    /// @param buf Line byte buffer.
    /// @param len Line byte length.
    /// @param outOffs Destination field start offset array (length 6).
    /// @param outLens Destination field length array (length 6).
    /// @returns Number of parsed tab-separated fields.
    private func ParseCatalogTsvLine(buf[]uint8, len int32, outOffs[]int32, outLens[]int32) int32 {
        var count int32 = 0
        var start int32 = 0
        var i int32 = 0
        while i <= len && count < 6 {
            if i == len || buf[i] == 9U {
                outOffs[count] = start
                outLens[count] = i - start
                count = count + 1
                start = i + 1
            }
            i = i + 1
        }
        return count
    }

    /// Case-insensitively checks exact equality of two byte slices.
    /// @param a First buffer.
    /// @param aOff Offset in <paramref name="a"/>.
    /// @param aLen Length in <paramref name="a"/>.
    /// @param b Second buffer.
    /// @param bOff Offset in <paramref name="b"/>.
    /// @param bLen Length in <paramref name="b"/>.
    /// @returns True when equal ignoring ASCII case.
    private func SlicesEqualIgnoreCase(a[]uint8, aOff int32, aLen int32, b[]uint8, bOff int32, bLen int32) bool {
        if aLen != bLen {
            return false
        }
        var i int32 = 0
        while i < aLen {
            var ca = a[aOff + i]
            var cb = b[bOff + i]
            if ca >= 65U && ca <= 90U {
                ca = uint8(uint32(ca) + 32U)
            }
            if cb >= 65U && cb <= 90U {
                cb = uint8(uint32(cb) + 32U)
            }
            if ca != cb {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Case-insensitively checks whether slice <paramref name="hay"/> contains <paramref name="needle"/>.
    /// @param hay Haystack buffer.
    /// @param hOff Haystack offset.
    /// @param hLen Haystack length.
    /// @param needle Needle buffer.
    /// @param nOff Needle offset.
    /// @param nLen Needle length.
    /// @returns True when found.
    private func SliceContainsIgnoreCase(
        hay[]uint8,
        hOff int32,
        hLen int32,
        needle[]uint8,
        nOff int32,
        nLen int32
    ) bool {
        if nLen == 0 {
            return true
        }
        if hLen < nLen {
            return false
        }
        var i int32 = 0
        while (i + nLen) <= hLen {
            if SlicesEqualIgnoreCase(hay, hOff + i, nLen, needle, nOff, nLen) {
                return true
            }
            i = i + 1
        }
        return false
    }

    /// Executes `pkg keys` listing trusted root, local-dev, anti-rollback stamp, and pinned publisher keys in `/system/keys`.
    /// @param exec Owning CommandExecutor.
    /// @param result Output directory table.
    private func ExecuteKeys(exec CommandExecutor, result ConsoleTable) void {
        let pathBuf = [16]uint8{}
        var pLen int32 = 0
        TextBuf.AppendLiteral(pathBuf, ref pLen, 16, "/system/keys")
        var pIno uint32 = 0U
        var ino uint32 = 0U
        var k uint32 = 0U
        var b uint64 = 0UL
        var lOff int32 = 0
        var lLen int32 = 0
        if !exec.ResolvePathUtf8(pathBuf, 0, pLen, out pIno, out ino, out k, out b, out lOff, out lLen) ||
            ino == 0U ||
            k != 1U {
            result.SetError("/system/keys directory not found")
            return
        }
        exec.PopulateFileList(ino, result)
    }

    /// Downloads a `.bpkg` archive (up to 32 MB) over streamed TLS 1.3 HTTPS via NET.IP directly into a freshly allocated VMO.
    /// @param exec Owning CommandExecutor.
    /// @param line Source command line buffer.
    /// @param uOff URL starting offset.
    /// @param uLen URL byte length.
    /// @param result Error output table populated on failure.
    /// @param outVmo Receives root VMO handle holding the downloaded `.bpkg` bytes.
    /// @param outBytes Receives exact downloaded byte length.
    /// @returns True on HTTP 200 verified TLS 1.3 download.
    public func DownloadHttpsBpkg(
        exec CommandExecutor,
        line[]uint8,
        uOff int32,
        uLen int32,
        result ConsoleTable,
        out outVmo uint64,
        out outBytes uint64
    ) bool {
        outVmo = 0UL
        outBytes = 0UL
        var hostOff int32 = 0
        var hostLen int32 = 0
        var port uint16 = 443U
        var pathOff int32 = 0
        var pathLen int32 = 0
        if !ParseHttpsUrl(line, uOff, uLen, out hostOff, out hostLen, out port, out pathOff, out pathLen) {
            result.SetError("Invalid https:// package URL")
            return false
        }

        var netEp uint64 = 0UL
        var netRingVmo uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            exec.Ctx.DirEp,
            exec.Ctx.DirRingVaddr,
            InputNetworkProtocol.ServiceTagNetIp,
            PkgNetRingVaddr,
            exec.Ctx.AllocReqId(),
            out netEp,
            out netRingVmo
        ) {
            result.SetError("NET.IP service unavailable for HTTPS package download")
            return false
        }

        let _ = TryLoadSystemCaBundle(exec, netEp, PkgNetRingVaddr)

        if !SipServiceProtocol.WriteRingPathSlice(PkgNetRingVaddr, line, hostOff, hostLen) ||
            uint32(pathLen) > InputNetworkProtocol
            .UrlPathMaxBytes {
            CloseNetSession(netEp, netRingVmo)
            result.SetError("HTTPS URL hostname or path invalid")
            return false
        }
        if pathLen == 0 {
            SipAbi.WriteU8(PkgNetRingVaddr + InputNetworkProtocol.UrlPathRingOffset, 0x2FU)
            pathLen = 1
        } else {
            var p int32 = 0
            while p < pathLen {
                SipAbi.WriteU8(PkgNetRingVaddr + InputNetworkProtocol.UrlPathRingOffset + uint64(p), line[pathOff + p])
                p = p + 1
            }
        }
        SipAbi.MemoryFence()

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let openSt = SipServiceProtocol.CallSessionBlocking(
            netEp,
            PkgNetRingVaddr,
            InputNetworkProtocol.NetOpHttpsStreamOpen,
            0U,
            exec.Ctx.AllocReqId(),
            0UL,
            uint64(port) | (uint64(hostLen) << 32),
            uint64(pathLen),
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let httpStatus = r2 & 0xFFFFFFFFUL
        if openSt != SipServiceProtocol.RpcOk || r0 == 0UL || httpStatus != 200UL {
            if openSt == SipServiceProtocol.RpcOk && r0 != 0UL {
                let _ = SipServiceProtocol.CallSessionBlocking(
                    netEp,
                    PkgNetRingVaddr,
                    InputNetworkProtocol.NetOpHttpsStreamClose,
                    0U,
                    exec.Ctx.AllocReqId(),
                    r0,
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
            CloseNetSession(netEp, netRingVmo)
            if openSt == SipServiceProtocol.RpcErrTlsUntrustedCert {
                result.SetError("TLS certificate rejected: untrusted root CA")
            } else if openSt == SipServiceProtocol.RpcErrTlsHostnameMismatch {
                result.SetError("TLS certificate rejected: hostname mismatch")
            } else if openSt == SipServiceProtocol.RpcErrTlsCertExpired {
                result.SetError("TLS certificate rejected: expired or not yet valid")
            } else if openSt == SipServiceProtocol.RpcErrTlsHandshakeFailed {
                result.SetError("TLS 1.3 handshake or signature verification failed")
            } else if openSt == SipServiceProtocol.RpcErrDnsNotFound {
                result.SetError("HTTPS package host not found in DNS")
            } else if openSt == SipServiceProtocol.RpcErrTooManyRedirects {
                result.SetError("HTTPS package download exceeded redirect limit")
            } else if openSt == SipServiceProtocol.RpcErrTlsDowngrade {
                result.SetError("HTTPS package download rejected insecure redirect")
            } else {
                result.SetError("HTTPS package download failed or returned non-200 status")
            }
            return false
        }
        let streamId = r0
        let contentLen = r1
        let allocSize = if contentLen != 0xFFFFFFFFFFFFFFFFUL && contentLen > 0UL && contentLen <= MaxHttpsBpkgBytes {
            (contentLen + 4095UL) & 0xFFFFFFFFFFFFF000UL
        } else {
            4194304UL
        }
        if contentLen != 0xFFFFFFFFFFFFFFFFUL && contentLen > MaxHttpsBpkgBytes {
            let _ = SipServiceProtocol.CallSessionBlocking(
                netEp,
                PkgNetRingVaddr,
                InputNetworkProtocol.NetOpHttpsStreamClose,
                0U,
                exec.Ctx.AllocReqId(),
                streamId,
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
            CloseNetSession(netEp, netRingVmo)
            result.SetError("HTTPS package exceeds maximum 32 MB archive limit")
            return false
        }

        var dlVmo uint64 = 0UL
        var chunkVmo uint64 = 0UL
        var mapped uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(allocSize, out dlVmo) != 0L || SipAbi.VmoMap(
            0UL,
            dlVmo,
            PkgDlDestMapBase,
            0UL,
            allocSize,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoCreate(StreamChunkBytes, out chunkVmo) != 0L || SipAbi.VmoMap(
            0UL,
            chunkVmo,
            PkgStreamChunkBase,
            0UL,
            StreamChunkBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if chunkVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, chunkVmo, PkgStreamChunkBase, 0UL, StreamChunkBytes)
                let _ = SipAbi.CapRevoke(chunkVmo, 1UL)
            }
            if dlVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, dlVmo, PkgDlDestMapBase, 0UL, allocSize)
                let _ = SipAbi.CapRevoke(dlVmo, 1UL)
            }
            let _ = SipServiceProtocol.CallSessionBlocking(
                netEp,
                PkgNetRingVaddr,
                InputNetworkProtocol.NetOpHttpsStreamClose,
                0U,
                exec.Ctx.AllocReqId(),
                streamId,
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
            CloseNetSession(netEp, netRingVmo)
            result.SetError("Failed to allocate streamed HTTPS download VMOs")
            return false
        }

        var total uint64 = 0UL
        var eof = false
        var streamOk = true
        while !eof {
            var chunkGrant uint64 = 0UL
            if SipAbi.VmoGrant(chunkVmo, rwGrant, out chunkGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(
                netEp,
                chunkGrant
            ) {
                if chunkGrant != 0UL {
                    let _ = SipAbi.CapRevoke(chunkGrant, 1UL)
                }
                streamOk = false
                break
            }
            let readSt = SipServiceProtocol.CallSessionBlocking(
                netEp,
                PkgNetRingVaddr,
                InputNetworkProtocol.NetOpHttpsStreamRead,
                0U,
                exec.Ctx.AllocReqId(),
                streamId,
                StreamChunkBytes,
                StreamChunkBytes,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if readSt != SipServiceProtocol.RpcOk || (total + r0) > allocSize {
                streamOk = false
                break
            }
            if r0 > 0UL {
                SipAbi.MemCopy(PkgDlDestMapBase + total, PkgStreamChunkBase, r0)
                total = total + r0
            }
            eof = r1 != 0UL
            if r0 == 0UL && !eof {
                streamOk = false
                break
            }
        }

        let _ = SipServiceProtocol.CallSessionBlocking(
            netEp,
            PkgNetRingVaddr,
            InputNetworkProtocol.NetOpHttpsStreamClose,
            0U,
            exec.Ctx.AllocReqId(),
            streamId,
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
        let _ = SipAbi.VmoUnmap(0UL, chunkVmo, PkgStreamChunkBase, 0UL, StreamChunkBytes)
        let _ = SipAbi.CapRevoke(chunkVmo, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, dlVmo, PkgDlDestMapBase, 0UL, allocSize)
        CloseNetSession(netEp, netRingVmo)

        if !streamOk || !eof || total < BpkgProtocol.HeaderBytes {
            let _ = SipAbi.CapRevoke(dlVmo, 1UL)
            result.SetError("Streamed HTTPS package download incomplete or truncated")
            return false
        }
        outVmo = dlVmo
        outBytes = total
        return true
    }

    /// Loads `/system/keys/ca-bundle.der` into NET.IP's WebPKI trust store when present on BasaltFS.
    /// @param exec Owning CommandExecutor.
    /// @param netEp Connected NET.IP client session endpoint.
    /// @param netRingVaddr Mapped 4 KB session ring virtual base address for <paramref name="netEp"/>.
    /// @returns True when a DER CA bundle was found and loaded.
    public func TryLoadSystemCaBundle(exec CommandExecutor, netEp uint64, netRingVaddr uint64) bool {
        let pathBuf = [32]uint8{}
        var pLen int32 = 0
        TextBuf.AppendLiteral(pathBuf, ref pLen, 32, "/system/keys/ca-bundle.der")
        var pIno uint32 = 0U
        var ino uint32 = 0U
        var k uint32 = 0U
        var b uint64 = 0UL
        var lOff int32 = 0
        var lLen int32 = 0
        if !exec.ResolvePathUtf8(pathBuf, 0, pLen, out pIno, out ino, out k, out b, out lOff, out lLen) ||
            ino == 0U ||
            k != 2U ||
            b == 0UL ||
            b > MaxHttpsBpkgBytes {
            return false
        }
        var roVmo uint64 = 0UL
        var fileBytes uint64 = 0UL
        if !FsRootClient.FsReadRoVmo(exec.Ctx, ino, out roVmo, out fileBytes) || roVmo == 0UL || fileBytes == 0UL {
            if roVmo != 0UL {
                let _ = SipAbi.CapRevoke(roVmo, 1UL)
            }
            return false
        }
        var roGrant uint64 = 0UL
        let grantRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(roVmo, grantRights, out roGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(
            netEp,
            roGrant
        ) {
            if roGrant != 0UL {
                let _ = SipAbi.CapRevoke(roGrant, 1UL)
            }
            let _ = SipAbi.CapRevoke(roVmo, 1UL)
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            netEp,
            netRingVaddr,
            InputNetworkProtocol.NetOpLoadCaBundle,
            0U,
            exec.Ctx.AllocReqId(),
            fileBytes,
            fileBytes,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(roVmo, 1UL)
        return st == SipServiceProtocol.RpcOk && r0 > 0UL
    }

    /// Closes an ephemeral NET.IP session endpoint and unmaps its 4 KB ring VMO.
    /// @param netEp NET.IP client endpoint handle.
    /// @param netRingVmo NET.IP client ring VMO handle.
    private func CloseNetSession(netEp uint64, netRingVmo uint64) void {
        let _ = SipAbi.CapRevoke(netEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, netRingVmo, PkgNetRingVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(netRingVmo, 1UL)
    }

    /// Resolves a `gh:<owner>/<repo>[@<tag>][/<asset>]` or `github:<owner>/<repo>[@<tag>][/<asset>]` shorthand into a canonical GitHub Releases `https://github.com/...` URL.
    /// @param line Input command line buffer.
    /// @param off Starting offset of the GitHub reference token.
    /// @param len Byte length of the GitHub reference token.
    /// @param outUrlBuf Destination buffer (at least 512 bytes) receiving the resolved HTTPS URL.
    /// @param outUrlLen Receives exact byte length written to <paramref name="outUrlBuf"/>.
    /// @returns True when the GitHub reference was valid and resolved cleanly.
    private func TryResolveGitHubPackageUrl(
        line[]uint8,
        off int32,
        len int32,
        outUrlBuf[]uint8,
        out outUrlLen int32
    ) bool {
        outUrlLen = 0
        var prefixLen int32 = 0
        if len > 3 && TextBuf.EqualsIgnoreCase(line, off, 3, "gh:") {
            prefixLen = 3
        } else if len > 7 && TextBuf.EqualsIgnoreCase(line, off, 7, "github:") {
            prefixLen = 7
        } else {
            return false
        }

        let specStart = off + prefixLen
        let specEnd = off + len
        var slash1 = specStart
        while slash1 < specEnd && line[slash1] != 0x2FU {
            slash1 = slash1 + 1
        }
        let ownerOff = specStart
        let ownerLen = slash1 - ownerOff
        if !IsValidGitHubSegment(line, ownerOff, ownerLen, 39, false) || slash1 >= (specEnd - 1) {
            return false
        }

        let afterOwner = slash1 + 1
        var slash2 = afterOwner
        while slash2 < specEnd && line[slash2] != 0x2FU {
            slash2 = slash2 + 1
        }
        var atPos = afterOwner
        while atPos < slash2 && line[atPos] != 0x40U {
            atPos = atPos + 1
        }

        let repoOff = afterOwner
        let repoLen = atPos - repoOff
        if !IsValidGitHubSegment(line, repoOff, repoLen, 100, true) {
            return false
        }

        var hasTag = false
        var tagOff int32 = 0
        var tagLen int32 = 0
        if atPos < slash2 {
            hasTag = true
            tagOff = atPos + 1
            tagLen = slash2 - tagOff
            if !IsValidGitHubSegment(line, tagOff, tagLen, 128, true) {
                return false
            }
        }

        var hasAsset = false
        var assetOff int32 = 0
        var assetLen int32 = 0
        if slash2 < specEnd {
            hasAsset = true
            assetOff = slash2 + 1
            assetLen = specEnd - assetOff
            if !IsValidGitHubSegment(line, assetOff, assetLen, 128, true) {
                return false
            }
        }

        var uLen int32 = 0
        TextBuf.AppendLiteral(outUrlBuf, ref uLen, 512, "https://github.com/")
        TextBuf.AppendSlice(outUrlBuf, ref uLen, 512, line, ownerOff, ownerLen)
        TextBuf.AppendByte(outUrlBuf, ref uLen, 512, 0x2FU)
        TextBuf.AppendSlice(outUrlBuf, ref uLen, 512, line, repoOff, repoLen)
        if hasTag {
            TextBuf.AppendLiteral(outUrlBuf, ref uLen, 512, "/releases/download/")
            TextBuf.AppendSlice(outUrlBuf, ref uLen, 512, line, tagOff, tagLen)
            TextBuf.AppendByte(outUrlBuf, ref uLen, 512, 0x2FU)
        } else {
            TextBuf.AppendLiteral(outUrlBuf, ref uLen, 512, "/releases/latest/download/")
        }
        if hasAsset {
            TextBuf.AppendSlice(outUrlBuf, ref uLen, 512, line, assetOff, assetLen)
        } else {
            TextBuf.AppendSlice(outUrlBuf, ref uLen, 512, line, repoOff, repoLen)
            TextBuf.AppendLiteral(outUrlBuf, ref uLen, 512, ".bpkg")
        }
        if uLen >= 512 {
            return false
        }
        outUrlLen = uLen
        return true
    }

    /// Validates one ASCII segment inside a GitHub `owner/repo[@tag][/asset]` reference, rejecting traversal and special URL characters.
    /// @param buf Input ASCII buffer.
    /// @param off Segment starting byte offset.
    /// @param len Segment byte length.
    /// @param maxLen Maximum allowed segment length.
    /// @param allowDotPlus True to permit `.`, `_`, and `+` in addition to alphanumeric and `-`.
    /// @returns True when every byte is allowed and the segment is not `.` or `..`.
    private func IsValidGitHubSegment(buf[]uint8, off int32, len int32, maxLen int32, allowDotPlus bool) bool {
        if len <= 0 || len > maxLen {
            return false
        }
        if (len == 1 && buf[off] == 0x2EU) || (len == 2 && buf[off] == 0x2EU && buf[off + 1] == 0x2EU) {
            return false
        }
        var i int32 = 0
        while i < len {
            let c = buf[off + i]
            let isAlnum = (c >= 0x30U && c <= 0x39U) || (c >= 0x41U && c <= 0x5AU) || (c >= 0x61U && c <= 0x7AU)
            let isDash = c == 0x2DU
            let isExtra = allowDotPlus && (c == 0x2EU || c == 0x5FU || c == 0x2BU)
            if !isAlnum && !isDash && !isExtra {
                return false
            }
            if c == 0x2EU && (i + 1) < len && buf[off + i + 1] == 0x2EU {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Parses `https://<host>[:port][/path]` into host slice, port, and path slice.
    /// @param line Source ASCII buffer.
    /// @param off Starting offset of URL.
    /// @param len Byte length of URL.
    /// @param outHostOff Receives host slice offset.
    /// @param outHostLen Receives host slice length.
    /// @param outPort Receives TCP port (default 443).
    /// @param outPathOff Receives path slice offset.
    /// @param outPathLen Receives path slice length.
    /// @returns True when the URL is valid HTTPS syntax.
    private func ParseHttpsUrl(
        line[]uint8,
        off int32,
        len int32,
        out outHostOff int32,
        out outHostLen int32,
        out outPort uint16,
        out outPathOff int32,
        out outPathLen int32
    ) bool {
        outHostOff = 0
        outHostLen = 0
        outPort = 443U
        outPathOff = 0
        outPathLen = 0
        if len <= 8 || !TextBuf.EqualsIgnoreCase(line, off, 8, "https://") {
            return false
        }
        var pos = off + 8
        let end = off + len
        outHostOff = pos
        while pos < end && line[pos] != 47U && line[pos] != 58U {
            pos = pos + 1
        }
        outHostLen = pos - outHostOff
        if outHostLen <= 0 || outHostLen > 253 {
            return false
        }
        if pos < end && line[pos] == 58U {
            pos = pos + 1
            let pStart = pos
            while pos < end && line[pos] != 47U {
                pos = pos + 1
            }
            var parsedPort uint64 = 0UL
            if !TextBuf.TryParseSizeOrU64(line, pStart, pos - pStart, out parsedPort) ||
                parsedPort == 0UL ||
                parsedPort > 65535UL {
                return false
            }
            outPort = uint16(parsedPort)
        }
        outPathOff = pos
        outPathLen = end - pos
        return true
    }

    /// Populates a clear diagnostic error message for any `RpcErrPkg*` status code, listing newly requested capabilities on escalation blocks.
    /// @param rpcSt Negative RPC error status returned by Supervisor.
    /// @param addedCaps Newly requested unapproved capability bitmask when `rpcSt == RpcErrPkgCapEscalation`.
    /// @param result Output error table.
    private func FormatInstallError(rpcSt int32, addedCaps uint32, result ConsoleTable) void {
        if rpcSt == BpkgProtocol.RpcErrPkgCapEscalation {
            result.Reset(ConsoleTable.KindError)
            TextBuf.AppendLiteral(
                result.TextPool,
                ref result.TextLen,
                4096,
                "Upgrade blocked: new capabilities requested ("
            )
            BpkgArchiveAndManifest.FormatCapabilitiesCsv(addedCaps, result.TextPool, ref result.TextLen, 4096)
            TextBuf.AppendLiteral(result.TextPool, ref result.TextLen, 4096, "). Re-run with approve:caps")
            return
        }
        if rpcSt == BpkgProtocol.RpcErrPkgBadArchive {
            result.SetError("Package rejected: invalid .bpkg archive, path traversal, or SHA-256 mismatch")
        } else if rpcSt == BpkgProtocol.RpcErrPkgBadSignature {
            result.SetError("Package rejected: hybrid Ed25519 + ML-DSA-65 signature verification failed")
        } else if rpcSt == BpkgProtocol.RpcErrPkgPublisherPinMismatch {
            result.SetError("Package rejected: publisher key mismatch without signed rotation certificate")
        } else if rpcSt == BpkgProtocol.RpcErrPkgNamespaceReserved {
            result.SetError("Package rejected: reserved namespace (basalt.* or local.*) requires matching tier")
        } else if rpcSt == BpkgProtocol.RpcErrPkgRollback {
            result.SetError("Package rejected: Tier-1 timestamp rollback or expired release key")
        } else if rpcSt == BpkgProtocol.RpcErrPkgInvalidManifest {
            result.SetError("Package rejected: invalid manifest.json, unknown capability, or missing host binary")
        } else if rpcSt == SipServiceProtocol.RpcErrNoEntropy {
            result.SetError("Hardware entropy unavailable: key generation and TLS are disabled until recovery")
        } else if rpcSt == SipServiceProtocol.RpcErrKeyPersistFailed {
            result.SetError("Failed to persist local developer key to /system/keys")
        } else {
            result.SetError("Package operation failed")
        }
    }

    /// Returns a concise ASCII label for a package kind code.
    /// @param kind Package kind code.
    /// @returns Label string (`service`, `app`, `fs`, or `unknown`).
    private func KindLabel(kind uint32) string {
        if kind == BpkgProtocol.KindService {
            return "service"
        }
        if kind == BpkgProtocol.KindApp {
            return "app"
        }
        if kind == BpkgProtocol.KindFsDriver {
            return "fs"
        }
        return "unknown"
    }

    /// Returns a concise ASCII label for a package signing tier code.
    /// @param tier Signing tier code.
    /// @returns Label string (`tier1-official`, `tier2-publisher`, `tier3-local`, or `unknown`).
    private func TierLabel(tier uint32) string {
        if tier == BpkgProtocol.TierOfficialRelease {
            return "tier1-official"
        }
        if tier == BpkgProtocol.TierPublisher {
            return "tier2-publisher"
        }
        if tier == BpkgProtocol.TierLocalDev {
            return "tier3-local"
        }
        return "unknown"
    }

    /// Copies up to <paramref name="len"/> bytes (clamped to <paramref name="maxLen"/>) from mapped memory into <paramref name="dst"/>.
    /// @param srcAddr Mapped readable virtual address.
    /// @param dst Destination byte buffer.
    /// @param len Requested byte length.
    /// @param maxLen Maximum safe byte count.
    private func ReadMemSlice(srcAddr uint64, dst[]uint8, len int32, maxLen int32) void {
        let count = if len > maxLen {
            maxLen
        } else {
            len
        }
        var i int32 = 0
        while i < count {
            dst[i] = SipAbi.ReadU8(srcAddr + uint64(i))
            i = i + 1
        }
    }

    /// Appends a literal key-value row into <paramref name="table"/>.
    /// @param table Destination key-value table.
    /// @param key Field name literal.
    /// @param val Value literal.
    private func AddKvLiteral(table ConsoleTable, key string, val string) void {
        let row = table.AddRow()
        if row >= 0 {
            table.SetCellLiteral(row, 0, key, 0UL)
            table.SetCellLiteral(row, 1, val, 0UL)
        }
    }

    /// Appends a byte-slice key-value row into <paramref name="table"/>.
    /// @param table Destination key-value table.
    /// @param key Field name literal.
    /// @param buf Source ASCII buffer.
    /// @param off Starting offset.
    /// @param len Byte length.
    private func AddKvSlice(table ConsoleTable, key string, buf[]uint8, off int32, len int32) void {
        let row = table.AddRow()
        if row >= 0 {
            table.SetCellLiteral(row, 0, key, 0UL)
            table.SetCellSlice(row, 1, buf, off, len, 0UL)
        }
    }

    /// Appends an unsigned integer key-value row into <paramref name="table"/>.
    /// @param table Destination key-value table.
    /// @param key Field name literal.
    /// @param val Unsigned 64-bit value.
    private func AddKvU64(table ConsoleTable, key string, val uint64) void {
        let row = table.AddRow()
        if row >= 0 {
            table.SetCellLiteral(row, 0, key, 0UL)
            table.SetCellU64(row, 1, val)
        }
    }

    /// Appends a `0x`-prefixed fixed-width hex key-value row into <paramref name="table"/>.
    /// @param table Destination key-value table.
    /// @param key Field name literal.
    /// @param val Unsigned 64-bit value.
    /// @param digits Hex digit count.
    private func AddKvHex(table ConsoleTable, key string, val uint64, digits int32) void {
        let tmp = [32]uint8{}
        var len int32 = 0
        TextBuf.AppendLiteral(tmp, ref len, 32, "0x")
        TextBuf.AppendHexFixed(tmp, ref len, 32, val, digits)
        AddKvSlice(table, key, tmp, 0, len)
    }
}
