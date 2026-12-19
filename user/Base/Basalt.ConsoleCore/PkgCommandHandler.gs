package Basalt.Sip.Shell

import Basalt.Sip.Common

/// Executes the Basalt Console `pkg` noun (`list`, `info`, `install`, `upgrade`, `remove`, `verify`, `pack`, `keys`, `run`) against Supervisor's signed `.bpkg` service host.
public shared class PkgCommandHandler {
    /// Ephemeral 4 KB NET.IP session ring virtual base for `pkg install|upgrade https://...`.
    private const PkgNetRingVaddr uint64 = 0x0000008010700000UL

    /// Temporary 4 KB scratch window for reading `DirOpPkgList` and `DirOpPkgInfo` output VMOs.
    private const PkgScratchVaddr uint64 = 0x0000008010800000UL

    /// Temporary 8 KB scratch window for mapping `KindApp` shared stdio VMOs during `pkg run`.
    private const PkgStdioMapBase uint64 = 0x0000008010810000UL

    /// Temporary 4 MB window for mapping `.bpkg` archives during `pkg verify`.
    private const PkgVerifyMapBase uint64 = 0x0000008011000000UL

    /// Maximum HTTPS `.bpkg` download buffer size in the interactive console (4 MB, matching `NET.EXE` and `SUPERVISOR.EXE`).
    private const MaxHttpsBpkgBytes uint64 = 4194304UL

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

        result.SetError("Unknown pkg verb. Try: list, info, install, upgrade, remove, verify, pack, keys, run")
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

        var outVmo uint64 = 0UL
        var outGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, rwGrant, out outGrant) != 0L {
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
        var mapped uint64 = 0UL
        if st != SipServiceProtocol.RpcOk || SipAbi.VmoMap(
            0UL,
            outVmo,
            PkgScratchVaddr,
            0UL,
            4096UL,
            SipAbi.ProtRead,
            out mapped
        ) != 0L {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            result.SetError("Package listing failed")
            return
        }

        let tmp = [128]uint8{}
        var i uint64 = 0UL
        while i < r0 && i < 32UL {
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

        let _ = SipAbi.VmoUnmap(0UL, outVmo, PkgScratchVaddr, 0UL, 4096UL)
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

    /// Executes `pkg install|upgrade <path-or-https-url> [approve:caps]`, fetching over TLS 1.3 when given an HTTPS URL and installing via `DirOpPkgInstall`.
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
            result.SetError("Usage: pkg install|upgrade <path-or-https-url> [approve:caps]")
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
        if isHttps {
            if !DownloadHttpsBpkg(exec, line, tOff, tLen, result, out bpkgVmo, out bpkgBytes) {
                return
            }
        } else {
            var pIno uint32 = 0U
            var ino uint32 = 0U
            var k uint32 = 0U
            var fLen uint64 = 0UL
            var lOff int32 = 0
            var lLen int32 = 0
            if !exec.ResolvePathUtf8(line, tOff, tLen, out pIno, out ino, out k, out fLen, out lOff, out lLen) ||
                ino == 0U ||
                k != 2U {
                result.SetError("Package archive file not found on BasaltFS")
                return
            }
            if !PicoProcessLauncher.FsReadRoVmo(exec.Ctx, ino, out bpkgVmo, out bpkgBytes) || bpkgVmo == 0UL {
                result.SetError("Failed to open package archive VMO from FS.ROOT")
                return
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

    /// Executes `pkg verify <path>` checking `.bpkg` v2 archive SHAKE256 digests, manifest schema, and hybrid Ed448 + ML-DSA-87 (`BSLTSIG2`) signatures without installing.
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
        if !PicoProcessLauncher.FsReadRoVmo(exec.Ctx, ino, out roVmo, out bLen) ||
            roVmo == 0UL ||
            bLen > MaxHttpsBpkgBytes {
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
        if !PicoProcessLauncher.FsReadRoVmo(exec.Ctx, exeIno, out exeVmo, out exeBytes) || exeVmo == 0UL {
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
        if SipAbi.VmoCreate(MaxHttpsBpkgBytes, out outVmo) != 0L || SipAbi.VmoGrant(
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
        if !SipServiceProtocol.WriteRingPathSlice(exec.Ctx.DirRingVaddr, line, idOff, idLen) ||
            !SipServiceProtocol.SendHandleBlocking(exec.Ctx.DirEp, exeGrant) || !SipServiceProtocol.SendHandleBlocking(
            exec.Ctx.DirEp,
            outGrant
        ) {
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

    /// Downloads a `.bpkg` archive over TLS 1.3 HTTPS via NET.IP directly into a freshly allocated VMO.
    /// @param exec Owning CommandExecutor.
    /// @param line Source command line buffer.
    /// @param uOff URL starting offset.
    /// @param uLen URL byte length.
    /// @param result Error output table populated on failure.
    /// @param outVmo Receives root VMO handle holding the downloaded `.bpkg` bytes.
    /// @param outBytes Receives exact downloaded byte length.
    /// @returns True on HTTP 200 verified TLS 1.3 download.
    private func DownloadHttpsBpkg(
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

        let _ = TryLoadSystemCaBundle(exec, netEp)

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

        var dlVmo uint64 = 0UL
        var dlGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(MaxHttpsBpkgBytes, out dlVmo) != 0L || SipAbi.VmoGrant(dlVmo, rwGrant, out dlGrant) != 0L ||
            !SipServiceProtocol
            .SendHandleBlocking(netEp, dlGrant) {
            if dlGrant != 0UL {
                let _ = SipAbi.CapRevoke(dlGrant, 1UL)
            }
            if dlVmo != 0UL {
                let _ = SipAbi.CapRevoke(dlVmo, 1UL)
            }
            CloseNetSession(netEp, netRingVmo)
            result.SetError("Failed to allocate HTTPS download VMO")
            return false
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let rpcSt = SipServiceProtocol.CallSessionBlocking(
            netEp,
            PkgNetRingVaddr,
            InputNetworkProtocol.NetOpHttpsGet,
            0U,
            exec.Ctx.AllocReqId(),
            0UL,
            uint64(port) | (uint64(hostLen) << 32),
            uint64(pathLen),
            MaxHttpsBpkgBytes,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        CloseNetSession(netEp, netRingVmo)

        let httpStatus = r2 & 0xFFFFFFFFUL
        if rpcSt != SipServiceProtocol.RpcOk || httpStatus != 200UL || r0 < BpkgProtocol.HeaderBytes {
            let _ = SipAbi.CapRevoke(dlVmo, 1UL)
            result.SetError("HTTPS package download failed or returned non-200 status")
            return false
        }
        outVmo = dlVmo
        outBytes = r0
        return true
    }

    /// Loads `/system/keys/ca-bundle.der` into NET.IP's WebPKI trust store when present on BasaltFS.
    /// @param exec Owning CommandExecutor.
    /// @param netEp Connected NET.IP client session endpoint.
    /// @returns True when a DER CA bundle was found and loaded.
    private func TryLoadSystemCaBundle(exec CommandExecutor, netEp uint64) bool {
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
        if !PicoProcessLauncher.FsReadRoVmo(exec.Ctx, ino, out roVmo, out fileBytes) ||
            roVmo == 0UL ||
            fileBytes == 0UL {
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
            PkgNetRingVaddr,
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
