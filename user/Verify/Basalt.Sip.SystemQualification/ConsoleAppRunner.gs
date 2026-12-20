package Basalt.Sip.SystemQualification

import Basalt.Sip.Common
import Basalt.Sip.Shell

/// Runs unmodified C (qoiconv) and multi-threaded Rust (Dropbox brotli 9.1.1) console tools over BasaltFS v2 and verifies outputs across cold NVMe remount.
public shared class ConsoleAppRunner {
    /// Virtual mapping base for the 4 KB third-party sandbox launcher control VMO.
    private const CliCtrlBase uint64 = 0x0000008008200000UL

    /// Virtual mapping base for the 32 KB PNG synthesis and file verification scratch VMO.
    private const CliDataBase uint64 = 0x0000008008210000UL

    /// Byte size of the PNG synthesis and file verification scratch VMO (32 KB).
    private const CliDataBytes uint64 = 32768UL

    /// Exact byte length of the synthesized 64x64 RGBA stored-DEFLATE PNG image.
    private const ExpectedSamplePngLen uint64 = 16516UL

    /// Expected 64-bit FNV-1a digest of the synthesized 64x64 RGBA PNG input file.
    private const ExpectedSamplePngFnv uint64 = 0x7443351C7018563BUL

    /// Expected exact byte length of sample.qoi and back.qoi produced by qoiconv and brotli.
    private const ExpectedQoiLen uint64 = 11446UL

    /// Expected 64-bit FNV-1a digest of sample.qoi and back.qoi.
    private const ExpectedQoiFnv uint64 = 0x63B6CCED60819999UL

    /// Expected exact byte length of sample.br compressed by Dropbox brotli -c -q4 -j2.
    private const ExpectedBrotliLen uint64 = 5235UL

    /// Expected 64-bit FNV-1a digest of sample.br.
    private const ExpectedBrotliFnv uint64 = 0x45672C79FFEF3035UL

    /// Expected exact byte length of round.png re-encoded by qoiconv via stb_image_write.
    private const ExpectedRoundPngLen uint64 = 875UL

    /// Expected 64-bit FNV-1a digest of round.png.
    private const ExpectedRoundPngFnv uint64 = 0x3BE307F1E992538EUL

    /// Combined XOR digest across sample.qoi, sample.br, and round.png verified in QemuStageRunner.
    public const ExpectedCombinedHash uint64 = 0x1D32E76576FCFA22UL

    /// Inline 8-byte ASCII name for directory "bin5".
    private const DirBin5 uint64 = 0x00000000356E6962UL

    /// Inline 8-byte ASCII name for directory "apps5".
    private const DirApps5 uint64 = 0x0000003573707061UL

    /// Inline 8-byte ASCII name for directory "codec".
    private const DirCodec uint64 = 0x0000006365646F63UL

    /// Inline 8-byte ASCII chunk 0 for "qoiconv.elf".
    private const FileQoiconv0 uint64 = 0x2E766E6F63696F71UL

    /// Inline 8-byte ASCII chunk 1 for "qoiconv.elf".
    private const FileQoiconv1 uint64 = 0x0000000000666C65UL

    /// Inline 8-byte ASCII chunk 0 for "brotli.elf".
    private const FileBrotli0 uint64 = 0x652E696C746F7262UL

    /// Inline 8-byte ASCII chunk 1 for "brotli.elf".
    private const FileBrotli1 uint64 = 0x000000000000666CUL

    /// Inline 8-byte ASCII chunk 0 for "sample.png".
    private const FileSamplePng0 uint64 = 0x702E656C706D6173UL

    /// Inline 8-byte ASCII chunk 1 for "sample.png".
    private const FileSamplePng1 uint64 = 0x000000000000676EUL

    /// Inline 8-byte ASCII chunk 0 for "sample.qoi".
    private const FileSampleQoi0 uint64 = 0x712E656C706D6173UL

    /// Inline 8-byte ASCII chunk 1 for "sample.qoi".
    private const FileSampleQoi1 uint64 = 0x000000000000696FUL

    /// Inline 8-byte ASCII chunk 0 for "sample.br".
    private const FileSampleBr0 uint64 = 0x622E656C706D6173UL

    /// Inline 8-byte ASCII chunk 1 for "sample.br".
    private const FileSampleBr1 uint64 = 0x0000000000000072UL

    /// Long (> 16-byte) intermediate QOI filename verifying PicoVfsClient ring-path handling across unmodified Rust brotli and C qoiconv.
    private const LongBackQoiName string = "decompressed_roundtrip_asset.qoi"

    /// Inline 8-byte ASCII chunk 0 for "round.png".
    private const FileRoundPng0 uint64 = 0x6E702E646E756F72UL

    /// Inline 8-byte ASCII chunk 1 for "round.png".
    private const FileRoundPng1 uint64 = 0x0000000000000067UL

    /// Per-sandbox private writable section VMOs reused sequentially across the 4 CLI runs.
    private var _privVmos[]uint64 = [16]uint64{}

    /// Runs the 4-stage unmodified third-party C (qoiconv) and Rust (Dropbox brotli -j2) pipeline with cold NVMe remount verification.
    /// @param ctx Active shell execution context.
    /// @param tscHz Calibrated platform TSC frequency in Hz.
    /// @param picoHostImgVmo Read-only derived VMO grant of PICOHOST.EXE.
    /// @param picoHostImgBytes Exact valid byte length of PICOHOST.EXE.
    /// @param qoiconvImgVmo Read-only derived VMO grant of QOICONV.ELF.
    /// @param qoiconvImgBytes Exact valid byte length of QOICONV.ELF.
    /// @param brotliImgVmo Read-only derived VMO grant of BROTLI.ELF.
    /// @param brotliImgBytes Exact valid byte length of BROTLI.ELF.
    /// @param outConsoleCOk Receives 1UL when unmodified C qoiconv checks pass, or a diagnostic 0xDEAD7xxx code on failure.
    /// @param outConsoleRustOk Receives 1UL when unmodified multi-threaded Rust brotli checks pass, or a diagnostic code on failure.
    /// @param outConsoleHash Receives the combined XOR 64-bit FNV-1a digest of sample.qoi, sample.br, and round.png.
    /// @returns True when all third-party C and Rust execution and cold NVMe remount checks succeeded.
    public func ExecuteAndVerify(
        ctx ShellContext,
        tscHz uint64,
        picoHostImgVmo uint64,
        picoHostImgBytes uint64,
        qoiconvImgVmo uint64,
        qoiconvImgBytes uint64,
        brotliImgVmo uint64,
        brotliImgBytes uint64,
        out outConsoleCOk uint64,
        out outConsoleRustOk uint64,
        out outConsoleHash uint64
    ) bool {
        outConsoleCOk = 0UL
        outConsoleRustOk = 0UL
        outConsoleHash = 0UL

        if picoHostImgVmo == 0UL ||
            qoiconvImgVmo == 0UL ||
            brotliImgVmo == 0UL ||
            qoiconvImgBytes < 4096UL ||
            brotliImgBytes < 4096UL {
            outConsoleCOk = 0xDEAD7A01UL
            return false
        }

        var i int32 = 0
        while i < PicoProcessLauncher.MaxPicoSections {
            _privVmos[i] = 0UL
            i = i + 1
        }

        var binDir uint32 = 0U
        var appsDir uint32 = 0U
        var codecDir uint32 = 0U
        if !PicoProcessLauncher.FsMkdir(ctx, 1U, DirBin5, 0UL, out binDir) || !PicoProcessLauncher.FsMkdir(
            ctx,
            1U,
            DirApps5,
            0UL,
            out appsDir
        ) ||
            !PicoProcessLauncher.FsMkdir(ctx, appsDir, DirCodec, 0UL, out codecDir) {
            outConsoleCOk = 0xDEAD7A02UL
            return false
        }

        var qoiconvIno uint32 = 0U
        var brotliIno uint32 = 0U
        if !PicoProcessLauncher.FsWriteFromExistingVmo(
            ctx,
            binDir,
            FileQoiconv0,
            FileQoiconv1,
            qoiconvImgVmo,
            qoiconvImgBytes,
            out qoiconvIno
        ) ||
            !PicoProcessLauncher
            .FsWriteFromExistingVmo(
            ctx,
            binDir,
            FileBrotli0,
            FileBrotli1,
            brotliImgVmo,
            brotliImgBytes,
            out brotliIno
        ) {
            outConsoleCOk = 0xDEAD7A03UL
            return false
        }

        if !WriteSamplePng(ctx, codecDir) {
            outConsoleCOk = 0xDEAD7A04UL
            return false
        }

        if !PicoProcessLauncher.PrepareSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes) {
            outConsoleCOk = 0xDEAD7A05UL
            return false
        }

        var ctrlVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out ctrlVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ctrlVmo,
            CliCtrlBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if ctrlVmo != 0UL {
                let _ = SipAbi.CapRevoke(ctrlVmo, 1UL)
            }
            PicoProcessLauncher.ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)
            outConsoleCOk = 0xDEAD7A06UL
            return false
        }

        let step1Diag = RunCliStep(ctx, tscHz, ctrlVmo, qoiconvIno, qoiconvImgBytes, codecDir, 0x4B010001UL, 1UL, 0UL)
        if step1Diag != 0UL {
            CleanupCtrlAndTemplate(ctrlVmo, picoHostImgVmo, picoHostImgBytes)
            outConsoleCOk = step1Diag
            return false
        }

        let step2Diag = RunCliStep(ctx, tscHz, ctrlVmo, brotliIno, brotliImgBytes, codecDir, 0x4B020001UL, 2UL, 1UL)
        if step2Diag != 0UL {
            CleanupCtrlAndTemplate(ctrlVmo, picoHostImgVmo, picoHostImgBytes)
            outConsoleCOk = 1UL
            outConsoleRustOk = step2Diag
            return false
        }

        let step3Diag = RunCliStep(ctx, tscHz, ctrlVmo, brotliIno, brotliImgBytes, codecDir, 0x4B030001UL, 3UL, 0UL)
        if step3Diag != 0UL {
            CleanupCtrlAndTemplate(ctrlVmo, picoHostImgVmo, picoHostImgBytes)
            outConsoleCOk = 1UL
            outConsoleRustOk = step3Diag
            return false
        }

        let step4Diag = RunCliStep(ctx, tscHz, ctrlVmo, qoiconvIno, qoiconvImgBytes, codecDir, 0x4B040001UL, 4UL, 0UL)
        CleanupCtrlAndTemplate(ctrlVmo, picoHostImgVmo, picoHostImgBytes)
        if step4Diag != 0UL {
            outConsoleCOk = step4Diag
            outConsoleRustOk = 1UL
            return false
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let remountSt = SipServiceProtocol.CallSessionBlocking(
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
        if remountSt != SipServiceProtocol.RpcOk {
            outConsoleCOk = 0xDEAD7A60UL
            return false
        }

        var qoiHash uint64 = 0UL
        var brHash uint64 = 0UL
        var backHash uint64 = 0UL
        var roundHash uint64 = 0UL
        if !VerifyPersistedCodecFile(
            ctx,
            codecDir,
            FileSampleQoi0,
            FileSampleQoi1,
            ExpectedQoiLen,
            ExpectedQoiFnv,
            false,
            out qoiHash
        ) {
            outConsoleCOk = 0xDEAD7A61UL
            return false
        }
        if !VerifyPersistedCodecFile(
            ctx,
            codecDir,
            FileSampleBr0,
            FileSampleBr1,
            ExpectedBrotliLen,
            ExpectedBrotliFnv,
            false,
            out brHash
        ) {
            outConsoleCOk = 1UL
            outConsoleRustOk = 0xDEAD7A62UL
            return false
        }
        if !VerifyPersistedCodecFileLiteral(
            ctx,
            codecDir,
            LongBackQoiName,
            ExpectedQoiLen,
            ExpectedQoiFnv,
            false,
            out backHash
        ) {
            outConsoleCOk = 1UL
            outConsoleRustOk = 0xDEAD7A63UL
            return false
        }
        if !VerifyPersistedCodecFile(
            ctx,
            codecDir,
            FileRoundPng0,
            FileRoundPng1,
            ExpectedRoundPngLen,
            ExpectedRoundPngFnv,
            true,
            out roundHash
        ) {
            outConsoleCOk = 0xDEAD7A64UL
            outConsoleRustOk = 1UL
            return false
        }
        if qoiHash != backHash {
            outConsoleCOk = 1UL
            outConsoleRustOk = 0xDEAD7A65UL
            return false
        }

        outConsoleCOk = 1UL
        outConsoleRustOk = 1UL
        outConsoleHash = qoiHash ^ brHash ^ roundHash
        return outConsoleHash == ExpectedCombinedHash
    }

    /// Launches one unmodified CLI ELF64 binary inside a scoped Drawbridge Pico-process, waits for clean exit, and validates exit metrics.
    /// @param ctx Active shell execution context.
    /// @param tscHz Platform calibrated TSC frequency in Hz.
    /// @param ctrlVmo Launcher-owned 4 KB control VMO handle mapped at CliCtrlBase.
    /// @param binInode BasaltFS v2 inode identifier of the executable binary.
    /// @param binBytes Exact valid byte length of the executable binary.
    /// @param codecDir Capability-scoped working directory inode identifier.
    /// @param launchTag Correlation tag bound to the child Pico-process task.
    /// @param stepId CLI step selector (1=qoiconv encode, 2=brotli -c -q4 -j2, 3=brotli decompress, 4=qoiconv decode).
    /// @param minThreads Minimum required worker threads spawned via sys_clone.
    /// @returns Zero on success, or a non-zero diagnostic 0xDEAD7xxx sentinel.
    private func RunCliStep(
        ctx ShellContext,
        tscHz uint64,
        ctrlVmo uint64,
        binInode uint32,
        binBytes uint64,
        codecDir uint32,
        launchTag uint64,
        stepId uint64,
        minThreads uint64
    ) uint64 {
        var binFsVmo uint64 = 0UL
        var readLen uint64 = 0UL
        if !PicoProcessLauncher.FsReadRoVmo(ctx, binInode, out binFsVmo, out readLen) || readLen != binBytes {
            if binFsVmo != 0UL {
                let _ = SipAbi.CapRevoke(binFsVmo, 1UL)
            }
            return 0xDEAD7000UL | (stepId << 8) | 0x01UL
        }

        PicoProcessLauncher.InitControlVmo(
            CliCtrlBase,
            PicoLauncherProtocol.GuestKindLinuxElf64,
            tscHz,
            binBytes,
            codecDir,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL
        )
        PopulateStepArgv(CliCtrlBase, stepId)
        SipAbi.MemoryFence()

        var task uint64 = 0UL
        var thread uint64 = 0UL
        var bootEp uint64 = 0UL
        var bootRing uint64 = 0UL
        if !PicoProcessLauncher.LaunchSharedPicoSandbox(
            ctx,
            launchTag,
            ctrlVmo,
            binFsVmo,
            _privVmos,
            out task,
            out thread,
            out bootEp,
            out bootRing
        ) {
            let _ = SipAbi.CapRevoke(binFsVmo, 1UL)
            PicoProcessLauncher.TeardownSandbox(task, thread, bootEp, bootRing, _privVmos)
            return 0xDEAD7000UL | (stepId << 8) | 0x02UL
        }

        let cleanExit = PicoProcessLauncher.WaitForCleanExit(CliCtrlBase, thread)
        let st = SipAbi.ReadU64(CliCtrlBase + PicoLauncherProtocol.OffStatus)
        let exitCode = SipAbi.ReadU64(CliCtrlBase + PicoLauncherProtocol.OffGuestExitCode)
        let traps = SipAbi.ReadU64(CliCtrlBase + PicoLauncherProtocol.OffReflectedSyscalls)
        let threads = SipAbi.ReadU64(CliCtrlBase + PicoLauncherProtocol.OffSpawnedThreads)
        let written = SipAbi.ReadU64(CliCtrlBase + PicoLauncherProtocol.OffWrittenFiles)

        PicoProcessLauncher.TeardownSandbox(task, thread, bootEp, bootRing, _privVmos)

        if !cleanExit {
            if st == 2UL {
                return 0xDEAD7000UL | (stepId << 8) | (exitCode & 0xFFUL)
            }
            if st != 0UL {
                return st
            }
            return 0xDEAD7000UL | (stepId << 8) | 0xFEUL
        }
        if traps < 10UL || written != 1UL || threads < minThreads {
            return 0xDEAD7000UL | (stepId << 8) | 0xF0UL
        }
        return 0UL
    }

    /// Writes the null-terminated System V CLI argument vector for <paramref name="stepId"/> into the control VMO.
    /// @param ctrlBase Mapped virtual base of the launcher control VMO.
    /// @param stepId CLI step selector (1..4).
    private func PopulateStepArgv(ctrlBase uint64, stepId uint64) void {
        let blob = ctrlBase + PicoLauncherProtocol.OffArgvBlob
        SipAbi.MemZero(blob, PicoLauncherProtocol.MaxArgvBlobBytes)
        var pos uint64 = 0UL
        if stepId == 1UL {
            pos = AppendArg2(blob, pos, 0x00766E6F63696F71UL, 0UL)
            pos = AppendArg2(blob, pos, FileSamplePng0, FileSamplePng1)
            pos = AppendArg2(blob, pos, FileSampleQoi0, FileSampleQoi1)
            SipAbi.WriteU64(ctrlBase + PicoLauncherProtocol.OffArgc, 3UL)
        } else if stepId == 2UL {
            pos = AppendArg2(blob, pos, 0x0000696C746F7262UL, 0UL)
            pos = AppendArg2(blob, pos, 0x000000000000632DUL, 0UL)
            pos = AppendArg2(blob, pos, 0x000000000034712DUL, 0UL)
            pos = AppendArg2(blob, pos, 0x0000000000326A2DUL, 0UL)
            pos = AppendArg2(blob, pos, FileSampleQoi0, FileSampleQoi1)
            pos = AppendArg2(blob, pos, FileSampleBr0, FileSampleBr1)
            SipAbi.WriteU64(ctrlBase + PicoLauncherProtocol.OffArgc, 6UL)
        } else if stepId == 3UL {
            pos = AppendArg2(blob, pos, 0x0000696C746F7262UL, 0UL)
            pos = AppendArg2(blob, pos, FileSampleBr0, FileSampleBr1)
            pos = AppendArgLiteral(blob, pos, LongBackQoiName)
            SipAbi.WriteU64(ctrlBase + PicoLauncherProtocol.OffArgc, 3UL)
        } else {
            pos = AppendArg2(blob, pos, 0x00766E6F63696F71UL, 0UL)
            pos = AppendArgLiteral(blob, pos, LongBackQoiName)
            pos = AppendArg2(blob, pos, FileRoundPng0, FileRoundPng1)
            SipAbi.WriteU64(ctrlBase + PicoLauncherProtocol.OffArgc, 3UL)
        }
    }

    /// Appends one null-terminated ASCII argument literal into <paramref name="blob"/>.
    /// @param blob Destination virtual base of the argument blob.
    /// @param pos Current byte offset in <paramref name="blob"/>.
    /// @param lit ASCII argument literal string.
    /// @returns Updated byte offset past the written null terminator.
    private func AppendArgLiteral(blob uint64, pos uint64, lit string) uint64 {
        var cur = pos
        let buf = [64]uint8{}
        var nLen int32 = 0
        TextBuf.AppendLiteral(buf, ref nLen, 64, lit)
        var i int32 = 0
        while i < nLen {
            SipAbi.WriteU8(blob + cur, buf[i])
            cur = cur + 1UL
            i = i + 1
        }
        SipHeap.Release(buf)
        SipAbi.WriteU8(blob + cur, 0U)
        return cur + 1UL
    }

    /// Appends one null-terminated ASCII argument encoded across up to two 8-byte little-endian words into <paramref name="blob"/>.
    /// @param blob Destination virtual base of the argument blob.
    /// @param pos Current byte offset in <paramref name="blob"/>.
    /// @param w0 First 8-byte little-endian ASCII chunk.
    /// @param w1 Second 8-byte little-endian ASCII chunk, or 0.
    /// @returns Updated byte offset past the written null terminator.
    private func AppendArg2(blob uint64, pos uint64, w0 uint64, w1 uint64) uint64 {
        var cur = pos
        var i int32 = 0
        while i < 8 {
            let b = uint8((w0 >> (i * 8)) & 0xFFUL)
            if b == 0U {
                SipAbi.WriteU8(blob + cur, 0U)
                return cur + 1UL
            }
            SipAbi.WriteU8(blob + cur, b)
            cur = cur + 1UL
            i = i + 1
        }
        i = 0
        while i < 8 {
            let b = uint8((w1 >> (i * 8)) & 0xFFUL)
            if b == 0U {
                SipAbi.WriteU8(blob + cur, 0U)
                return cur + 1UL
            }
            SipAbi.WriteU8(blob + cur, b)
            cur = cur + 1UL
            i = i + 1
        }
        SipAbi.WriteU8(blob + cur, 0U)
        return cur + 1UL
    }

    /// Synthesizes a valid 16,516-byte 64x64 RGBA RFC-2083 stored-DEFLATE PNG image and persists it as sample.png in <paramref name="codecDir"/>.
    /// @param ctx Active shell execution context.
    /// @param codecDir Target capability-scoped directory inode identifier.
    /// @returns True when sample.png matched its expected FNV-1a digest and persisted cleanly.
    private func WriteSamplePng(ctx ShellContext, codecDir uint32) bool {
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(CliDataBytes, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            CliDataBase,
            0UL,
            CliDataBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return false
        }

        SipAbi.WriteU64(CliDataBase + 0UL, 0x0A1A0A0D474E5089UL)
        var off uint64 = 8UL

        WriteBeU32(CliDataBase + off, 13U)
        off = off + 4UL
        let ihdrStart = off
        WriteBeU32(CliDataBase + off, 0x49484452U)
        off = off + 4UL
        WriteBeU32(CliDataBase + off, 64U)
        off = off + 4UL
        WriteBeU32(CliDataBase + off, 64U)
        off = off + 4UL
        SipAbi.WriteU8(CliDataBase + off + 0UL, 8U)
        SipAbi.WriteU8(CliDataBase + off + 1UL, 6U)
        SipAbi.WriteU8(CliDataBase + off + 2UL, 0U)
        SipAbi.WriteU8(CliDataBase + off + 3UL, 0U)
        SipAbi.WriteU8(CliDataBase + off + 4UL, 0U)
        off = off + 5UL
        WriteBeU32(CliDataBase + off, ComputeCrc32(CliDataBase + ihdrStart, 17UL))
        off = off + 4UL

        let rawLen uint64 = 16448UL
        let zLen uint64 = 2UL + 5UL + rawLen + 4UL
        WriteBeU32(CliDataBase + off, uint32(zLen))
        off = off + 4UL
        let idatStart = off
        WriteBeU32(CliDataBase + off, 0x49444154U)
        off = off + 4UL
        SipAbi.WriteU8(CliDataBase + off + 0UL, 0x78U)
        SipAbi.WriteU8(CliDataBase + off + 1UL, 0x01U)
        SipAbi.WriteU8(CliDataBase + off + 2UL, 0x01U)
        SipAbi.WriteU8(CliDataBase + off + 3UL, 0x40U)
        SipAbi.WriteU8(CliDataBase + off + 4UL, 0x40U)
        SipAbi.WriteU8(CliDataBase + off + 5UL, 0xBFU)
        SipAbi.WriteU8(CliDataBase + off + 6UL, 0xBFU)
        off = off + 7UL

        var s1 uint32 = 1U
        var s2 uint32 = 0U
        var y uint32 = 0U
        while y < 64U {
            SipAbi.WriteU8(CliDataBase + off, 0U)
            off = off + 1UL
            s2 = s2 + s1
            if s2 >= 65521U {
                s2 = s2 - 65521U
            }
            var x uint32 = 0U
            while x < 64U {
                let r = uint8(((x * 4U) + (y & 7U)) & 0xFFU)
                let g = uint8(((y * 4U) ^ (x & 15U)) & 0xFFU)
                let b = uint8((((x + y) * 2U) ^ 0x5AU) & 0xFFU)
                let a = uint8(0xFFU)
                SipAbi.WriteU8(CliDataBase + off + 0UL, r)
                SipAbi.WriteU8(CliDataBase + off + 1UL, g)
                SipAbi.WriteU8(CliDataBase + off + 2UL, b)
                SipAbi.WriteU8(CliDataBase + off + 3UL, a)
                off = off + 4UL
                s1 = (s1 + uint32(r)) % 65521U
                s2 = (s2 + s1) % 65521U
                s1 = (s1 + uint32(g)) % 65521U
                s2 = (s2 + s1) % 65521U
                s1 = (s1 + uint32(b)) % 65521U
                s2 = (s2 + s1) % 65521U
                s1 = (s1 + uint32(a)) % 65521U
                s2 = (s2 + s1) % 65521U
                x = x + 1U
            }
            y = y + 1U
        }
        WriteBeU32(CliDataBase + off, (s2 << 16) | s1)
        off = off + 4UL
        WriteBeU32(CliDataBase + off, ComputeCrc32(CliDataBase + idatStart, 4UL + zLen))
        off = off + 4UL

        WriteBeU32(CliDataBase + off, 0U)
        off = off + 4UL
        WriteBeU32(CliDataBase + off, 0x49454E44U)
        off = off + 4UL
        WriteBeU32(CliDataBase + off, 0xAE426082U)
        off = off + 4UL

        var ok = off == ExpectedSamplePngLen && ComputeFnv1a64(CliDataBase, off) == ExpectedSamplePngFnv
        if ok {
            var pngIno uint32 = 0U
            SipAbi.MemoryFence()
            ok = PicoProcessLauncher.FsWriteFromExistingVmo(
                ctx,
                codecDir,
                FileSamplePng0,
                FileSamplePng1,
                vmo,
                off,
                out pngIno
            )
        }

        let _ = SipAbi.VmoUnmap(0UL, vmo, CliDataBase, 0UL, CliDataBytes)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return ok
    }

    /// Opens a persisted file from <paramref name="codecDir"/> after cold NVMe remount and verifies exact length, optional PNG signature, and FNV-1a digest.
    /// @param ctx Active shell execution context.
    /// @param codecDir Parent directory inode identifier.
    /// @param name0 Inline ASCII filename chunk 0.
    /// @param name1 Inline ASCII filename chunk 1.
    /// @param expectedLen Expected exact byte length.
    /// @param expectedFnv Expected 64-bit FNV-1a digest.
    /// @param requirePngSig True to assert the 8-byte PNG signature at offset 0.
    /// @param outHash Receives the computed 64-bit FNV-1a digest.
    /// @returns True when the persisted file exists and matches every assertion.
    private func VerifyPersistedCodecFile(
        ctx ShellContext,
        codecDir uint32,
        name0 uint64,
        name1 uint64,
        expectedLen uint64,
        expectedFnv uint64,
        requirePngSig bool,
        out outHash uint64
    ) bool {
        outHash = 0UL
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
            uint64(codecDir),
            0UL,
            0UL,
            0UL,
            name0,
            name1,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk {
            return false
        }
        var roVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctx.FsEp, out roVmo) {
            return false
        }
        let mapBytes = (r1 + 4095UL) & 0xFFFFFFFFFFFFF000UL
        if r1 != expectedLen || mapBytes == 0UL || mapBytes > CliDataBytes {
            let _ = SipAbi.CapRevoke(roVmo, 1UL)
            return false
        }
        var mapped uint64 = 0UL
        var ok = false
        if SipAbi.VmoMap(0UL, roVmo, CliDataBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) == 0L {
            let sigOk = !requirePngSig || SipAbi.ReadU64(CliDataBase + 0UL) == 0x0A1A0A0D474E5089UL
            let h = ComputeFnv1a64(CliDataBase, r1)
            outHash = h
            ok = sigOk && h == expectedFnv
            let _ = SipAbi.VmoUnmap(0UL, roVmo, CliDataBase, 0UL, mapBytes)
        }
        let _ = SipAbi.CapRevoke(roVmo, 1UL)
        return ok
    }

    /// Opens a persisted file by UTF-8 ring path from <paramref name="codecDir"/> via FsOpReadFileRoVmo with FsFlagRingPath and verifies length and FNV-1a digest.
    /// @param ctx Active shell execution context.
    /// @param codecDir Parent directory inode identifier.
    /// @param nameLit UTF-8 filename literal (1..255 bytes).
    /// @param expectedLen Expected exact byte length.
    /// @param expectedFnv Expected 64-bit FNV-1a digest.
    /// @param requirePngSig True to assert the 8-byte PNG signature at offset 0.
    /// @param outHash Receives the computed 64-bit FNV-1a digest.
    /// @returns True when the persisted file exists and matches every assertion.
    private func VerifyPersistedCodecFileLiteral(
        ctx ShellContext,
        codecDir uint32,
        nameLit string,
        expectedLen uint64,
        expectedFnv uint64,
        requirePngSig bool,
        out outHash uint64
    ) bool {
        outHash = 0UL
        let nameBuf = [64]uint8{}
        var nLen int32 = 0
        TextBuf.AppendLiteral(nameBuf, ref nLen, 64, nameLit)
        let okWrite = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
        SipHeap.Release(nameBuf)
        if !okWrite {
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpReadFileRoVmo,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(codecDir),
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
        if st != SipServiceProtocol.RpcOk {
            return false
        }
        var roVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctx.FsEp, out roVmo) {
            return false
        }
        let mapBytes = (r1 + 4095UL) & 0xFFFFFFFFFFFFF000UL
        if r1 != expectedLen || mapBytes == 0UL || mapBytes > CliDataBytes {
            let _ = SipAbi.CapRevoke(roVmo, 1UL)
            return false
        }
        var mapped uint64 = 0UL
        var ok = false
        if SipAbi.VmoMap(0UL, roVmo, CliDataBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) == 0L {
            let sigOk = !requirePngSig || SipAbi.ReadU64(CliDataBase + 0UL) == 0x0A1A0A0D474E5089UL
            let h = ComputeFnv1a64(CliDataBase, r1)
            outHash = h
            ok = sigOk && h == expectedFnv
            let _ = SipAbi.VmoUnmap(0UL, roVmo, CliDataBase, 0UL, mapBytes)
        }
        let _ = SipAbi.CapRevoke(roVmo, 1UL)
        return ok
    }

    /// Writes a big-endian 32-bit unsigned integer to <paramref name="dst"/>.
    /// @param dst Writable destination virtual address.
    /// @param val 32-bit unsigned value to encode big-endian.
    private func WriteBeU32(dst uint64, val uint32) void {
        SipAbi.WriteU8(dst + 0UL, uint8((val >> 24) & 0xFFU))
        SipAbi.WriteU8(dst + 1UL, uint8((val >> 16) & 0xFFU))
        SipAbi.WriteU8(dst + 2UL, uint8((val >> 8) & 0xFFU))
        SipAbi.WriteU8(dst + 3UL, uint8(val & 0xFFU))
    }

    /// Computes standard IEEE 802.3 CRC-32 over <paramref name="byteLen"/> bytes at <paramref name="addr"/>.
    /// @param addr Readable source virtual address.
    /// @param byteLen Number of bytes to hash.
    /// @returns Standard inverted 32-bit IEEE CRC-32 checksum.
    private func ComputeCrc32(addr uint64, byteLen uint64) uint32 {
        var crc uint32 = 0xFFFFFFFFU
        var i uint64 = 0UL
        while i < byteLen {
            crc = crc ^ uint32(SipAbi.ReadU8(addr + i))
            var b int32 = 0
            while b < 8 {
                if (crc & 1U) != 0U {
                    crc = (crc >> 1) ^ 0xEDB88320U
                } else {
                    crc = crc >> 1
                }
                b = b + 1
            }
            i = i + 1UL
        }
        return crc ^ 0xFFFFFFFFU
    }

    /// Computes a 64-bit FNV-1a digest over <paramref name="byteLen"/> bytes at <paramref name="addr"/>.
    /// @param addr Readable source virtual address.
    /// @param byteLen Number of bytes to hash.
    /// @returns 64-bit FNV-1a digest.
    private func ComputeFnv1a64(addr uint64, byteLen uint64) uint64 {
        var h uint64 = 0xCBF29CE484222325UL
        var i uint64 = 0UL
        while i < byteLen {
            h = (h ^ uint64(SipAbi.ReadU8(addr + i))) * 0x100000001B3UL
            i = i + 1UL
        }
        return h
    }

    /// Unmaps and revokes the reusable control VMO and releases the shared PICOHOST.EXE template VMOs.
    /// @param ctrlVmo Launcher control VMO handle.
    /// @param picoHostImgVmo Read-only derived VMO grant of PICOHOST.EXE.
    /// @param picoHostImgBytes Exact valid byte length of PICOHOST.EXE.
    private func CleanupCtrlAndTemplate(ctrlVmo uint64, picoHostImgVmo uint64, picoHostImgBytes uint64) void {
        if ctrlVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, ctrlVmo, CliCtrlBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ctrlVmo, 1UL)
        }
        PicoProcessLauncher.ReleaseSharedPicoHostTemplate(picoHostImgVmo, picoHostImgBytes)
    }
}
