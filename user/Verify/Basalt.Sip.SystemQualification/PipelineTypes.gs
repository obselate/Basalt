package Basalt.Sip.SystemQualification

import Basalt.ConsoleCore
import Basalt.Sip.Common
import Basalt.Sip.Heap

/// Base type for typed records and live capability objects flowing through structured verification pipelines.
public open class ShellObject {
    /// Numeric kind identifier for this shell record.
    public var ObjectKindId uint32

    /// Initializes a new shell pipeline object with its kind identifier.
    /// @param kindId Numeric object kind identifier.
    public init(kindId uint32) {
        ObjectKindId = kindId
    }
}

/// Typed service registry record emitted by SvcListStage from SUP.DIR.
public class ServiceRecordObject : ShellObject {
    /// 8-byte little-endian ASCII service tag.
    public var ServiceTag uint64

    /// 64-bit launch correlation tag owned by Supervisor.
    public var LaunchTag uint64

    /// Number of supervisor-driven restarts observed for this service.
    public var RestartCount uint32

    /// Number of brokered client connections accepted by this service.
    public var ActiveSessions uint32

    /// True when the service is currently online and healthy.
    public var IsHealthy bool

    /// Initializes a new structured service record.
    /// @param serviceTag 8-byte ASCII service tag.
    /// @param launchTag 64-bit launch correlation tag.
    /// @param restartCount Cumulative restart count.
    /// @param activeSessions Active brokered session count.
    /// @param isHealthy True when online and healthy.
    public init(serviceTag uint64, launchTag uint64, restartCount uint32, activeSessions uint32, isHealthy bool) : base(
        1U
    ) {
        ServiceTag = serviceTag
        LaunchTag = launchTag
        RestartCount = restartCount
        ActiveSessions = activeSessions
        IsHealthy = isHealthy
    }
}

/// Typed filesystem directory or regular file record emitted by FsMkdirStage, FsWriteVmoStage, and FsLsStage.
public class FileEntryObject : ShellObject {
    /// One-based inode identifier in BasaltFS.
    public var InodeId uint32

    /// Inode kind (1 directory, 2 regular file).
    public var Kind uint32

    /// Parent directory inode identifier.
    public var ParentInodeId uint32

    /// Exact byte length of the file payload.
    public var ByteLength uint64

    /// 64-bit FNV-1a content digest stored in the inode.
    public var ContentHash64 uint64

    /// First 8-byte inline ASCII name chunk.
    public var Name0 uint64

    /// Second 8-byte inline ASCII name chunk.
    public var Name1 uint64

    /// Initializes a new structured filesystem entry object.
    /// @param inodeId One-based inode identifier.
    /// @param kind Inode kind (1 directory, 2 file).
    /// @param parentInodeId Parent directory inode identifier.
    /// @param byteLength Exact byte length.
    /// @param contentHash64 64-bit FNV-1a digest.
    /// @param name0 First 8-byte ASCII name chunk.
    /// @param name1 Second 8-byte ASCII name chunk.
    public init(
        inodeId uint32,
        kind uint32,
        parentInodeId uint32,
        byteLength uint64,
        contentHash64 uint64,
        name0 uint64,
        name1 uint64
    ) : base(2U) {
        InodeId = inodeId
        Kind = kind
        ParentInodeId = parentInodeId
        ByteLength = byteLength
        ContentHash64 = contentHash64
        Name0 = name0
        Name1 = name1
    }
}

/// Typed pipeline object carrying a live Basalt VMO capability handle across stages without copying payload text.
public class VmoCapabilityObject : ShellObject {
    /// Live packed 64-bit Basalt VMO capability handle.
    public var VmoHandle uint64

    /// Exact valid payload byte length inside the VMO.
    public var ByteLength uint64

    /// Expected 64-bit FNV-1a content hash of the payload.
    public var ContentHash64 uint64

    /// Source inode identifier when opened from BasaltFS, or 0 for newly emitted VMOs.
    public var SourceInodeId uint32

    /// True when the carried VMO handle is strictly read-only attenuated.
    public var IsReadOnly bool

    /// Initializes a new live VMO capability stream object.
    /// @param vmoHandle Live 64-bit Basalt VMO handle.
    /// @param byteLength Exact payload byte length.
    /// @param contentHash64 Expected 64-bit FNV-1a digest.
    /// @param sourceInodeId Source filesystem inode identifier, or 0.
    /// @param isReadOnly True when attenuated read-only without Write rights.
    public init(
        vmoHandle uint64,
        byteLength uint64,
        contentHash64 uint64,
        sourceInodeId uint32,
        isReadOnly bool
    ) : base(3U) {
        VmoHandle = vmoHandle
        ByteLength = byteLength
        ContentHash64 = contentHash64
        SourceInodeId = sourceInodeId
        IsReadOnly = isReadOnly
    }
}

/// Composable structured pipeline stage transforming a typed array of <see cref="ShellObject"/> items.
public interface IShellStage {
    /// Executes this stage against <paramref name="input"/> and writes resulting objects into <paramref name="output"/>.
    /// @param ctx Active shell execution context.
    /// @param input Upstream typed object array.
    /// @param inCount Number of valid items in <paramref name="input"/>.
    /// @param output Destination typed object array (capacity MaxBatchItems).
    /// @param outCount Receives number of valid items written to <paramref name="output"/>.
    /// @returns True when the stage succeeded without RPC or invariant errors.
    func Execute(ctx ShellContext, input[]ShellObject, inCount int32, output[]ShellObject, out outCount int32) bool;
}

/// Helper utilities for running multi-stage typed pipelines and recycling intermediate ShellObject allocations cleanly.
public shared class ShellPipeline {
    /// Releases all <see cref="ShellObject"/> instances inside <paramref name="items"/> up to <paramref name="count"/> back to the per-SIP heap.
    /// @param items Object buffer to clear.
    /// @param count Number of active entries to release.
    public func ReleaseItems(items[]ShellObject, count int32) void {
        var i int32 = 0
        while i < count {
            SipHeap.Release(items[i])
            i = i + 1
        }
    }

    /// Runs an ordered array of <see cref="IShellStage"/> stages through ping-pong typed object buffers, releasing all intermediate objects.
    /// @param ctx Active shell execution context.
    /// @param stages Ordered pipeline stages to compose.
    /// @param stageCount Number of stages in <paramref name="stages"/>.
    /// @param finalOutput Destination buffer receiving the final stage's typed objects.
    /// @param outFinalCount Receives count of objects emitted by the last stage.
    /// @returns True when every stage in the pipeline succeeded.
    public func RunChain(
        ctx ShellContext,
        stages[]IShellStage,
        stageCount int32,
        finalOutput[]ShellObject,
        out outFinalCount int32
    ) bool {
        outFinalCount = 0
        if stageCount <= 0 {
            return true
        }

        let bufA = [32]ShellObject{}
        let bufB = [32]ShellObject{}
        var curCount int32 = 0
        var useAAsInput = true

        var s int32 = 0
        while s < stageCount {
            let isLast = s == (stageCount - 1)
            let inBuf = if useAAsInput {
                bufA
            } else {
                bufB
            }
            let outBuf = if isLast {
                finalOutput
            } else if useAAsInput {
                bufB
            } else {
                bufA
            }
            var nextCount int32 = 0
            let ok = stages[s].Execute(ctx, inBuf, curCount, outBuf, out nextCount)
            if curCount > 0 {
                ReleaseItems(inBuf, curCount)
            }
            if !ok {
                if !isLast && nextCount > 0 {
                    ReleaseItems(outBuf, nextCount)
                }
                SipHeap.Release(bufA)
                SipHeap.Release(bufB)
                return false
            }
            curCount = nextCount
            useAAsInput = !useAAsInput
            s = s + 1
        }

        SipHeap.Release(bufA)
        SipHeap.Release(bufB)
        outFinalCount = curCount
        return true
    }
}

/// Verification-only self-checks covering ConsoleCore grammar, completion, table pipelines, and binary format classification.
public shared class ConsoleSelfChecks {
    /// Runs deterministic self-verification of `<noun> <verb>` parsing, unit suffixes, completion, and 4-verb Table pipe chains.
    /// @returns True when all grammar, completion, and pipe assertions pass.
    public func VerifyGrammarAndPipes() bool {
        let parsed = ParsedCommandLine()
        let line = [128]uint8{}
        var lLen int32 = 0
        TextBuf.AppendLiteral(
            line,
            ref lLen,
            128,
            "file list /apps | where size > 4kb | sort size order:desc | select name,size | take 2"
        )
        if !CommandParser.Parse(line, lLen, parsed) || parsed.StageCount != 5 {
            SipHeap.Release(line)
            SipHeap.Release(parsed)
            return false
        }
        if !TextBuf.EqualsIgnoreCase(line, parsed.Stages[0].TokOffs[0], parsed.Stages[0].TokLens[0], "file") ||
            !TextBuf
            .EqualsIgnoreCase(line, parsed.Stages[0].TokOffs[1], parsed.Stages[0].TokLens[1], "list") {
            SipHeap.Release(line)
            SipHeap.Release(parsed)
            return false
        }

        let tbl = ConsoleTable()
        let scratch = ConsoleTable()
        tbl.Reset(ConsoleTable.KindTable)
        let _ = tbl.AddColumn("name", false)
        let _ = tbl.AddColumn("kind", false)
        let _ = tbl.AddColumn("size", true)

        let r0 = tbl.AddRow()
        tbl.SetCellLiteral(r0, 0, "small.txt", 0UL)
        tbl.SetCellLiteral(r0, 1, "file", 0UL)
        tbl.SetCellU64(r0, 2, 1024UL)

        let r1 = tbl.AddRow()
        tbl.SetCellLiteral(r1, 0, "mid.elf", 0UL)
        tbl.SetCellLiteral(r1, 1, "file", 0UL)
        tbl.SetCellU64(r1, 2, 8192UL)

        let r2 = tbl.AddRow()
        tbl.SetCellLiteral(r2, 0, "big.exe", 0UL)
        tbl.SetCellLiteral(r2, 1, "file", 0UL)
        tbl.SetCellU64(r2, 2, 65536UL)

        let r3 = tbl.AddRow()
        tbl.SetCellLiteral(r3, 0, "huge.elf", 0UL)
        tbl.SetCellLiteral(r3, 1, "file", 0UL)
        tbl.SetCellU64(r3, 2, 131072UL)

        var ok = PipeEvaluator.ApplyPipes(line, parsed, tbl, scratch) &&
            tbl.ColCount == 2 &&
            tbl.RowCount == 2 &&
            tbl.CellNums[1] == 131072UL &&
            tbl.CellNums[ConsoleTable.MaxCols + 1] == 65536UL

        let sug = [32]uint8{}
        if ok {
            lLen = 0
            TextBuf.AppendLiteral(line, ref lLen, 128, "sys")
            let sLen = CommandCompleter.SuggestSuffix(line, lLen, sug, 32)
            ok = sLen == 3 && TextBuf.EqualsIgnoreCase(sug, 0, sLen, "tem")
        }
        if ok {
            lLen = 0
            TextBuf.AppendLiteral(line, ref lLen, 128, "volume f")
            let vLen = CommandCompleter.SuggestSuffix(line, lLen, sug, 32)
            ok = vLen == 5 && TextBuf.EqualsIgnoreCase(sug, 0, vLen, "ormat")
        }
        if ok {
            lLen = 0
            TextBuf.AppendLiteral(line, ref lLen, 128, "tas")
            ok = CommandCompleter.SuggestSuffix(line, lLen, sug, 32) == 0
        }
        if ok {
            lLen = 0
            TextBuf.AppendLiteral(line, ref lLen, 128, "win")
            ok = CommandCompleter.SuggestSuffix(line, lLen, sug, 32) == 0
        }
        if ok {
            var parsedSz uint64 = 0UL
            if !TextBuf.TryParseSizeOrU64(line, 0, 0, out parsedSz) {
                lLen = 0
                TextBuf.AppendLiteral(line, ref lLen, 128, "64kb")
                ok = TextBuf.TryParseSizeOrU64(line, 0, lLen, out parsedSz) && parsedSz == 65536UL
            } else {
                ok = false
            }
        }

        SipHeap.Release(sug)
        SipHeap.Release(scratch)
        SipHeap.Release(tbl)
        SipHeap.Release(line)
        SipHeap.Release(parsed)
        return ok
    }

    /// Runs deterministic self-verification across BPKG, ELF64, PE32+, PNG, UTF-8 text, and raw binary headers using <paramref name="scratchVaddr"/>.
    /// @param scratchVaddr Mapped writable 4 KB Ring-3 scratch page.
    /// @returns True when every format header classification matches expected outputs.
    public func VerifyFileFormatInspector(scratchVaddr uint64) bool {
        SipAbi.MemZero(scratchVaddr, 256UL)
        SipAbi.WriteU64(scratchVaddr, 0x474B5042544C5342UL)
        if FileFormatInspector.Classify(scratchVaddr, 64UL, 1024UL) != FileFormatInspector.FormatBpkg {
            return false
        }

        SipAbi.MemZero(scratchVaddr, 256UL)
        SipAbi.WriteU64(scratchVaddr, 0x0A1A0A0D474E5089UL)
        if FileFormatInspector.Classify(scratchVaddr, 64UL, 512UL) != FileFormatInspector.FormatPng {
            return false
        }

        SipAbi.MemZero(scratchVaddr, 256UL)
        SipAbi.WriteU32(scratchVaddr, 0x464C457FU)
        SipAbi.WriteU8(scratchVaddr + 4UL, 2U)
        SipAbi.WriteU16(scratchVaddr + 16UL, 2U)
        SipAbi.WriteU16(scratchVaddr + 18UL, 0xB7U)
        if FileFormatInspector.Classify(scratchVaddr, 64UL, 4096UL) != FileFormatInspector.FormatElf64Arm64 {
            return false
        }

        SipAbi.MemZero(scratchVaddr, 256UL)
        SipAbi.WriteU16(scratchVaddr, 0x5A4DU)
        SipAbi.WriteU32(scratchVaddr + 0x3CUL, 0x40U)
        SipAbi.WriteU32(scratchVaddr + 0x40UL, 0x00004550U)
        SipAbi.WriteU16(scratchVaddr + 0x44UL, 0x8664U)
        if FileFormatInspector.Classify(scratchVaddr, 128UL, 8192UL) != FileFormatInspector.FormatPe64X64 {
            return false
        }

        SipAbi.MemZero(scratchVaddr, 256UL)
        SipAbi.WriteU8(scratchVaddr + 0UL, 0x48U)
        SipAbi.WriteU8(scratchVaddr + 1UL, 0x69U)
        SipAbi.WriteU8(scratchVaddr + 2UL, 0xC3U)
        SipAbi.WriteU8(scratchVaddr + 3UL, 0xA9U)
        SipAbi.WriteU8(scratchVaddr + 4UL, 0x0AU)
        if FileFormatInspector.Classify(scratchVaddr, 5UL, 5UL) != FileFormatInspector.FormatUtf8Text {
            return false
        }

        SipAbi.WriteU8(scratchVaddr + 2UL, 0xFFU)
        if FileFormatInspector.Classify(scratchVaddr, 5UL, 5UL) != FileFormatInspector.FormatBinary {
            return false
        }
        return true
    }
}
