package Basalt.ConsoleCore

import Basalt.Sip.Common

/// Parsed single command stage representing `<noun> <verb> [target] [key:value ...]` or one pipe stage after `|`.
public class ParsedCommandStage {
    /// Maximum tokens stored per pipeline stage.
    public const MaxTokens int32 = 16

    /// Maximum named key:value options stored per stage.
    public const MaxOptions int32 = 8

    /// Number of raw tokens parsed in this stage.
    public var TokenCount int32 = 0

    /// Byte offsets into the input line buffer for each token.
    public var TokOffs[]int32 = [16]int32{}

    /// Byte lengths for each parsed token.
    public var TokLens[]int32 = [16]int32{}

    /// Non-zero when the corresponding token was delimited by double quotes.
    public var TokQuoted[]uint8 = [16]uint8{}

    /// Token index of the noun (0) or -1 when empty.
    public var NounTok int32 = -1

    /// Token index of the verb, or -1 when implicit default verb applies.
    public var VerbTok int32 = -1

    /// Token index of the primary positional target, or -1 when omitted.
    public var TargetTok int32 = -1

    /// Number of parsed key:value named options in this stage.
    public var OptionCount int32 = 0

    /// Starting byte offsets of option keys in the input line buffer.
    public var OptKeyOffs[]int32 = [8]int32{}

    /// Byte lengths of option keys.
    public var OptKeyLens[]int32 = [8]int32{}

    /// Starting byte offsets of option values in the input line buffer.
    public var OptValOffs[]int32 = [8]int32{}

    /// Byte lengths of option values.
    public var OptValLens[]int32 = [8]int32{}

    /// Initializes an empty parsed stage.
    public init() { }

    /// Resets all token and option indices to empty.
    public func Reset() void {
        TokenCount = 0
        NounTok = -1
        VerbTok = -1
        TargetTok = -1
        OptionCount = 0
    }

    /// Searches parsed key:value options for <paramref name="keyLit"/> case-insensitively.
    /// @param line Source input line byte array.
    /// @param keyLit Expected option key literal.
    /// @param outValOff Receives value starting offset in <paramref name="line"/>.
    /// @param outValLen Receives value byte length.
    /// @returns True when the option was provided.
    public func TryGetOption(line[]uint8, keyLit string, out outValOff int32, out outValLen int32) bool {
        outValOff = 0
        outValLen = 0
        var i int32 = 0
        while i < OptionCount {
            if TextBuf.EqualsIgnoreCase(line, OptKeyOffs[i], OptKeyLens[i], keyLit) {
                outValOff = OptValOffs[i]
                outValLen = OptValLens[i]
                return true
            }
            i = i + 1
        }
        return false
    }

    /// Grows the parallel option offset and length arrays dynamically when a stage carries more than MaxOptions key:value options.
    /// @param needed Minimum option slot count required.
    public func EnsureOptionCapacity(needed int32) void {
        if needed <= OptKeyOffs.Length {
            return
        }
        var newCap = OptKeyOffs.Length
        if newCap <= 0 {
            newCap = MaxOptions
        }
        while newCap < needed {
            newCap = newCap * 2
        }
        let nextKeyOffs = [newCap]int32{}
        let nextKeyLens = [newCap]int32{}
        let nextValOffs = [newCap]int32{}
        let nextValLens = [newCap]int32{}
        var i int32 = 0
        while i < OptionCount {
            nextKeyOffs[i] = OptKeyOffs[i]
            nextKeyLens[i] = OptKeyLens[i]
            nextValOffs[i] = OptValOffs[i]
            nextValLens[i] = OptValLens[i]
            i = i + 1
        }
        SipHeap.Release(OptKeyOffs)
        SipHeap.Release(OptKeyLens)
        SipHeap.Release(OptValOffs)
        SipHeap.Release(OptValLens)
        OptKeyOffs = nextKeyOffs
        OptKeyLens = nextKeyLens
        OptValOffs = nextValOffs
        OptValLens = nextValLens
    }

    /// Grows the parallel token offset, length, and quote-flag arrays dynamically when a stage carries more than MaxTokens tokens.
    /// @param needed Minimum token slot count required.
    public func EnsureTokenCapacity(needed int32) void {
        if needed <= TokOffs.Length {
            return
        }
        var newCap = TokOffs.Length
        if newCap <= 0 {
            newCap = MaxTokens
        }
        while newCap < needed {
            newCap = newCap * 2
        }
        let nextOffs = [newCap]int32{}
        let nextLens = [newCap]int32{}
        let nextQuoted = [newCap]uint8{}
        var i int32 = 0
        while i < TokenCount {
            nextOffs[i] = TokOffs[i]
            nextLens[i] = TokLens[i]
            nextQuoted[i] = TokQuoted[i]
            i = i + 1
        }
        SipHeap.Release(TokOffs)
        SipHeap.Release(TokLens)
        SipHeap.Release(TokQuoted)
        TokOffs = nextOffs
        TokLens = nextLens
        TokQuoted = nextQuoted
    }
}

/// Complete parsed command line containing a primary `<noun> <verb>` command and up to 4 piped table transform stages.
public class ParsedCommandLine {
    /// Maximum stages supported in one command line (1 primary + 4 pipe stages).
    public const MaxStages int32 = 5

    /// Array of parsed stages in left-to-right execution order.
    public var Stages[]ParsedCommandStage = [5]ParsedCommandStage{}

    /// Number of valid stages parsed (0 for blank input).
    public var StageCount int32 = 0

    /// True when tokenization encountered an unclosed quote or empty pipe segment.
    public var HasSyntaxError bool = false

    /// Initializes the parsed command line container and pre-allocates its stage slots.
    public init() {
        var i int32 = 0
        while i < MaxStages {
            Stages[i] = ParsedCommandStage()
            i = i + 1
        }
    }

    /// Resets all stages and error state prior to parsing a new command line.
    public func Reset() void {
        StageCount = 0
        HasSyntaxError = false
        var i int32 = 0
        while i < MaxStages {
            Stages[i].Reset()
            i = i + 1
        }
    }
}

/// Stateless tokenizer and `<noun> <verb> [target] [key:value ...]` grammar parser with pipe splitting and quoted value support.
public shared class CommandParser {
    /// Parses <paramref name="line"/> into primary and piped stages inside <paramref name="dst"/>.
    /// @param line Input ASCII byte buffer.
    /// @param length Valid byte length of <paramref name="line"/>.
    /// @param dst Pre-allocated parsed command structure populated in place.
    /// @returns True when syntax is valid (including empty lines).
    public func Parse(line[]uint8, length int32, dst ParsedCommandLine) bool {
        dst.Reset()
        if length < 0 || length > line.Length {
            dst.HasSyntaxError = true
            return false
        }
        var chk int32 = 0
        while chk < length {
            if line[chk] == 0U {
                dst.HasSyntaxError = true
                return false
            }
            chk = chk + 1
        }
        var stageIdx int32 = 0
        var pos int32 = 0
        var sawPipe = false

        while pos < length {
            while pos < length && (line[pos] == 32U || line[pos] == 9U) {
                pos = pos + 1
            }
            if pos >= length {
                break
            }
            if line[pos] == 124U {
                if dst.Stages[stageIdx].TokenCount == 0 || stageIdx + 1 >= ParsedCommandLine.MaxStages {
                    dst.HasSyntaxError = true
                    return false
                }
                ClassifyStage(line, dst.Stages[stageIdx], stageIdx == 0)
                stageIdx = stageIdx + 1
                sawPipe = true
                pos = pos + 1
                continue
            }

            let st = dst.Stages[stageIdx]
            st.EnsureTokenCapacity(st.TokenCount + 1)

            let tokIdx = st.TokenCount
            if line[pos] == 34U {
                pos = pos + 1
                let start = pos
                while pos < length && line[pos] != 34U {
                    pos = pos + 1
                }
                if pos >= length {
                    dst.HasSyntaxError = true
                    return false
                }
                st.TokOffs[tokIdx] = start
                st.TokLens[tokIdx] = pos - start
                st.TokQuoted[tokIdx] = 1U
                st.TokenCount = tokIdx + 1
                pos = pos + 1
            } else {
                let start = pos
                var inQuote = false
                while pos < length {
                    let c = line[pos]
                    if c == 34U {
                        inQuote = !inQuote
                    } else if !inQuote && (c == 32U || c == 9U || c == 124U) {
                        break
                    }
                    pos = pos + 1
                }
                if inQuote {
                    dst.HasSyntaxError = true
                    return false
                }
                st.TokOffs[tokIdx] = start
                st.TokLens[tokIdx] = pos - start
                st.TokQuoted[tokIdx] = 0U
                st.TokenCount = tokIdx + 1
            }
            sawPipe = false
        }

        if sawPipe {
            dst.HasSyntaxError = true
            return false
        }
        if dst.Stages[stageIdx].TokenCount > 0 {
            ClassifyStage(line, dst.Stages[stageIdx], stageIdx == 0)
            dst.StageCount = stageIdx + 1
        } else {
            dst.StageCount = 0
        }
        return true
    }

    /// Classifies tokens in <paramref name="stage"/> into noun, verb, positional target, and named key:value options.
    /// @param line Source input ASCII byte buffer.
    /// @param stage Stage structure to classify in place.
    /// @param isPrimary True for the leading `<noun> <verb>` command, false for a pipe stage.
    private func ClassifyStage(line[]uint8, stage ParsedCommandStage, isPrimary bool) void {
        if stage.TokenCount <= 0 {
            return
        }
        stage.NounTok = 0
        var startIdx int32 = 1
        if isPrimary {
            let isUtility = TextBuf.EqualsIgnoreCase(line, stage.TokOffs[0], stage.TokLens[0], "help") ||
                TextBuf.EqualsIgnoreCase(line, stage.TokOffs[0], stage.TokLens[0], "clear")
            if !isUtility && stage.TokenCount >= 2 {
                if !IsKeyValueToken(line, stage.TokOffs[1], stage.TokLens[1], stage.TokQuoted[1]) {
                    stage.VerbTok = 1
                    startIdx = 2
                }
            }
        }

        var i = startIdx
        while i < stage.TokenCount {
            let off = stage.TokOffs[i]
            let len = stage.TokLens[i]
            let quoted = stage.TokQuoted[i]
            var colonIdx int32 = -1
            if quoted == 0U {
                colonIdx = FindOptionColon(line, off, len)
            }
            if colonIdx > 0 {
                stage.EnsureOptionCapacity(stage.OptionCount + 1)
                let optIdx = stage.OptionCount
                stage.OptKeyOffs[optIdx] = off
                stage.OptKeyLens[optIdx] = colonIdx
                var valOff = off + colonIdx + 1
                var valLen = len - colonIdx - 1
                if valLen >= 2 && line[valOff] == 34U && line[valOff + valLen - 1] == 34U {
                    valOff = valOff + 1
                    valLen = valLen - 2
                }
                stage.OptValOffs[optIdx] = valOff
                stage.OptValLens[optIdx] = valLen
                stage.OptionCount = optIdx + 1
            } else if stage.TargetTok < 0 {
                stage.TargetTok = i
            }
            i = i + 1
        }
    }

    /// Tests whether a token has the unquoted `key:value` named option form without mistaking PCI BDFs or paths.
    /// @param line Source input line.
    /// @param off Token starting offset.
    /// @param len Token byte length.
    /// @param quoted Non-zero when token was quoted.
    /// @returns True when the token is a named option.
    private func IsKeyValueToken(line[]uint8, off int32, len int32, quoted uint8) bool {
        if quoted != 0U {
            return false
        }
        return FindOptionColon(line, off, len) > 0
    }

    /// Finds the delimiter colon index of an alphabetic option key (e.g. `size:64kb`, `text:"hi"`), rejecting PCI BDF tokens (`00:02.0`), URIs (`https://...`), GitHub package refs (`gh:...`, `github:...`), and IPv6 literals (`feaa::1`).
    /// @param line Source input line.
    /// @param off Token starting offset.
    /// @param len Token byte length.
    /// @returns Relative colon index inside the token, or -1 if not an option.
    private func FindOptionColon(line[]uint8, off int32, len int32) int32 {
        var i int32 = 0
        var hasAlpha = false
        while i < len {
            let c = line[off + i]
            if c == 58U {
                if (i + 2) < len && line[off + i + 1] == 47U && line[off + i + 2] == 47U {
                    return -1
                }
                if (i + 1) < len && line[off + i + 1] == 58U {
                    return -1
                }
                if (i == 2 && TextBuf.EqualsIgnoreCase(line, off, 3, "gh:")) ||
                    (i == 6 && TextBuf.EqualsIgnoreCase(line, off, 7, "github:")) {
                    return -1
                }
                return if hasAlpha && i > 0 {
                    i
                } else {
                    -1
                }
            }
            if (c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) {
                hasAlpha = true
            } else if c != 95U && c != 45U {
                return -1
            }
            i = i + 1
        }
        return -1
    }
}
