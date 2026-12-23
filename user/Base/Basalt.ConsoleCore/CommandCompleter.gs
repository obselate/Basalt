package Basalt.ConsoleCore

/// Context-aware four-stage inline ghost-text and Tab completion engine for `<noun> <verb> [target] [key:value]` and pipe verbs.
public shared class CommandCompleter {
    /// Computes the remaining ghost-text suffix for the current prompt line and writes it into <paramref name="outSuffix"/>.
    /// @param line Current input ASCII line buffer.
    /// @param len Current valid byte length of <paramref name="line"/>.
    /// @param outSuffix Destination byte array receiving the inline completion suffix.
    /// @param outCap Capacity of <paramref name="outSuffix"/>.
    /// @returns Byte length written into <paramref name="outSuffix"/>, or 0 when no suggestion matches.
    public func SuggestSuffix(line[]uint8, len int32, outSuffix[]uint8, outCap int32) int32 {
        if len <= 0 {
            return 0
        }
        var stageStart int32 = 0
        var inPipe = false
        var i int32 = 0
        while i < len {
            if line[i] == 124U {
                stageStart = i + 1
                inPipe = true
            }
            i = i + 1
        }

        let tOffs = [8]int32{}
        let tLens = [8]int32{}
        var tCount int32 = 0
        var p = stageStart
        while p < len && tCount < 8 {
            while p < len && (line[p] == 32U || line[p] == 9U) {
                p = p + 1
            }
            if p >= len {
                break
            }
            let s = p
            while p < len && line[p] != 32U && line[p] != 9U {
                p = p + 1
            }
            tOffs[tCount] = s
            tLens[tCount] = p - s
            tCount = tCount + 1
        }
        let endsWithSpace = line[len - 1] == 32U || line[len - 1] == 9U

        if inPipe {
            if tCount == 0 || (tCount == 1 && !endsWithSpace) {
                let pOff = if tCount == 1 {
                    tOffs[0]
                } else {
                    0
                }
                let pLen = if tCount == 1 {
                    tLens[0]
                } else {
                    0
                }
                return MatchPipeVerb(line, pOff, pLen, outSuffix, outCap)
            }
            if tCount >= 2 && TextBuf.EqualsIgnoreCase(line, tOffs[0], tLens[0], "sort") {
                let lastOff = if endsWithSpace {
                    0
                } else {
                    tOffs[tCount - 1]
                }
                let lastLen = if endsWithSpace {
                    0
                } else {
                    tLens[tCount - 1]
                }
                return MatchLiteralPrefix("order:desc", line, lastOff, lastLen, outSuffix, outCap)
            }
            return 0
        }

        if tCount == 0 {
            return 0
        }
        if tCount == 1 && !endsWithSpace {
            return MatchPrimaryNoun(line, tOffs[0], tLens[0], outSuffix, outCap)
        }
        if (tCount == 1 && endsWithSpace) || (tCount == 2 && !endsWithSpace) {
            let vOff = if tCount == 2 {
                tOffs[1]
            } else {
                0
            }
            let vLen = if tCount == 2 {
                tLens[1]
            } else {
                0
            }
            return MatchVerbForNoun(line, tOffs[0], tLens[0], vOff, vLen, outSuffix, outCap)
        }

        let curOff = if endsWithSpace {
            0
        } else {
            tOffs[tCount - 1]
        }
        let curLen = if endsWithSpace {
            0
        } else {
            tLens[tCount - 1]
        }
        return MatchOptionForCommand(line, tOffs[0], tLens[0], tOffs[1], tLens[1], curOff, curLen, outSuffix, outCap)
    }

    /// Matches a prefix against the top-level Basalt nouns plus `help` and `clear`.
    /// @param buf Source line buffer.
    /// @param off Token starting offset.
    /// @param len Token byte length.
    /// @param dst Output suffix buffer.
    /// @param cap Output suffix capacity.
    /// @returns Suffix length written.
    private func MatchPrimaryNoun(buf[]uint8, off int32, len int32, dst[]uint8, cap int32) int32 {
        var n = MatchLiteralPrefix("system", buf, off, len, dst, cap)
        if n > 0 {
            return n
        }
        n = MatchLiteralPrefix("service", buf, off, len, dst, cap)
        if n > 0 {
            return n
        }
        n = MatchLiteralPrefix("device", buf, off, len, dst, cap)
        if n > 0 {
            return n
        }
        n = MatchLiteralPrefix("volume", buf, off, len, dst, cap)
        if n > 0 {
            return n
        }
        n = MatchLiteralPrefix("file", buf, off, len, dst, cap)
        if n > 0 {
            return n
        }
        n = MatchLiteralPrefix("cap", buf, off, len, dst, cap)
        if n > 0 {
            return n
        }
        n = MatchLiteralPrefix("pkg", buf, off, len, dst, cap)
        if n > 0 {
            return n
        }
        n = MatchLiteralPrefix("net", buf, off, len, dst, cap)
        if n > 0 {
            return n
        }
        n = MatchLiteralPrefix("install", buf, off, len, dst, cap)
        if n > 0 {
            return n
        }
        n = MatchLiteralPrefix("help", buf, off, len, dst, cap)
        if n > 0 {
            return n
        }
        return MatchLiteralPrefix("clear", buf, off, len, dst, cap)
    }

    /// Matches a verb prefix against the valid verbs for the parsed noun.
    /// @param buf Source line buffer.
    /// @param nOff Noun offset.
    /// @param nLen Noun length.
    /// @param vOff Verb prefix offset.
    /// @param vLen Verb prefix length.
    /// @param dst Output suffix buffer.
    /// @param cap Output suffix capacity.
    /// @returns Suffix length written.
    private func MatchVerbForNoun(
        buf[]uint8,
        nOff int32,
        nLen int32,
        vOff int32,
        vLen int32,
        dst[]uint8,
        cap int32
    ) int32 {
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "system") {
            var n = MatchLiteralPrefix("status", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("version", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("audit", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("memory", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("cpus", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("compat", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("keymap", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("user", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("log", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("reboot", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            return MatchLiteralPrefix("halt", buf, vOff, vLen, dst, cap)
        }
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "service") {
            var n = MatchLiteralPrefix("list", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("inspect", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("restart", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("stop", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            return MatchLiteralPrefix("start", buf, vOff, vLen, dst, cap)
        }
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "device") {
            let n = MatchLiteralPrefix("list", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            return MatchLiteralPrefix("inspect", buf, vOff, vLen, dst, cap)
        }
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "volume") {
            var n = MatchLiteralPrefix("status", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("list", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("mount", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("unmount", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("sync", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            return MatchLiteralPrefix("format", buf, vOff, vLen, dst, cap)
        }
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "file") {
            var n = MatchLiteralPrefix("list", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("cd", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("read", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("write", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("mkdir", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("copy", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("move", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("remove", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("hash", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("info", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("stat", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("view", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("edit", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            return MatchLiteralPrefix("open", buf, vOff, vLen, dst, cap)
        }
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "cap") {
            var n = MatchLiteralPrefix("list", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("create", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("attenuate", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            return MatchLiteralPrefix("revoke", buf, vOff, vLen, dst, cap)
        }
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "pkg") {
            var n = MatchLiteralPrefix("list", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("info", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("sync", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("search", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("install", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("remove", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            return MatchLiteralPrefix("run", buf, vOff, vLen, dst, cap)
        }
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "net") {
            var n = MatchLiteralPrefix("status", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("dhcp", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("dns", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("ping", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("fetch", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            return MatchLiteralPrefix("time", buf, vOff, vLen, dst, cap)
        }
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "install") {
            var n = MatchLiteralPrefix("status", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("inspect", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("run", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("update", buf, vOff, vLen, dst, cap)
            if n > 0 {
                return n
            }
            return MatchLiteralPrefix("rollback", buf, vOff, vLen, dst, cap)
        }
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "help") {
            return MatchPrimaryNoun(buf, vOff, vLen, dst, cap)
        }
        return 0
    }

    /// Suggests valid `key:` option prefixes or canonical targets for the active `(noun, verb)` pair.
    /// @param buf Source line buffer.
    /// @param nOff Noun offset.
    /// @param nLen Noun length.
    /// @param vOff Verb offset.
    /// @param vLen Verb length.
    /// @param pOff Current trailing token offset.
    /// @param pLen Current trailing token length.
    /// @param dst Output suffix buffer.
    /// @param cap Output suffix capacity.
    /// @returns Suffix length written.
    private func MatchOptionForCommand(
        buf[]uint8,
        nOff int32,
        nLen int32,
        vOff int32,
        vLen int32,
        pOff int32,
        pLen int32,
        dst[]uint8,
        cap int32
    ) int32 {
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "volume") && TextBuf.EqualsIgnoreCase(buf, vOff, vLen, "format") {
            return MatchLiteralPrefix("confirm:yes", buf, pOff, pLen, dst, cap)
        }
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "file") {
            if TextBuf.EqualsIgnoreCase(buf, vOff, vLen, "read") {
                let n = MatchLiteralPrefix("as:text", buf, pOff, pLen, dst, cap)
                if n > 0 {
                    return n
                }
                return MatchLiteralPrefix("limit:256", buf, pOff, pLen, dst, cap)
            }
            if TextBuf.EqualsIgnoreCase(buf, vOff, vLen, "write") {
                return MatchLiteralPrefix("text:\"", buf, pOff, pLen, dst, cap)
            }
            if TextBuf.EqualsIgnoreCase(buf, vOff, vLen, "copy") || TextBuf.EqualsIgnoreCase(buf, vOff, vLen, "move") {
                return MatchLiteralPrefix("to:", buf, pOff, pLen, dst, cap)
            }
        }
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "cap") {
            if TextBuf.EqualsIgnoreCase(buf, vOff, vLen, "create") {
                return MatchLiteralPrefix("size:4kb", buf, pOff, pLen, dst, cap)
            }
            if TextBuf.EqualsIgnoreCase(buf, vOff, vLen, "attenuate") {
                return MatchLiteralPrefix("rights:ro", buf, pOff, pLen, dst, cap)
            }
        }
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "pkg") {
            if TextBuf.EqualsIgnoreCase(buf, vOff, vLen, "install") || TextBuf.EqualsIgnoreCase(
                buf,
                vOff,
                vLen,
                "upgrade"
            ) {
                var n = MatchLiteralPrefix("gh:", buf, pOff, pLen, dst, cap)
                if n > 0 {
                    return n
                }
                n = MatchLiteralPrefix("https://", buf, pOff, pLen, dst, cap)
                if n > 0 {
                    return n
                }
                return MatchLiteralPrefix("/users/default/work/", buf, pOff, pLen, dst, cap)
            }
            return MatchLiteralPrefix("/pkgs/", buf, pOff, pLen, dst, cap)
        }
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "net") {
            if TextBuf.EqualsIgnoreCase(buf, vOff, vLen, "fetch") {
                let n = MatchLiteralPrefix("https://", buf, pOff, pLen, dst, cap)
                if n > 0 {
                    return n
                }
                return MatchLiteralPrefix("out:", buf, pOff, pLen, dst, cap)
            }
        }
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "install") {
            if TextBuf.EqualsIgnoreCase(buf, vOff, vLen, "run") {
                let c = MatchLiteralPrefix("confirm:erase", buf, pOff, pLen, dst, cap)
                if c > 0 {
                    return c
                }
            }
            let n = MatchLiteralPrefix("target:nvme", buf, pOff, pLen, dst, cap)
            if n > 0 {
                return n
            }
            return MatchLiteralPrefix("target:ahci", buf, pOff, pLen, dst, cap)
        }
        if TextBuf.EqualsIgnoreCase(buf, nOff, nLen, "service") {
            var n = MatchLiteralPrefix("NET.IP", buf, pOff, pLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("BLK.NVME", buf, pOff, pLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("BLK.AHCI", buf, pOff, pLen, dst, cap)
            if n > 0 {
                return n
            }
            n = MatchLiteralPrefix("FS.ROOT", buf, pOff, pLen, dst, cap)
            if n > 0 {
                return n
            }
            return MatchLiteralPrefix("HID.IN", buf, pOff, pLen, dst, cap)
        }
        return 0
    }

    /// Matches a prefix against the four universal Table pipe verbs.
    /// @param buf Source line buffer.
    /// @param off Prefix offset.
    /// @param len Prefix length.
    /// @param dst Output suffix buffer.
    /// @param cap Output suffix capacity.
    /// @returns Suffix length written.
    private func MatchPipeVerb(buf[]uint8, off int32, len int32, dst[]uint8, cap int32) int32 {
        var n = MatchLiteralPrefix("where", buf, off, len, dst, cap)
        if n > 0 {
            return n
        }
        n = MatchLiteralPrefix("sort", buf, off, len, dst, cap)
        if n > 0 {
            return n
        }
        n = MatchLiteralPrefix("select", buf, off, len, dst, cap)
        if n > 0 {
            return n
        }
        return MatchLiteralPrefix("take", buf, off, len, dst, cap)
    }

    /// Emits the untyped suffix of <paramref name="candidate"/> when it strictly extends the prefix slice.
    /// @param candidate Candidate literal string.
    /// @param buf Prefix buffer.
    /// @param off Prefix offset.
    /// @param len Prefix length.
    /// @param dst Output suffix buffer.
    /// @param cap Output suffix capacity.
    /// @returns Number of suffix bytes emitted, or 0 if not a strict match.
    private func MatchLiteralPrefix(candidate string, buf[]uint8, off int32, len int32, dst[]uint8, cap int32) int32 {
        if len >= candidate.Length {
            return 0
        }
        if !TextBuf.LiteralStartsWith(candidate, buf, off, len) {
            return 0
        }
        var outLen int32 = 0
        var i = len
        while i < candidate.Length && outLen < cap {
            dst[outLen] = uint8(candidate[i])
            outLen = outLen + 1
            i = i + 1
        }
        return outLen
    }
}
