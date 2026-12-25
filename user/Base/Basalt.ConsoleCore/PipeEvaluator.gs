package Basalt.ConsoleCore

/// Evaluates the four universal structured Table pipe verbs (`where`, `sort`, `select`, `take`) over a <see cref="ConsoleTable"/>.
public shared class PipeEvaluator {
    /// Applies all pipe stages (indices 1..StageCount-1) in <paramref name="cmd"/> to <paramref name="table"/> using <paramref name="scratch"/>.
    /// @param line Input ASCII command line buffer.
    /// @param cmd Parsed command line containing pipe stages.
    /// @param table Active structured result table transformed in place.
    /// @param scratch Reusable temporary table avoiding heap allocations.
    /// @returns True when every pipe stage succeeded, or false after setting an error on <paramref name="table"/>.
    public func ApplyPipes(line[]uint8, cmd ParsedCommandLine, table ConsoleTable, scratch ConsoleTable) bool {
        if cmd.StageCount <= 1 {
            return true
        }
        if table.Kind != ConsoleTable.KindTable {
            table.SetError("Pipes require a Table result. Run a list command before |")
            return false
        }
        var s int32 = 1
        while s < cmd.StageCount {
            let st = cmd.Stages[s]
            let opOff = st.TokOffs[0]
            let opLen = st.TokLens[0]
            if TextBuf.EqualsIgnoreCase(line, opOff, opLen, "where") {
                if !ApplyWhere(line, st, table, scratch) {
                    return false
                }
            } else if TextBuf.EqualsIgnoreCase(line, opOff, opLen, "sort") {
                if !ApplySort(line, st, table) {
                    return false
                }
            } else if TextBuf.EqualsIgnoreCase(line, opOff, opLen, "select") {
                if !ApplySelect(line, st, table, scratch) {
                    return false
                }
            } else if TextBuf.EqualsIgnoreCase(line, opOff, opLen, "take") {
                if !ApplyTake(line, st, table) {
                    return false
                }
            } else {
                table.SetError("Unknown pipe verb. Supported: where, sort, select, take")
                return false
            }
            s = s + 1
        }
        return true
    }

    /// Evaluates `where <col> <op> <value>` filtering rows in place.
    /// @param line Input command buffer.
    /// @param st Parsed pipe stage.
    /// @param table Active table.
    /// @param scratch Temporary table buffer.
    /// @returns True on success.
    private func ApplyWhere(line[]uint8, st ParsedCommandStage, table ConsoleTable, scratch ConsoleTable) bool {
        if st.TokenCount < 4 {
            table.SetError("Usage: | where <column> <==|!=|>|>=|<|<=|contains> <value>")
            return false
        }
        let colIdx = table.FindColumn(line, st.TokOffs[1], st.TokLens[1])
        if colIdx < 0 {
            table.SetError("Unknown column in where filter")
            return false
        }
        let opOff = st.TokOffs[2]
        let opLen = st.TokLens[2]
        let valOff = st.TokOffs[3]
        let valLen = st.TokLens[3]
        var rhsNum uint64 = 0UL
        let hasNum = TextBuf.TryParseSizeOrU64(line, valOff, valLen, out rhsNum)

        scratch.Reset(ConsoleTable.KindTable)
        CopySchema(table, scratch)

        var r int32 = 0
        while r < table.RowCount {
            let cellIdx = (r * ConsoleTable.MaxCols) + colIdx
            let cOff = cellIdx * ConsoleTable.CellStride
            let cLen = table.CellLens[cellIdx]
            let cNum = table.CellNums[cellIdx]
            let useNum = table.ColIsNumeric[colIdx] != 0U && hasNum
            var matched = false

            if TextBuf.EqualsIgnoreCase(line, opOff, opLen, "==") {
                matched = if useNum {
                    cNum == rhsNum
                } else {
                    TextBuf.SliceEqualsIgnoreCase(table.CellText, cOff, cLen, line, valOff, valLen)
                }
            } else if TextBuf.EqualsIgnoreCase(line, opOff, opLen, "!=") {
                matched = if useNum {
                    cNum != rhsNum
                } else {
                    !TextBuf.SliceEqualsIgnoreCase(table.CellText, cOff, cLen, line, valOff, valLen)
                }
            } else if TextBuf.EqualsIgnoreCase(line, opOff, opLen, ">") {
                matched = if useNum {
                    cNum > rhsNum
                } else {
                    TextBuf.CompareIgnoreCase(table.CellText, cOff, cLen, line, valOff, valLen) > 0
                }
            } else if TextBuf.EqualsIgnoreCase(line, opOff, opLen, ">=") {
                matched = if useNum {
                    cNum >= rhsNum
                } else {
                    TextBuf.CompareIgnoreCase(table.CellText, cOff, cLen, line, valOff, valLen) >= 0
                }
            } else if TextBuf.EqualsIgnoreCase(line, opOff, opLen, "<") {
                matched = if useNum {
                    cNum < rhsNum
                } else {
                    TextBuf.CompareIgnoreCase(table.CellText, cOff, cLen, line, valOff, valLen) < 0
                }
            } else if TextBuf.EqualsIgnoreCase(line, opOff, opLen, "<=") {
                matched = if useNum {
                    cNum <= rhsNum
                } else {
                    TextBuf.CompareIgnoreCase(table.CellText, cOff, cLen, line, valOff, valLen) <= 0
                }
            } else if TextBuf.EqualsIgnoreCase(line, opOff, opLen, "contains") {
                matched = TextBuf.ContainsIgnoreCase(table.CellText, cOff, cLen, line, valOff, valLen)
            } else {
                table.SetError("Unknown operator in where. Supported: == != > >= < <= contains")
                return false
            }

            if matched {
                let dstRow = scratch.AddRow()
                if dstRow >= 0 {
                    CopyRow(table, r, scratch, dstRow)
                }
            }
            r = r + 1
        }
        table.CopyFrom(scratch)
        return true
    }

    /// Evaluates `sort <col> [order:asc|desc]` stably sorting rows in place.
    /// @param line Input command buffer.
    /// @param st Parsed pipe stage.
    /// @param table Active table.
    /// @returns True on success.
    private func ApplySort(line[]uint8, st ParsedCommandStage, table ConsoleTable) bool {
        if st.TokenCount < 2 {
            table.SetError("Usage: | sort <column> [order:asc|desc]")
            return false
        }
        let colIdx = table.FindColumn(line, st.TokOffs[1], st.TokLens[1])
        if colIdx < 0 {
            table.SetError("Unknown column in sort")
            return false
        }
        var descending = false
        var optOff int32 = 0
        var optLen int32 = 0
        if st.TryGetOption(line, "order", out optOff, out optLen) {
            if TextBuf.EqualsIgnoreCase(line, optOff, optLen, "desc") {
                descending = true
            } else if !TextBuf.EqualsIgnoreCase(line, optOff, optLen, "asc") {
                table.SetError("Invalid sort order. Use order:asc or order:desc")
                return false
            }
        }

        var i int32 = 1
        while i < table.RowCount {
            var j = i
            while j > 0 {
                let cmp = CompareRows(table, j - 1, j, colIdx)
                let swap = if descending {
                    cmp < 0
                } else {
                    cmp > 0
                }
                if !swap {
                    break
                }
                SwapRows(table, j - 1, j)
                j = j - 1
            }
            i = i + 1
        }
        return true
    }

    /// Evaluates `select <col1,col2,...>` projecting selected columns into a new table schema.
    /// @param line Input command buffer.
    /// @param st Parsed pipe stage.
    /// @param table Active table.
    /// @param scratch Temporary table buffer.
    /// @returns True on success.
    private func ApplySelect(line[]uint8, st ParsedCommandStage, table ConsoleTable, scratch ConsoleTable) bool {
        if st.TokenCount < 2 {
            table.SetError("Usage: | select <col1,col2,...>")
            return false
        }
        let colMap = [8]int32{}
        var selCount int32 = 0
        var tokIdx int32 = 1
        while tokIdx < st.TokenCount {
            let tOff = st.TokOffs[tokIdx]
            let tLen = st.TokLens[tokIdx]
            var start int32 = 0
            var k int32 = 0
            while k <= tLen {
                if k == tLen || line[tOff + k] == 44U {
                    let partLen = k - start
                    if partLen > 0 {
                        let found = table.FindColumn(line, tOff + start, partLen)
                        if found < 0 {
                            table.SetError("Unknown column in select")
                            return false
                        }
                        if selCount >= ConsoleTable.MaxCols {
                            table.SetError("Too many columns in select (max 8)")
                            return false
                        }
                        colMap[selCount] = found
                        selCount = selCount + 1
                    }
                    start = k + 1
                }
                k = k + 1
            }
            tokIdx = tokIdx + 1
        }
        if selCount == 0 {
            table.SetError("Select requires at least one column name")
            return false
        }

        scratch.Reset(ConsoleTable.KindTable)
        var c int32 = 0
        while c < selCount {
            let srcCol = colMap[c]
            let nLen = table.ColNameLens[srcCol]
            scratch.ColNameLens[c] = nLen
            scratch.ColIsNumeric[c] = table.ColIsNumeric[srcCol]
            var j int32 = 0
            while j < nLen {
                scratch.ColNames[(c * ConsoleTable.ColNameStride) + j] = table.ColNames[
                    (srcCol * ConsoleTable.ColNameStride) + j
                ]
                j = j + 1
            }
            c = c + 1
        }
        scratch.ColCount = selCount

        var r int32 = 0
        while r < table.RowCount {
            let dstRow = scratch.AddRow()
            c = 0
            while c < selCount {
                let srcCol = colMap[c]
                let srcIdx = (r * ConsoleTable.MaxCols) + srcCol
                scratch.SetCellSlice(
                    dstRow,
                    c,
                    table.CellText,
                    srcIdx * ConsoleTable.CellStride,
                    table.CellLens[srcIdx],
                    table.CellNums[srcIdx]
                )
                c = c + 1
            }
            r = r + 1
        }
        table.CopyFrom(scratch)
        return true
    }

    /// Evaluates `take <n>` truncating row count to the first N rows.
    /// @param line Input command buffer.
    /// @param st Parsed pipe stage.
    /// @param table Active table.
    /// @returns True on success.
    private func ApplyTake(line[]uint8, st ParsedCommandStage, table ConsoleTable) bool {
        if st.TokenCount < 2 {
            table.SetError("Usage: | take <count>")
            return false
        }
        var n uint64 = 0UL
        if !TextBuf.TryParseSizeOrU64(line, st.TokOffs[1], st.TokLens[1], out n) {
            table.SetError("take requires a non-negative integer count")
            return false
        }
        if n < uint64(table.RowCount) {
            table.RowCount = int32(n)
        }
        return true
    }

    /// Copies column definitions from <paramref name="src"/> to <paramref name="dst"/>.
    /// @param src Source table.
    /// @param dst Destination table.
    private func CopySchema(src ConsoleTable, dst ConsoleTable) void {
        dst.ColCount = src.ColCount
        var c int32 = 0
        while c < src.ColCount {
            dst.ColNameLens[c] = src.ColNameLens[c]
            dst.ColIsNumeric[c] = src.ColIsNumeric[c]
            let off = c * ConsoleTable.ColNameStride
            var j int32 = 0
            while j < src.ColNameLens[c] {
                dst.ColNames[off + j] = src.ColNames[off + j]
                j = j + 1
            }
            c = c + 1
        }
    }

    /// Copies all cells of row <paramref name="srcRow"/> into row <paramref name="dstRow"/>.
    /// @param src Source table.
    /// @param srcRow Source row index.
    /// @param dst Destination table.
    /// @param dstRow Destination row index.
    private func CopyRow(src ConsoleTable, srcRow int32, dst ConsoleTable, dstRow int32) void {
        var c int32 = 0
        while c < src.ColCount {
            let srcIdx = (srcRow * ConsoleTable.MaxCols) + c
            dst.SetCellSlice(
                dstRow,
                c,
                src.CellText,
                srcIdx * ConsoleTable.CellStride,
                src.CellLens[srcIdx],
                src.CellNums[srcIdx]
            )
            c = c + 1
        }
    }

    /// Compares two rows on column <paramref name="colIdx"/> using numeric ordering for numeric columns and case-folded ASCII otherwise.
    /// @param table Active table.
    /// @param rowA First row index.
    /// @param rowB Second row index.
    /// @param colIdx Column index.
    /// @returns Negative when rowA precedes rowB, 0 when equal, positive otherwise.
    private func CompareRows(table ConsoleTable, rowA int32, rowB int32, colIdx int32) int32 {
        let idxA = (rowA * ConsoleTable.MaxCols) + colIdx
        let idxB = (rowB * ConsoleTable.MaxCols) + colIdx
        if table.ColIsNumeric[colIdx] != 0U {
            if table.CellNums[idxA] < table.CellNums[idxB] {
                return -1
            }
            if table.CellNums[idxA] > table.CellNums[idxB] {
                return 1
            }
            return 0
        }
        return TextBuf.CompareIgnoreCase(
            table.CellText,
            idxA * ConsoleTable.CellStride,
            table.CellLens[idxA],
            table.CellText,
            idxB * ConsoleTable.CellStride,
            table.CellLens[idxB]
        )
    }

    /// Swaps all cells between <paramref name="rowA"/> and <paramref name="rowB"/> in place.
    /// @param table Active table.
    /// @param rowA First row index.
    /// @param rowB Second row index.
    private func SwapRows(table ConsoleTable, rowA int32, rowB int32) void {
        let tmp = [48]uint8{}
        var c int32 = 0
        while c < table.ColCount {
            let idxA = (rowA * ConsoleTable.MaxCols) + c
            let idxB = (rowB * ConsoleTable.MaxCols) + c
            let offA = idxA * ConsoleTable.CellStride
            let offB = idxB * ConsoleTable.CellStride
            let lenA = table.CellLens[idxA]
            let lenB = table.CellLens[idxB]
            let numA = table.CellNums[idxA]
            var i int32 = 0
            while i < lenA {
                tmp[i] = table.CellText[offA + i]
                i = i + 1
            }
            i = 0
            while i < lenB {
                table.CellText[offA + i] = table.CellText[offB + i]
                i = i + 1
            }
            i = 0
            while i < lenA {
                table.CellText[offB + i] = tmp[i]
                i = i + 1
            }
            table.CellLens[idxA] = lenB
            table.CellLens[idxB] = lenA
            table.CellNums[idxA] = table.CellNums[idxB]
            table.CellNums[idxB] = numA
            c = c + 1
        }
    }
}
