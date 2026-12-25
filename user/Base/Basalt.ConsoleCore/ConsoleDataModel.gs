package Basalt.ConsoleCore

/// Zero-allocation ASCII byte-buffer formatting, comparison, and numeric parsing helpers for the interactive console.
public shared class TextBuf {
    /// Reusable digit reversal buffer for zero-allocation base-10 formatting.
    private var _u64Tmp[]uint8 = [24]uint8{}

    /// Returns the lowercase ASCII equivalent of <paramref name="c"/> when it is in A..Z.
    /// @param c Input ASCII byte.
    /// @returns Lowercase ASCII byte.
    public func ToLower(c uint8) uint8 -> if c >= 65U && c <= 90U {
        c + 32U
    } else {
        c
    }

    /// Appends a single ASCII byte to <paramref name="dst"/> if capacity allows.
    /// @param dst Target byte array.
    /// @param len Current valid length updated in place.
    /// @param cap Maximum byte capacity of <paramref name="dst"/>.
    /// @param ch Byte value to append.
    public func AppendByte(dst[]uint8, ref len int32, cap int32, ch uint8) void {
        if len < cap {
            dst[len] = ch
            len = len + 1
        }
    }

    /// Appends a frozen NativeAOT literal string to <paramref name="dst"/>.
    /// @param dst Target byte array.
    /// @param len Current valid length updated in place.
    /// @param cap Maximum byte capacity of <paramref name="dst"/>.
    /// @param lit Literal string to append.
    public func AppendLiteral(dst[]uint8, ref len int32, cap int32, lit string) void {
        var i int32 = 0
        let n = lit.Length
        while i < n && len < cap {
            let v = uint32(lit[i])
            dst[len] = if v <= 0x7FU {
                uint8(v)
            } else {
                0x3FU
            }
            len = len + 1
            i = i + 1
        }
    }

    /// Appends a slice from <paramref name="src"/> into <paramref name="dst"/>.
    /// @param dst Target byte array.
    /// @param len Current valid length updated in place.
    /// @param cap Maximum byte capacity of <paramref name="dst"/>.
    /// @param src Source byte array.
    /// @param srcOff Starting offset in <paramref name="src"/>.
    /// @param srcLen Number of bytes to copy.
    public func AppendSlice(dst[]uint8, ref len int32, cap int32, src[]uint8, srcOff int32, srcLen int32) void {
        var i int32 = 0
        while i < srcLen && len < cap {
            dst[len] = src[srcOff + i]
            len = len + 1
            i = i + 1
        }
    }

    /// Appends an unsigned 64-bit integer formatted in base 10.
    /// @param dst Target byte array.
    /// @param len Current valid length updated in place.
    /// @param cap Maximum byte capacity of <paramref name="dst"/>.
    /// @param value Unsigned integer to format.
    public func AppendU64(dst[]uint8, ref len int32, cap int32, value uint64) void {
        if value == 0UL {
            AppendByte(dst, ref len, cap, 48U)
            return
        }
        var count int32 = 0
        var v = value
        while v > 0UL && count < 24 {
            _u64Tmp[count] = uint8(48UL + (v % 10UL))
            v = v / 10UL
            count = count + 1
        }
        var i = count - 1
        while i >= 0 && len < cap {
            dst[len] = _u64Tmp[i]
            len = len + 1
            i = i - 1
        }
    }

    /// Appends an unsigned 64-bit integer formatted as fixed-width uppercase hexadecimal without prefix.
    /// @param dst Target byte array.
    /// @param len Current valid length updated in place.
    /// @param cap Maximum byte capacity of <paramref name="dst"/>.
    /// @param value Unsigned integer to format.
    /// @param digits Number of hex digits to emit (1..16).
    public func AppendHexFixed(dst[]uint8, ref len int32, cap int32, value uint64, digits int32) void {
        var shift = (digits - 1) * 4
        var i int32 = 0
        while i < digits && len < cap {
            let nib = uint8((value >> shift) & 0xFUL)
            dst[len] = if nib < 10U {
                48U + nib
            } else {
                55U + nib
            }
            len = len + 1
            shift = shift - 4
            i = i + 1
        }
    }

    /// Appends an 8-byte little-endian ASCII service or image tag stopping at the first zero byte.
    /// @param dst Target byte array.
    /// @param len Current valid length updated in place.
    /// @param cap Maximum byte capacity of <paramref name="dst"/>.
    /// @param tag Packed 8-byte ASCII tag.
    public func AppendTag8(dst[]uint8, ref len int32, cap int32, tag uint64) void {
        var i int32 = 0
        while i < 8 {
            let b = uint8((tag >> (i * 8)) & 0xFFUL)
            if b == 0U {
                break
            }
            AppendByte(dst, ref len, cap, b)
            i = i + 1
        }
    }

    /// Appends a 16-byte inline BasaltFS filename stored across <paramref name="name0"/> and <paramref name="name1"/>.
    /// @param dst Target byte array.
    /// @param len Current valid length updated in place.
    /// @param cap Maximum byte capacity of <paramref name="dst"/>.
    /// @param name0 First 8-byte little-endian ASCII chunk.
    /// @param name1 Second 8-byte little-endian ASCII chunk.
    public func AppendName16(dst[]uint8, ref len int32, cap int32, name0 uint64, name1 uint64) void {
        var i int32 = 0
        while i < 8 {
            let b = uint8((name0 >> (i * 8)) & 0xFFUL)
            if b == 0U {
                return
            }
            AppendByte(dst, ref len, cap, b)
            i = i + 1
        }
        i = 0
        while i < 8 {
            let b = uint8((name1 >> (i * 8)) & 0xFFUL)
            if b == 0U {
                return
            }
            AppendByte(dst, ref len, cap, b)
            i = i + 1
        }
    }

    /// Encodes up to 16 ASCII bytes from a slice into a BasaltFS (name0, name1) inline pair.
    /// @param src Source ASCII byte array.
    /// @param off Starting offset in <paramref name="src"/>.
    /// @param length Number of bytes to encode.
    /// @param outName0 Receives first 8-byte little-endian chunk.
    /// @param outName1 Receives second 8-byte little-endian chunk.
    /// @returns True when length is within 1..16 bytes.
    public func EncodeName16(src[]uint8, off int32, length int32, out outName0 uint64, out outName1 uint64) bool {
        outName0 = 0UL
        outName1 = 0UL
        if length <= 0 || length > 16 {
            return false
        }
        var i int32 = 0
        while i < length {
            let b = uint64(src[off + i])
            if i < 8 {
                outName0 = outName0 | (b << (i * 8))
            } else {
                outName1 = outName1 | (b << ((i - 8) * 8))
            }
            i = i + 1
        }
        return true
    }

    /// Encodes up to 8 ASCII bytes from a slice into an uppercase 8-byte service tag.
    /// @param src Source ASCII byte array.
    /// @param off Starting offset in <paramref name="src"/>.
    /// @param length Number of bytes to encode.
    /// @returns Packed 8-byte uppercase ASCII tag, or 0 if invalid.
    public func EncodeUpperTag8(src[]uint8, off int32, length int32) uint64 {
        if length <= 0 || length > 8 {
            return 0UL
        }
        var tag uint64 = 0UL
        var i int32 = 0
        while i < length {
            var ch = src[off + i]
            if ch >= 97U && ch <= 122U {
                ch = ch - 32U
            }
            tag = tag | (uint64(ch) << (i * 8))
            i = i + 1
        }
        return tag
    }

    /// Appends a human-readable byte quantity using B, KB, MB, or GB units.
    /// @param dst Target byte array.
    /// @param len Current valid length updated in place.
    /// @param cap Maximum byte capacity of <paramref name="dst"/>.
    /// @param bytes Byte count to format.
    public func AppendHumanBytes(dst[]uint8, ref len int32, cap int32, bytes uint64) void {
        if bytes >= 1073741824UL {
            AppendU64(dst, ref len, cap, bytes / 1073741824UL)
            AppendByte(dst, ref len, cap, 46U)
            AppendU64(dst, ref len, cap, ((bytes % 1073741824UL) * 10UL) / 1073741824UL)
            AppendLiteral(dst, ref len, cap, " GB")
        } else if bytes >= 1048576UL {
            AppendU64(dst, ref len, cap, bytes / 1048576UL)
            AppendLiteral(dst, ref len, cap, " MB")
        } else if bytes >= 1024UL {
            AppendU64(dst, ref len, cap, bytes / 1024UL)
            AppendLiteral(dst, ref len, cap, " KB")
        } else {
            AppendU64(dst, ref len, cap, bytes)
            AppendLiteral(dst, ref len, cap, " B")
        }
    }

    /// Tests case-insensitive equality between an ASCII slice and a frozen string literal.
    /// @param buf Source byte array.
    /// @param off Starting byte offset.
    /// @param length Slice byte length.
    /// @param lit Literal string to compare against.
    /// @returns True when lengths and case-folded ASCII bytes match.
    public func EqualsIgnoreCase(buf[]uint8, off int32, length int32, lit string) bool {
        if length != lit.Length {
            return false
        }
        var i int32 = 0
        while i < length {
            let a = ToLower(buf[off + i])
            let b = ToLower(uint8(lit[i]))
            if a != b {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Tests case-insensitive equality between two ASCII slices.
    /// @param a First byte array.
    /// @param aOff Starting offset in <paramref name="a"/>.
    /// @param aLen Length of first slice.
    /// @param b Second byte array.
    /// @param bOff Starting offset in <paramref name="b"/>.
    /// @param bLen Length of second slice.
    /// @returns True when lengths and case-folded ASCII bytes match.
    public func SliceEqualsIgnoreCase(a[]uint8, aOff int32, aLen int32, b[]uint8, bOff int32, bLen int32) bool {
        if aLen != bLen {
            return false
        }
        var i int32 = 0
        while i < aLen {
            if ToLower(a[aOff + i]) != ToLower(b[bOff + i]) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Tests whether literal <paramref name="lit"/> starts with case-folded slice <paramref name="buf"/>.
    /// @param lit Candidate literal string.
    /// @param buf Prefix byte array.
    /// @param off Starting offset in <paramref name="buf"/>.
    /// @param length Prefix byte length.
    /// @returns True when <paramref name="lit"/> begins with the prefix.
    public func LiteralStartsWith(lit string, buf[]uint8, off int32, length int32) bool {
        if length > lit.Length {
            return false
        }
        var i int32 = 0
        while i < length {
            if ToLower(uint8(lit[i])) != ToLower(buf[off + i]) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Tests whether haystack slice contains needle slice case-insensitively.
    /// @param hay Haystack byte array.
    /// @param hayOff Starting offset in haystack.
    /// @param hayLen Haystack length.
    /// @param needle Needle byte array.
    /// @param needleOff Starting offset in needle.
    /// @param needleLen Needle length.
    /// @returns True when needle appears inside haystack.
    public func ContainsIgnoreCase(
        hay[]uint8,
        hayOff int32,
        hayLen int32,
        needle[]uint8,
        needleOff int32,
        needleLen int32
    ) bool {
        if needleLen == 0 {
            return true
        }
        if needleLen > hayLen {
            return false
        }
        let maxStart = hayLen - needleLen
        var start int32 = 0
        while start <= maxStart {
            var matched = true
            var j int32 = 0
            while j < needleLen {
                if ToLower(hay[hayOff + start + j]) != ToLower(needle[needleOff + j]) {
                    matched = false
                    break
                }
                j = j + 1
            }
            if matched {
                return true
            }
            start = start + 1
        }
        return false
    }

    /// Compares two ASCII slices lexicographically using case-folded ordering.
    /// @param a First byte array.
    /// @param aOff First slice offset.
    /// @param aLen First slice length.
    /// @param b Second byte array.
    /// @param bOff Second slice offset.
    /// @param bLen Second slice length.
    /// @returns Negative when a less than b, 0 when equal, positive when a greater than b.
    public func CompareIgnoreCase(a[]uint8, aOff int32, aLen int32, b[]uint8, bOff int32, bLen int32) int32 {
        let minLen = if aLen < bLen {
            aLen
        } else {
            bLen
        }
        var i int32 = 0
        while i < minLen {
            let ca = int32(ToLower(a[aOff + i]))
            let cb = int32(ToLower(b[bOff + i]))
            if ca != cb {
                return ca - cb
            }
            i = i + 1
        }
        return aLen - bLen
    }

    /// Parses an unsigned decimal, 0x-prefixed hex, or byte-unit (b/kb/mb/gb) literal into a 64-bit unsigned integer.
    /// @param buf Source byte array.
    /// @param off Starting offset.
    /// @param length Slice byte length.
    /// @param outValue Receives parsed 64-bit integer value.
    /// @returns True when the slice was a valid typed numeric value.
    public func TryParseSizeOrU64(buf[]uint8, off int32, length int32, out outValue uint64) bool {
        outValue = 0UL
        if length <= 0 {
            return false
        }
        if length > 2 && buf[off] == 48U && (buf[off + 1] == 120U || buf[off + 1] == 88U) {
            var acc uint64 = 0UL
            var i int32 = 2
            while i < length {
                let c = buf[off + i]
                var d uint64 = 0UL
                if c >= 48U && c <= 57U {
                    d = uint64(c - 48U)
                } else if c >= 65U && c <= 70U {
                    d = uint64(c - 55U)
                } else if c >= 97U && c <= 102U {
                    d = uint64(c - 87U)
                } else {
                    return false
                }
                if acc > 0x0FFFFFFFFFFFFFFFUL {
                    return false
                }
                acc = (acc << 4) | d
                i = i + 1
            }
            outValue = acc
            return true
        }

        var numEnd = length
        var mult uint64 = 1UL
        if length >= 3 {
            let c1 = ToLower(buf[off + length - 2])
            let c2 = ToLower(buf[off + length - 1])
            if c1 == 107U && c2 == 98U {
                mult = 1024UL
                numEnd = length - 2
            } else if c1 == 109U && c2 == 98U {
                mult = 1048576UL
                numEnd = length - 2
            } else if c1 == 103U && c2 == 98U {
                mult = 1073741824UL
                numEnd = length - 2
            }
        }
        if mult == 1UL && length >= 2 && ToLower(buf[off + length - 1]) == 98U {
            numEnd = length - 1
        }
        if numEnd <= 0 {
            return false
        }
        var acc uint64 = 0UL
        var i int32 = 0
        while i < numEnd {
            let c = buf[off + i]
            if c < 48U || c > 57U {
                return false
            }
            let d = uint64(c - 48U)
            if acc > 1844674407370955161UL || (acc == 1844674407370955161UL && d > 5UL) {
                return false
            }
            acc = (acc * 10UL) + d
            i = i + 1
        }
        if mult > 1UL && acc > (0xFFFFFFFFFFFFFFFFUL / mult) {
            return false
        }
        outValue = acc * mult
        return true
    }

    /// Parses a boolean keyword ("true"/"yes"/"1" or "false"/"no"/"0").
    /// @param buf Source byte array.
    /// @param off Starting offset.
    /// @param length Slice byte length.
    /// @param outValue Receives parsed boolean value.
    /// @returns True when the slice was a valid boolean literal.
    public func TryParseBool(buf[]uint8, off int32, length int32, out outValue bool) bool {
        outValue = false
        if EqualsIgnoreCase(buf, off, length, "true") ||
            EqualsIgnoreCase(buf, off, length, "yes") ||
            EqualsIgnoreCase(buf, off, length, "1") {
            outValue = true
            return true
        }
        if EqualsIgnoreCase(buf, off, length, "false") ||
            EqualsIgnoreCase(buf, off, length, "no") ||
            EqualsIgnoreCase(buf, off, length, "0") {
            outValue = false
            return true
        }
        return false
    }
}

/// Zero-allocation structured console result holding a typed Table, KeyValue list, Bytes dump, Text block, or Error message.
public class ConsoleTable {
    /// Result kind indicating an empty or cleared block.
    public const KindEmpty uint32 = 0U

    /// Result kind indicating a multi-column structured table supporting universal pipes.
    public const KindTable uint32 = 1U

    /// Result kind indicating key-value metadata rows.
    public const KindKeyValue uint32 = 2U

    /// Result kind indicating plain multi-line text output.
    public const KindText uint32 = 3U

    /// Result kind indicating an execution or syntax error with an actionable hint.
    public const KindError uint32 = 4U

    /// Maximum columns supported in one structured table.
    public const MaxCols int32 = 8

    /// Maximum rows supported in one structured table.
    public const MaxRows int32 = 64

    /// Fixed byte stride per column header label.
    public const ColNameStride int32 = 16

    /// Fixed byte stride per table cell text buffer.
    public const CellStride int32 = 48

    /// Active structured result kind.
    public var Kind uint32 = 0U

    /// Number of active columns (0..MaxCols).
    public var ColCount int32 = 0

    /// Number of active rows (0..MaxRows).
    public var RowCount int32 = 0

    /// Packed ASCII header names (ColCount * ColNameStride bytes).
    public var ColNames[]uint8 = [128]uint8{}

    /// Valid byte lengths for each column header.
    public var ColNameLens[]int32 = [8]int32{}

    /// Non-zero when a column stores numeric values in CellNums for numeric pipe comparisons and sorting.
    public var ColIsNumeric[]uint8 = [8]uint8{}

    /// Packed ASCII cell text (MaxRows * MaxCols * CellStride = 24,576 bytes).
    public var CellText[]uint8 = [24576]uint8{}

    /// Valid byte length per cell indexed by row * MaxCols + col.
    public var CellLens[]int32 = [512]int32{}

    /// Numeric value per cell indexed by row * MaxCols + col for numeric filtering and sorting.
    public var CellNums[]uint64 = [512]uint64{}

    /// Free-form text or error message buffer for KindText and KindError results.
    public var TextPool[]uint8 = [4096]uint8{}

    /// Valid byte length in <see cref="TextPool"/>.
    public var TextLen int32 = 0

    /// Initializes a new empty structured console table.
    public init() { }

    /// Clears all columns, rows, and text content in place.
    /// @param kind New result kind identifier.
    public func Reset(kind uint32) void {
        Kind = kind
        ColCount = 0
        RowCount = 0
        TextLen = 0
    }

    /// Defines a new column header on this table.
    /// @param name Column name literal.
    /// @param isNumeric True when cells in this column carry numeric sort and filter values.
    /// @returns Zero-based column index, or -1 if full.
    public func AddColumn(name string, isNumeric bool) int32 {
        if ColCount >= MaxCols {
            return -1
        }
        let col = ColCount
        let baseOff = col * ColNameStride
        var nLen int32 = 0
        var i int32 = 0
        while i < name.Length && nLen < ColNameStride {
            ColNames[baseOff + nLen] = uint8(name[i])
            nLen = nLen + 1
            i = i + 1
        }
        ColNameLens[col] = nLen
        ColIsNumeric[col] = if isNumeric {
            1U
        } else {
            0U
        }
        ColCount = col + 1
        return col
    }

    /// Allocates and clears the next row index in this table.
    /// @returns Zero-based row index, or -1 if full.
    public func AddRow() int32 {
        if RowCount >= MaxRows {
            return -1
        }
        let row = RowCount
        var c int32 = 0
        while c < MaxCols {
            let idx = (row * MaxCols) + c
            CellLens[idx] = 0
            CellNums[idx] = 0UL
            c = c + 1
        }
        RowCount = row + 1
        return row
    }

    /// Sets one cell from a frozen literal string with optional numeric sort key.
    /// @param row Zero-based row index.
    /// @param col Zero-based column index.
    /// @param text Cell display literal.
    /// @param numVal Numeric sort and filter value.
    public func SetCellLiteral(row int32, col int32, text string, numVal uint64) void {
        if row < 0 || row >= MaxRows || col < 0 || col >= MaxCols {
            return
        }
        let idx = (row * MaxCols) + col
        let baseOff = idx * CellStride
        var cLen int32 = 0
        var i int32 = 0
        while i < text.Length && cLen < CellStride {
            CellText[baseOff + cLen] = uint8(text[i])
            cLen = cLen + 1
            i = i + 1
        }
        CellLens[idx] = cLen
        CellNums[idx] = numVal
    }

    /// Sets one cell from an ASCII byte slice with optional numeric sort key.
    /// @param row Zero-based row index.
    /// @param col Zero-based column index.
    /// @param src Source byte array.
    /// @param srcOff Starting offset in <paramref name="src"/>.
    /// @param srcLen Number of bytes to copy.
    /// @param numVal Numeric sort and filter value.
    public func SetCellSlice(row int32, col int32, src[]uint8, srcOff int32, srcLen int32, numVal uint64) void {
        if row < 0 || row >= MaxRows || col < 0 || col >= MaxCols {
            return
        }
        let idx = (row * MaxCols) + col
        let baseOff = idx * CellStride
        let cLen = if srcLen < CellStride {
            srcLen
        } else {
            CellStride
        }
        var i int32 = 0
        while i < cLen {
            CellText[baseOff + i] = src[srcOff + i]
            i = i + 1
        }
        CellLens[idx] = cLen
        CellNums[idx] = numVal
    }

    /// Sets one cell to a base-10 formatted unsigned 64-bit integer.
    /// @param row Zero-based row index.
    /// @param col Zero-based column index.
    /// @param value Unsigned integer to display and store numerically.
    public func SetCellU64(row int32, col int32, value uint64) void {
        let tmp = [24]uint8{}
        var len int32 = 0
        TextBuf.AppendU64(tmp, ref len, 24, value)
        SetCellSlice(row, col, tmp, 0, len, value)
    }

    /// Finds a column index matching <paramref name="nameBuf"/> case-insensitively.
    /// @param nameBuf Source ASCII byte array.
    /// @param off Starting offset.
    /// @param length Byte length.
    /// @returns Zero-based column index, or -1 if not found.
    public func FindColumn(nameBuf[]uint8, off int32, length int32) int32 {
        var c int32 = 0
        while c < ColCount {
            if TextBuf.SliceEqualsIgnoreCase(ColNames, c * ColNameStride, ColNameLens[c], nameBuf, off, length) {
                return c
            }
            c = c + 1
        }
        return -1
    }

    /// Sets this result to an actionable error message.
    /// @param msg Error message literal.
    public func SetError(msg string) void {
        Reset(KindError)
        TextBuf.AppendLiteral(TextPool, ref TextLen, 4096, msg)
    }

    /// Sets this result to a plain text message.
    /// @param msg Text literal.
    public func SetText(msg string) void {
        Reset(KindText)
        TextBuf.AppendLiteral(TextPool, ref TextLen, 4096, msg)
    }

    /// Copies the complete schema, rows, and text buffer from <paramref name="src"/> into this table.
    /// @param src Source table to copy from.
    public func CopyFrom(src ConsoleTable) void {
        Kind = src.Kind
        ColCount = src.ColCount
        RowCount = src.RowCount
        TextLen = src.TextLen
        var c int32 = 0
        while c < ColCount {
            ColNameLens[c] = src.ColNameLens[c]
            ColIsNumeric[c] = src.ColIsNumeric[c]
            let off = c * ColNameStride
            var j int32 = 0
            while j < ColNameLens[c] {
                ColNames[off + j] = src.ColNames[off + j]
                j = j + 1
            }
            c = c + 1
        }
        var r int32 = 0
        while r < RowCount {
            c = 0
            while c < ColCount {
                let idx = (r * MaxCols) + c
                let len = src.CellLens[idx]
                CellLens[idx] = len
                CellNums[idx] = src.CellNums[idx]
                let off = idx * CellStride
                var j int32 = 0
                while j < len {
                    CellText[off + j] = src.CellText[off + j]
                    j = j + 1
                }
                c = c + 1
            }
            r = r + 1
        }
        var t int32 = 0
        while t < TextLen {
            TextPool[t] = src.TextPool[t]
            t = t + 1
        }
    }
}

/// Ring buffer of rendered console output lines with color tags for smooth HiDPI scrolling without heap churn.
public class ConsoleLineLog {
    /// Maximum stored output lines in the scrollback ring.
    public const MaxLines int32 = 512

    /// Maximum ASCII characters stored per console line.
    public const LineCols int32 = 160

    /// Packed ASCII character ring (MaxLines * LineCols bytes).
    public var Chars[]uint8 = [81920]uint8{}

    /// Valid character length per line slot.
    public var Lens[]int32 = [512]int32{}

    /// Packed 0xAARRGGBB foreground color per line slot.
    public var Colors[]uint32 = [512]uint32{}

    /// Total lines appended since startup or last clear.
    public var TotalLines int32 = 0

    /// Initializes an empty scrollback line log.
    public init() { }

    /// Clears all stored scrollback lines.
    public func Clear() void {
        TotalLines = 0
    }

    /// Returns the number of currently readable lines in the scrollback ring.
    /// @returns Line count between 0 and MaxLines.
    public func Count() int32 -> if TotalLines < MaxLines {
        TotalLines
    } else {
        MaxLines
    }

    /// Appends a literal string line with the specified foreground color.
    /// @param lit Literal text line.
    /// @param color Foreground 0xAARRGGBB color.
    public func PushLiteral(lit string, color uint32) void {
        let slot = TotalLines % MaxLines
        let baseOff = slot * LineCols
        var len int32 = 0
        var i int32 = 0
        while i < lit.Length && len < LineCols {
            Chars[baseOff + len] = uint8(lit[i])
            len = len + 1
            i = i + 1
        }
        Lens[slot] = len
        Colors[slot] = color
        TotalLines = TotalLines + 1
    }

    /// Appends an ASCII byte slice line with the specified foreground color.
    /// @param buf Source byte array.
    /// @param off Starting offset in <paramref name="buf"/>.
    /// @param length Byte length to copy.
    /// @param color Foreground 0xAARRGGBB color.
    public func PushSlice(buf[]uint8, off int32, length int32, color uint32) void {
        let slot = TotalLines % MaxLines
        let baseOff = slot * LineCols
        let cLen = if length < LineCols {
            length
        } else {
            LineCols
        }
        var i int32 = 0
        while i < cLen {
            Chars[baseOff + i] = buf[off + i]
            i = i + 1
        }
        Lens[slot] = cLen
        Colors[slot] = color
        TotalLines = TotalLines + 1
    }

    /// Formats a structured <see cref="ConsoleTable"/> result into aligned visual lines appended to this scrollback log.
    /// @param result Structured command result to format.
    public func AppendResult(result ConsoleTable) void {
        if result.Kind == ConsoleTable.KindEmpty {
            return
        }
        if result.Kind == ConsoleTable.KindError {
            AppendWrappedText(result.TextPool, result.TextLen, 0xFFF87171U)
            return
        }
        if result.Kind == ConsoleTable.KindText {
            AppendWrappedText(result.TextPool, result.TextLen, 0xFFE2E8F0U)
            return
        }

        let widths = [8]int32{}
        var c int32 = 0
        while c < result.ColCount {
            var w = result.ColNameLens[c]
            var r int32 = 0
            while r < result.RowCount {
                let len = result.CellLens[(r * ConsoleTable.MaxCols) + c]
                if len > w {
                    w = len
                }
                r = r + 1
            }
            widths[c] = if w > 44 {
                44
            } else {
                w
            }
            c = c + 1
        }

        let line = [160]uint8{}
        var lLen int32 = 0
        if result.Kind == ConsoleTable.KindTable {
            c = 0
            while c < result.ColCount {
                if c > 0 {
                    TextBuf.AppendLiteral(line, ref lLen, 160, "  ")
                }
                let nLen = result.ColNameLens[c]
                TextBuf.AppendSlice(line, ref lLen, 160, result.ColNames, c * ConsoleTable.ColNameStride, nLen)
                var pad = widths[c] - nLen
                while pad > 0 {
                    TextBuf.AppendByte(line, ref lLen, 160, 32U)
                    pad = pad - 1
                }
                c = c + 1
            }
            PushSlice(line, 0, lLen, 0xFF38BDF8U)

            lLen = 0
            c = 0
            while c < result.ColCount {
                if c > 0 {
                    TextBuf.AppendLiteral(line, ref lLen, 160, "  ")
                }
                var d = widths[c]
                while d > 0 {
                    TextBuf.AppendByte(line, ref lLen, 160, 45U)
                    d = d - 1
                }
                c = c + 1
            }
            PushSlice(line, 0, lLen, 0xFF475569U)
        }

        var r int32 = 0
        while r < result.RowCount {
            lLen = 0
            c = 0
            while c < result.ColCount {
                if c > 0 {
                    TextBuf.AppendLiteral(line, ref lLen, 160, "  ")
                }
                let idx = (r * ConsoleTable.MaxCols) + c
                let cLen = result.CellLens[idx]
                let showLen = if cLen < widths[c] {
                    cLen
                } else {
                    widths[c]
                }
                TextBuf.AppendSlice(line, ref lLen, 160, result.CellText, idx * ConsoleTable.CellStride, showLen)
                var pad = widths[c] - showLen
                while pad > 0 && c + 1 < result.ColCount {
                    TextBuf.AppendByte(line, ref lLen, 160, 32U)
                    pad = pad - 1
                }
                c = c + 1
            }
            let rowCol = if result.Kind == ConsoleTable.KindKeyValue {
                0xFFCBD5E1U
            } else {
                0xFFE2E8F0U
            }
            PushSlice(line, 0, lLen, rowCol)
            r = r + 1
        }
        if result.Kind == ConsoleTable.KindTable && result.RowCount == 0 {
            PushLiteral("(0 rows)", 0xFF94A3B8U)
        }
    }

    /// Splits a multi-line ASCII buffer on newline bytes and pushes each line to the log.
    /// @param src Source byte array.
    /// @param length Valid byte length in <paramref name="src"/>.
    /// @param color Foreground 0xAARRGGBB color.
    private func AppendWrappedText(src[]uint8, length int32, color uint32) void {
        var start int32 = 0
        var i int32 = 0
        while i < length {
            if src[i] == 10U {
                var end = i
                if end > start && src[end - 1] == 13U {
                    end = end - 1
                }
                PushSlice(src, start, end - start, color)
                start = i + 1
            }
            i = i + 1
        }
        if start < length {
            PushSlice(src, start, length - start, color)
        }
    }
}
