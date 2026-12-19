package Basalt.Sip.Shell

import Basalt.Sip.Common

/// Implements `system keymap` keyboard layout selection and `system user` multi-user `/users/<account>` workspace management for Basalt Base OS.
public shared class ConsoleUserAndKeymapHandler {
    /// Reusable scratch path buffer for reading and persisting `/system/config/` files.
    private var _pathTmp[]uint8 = [128]uint8{}

    /// Reusable scratch content buffer for small config files.
    private var _cfgTmp[]uint8 = [64]uint8{}

    /// Loads persisted `/system/config/keymap.cfg` and `/system/config/active_user.cfg` settings on console startup.
    /// @param exec Active command executor whose keymap and account state are updated in place.
    public func LoadPersistedConfig(exec CommandExecutor) void {
        var pLen int32 = 0
        TextBuf.AppendLiteral(_pathTmp, ref pLen, 128, "/system/config/keymap.cfg")
        var fLen int32 = 0
        var existed = false
        if exec.ReadFileIntoBuffer(_pathTmp, pLen, _cfgTmp, 64, out fLen, out existed) && existed && fLen > 0 {
            let trimmed = TrimTrailingWhitespace(_cfgTmp, fLen)
            let kmId = KeyboardLayouts.ParseName(_cfgTmp, 0, trimmed)
            if kmId >= 0 {
                exec.ActiveKeymap = uint32(kmId)
                PushKeymapToHid(exec)
            }
        }

        pLen = 0
        TextBuf.AppendLiteral(_pathTmp, ref pLen, 128, "/system/config/active_user.cfg")
        if exec.ReadFileIntoBuffer(_pathTmp, pLen, _cfgTmp, 64, out fLen, out existed) && existed && fLen > 0 {
            let trimmed = TrimTrailingWhitespace(_cfgTmp, fLen)
            if IsValidAccountName(_cfgTmp, 0, trimmed) {
                var uPathLen int32 = 0
                TextBuf.AppendLiteral(_pathTmp, ref uPathLen, 128, "/users/")
                TextBuf.AppendSlice(_pathTmp, ref uPathLen, 128, _cfgTmp, 0, trimmed)
                var pIno uint32 = 0U
                var uIno uint32 = 0U
                var uKind uint32 = 0U
                var uLen uint64 = 0UL
                var lOff int32 = 0
                var lLen int32 = 0
                if exec.ResolvePathUtf8(
                    _pathTmp,
                    0,
                    uPathLen,
                    out pIno,
                    out uIno,
                    out uKind,
                    out uLen,
                    out lOff,
                    out lLen
                ) &&
                    uIno != 0U &&
                    uKind == 1U {
                    SetActiveAccountFields(exec, _cfgTmp, 0, trimmed)
                }
            }
        }
    }

    /// Pushes <paramref name="exec"/>'s active keyboard layout identifier to `HID.IN` when connected.
    /// @param exec Active command executor holding optional HID.IN session handles.
    public func PushKeymapToHid(exec CommandExecutor) void {
        if exec.HidEp == 0UL || exec.HidRingBase == 0UL {
            return
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            exec.HidEp,
            exec.HidRingBase,
            InputNetworkProtocol.HidOpSetKeymap,
            1U,
            exec.Ctx.AllocReqId(),
            uint64(exec.ActiveKeymap),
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

    /// Executes `system keymap [list | set <us|uk|de|fr|colemak|dvorak>]`.
    /// @param exec Active command executor.
    /// @param line Raw ASCII command line buffer.
    /// @param st Parsed primary stage.
    /// @param result Output table populated with keymap status or confirmation.
    public func ExecuteKeymap(exec CommandExecutor, line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        if st.TargetTok < 0 || TextBuf.EqualsIgnoreCase(
            line,
            st.TokOffs[st.TargetTok],
            st.TokLens[st.TargetTok],
            "list"
        ) {
            result.Reset(ConsoleTable.KindTable)
            let _ = result.AddColumn("layout", false)
            let _ = result.AddColumn("active", false)
            let _ = result.AddColumn("description", false)
            var km uint32 = 0U
            while km < KeyboardLayouts.LayoutCount {
                let row = result.AddRow()
                if row >= 0 {
                    result.SetCellLiteral(row, 0, KeyboardLayouts.GetName(km), uint64(km))
                    result.SetCellLiteral(
                        row,
                        1,
                        if km == exec.ActiveKeymap {
                            "yes"
                        } else {
                            "no"
                        },
                        if km == exec.ActiveKeymap {
                            1UL
                        } else {
                            0UL
                        }
                    )
                    result.SetCellLiteral(row, 2, KeyboardLayouts.GetDescription(km), uint64(km))
                }
                km = km + 1U
            }
            return
        }

        if TextBuf.EqualsIgnoreCase(line, st.TokOffs[st.TargetTok], st.TokLens[st.TargetTok], "set") {
            if st.TokenCount < 4 {
                result.SetError("Usage: system keymap set <us|uk|de|fr|colemak|dvorak>")
                return
            }
            let kmId = KeyboardLayouts.ParseName(line, st.TokOffs[3], st.TokLens[3])
            if kmId < 0 {
                result.SetError("Unknown keymap. Supported: us, uk, de, fr, colemak, dvorak")
                return
            }
            exec.ActiveKeymap = uint32(kmId)
            PushKeymapToHid(exec)

            let cfgIno = EnsureSystemConfigDir(exec)
            if cfgIno != 0U {
                var cLen int32 = 0
                TextBuf.AppendLiteral(_cfgTmp, ref cLen, 64, KeyboardLayouts.GetName(exec.ActiveKeymap))
                TextBuf.AppendByte(_cfgTmp, ref cLen, 64, 10U)
                var nLen int32 = 0
                TextBuf.AppendLiteral(_pathTmp, ref nLen, 128, "keymap.cfg")
                let _ = exec.WriteBytesFileUtf8(cfgIno, _pathTmp, 0, nLen, _cfgTmp, 0, cLen)
            }

            result.Reset(ConsoleTable.KindKeyValue)
            let _ = result.AddColumn("key", false)
            let _ = result.AddColumn("value", false)
            AddKvLiteral(result, "keymap", KeyboardLayouts.GetName(exec.ActiveKeymap))
            AddKvLiteral(result, "description", KeyboardLayouts.GetDescription(exec.ActiveKeymap))
            AddKvLiteral(
                result,
                "hid_sync",
                if exec.HidEp != 0UL {
                    "applied"
                } else {
                    "saved"
                }
            )
            return
        }

        result.SetError("Usage: system keymap [list | set <us|uk|de|fr|colemak|dvorak>]")
    }

    /// Executes `system user [list | create <name> | switch <name>]`.
    /// @param exec Active command executor.
    /// @param line Raw ASCII command line buffer.
    /// @param st Parsed primary stage.
    /// @param result Output table populated with account listing or action confirmation.
    public func ExecuteUser(exec CommandExecutor, line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        if st.TargetTok < 0 || TextBuf.EqualsIgnoreCase(
            line,
            st.TokOffs[st.TargetTok],
            st.TokLens[st.TargetTok],
            "list"
        ) {
            PopulateUserList(exec, result)
            return
        }

        let subOff = st.TokOffs[st.TargetTok]
        let subLen = st.TokLens[st.TargetTok]

        if TextBuf.EqualsIgnoreCase(line, subOff, subLen, "create") {
            if st.TokenCount < 4 {
                result.SetError("Usage: system user create <account>")
                return
            }
            let nameOff = st.TokOffs[3]
            let nameLen = st.TokLens[3]
            if !IsValidAccountName(line, nameOff, nameLen) {
                result.SetError("Invalid account name (use 1..24 lowercase letters, digits, '-' or '_')")
                return
            }
            let usersDir = ResolveDirInode(exec, "/users")
            if usersDir == 0U {
                result.SetError("Missing /users root directory")
                return
            }
            let accIno = EnsureChildDir(exec, usersDir, line, nameOff, nameLen)
            if accIno == 0U {
                result.SetError("Failed to create /users/<account> directory")
                return
            }
            var wNameLen int32 = 0
            TextBuf.AppendLiteral(_pathTmp, ref wNameLen, 128, "work")
            let _ = EnsureChildDir(exec, accIno, _pathTmp, 0, wNameLen)

            result.Reset(ConsoleTable.KindKeyValue)
            let _ = result.AddColumn("key", false)
            let _ = result.AddColumn("value", false)
            AddKvSlice(result, "account", line, nameOff, nameLen)
            var hLen int32 = 0
            TextBuf.AppendLiteral(_pathTmp, ref hLen, 128, "/users/")
            TextBuf.AppendSlice(_pathTmp, ref hLen, 128, line, nameOff, nameLen)
            AddKvSlice(result, "home", _pathTmp, 0, hLen)
            AddKvLiteral(result, "status", "created")
            return
        }

        if TextBuf.EqualsIgnoreCase(line, subOff, subLen, "switch") {
            if st.TokenCount < 4 {
                result.SetError("Usage: system user switch <account>")
                return
            }
            let nameOff = st.TokOffs[3]
            let nameLen = st.TokLens[3]
            if !IsValidAccountName(line, nameOff, nameLen) {
                result.SetError("Invalid account name")
                return
            }
            var hLen int32 = 0
            TextBuf.AppendLiteral(_pathTmp, ref hLen, 128, "/users/")
            TextBuf.AppendSlice(_pathTmp, ref hLen, 128, line, nameOff, nameLen)
            var pIno uint32 = 0U
            var uIno uint32 = 0U
            var uKind uint32 = 0U
            var uBytes uint64 = 0UL
            var lOff int32 = 0
            var lLen int32 = 0
            if !exec.ResolvePathUtf8(
                _pathTmp,
                0,
                hLen,
                out pIno,
                out uIno,
                out uKind,
                out uBytes,
                out lOff,
                out lLen
            ) ||
                uIno == 0U ||
                uKind != 1U {
                result.SetError("Account workspace not found under /users (create it first)")
                return
            }

            SetActiveAccountFields(exec, line, nameOff, nameLen)
            exec.CwdInode = uIno
            exec.CwdPathLen = 0
            TextBuf.AppendSlice(exec.CwdPath, ref exec.CwdPathLen, 128, exec.HomePath, 0, exec.HomePathLen)

            let cfgIno = EnsureSystemConfigDir(exec)
            if cfgIno != 0U {
                var cLen int32 = 0
                TextBuf.AppendSlice(_cfgTmp, ref cLen, 64, exec.CurrentUser, 0, exec.CurrentUserLen)
                TextBuf.AppendByte(_cfgTmp, ref cLen, 64, 10U)
                var fnLen int32 = 0
                TextBuf.AppendLiteral(_pathTmp, ref fnLen, 128, "active_user.cfg")
                let _ = exec.WriteBytesFileUtf8(cfgIno, _pathTmp, 0, fnLen, _cfgTmp, 0, cLen)
            }

            result.Reset(ConsoleTable.KindKeyValue)
            let _ = result.AddColumn("key", false)
            let _ = result.AddColumn("value", false)
            AddKvSlice(result, "account", exec.CurrentUser, 0, exec.CurrentUserLen)
            AddKvSlice(result, "home", exec.HomePath, 0, exec.HomePathLen)
            AddKvSlice(result, "cwd", exec.CwdPath, 0, exec.CwdPathLen)
            return
        }

        result.SetError("Usage: system user [list | create <account> | switch <account>]")
    }

    /// Populates a structured table of user workspace directories under `/users`.
    /// @param exec Active command executor.
    /// @param result Destination table.
    private func PopulateUserList(exec CommandExecutor, result ConsoleTable) void {
        let usersDir = ResolveDirInode(exec, "/users")
        if usersDir == 0U {
            result.SetError("Missing /users root directory")
            return
        }
        let dirTable = ConsoleTable()
        exec.PopulateFileList(usersDir, dirTable)
        if dirTable.Kind == ConsoleTable.KindError {
            result.SetError("Failed to list /users directory")
            return
        }
        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("account", false)
        let _ = result.AddColumn("home", false)
        let _ = result.AddColumn("active", false)
        var r int32 = 0
        while r < dirTable.RowCount {
            let kindIdx = (r * ConsoleTable.MaxCols) + 1
            if dirTable.CellNums[kindIdx] == 1UL {
                let nameIdx = (r * ConsoleTable.MaxCols) + 2
                let nOff = nameIdx * ConsoleTable.CellStride
                let nLen = dirTable.CellLens[nameIdx]
                let outRow = result.AddRow()
                if outRow >= 0 {
                    result.SetCellSlice(outRow, 0, dirTable.CellText, nOff, nLen, 0UL)
                    var hLen int32 = 0
                    TextBuf.AppendLiteral(_pathTmp, ref hLen, 128, "/users/")
                    TextBuf.AppendSlice(_pathTmp, ref hLen, 128, dirTable.CellText, nOff, nLen)
                    result.SetCellSlice(outRow, 1, _pathTmp, 0, hLen, 0UL)
                    let isCur = SlicesEqual(dirTable.CellText, nOff, nLen, exec.CurrentUser, 0, exec.CurrentUserLen)
                    result.SetCellLiteral(
                        outRow,
                        2,
                        if isCur {
                            "yes"
                        } else {
                            "no"
                        },
                        if isCur {
                            1UL
                        } else {
                            0UL
                        }
                    )
                }
            }
            r = r + 1
        }
    }

    /// Ensures `/system/config` exists on BasaltFS v2 and returns its directory inode, or 0 on failure.
    /// @param exec Active command executor.
    /// @returns Inode ID of `/system/config`, or 0 when unavailable.
    private func EnsureSystemConfigDir(exec CommandExecutor) uint32 {
        let existing = ResolveDirInode(exec, "/system/config")
        if existing != 0U {
            return existing
        }
        let sysDir = ResolveDirInode(exec, "/system")
        if sysDir == 0U {
            return 0U
        }
        var nLen int32 = 0
        TextBuf.AppendLiteral(_pathTmp, ref nLen, 128, "config")
        return EnsureChildDir(exec, sysDir, _pathTmp, 0, nLen)
    }

    /// Resolves an absolute directory literal path to its inode ID, or returns 0 if absent or not a directory.
    /// @param exec Active command executor.
    /// @param dirLit Absolute directory path literal.
    /// @returns Directory inode ID, or 0.
    private func ResolveDirInode(exec CommandExecutor, dirLit string) uint32 {
        var pLen int32 = 0
        TextBuf.AppendLiteral(_pathTmp, ref pLen, 128, dirLit)
        var pIno uint32 = 0U
        var ino uint32 = 0U
        var k uint32 = 0U
        var bl uint64 = 0UL
        var lOff int32 = 0
        var lLen int32 = 0
        if exec.ResolvePathUtf8(_pathTmp, 0, pLen, out pIno, out ino, out k, out bl, out lOff, out lLen) &&
            ino != 0U &&
            k == 1U {
            return ino
        }
        return 0U
    }

    /// Creates or opens an existing child directory under <paramref name="parentIno"/>.
    /// @param exec Active command executor.
    /// @param parentIno Parent directory inode identifier.
    /// @param nameBuf Source buffer containing child directory name bytes.
    /// @param nameOff Starting offset in <paramref name="nameBuf"/>.
    /// @param nameLen Byte length of child directory name.
    /// @returns Child directory inode ID, or 0 on failure.
    private func EnsureChildDir(
        exec CommandExecutor,
        parentIno uint32,
        nameBuf[]uint8,
        nameOff int32,
        nameLen int32
    ) uint32 {
        if !SipServiceProtocol.WriteRingPathSlice(exec.Ctx.FsRingVaddr, nameBuf, nameOff, nameLen) {
            return 0U
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let mkSt = SipServiceProtocol.CallSessionBlocking(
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
            uint64(nameLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if mkSt == SipServiceProtocol.RpcOk && r0 != 0UL {
            return uint32(r0 & 0xFFFFFFFFUL)
        }
        if !SipServiceProtocol.WriteRingPathSlice(exec.Ctx.FsRingVaddr, nameBuf, nameOff, nameLen) {
            return 0U
        }
        let lkSt = SipServiceProtocol.CallSessionBlocking(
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
            uint64(nameLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if lkSt == SipServiceProtocol.RpcOk && r0 != 0UL && (r1 & 0xFFFFFFFFUL) == 1UL {
            return uint32(r0 & 0xFFFFFFFFUL)
        }
        return 0U
    }

    /// Updates <paramref name="exec"/>'s active account name and home path buffers.
    /// @param exec Active command executor.
    /// @param nameBuf Source account name buffer.
    /// @param nameOff Starting offset.
    /// @param nameLen Valid account name length.
    private func SetActiveAccountFields(exec CommandExecutor, nameBuf[]uint8, nameOff int32, nameLen int32) void {
        exec.CurrentUserLen = 0
        TextBuf.AppendSlice(exec.CurrentUser, ref exec.CurrentUserLen, 32, nameBuf, nameOff, nameLen)
        exec.HomePathLen = 0
        TextBuf.AppendLiteral(exec.HomePath, ref exec.HomePathLen, 64, "/users/")
        TextBuf.AppendSlice(exec.HomePath, ref exec.HomePathLen, 64, nameBuf, nameOff, nameLen)
    }

    /// Validates that an account identifier contains 1..24 lowercase ASCII letters, digits, hyphens, or underscores.
    /// @param buf Source buffer.
    /// @param off Starting offset.
    /// @param len Byte length.
    /// @returns True when the account name is safe and valid.
    private func IsValidAccountName(buf[]uint8, off int32, len int32) bool {
        if len <= 0 || len > 24 {
            return false
        }
        var i int32 = 0
        while i < len {
            let c = buf[off + i]
            let isLower = c >= 97U && c <= 122U
            let isDigit = c >= 48U && c <= 57U
            let isPunct = c == 45U || c == 95U
            if !isLower && !isDigit && !isPunct {
                return false
            }
            if i == 0 && isPunct {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Trims trailing CR, LF, tab, and space bytes from a small config buffer length.
    /// @param buf Config byte buffer.
    /// @param len Raw byte count.
    /// @returns Trimmed length.
    private func TrimTrailingWhitespace(buf[]uint8, len int32) int32 {
        var n = len
        while n > 0 {
            let b = buf[n - 1]
            if b == 10U || b == 13U || b == 32U || b == 9U {
                n = n - 1
            } else {
                break
            }
        }
        return n
    }

    /// Compares two ASCII byte slices for exact byte equality.
    /// @param a First buffer.
    /// @param aOff Offset in first buffer.
    /// @param aLen Length in first buffer.
    /// @param b Second buffer.
    /// @param bOff Offset in second buffer.
    /// @param bLen Length in second buffer.
    /// @returns True when lengths and all bytes match.
    private func SlicesEqual(a[]uint8, aOff int32, aLen int32, b[]uint8, bOff int32, bLen int32) bool {
        if aLen != bLen {
            return false
        }
        var i int32 = 0
        while i < aLen {
            if a[aOff + i] != b[bOff + i] {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Appends one key-value pair with literal value to <paramref name="tbl"/>.
    /// @param tbl Destination key-value table.
    /// @param key Key literal.
    /// @param val Value literal.
    private func AddKvLiteral(tbl ConsoleTable, key string, val string) void {
        let r = tbl.AddRow()
        if r >= 0 {
            tbl.SetCellLiteral(r, 0, key, 0UL)
            tbl.SetCellLiteral(r, 1, val, 0UL)
        }
    }

    /// Appends one key-value pair with buffer slice value to <paramref name="tbl"/>.
    /// @param tbl Destination key-value table.
    /// @param key Key literal.
    /// @param buf Value byte buffer.
    /// @param off Starting offset.
    /// @param len Valid byte length.
    private func AddKvSlice(tbl ConsoleTable, key string, buf[]uint8, off int32, len int32) void {
        let r = tbl.AddRow()
        if r >= 0 {
            tbl.SetCellLiteral(r, 0, key, 0UL)
            tbl.SetCellSlice(r, 1, buf, off, len, 0UL)
        }
    }
}
