package Basalt.Sip.Shell

import Basalt.Sip.Common

/// Tabbed visual desktop inspector (`Files`, `Services`, `Tasks`, `Devices`) rendered inside the secondary desktop window.
public class InspectorView {
    /// Active tab index (0=Files, 1=Services, 2=Tasks, 3=Devices).
    public var ActiveTab uint32 = 0U

    /// Active BasaltFS directory inode currently displayed in the Files tab.
    public var BrowseDirInode uint32 = 1U

    /// Structured table backing the currently selected inspector tab.
    private var _table ConsoleTable = ConsoleTable()

    /// Reusable result table used when executing click actions from the inspector.
    private var _actionResult ConsoleTable = ConsoleTable()

    /// Initializes the inspector view positioned on the Files tab at `/`.
    public init() { }

    /// Refreshes the cached table for <see cref="ActiveTab"/> from live Ring-3 services.
    /// @param exec Command executor providing live FS.ROOT, SUP.DIR, task, and PCIe queries.
    public func Refresh(exec CommandExecutor) void {
        if ActiveTab == 0U {
            exec.PopulateFileList(BrowseDirInode, _table)
        } else if ActiveTab == 1U {
            exec.PopulateServiceList(_table)
        } else if ActiveTab == 2U {
            exec.PopulateTaskList(_table)
        } else {
            exec.PopulateDeviceList(_table)
        }
    }

    /// Renders the complete tabbed inspector surface into a BGRA8888 swapchain VMO.
    /// @param bufBase Mapped virtual base address of the inspector window surface.
    /// @param surfW Surface width in pixels.
    /// @param surfH Surface height in pixels.
    /// @param scale Integer HiDPI scale factor (1 or 2).
    public func Render(bufBase uint64, surfW uint32, surfH uint32, scale uint32) void {
        let s = if scale == 0U {
            1U
        } else {
            scale
        }
        DesktopFont.FillRect(bufBase, surfW, surfH, 0U, 0U, surfW, surfH, 0xFF0F172AU)

        let tabH = 30U * s
        let tabW = surfW / 4U
        DrawTab(bufBase, surfW, surfH, 0U, 0U, tabW, tabH, s, "Files", ActiveTab == 0U)
        DrawTab(bufBase, surfW, surfH, tabW, 0U, tabW, tabH, s, "Services", ActiveTab == 1U)
        DrawTab(bufBase, surfW, surfH, tabW * 2U, 0U, tabW, tabH, s, "Tasks", ActiveTab == 2U)
        DrawTab(bufBase, surfW, surfH, tabW * 3U, 0U, surfW - (tabW * 3U), tabH, s, "Devices", ActiveTab == 3U)

        let barY = tabH
        let barH = 26U * s
        DesktopFont.FillRect(bufBase, surfW, surfH, 0U, barY, surfW, barH, 0xFF162033U)
        DesktopFont.FillRect(bufBase, surfW, surfH, 0U, barY + barH - s, surfW, s, 0xFF334155U)

        let padX = 10U * s
        let textY = barY + (5U * s)
        if ActiveTab == 0U {
            let _ = DesktopFont.DrawLiteral(
                bufBase,
                surfW,
                surfH,
                padX,
                textY,
                "[Root]  Click dir or app",
                s,
                0xFF94A3B8U
            )
        } else if ActiveTab == 1U {
            let _ = DesktopFont.DrawLiteral(
                bufBase,
                surfW,
                surfH,
                padX,
                textY,
                "Click row to restart svc",
                s,
                0xFF94A3B8U
            )
        } else if ActiveTab == 2U {
            let _ = DesktopFont.DrawLiteral(
                bufBase,
                surfW,
                surfH,
                padX,
                textY,
                "Active user Pico-tasks",
                s,
                0xFF94A3B8U
            )
        } else {
            let _ = DesktopFont.DrawLiteral(bufBase, surfW, surfH, padX, textY, "IOMMU PCIe endpoints", s, 0xFF94A3B8U)
        }

        let headerY = barY + barH + (6U * s)
        let rowH = 22U * s
        let colStep = (surfW - (padX * 2U)) / 3U
        if ActiveTab == 0U {
            let _ = DesktopFont.DrawLiteral(bufBase, surfW, surfH, padX, headerY, "NAME", s, 0xFF38BDF8U)
            let _ = DesktopFont.DrawLiteral(
                bufBase,
                surfW,
                surfH,
                padX + colStep + (colStep / 2U),
                headerY,
                "KIND",
                s,
                0xFF38BDF8U
            )
            let _ = DesktopFont.DrawLiteral(
                bufBase,
                surfW,
                surfH,
                padX + (colStep * 2U),
                headerY,
                "SIZE",
                s,
                0xFF38BDF8U
            )
        } else if ActiveTab == 1U {
            let _ = DesktopFont.DrawLiteral(bufBase, surfW, surfH, padX, headerY, "SERVICE", s, 0xFF38BDF8U)
            let _ = DesktopFont.DrawLiteral(bufBase, surfW, surfH, padX + colStep, headerY, "STATE", s, 0xFF38BDF8U)
            let _ = DesktopFont.DrawLiteral(
                bufBase,
                surfW,
                surfH,
                padX + (colStep * 2U),
                headerY,
                "ACTION",
                s,
                0xFF38BDF8U
            )
        } else if ActiveTab == 2U {
            let _ = DesktopFont.DrawLiteral(bufBase, surfW, surfH, padX, headerY, "ID", s, 0xFF38BDF8U)
            let _ = DesktopFont.DrawLiteral(
                bufBase,
                surfW,
                surfH,
                padX + (colStep / 2U),
                headerY,
                "KIND",
                s,
                0xFF38BDF8U
            )
            let _ = DesktopFont.DrawLiteral(
                bufBase,
                surfW,
                surfH,
                padX + colStep + (colStep / 2U),
                headerY,
                "BINARY",
                s,
                0xFF38BDF8U
            )
        } else {
            let _ = DesktopFont.DrawLiteral(bufBase, surfW, surfH, padX, headerY, "BDF", s, 0xFF38BDF8U)
            let _ = DesktopFont.DrawLiteral(bufBase, surfW, surfH, padX + colStep, headerY, "CLASS", s, 0xFF38BDF8U)
            let _ = DesktopFont.DrawLiteral(
                bufBase,
                surfW,
                surfH,
                padX + (colStep * 2U) + (12U * s),
                headerY,
                "VID",
                s,
                0xFF38BDF8U
            )
        }

        let listTop = headerY + rowH
        var r int32 = 0
        while r < _table.RowCount {
            let ry = listTop + (uint32(r) * rowH)
            if ry + rowH > surfH {
                break
            }
            if (r & 1) == 1 {
                DesktopFont.FillRect(bufBase, surfW, surfH, 4U * s, ry - (2U * s), surfW - (8U * s), rowH, 0xFF131D31U)
            }
            if ActiveTab == 0U {
                let kindIdx = (r * ConsoleTable.MaxCols) + 1
                let nameIdx = (r * ConsoleTable.MaxCols) + 2
                let sizeIdx = (r * ConsoleTable.MaxCols) + 3
                let isDir = _table.CellNums[kindIdx] == 1UL
                let nameCol = if isDir {
                    0xFF7DD3FCU
                } else {
                    0xFFE2E8F0U
                }
                let _ = DesktopFont.DrawBuf(
                    bufBase,
                    surfW,
                    surfH,
                    padX,
                    ry,
                    _table.CellText,
                    nameIdx * ConsoleTable.CellStride,
                    _table.CellLens[nameIdx],
                    s,
                    nameCol,
                    18
                )
                let _ = DesktopFont.DrawBuf(
                    bufBase,
                    surfW,
                    surfH,
                    padX + colStep + (colStep / 2U),
                    ry,
                    _table.CellText,
                    kindIdx * ConsoleTable.CellStride,
                    _table.CellLens[kindIdx],
                    s,
                    0xFF94A3B8U,
                    6
                )
                let _ = DesktopFont.DrawBuf(
                    bufBase,
                    surfW,
                    surfH,
                    padX + (colStep * 2U),
                    ry,
                    _table.CellText,
                    sizeIdx * ConsoleTable.CellStride,
                    _table.CellLens[sizeIdx],
                    s,
                    0xFFCBD5E1U,
                    10
                )
            } else if ActiveTab == 1U {
                let tagIdx = (r * ConsoleTable.MaxCols) + 0
                let stIdx = (r * ConsoleTable.MaxCols) + 1
                let online = _table.CellNums[stIdx] != 0UL
                let stCol = if online {
                    0xFF4ADE80U
                } else {
                    0xFFF87171U
                }
                let _ = DesktopFont.DrawBuf(
                    bufBase,
                    surfW,
                    surfH,
                    padX,
                    ry,
                    _table.CellText,
                    tagIdx * ConsoleTable.CellStride,
                    _table.CellLens[tagIdx],
                    s,
                    0xFFE2E8F0U,
                    10
                )
                let _ = DesktopFont.DrawBuf(
                    bufBase,
                    surfW,
                    surfH,
                    padX + colStep,
                    ry,
                    _table.CellText,
                    stIdx * ConsoleTable.CellStride,
                    _table.CellLens[stIdx],
                    s,
                    stCol,
                    8
                )
                let _ = DesktopFont.DrawLiteral(
                    bufBase,
                    surfW,
                    surfH,
                    padX + (colStep * 2U),
                    ry,
                    "[Restart]",
                    s,
                    0xFF38BDF8U
                )
            } else if ActiveTab == 2U {
                let idIdx = (r * ConsoleTable.MaxCols) + 0
                let kIdx = (r * ConsoleTable.MaxCols) + 1
                let bIdx = (r * ConsoleTable.MaxCols) + 3
                let _ = DesktopFont.DrawBuf(
                    bufBase,
                    surfW,
                    surfH,
                    padX,
                    ry,
                    _table.CellText,
                    idIdx * ConsoleTable.CellStride,
                    _table.CellLens[idIdx],
                    s,
                    0xFFE2E8F0U,
                    6
                )
                let _ = DesktopFont.DrawBuf(
                    bufBase,
                    surfW,
                    surfH,
                    padX + (colStep / 2U),
                    ry,
                    _table.CellText,
                    kIdx * ConsoleTable.CellStride,
                    _table.CellLens[kIdx],
                    s,
                    0xFF94A3B8U,
                    8
                )
                let _ = DesktopFont.DrawBuf(
                    bufBase,
                    surfW,
                    surfH,
                    padX + colStep + (colStep / 2U),
                    ry,
                    _table.CellText,
                    bIdx * ConsoleTable.CellStride,
                    _table.CellLens[bIdx],
                    s,
                    0xFF7DD3FCU,
                    16
                )
            } else {
                let bdfIdx = (r * ConsoleTable.MaxCols) + 0
                let vidIdx = (r * ConsoleTable.MaxCols) + 1
                let clsIdx = (r * ConsoleTable.MaxCols) + 3
                let _ = DesktopFont.DrawBuf(
                    bufBase,
                    surfW,
                    surfH,
                    padX,
                    ry,
                    _table.CellText,
                    bdfIdx * ConsoleTable.CellStride,
                    _table.CellLens[bdfIdx],
                    s,
                    0xFF7DD3FCU,
                    8
                )
                let _ = DesktopFont.DrawBuf(
                    bufBase,
                    surfW,
                    surfH,
                    padX + colStep,
                    ry,
                    _table.CellText,
                    clsIdx * ConsoleTable.CellStride,
                    _table.CellLens[clsIdx],
                    s,
                    0xFFE2E8F0U,
                    14
                )
                let _ = DesktopFont.DrawBuf(
                    bufBase,
                    surfW,
                    surfH,
                    padX + (colStep * 2U) + (12U * s),
                    ry,
                    _table.CellText,
                    vidIdx * ConsoleTable.CellStride,
                    _table.CellLens[vidIdx],
                    s,
                    0xFF94A3B8U,
                    6
                )
            }
            r = r + 1
        }

        if _table.RowCount == 0 {
            let _ = DesktopFont.DrawLiteral(bufBase, surfW, surfH, padX, listTop, "(empty)", s, 0xFF64748BU)
        }
    }

    /// Processes a left-button click inside the inspector window coordinates and updates state or invokes actions.
    /// @param relX Click X coordinate relative to the inspector surface origin.
    /// @param relY Click Y coordinate relative to the inspector surface origin.
    /// @param surfW Surface width in pixels.
    /// @param scale Integer HiDPI scale factor.
    /// @param exec Command executor used for file launch and service restart actions.
    /// @param log Console scrollback log receiving feedback from inspector actions.
    /// @returns True when visual content changed and requires a repaint.
    public func HandleClick(
        relX uint32,
        relY uint32,
        surfW uint32,
        scale uint32,
        exec CommandExecutor,
        log ConsoleLineLog
    ) bool {
        let s = if scale == 0U {
            1U
        } else {
            scale
        }
        let tabH = 30U * s
        let tabW = surfW / 4U
        if relY < tabH {
            let newTab = if tabW > 0U {
                relX / tabW
            } else {
                0U
            }
            ActiveTab = if newTab > 3U {
                3U
            } else {
                newTab
            }
            Refresh(exec)
            return true
        }

        let barH = 26U * s
        if relY < tabH + barH {
            if ActiveTab == 0U {
                BrowseDirInode = 1U
            }
            Refresh(exec)
            return true
        }

        let rowH = 22U * s
        let listTop = tabH + barH + (6U * s) + rowH
        if relY < listTop {
            return false
        }
        let rowIdx = int32((relY - listTop) / rowH)
        if rowIdx < 0 || rowIdx >= _table.RowCount {
            return false
        }

        if ActiveTab == 0U {
            let inoIdx = (rowIdx * ConsoleTable.MaxCols) + 0
            let kindIdx = (rowIdx * ConsoleTable.MaxCols) + 1
            let nameIdx = (rowIdx * ConsoleTable.MaxCols) + 2
            if _table.CellNums[kindIdx] == 1UL {
                BrowseDirInode = uint32(_table.CellNums[inoIdx])
                Refresh(exec)
                return true
            }
            let pathBuf = [64]uint8{}
            var pLen int32 = 0
            if BrowseDirInode == 1U {
                TextBuf.AppendByte(pathBuf, ref pLen, 64, 47U)
            } else {
                TextBuf.AppendLiteral(pathBuf, ref pLen, 64, "/apps/")
            }
            TextBuf.AppendSlice(
                pathBuf,
                ref pLen,
                64,
                _table.CellText,
                nameIdx * ConsoleTable.CellStride,
                _table.CellLens[nameIdx]
            )
            let prevCwd = exec.CwdInode
            exec.CwdInode = BrowseDirInode
            exec.RunGuestBinary(
                _table.CellText,
                nameIdx * ConsoleTable.CellStride,
                _table.CellLens[nameIdx],
                true,
                _actionResult
            )
            exec.CwdInode = prevCwd
            log.PushLiteral("[inspector] run file", 0xFF38BDF8U)
            log.AppendResult(_actionResult)
            Refresh(exec)
            return true
        }

        if ActiveTab == 1U {
            let tag = _table.CellNums[rowIdx * ConsoleTable.MaxCols]
            if tag != SipServiceProtocol.ServiceTagSupDir {
                let st = exec.ControlService(tag, 3UL)
                log.PushLiteral(
                    if st == SipServiceProtocol.RpcOk {
                        "[inspector] service restarted"
                    } else {
                        "[inspector] service restart failed"
                    },
                    if st == SipServiceProtocol.RpcOk {
                        0xFF4ADE80U
                    } else {
                        0xFFF87171U
                    }
                )
                Refresh(exec)
                return true
            }
        }
        return false
    }

    /// Draws one tab header cell inside the inspector tab strip.
    /// @param bufBase Surface base virtual address.
    /// @param surfW Surface width.
    /// @param surfH Surface height.
    /// @param x Tab left coordinate.
    /// @param y Tab top coordinate.
    /// @param w Tab width.
    /// @param h Tab height.
    /// @param scale HiDPI scale factor.
    /// @param label Tab label literal.
    /// @param active True when this tab is currently selected.
    private func DrawTab(
        bufBase uint64,
        surfW uint32,
        surfH uint32,
        x uint32,
        y uint32,
        w uint32,
        h uint32,
        scale uint32,
        label string,
        active bool
    ) void {
        let bg = if active {
            0xFF1E293BU
        } else {
            0xFF0B1120U
        }
        let fg = if active {
            0xFFF8FAFCU
        } else {
            0xFF94A3B8U
        }
        DesktopFont.FillRect(bufBase, surfW, surfH, x, y, w, h, bg)
        if active {
            DesktopFont.FillRect(bufBase, surfW, surfH, x, y + h - (2U * scale), w, 2U * scale, 0xFF38BDF8U)
        } else {
            DesktopFont.FillRect(bufBase, surfW, surfH, x, y + h - scale, w, scale, 0xFF1E293BU)
        }
        let _ = DesktopFont.DrawLiteral(bufBase, surfW, surfH, x + (8U * scale), y + (7U * scale), label, scale, fg)
    }
}
