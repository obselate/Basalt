package Basalt.ConsoleCore

import Basalt.Sip.Common

/// Zero-allocation VT100 and ANSI CSI serial byte decoder translating raw UART RX bytes into packed console key events.
public class UartAnsiDecoder {
    /// Normal ground state awaiting plain ASCII or ESC (`0x1B`).
    private const StateGround uint32 = 0U

    /// Saw leading `ESC` byte (`0x1B`) awaiting `[` (CSI) or `O` (SS3).
    private const StateEsc uint32 = 1U

    /// Inside `ESC [` CSI sequence accumulating optional numeric parameter digits.
    private const StateCsi uint32 = 2U

    /// Inside `ESC O` SS3 sequence awaiting final command byte (`H` or `F`).
    private const StateSs3 uint32 = 3U

    /// Discarding remaining bytes of an overlong or unsupported CSI sequence until a final byte (0x40..0x7E) returns to ground.
    private const StateCsiIgnore uint32 = 4U

    /// Active finite-state-machine parser state.
    private var _state uint32 = 0U

    /// Accumulated decimal CSI numeric parameter (for `ESC [ 1~`, `3~`, `4~`, `5~`, `6~`).
    private var _csiParam uint32 = 0U

    /// Number of parameter/separator bytes consumed inside the active CSI sequence (capped at 16).
    private var _csiLen uint32 = 0U

    /// Initializes a new decoder in the ground state.
    public init() { }

    /// Resets the decoder state machine back to ground state.
    public func Reset() void {
        _state = StateGround
        _csiParam = 0U
        _csiLen = 0U
    }

    /// Feeds one raw serial RX byte into the VT100/ANSI state machine and returns a packed `InputNetworkProtocol` key event when complete.
    /// @param b Raw byte received from COM1 or PL011 UART.
    /// @returns Packed `(mods << 16) | keyCode` event matching `HidOpAwaitEvents`, or `0U` when more bytes are needed or ignored.
    public func FeedByte(b uint8) uint32 {
        if _state == StateGround {
            if b == 0x1BU {
                _state = StateEsc
                _csiParam = 0U
                return 0U
            }
            if b == 3U {
                return (InputNetworkProtocol.ModCtrl << 16) | 99U
            }
            if b == 12U {
                return (InputNetworkProtocol.ModCtrl << 16) | 108U
            }
            if b == 17U {
                return (InputNetworkProtocol.ModCtrl << 16) | 113U
            }
            if b == 19U {
                return (InputNetworkProtocol.ModCtrl << 16) | 115U
            }
            if b == 13U || b == 10U {
                return 13U
            }
            if b == 9U {
                return 9U
            }
            if b == 8U || b == 127U {
                return 8U
            }
            if b >= 32U && b <= 126U {
                return uint32(b)
            }
            return 0U
        }

        if _state == StateEsc {
            if b == 0x1BU {
                return 0U
            }
            if b == 91U {
                _state = StateCsi
                _csiParam = 0U
                _csiLen = 0U
                return 0U
            }
            if b == 79U {
                _state = StateSs3
                return 0U
            }
            _state = StateGround
            return 0U
        }

        if _state == StateSs3 {
            if b == 0x1BU {
                _state = StateEsc
                _csiParam = 0U
                _csiLen = 0U
                return 0U
            }
            _state = StateGround
            if b == 72U {
                return InputNetworkProtocol.KeyHome
            }
            if b == 70U {
                return InputNetworkProtocol.KeyEnd
            }
            return 0U
        }

        if _state == StateCsiIgnore {
            if b == 0x1BU {
                _state = StateEsc
                _csiParam = 0U
                _csiLen = 0U
                return 0U
            }
            if b >= 0x40U && b <= 0x7EU {
                Reset()
            }
            return 0U
        }

        if b == 0x1BU {
            _state = StateEsc
            _csiParam = 0U
            _csiLen = 0U
            return 0U
        }
        if b >= 48U && b <= 57U {
            _csiLen = _csiLen + 1U
            if _csiLen > 16U {
                _state = StateCsiIgnore
                _csiParam = 0U
                _csiLen = 0U
                return 0U
            }
            if _csiParam < 100U {
                _csiParam = (_csiParam * 10U) + uint32(b - 48U)
            }
            return 0U
        }
        if b == 59U {
            _csiLen = _csiLen + 1U
            if _csiLen > 16U {
                _state = StateCsiIgnore
                _csiParam = 0U
                _csiLen = 0U
            }
            return 0U
        }
        if b >= 0x20U && b <= 0x3FU {
            _state = StateCsiIgnore
            _csiParam = 0U
            _csiLen = 0U
            return 0U
        }

        let param = _csiParam
        _state = StateGround
        _csiParam = 0U
        _csiLen = 0U

        if b == 65U {
            return InputNetworkProtocol.KeyUp
        }
        if b == 66U {
            return InputNetworkProtocol.KeyDown
        }
        if b == 67U {
            return InputNetworkProtocol.KeyRight
        }
        if b == 68U {
            return InputNetworkProtocol.KeyLeft
        }
        if b == 72U {
            return InputNetworkProtocol.KeyHome
        }
        if b == 70U {
            return InputNetworkProtocol.KeyEnd
        }
        if b == 126U {
            if param == 1U || param == 7U {
                return InputNetworkProtocol.KeyHome
            }
            if param == 3U {
                return InputNetworkProtocol.KeyDelete
            }
            if param == 4U || param == 8U {
                return InputNetworkProtocol.KeyEnd
            }
            if param == 5U {
                return InputNetworkProtocol.KeyPageUp
            }
            if param == 6U {
                return InputNetworkProtocol.KeyPageDown
            }
        }
        return 0U
    }
}
