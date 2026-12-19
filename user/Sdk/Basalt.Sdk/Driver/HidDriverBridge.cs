using System;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Sdk.Driver
{
    /// <summary>Wraps Basalt `HID.IN` event injection (`HidOpInjectEvent`) so non-USB input drivers emit keyboard and pointer events cleanly.</summary>
    public sealed class HidDriverBridge : IDisposable
    {
        /// <summary>Connected `HID.IN` client session.</summary>
        private ServiceSession _session;

        /// <summary>True when disposing also disposes <see cref="_session"/>.</summary>
        private readonly bool _ownsSession;

        /// <summary>Initializes a new `HID.IN` event injection bridge.</summary>
        /// <param name="session">Connected `HID.IN` session.</param>
        /// <param name="ownsSession">True to dispose <paramref name="session"/> on teardown.</param>
        private HidDriverBridge(ServiceSession session, bool ownsSession)
        {
            _session = session;
            _ownsSession = ownsSession;
        }

        /// <summary>Gets a value indicating whether the bridge holds an active `HID.IN` session.</summary>
        public bool IsConnected => _session != null && _session.IsConnected;

        /// <summary>Connects to `HID.IN` via <paramref name="directory"/> (requires `usb.hid` package capability).</summary>
        /// <param name="directory">Connected `SUP.DIR` session.</param>
        /// <param name="bridge">Receives the connected <see cref="HidDriverBridge"/> on success, or null.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int Connect(ServiceSession directory, out HidDriverBridge bridge)
        {
            bridge = null;
            int st = ServiceSession.Connect(directory, ServiceTags.HidIn, out ServiceSession session);
            if (st != SipServiceProtocol.RpcOk)
            {
                return st;
            }
            bridge = new HidDriverBridge(session, ownsSession: true);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Injects one keyboard event into `HID.IN`.</summary>
        /// <param name="keyCode">ASCII character or `InputNetworkProtocol.Key*` special key code.</param>
        /// <param name="modifiers">Modifier bitmask (`ModShift`, `ModCtrl`, `ModAlt`).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int EmitKey(uint keyCode, uint modifiers = 0U)
        {
            if (!IsConnected)
            {
                return SipServiceProtocol.RpcErrPeerClosed;
            }
            ulong packedKey = ((ulong)modifiers << 16) | (ulong)(keyCode & 0xFFFFU);
            return _session.Call(InputNetworkProtocol.HidOpInjectEvent, 1U, packedKey).Status;
        }

        /// <summary>Injects relative pointer motion `(dx, dy)` into `HID.IN`.</summary>
        /// <param name="dx">Signed horizontal delta.</param>
        /// <param name="dy">Signed vertical delta.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int EmitMotion(int dx, int dy)
        {
            if (!IsConnected)
            {
                return SipServiceProtocol.RpcErrPeerClosed;
            }
            ulong packedDelta = ((ulong)(uint)dy << 32) | (ulong)(uint)dx;
            return _session.Call(InputNetworkProtocol.HidOpInjectEvent, 2U, 0UL, packedDelta).Status;
        }

        /// <summary>Injects an absolute pointer button state bitmask into `HID.IN`.</summary>
        /// <param name="buttonMask">Button state bitmask (`bit 0` = primary, `bit 1` = secondary).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int EmitButtons(uint buttonMask)
        {
            if (!IsConnected)
            {
                return SipServiceProtocol.RpcErrPeerClosed;
            }
            return _session.Call(InputNetworkProtocol.HidOpInjectEvent, 4U, 0UL, 0UL, buttonMask).Status;
        }

        /// <summary>Closes the owned `HID.IN` session.</summary>
        public void Dispose()
        {
            if (_ownsSession && _session != null)
            {
                _session.Dispose();
            }
            _session = null;
        }
    }
}
