using System;
using System.Runtime.InteropServices;
using Basalt.Sdk;

namespace Basalt.Sample.HelloApp
{
    /// <summary>Minimal C# Ring-3 `KindApp` CLI sample demonstrating `BasaltApp` argv, stdout, and `BasaltCrypto`.</summary>
    public static unsafe class HelloAppProgram
    {
        /// <summary>Primary SIP entry point invoked by `SipStart`.</summary>
        /// <param name="ctrlEp">Supervisor bootstrap channel endpoint handle.</param>
        /// <param name="reserved">Unused secondary entry argument.</param>
        [UnmanagedCallersOnly(EntryPoint = "SipMain")]
        public static void Main(ulong ctrlEp, ulong reserved)
        {
            _ = reserved;
            if (!BasaltApp.TryAttach(ctrlEp, out BasaltApp app))
            {
                return;
            }

            app.Write("hello from basalt C# sdk (argc=");
            app.WriteUInt64((ulong)app.ArgCount);
            app.WriteLine(")");

            byte* argBuf = stackalloc byte[128];
            Span<byte> argSpan = new Span<byte>(argBuf, 128);
            for (int i = 0; i < app.ArgCount; i++)
            {
                if (app.TryGetArg(i, argSpan, out int len))
                {
                    app.Write("  arg[");
                    app.WriteUInt64((ulong)i);
                    app.Write("] = ");
                    app.Write(new ReadOnlySpan<byte>(argBuf, len));
                    app.WriteLine("");
                }
            }

            byte* digest = stackalloc byte[32];
            byte* msg = stackalloc byte[6];
            msg[0] = (byte)'b';
            msg[1] = (byte)'a';
            msg[2] = (byte)'s';
            msg[3] = (byte)'a';
            msg[4] = (byte)'l';
            msg[5] = (byte)'t';
            BasaltCrypto.Sha256(new ReadOnlySpan<byte>(msg, 6), new Span<byte>(digest, 32));

            app.Write("sha256[0]=");
            app.WriteUInt64(digest[0]);
            app.WriteLine("");

            app.Exit(0);
            app.Dispose();
        }
    }
}
