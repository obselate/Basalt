using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Basalt.Sdk;

namespace Basalt.Sample.FullBclCSharp
{
    /// <summary>Demonstrates a Full-BCL .NET 11 C# foreground app using System.Collections, LINQ, GC, Console, and Basalt.Sdk.</summary>
    public static class Program
    {
        /// <summary>Standard managed entry point hosted over the Ring-3 Basalt Full-BCL PAL.</summary>
        /// <param name="args">Command-line arguments.</param>
        /// <returns>Zero on success.</returns>
        public static int Main(string[] args)
        {
            _ = args;
            if (!BasaltApp.TryAttachCurrent(out BasaltApp app))
            {
                return 1;
            }

            List<int> values = new List<int>();
            for (int i = 1; i <= 10; i++)
            {
                values.Add(i * i);
            }
            int sum = values.Where(v => (v & 1) == 0).Sum();

            byte[] msg = new byte[] { (byte)'b', (byte)'a', (byte)'s', (byte)'a', (byte)'l', (byte)'t' };
            byte[] digest = new byte[32];
            BasaltCrypto.Sha256(msg, digest);

            GC.Collect();
            long mem = GC.GetTotalMemory(forceFullCollection: true);
            string line = $"FULLBCL_CS sum={sum} sha0={digest[0]:X2}{digest[1]:X2} gc_bytes={mem} argc={app.ArgCount}";
            Console.WriteLine(line);
            if (app.AppFs != null)
            {
                byte[] utf8 = Encoding.UTF8.GetBytes(line + "\n");
                _ = app.AppFs.WriteAllBytes("/data", "result.txt", utf8);
            }

            app.Exit(0);
            app.Dispose();
            return 0;
        }
    }
}
