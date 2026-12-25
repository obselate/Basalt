using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;

namespace Basalt.Verify
{
    /// <summary>Provides checked subprocess invocation, SHA-256 digesting, and KVM availability detection.</summary>
    internal static class ProcessRunner
    {
        /// <summary>Runs an external command synchronously and throws if it exits with a non-zero code.</summary>
        /// <param name="fileName">Executable file name or absolute path.</param>
        /// <param name="args">Ordered argument array.</param>
        /// <param name="workDir">Working directory for the process.</param>
        internal static void RunChecked(string fileName, string[] args, string workDir)
        {
            var psi = new ProcessStartInfo(fileName)
            {
                WorkingDirectory = workDir,
                UseShellExecute = false
            };
            foreach (string arg in args)
            {
                psi.ArgumentList.Add(arg);
            }
            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to launch {fileName}");
            proc.WaitForExit();
            if (proc.ExitCode != 0)
            {
                throw new InvalidOperationException($"{fileName} exited with code {proc.ExitCode}");
            }
        }

        /// <summary>Runs an external command synchronously, captures its standard output, and throws on non-zero exit.</summary>
        /// <param name="fileName">Executable file name or absolute path.</param>
        /// <param name="args">Ordered argument array.</param>
        /// <param name="workDir">Working directory for the process.</param>
        /// <returns>Complete standard output text emitted by the command.</returns>
        internal static string RunCaptureOutput(string fileName, string[] args, string workDir)
        {
            var psi = new ProcessStartInfo(fileName)
            {
                WorkingDirectory = workDir,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            foreach (string arg in args)
            {
                psi.ArgumentList.Add(arg);
            }
            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to launch {fileName}");
            Task<string> stdoutTask = proc.StandardOutput.ReadToEndAsync();
            Task<string> stderrTask = proc.StandardError.ReadToEndAsync();
            proc.WaitForExit();
            Task.WaitAll(stdoutTask, stderrTask);
            string stdout = stdoutTask.Result;
            string stderr = stderrTask.Result;
            if (proc.ExitCode != 0)
            {
                throw new InvalidOperationException($"{fileName} exited with code {proc.ExitCode}: {stderr}");
            }
            return stdout;
        }

        /// <summary>Computes the lowercase hexadecimal SHA-256 digest of a file.</summary>
        /// <param name="filePath">Path to the file to hash.</param>
        /// <returns>64-character lowercase hexadecimal SHA-256 string.</returns>
        internal static string ComputeSha256(string filePath)
        {
            using FileStream fs = File.OpenRead(filePath);
            byte[] hash = SHA256.HashData(fs);
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        /// <summary>Checks whether /dev/kvm is accessible for hardware-accelerated QEMU runs.</summary>
        /// <returns>True if /dev/kvm can be opened for read/write.</returns>
        internal static bool CanAccessKvm()
        {
            try
            {
                using var fs = new FileStream("/dev/kvm", FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}
