using System;
using System.Security.Cryptography;

namespace Basalt.ImageBuilder
{
    /// <summary>NIST FIPS 204 finalized ML-DSA-87 post-quantum digital signature implementation matching Ring-3 Basalt MlDsa87. Keccak-f[1600] follows tiny_sha3 (MIT). See THIRD-PARTY-NOTICES.txt.</summary>
    internal static class MlDsa87Signer
    {
        /// <summary>ML-DSA prime modulus q = 2^23 - 2^13 + 1.</summary>
        internal const int Q = 8380417;

        /// <summary>Polynomial degree N = 256.</summary>
        internal const int N = 256;

        /// <summary>ML-DSA-87 matrix row dimension K = 8.</summary>
        internal const int K = 8;

        /// <summary>ML-DSA-87 matrix column dimension L = 7.</summary>
        internal const int L = 7;

        /// <summary>ML-DSA-87 secret key coefficient bound eta = 2.</summary>
        internal const int Eta = 2;

        /// <summary>ML-DSA-87 challenge Hamming weight tau = 60.</summary>
        internal const int Tau = 60;

        /// <summary>ML-DSA-87 rejection bound beta = tau * eta = 120.</summary>
        internal const int Beta = 120;

        /// <summary>ML-DSA-87 mask range gamma1 = 2^19.</summary>
        internal const int Gamma1 = 524288;

        /// <summary>ML-DSA-87 low-order rounding range gamma2 = (q - 1) / 32.</summary>
        internal const int Gamma2 = 261888;

        /// <summary>ML-DSA-87 decomposition step alpha = 2 * gamma2.</summary>
        internal const int Alpha = 523776;

        /// <summary>ML-DSA-87 maximum hint count omega = 75.</summary>
        internal const int Omega = 75;

        /// <summary>ML-DSA-87 public key byte length (32 + 8 * 320 = 2,592 bytes).</summary>
        internal const int PublicKeyBytes = 2592;

        /// <summary>ML-DSA-87 signature byte length (64 + 7 * 640 + 75 + 8 = 4,627 bytes).</summary>
        internal const int SignatureBytes = 4627;

        /// <summary>ML-DSA-87 challenge hash c_tilde byte length (64 bytes).</summary>
        internal const int CTildeBytes = 64;

        /// <summary>Packed response vector z byte length (L * 640 = 4,480 bytes).</summary>
        private const int ZPackedBytes = L * 640;

        /// <summary>Packed high-bits w1 byte length (K * 128 = 1,024 bytes).</summary>
        private const int W1PackedBytes = K * 128;

        /// <summary>Modular inverse of 256 modulo q.</summary>
        private const long Inv256 = 8347681L;

        /// <summary>Primitive 512th root of unity modulo q.</summary>
        private const long RootOfUnity = 1753L;

        /// <summary>Keccak-f[1600] 24-round Iota constants.</summary>
        private static readonly ulong[] KeccakRc =
        [
            0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808AUL, 0x8000000080008000UL,
            0x000000000000808BUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
            0x000000000000008AUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000AUL,
            0x000000008000808BUL, 0x800000000000008BUL, 0x8000000000008089UL, 0x8000000000008003UL,
            0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800AUL, 0x800000008000000AUL,
            0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL
        ];

        /// <summary>Keccak-f[1600] Pi lane permutation table.</summary>
        private static readonly int[] KeccakPi =
        [
            10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
        ];

        /// <summary>Keccak-f[1600] Rho bit rotation table.</summary>
        private static readonly int[] KeccakRot =
        [
            1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
        ];

        /// <summary>Precomputed 256 NTT twiddle factors ZETAS[i] = 1753^bitrev8(i) mod q.</summary>
        private static readonly int[] Zetas = BuildNttZetas();

        /// <summary>Derives the 2,592-byte FIPS 204 ML-DSA-87 public key deterministically from a 32-byte seed.</summary>
        /// <param name="seed32">32-byte private key seed.</param>
        /// <returns>2,592-byte public key.</returns>
        internal static byte[] KeyGenFromSeed(byte[] seed32)
        {
            ExpandSeed(seed32, out byte[] pk, out _, out _, out _, out _, out _);
            return pk;
        }

        /// <summary>Deterministically signs <paramref name="msg"/> (pure ML-DSA, empty context, rnd = 0) into a 4,627-byte FIPS 204 ML-DSA-87 signature.</summary>
        /// <param name="seed32">32-byte private key seed.</param>
        /// <param name="msg">Message bytes to sign.</param>
        /// <returns>4,627-byte deterministic ML-DSA-87 signature.</returns>
        internal static byte[] SignFromSeed(byte[] seed32, byte[] msg)
        {
            ExpandSeed(seed32, out byte[] pk, out byte[] keyK, out int[] aHat, out int[] s1, out int[] s2, out int[] t0);

            byte[] tr = Shake256(pk, 64);
            byte[] muInput = new byte[64 + 2 + msg.Length];
            Buffer.BlockCopy(tr, 0, muInput, 0, 64);
            Buffer.BlockCopy(msg, 0, muInput, 66, msg.Length);
            byte[] mu = Shake256(muInput, 64);

            byte[] rhoppIn = new byte[128];
            Buffer.BlockCopy(keyK, 0, rhoppIn, 0, 32);
            Buffer.BlockCopy(mu, 0, rhoppIn, 64, 64);
            byte[] rhopp = Shake256(rhoppIn, 64);

            for (int j = 0; j < L; j++)
            {
                Ntt(s1, j * N);
            }
            for (int i = 0; i < K; i++)
            {
                Ntt(s2, i * N);
                Ntt(t0, i * N);
            }

            int[] y = new int[L * N];
            int[] yHat = new int[L * N];
            int[] w = new int[K * N];
            int[] z = new int[L * N];
            byte[] h = new byte[K * N];
            int[] cHat = new int[N];
            int[] tmp1 = new int[N];
            int[] tmp2 = new int[N];
            byte[] w1Packed = new byte[W1PackedBytes];
            byte[] cInput = new byte[64 + W1PackedBytes];
            Buffer.BlockCopy(mu, 0, cInput, 0, 64);

            for (int kappa = 0; kappa < 8192; kappa += L)
            {
                for (int j = 0; j < L; j++)
                {
                    ExpandMaskPoly(rhopp, kappa + j, y, j * N);
                    Array.Copy(y, j * N, yHat, j * N, N);
                    Ntt(yHat, j * N);
                }

                for (int i = 0; i < K; i++)
                {
                    Array.Clear(w, i * N, N);
                    for (int j = 0; j < L; j++)
                    {
                        PointwiseMulAccum(w, i * N, aHat, ((i * L) + j) * N, yHat, j * N);
                    }
                    InvNtt(w, i * N);
                    PackW1Poly(w, i * N, w1Packed, i * 128);
                }

                Buffer.BlockCopy(w1Packed, 0, cInput, 64, W1PackedBytes);
                byte[] cTilde = Shake256(cInput, CTildeBytes);
                SampleInBall(cTilde, 0, cHat);
                Ntt(cHat, 0);

                bool zOk = true;
                for (int j = 0; j < L; j++)
                {
                    PointwiseMul(tmp1, 0, cHat, 0, s1, j * N);
                    InvNtt(tmp1, 0);
                    for (int idx = 0; idx < N; idx++)
                    {
                        int zv = AddModQ(y[(j * N) + idx], tmp1[idx]);
                        z[(j * N) + idx] = zv;
                        if (AbsCentered(zv) >= (Gamma1 - Beta))
                        {
                            zOk = false;
                        }
                    }
                }
                if (!zOk)
                {
                    continue;
                }

                bool r0Ok = true;
                bool ct0Ok = true;
                int hintTotal = 0;
                for (int i = 0; i < K; i++)
                {
                    PointwiseMul(tmp1, 0, cHat, 0, s2, i * N);
                    InvNtt(tmp1, 0);
                    for (int idx = 0; idx < N; idx++)
                    {
                        int wMinusCs2 = SubModQ(w[(i * N) + idx], tmp1[idx]);
                        tmp1[idx] = wMinusCs2;
                        Decompose(wMinusCs2, out _, out int r0);
                        if (Math.Abs(r0) >= (Gamma2 - Beta))
                        {
                            r0Ok = false;
                        }
                    }
                    if (!r0Ok)
                    {
                        break;
                    }
                    PointwiseMul(tmp2, 0, cHat, 0, t0, i * N);
                    InvNtt(tmp2, 0);
                    for (int idx = 0; idx < N; idx++)
                    {
                        int ct0 = tmp2[idx];
                        if (AbsCentered(ct0) >= Gamma2)
                        {
                            ct0Ok = false;
                        }
                        int negCt0 = ct0 == 0 ? 0 : (Q - ct0);
                        byte hb = MakeHint(negCt0, AddModQ(tmp1[idx], ct0));
                        h[(i * N) + idx] = hb;
                        if (hb != 0)
                        {
                            hintTotal++;
                        }
                    }
                    if (!ct0Ok || hintTotal > Omega)
                    {
                        break;
                    }
                }

                if (r0Ok && ct0Ok && hintTotal <= Omega)
                {
                    byte[] sig = new byte[SignatureBytes];
                    Buffer.BlockCopy(cTilde, 0, sig, 0, CTildeBytes);
                    PackZ(z, sig, CTildeBytes);
                    PackHint(h, sig, CTildeBytes + ZPackedBytes);
                    return sig;
                }
            }

            throw new InvalidOperationException("ML-DSA-87 signing exceeded rejection iteration bound");
        }

        /// <summary>Verifies a 4,627-byte FIPS 204 ML-DSA-87 signature against a 2,592-byte public key (pure ML-DSA, empty context).</summary>
        /// <param name="pk2592">2,592-byte public key.</param>
        /// <param name="msg">Signed message bytes.</param>
        /// <param name="sig4627">4,627-byte signature.</param>
        /// <returns>True when the signature is valid under FIPS 204.</returns>
        internal static bool Verify(byte[] pk2592, byte[] msg, byte[] sig4627)
        {
            if (pk2592.Length != PublicKeyBytes || sig4627.Length != SignatureBytes)
            {
                return false;
            }
            byte[] h = new byte[K * N];
            if (!UnpackHint(sig4627, CTildeBytes + ZPackedBytes, h))
            {
                return false;
            }
            int[] z = new int[L * N];
            if (!UnpackZAndCheckNorm(sig4627, CTildeBytes, z))
            {
                return false;
            }
            int[] t1 = new int[K * N];
            UnpackT1(pk2592, 32, t1);

            byte[] tr = Shake256(pk2592, 64);
            byte[] muInput = new byte[64 + 2 + msg.Length];
            Buffer.BlockCopy(tr, 0, muInput, 0, 64);
            Buffer.BlockCopy(msg, 0, muInput, 66, msg.Length);
            byte[] mu = Shake256(muInput, 64);

            int[] cHat = new int[N];
            SampleInBall(sig4627, 0, cHat);
            Ntt(cHat, 0);

            for (int j = 0; j < L; j++)
            {
                Ntt(z, j * N);
            }

            int[] w = new int[K * N];
            int[] tmp1 = new int[N];
            int[] tmp2 = new int[N];
            byte[] w1Packed = new byte[W1PackedBytes];
            byte[] rho = new byte[32];
            Buffer.BlockCopy(pk2592, 0, rho, 0, 32);

            for (int i = 0; i < K; i++)
            {
                for (int j = 0; j < L; j++)
                {
                    RejNttPoly(rho, j, i, tmp1, 0);
                    PointwiseMulAccum(w, i * N, tmp1, 0, z, j * N);
                }
                for (int idx = 0; idx < N; idx++)
                {
                    tmp1[idx] = t1[(i * N) + idx] << 13;
                }
                Ntt(tmp1, 0);
                PointwiseMul(tmp2, 0, cHat, 0, tmp1, 0);
                for (int idx = 0; idx < N; idx++)
                {
                    w[(i * N) + idx] = SubModQ(w[(i * N) + idx], tmp2[idx]);
                }
                InvNtt(w, i * N);

                int outOff = i * 128;
                for (int idx = 0; idx < 128; idx++)
                {
                    int b0 = UseHint(h[(i * N) + (2 * idx)], w[(i * N) + (2 * idx)]);
                    int b1 = UseHint(h[(i * N) + (2 * idx) + 1], w[(i * N) + (2 * idx) + 1]);
                    w1Packed[outOff + idx] = (byte)((b0 & 15) | ((b1 & 15) << 4));
                }
            }

            byte[] cInput = new byte[64 + W1PackedBytes];
            Buffer.BlockCopy(mu, 0, cInput, 0, 64);
            Buffer.BlockCopy(w1Packed, 0, cInput, 64, W1PackedBytes);
            byte[] cCheck = Shake256(cInput, CTildeBytes);
            return CryptographicOperations.FixedTimeEquals(sig4627.AsSpan(0, CTildeBytes), cCheck);
        }

        /// <summary>Expands a 32-byte seed into public key bytes, signing key K, matrix A_hat, and secret vectors s1, s2, and t0.</summary>
        /// <param name="seed32">32-byte seed.</param>
        /// <param name="pk">Receives 2,592-byte public key.</param>
        /// <param name="keyK">Receives 32-byte signing key K.</param>
        /// <param name="aHat">Receives expanded K * L * N matrix A_hat.</param>
        /// <param name="s1">Receives L * N secret vector s1.</param>
        /// <param name="s2">Receives K * N secret vector s2.</param>
        /// <param name="t0">Receives K * N low-bit vector t0.</param>
        private static void ExpandSeed(
            byte[] seed32,
            out byte[] pk,
            out byte[] keyK,
            out int[] aHat,
            out int[] s1,
            out int[] s2,
            out int[] t0)
        {
            byte[] seedIn = new byte[34];
            Buffer.BlockCopy(seed32, 0, seedIn, 0, 32);
            seedIn[32] = K;
            seedIn[33] = L;
            byte[] exp = Shake256(seedIn, 128);
            byte[] rho = new byte[32];
            byte[] rhop = new byte[64];
            keyK = new byte[32];
            Buffer.BlockCopy(exp, 0, rho, 0, 32);
            Buffer.BlockCopy(exp, 32, rhop, 0, 64);
            Buffer.BlockCopy(exp, 96, keyK, 0, 32);

            aHat = new int[K * L * N];
            s1 = new int[L * N];
            s2 = new int[K * N];
            t0 = new int[K * N];
            int[] s1Hat = new int[L * N];
            int[] t1 = new int[K * N];

            for (int j = 0; j < L; j++)
            {
                RejEtaPoly(rhop, j, s1, j * N);
                Array.Copy(s1, j * N, s1Hat, j * N, N);
                Ntt(s1Hat, j * N);
            }
            for (int i = 0; i < K; i++)
            {
                RejEtaPoly(rhop, L + i, s2, i * N);
            }

            int[] acc = new int[N];
            for (int i = 0; i < K; i++)
            {
                Array.Clear(acc, 0, N);
                for (int j = 0; j < L; j++)
                {
                    int aOff = ((i * L) + j) * N;
                    RejNttPoly(rho, j, i, aHat, aOff);
                    PointwiseMulAccum(acc, 0, aHat, aOff, s1Hat, j * N);
                }
                InvNtt(acc, 0);
                for (int idx = 0; idx < N; idx++)
                {
                    int ti = AddModQ(acc[idx], s2[(i * N) + idx]);
                    Power2Round(ti, out int r1, out int r0);
                    t1[(i * N) + idx] = r1;
                    t0[(i * N) + idx] = ModQ(r0);
                }
            }

            pk = new byte[PublicKeyBytes];
            Buffer.BlockCopy(rho, 0, pk, 0, 32);
            PackT1(t1, pk, 32);
        }

        /// <summary>Computes forward 256-point NTT in place.</summary>
        /// <param name="a">Coefficient array.</param>
        /// <param name="off">Starting offset.</param>
        private static void Ntt(int[] a, int off)
        {
            int k = 0;
            for (int len = 128; len >= 1; len >>= 1)
            {
                for (int start = 0; start < 256; start += 2 * len)
                {
                    long zeta = Zetas[++k];
                    for (int j = start; j < start + len; j++)
                    {
                        int t = (int)((zeta * a[off + j + len]) % Q);
                        int u = a[off + j];
                        int sub = u - t;
                        if (sub < 0)
                        {
                            sub += Q;
                        }
                        int add = u + t;
                        if (add >= Q)
                        {
                            add -= Q;
                        }
                        a[off + j + len] = sub;
                        a[off + j] = add;
                    }
                }
            }
        }

        /// <summary>Computes inverse 256-point NTT in place.</summary>
        /// <param name="a">Coefficient array.</param>
        /// <param name="off">Starting offset.</param>
        private static void InvNtt(int[] a, int off)
        {
            int k = 256;
            for (int len = 1; len < 256; len <<= 1)
            {
                for (int start = 0; start < 256; start += 2 * len)
                {
                    long zeta = Q - Zetas[--k];
                    for (int j = start; j < start + len; j++)
                    {
                        int t = a[off + j];
                        int v = a[off + j + len];
                        int add = t + v;
                        if (add >= Q)
                        {
                            add -= Q;
                        }
                        int diff = t - v;
                        if (diff < 0)
                        {
                            diff += Q;
                        }
                        a[off + j] = add;
                        a[off + j + len] = (int)((zeta * diff) % Q);
                    }
                }
            }
            for (int i = 0; i < 256; i++)
            {
                a[off + i] = (int)((a[off + i] * Inv256) % Q);
            }
        }

        /// <summary>Samples one matrix polynomial A_hat[row][col] via SHAKE128(rho || col || row).</summary>
        /// <param name="rho">32-byte seed rho.</param>
        /// <param name="col">Column index j (0..6).</param>
        /// <param name="row">Row index i (0..7).</param>
        /// <param name="dst">Destination coefficient array.</param>
        /// <param name="off">Starting offset.</param>
        private static void RejNttPoly(byte[] rho, int col, int row, int[] dst, int off)
        {
            byte[] input = new byte[34];
            Buffer.BlockCopy(rho, 0, input, 0, 32);
            input[32] = (byte)col;
            input[33] = (byte)row;
            byte[] stream = Shake(input, 168, 1024);
            int pos = 0;
            int filled = 0;
            while (filled < N)
            {
                int v = stream[pos] | (stream[pos + 1] << 8) | ((stream[pos + 2] & 0x7F) << 16);
                pos += 3;
                if (v < Q)
                {
                    dst[off + filled++] = v;
                }
            }
        }

        /// <summary>Samples one secret polynomial with coefficients in [-2, 2] mod q (eta = 2) via SHAKE256(rhop || uint16_le(nonce)).</summary>
        /// <param name="rhop">64-byte seed rhop.</param>
        /// <param name="nonce">16-bit domain nonce.</param>
        /// <param name="dst">Destination coefficient array.</param>
        /// <param name="off">Starting offset.</param>
        private static void RejEtaPoly(byte[] rhop, int nonce, int[] dst, int off)
        {
            byte[] input = new byte[66];
            Buffer.BlockCopy(rhop, 0, input, 0, 64);
            input[64] = (byte)(nonce & 0xFF);
            input[65] = (byte)((nonce >> 8) & 0xFF);
            byte[] stream = Shake256(input, 272);
            int filled = 0;
            for (int i = 0; i < stream.Length && filled < N; i++)
            {
                int t0 = stream[i] & 0x0F;
                if (t0 < 15)
                {
                    dst[off + filled++] = ModQ(Eta - (t0 % 5));
                }
                if (filled < N)
                {
                    int t1 = stream[i] >> 4;
                    if (t1 < 15)
                    {
                        dst[off + filled++] = ModQ(Eta - (t1 % 5));
                    }
                }
            }
        }

        /// <summary>Expands one masking polynomial y[j] using SHAKE256(rhopp || uint16_le(nonce)).</summary>
        /// <param name="rhopp">64-byte mask seed.</param>
        /// <param name="nonce">16-bit nonce.</param>
        /// <param name="dst">Destination coefficient array.</param>
        /// <param name="off">Starting offset.</param>
        private static void ExpandMaskPoly(byte[] rhopp, int nonce, int[] dst, int off)
        {
            byte[] input = new byte[66];
            Buffer.BlockCopy(rhopp, 0, input, 0, 64);
            input[64] = (byte)(nonce & 0xFF);
            input[65] = (byte)((nonce >> 8) & 0xFF);
            byte[] buf = Shake256(input, 640);
            for (int i = 0; i < 64; i++)
            {
                int b = i * 10;
                int u0 = buf[b] | (buf[b + 1] << 8) | ((buf[b + 2] & 0x0F) << 16);
                int u1 = (buf[b + 2] >> 4) | (buf[b + 3] << 4) | (buf[b + 4] << 12);
                int u2 = buf[b + 5] | (buf[b + 6] << 8) | ((buf[b + 7] & 0x0F) << 16);
                int u3 = (buf[b + 7] >> 4) | (buf[b + 8] << 4) | (buf[b + 9] << 12);
                dst[off + (4 * i) + 0] = ModQ(Gamma1 - u0);
                dst[off + (4 * i) + 1] = ModQ(Gamma1 - u1);
                dst[off + (4 * i) + 2] = ModQ(Gamma1 - u2);
                dst[off + (4 * i) + 3] = ModQ(Gamma1 - u3);
            }
        }

        /// <summary>Samples the sparse challenge polynomial c with tau = 60 nonzero +/-1 coefficients from 64-byte c_tilde.</summary>
        /// <param name="cTilde">Source array containing c_tilde.</param>
        /// <param name="off">Starting offset of c_tilde.</param>
        /// <param name="dst">Destination 256-coefficient polynomial.</param>
        private static void SampleInBall(byte[] cTilde, int off, int[] dst)
        {
            Array.Clear(dst, 0, N);
            byte[] slice = new byte[CTildeBytes];
            Buffer.BlockCopy(cTilde, off, slice, 0, CTildeBytes);
            byte[] stream = Shake256(slice, 272);
            ulong signs = 0;
            for (int s = 0; s < 8; s++)
            {
                signs |= (ulong)stream[s] << (s * 8);
            }
            int pos = 8;
            for (int i = N - Tau; i < N; i++)
            {
                int j;
                do
                {
                    if (pos >= stream.Length)
                    {
                        stream = Shake256(slice, stream.Length * 2);
                    }
                    j = stream[pos++];
                }
                while (j > i);
                dst[i] = dst[j];
                dst[j] = (signs & 1UL) != 0 ? (Q - 1) : 1;
                signs >>= 1;
            }
        }

        /// <summary>Packs K 10-bit t1 polynomials into 2,560 bytes.</summary>
        /// <param name="t1">Source K * N vector.</param>
        /// <param name="dst">Destination byte array.</param>
        /// <param name="dstOff">Starting byte offset.</param>
        private static void PackT1(int[] t1, byte[] dst, int dstOff)
        {
            int pos = dstOff;
            for (int p = 0; p < K * N; p += 4)
            {
                int a = t1[p + 0];
                int b = t1[p + 1];
                int c = t1[p + 2];
                int d = t1[p + 3];
                dst[pos + 0] = (byte)(a & 0xFF);
                dst[pos + 1] = (byte)(((a >> 8) | (b << 2)) & 0xFF);
                dst[pos + 2] = (byte)(((b >> 6) | (c << 4)) & 0xFF);
                dst[pos + 3] = (byte)(((c >> 4) | (d << 6)) & 0xFF);
                dst[pos + 4] = (byte)((d >> 2) & 0xFF);
                pos += 5;
            }
        }

        /// <summary>Unpacks 2,560 bytes of packed 10-bit t1 polynomials.</summary>
        /// <param name="src">Source byte array.</param>
        /// <param name="srcOff">Starting offset.</param>
        /// <param name="dst">Destination K * N vector.</param>
        private static void UnpackT1(byte[] src, int srcOff, int[] dst)
        {
            int pos = srcOff;
            for (int p = 0; p < K * N; p += 4)
            {
                int b0 = src[pos + 0];
                int b1 = src[pos + 1];
                int b2 = src[pos + 2];
                int b3 = src[pos + 3];
                int b4 = src[pos + 4];
                dst[p + 0] = (b0 | (b1 << 8)) & 0x3FF;
                dst[p + 1] = ((b1 >> 2) | (b2 << 6)) & 0x3FF;
                dst[p + 2] = ((b2 >> 4) | (b3 << 4)) & 0x3FF;
                dst[p + 3] = ((b3 >> 6) | (b4 << 2)) & 0x3FF;
                pos += 5;
            }
        }

        /// <summary>Packs HighBits of one polynomial into 128 bytes.</summary>
        /// <param name="poly">Source polynomial array.</param>
        /// <param name="polyOff">Starting offset.</param>
        /// <param name="dst">Destination packed byte array.</param>
        /// <param name="dstOff">Starting byte offset.</param>
        private static void PackW1Poly(int[] poly, int polyOff, byte[] dst, int dstOff)
        {
            for (int i = 0; i < 128; i++)
            {
                Decompose(poly[polyOff + (2 * i)], out int h0, out _);
                Decompose(poly[polyOff + (2 * i) + 1], out int h1, out _);
                dst[dstOff + i] = (byte)((h0 & 15) | ((h1 & 15) << 4));
            }
        }

        /// <summary>Packs L response polynomials z into 4,480 bytes.</summary>
        /// <param name="z">Source L * N vector.</param>
        /// <param name="dst">Destination byte array.</param>
        /// <param name="dstOff">Starting byte offset.</param>
        private static void PackZ(int[] z, byte[] dst, int dstOff)
        {
            int pos = dstOff;
            for (int p = 0; p < L * N; p += 4)
            {
                int u0 = Gamma1 - Centered(z[p + 0]);
                int u1 = Gamma1 - Centered(z[p + 1]);
                int u2 = Gamma1 - Centered(z[p + 2]);
                int u3 = Gamma1 - Centered(z[p + 3]);
                dst[pos + 0] = (byte)(u0 & 0xFF);
                dst[pos + 1] = (byte)((u0 >> 8) & 0xFF);
                dst[pos + 2] = (byte)(((u0 >> 16) & 0x0F) | ((u1 & 0x0F) << 4));
                dst[pos + 3] = (byte)((u1 >> 4) & 0xFF);
                dst[pos + 4] = (byte)((u1 >> 12) & 0xFF);
                dst[pos + 5] = (byte)(u2 & 0xFF);
                dst[pos + 6] = (byte)((u2 >> 8) & 0xFF);
                dst[pos + 7] = (byte)(((u2 >> 16) & 0x0F) | ((u3 & 0x0F) << 4));
                dst[pos + 8] = (byte)((u3 >> 4) & 0xFF);
                dst[pos + 9] = (byte)((u3 >> 12) & 0xFF);
                pos += 10;
            }
        }

        /// <summary>Unpacks 4,480 bytes of response vector z and checks ||z||_inf &lt; Gamma1 - Beta.</summary>
        /// <param name="src">Source signature byte array.</param>
        /// <param name="srcOff">Starting byte offset.</param>
        /// <param name="dst">Destination L * N vector.</param>
        /// <returns>True when all coefficients satisfy the FIPS 204 norm bound.</returns>
        private static bool UnpackZAndCheckNorm(byte[] src, int srcOff, int[] dst)
        {
            int pos = srcOff;
            int bound = Gamma1 - Beta;
            for (int p = 0; p < L * N; p += 4)
            {
                int u0 = src[pos + 0] | (src[pos + 1] << 8) | ((src[pos + 2] & 0x0F) << 16);
                int u1 = (src[pos + 2] >> 4) | (src[pos + 3] << 4) | (src[pos + 4] << 12);
                int u2 = src[pos + 5] | (src[pos + 6] << 8) | ((src[pos + 7] & 0x0F) << 16);
                int u3 = (src[pos + 7] >> 4) | (src[pos + 8] << 4) | (src[pos + 9] << 12);
                int z0 = Gamma1 - u0;
                int z1 = Gamma1 - u1;
                int z2 = Gamma1 - u2;
                int z3 = Gamma1 - u3;
                if (Math.Abs(z0) >= bound || Math.Abs(z1) >= bound || Math.Abs(z2) >= bound || Math.Abs(z3) >= bound)
                {
                    return false;
                }
                dst[p + 0] = ModQ(z0);
                dst[p + 1] = ModQ(z1);
                dst[p + 2] = ModQ(z2);
                dst[p + 3] = ModQ(z3);
                pos += 10;
            }
            return true;
        }

        /// <summary>Packs the K * N hint bit vector into the canonical 83-byte FIPS 204 format.</summary>
        /// <param name="h">Source K * N hint array.</param>
        /// <param name="dst">Destination signature array.</param>
        /// <param name="dstOff">Starting byte offset.</param>
        private static void PackHint(byte[] h, byte[] dst, int dstOff)
        {
            Array.Clear(dst, dstOff, Omega + K);
            int idx = 0;
            for (int i = 0; i < K; i++)
            {
                for (int j = 0; j < N; j++)
                {
                    if (h[(i * N) + j] != 0)
                    {
                        dst[dstOff + idx++] = (byte)j;
                    }
                }
                dst[dstOff + Omega + i] = (byte)idx;
            }
        }

        /// <summary>Unpacks the 83-byte FIPS 204 HintBitPack field with strict canonical validation.</summary>
        /// <param name="src">Source signature array.</param>
        /// <param name="srcOff">Starting byte offset.</param>
        /// <param name="dst">Destination K * N hint array.</param>
        /// <returns>True when the hint encoding is strictly canonical.</returns>
        private static bool UnpackHint(byte[] src, int srcOff, byte[] dst)
        {
            Array.Clear(dst, 0, K * N);
            int prev = 0;
            for (int i = 0; i < K; i++)
            {
                int cur = src[srcOff + Omega + i];
                if (cur < prev || cur > Omega)
                {
                    return false;
                }
                int first = prev;
                for (int j = prev; j < cur; j++)
                {
                    if (j > first && src[srcOff + j] <= src[srcOff + j - 1])
                    {
                        return false;
                    }
                    dst[(i * N) + src[srcOff + j]] = 1;
                }
                prev = cur;
            }
            for (int pad = prev; pad < Omega; pad++)
            {
                if (src[srcOff + pad] != 0)
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Splits residue <paramref name="r"/> into high 10-bit <paramref name="r1"/> and centered 13-bit <paramref name="r0"/>.</summary>
        /// <param name="r">Input residue.</param>
        /// <param name="r1">Receives high rounded bits.</param>
        /// <param name="r0">Receives centered low bits.</param>
        private static void Power2Round(int r, out int r1, out int r0)
        {
            int rplus = ModQ(r);
            int low = rplus & 8191;
            if (low > 4096)
            {
                low -= 8192;
            }
            r0 = low;
            r1 = (rplus - low) >> 13;
        }

        /// <summary>Decomposes residue <paramref name="r"/> modulo alpha per FIPS 204 Algorithm 36.</summary>
        /// <param name="r">Input residue.</param>
        /// <param name="r1">Receives high bits in 0..15.</param>
        /// <param name="r0">Receives centered low bits.</param>
        private static void Decompose(int r, out int r1, out int r0)
        {
            int rplus = ModQ(r);
            int low = rplus % Alpha;
            if (low > Gamma2)
            {
                low -= Alpha;
            }
            if ((rplus - low) == (Q - 1))
            {
                r1 = 0;
                r0 = low - 1;
            }
            else
            {
                r1 = (rplus - low) / Alpha;
                r0 = low;
            }
        }

        /// <summary>Computes one FIPS 204 hint bit.</summary>
        /// <param name="z">Offset residue in [0, q).</param>
        /// <param name="r">Base residue in [0, q).</param>
        /// <returns>1 when HighBits differ, else 0.</returns>
        private static byte MakeHint(int z, int r)
        {
            Decompose(r, out int r1, out _);
            Decompose(AddModQ(r, z), out int v1, out _);
            return r1 != v1 ? (byte)1 : (byte)0;
        }

        /// <summary>Applies one FIPS 204 hint bit to reconstruct HighBits of <paramref name="r"/>.</summary>
        /// <param name="h">Hint bit (0 or 1).</param>
        /// <param name="r">Approximate residue in [0, q).</param>
        /// <returns>Corrected high-bits value in 0..15.</returns>
        private static int UseHint(byte h, int r)
        {
            Decompose(r, out int r1, out int r0);
            if (h == 0)
            {
                return r1;
            }
            return r0 > 0 ? ((r1 + 1) & 15) : ((r1 - 1) & 15);
        }

        /// <summary>Multiplies two NTT polynomials elementwise and accumulates modulo q.</summary>
        /// <param name="acc">Accumulator array.</param>
        /// <param name="accOff">Accumulator offset.</param>
        /// <param name="a">First operand array.</param>
        /// <param name="aOff">First operand offset.</param>
        /// <param name="b">Second operand array.</param>
        /// <param name="bOff">Second operand offset.</param>
        private static void PointwiseMulAccum(int[] acc, int accOff, int[] a, int aOff, int[] b, int bOff)
        {
            for (int i = 0; i < N; i++)
            {
                int prod = (int)(((long)a[aOff + i] * b[bOff + i]) % Q);
                acc[accOff + i] = AddModQ(acc[accOff + i], prod);
            }
        }

        /// <summary>Multiplies two NTT polynomials elementwise into <paramref name="dst"/> modulo q.</summary>
        /// <param name="dst">Destination array.</param>
        /// <param name="dstOff">Destination offset.</param>
        /// <param name="a">First operand array.</param>
        /// <param name="aOff">First operand offset.</param>
        /// <param name="b">Second operand array.</param>
        /// <param name="bOff">Second operand offset.</param>
        private static void PointwiseMul(int[] dst, int dstOff, int[] a, int aOff, int[] b, int bOff)
        {
            for (int i = 0; i < N; i++)
            {
                dst[dstOff + i] = (int)(((long)a[aOff + i] * b[bOff + i]) % Q);
            }
        }

        /// <summary>Reduces a signed integer canonically into [0, q).</summary>
        /// <param name="v">Signed integer.</param>
        /// <returns>Residue in [0, q).</returns>
        private static int ModQ(int v)
        {
            int r = v % Q;
            return r < 0 ? r + Q : r;
        }

        /// <summary>Adds two residues in [0, q) modulo q.</summary>
        /// <param name="a">First residue.</param>
        /// <param name="b">Second residue.</param>
        /// <returns>Sum in [0, q).</returns>
        private static int AddModQ(int a, int b)
        {
            int s = a + b;
            return s >= Q ? s - Q : s;
        }

        /// <summary>Subtracts two residues in [0, q) modulo q.</summary>
        /// <param name="a">Minuend.</param>
        /// <param name="b">Subtrahend.</param>
        /// <returns>Difference in [0, q).</returns>
        private static int SubModQ(int a, int b)
        {
            int d = a - b;
            return d < 0 ? d + Q : d;
        }

        /// <summary>Converts a residue in [0, q) to centered representation.</summary>
        /// <param name="v">Residue in [0, q).</param>
        /// <returns>Centered signed integer.</returns>
        private static int Centered(int v) => v > ((Q - 1) >> 1) ? v - Q : v;

        /// <summary>Returns the absolute value of a centered residue in [0, q).</summary>
        /// <param name="v">Residue in [0, q).</param>
        /// <returns>Non-negative distance from 0 mod q.</returns>
        private static int AbsCentered(int v) => Math.Abs(Centered(v));

        /// <summary>Computes SHAKE256 output of length <paramref name="outLen"/> over <paramref name="input"/>.</summary>
        /// <param name="input">Input byte array.</param>
        /// <param name="outLen">Output byte length.</param>
        /// <returns>Squeezed SHAKE256 byte array.</returns>
        internal static byte[] Shake256(byte[] input, int outLen) => Shake(input, 136, outLen);

        /// <summary>Computes a SHAKE128 (rate 168) or SHAKE256 (rate 136) XOF output using pure-C# Keccak-f[1600].</summary>
        /// <param name="input">Input bytes.</param>
        /// <param name="rate">Sponge rate in bytes.</param>
        /// <param name="outLen">Requested output length in bytes.</param>
        /// <returns>Squeezed output bytes.</returns>
        private static byte[] Shake(byte[] input, int rate, int outLen)
        {
            ulong[] st = new ulong[25];
            int pos = 0;
            for (int i = 0; i < input.Length; i++)
            {
                st[pos >> 3] ^= (ulong)input[i] << ((pos & 7) << 3);
                pos++;
                if (pos == rate)
                {
                    KeccakF1600(st);
                    pos = 0;
                }
            }
            st[pos >> 3] ^= 0x1FUL << ((pos & 7) << 3);
            int last = rate - 1;
            st[last >> 3] ^= 0x80UL << ((last & 7) << 3);
            KeccakF1600(st);

            byte[] output = new byte[outLen];
            int outPos = 0;
            while (outPos < outLen)
            {
                int take = Math.Min(rate, outLen - outPos);
                for (int b = 0; b < take; b++)
                {
                    output[outPos + b] = (byte)((st[b >> 3] >> ((b & 7) << 3)) & 0xFFUL);
                }
                outPos += take;
                if (outPos < outLen)
                {
                    KeccakF1600(st);
                }
            }
            return output;
        }

        /// <summary>Executes the 24-round Keccak-f[1600] permutation in place.</summary>
        /// <param name="st">25-lane sponge state.</param>
        private static void KeccakF1600(ulong[] st)
        {
            ulong[] bc = new ulong[5];
            for (int r = 0; r < 24; r++)
            {
                for (int i = 0; i < 5; i++)
                {
                    bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
                }
                for (int i = 0; i < 5; i++)
                {
                    ulong t = bc[(i + 4) % 5] ^ Rotl64(bc[(i + 1) % 5], 1);
                    for (int j = 0; j < 25; j += 5)
                    {
                        st[j + i] ^= t;
                    }
                }

                ulong tLane = st[1];
                for (int i = 0; i < 24; i++)
                {
                    int j = KeccakPi[i];
                    ulong tmp = st[j];
                    st[j] = Rotl64(tLane, KeccakRot[i]);
                    tLane = tmp;
                }

                for (int j = 0; j < 25; j += 5)
                {
                    for (int i = 0; i < 5; i++)
                    {
                        bc[i] = st[j + i];
                    }
                    for (int i = 0; i < 5; i++)
                    {
                        st[j + i] = bc[i] ^ ((~bc[(i + 1) % 5]) & bc[(i + 2) % 5]);
                    }
                }
                st[0] ^= KeccakRc[r];
            }
        }

        /// <summary>Rotates a 64-bit word left by <paramref name="n"/> bits.</summary>
        /// <param name="v">Input 64-bit lane.</param>
        /// <param name="n">Bit shift count.</param>
        /// <returns>Rotated 64-bit value.</returns>
        private static ulong Rotl64(ulong v, int n) => (v << n) | (v >> (64 - n));

        /// <summary>Builds the 256 NTT twiddle factors ZETAS[i] = 1753^bitrev8(i) mod q.</summary>
        /// <returns>256-entry twiddle table.</returns>
        private static int[] BuildNttZetas()
        {
            int[] z = new int[256];
            for (int i = 0; i < 256; i++)
            {
                int rev = 0;
                for (int b = 0; b < 8; b++)
                {
                    rev = (rev << 1) | ((i >> b) & 1);
                }
                long res = 1;
                long baseVal = RootOfUnity;
                int exp = rev;
                while (exp > 0)
                {
                    if ((exp & 1) != 0)
                    {
                        res = (res * baseVal) % Q;
                    }
                    baseVal = (baseVal * baseVal) % Q;
                    exp >>= 1;
                }
                z[i] = (int)res;
            }
            return z;
        }
    }
}
