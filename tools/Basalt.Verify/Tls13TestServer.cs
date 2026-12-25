using System;
using System.Collections.Generic;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Basalt.Verify
{
    /// <summary>Self-contained RFC 8446 TLS 1.3 server with pure-C# X25519/Ed25519 and DER X.509v3 certificate generation for verifying Basalt NET.EXE over raw TCP streams.</summary>
    internal sealed class Tls13TestServer : IDisposable
    {
        /// <summary>Ed25519/Curve25519 prime p = 2^255 - 19.</summary>
        private static readonly BigInteger CurveP = (BigInteger.One << 255) - 19;

        /// <summary>Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493.</summary>
        private static readonly BigInteger CurveL = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493", System.Globalization.CultureInfo.InvariantCulture);

        /// <summary>Twisted Edwards curve parameter d = -121665 / 121666 mod p.</summary>
        private static readonly BigInteger CurveD = ModPos(-121665 * ModInv(121666, CurveP), CurveP);

        /// <summary>Ed25519 base point X coordinate.</summary>
        private static readonly BigInteger BaseBx = BigInteger.Parse("15112221349535400772501151409588531511454012693041857206046113283949847762202", System.Globalization.CultureInfo.InvariantCulture);

        /// <summary>Ed25519 base point Y coordinate (4/5 mod p).</summary>
        private static readonly BigInteger BaseBy = ModPos(4 * ModInv(5, CurveP), CurveP);

        /// <summary>Deterministic 12,288-byte JSON payload served at /v1/index.json and /v1/chunked.json.</summary>
        internal static readonly byte[] IndexJsonPayload = BuildIndexJsonPayload();

        /// <summary>Deterministic 64-bit FNV-1a digest of <see cref="IndexJsonPayload"/>.</summary>
        internal static readonly ulong IndexJsonFnv64 = ComputeFnv1a64(IndexJsonPayload);

        /// <summary>Deterministic 5,242,880-byte (5 MB) payload served at /v1/stream5m.bin to verify unlimited HTTPS streaming.</summary>
        internal static readonly byte[] Stream5MbPayload = BuildStream5MbPayload();

        /// <summary>Generated WebPKI P-256, P-384, and RSA-2048 3-tier X.509v3 test chains and concatenated DER Root CA bundle.</summary>
        private static readonly WebPkiFixtures WebPki = WebPkiFixtures.Create();

        /// <summary>Trusted Ed25519 Root CA 32-byte private seed derived from SHA-512("Basalt-Root-CA-Ed25519-v1").</summary>
        private static readonly byte[] TrustedRootSeed = SHA512.HashData(Encoding.ASCII.GetBytes("Basalt-Root-CA-Ed25519-v1"))[..32];

        /// <summary>Trusted Ed25519 Root CA 32-byte public key matching the verification runner test root constants.</summary>
        internal static readonly byte[] TrustedRootPub = Ed25519PublicFromSeed(TrustedRootSeed);

        /// <summary>Self-signed DER X.509v3 Root CA certificate for <see cref="TrustedRootSeed"/> used strictly by test harnesses.</summary>
        internal static readonly byte[] TrustedRootCertDer = BuildX509Ed25519RootCaCert(TrustedRootSeed, TrustedRootPub, "Basalt Root CA");

        /// <summary>Optional path override served for `/v1/ota-x64.bpkg` during live release upgrade checks.</summary>
        internal static string? OtaX64OverridePath { get; set; }

        /// <summary>Optional path override served for `/v1/ota-arm64.bpkg` during live release upgrade checks.</summary>
        internal static string? OtaArm64OverridePath { get; set; }

        /// <summary>Optional path override served for `/v1/ota-old-x64.bpkg` during live release downgrade checks.</summary>
        internal static string? OtaOldX64OverridePath { get; set; }

        /// <summary>Optional path override served for `/v1/ota-old-arm64.bpkg` during live release downgrade checks.</summary>
        internal static string? OtaOldArm64OverridePath { get; set; }

        /// <summary>Rogue untrusted Ed25519 CA 32-byte seed for port 8443 rejection verification.</summary>
        private static readonly byte[] RogueRootSeed = SHA512.HashData(Encoding.ASCII.GetBytes("Basalt-Rogue-CA-Ed25519-v1"))[..32];

        /// <summary>Leaf Ed25519 32-byte private seed used by valid and adversarial test ports.</summary>
        private static readonly byte[] LeafSeed = SHA512.HashData(Encoding.ASCII.GetBytes("Basalt-Leaf-Ed25519-v1"))[..32];

        /// <summary>Leaf Ed25519 32-byte public key embedded in generated leaf X.509v3 certificates.</summary>
        private static readonly byte[] LeafPub = Ed25519PublicFromSeed(LeafSeed);

        /// <summary>Valid DER X.509v3 leaf certificate signed by <see cref="TrustedRootSeed"/> with SANs *.basalt.os and pkg.basalt.os.</summary>
        private static readonly byte[] ValidLeafCertDer = BuildX509Ed25519Cert(TrustedRootSeed, LeafPub, ["*.basalt.os", "pkg.basalt.os"]);

        /// <summary>Untrusted DER X.509v3 leaf certificate signed by <see cref="RogueRootSeed"/> with SAN pkg.basalt.os.</summary>
        private static readonly byte[] UntrustedLeafCertDer = BuildX509Ed25519Cert(RogueRootSeed, LeafPub, ["pkg.basalt.os"]);

        /// <summary>Mismatched-SAN DER X.509v3 leaf certificate signed by <see cref="TrustedRootSeed"/> with SAN wrong.example.invalid.</summary>
        private static readonly byte[] WrongSanLeafCertDer = BuildX509Ed25519Cert(TrustedRootSeed, LeafPub, ["wrong.example.invalid"]);

        /// <summary>Expired DER X.509v3 leaf certificate (2020 to 2022) signed by <see cref="TrustedRootSeed"/> with SAN pkg.basalt.os for port 8447 expiry checks.</summary>
        private static readonly byte[] ExpiredLeafCertDer = BuildX509Ed25519Cert(TrustedRootSeed, LeafPub, ["pkg.basalt.os"], "200101000000Z", "220101000000Z");

        /// <summary>Forbidden TLD wildcard DER X.509v3 leaf certificate signed by <see cref="TrustedRootSeed"/> with SAN *.os for port 8451 rejection checks.</summary>
        private static readonly byte[] TldWildcardLeafCertDer = BuildX509Ed25519Cert(TrustedRootSeed, LeafPub, ["*.os"]);

        /// <summary>Server listening port determining certificate and fault-injection mode (443, 8443..8454).</summary>
        private readonly ushort _port;

        /// <summary>Callback invoked once a complete HTTPS response has been emitted on port 443.</summary>
        private readonly Action _onHttpsCompleted;

        /// <summary>Buffered incoming TCP stream bytes awaiting complete TLS records.</summary>
        private readonly MemoryStream _rxBuf = new MemoryStream();

        /// <summary>Read cursor inside <see cref="_rxBuf"/> indicating consumed bytes pending compaction.</summary>
        private int _rxReadOffset;

        /// <summary>Buffered plaintext HTTP request bytes received after TLS handshake completion.</summary>
        private readonly MemoryStream _httpReqBuf = new MemoryStream();

        /// <summary>Active TLS 1.3 handshake transcript buffer.</summary>
        private readonly MemoryStream _transcript = new MemoryStream();

        /// <summary>Releases internal memory stream buffers held by this TLS server instance.</summary>
        public void Dispose()
        {
            _rxBuf.Dispose();
            _httpReqBuf.Dispose();
            _transcript.Dispose();
        }

        /// <summary>Current session state (0=await CH, 1=await client Finished, 2=app data, 3=done).</summary>
        private int _state;

        /// <summary>Negotiated TLS 1.3 cipher suite (0x1303 or 0x1301).</summary>
        private ushort _cipherSuite;

        /// <summary>Client handshake traffic key.</summary>
        private byte[] _cHsKey = Array.Empty<byte>();

        /// <summary>Client handshake traffic IV.</summary>
        private byte[] _cHsIv = Array.Empty<byte>();

        /// <summary>Server handshake traffic key.</summary>
        private byte[] _sHsKey = Array.Empty<byte>();

        /// <summary>Server handshake traffic IV.</summary>
        private byte[] _sHsIv = Array.Empty<byte>();

        /// <summary>Client application traffic key.</summary>
        private byte[] _cAppKey = Array.Empty<byte>();

        /// <summary>Client application traffic IV.</summary>
        private byte[] _cAppIv = Array.Empty<byte>();

        /// <summary>Server application traffic key.</summary>
        private byte[] _sAppKey = Array.Empty<byte>();

        /// <summary>Server application traffic IV.</summary>
        private byte[] _sAppIv = Array.Empty<byte>();

        /// <summary>Expected 32-byte client Finished verify_data.</summary>
        private byte[] _expectedClientFin = Array.Empty<byte>();

        /// <summary>Client read sequence number.</summary>
        private ulong _readSeq;

        /// <summary>Server write sequence number.</summary>
        private ulong _writeSeq;

        /// <summary>Initializes one per-connection TLS 1.3 server session bound to <paramref name="port"/>.</summary>
        /// <param name="port">Target TCP port selecting valid or adversarial behavior.</param>
        /// <param name="onHttpsCompleted">Callback invoked when a valid HTTPS response completes.</param>
        internal Tls13TestServer(ushort port, Action onHttpsCompleted)
        {
            _port = port;
            _onHttpsCompleted = onHttpsCompleted;
        }

        /// <summary>Feeds incoming TCP payload bytes from the guest and returns outbound TLS wire bytes plus whether to close TCP with FIN.</summary>
        /// <param name="incoming">Newly received in-order TCP bytes.</param>
        /// <param name="sendFin">Receives true when the server wants to close the TCP stream after sending the returned bytes.</param>
        /// <returns>Concatenated outbound TLS record bytes to transmit to the guest.</returns>
        internal byte[] OnTcpData(ReadOnlySpan<byte> incoming, out bool sendFin)
        {
            sendFin = false;
            if (_state == 3)
            {
                return Array.Empty<byte>();
            }
            _rxBuf.Seek(0, SeekOrigin.End);
            _rxBuf.Write(incoming);

            using var outStream = new MemoryStream();
            if (!_rxBuf.TryGetBuffer(out ArraySegment<byte> rxSeg) || rxSeg.Array == null)
            {
                return Array.Empty<byte>();
            }
            byte[] bufArr = rxSeg.Array;
            int totalLen = rxSeg.Count;
            int off = _rxReadOffset;

            while (off + 5 <= totalLen)
            {
                byte recType = bufArr[rxSeg.Offset + off];
                int recLen = (bufArr[rxSeg.Offset + off + 3] << 8) | bufArr[rxSeg.Offset + off + 4];
                if (off + 5 + recLen > totalLen)
                {
                    break;
                }
                byte[] recHdr = bufArr[(rxSeg.Offset + off)..(rxSeg.Offset + off + 5)];
                byte[] recBody = bufArr[(rxSeg.Offset + off + 5)..(rxSeg.Offset + off + 5 + recLen)];
                off += 5 + recLen;

                if (recType == 20)
                {
                    continue;
                }

                if (_state == 0)
                {
                    if (recType != 22 || !HandleClientHello(recBody, outStream))
                    {
                        _state = 3;
                        sendFin = true;
                        break;
                    }
                    _state = 1;
                }
                else if (_state == 1)
                {
                    if (!DecryptRecord(_cHsKey, _cHsIv, ref _readSeq, recHdr, recBody, out byte innerType, out byte[] plain) ||
                        innerType != 22 || plain.Length < 36 || plain[0] != 20)
                    {
                        _state = 3;
                        sendFin = true;
                        break;
                    }
                    if (!CryptographicOperations.FixedTimeEquals(plain.AsSpan(4, 32), _expectedClientFin))
                    {
                        _state = 3;
                        sendFin = true;
                        break;
                    }
                    _readSeq = 0;
                    _writeSeq = 0;
                    _state = 2;

                    byte[] ticket = [4, 0, 0, 13, 0, 0, 0, 60, 0, 0, 0, 1, 0, 0, 2, 0xBA, 0x5A];
                    WriteEncryptedRecord(outStream, _sAppKey, _sAppIv, ref _writeSeq, 22, ticket, tamperCiphertext: false);
                }
                else if (_state == 2)
                {
                    if (!DecryptRecord(_cAppKey, _cAppIv, ref _readSeq, recHdr, recBody, out byte innerType, out byte[] plain))
                    {
                        _state = 3;
                        sendFin = true;
                        break;
                    }
                    if (innerType == 21)
                    {
                        _state = 3;
                        sendFin = true;
                        break;
                    }
                    if (innerType == 23)
                    {
                        _httpReqBuf.Write(plain, 0, plain.Length);
                        string reqText = Encoding.ASCII.GetString(_httpReqBuf.ToArray());
                        if (reqText.Contains("\r\n\r\n", StringComparison.Ordinal))
                        {
                            EmitHttpResponse(reqText, outStream);
                            _state = 3;
                            sendFin = true;
                            if (_port == 443)
                            {
                                _onHttpsCompleted();
                            }
                            break;
                        }
                    }
                }
            }

            if (off >= totalLen)
            {
                _rxBuf.SetLength(0);
                _rxReadOffset = 0;
            }
            else if (off >= Math.Max(4096, _rxBuf.Capacity / 2))
            {
                int remaining = totalLen - off;
                Buffer.BlockCopy(bufArr, rxSeg.Offset + off, bufArr, rxSeg.Offset, remaining);
                _rxBuf.SetLength(remaining);
                _rxReadOffset = 0;
            }
            else
            {
                _rxReadOffset = off;
            }
            return outStream.ToArray();
        }

        /// <summary>Processes TLS 1.3 ClientHello and emits ServerHello, EncryptedExtensions, Certificate, CertificateVerify, and Finished.</summary>
        /// <param name="chMsg">ClientHello handshake message bytes.</param>
        /// <param name="outStream">Destination stream for outbound TLS records.</param>
        /// <returns>True when ClientHello was valid and the server flight was written.</returns>
        private bool HandleClientHello(byte[] chMsg, MemoryStream outStream)
        {
            if (chMsg.Length < 44 || chMsg[0] != 1)
            {
                return false;
            }
            int bodyLen = (chMsg[1] << 16) | (chMsg[2] << 8) | chMsg[3];
            if (4 + bodyLen > chMsg.Length)
            {
                return false;
            }
            byte[] chExact = chMsg[..(4 + bodyLen)];

            int pos = 4 + 2 + 32;
            if (pos >= chExact.Length)
            {
                return false;
            }
            int sidLen = chExact[pos++];
            if (pos + sidLen > chExact.Length)
            {
                return false;
            }
            byte[] sessionId = chExact[pos..(pos + sidLen)];
            pos += sidLen;

            if (pos + 2 > chExact.Length)
            {
                return false;
            }
            int csLen = (chExact[pos] << 8) | chExact[pos + 1];
            pos += 2;
            if (pos + csLen > chExact.Length)
            {
                return false;
            }
            ushort selectedCipher = 0;
            for (int i = 0; i + 1 < csLen; i += 2)
            {
                ushort cs = (ushort)((chExact[pos + i] << 8) | chExact[pos + i + 1]);
                if (cs == 0x1303 || cs == 0x1301)
                {
                    selectedCipher = cs;
                    break;
                }
            }
            pos += csLen;
            if (selectedCipher == 0)
            {
                return false;
            }
            _cipherSuite = selectedCipher;

            if (pos >= chExact.Length)
            {
                return false;
            }
            int compLen = chExact[pos++];
            if (pos + compLen > chExact.Length || pos + 2 > chExact.Length)
            {
                return false;
            }
            pos += compLen;
            int extTotal = (chExact[pos] << 8) | chExact[pos + 1];
            pos += 2;
            if (extTotal > chExact.Length - pos)
            {
                return false;
            }
            int extEnd = pos + extTotal;
            byte[]? clientX25519Pub = null;
            while (pos + 4 <= extEnd)
            {
                ushort eType = (ushort)((chExact[pos] << 8) | chExact[pos + 1]);
                int eLen = (chExact[pos + 2] << 8) | chExact[pos + 3];
                pos += 4;
                if (eLen > extEnd - pos)
                {
                    return false;
                }
                if (eType == 0x0033 && eLen >= 38)
                {
                    int ksPos = pos + 2;
                    int ksEnd = pos + eLen;
                    while (ksPos + 4 <= ksEnd)
                    {
                        ushort grp = (ushort)((chExact[ksPos] << 8) | chExact[ksPos + 1]);
                        int kLen = (chExact[ksPos + 2] << 8) | chExact[ksPos + 3];
                        ksPos += 4;
                        if (kLen > ksEnd - ksPos)
                        {
                            return false;
                        }
                        if (grp == 0x001D && kLen == 32)
                        {
                            clientX25519Pub = chExact[ksPos..(ksPos + 32)];
                            break;
                        }
                        ksPos += kLen;
                    }
                }
                pos += eLen;
            }
            if (clientX25519Pub == null)
            {
                return false;
            }

            byte[] serverX25519Priv = RandomNumberGenerator.GetBytes(32);
            byte[] serverX25519Pub = X25519Base(serverX25519Priv);
            byte[] sharedSecret = X25519(serverX25519Priv, clientX25519Pub);
            byte[] serverRandom = RandomNumberGenerator.GetBytes(32);
            if (_port == 8452)
            {
                Encoding.ASCII.GetBytes("DOWNGRD").CopyTo(serverRandom, 24);
                serverRandom[31] = 1;
            }
            if (_port == 8453)
            {
                for (int ccs = 0; ccs < 12; ccs++)
                {
                    WritePlainRecord(outStream, 20, [1]);
                }
            }

            byte[] shMsg = BuildServerHello(serverRandom, sessionId, _cipherSuite, serverX25519Pub);
            WritePlainRecord(outStream, 22, shMsg);

            _transcript.Write(chExact);
            _transcript.Write(shMsg);
            byte[] thSh = SHA256.HashData(_transcript.ToArray());

            byte[] zero32 = new byte[32];
            byte[] emptyHash = SHA256.HashData(Array.Empty<byte>());
            byte[] earlySecret = HKDF.Extract(HashAlgorithmName.SHA256, zero32, zero32);
            byte[] derived1 = HkdfExpandLabel(earlySecret, "derived", emptyHash, 32);
            byte[] hsSecret = HKDF.Extract(HashAlgorithmName.SHA256, sharedSecret, derived1);
            byte[] cHsTraffic = HkdfExpandLabel(hsSecret, "c hs traffic", thSh, 32);
            byte[] sHsTraffic = HkdfExpandLabel(hsSecret, "s hs traffic", thSh, 32);
            byte[] derived2 = HkdfExpandLabel(hsSecret, "derived", emptyHash, 32);
            byte[] masterSecret = HKDF.Extract(HashAlgorithmName.SHA256, zero32, derived2);

            int keyLen = _cipherSuite == 0x1301 ? 16 : 32;
            _sHsKey = HkdfExpandLabel(sHsTraffic, "key", Array.Empty<byte>(), keyLen);
            _sHsIv = HkdfExpandLabel(sHsTraffic, "iv", Array.Empty<byte>(), 12);
            _cHsKey = HkdfExpandLabel(cHsTraffic, "key", Array.Empty<byte>(), keyLen);
            _cHsIv = HkdfExpandLabel(cHsTraffic, "iv", Array.Empty<byte>(), 12);
            _writeSeq = 0;
            _readSeq = 0;

            byte[] eeMsg = [8, 0, 0, 2, 0, 0];
            byte[] certMsg = _port switch
            {
                8443 => BuildCertificateMsg(UntrustedLeafCertDer),
                8444 => BuildCertificateMsg(WrongSanLeafCertDer),
                8447 => BuildCertificateMsg(ExpiredLeafCertDer),
                8448 => BuildCertificateMsg(WebPki.P256LeafDer, WebPki.P256IntDer),
                8449 => BuildCertificateMsg(WebPki.P384LeafDer, WebPki.P384IntDer),
                8450 => BuildCertificateMsg(WebPki.RsaLeafDer, WebPki.RsaIntDer),
                8451 => BuildCertificateMsg(TldWildcardLeafCertDer),
                _ => BuildCertificateMsg(ValidLeafCertDer)
            };

            _transcript.Write(eeMsg);
            _transcript.Write(certMsg);
            byte[] thCert = SHA256.HashData(_transcript.ToArray());

            byte[] cvInput = new byte[64 + 34 + 32];
            Array.Fill(cvInput, (byte)0x20, 0, 64);
            Encoding.ASCII.GetBytes("TLS 1.3, server CertificateVerify").CopyTo(cvInput, 64);
            cvInput[97] = 0;
            thCert.CopyTo(cvInput, 98);
            ushort cvScheme;
            byte[] cvSig;
            if (_port == 8448)
            {
                cvScheme = 0x0403;
                cvSig = WebPki.P256LeafKey.SignData(cvInput, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            }
            else if (_port == 8449)
            {
                cvScheme = 0x0503;
                cvSig = WebPki.P384LeafKey.SignData(cvInput, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence);
            }
            else if (_port == 8450)
            {
                cvScheme = 0x0804;
                cvSig = WebPki.RsaLeafKey.SignData(cvInput, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            }
            else
            {
                cvScheme = 0x0807;
                cvSig = Ed25519Sign(LeafSeed, cvInput);
                if (_port == 8445)
                {
                    cvSig[15] ^= 0x01;
                }
            }
            int cvBodyLen = 4 + cvSig.Length;
            byte[] cvMsg = new byte[4 + cvBodyLen];
            cvMsg[0] = 15;
            cvMsg[1] = (byte)((cvBodyLen >> 16) & 0xFF);
            cvMsg[2] = (byte)((cvBodyLen >> 8) & 0xFF);
            cvMsg[3] = (byte)(cvBodyLen & 0xFF);
            cvMsg[4] = (byte)(cvScheme >> 8);
            cvMsg[5] = (byte)(cvScheme & 0xFF);
            cvMsg[6] = (byte)(cvSig.Length >> 8);
            cvMsg[7] = (byte)(cvSig.Length & 0xFF);
            cvSig.CopyTo(cvMsg, 8);

            _transcript.Write(cvMsg);
            byte[] thCv = SHA256.HashData(_transcript.ToArray());
            byte[] sFinKey = HkdfExpandLabel(sHsTraffic, "finished", Array.Empty<byte>(), 32);
            byte[] sFinMac = HMACSHA256.HashData(sFinKey, thCv);
            byte[] sFinMsg = new byte[36];
            sFinMsg[0] = 20;
            sFinMsg[3] = 32;
            sFinMac.CopyTo(sFinMsg, 4);

            _transcript.Write(sFinMsg);
            byte[] thSfin = SHA256.HashData(_transcript.ToArray());
            byte[] cFinKey = HkdfExpandLabel(cHsTraffic, "finished", Array.Empty<byte>(), 32);
            _expectedClientFin = HMACSHA256.HashData(cFinKey, thSfin);

            byte[] cAppTraffic = HkdfExpandLabel(masterSecret, "c ap traffic", thSfin, 32);
            byte[] sAppTraffic = HkdfExpandLabel(masterSecret, "s ap traffic", thSfin, 32);
            _sAppKey = HkdfExpandLabel(sAppTraffic, "key", Array.Empty<byte>(), keyLen);
            _sAppIv = HkdfExpandLabel(sAppTraffic, "iv", Array.Empty<byte>(), 12);
            _cAppKey = HkdfExpandLabel(cAppTraffic, "key", Array.Empty<byte>(), keyLen);
            _cAppIv = HkdfExpandLabel(cAppTraffic, "iv", Array.Empty<byte>(), 12);

            int dupEeLen = _port == 8454 ? eeMsg.Length : 0;
            byte[] flight = new byte[eeMsg.Length + dupEeLen + certMsg.Length + cvMsg.Length + sFinMsg.Length];
            int fOff = 0;
            eeMsg.CopyTo(flight, fOff);
            fOff += eeMsg.Length;
            if (_port == 8454)
            {
                eeMsg.CopyTo(flight, fOff);
                fOff += eeMsg.Length;
            }
            certMsg.CopyTo(flight, fOff);
            fOff += certMsg.Length;
            cvMsg.CopyTo(flight, fOff);
            fOff += cvMsg.Length;
            sFinMsg.CopyTo(flight, fOff);

            WriteEncryptedRecord(outStream, _sHsKey, _sHsIv, ref _writeSeq, 22, flight, tamperCiphertext: false);
            return true;
        }

        /// <summary>Builds and encrypts the HTTP/1.1 200 OK response (Content-Length or chunked) for the parsed GET path.</summary>
        /// <param name="reqText">ASCII HTTP request text.</param>
        /// <param name="outStream">Destination stream for encrypted TLS application-data records.</param>
        private void EmitHttpResponse(string reqText, MemoryStream outStream)
        {
            byte[] fullResp;
            string reqPath = ParseHttpRequestPath(reqText);
            if (reqPath.StartsWith("/pkgs/", StringComparison.Ordinal) &&
                reqPath.EndsWith(".bpkg", StringComparison.Ordinal))
            {
                string leaf = reqPath.Substring("/pkgs/".Length);
                if (IsSafeBundleLeafName(leaf))
                {
                    string bundlePath = Path.Combine(Directory.GetCurrentDirectory(), "artifacts", "pkgs", "bundles", leaf);
                    if (File.Exists(bundlePath))
                    {
                        byte[] body = File.ReadAllBytes(bundlePath);
                        byte[] hdr = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                        fullResp = new byte[hdr.Length + body.Length];
                        hdr.CopyTo(fullResp, 0);
                        body.CopyTo(fullResp, hdr.Length);
                    }
                    else
                    {
                        fullResp = Encoding.ASCII.GetBytes("HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found");
                    }
                }
                else
                {
                    fullResp = Encoding.ASCII.GetBytes("HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Request");
                }
            }
            else if (reqPath == "/v1/catalog.bpkg" || reqPath == "/v1/catalog-rollback.bpkg" ||
                reqPath == "/v1/ota-x64.bpkg" || reqPath == "/v1/ota-arm64.bpkg" || reqPath == "/v1/ota-tampered.bpkg" ||
                reqPath == "/v1/ota-old-x64.bpkg" || reqPath == "/v1/ota-old-arm64.bpkg")
            {
                string leafName = reqPath switch
                {
                    "/v1/catalog.bpkg" => "catalog.bpkg",
                    "/v1/catalog-rollback.bpkg" => "catalog-rollback.bpkg",
                    "/v1/ota-arm64.bpkg" => "basalt-base-ota-arm64.bpkg",
                    "/v1/ota-old-x64.bpkg" => "basalt-base-ota-old-x64.bpkg",
                    "/v1/ota-old-arm64.bpkg" => "basalt-base-ota-old-arm64.bpkg",
                    _ => "basalt-base-ota-x64.bpkg"
                };
                string? overridePath = reqPath switch
                {
                    "/v1/ota-x64.bpkg" => OtaX64OverridePath,
                    "/v1/ota-arm64.bpkg" => OtaArm64OverridePath,
                    "/v1/ota-old-x64.bpkg" => OtaOldX64OverridePath,
                    "/v1/ota-old-arm64.bpkg" => OtaOldArm64OverridePath,
                    _ => null
                };
                string bundlePath = !string.IsNullOrEmpty(overridePath)
                    ? overridePath
                    : Path.Combine(Directory.GetCurrentDirectory(), "artifacts", "pkgs", "bundles", leafName);
                if (File.Exists(bundlePath))
                {
                    byte[] body = File.ReadAllBytes(bundlePath);
                    if (reqPath == "/v1/ota-tampered.bpkg" && body.Length > 4096)
                    {
                        body[body.Length - 2048] ^= 0xFF;
                    }
                    byte[] hdr = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                    fullResp = new byte[hdr.Length + body.Length];
                    hdr.CopyTo(fullResp, 0);
                    body.CopyTo(fullResp, hdr.Length);
                }
                else
                {
                    fullResp = Encoding.ASCII.GetBytes("HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found");
                }
            }
            else if (reqPath == "/v1/ca-bundle.der")
            {
                byte[] hdr = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-cert\r\nContent-Length: {WebPki.CaBundleDer.Length}\r\nConnection: close\r\n\r\n");
                fullResp = new byte[hdr.Length + WebPki.CaBundleDer.Length];
                hdr.CopyTo(fullResp, 0);
                WebPki.CaBundleDer.CopyTo(fullResp, hdr.Length);
            }
            else if (reqPath == "/v1/redir-ok")
            {
                string longSig = new string('a', 1100);
                string padHeader = new string('p', 5800);
                fullResp = Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 302 Found\r\nX-Basalt-Pad: {padHeader}\r\nLocation: https://api.basalt.os:443/v1/redir-hop2?sig={longSig}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
            else if (reqPath.StartsWith("/v1/redir-hop2", StringComparison.Ordinal))
            {
                fullResp = Encoding.ASCII.GetBytes("HTTP/1.1 301 Moved Permanently\r\nLocation: /v1/index.json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
            else if (reqPath == "/v1/redir-downgrade")
            {
                fullResp = Encoding.ASCII.GetBytes("HTTP/1.1 302 Found\r\nLocation: http://pkg.basalt.os/v1/index.json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
            else if (reqPath == "/v1/redir-loop")
            {
                fullResp = Encoding.ASCII.GetBytes("HTTP/1.1 307 Temporary Redirect\r\nLocation: /v1/redir-loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
            else if (reqPath == "/v1/redir-proto-rel")
            {
                fullResp = Encoding.ASCII.GetBytes("HTTP/1.1 302 Found\r\nLocation: //evil.basalt.os/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
            else if (reqPath == "/v1/redir-crlf")
            {
                fullResp = Encoding.ASCII.GetBytes("HTTP/1.1 302 Found\r\nLocation: /v1/ok\tbad\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
            else if (reqPath == "/v1/chunk-overflow")
            {
                fullResp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n100000000\r\nhello\r\n0\r\n\r\n");
            }
            else if (reqPath == "/v1/smuggle-te-cl")
            {
                fullResp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
            }
            else if (reqPath == "/v1/stream5m.bin")
            {
                byte[] hdr = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {Stream5MbPayload.Length}\r\nConnection: close\r\n\r\n");
                fullResp = new byte[hdr.Length + Stream5MbPayload.Length];
                hdr.CopyTo(fullResp, 0);
                Stream5MbPayload.CopyTo(fullResp, hdr.Length);
            }
            else if (reqPath == "/v1/chunked.json")
            {
                using var ms = new MemoryStream();
                byte[] hdr = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
                ms.Write(hdr);
                int chunkSize = 3072;
                for (int pos = 0; pos < IndexJsonPayload.Length; pos += chunkSize)
                {
                    int len = Math.Min(chunkSize, IndexJsonPayload.Length - pos);
                    ms.Write(Encoding.ASCII.GetBytes($"{len:x}\r\n"));
                    ms.Write(IndexJsonPayload, pos, len);
                    ms.Write("\r\n"u8);
                }
                ms.Write("0\r\n\r\n"u8);
                fullResp = ms.ToArray();
            }
            else
            {
                byte[] hdr = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {IndexJsonPayload.Length}\r\nConnection: close\r\n\r\n");
                fullResp = new byte[hdr.Length + IndexJsonPayload.Length];
                hdr.CopyTo(fullResp, 0);
                IndexJsonPayload.CopyTo(fullResp, hdr.Length);
            }

            bool tamperFirst = _port == 8446;
            int recChunk = fullResp.Length > 65536 ? 16000 : 4096;
            int off = 0;
            while (off < fullResp.Length)
            {
                int slice = Math.Min(recChunk, fullResp.Length - off);
                WriteEncryptedRecord(outStream, _sAppKey, _sAppIv, ref _writeSeq, 23, fullResp[off..(off + slice)], tamperFirst);
                tamperFirst = false;
                off += slice;
            }
            WriteEncryptedRecord(outStream, _sAppKey, _sAppIv, ref _writeSeq, 21, [1, 0], tamperCiphertext: false);
        }

        /// <summary>Extracts the HTTP request path from an ASCII HTTP/1.1 GET request line.</summary>
        /// <param name="reqText">Raw ASCII HTTP request text.</param>
        /// <returns>Request target path, or empty string when malformed.</returns>
        private static string ParseHttpRequestPath(string reqText)
        {
            if (!reqText.StartsWith("GET ", StringComparison.Ordinal))
            {
                return string.Empty;
            }
            int sp = reqText.IndexOf(' ', 4);
            return sp > 4 ? reqText.Substring(4, sp - 4) : string.Empty;
        }

        /// <summary>Validates that a requested `.bpkg` filename contains only safe lowercase ASCII characters with no directory separators.</summary>
        /// <param name="leaf">Candidate `.bpkg` filename.</param>
        /// <returns>True when safe to resolve under `artifacts/pkgs/bundles/`.</returns>
        private static bool IsSafeBundleLeafName(string leaf)
        {
            if (leaf.Length < 6 || leaf.Length > 64 || leaf.Contains("..", StringComparison.Ordinal))
            {
                return false;
            }
            foreach (char c in leaf)
            {
                bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-';
                if (!ok)
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Builds a TLS 1.3 ServerHello handshake message with supported_versions (0x0304) and X25519 key_share.</summary>
        /// <param name="serverRandom">32-byte server random.</param>
        /// <param name="sessionId">Echoed legacy session ID.</param>
        /// <param name="cipherSuite">Selected cipher suite (0x1303 or 0x1301).</param>
        /// <param name="serverPub">32-byte X25519 server public key share.</param>
        /// <returns>Complete ServerHello handshake message including 4-byte header.</returns>
        private static byte[] BuildServerHello(byte[] serverRandom, byte[] sessionId, ushort cipherSuite, byte[] serverPub)
        {
            using var ms = new MemoryStream();
            ms.Write([2, 0, 0, 0]);
            ms.Write([0x03, 0x03]);
            ms.Write(serverRandom);
            ms.WriteByte((byte)sessionId.Length);
            ms.Write(sessionId);
            ms.WriteByte((byte)(cipherSuite >> 8));
            ms.WriteByte((byte)(cipherSuite & 0xFF));
            ms.WriteByte(0);

            int extLen = 6 + 40;
            ms.WriteByte((byte)(extLen >> 8));
            ms.WriteByte((byte)(extLen & 0xFF));
            ms.Write([0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]);
            ms.Write([0x00, 0x33, 0x00, 0x24, 0x00, 0x1D, 0x00, 0x20]);
            ms.Write(serverPub);

            byte[] arr = ms.ToArray();
            int body = arr.Length - 4;
            arr[1] = (byte)((body >> 16) & 0xFF);
            arr[2] = (byte)((body >> 8) & 0xFF);
            arr[3] = (byte)(body & 0xFF);
            return arr;
        }

        /// <summary>Wraps one or more DER X.509v3 certificates (leaf followed by optional intermediates) into a TLS 1.3 Certificate handshake message.</summary>
        /// <param name="certsDer">Ordered DER-encoded X.509v3 certificate chain.</param>
        /// <returns>Complete Certificate handshake message including 4-byte header.</returns>
        private static byte[] BuildCertificateMsg(params byte[][] certsDer)
        {
            int entriesLen = 0;
            foreach (byte[] cert in certsDer)
            {
                entriesLen += 3 + cert.Length + 2;
            }
            int bodyLen = 1 + 3 + entriesLen;
            byte[] msg = new byte[4 + bodyLen];
            msg[0] = 11;
            msg[1] = (byte)((bodyLen >> 16) & 0xFF);
            msg[2] = (byte)((bodyLen >> 8) & 0xFF);
            msg[3] = (byte)(bodyLen & 0xFF);
            msg[4] = 0;
            msg[5] = (byte)((entriesLen >> 16) & 0xFF);
            msg[6] = (byte)((entriesLen >> 8) & 0xFF);
            msg[7] = (byte)(entriesLen & 0xFF);
            int pos = 8;
            foreach (byte[] cert in certsDer)
            {
                msg[pos++] = (byte)((cert.Length >> 16) & 0xFF);
                msg[pos++] = (byte)((cert.Length >> 8) & 0xFF);
                msg[pos++] = (byte)(cert.Length & 0xFF);
                cert.CopyTo(msg, pos);
                pos += cert.Length;
                msg[pos++] = 0;
                msg[pos++] = 0;
            }
            return msg;
        }

        /// <summary>Generates the deterministic 5,242,880-byte streaming HTTPS verification payload.</summary>
        /// <returns>5 MB byte array.</returns>
        private static byte[] BuildStream5MbPayload()
        {
            byte[] buf = new byte[5242880];
            for (int i = 0; i < buf.Length; i++)
            {
                buf[i] = (byte)((i * 131 + 17) & 0xFF);
            }
            return buf;
        }

        /// <summary>Holds generated WebPKI P-256, P-384, and RSA-2048 3-tier X.509v3 certificate chains for live TLS 1.3 verification.</summary>
        private sealed class WebPkiFixtures
        {
            /// <summary>Initializes an empty WebPKI test fixture container.</summary>
            internal WebPkiFixtures()
            {
            }

            /// <summary>DER-encoded P-256 intermediate CA certificate.</summary>
            internal byte[] P256IntDer { get; init; } = Array.Empty<byte>();

            /// <summary>DER-encoded P-256 leaf server certificate.</summary>
            internal byte[] P256LeafDer { get; init; } = Array.Empty<byte>();

            /// <summary>P-256 leaf private key for TLS 1.3 CertificateVerify.</summary>
            internal ECDsa P256LeafKey { get; init; } = null!;

            /// <summary>DER-encoded P-384 intermediate CA certificate.</summary>
            internal byte[] P384IntDer { get; init; } = Array.Empty<byte>();

            /// <summary>DER-encoded P-384 leaf server certificate.</summary>
            internal byte[] P384LeafDer { get; init; } = Array.Empty<byte>();

            /// <summary>P-384 leaf private key for TLS 1.3 CertificateVerify.</summary>
            internal ECDsa P384LeafKey { get; init; } = null!;

            /// <summary>DER-encoded RSA-2048 intermediate CA certificate.</summary>
            internal byte[] RsaIntDer { get; init; } = Array.Empty<byte>();

            /// <summary>DER-encoded RSA-2048 leaf server certificate.</summary>
            internal byte[] RsaLeafDer { get; init; } = Array.Empty<byte>();

            /// <summary>RSA-2048 leaf private key for TLS 1.3 CertificateVerify.</summary>
            internal RSA RsaLeafKey { get; init; } = null!;

            /// <summary>Concatenated DER bytes of all three WebPKI Root CA certificates.</summary>
            internal byte[] CaBundleDer { get; init; } = Array.Empty<byte>();

            /// <summary>Generates fresh 3-tier Root -> Intermediate -> Leaf X.509v3 chains for ECDSA P-256, ECDSA P-384, and RSA-2048.</summary>
            /// <returns>Initialized <see cref="WebPkiFixtures"/> bundle.</returns>
            internal static WebPkiFixtures Create()
            {
                DateTimeOffset notBefore = new DateTimeOffset(2024, 1, 1, 0, 0, 0, TimeSpan.Zero);
                DateTimeOffset notAfter = new DateTimeOffset(2035, 1, 1, 0, 0, 0, TimeSpan.Zero);

                using ECDsa p256RootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                using ECDsa p256IntKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                ECDsa p256LeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                using X509Certificate2 p256Root = CreateCaCert("CN=Basalt WebPKI P256 Root", p256RootKey, HashAlgorithmName.SHA256, null, notBefore, notAfter, 0x101);
                using X509Certificate2 p256Int = CreateCaCert("CN=Basalt WebPKI P256 Intermediate", p256IntKey, HashAlgorithmName.SHA256, p256Root, notBefore, notAfter, 0x102);
                using X509Certificate2 p256Leaf = CreateLeafCert("CN=pkg.basalt.os", p256LeafKey, HashAlgorithmName.SHA256, p256Int, notBefore, notAfter, 0x103);

                using ECDsa p384RootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                using ECDsa p384IntKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                ECDsa p384LeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                using X509Certificate2 p384Root = CreateCaCert("CN=Basalt WebPKI P384 Root", p384RootKey, HashAlgorithmName.SHA384, null, notBefore, notAfter, 0x201);
                using X509Certificate2 p384Int = CreateCaCert("CN=Basalt WebPKI P384 Intermediate", p384IntKey, HashAlgorithmName.SHA384, p384Root, notBefore, notAfter, 0x202);
                using X509Certificate2 p384Leaf = CreateLeafCert("CN=pkg.basalt.os", p384LeafKey, HashAlgorithmName.SHA384, p384Int, notBefore, notAfter, 0x203);

                using RSA rsaRootKey = RSA.Create(2048);
                using RSA rsaIntKey = RSA.Create(2048);
                RSA rsaLeafKey = RSA.Create(2048);
                using X509Certificate2 rsaRoot = CreateRsaCaCert("CN=Basalt WebPKI RSA Root", rsaRootKey, null, notBefore, notAfter, 0x301);
                using X509Certificate2 rsaInt = CreateRsaCaCert("CN=Basalt WebPKI RSA Intermediate", rsaIntKey, rsaRoot, notBefore, notAfter, 0x302);
                using X509Certificate2 rsaLeaf = CreateRsaLeafCert("CN=pkg.basalt.os", rsaLeafKey, rsaInt, notBefore, notAfter, 0x303);

                byte[] rootA = p256Root.RawData;
                byte[] rootB = p384Root.RawData;
                byte[] rootC = rsaRoot.RawData;
                byte[] bundle = new byte[rootA.Length + rootB.Length + rootC.Length];
                rootA.CopyTo(bundle, 0);
                rootB.CopyTo(bundle, rootA.Length);
                rootC.CopyTo(bundle, rootA.Length + rootB.Length);

                return new WebPkiFixtures
                {
                    P256IntDer = p256Int.RawData,
                    P256LeafDer = p256Leaf.RawData,
                    P256LeafKey = p256LeafKey,
                    P384IntDer = p384Int.RawData,
                    P384LeafDer = p384Leaf.RawData,
                    P384LeafKey = p384LeafKey,
                    RsaIntDer = rsaInt.RawData,
                    RsaLeafDer = rsaLeaf.RawData,
                    RsaLeafKey = rsaLeafKey,
                    CaBundleDer = bundle
                };
            }

            /// <summary>Creates a self-signed or issuer-signed ECDSA CA X.509v3 certificate with BasicConstraints cA=true.</summary>
            /// <param name="subject">Distinguished Name string.</param>
            /// <param name="key">Subject ECDSA key.</param>
            /// <param name="hashAlg">Hash algorithm.</param>
            /// <param name="issuer">Optional issuing CA certificate, or null for self-signed root.</param>
            /// <param name="notBefore">Validity start UTC.</param>
            /// <param name="notAfter">Validity end UTC.</param>
            /// <param name="serial">Positive serial number.</param>
            /// <returns>Issued CA certificate.</returns>
            private static X509Certificate2 CreateCaCert(
                string subject,
                ECDsa key,
                HashAlgorithmName hashAlg,
                X509Certificate2? issuer,
                DateTimeOffset notBefore,
                DateTimeOffset notAfter,
                int serial)
            {
                var req = new CertificateRequest(subject, key, hashAlg);
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                byte[] ser = [(byte)(serial >> 8), (byte)(serial & 0xFF)];
                if (issuer == null)
                {
                    return req.CreateSelfSigned(notBefore, notAfter);
                }
                using X509Certificate2 cert = req.Create(issuer, notBefore, notAfter, ser);
                return cert.CopyWithPrivateKey(key);
            }

            /// <summary>Creates an issuer-signed ECDSA leaf X.509v3 certificate with DNS SANs for `*.basalt.os` and `pkg.basalt.os`.</summary>
            /// <param name="subject">Subject Distinguished Name.</param>
            /// <param name="key">Leaf ECDSA key.</param>
            /// <param name="hashAlg">Hash algorithm.</param>
            /// <param name="issuer">Issuing intermediate CA certificate with private key.</param>
            /// <param name="notBefore">Validity start UTC.</param>
            /// <param name="notAfter">Validity end UTC.</param>
            /// <param name="serial">Positive serial number.</param>
            /// <returns>Issued leaf certificate.</returns>
            private static X509Certificate2 CreateLeafCert(
                string subject,
                ECDsa key,
                HashAlgorithmName hashAlg,
                X509Certificate2 issuer,
                DateTimeOffset notBefore,
                DateTimeOffset notAfter,
                int serial)
            {
                var req = new CertificateRequest(subject, key, hashAlg);
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                var san = new SubjectAlternativeNameBuilder();
                san.AddDnsName("*.basalt.os");
                san.AddDnsName("pkg.basalt.os");
                req.CertificateExtensions.Add(san.Build());
                byte[] ser = [(byte)(serial >> 8), (byte)(serial & 0xFF)];
                return req.Create(issuer, notBefore, notAfter, ser);
            }

            /// <summary>Creates a self-signed or issuer-signed RSA-2048 CA X.509v3 certificate using SHA-256 PKCS#1 v1.5.</summary>
            /// <param name="subject">Distinguished Name string.</param>
            /// <param name="key">Subject RSA key.</param>
            /// <param name="issuer">Optional issuing CA certificate, or null for self-signed root.</param>
            /// <param name="notBefore">Validity start UTC.</param>
            /// <param name="notAfter">Validity end UTC.</param>
            /// <param name="serial">Positive serial number.</param>
            /// <returns>Issued RSA CA certificate.</returns>
            private static X509Certificate2 CreateRsaCaCert(
                string subject,
                RSA key,
                X509Certificate2? issuer,
                DateTimeOffset notBefore,
                DateTimeOffset notAfter,
                int serial)
            {
                var req = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                byte[] ser = [(byte)(serial >> 8), (byte)(serial & 0xFF)];
                if (issuer == null)
                {
                    return req.CreateSelfSigned(notBefore, notAfter);
                }
                using X509Certificate2 cert = req.Create(issuer, notBefore, notAfter, ser);
                return cert.CopyWithPrivateKey(key);
            }

            /// <summary>Creates an issuer-signed RSA-2048 leaf X.509v3 certificate using SHA-256 PKCS#1 v1.5 with DNS SANs.</summary>
            /// <param name="subject">Subject Distinguished Name.</param>
            /// <param name="key">Leaf RSA key.</param>
            /// <param name="issuer">Issuing intermediate CA certificate with private key.</param>
            /// <param name="notBefore">Validity start UTC.</param>
            /// <param name="notAfter">Validity end UTC.</param>
            /// <param name="serial">Positive serial number.</param>
            /// <returns>Issued RSA leaf certificate.</returns>
            private static X509Certificate2 CreateRsaLeafCert(
                string subject,
                RSA key,
                X509Certificate2 issuer,
                DateTimeOffset notBefore,
                DateTimeOffset notAfter,
                int serial)
            {
                var req = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                var san = new SubjectAlternativeNameBuilder();
                san.AddDnsName("*.basalt.os");
                san.AddDnsName("pkg.basalt.os");
                req.CertificateExtensions.Add(san.Build());
                byte[] ser = [(byte)(serial >> 8), (byte)(serial & 0xFF)];
                return req.Create(issuer, notBefore, notAfter, ser);
            }
        }

        /// <summary>Writes one plaintext TLS record into <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination stream.</param>
        /// <param name="type">TLS record type.</param>
        /// <param name="body">Record payload bytes.</param>
        private static void WritePlainRecord(MemoryStream dst, byte type, byte[] body)
        {
            dst.WriteByte(type);
            dst.WriteByte(0x03);
            dst.WriteByte(0x03);
            dst.WriteByte((byte)(body.Length >> 8));
            dst.WriteByte((byte)(body.Length & 0xFF));
            dst.Write(body);
        }

        /// <summary>Encrypts one TLS 1.3 inner record using the active AEAD cipher suite and appends it to <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination stream.</param>
        /// <param name="key">16-byte or 32-byte traffic key.</param>
        /// <param name="iv">12-byte base traffic IV.</param>
        /// <param name="seq">Record sequence number incremented in place.</param>
        /// <param name="innerType">Inner TLS content type (21, 22, or 23).</param>
        /// <param name="payload">Plaintext payload bytes.</param>
        /// <param name="tamperCiphertext">True to flip 1 ciphertext bit for AEAD tamper rejection testing.</param>
        private void WriteEncryptedRecord(
            MemoryStream dst,
            byte[] key,
            byte[] iv,
            ref ulong seq,
            byte innerType,
            byte[] payload,
            bool tamperCiphertext)
        {
            byte[] plain = new byte[payload.Length + 1];
            payload.CopyTo(plain, 0);
            plain[payload.Length] = innerType;

            int wireLen = plain.Length + 16;
            byte[] aad = [23, 0x03, 0x03, (byte)(wireLen >> 8), (byte)(wireLen & 0xFF)];
            byte[] nonce = MakeNonce(iv, seq++);
            byte[] ct = new byte[plain.Length];
            byte[] tag = new byte[16];

            if (_cipherSuite == 0x1301)
            {
                using var aes = new AesGcm(key, 16);
                aes.Encrypt(nonce, plain, ct, tag, aad);
            }
            else
            {
                using var chacha = new System.Security.Cryptography.ChaCha20Poly1305(key);
                chacha.Encrypt(nonce, plain, ct, tag, aad);
            }

            if (tamperCiphertext && ct.Length > 0)
            {
                ct[0] ^= 0x01;
            }
            dst.Write(aad);
            dst.Write(ct);
            dst.Write(tag);
        }

        /// <summary>Decrypts one incoming TLS 1.3 TLSCiphertext record and extracts its inner content type and plaintext.</summary>
        /// <param name="key">Traffic key.</param>
        /// <param name="iv">Base traffic IV.</param>
        /// <param name="seq">Sequence number incremented in place.</param>
        /// <param name="aad">5-byte TLS record header.</param>
        /// <param name="body">Ciphertext + 16-byte AEAD tag.</param>
        /// <param name="innerType">Receives inner content type.</param>
        /// <param name="plain">Receives stripped plaintext bytes.</param>
        /// <returns>True when AEAD authentication succeeded.</returns>
        private bool DecryptRecord(
            byte[] key,
            byte[] iv,
            ref ulong seq,
            byte[] aad,
            byte[] body,
            out byte innerType,
            out byte[] plain)
        {
            innerType = 0;
            plain = Array.Empty<byte>();
            if (aad[0] != 23 || body.Length < 17)
            {
                return false;
            }
            byte[] nonce = MakeNonce(iv, seq++);
            byte[] ct = body[..(body.Length - 16)];
            byte[] tag = body[(body.Length - 16)..];
            byte[] dec = new byte[ct.Length];
            try
            {
                if (_cipherSuite == 0x1301)
                {
                    using var aes = new AesGcm(key, 16);
                    aes.Decrypt(nonce, ct, tag, dec, aad);
                }
                else
                {
                    using var chacha = new System.Security.Cryptography.ChaCha20Poly1305(key);
                    chacha.Decrypt(nonce, ct, tag, dec, aad);
                }
            }
            catch (CryptographicException)
            {
                return false;
            }

            int end = dec.Length;
            while (end > 0 && dec[end - 1] == 0)
            {
                end--;
            }
            if (end == 0)
            {
                return false;
            }
            innerType = dec[end - 1];
            plain = dec[..(end - 1)];
            return true;
        }

        /// <summary>Computes RFC 8446 HKDF-Expand-Label using SHA-256.</summary>
        /// <param name="secret">32-byte input secret.</param>
        /// <param name="label">ASCII label without "tls13 " prefix.</param>
        /// <param name="context">Context bytes.</param>
        /// <param name="length">Output byte length.</param>
        /// <returns>Derived output bytes.</returns>
        private static byte[] HkdfExpandLabel(byte[] secret, string label, byte[] context, int length)
        {
            byte[] fullLabel = Encoding.ASCII.GetBytes("tls13 " + label);
            byte[] info = new byte[2 + 1 + fullLabel.Length + 1 + context.Length];
            info[0] = (byte)(length >> 8);
            info[1] = (byte)(length & 0xFF);
            info[2] = (byte)fullLabel.Length;
            fullLabel.CopyTo(info, 3);
            info[3 + fullLabel.Length] = (byte)context.Length;
            context.CopyTo(info, 4 + fullLabel.Length);
            return HKDF.Expand(HashAlgorithmName.SHA256, secret, length, info);
        }

        /// <summary>Computes per-record AEAD nonce = iv XOR big-endian sequence number.</summary>
        /// <param name="iv">12-byte base IV.</param>
        /// <param name="seq">64-bit record sequence number.</param>
        /// <returns>12-byte record nonce.</returns>
        private static byte[] MakeNonce(byte[] iv, ulong seq)
        {
            byte[] nonce = (byte[])iv.Clone();
            for (int i = 0; i < 8; i++)
            {
                nonce[4 + i] ^= (byte)((seq >> ((7 - i) * 8)) & 0xFFUL);
            }
            return nonce;
        }

        /// <summary>Builds a deterministic 12,288-byte JSON package index payload containing the marker "basalt_pkg_index_v1".</summary>
        /// <returns>Exact 12,288-byte UTF-8 JSON buffer.</returns>
        private static byte[] BuildIndexJsonPayload()
        {
            const int targetLen = 12288;
            string prefix = "{\"schema\":\"basalt_pkg_index_v1\",\"version\":1,\"packages\":[{\"name\":\"desktop\",\"arch\":\"x64\",\"digest\":\"";
            string suffix = "\"}]}\n";
            var sb = new StringBuilder(targetLen);
            sb.Append(prefix);
            const string hex = "0123456789abcdef";
            int padLen = targetLen - prefix.Length - suffix.Length;
            for (int i = 0; i < padLen; i++)
            {
                sb.Append(hex[(i * 7 + 3) & 15]);
            }
            sb.Append(suffix);
            return Encoding.ASCII.GetBytes(sb.ToString());
        }

        /// <summary>Computes standard 64-bit FNV-1a over <paramref name="data"/>.</summary>
        /// <param name="data">Input byte slice.</param>
        /// <returns>64-bit FNV-1a digest.</returns>
        internal static ulong ComputeFnv1a64(ReadOnlySpan<byte> data)
        {
            ulong h = 0xCBF29CE484222325UL;
            for (int i = 0; i < data.Length; i++)
            {
                h = (h ^ data[i]) * 0x00000100000001B3UL;
            }
            return h;
        }

        /// <summary>Builds and signs a minimal valid ASN.1 DER X.509v3 Ed25519 leaf certificate with subjectAltName dNSName entries and validity bounds.</summary>
        /// <param name="issuerSeed">32-byte Ed25519 issuer CA seed.</param>
        /// <param name="subjectPub">32-byte Ed25519 leaf public key.</param>
        /// <param name="sanDnsNames">One or more SAN dNSName entries.</param>
        /// <param name="notBeforeUtc">ASN.1 UTCTime notBefore string (YYMMDDHHMMSSZ).</param>
        /// <param name="notAfterUtc">ASN.1 UTCTime notAfter string (YYMMDDHHMMSSZ).</param>
        /// <returns>DER-encoded X.509v3 certificate bytes.</returns>
        private static byte[] BuildX509Ed25519Cert(
            byte[] issuerSeed,
            byte[] subjectPub,
            string[] sanDnsNames,
            string notBeforeUtc = "250101000000Z",
            string notAfterUtc = "350101000000Z")
        {
            byte[] ed25519AlgId = DerSeq([DerTlv(0x06, [0x2B, 0x65, 0x70])]);
            byte[] version = DerTlv(0xA0, DerTlv(0x02, [0x02]));
            byte[] serial = DerTlv(0x02, [0x01, 0x42]);
            byte[] cnOid = DerTlv(0x06, [0x55, 0x04, 0x03]);
            byte[] issuer = DerSeq([DerTlv(0x31, DerSeq([cnOid, DerTlv(0x0C, Encoding.ASCII.GetBytes("Basalt Root CA"))]))]);
            byte[] subject = DerSeq([DerTlv(0x31, DerSeq([cnOid, DerTlv(0x0C, Encoding.ASCII.GetBytes(sanDnsNames[0]))]))]);
            byte[] validity = DerSeq([
                DerTlv(0x17, Encoding.ASCII.GetBytes(notBeforeUtc)),
                DerTlv(0x17, Encoding.ASCII.GetBytes(notAfterUtc))
            ]);

            byte[] spkiKeyBits = new byte[33];
            spkiKeyBits[0] = 0;
            subjectPub.CopyTo(spkiKeyBits, 1);
            byte[] spki = DerSeq([ed25519AlgId, DerTlv(0x03, spkiKeyBits)]);

            var sanItems = new List<byte[]>();
            foreach (string name in sanDnsNames)
            {
                sanItems.Add(DerTlv(0x82, Encoding.ASCII.GetBytes(name)));
            }
            byte[] sanExt = DerSeq([
                DerTlv(0x06, [0x55, 0x1D, 0x11]),
                DerTlv(0x04, DerSeq(sanItems))
            ]);
            byte[] exts = DerTlv(0xA3, DerSeq([sanExt]));

            byte[] tbs = DerSeq([version, serial, ed25519AlgId, issuer, validity, subject, spki, exts]);
            byte[] sig = Ed25519Sign(issuerSeed, tbs);
            byte[] sigBits = new byte[65];
            sigBits[0] = 0;
            sig.CopyTo(sigBits, 1);
            return DerSeq([tbs, ed25519AlgId, DerTlv(0x03, sigBits)]);
        }

        /// <summary>Constructs a minimal self-signed DER X.509v3 Ed25519 Root CA certificate with BasicConstraints cA=true.</summary>
        /// <param name="caSeed">32-byte Ed25519 CA private seed.</param>
        /// <param name="caPub">32-byte Ed25519 CA public key.</param>
        /// <param name="commonName">Subject and Issuer Common Name.</param>
        /// <returns>DER-encoded X.509v3 Root CA certificate bytes.</returns>
        private static byte[] BuildX509Ed25519RootCaCert(byte[] caSeed, byte[] caPub, string commonName)
        {
            byte[] ed25519AlgId = DerSeq([DerTlv(0x06, [0x2B, 0x65, 0x70])]);
            byte[] version = DerTlv(0xA0, DerTlv(0x02, [0x02]));
            byte[] serial = DerTlv(0x02, [0x01, 0x01]);
            byte[] cnOid = DerTlv(0x06, [0x55, 0x04, 0x03]);
            byte[] dn = DerSeq([DerTlv(0x31, DerSeq([cnOid, DerTlv(0x0C, Encoding.ASCII.GetBytes(commonName))]))]);
            byte[] validity = DerSeq([
                DerTlv(0x17, Encoding.ASCII.GetBytes("250101000000Z")),
                DerTlv(0x17, Encoding.ASCII.GetBytes("350101000000Z"))
            ]);
            byte[] spkiKeyBits = new byte[33];
            spkiKeyBits[0] = 0;
            caPub.CopyTo(spkiKeyBits, 1);
            byte[] spki = DerSeq([ed25519AlgId, DerTlv(0x03, spkiKeyBits)]);
            byte[] bcExt = DerSeq([
                DerTlv(0x06, [0x55, 0x1D, 0x13]),
                DerTlv(0x01, [0xFF]),
                DerTlv(0x04, DerSeq([DerTlv(0x01, [0xFF])]))
            ]);
            byte[] exts = DerTlv(0xA3, DerSeq([bcExt]));
            byte[] tbs = DerSeq([version, serial, ed25519AlgId, dn, validity, dn, spki, exts]);
            byte[] sig = Ed25519Sign(caSeed, tbs);
            byte[] sigBits = new byte[65];
            sigBits[0] = 0;
            sig.CopyTo(sigBits, 1);
            return DerSeq([tbs, ed25519AlgId, DerTlv(0x03, sigBits)]);
        }

        /// <summary>Encodes an ASN.1 DER SEQUENCE concatenating <paramref name="items"/>.</summary>
        /// <param name="items">Child DER TLV byte arrays.</param>
        /// <returns>DER SEQUENCE bytes.</returns>
        private static byte[] DerSeq(IEnumerable<byte[]> items)
        {
            using var ms = new MemoryStream();
            foreach (byte[] item in items)
            {
                ms.Write(item);
            }
            return DerTlv(0x30, ms.ToArray());
        }

        /// <summary>Encodes one ASN.1 DER TLV element with definite length.</summary>
        /// <param name="tag">ASN.1 tag byte.</param>
        /// <param name="val">Value bytes.</param>
        /// <returns>Encoded DER TLV bytes.</returns>
        private static byte[] DerTlv(byte tag, byte[] val)
        {
            using var ms = new MemoryStream();
            ms.WriteByte(tag);
            if (val.Length < 0x80)
            {
                ms.WriteByte((byte)val.Length);
            }
            else if (val.Length < 0x100)
            {
                ms.WriteByte(0x81);
                ms.WriteByte((byte)val.Length);
            }
            else
            {
                ms.WriteByte(0x82);
                ms.WriteByte((byte)(val.Length >> 8));
                ms.WriteByte((byte)(val.Length & 0xFF));
            }
            ms.Write(val);
            return ms.ToArray();
        }

        /// <summary>Computes RFC 7748 X25519 public key from 32-byte private scalar.</summary>
        /// <param name="scalar">32-byte private scalar.</param>
        /// <returns>32-byte X25519 public key.</returns>
        private static byte[] X25519Base(byte[] scalar)
        {
            byte[] basePt = new byte[32];
            basePt[0] = 9;
            return X25519(scalar, basePt);
        }

        /// <summary>Computes RFC 7748 X25519 scalar multiplication over GF(2^255 - 19).</summary>
        /// <param name="scalar">32-byte private scalar.</param>
        /// <param name="uCoord">32-byte peer u-coordinate.</param>
        /// <returns>32-byte shared secret.</returns>
        private static byte[] X25519(byte[] scalar, byte[] uCoord)
        {
            byte[] k = (byte[])scalar.Clone();
            k[0] &= 248;
            k[31] &= 127;
            k[31] |= 64;
            byte[] uBytes = (byte[])uCoord.Clone();
            uBytes[31] &= 127;

            BigInteger x1 = new BigInteger(uBytes, isUnsigned: true, isBigEndian: false);
            BigInteger x2 = BigInteger.One;
            BigInteger z2 = BigInteger.Zero;
            BigInteger x3 = x1;
            BigInteger z3 = BigInteger.One;
            int swap = 0;

            for (int t = 254; t >= 0; t--)
            {
                int kt = (k[t >> 3] >> (t & 7)) & 1;
                swap ^= kt;
                if (swap != 0)
                {
                    (x2, x3) = (x3, x2);
                    (z2, z3) = (z3, z2);
                }
                swap = kt;

                BigInteger a = ModPos(x2 + z2, CurveP);
                BigInteger aa = ModPos(a * a, CurveP);
                BigInteger b = ModPos(x2 - z2, CurveP);
                BigInteger bb = ModPos(b * b, CurveP);
                BigInteger e = ModPos(aa - bb, CurveP);
                BigInteger c = ModPos(x3 + z3, CurveP);
                BigInteger d = ModPos(x3 - z3, CurveP);
                BigInteger da = ModPos(d * a, CurveP);
                BigInteger cb = ModPos(c * b, CurveP);
                BigInteger s1 = ModPos(da + cb, CurveP);
                BigInteger s2 = ModPos(da - cb, CurveP);
                x3 = ModPos(s1 * s1, CurveP);
                z3 = ModPos(x1 * ModPos(s2 * s2, CurveP), CurveP);
                x2 = ModPos(aa * bb, CurveP);
                z2 = ModPos(e * ModPos(aa + 121665 * e, CurveP), CurveP);
            }
            if (swap != 0)
            {
                (x2, x3) = (x3, x2);
                (z2, z3) = (z3, z2);
            }
            BigInteger res = ModPos(x2 * ModInv(z2, CurveP), CurveP);
            return ToLe32(res);
        }

        /// <summary>Derives the 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed.</summary>
        /// <param name="seed">32-byte private seed.</param>
        /// <returns>32-byte compressed Ed25519 public key.</returns>
        private static byte[] Ed25519PublicFromSeed(byte[] seed)
        {
            byte[] h = SHA512.HashData(seed);
            h[0] &= 248;
            h[31] &= 63;
            h[31] |= 64;
            BigInteger s = new BigInteger(h.AsSpan(0, 32), isUnsigned: true, isBigEndian: false);
            return EncodeEdPoint(EdScalarMult(BasePoint(), s));
        }

        /// <summary>Produces a deterministic RFC 8032 Ed25519 64-byte signature over <paramref name="msg"/> using <paramref name="seed"/>.</summary>
        /// <param name="seed">32-byte private seed.</param>
        /// <param name="msg">Message bytes to sign.</param>
        /// <returns>64-byte Ed25519 signature (R || S).</returns>
        private static byte[] Ed25519Sign(byte[] seed, byte[] msg)
        {
            byte[] h = SHA512.HashData(seed);
            h[0] &= 248;
            h[31] &= 63;
            h[31] |= 64;
            BigInteger s = new BigInteger(h.AsSpan(0, 32), isUnsigned: true, isBigEndian: false);
            byte[] pub = EncodeEdPoint(EdScalarMult(BasePoint(), s));

            byte[] rBuf = new byte[32 + msg.Length];
            Buffer.BlockCopy(h, 32, rBuf, 0, 32);
            Buffer.BlockCopy(msg, 0, rBuf, 32, msg.Length);
            BigInteger r = new BigInteger(SHA512.HashData(rBuf), isUnsigned: true, isBigEndian: false) % CurveL;
            byte[] encR = EncodeEdPoint(EdScalarMult(BasePoint(), r));

            byte[] kBuf = new byte[64 + msg.Length];
            Buffer.BlockCopy(encR, 0, kBuf, 0, 32);
            Buffer.BlockCopy(pub, 0, kBuf, 32, 32);
            Buffer.BlockCopy(msg, 0, kBuf, 64, msg.Length);
            BigInteger k = new BigInteger(SHA512.HashData(kBuf), isUnsigned: true, isBigEndian: false) % CurveL;
            BigInteger sigS = ModPos(r + k * s, CurveL);

            byte[] sig = new byte[64];
            Buffer.BlockCopy(encR, 0, sig, 0, 32);
            Buffer.BlockCopy(ToLe32(sigS), 0, sig, 32, 32);
            return sig;
        }

        /// <summary>Returns the Ed25519 generator point B in extended twisted Edwards coordinates (X, Y, Z, T).</summary>
        /// <returns>Extended point tuple for B.</returns>
        private static (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) BasePoint() =>
            (BaseBx, BaseBy, BigInteger.One, ModPos(BaseBx * BaseBy, CurveP));

        /// <summary>Adds two extended twisted Edwards points modulo CurveP.</summary>
        /// <param name="p">First extended point.</param>
        /// <param name="q">Second extended point.</param>
        /// <returns>Sum point P + Q.</returns>
        private static (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) EdAdd(
            (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) p,
            (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) q)
        {
            BigInteger a = ModPos((p.Y - p.X) * (q.Y - q.X), CurveP);
            BigInteger b = ModPos((p.Y + p.X) * (q.Y + q.X), CurveP);
            BigInteger c = ModPos(2 * CurveD * p.T * q.T, CurveP);
            BigInteger d = ModPos(2 * p.Z * q.Z, CurveP);
            BigInteger e = ModPos(b - a, CurveP);
            BigInteger f = ModPos(d - c, CurveP);
            BigInteger g = ModPos(d + c, CurveP);
            BigInteger h = ModPos(b + a, CurveP);
            return (ModPos(e * f, CurveP), ModPos(g * h, CurveP), ModPos(f * g, CurveP), ModPos(e * h, CurveP));
        }

        /// <summary>Computes scalar multiplication [e]P on the Ed25519 twisted Edwards curve.</summary>
        /// <param name="p">Input extended point.</param>
        /// <param name="e">Non-negative scalar.</param>
        /// <returns>Result extended point [e]P.</returns>
        private static (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) EdScalarMult(
            (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) p,
            BigInteger e)
        {
            (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) acc = (BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero);
            var cur = p;
            BigInteger k = e;
            while (k > BigInteger.Zero)
            {
                if (!k.IsEven)
                {
                    acc = EdAdd(acc, cur);
                }
                cur = EdAdd(cur, cur);
                k >>= 1;
            }
            return acc;
        }

        /// <summary>Encodes an extended Ed25519 point to its 32-byte RFC 8032 compressed representation.</summary>
        /// <param name="p">Extended point.</param>
        /// <returns>32-byte compressed point.</returns>
        private static byte[] EncodeEdPoint((BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) p)
        {
            BigInteger zi = ModInv(p.Z, CurveP);
            BigInteger x = ModPos(p.X * zi, CurveP);
            BigInteger y = ModPos(p.Y * zi, CurveP);
            byte[] enc = ToLe32(y);
            if (!x.IsEven)
            {
                enc[31] |= 0x80;
            }
            return enc;
        }

        /// <summary>Converts a non-negative BigInteger (&lt; 2^256) to an exact 32-byte little-endian array.</summary>
        /// <param name="v">Non-negative integer.</param>
        /// <returns>32-byte little-endian representation.</returns>
        private static byte[] ToLe32(BigInteger v)
        {
            byte[] raw = v.ToByteArray(isUnsigned: true, isBigEndian: false);
            byte[] out32 = new byte[32];
            Buffer.BlockCopy(raw, 0, out32, 0, Math.Min(32, raw.Length));
            return out32;
        }

        /// <summary>Computes the canonical non-negative residue of <paramref name="v"/> modulo <paramref name="mod"/>.</summary>
        /// <param name="v">Signed integer value.</param>
        /// <param name="mod">Positive prime modulus.</param>
        /// <returns>Value in [0, mod - 1].</returns>
        private static BigInteger ModPos(BigInteger v, BigInteger mod)
        {
            BigInteger r = v % mod;
            return r.Sign < 0 ? r + mod : r;
        }

        /// <summary>Computes the modular multiplicative inverse of <paramref name="v"/> modulo prime <paramref name="mod"/> via Fermat's Little Theorem.</summary>
        /// <param name="v">Input field element.</param>
        /// <param name="mod">Prime modulus.</param>
        /// <returns>Inverse v^(mod - 2) mod mod.</returns>
        private static BigInteger ModInv(BigInteger v, BigInteger mod) => BigInteger.ModPow(ModPos(v, mod), mod - 2, mod);
    }
}
