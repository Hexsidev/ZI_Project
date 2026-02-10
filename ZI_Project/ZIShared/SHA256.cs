using System;
using System.IO;

namespace ZIShared
{
    public sealed class SHA256
    {
        private readonly uint[] h = new uint[8];
        private readonly byte[] x = new byte[64];
        private int nx;
        private ulong len;

        public SHA256()
        {
            Reset();
        }

        public void Reset()
        {
            h[0] = 0x6a09e667;
            h[1] = 0xbb67ae85;
            h[2] = 0x3c6ef372;
            h[3] = 0xa54ff53a;
            h[4] = 0x510e527f;
            h[5] = 0x9b05688c;
            h[6] = 0x1f83d9ab;
            h[7] = 0x5be0cd19;
            nx = 0;
            len = 0;
        }

        public void Write(byte[] data, int offset = 0, int count = -1)
        {
            if (count < 0)
                count = data.Length - offset;

            len += (ulong)count;

            if (nx > 0)
            {
                int n = Math.Min(64 - nx, count);
                Buffer.BlockCopy(data, offset, x, nx, n);
                nx += n;
                offset += n;
                count -= n;

                if (nx == 64)
                {
                    Block(x);
                    nx = 0;
                }
            }

            if (count >= 64)
            {
                int n = count & ~63;
                for (int i = 0; i < n; i += 64)
                    Block(data.AsSpan(offset + i, 64).ToArray());

                offset += n;
                count -= n;
            }

            if (count > 0)
            {
                Buffer.BlockCopy(data, offset, x, 0, count);
                nx = count;
            }
        }

        public byte[] Sum()
        {
            SHA256 d = (SHA256)this.MemberwiseClone();
            return d.CheckSum();
        }

        public byte[] Sum256() => Sum();

        private byte[] CheckSum()
        {
            ulong bitLen = len << 3;

            byte[] pad = new byte[64];
            pad[0] = 0x80;

            if (len % 64 < 56)
                Write(pad, 0, (int)(56 - len % 64));
            else
                Write(pad, 0, (int)(64 + 56 - len % 64));

            byte[] lenBuf = new byte[8];
            WriteUInt64BE(lenBuf, 0, bitLen);
            Write(lenBuf);

            if (nx != 0)
                throw new InvalidOperationException("nx != 0");

            byte[] digest = new byte[32];
            for (int i = 0; i < 8; i++)
                WriteUInt32BE(digest, i * 4, h[i]);

            return digest;
        }

        private void Block(byte[] p)
        {
            uint[] w = new uint[64];

            for (int i = 0; i < 16; i++)
                w[i] = ReadUInt32BE(p, i * 4);

            for (int i = 16; i < 64; i++)
            {
                uint v1 = w[i - 2];
                uint t1 = Ror(v1, 17) ^ Ror(v1, 19) ^ (v1 >> 10);
                uint v2 = w[i - 15];
                uint t2 = Ror(v2, 7) ^ Ror(v2, 18) ^ (v2 >> 3);
                w[i] = t1 + w[i - 7] + t2 + w[i - 16];
            }

            uint a = h[0], b = h[1], c = h[2], d = h[3];
            uint e = h[4], f = h[5], g = h[6], hh = h[7];

            for (int i = 0; i < 64; i++)
            {
                uint t1 = hh + (Ror(e, 6) ^ Ror(e, 11) ^ Ror(e, 25))
                          + ((e & f) ^ (~e & g))
                          + K[i] + w[i];

                uint t2 = (Ror(a, 2) ^ Ror(a, 13) ^ Ror(a, 22))
                          + ((a & b) ^ (a & c) ^ (b & c));

                hh = g;
                g = f;
                f = e;
                e = d + t1;
                d = c;
                c = b;
                b = a;
                a = t1 + t2;
            }

            h[0] += a;
            h[1] += b;
            h[2] += c;
            h[3] += d;
            h[4] += e;
            h[5] += f;
            h[6] += g;
            h[7] += hh;
        }

        private static uint Ror(uint x, int n) =>
            (x >> n) | (x << (32 - n));

        private static uint ReadUInt32BE(byte[] b, int i) =>
            ((uint)b[i] << 24) | ((uint)b[i + 1] << 16) |
            ((uint)b[i + 2] << 8) | b[i + 3];

        private static void WriteUInt32BE(byte[] b, int i, uint v)
        {
            b[i] = (byte)(v >> 24);
            b[i + 1] = (byte)(v >> 16);
            b[i + 2] = (byte)(v >> 8);
            b[i + 3] = (byte)v;
        }

        private static void WriteUInt64BE(byte[] b, int i, ulong v)
        {
            for (int j = 7; j >= 0; j--)
            {
                b[i + j] = (byte)(v & 0xFF);
                v >>= 8;
            }
        }

        private static readonly uint[] K =
        {
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,
            0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
            0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
            0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
            0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
            0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
            0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,
            0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
            0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
        };
    }
}
