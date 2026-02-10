using System;
using System.Security.Cryptography;

namespace ZIShared
{
    public sealed class LEA
    {
        private readonly uint[][] roundKeys;
        private readonly int rounds;
        private readonly int keySize;

        public const int BlockSize = 16; // 128-bit

        public LEA(byte[] key)
        {
            keySize = key.Length * 8;
            rounds = keySize switch
            {
                128 => 24,
                192 => 28,
                256 => 32,
                _ => throw new ArgumentException("LEA key must be 128, 192, or 256 bits")
            };

            roundKeys = new uint[rounds][];
            KeySchedule(key);
        }

        public byte[] EncryptBlock(byte[] block)
        {
            if (block.Length != 16)
                throw new ArgumentException("Block must be 16 bytes");

            uint x0 = BitConverter.ToUInt32(block, 0);
            uint x1 = BitConverter.ToUInt32(block, 4);
            uint x2 = BitConverter.ToUInt32(block, 8);
            uint x3 = BitConverter.ToUInt32(block, 12);

            for (int r = 0; r < rounds; r++)
            {
                var rk = roundKeys[r];

                x0 = Rol(x0 + (rk[0] ^ x1 ^ (rk[1] & x2)), 9);
                x1 = Ror(x1 + (rk[2] ^ x2 ^ (rk[3] & x3)), 5);
                x2 = Ror(x2 + (rk[4] ^ x3 ^ (rk[5] & x0)), 3);

                (x0, x1, x2, x3) = (x1, x2, x3, x0);
            }

            byte[] result = new byte[16];
            Buffer.BlockCopy(BitConverter.GetBytes(x0), 0, result, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(x1), 0, result, 4, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(x2), 0, result, 8, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(x3), 0, result, 12, 4);
            return result;
        }

        public byte[] DecryptBlock(byte[] block)
        {
            if (block.Length != 16)
                throw new ArgumentException("Block must be 16 bytes");

            uint x0 = BitConverter.ToUInt32(block, 0);
            uint x1 = BitConverter.ToUInt32(block, 4);
            uint x2 = BitConverter.ToUInt32(block, 8);
            uint x3 = BitConverter.ToUInt32(block, 12);

            for (int r = rounds - 1; r >= 0; r--)
            {
                (x0, x1, x2, x3) = (x3, x0, x1, x2);

                var rk = roundKeys[r];

                x2 = Rol(x2, 3) - (rk[4] ^ x3 ^ (rk[5] & x0));
                x1 = Rol(x1, 5) - (rk[2] ^ x2 ^ (rk[3] & x3));
                x0 = Ror(x0, 9) - (rk[0] ^ x1 ^ (rk[1] & x2));
            }

            byte[] result = new byte[16];
            Buffer.BlockCopy(BitConverter.GetBytes(x0), 0, result, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(x1), 0, result, 4, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(x2), 0, result, 8, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(x3), 0, result, 12, 4);
            return result;
        }

        private void KeySchedule(byte[] key)
        {
            uint[] delta =
            {
                0xc3efe9db, 0x44626b02, 0x79e27c8a, 0x78df30ec,
                0x715ea49e, 0xc785da0a, 0xe04ef22a, 0xe5c40957
            };

            uint[] T = new uint[8];
            Buffer.BlockCopy(key, 0, T, 0, key.Length);

            for (int i = 0; i < rounds; i++)
            {
                for (int j = 0; j < 8; j++)
                    T[j] = Rol(T[j] + delta[j & 3], (uint)((j % 4) + 1));

                roundKeys[i] = keySize switch
                {
                    128 => new[] { T[0], T[1], T[2], T[3], T[0], T[1] },
                    192 => new[] { T[0], T[1], T[2], T[3], T[4], T[5] },
                    256 => new[]
                    {
                        T[(6 * i) % 8], T[(6 * i + 1) % 8],
                        T[(6 * i + 2) % 8], T[(6 * i + 3) % 8],
                        T[(6 * i + 4) % 8], T[(6 * i + 5) % 8]
                    },
                    _ => throw new InvalidOperationException()
                };
            }
        }

        private static uint Rol(uint x, uint n) => (x << (int)n) | (x >> (32 - (int)n));
        private static uint Ror(uint x, uint n) => (x >> (int)n) | (x << (32 - (int)n));
    }
}
