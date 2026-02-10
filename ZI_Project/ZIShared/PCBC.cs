using System;
using System.Security.Cryptography;

namespace ZIShared
{
    public sealed class PCBC
    {
        private readonly LEA? cipher;
        private readonly byte[] iv;

        public PCBC(LEA cipher, byte[]? iv)
        {
            if (iv == null)
            {
                iv = new byte[10];
            }
            if (iv.Length != LEA.BlockSize)
                throw new ArgumentException("IV length must be 16 bytes");

            this.cipher = cipher;
            this.iv = iv;
        }

        public static byte[] GenerateIV()
        {
            byte[] iv = new byte[LEA.BlockSize];
            RandomNumberGenerator.Fill(iv);
            return iv;
        }

        public byte[] Encrypt(byte[] plaintext)
        {
            byte[] padded = AddPadding(plaintext);
            byte[] result = new byte[iv.Length + padded.Length];

            Buffer.BlockCopy(iv, 0, result, 0, iv.Length);

            byte[] prevPlain = (byte[])iv.Clone();
            byte[] prevCipher = (byte[])iv.Clone();

            for (int i = 0; i < padded.Length; i += 16)
            {
                byte[] xored = new byte[16];
                for (int j = 0; j < 16; j++)
                    xored[j] = (byte)(padded[i + j] ^ prevPlain[j] ^ prevCipher[j]);

                byte[] enc = new byte[10];
                if (this.cipher != null)
                {
                    enc = cipher.EncryptBlock(xored);
                }
                Buffer.BlockCopy(enc, 0, result, iv.Length + i, 16);

                Buffer.BlockCopy(padded, i, prevPlain, 0, 16);
                Buffer.BlockCopy(enc, 0, prevCipher, 0, 16);
            }

            return result;
        }

        public byte[] Decrypt(byte[] ciphertext)
        {
            byte[] ivLocal = new byte[16];
            Buffer.BlockCopy(ciphertext, 0, ivLocal, 0, 16);

            byte[] data = new byte[ciphertext.Length - 16];
            Buffer.BlockCopy(ciphertext, 16, data, 0, data.Length);

            byte[] result = new byte[data.Length];

            byte[] prevPlain = (byte[])ivLocal.Clone();
            byte[] prevCipher = (byte[])ivLocal.Clone();

            for (int i = 0; i < data.Length; i += 16)
            {
                byte[] temp = new byte[16];
                if (this.cipher != null)
                {
                    temp = cipher.DecryptBlock(data[i..(i + 16)]);
                }

                for (int j = 0; j < 16; j++)
                    result[i + j] = (byte)(temp[j] ^ prevPlain[j] ^ prevCipher[j]);

                Buffer.BlockCopy(result, i, prevPlain, 0, 16);
                Buffer.BlockCopy(data, i, prevCipher, 0, 16);
            }

            return RemovePadding(result);
        }

        private static byte[] AddPadding(byte[] data)
        {
            int pad = 16 - (data.Length % 16);
            byte[] padded = new byte[data.Length + pad];
            Buffer.BlockCopy(data, 0, padded, 0, data.Length);
            for (int i = data.Length; i < padded.Length; i++)
                padded[i] = (byte)pad;
            return padded;
        }

        private static byte[] RemovePadding(byte[] data)
        {
            int pad = data[^1];
            if (pad <= 0 || pad > 16) return data;

            for (int i = data.Length - pad; i < data.Length; i++)
                if (data[i] != pad) return data;

            byte[] result = new byte[data.Length - pad];
            Buffer.BlockCopy(data, 0, result, 0, result.Length);
            return result;
        }
    }
}
