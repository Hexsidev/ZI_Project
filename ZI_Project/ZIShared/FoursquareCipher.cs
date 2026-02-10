using System;
using System.Collections.Generic;
using System.Text;

namespace Foursquare
{
    public sealed class FoursquareCipher
    {
        private readonly char[,] grid1 = new char[5, 5];
        private readonly char[,] grid2 = new char[5, 5];
        private readonly char[,] grid3 = new char[5, 5];
        private readonly char[,] grid4 = new char[5, 5];

        private const string Alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ";

        public FoursquareCipher(string key1, string key2)
        {
            if (string.IsNullOrWhiteSpace(key1))
                throw new ArgumentException("key1 must be provided");

            if (string.IsNullOrWhiteSpace(key2))
                throw new ArgumentException("key2 must be provided");

            GenerateGrids(key1, key2);
        }

        // =========================
        // ENCRYPT
        // =========================
        public string Encrypt(string plaintext)
        {
            var processed = PrepareText(plaintext);

            if (processed.Length % 2 != 0)
                processed += "X";

            var result = new StringBuilder();

            for (int i = 0; i < processed.Length; i += 2)
            {
                char a = processed[i];
                char b = processed[i + 1];

                var (row1, col1) = FindPosition(a, grid1);
                var (row2, col2) = FindPosition(b, grid4);

                char encA = grid2[row1, col2];
                char encB = grid3[row2, col1];

                result.Append(encA);
                result.Append(encB);
            }

            return result.ToString();
        }

        // =========================
        // DECRYPT
        // =========================
        public string Decrypt(string ciphertext)
        {
            if (ciphertext.Length % 2 != 0)
                throw new ArgumentException("Ciphertext must have even length");

            var result = new StringBuilder();

            for (int i = 0; i < ciphertext.Length; i += 2)
            {
                char a = ciphertext[i];
                char b = ciphertext[i + 1];

                var (row1, col1) = FindPosition(a, grid2);
                var (row2, col2) = FindPosition(b, grid3);

                char decA = grid1[row1, col2];
                char decB = grid4[row2, col1];

                result.Append(decA);
                result.Append(decB);
            }

            return result.ToString();
        }

        // =========================
        // GRID GENERATION
        // =========================
        private void GenerateGrids(string key1, string key2)
        {
            FillGrid(grid1, Alphabet);
            FillGrid(grid4, Alphabet);

            FillGrid(grid2, PrepareKey(key1) + Alphabet);
            FillGrid(grid3, PrepareKey(key2) + Alphabet);
        }

        private static void FillGrid(char[,] grid, string chars)
        {
            var used = new HashSet<char>();
            int idx = 0;

            for (int i = 0; i < 5; i++)
            {
                for (int j = 0; j < 5; j++)
                {
                    while (idx < chars.Length)
                    {
                        char ch = chars[idx++];
                        if (!used.Contains(ch))
                        {
                            grid[i, j] = ch;
                            used.Add(ch);
                            break;
                        }
                    }
                }
            }
        }

        // =========================
        // HELPERS
        // =========================
        private static (int row, int col) FindPosition(char ch, char[,] grid)
        {
            ch = char.ToUpperInvariant(ch);
            if (ch == 'J')
                ch = 'I';

            for (int i = 0; i < 5; i++)
            {
                for (int j = 0; j < 5; j++)
                {
                    if (grid[i, j] == ch)
                        return (i, j);
                }
            }

            throw new InvalidOperationException($"Character not found in grid: {ch}");
        }

        private static string PrepareKey(string key)
        {
            var result = new StringBuilder();
            var used = new HashSet<char>();

            foreach (char c in key)
            {
                char ch = char.ToUpperInvariant(c);

                if (ch < 'A' || ch > 'Z')
                    continue;

                if (ch == 'J')
                    ch = 'I';

                if (used.Add(ch))
                    result.Append(ch);
            }

            return result.ToString();
        }

        private static string PrepareText(string text)
        {
            var result = new StringBuilder();

            foreach (char c in text)
            {
                char ch = char.ToUpperInvariant(c);

                if (ch >= 'A' && ch <= 'Z')
                {
                    if (ch == 'J')
                        ch = 'I';

                    result.Append(ch);
                }
            }

            return result.ToString();
        }

        // =========================
        // OPTIONAL (DEBUG / TESTING)
        // =========================
        public (char[,], char[,], char[,], char[,]) GetGrids()
        {
            return (grid1, grid2, grid3, grid4);
        }
    }
}
