using System;
using System.IO;
using System.Text;
using Foursquare;
using ZIShared;

class FileProcessor
{
    // Demo ključevi
    private const string FSQ_KEY1 = "keyword";
    private const string FSQ_KEY2 = "example";

    private static readonly byte[] LEA_KEY =
        Encoding.UTF8.GetBytes("0123456789ABCDEF"); // 128-bit

    public static void Process(
        string filePath,
        CryptoAlgorithm algorithm,
        HashAlgorithmType hashAlgorithm
    )
    {
        Console.WriteLine($"[CLIENT] Processing file: {filePath}");
        Console.WriteLine($"[CLIENT] Algorithm: {algorithm}");
        Console.WriteLine($"[CLIENT] Hash: {hashAlgorithm}");

        if (!File.Exists(filePath))
            throw new FileNotFoundException("Input file not found", filePath);

        switch (algorithm)
        {
            case CryptoAlgorithm.FOURSQUARE:
                EncryptWithFourSquare(filePath, hashAlgorithm);
                break;

            case CryptoAlgorithm.LEA_PCBC:
                EncryptWithLeaPcbc(filePath, hashAlgorithm);
                break;

            default:
                throw new InvalidOperationException("Unsupported algorithm");
        }
    }

    // =========================
    // FOURSQUARE → STRING
    // =========================
    private static void EncryptWithFourSquare(
        string filePath,
        HashAlgorithmType hashAlgorithm
    )
    {
        // 1️⃣ Učitaj fajl kao tekst
        string input = File.ReadAllText(filePath, Encoding.UTF8);

        // 2️⃣ Enkripcija
        var cipher = new FoursquareCipher(FSQ_KEY1, FSQ_KEY2);
        string encrypted = cipher.Encrypt(input);

        if (encrypted.Length % 2 != 0)
            encrypted += "X";

        Console.WriteLine($"[CLIENT] FSQ ciphertext length: {encrypted.Length}");

        // 3️⃣ Upis šifrovanog fajla u X
        string targetPath = PrepareOutputPath(filePath, ".fsq");
        File.WriteAllText(targetPath, encrypted, Encoding.ASCII);

        Console.WriteLine($"[CLIENT] Encrypted file stored at: {targetPath}");

        // 4️⃣ HASH nad šifratom (ako treba)
        byte[] cipherBytes = Encoding.ASCII.GetBytes(encrypted);
        string fileHash = "";

        if (hashAlgorithm == HashAlgorithmType.SHA256)
        {
            fileHash = SHA256Utils.ToHex(
                SHA256Utils.HashBytes(cipherBytes)
            );
        }

        // 5️⃣ Slanje serveru
        TcpSender.SendString(
            data: encrypted,
            originalFileName: Path.GetFileName(targetPath),
            encryptionAlgorithm: CryptoAlgorithm.FOURSQUARE.ToString(),
            fileType: "TEXT",
            hashAlgorithm: hashAlgorithm.ToString(),
            fileHash: fileHash
        );

        Console.WriteLine("[CLIENT] FSQ data sent.");
    }

    // =========================
    // LEA + PCBC → BINARY
    // =========================
    private static void EncryptWithLeaPcbc(
        string filePath,
        HashAlgorithmType hashAlgorithm
    )
    {
        // 1️⃣ Učitaj fajl kao bajtove
        byte[] input = File.ReadAllBytes(filePath);

        // 2️⃣ Enkripcija
        var lea = new LEA(LEA_KEY);
        byte[] iv = PCBC.GenerateIV();
        var pcbc = new PCBC(lea, iv);

        byte[] ciphertext = pcbc.Encrypt(input);

        // IV || CIPHERTEXT
        byte[] encrypted = new byte[iv.Length + ciphertext.Length];
        Buffer.BlockCopy(iv, 0, encrypted, 0, iv.Length);
        Buffer.BlockCopy(ciphertext, 0, encrypted, iv.Length, ciphertext.Length);

        // 3️⃣ Upis šifrovanog fajla u X
        string targetPath = PrepareOutputPath(filePath, ".bin");
        File.WriteAllBytes(targetPath, encrypted);

        Console.WriteLine($"[CLIENT] Encrypted file stored at: {targetPath}");

        // 4️⃣ HASH nad šifratom (ako treba)
        string fileHash = "";
        if (hashAlgorithm == HashAlgorithmType.SHA256)
        {
            fileHash = SHA256Utils.ToHex(
                SHA256Utils.HashBytes(encrypted)
            );
        }

        // 5️⃣ Slanje serveru
        TcpSender.SendBytes(
            data: encrypted,
            originalFileName: Path.GetFileName(targetPath),
            encryptionAlgorithm: CryptoAlgorithm.LEA_PCBC.ToString(),
            fileType: "BINARY",
            hashAlgorithm: hashAlgorithm.ToString(),
            fileHash: fileHash
        );

        Console.WriteLine("[CLIENT] LEA-PCBC data sent.");
    }

    // =========================
    // PATH HELPER (X folder)
    // =========================
    private static string PrepareOutputPath(
        string originalPath,
        string extension
    )
    {
        string fileName = Path.GetFileName(originalPath) + extension;

        string targetDir = Path.GetFullPath(
            Path.Combine(
                AppContext.BaseDirectory,
                "..", "..", "..",
                "X"
            )
        );

        Directory.CreateDirectory(targetDir);

        return Path.Combine(targetDir, fileName);
    }
}
