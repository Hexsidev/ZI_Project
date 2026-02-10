using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using System.Text.Json;
using Foursquare;
using ZIShared;
using ZIShared.Models;

class Server
{
    // Demo ključevi – moraju se poklapati sa klijentom
    private const string FSQ_KEY1 = "keyword";
    private const string FSQ_KEY2 = "example";

    private static readonly byte[] LEA_KEY =
        Encoding.UTF8.GetBytes("0123456789ABCDEF"); // 128-bit

    public static void Start(int port)
    {
        TcpListener listener = new TcpListener(IPAddress.Any, port);
        listener.Start();

        Console.WriteLine($"[SERVER] Listening on port {port}...");

        while (true)
        {
            TcpClient client = listener.AcceptTcpClient();
            Task.Run(() => HandleClient(client));
        }
    }

    private static void HandleClient(TcpClient client)
    {
        try
        {
            using NetworkStream stream = client.GetStream();
            using BinaryReader reader = new BinaryReader(stream, Encoding.UTF8);

            // =========================
            // 1️⃣ HEADER LENGTH
            // =========================
            int headerLength = reader.ReadInt32();
            if (headerLength <= 0 || headerLength > 64_000)
                throw new InvalidOperationException("Invalid header length");

            // =========================
            // 2️⃣ HEADER JSON
            // =========================
            byte[] headerBytes = reader.ReadBytes(headerLength);
            if (headerBytes.Length != headerLength)
                throw new IOException("Incomplete header received");

            string headerJson = Encoding.UTF8.GetString(headerBytes);
            FileHeader header = JsonSerializer.Deserialize<FileHeader>(headerJson)
                ?? throw new InvalidOperationException("Header deserialization failed");

            Console.WriteLine($"[SERVER] Receiving file: {header.OriginalFileName}");
            Console.WriteLine($"[SERVER] Algorithm: {header.EncryptionAlgorithm}");
            Console.WriteLine($"[SERVER] Hash: {header.HashAlgorithm}");

            // =========================
            // 3️⃣ RECEIVE ENCRYPTED DATA
            // =========================
            if (header.FileSize < 0 || header.FileSize > 1_000_000_000)
                throw new InvalidOperationException("Invalid file size");

            byte[] encryptedData = new byte[header.FileSize];
            int totalRead = 0;

            while (totalRead < header.FileSize)
            {
                int read = reader.Read(
                    encryptedData,
                    totalRead,
                    (int)header.FileSize - totalRead
                );

                if (read == 0)
                    throw new IOException("Client disconnected before full file was received");

                totalRead += read;
            }

            Console.WriteLine($"[SERVER] Received {totalRead} bytes");

            // =========================
            // 4️⃣ HASH VERIFICATION (OVER CIPHERTEXT)
            // =========================
            if (header.HashAlgorithm == "SHA256" && !string.IsNullOrEmpty(header.FileHash))
            {
                byte[] dataForHash;

                if (header.EncryptionAlgorithm == "FOURSQUARE")
                {
                    // FOURSQUARE = ASCII ciphertext
                    string cipherText = Encoding.ASCII.GetString(encryptedData);
                    dataForHash = Encoding.ASCII.GetBytes(cipherText);
                }
                else
                {
                    // LEA-PCBC and other binary-safe algorithms
                    dataForHash = encryptedData;
                }

                byte[] computedHash = SHA256Utils.HashBytes(dataForHash);
                string computedHex = SHA256Utils.ToHex(computedHash);

                Console.WriteLine("[SERVER] Header hash   : " + header.FileHash);
                Console.WriteLine("[SERVER] Computed hash : " + computedHex);

                if (!string.Equals(
                        computedHex,
                        header.FileHash,
                        StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        "Ciphertext hash verification failed");
                }

                Console.WriteLine("[SERVER] Ciphertext hash verified ✔");
            }

            // =========================
            // 5️⃣ DECRYPT (ACCORDING TO HEADER)
            // =========================
            byte[] decryptedData;

            switch (header.EncryptionAlgorithm)
            {
                case "FOURSQUARE":
                    {
                        string cipherText = Encoding.ASCII.GetString(encryptedData);

                        if (cipherText.Length % 2 != 0)
                        {
                            Console.WriteLine(
                                "[SERVER] Invalid FOURSQUARE ciphertext length (odd). Skipping decryption.");
                            decryptedData = encryptedData;
                            break;
                        }

                        try
                        {
                            var cipher = new FoursquareCipher(FSQ_KEY1, FSQ_KEY2);
                            string plainText = cipher.Decrypt(cipherText);
                            decryptedData = Encoding.UTF8.GetBytes(plainText);
                        }
                        catch (Exception ex)
                        {
                            Console.WriteLine(
                                "[SERVER] FOURSQUARE decryption failed: " + ex.Message);
                            decryptedData = encryptedData;
                        }

                        break;
                    }

                case "LEA_PCBC":
                    {
                        var lea = new LEA(LEA_KEY);

    const int blockSize = 16;

    if (encryptedData.Length < blockSize * 2)
        throw new InvalidOperationException(
            "Ciphertext too short (need IV + at least one block)");

    // 1️⃣ IV = prvih 16 bajtova
    byte[] iv = new byte[blockSize];
    Buffer.BlockCopy(encryptedData, 0, iv, 0, blockSize);

    // 2️⃣ Ciphertext bez IV
    int ctLen = encryptedData.Length - blockSize;
    if (ctLen % blockSize != 0)
        throw new InvalidOperationException(
            "Ciphertext length is not a multiple of block size");

    byte[] ct = new byte[ctLen];
    Buffer.BlockCopy(encryptedData, blockSize, ct, 0, ctLen);

    // 3️⃣ PCBC dekripcija
    var pcbc = new PCBC(lea, iv);
    decryptedData = pcbc.Decrypt(ct);

    break;
                    }


                default:
                    throw new InvalidOperationException(
                        "Unsupported encryption algorithm");
            }

            // =========================
            // 6️⃣ WRITE OUTPUT
            // =========================
            Directory.CreateDirectory("Received");

            string outputPath = Path.Combine(
                "Received",
                "dekriptovano_" + header.OriginalFileName
            );

            File.WriteAllBytes(outputPath, decryptedData);

            Console.WriteLine($"[SERVER] File stored at: {outputPath}");
        }
        catch (Exception ex)
        {
            Console.WriteLine("[SERVER] Error: " + ex.Message);
        }
        finally
        {
            client.Close();
            Console.WriteLine("[SERVER] Client disconnected.");
        }
    }
}
