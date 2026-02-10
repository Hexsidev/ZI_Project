using System;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ZIShared.Models;

class TcpSender
{
    // =========================
    // SEND BYTES (binary-safe)
    // =========================
    public static void SendBytes(
        byte[] data,
        string originalFileName,
        string encryptionAlgorithm,
        string fileType,
        string hashAlgorithm,
        string fileHash
    )
    {
        FileHeader header = new FileHeader
        {
            OriginalFileName = originalFileName,
            FileSize = data.Length,
            CreatedAt = DateTime.Now,
            EncryptionAlgorithm = encryptionAlgorithm,
            FileType = fileType,
            HashAlgorithm = hashAlgorithm,
            FileHash = fileHash
        };

        SendInternal(header, data);
    }

    // =========================
    // SEND STRING (FSQ)
    // =========================
    public static void SendString(
        string data,
        string originalFileName,
        string encryptionAlgorithm,
        string fileType,
        string hashAlgorithm,
        string fileHash
    )
    {
        byte[] bytes = Encoding.ASCII.GetBytes(data);
        SendBytes(
            bytes,
            originalFileName,
            encryptionAlgorithm,
            fileType,
            hashAlgorithm,
            fileHash
        );
    }

    // =========================
    // INTERNAL TCP SEND
    // =========================
    private static void SendInternal(FileHeader header, byte[] data)
    {
        string headerJson = JsonSerializer.Serialize(header);
        byte[] headerBytes = Encoding.UTF8.GetBytes(headerJson);

        using TcpClient client =
            new TcpClient(ClientConfig.ServerIp, ClientConfig.ServerPort);

        using NetworkStream stream = client.GetStream();
        using BinaryWriter writer = new BinaryWriter(stream, Encoding.UTF8);

        writer.Write(headerBytes.Length);
        writer.Write(headerBytes);
        writer.Write(data);
    }
}
