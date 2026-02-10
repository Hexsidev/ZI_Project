using System;
using System.IO;

class Client
{
    // 🔐 Trenutno stanje klijenta
    private static CryptoAlgorithm currentAlgorithm = CryptoAlgorithm.FOURSQUARE;
    private static HashAlgorithmType currentHashAlgorithm = HashAlgorithmType.NONE;

    static void Main()
    {
        Console.Write("Enter server IP: ");
        ClientConfig.ServerIp = Console.ReadLine() ?? "";

        Console.Write("Enter server port: ");
        ClientConfig.ServerPort = int.Parse(Console.ReadLine() ?? "0");

        while (true)
        {
            Console.WriteLine("\n=== CLIENT MENU ===");
            Console.WriteLine($"Current encryption algorithm: {currentAlgorithm}");
            Console.WriteLine($"Current hash algorithm: {currentHashAlgorithm}");
            Console.WriteLine("1. Choose encryption algorithm");
            Console.WriteLine("2. Choose hash algorithm");
            Console.WriteLine("3. Enable FSW mode");
            Console.WriteLine("4. Choose file manually");
            Console.WriteLine("5. Exit");
            Console.Write("Choice: ");

            string choice = Console.ReadLine() ?? "";

            switch (choice)
            {
                case "1":
                    ChooseEncryptionAlgorithm();
                    break;

                case "2":
                    ChooseHashAlgorithm();
                    break;

                case "3":
                {
                    FolderWatcher fw =
                        new FolderWatcher(currentAlgorithm, currentHashAlgorithm);
                    fw.Start();
                    break;
                }

                case "4":
                {
                    Console.Write("Enter full file path: ");
                    string path = Console.ReadLine() ?? "";

                    if (File.Exists(path))
                        FileProcessor.Process(
                            path,
                            currentAlgorithm,
                            currentHashAlgorithm
                        );
                    else
                        Console.WriteLine("File not found.");
                    break;
                }

                case "5":
                    return;
            }
        }
    }

    // =========================
    // ENCRYPTION SELECTION
    // =========================
    private static void ChooseEncryptionAlgorithm()
    {
        Console.WriteLine("\nChoose encryption algorithm:");
        Console.WriteLine("1. Four-Square (text only)");
        Console.WriteLine("2. LEA-PCBC (binary safe)");
        Console.Write("Choice: ");

        string c = Console.ReadLine() ?? "";

        if (c == "1")
            currentAlgorithm = CryptoAlgorithm.FOURSQUARE;
        else if (c == "2")
            currentAlgorithm = CryptoAlgorithm.LEA_PCBC;

        Console.WriteLine($"[CLIENT] Encryption algorithm set to: {currentAlgorithm}");
    }

    // =========================
    // HASH SELECTION
    // =========================
    private static void ChooseHashAlgorithm()
    {
        Console.WriteLine("\nChoose hash algorithm:");
        Console.WriteLine("1. NONE");
        Console.WriteLine("2. SHA256");
        Console.Write("Choice: ");

        string c = Console.ReadLine() ?? "";

        if (c == "1")
            currentHashAlgorithm = HashAlgorithmType.NONE;
        else if (c == "2")
            currentHashAlgorithm = HashAlgorithmType.SHA256;

        Console.WriteLine($"[CLIENT] Hash algorithm set to: {currentHashAlgorithm}");
    }
}
