using System;
using System.IO;
using System.Threading;
using ZIShared;

class FolderWatcher
{
    private readonly CryptoAlgorithm algorithm;
    private readonly HashAlgorithmType hashAlgorithm;
    private FileSystemWatcher? watcher;

    public FolderWatcher(
        CryptoAlgorithm algorithm,
        HashAlgorithmType hashAlgorithm
    )
    {
        this.algorithm = algorithm;
        this.hashAlgorithm = hashAlgorithm;
    }

    public void Start()
    {
        string targetPath = Path.GetFullPath(
            Path.Combine(
                AppContext.BaseDirectory,
                "..", "..", "..",
                "Target"
            )
        );

        Directory.CreateDirectory(targetPath);

        watcher = new FileSystemWatcher(targetPath);
        watcher.Filter = "*.*";
        watcher.NotifyFilter =
            NotifyFilters.FileName | NotifyFilters.Size;

        watcher.Created += OnFileDetected;
        watcher.Changed += OnFileDetected;

        watcher.EnableRaisingEvents = true;

        Console.WriteLine($"[FSW] Watching: {targetPath}");
        Console.WriteLine("[FSW] Press ENTER to stop FSW mode");
        Console.ReadLine();

        watcher.Dispose();
    }

    private void OnFileDetected(object sender, FileSystemEventArgs e)
    {
        if (e.Name!.EndsWith(".tmp"))
            return;

        if (!WaitForFile(e.FullPath))
            return;

        Console.WriteLine($"[FSW] Processing: {e.Name}");

        FileProcessor.Process(
            e.FullPath,
            algorithm,
            hashAlgorithm
        );
    }

    private bool WaitForFile(string path)
    {
        for (int i = 0; i < 10; i++)
        {
            try
            {
                using FileStream fs = File.Open(
                    path,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.None
                );
                return true;
            }
            catch
            {
                Thread.Sleep(300);
            }
        }
        return false;
    }
}
