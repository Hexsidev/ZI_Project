namespace ZIShared.Models
{
    public class FileHeader
    {
        public string OriginalFileName { get; set; } = "";
        public long FileSize { get; set; }
        public DateTime CreatedAt { get; set; }

        public string EncryptionAlgorithm { get; set; } = "";
        public string FileType { get; set; } = "";
        public string HashAlgorithm { get; set; } = "";

        public string FileHash { get; set; } = "";
    }
}
