
namespace ZIShared
{
    public static class SHA256Utils
{
    public static byte[] HashBytes(byte[] data)
    {
        var s = new SHA256();
        s.Write(data);
        return s.Sum256();
    }

    public static byte[] HashString(string s) =>
        HashBytes(System.Text.Encoding.UTF8.GetBytes(s));

    public static byte[] HashFile(string path)
    {
        var sha = new SHA256();
        using var fs = File.OpenRead(path);

        byte[] buf = new byte[32 * 1024];
        int n;
        while ((n = fs.Read(buf, 0, buf.Length)) > 0)
            sha.Write(buf, 0, n);

        return sha.Sum256();
    }

    public static string ToHex(byte[] hash) =>
        BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();

    public static bool Verify(byte[] a, byte[] b)
    {
        if (a.Length != b.Length) return false;
        for (int i = 0; i < a.Length; i++)
            if (a[i] != b[i]) return false;
        return true;
    }
}

}
