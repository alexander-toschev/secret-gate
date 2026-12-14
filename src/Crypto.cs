using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SecretGate;

internal sealed class VaultData
{
    public required string TotpSeed { get; set; }
    public long LastTotpStep { get; set; } = -1;
    public Dictionary<string, string> Secrets { get; set; } = new(StringComparer.Ordinal);
}

internal static class Crypto
{
    internal const int Iterations = 600_000;
    internal const int MaxFileSize = 16 * 1024 * 1024;
    private static readonly byte[] Magic = "SGV1"u8.ToArray();

    internal static byte[] Derive(string password, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, 32);

    internal static byte[] Salt(string path)
    {
        using var f = File.OpenRead(path);
        if (f.Length < 64 || f.Length > MaxFileSize) throw new CryptographicException("Invalid database.");
        byte[] header = new byte[36];
        f.ReadExactly(header);
        if (!header.AsSpan(0, 4).SequenceEqual(Magic)) throw new CryptographicException("Invalid database.");
        return header[4..36];
    }

    internal static VaultData Read(string path, byte[] key)
    {
        _ = Salt(path);
        byte[] file = File.ReadAllBytes(path);
        byte[] clear = new byte[file.Length - 64];
        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(file.AsSpan(36, 12), file.AsSpan(64), file.AsSpan(48, 16), clear, file.AsSpan(0, 36));
            return JsonSerializer.Deserialize<VaultData>(clear) ?? throw new CryptographicException("Invalid database.");
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    internal static void Write(string path, byte[] key, byte[] salt, VaultData data, bool create = false)
    {
        byte[] clear = JsonSerializer.SerializeToUtf8Bytes(data);
        try
        {
            if (clear.Length + 64 > MaxFileSize) throw new InvalidOperationException("Database size limit reached.");
            byte[] file = new byte[clear.Length + 64];
            Magic.CopyTo(file, 0); salt.CopyTo(file, 4);
            RandomNumberGenerator.Fill(file.AsSpan(36, 12));
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(file.AsSpan(36, 12), clear, file.AsSpan(64), file.AsSpan(48, 16), file.AsSpan(0, 36));
            var parent = Path.GetDirectoryName(Path.GetFullPath(path))!;
            Directory.CreateDirectory(parent);
            var tmp = Path.Combine(parent, "." + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                using (var f = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                    4096, FileOptions.WriteThrough)) { f.Write(file); f.Flush(true); }
                if (create) File.Move(tmp, path, false);
                else File.Replace(tmp, path, null);
            }
            finally { if (File.Exists(tmp)) File.Delete(tmp); }
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    internal static string NewSeed() => Base32(RandomNumberGenerator.GetBytes(20));
    internal static string Base32(byte[] bytes)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var result = new StringBuilder(); int buffer = 0, bits = 0;
        foreach (byte b in bytes)
        {
            buffer = (buffer << 8) | b; bits += 8;
            while (bits >= 5) { bits -= 5; result.Append(alphabet[(buffer >> bits) & 31]); }
        }
        if (bits > 0) result.Append(alphabet[(buffer << (5 - bits)) & 31]);
        return result.ToString();
    }

    internal static byte[] Decode32(string value)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var bytes = new List<byte>(); int buffer = 0, bits = 0;
        foreach (char c in value)
        {
            int v = alphabet.IndexOf(c); if (v < 0) throw new CryptographicException("Invalid authenticator.");
            buffer = (buffer << 5) | v; bits += 5;
            if (bits >= 8) { bits -= 8; bytes.Add((byte)(buffer >> bits)); }
        }
        return bytes.ToArray();
    }

    internal static string Totp(string seed, long step)
    {
        byte[] key = Decode32(seed); byte[] counter = BitConverter.GetBytes(step);
        if (BitConverter.IsLittleEndian) Array.Reverse(counter);
        try
        {
            var hash = HMACSHA1.HashData(key, counter); int off = hash[^1] & 15;
            int n = ((hash[off] & 127) << 24) | (hash[off + 1] << 16) | (hash[off + 2] << 8) | hash[off + 3];
            return (n % 1_000_000).ToString("D6", System.Globalization.CultureInfo.InvariantCulture);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal static long VerifyTotp(string seed, string code, long lastStep, DateTimeOffset now)
    {
        if (code.Length != 6 || code.Any(c => c < '0' || c > '9')) return -1;
        long step = now.ToUnixTimeSeconds() / 30;
        for (long candidate = step - 1; candidate <= step + 1; candidate++)
            if (candidate > lastStep && CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(Totp(seed, candidate)), Encoding.ASCII.GetBytes(code))) return candidate;
        return -1;
    }
}
