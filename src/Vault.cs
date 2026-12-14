using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace SecretGate;

internal interface IClock { DateTimeOffset UtcNow { get; } long Tick { get; } }
internal sealed class Clock : IClock
{
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
    public long Tick => Environment.TickCount64;
}
internal sealed class GateException(int status, string message) : Exception(message)
{ public int Status { get; } = status; }
internal sealed record UnlockRequest(string Password, string Code, int Minutes = 60);
internal sealed record UnlockResult(string Token, string AdminToken, DateTimeOffset ExpiresAt);
internal sealed record SecretRequest(string Value);

internal sealed class Vault : IDisposable
{
    private readonly object sync = new();
    private readonly string path;
    private readonly IClock clock;
    private byte[]? key;
    private byte[]? armedKey;
    private string? readerHash, adminHash;
    private long deadline;
    private DateTimeOffset expires;
    private long attemptWindow;
    private int attempts;
    internal Vault(string path, IClock? clock = null) { this.path = path; this.clock = clock ?? new Clock(); }
    internal bool Initialized => File.Exists(path);
    internal bool RequiresMasterPassword { get { lock (sync) return armedKey is null; } }
    internal static void Create(string path, string password, string seed, string code, DateTimeOffset now)
    {
        if (password.Length < 16 || password.Length > 1024) throw new GateException(400, "Use a master password of 16–1024 characters.");
        if (Crypto.VerifyTotp(seed, code, -1, now) < 0) throw new GateException(401, "Authenticator code is incorrect.");
        byte[] salt = RandomNumberGenerator.GetBytes(32), key = Crypto.Derive(password, salt);
        try { Crypto.Write(path, key, salt, new VaultData { TotpSeed = seed }, create: true); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal UnlockResult Unlock(UnlockRequest request)
    {
        lock (sync)
        {
            if (!Initialized) throw new GateException(409, "Run SecretGate.exe setup first.");
            if (request.Minutes < 1 || request.Minutes > 60 || request.Password is null || request.Password.Length > 1024 || request.Code is null)
                throw new GateException(400, "Invalid unlock request; maximum lifetime is 60 minutes.");
            if (clock.Tick - attemptWindow >= 300_000) { attempts = 0; attemptWindow = clock.Tick; }
            if (attempts >= 5) throw new GateException(429, "Too many unlock attempts. Wait five minutes.");
            if (attempts == 0) attemptWindow = clock.Tick;
            attempts++;
            if (request.Password.Length == 0 && armedKey is null)
                throw new GateException(409, "Master password required after restart or seal.");
            byte[] candidate = request.Password.Length == 0 ? armedKey!.ToArray()
                : Crypto.Derive(request.Password, Crypto.Salt(path));
            try
            {
                VaultData data;
                try { data = Crypto.Read(path, candidate); }
                catch (CryptographicException) { throw new GateException(401, "Unlock failed."); }
                long used = Crypto.VerifyTotp(data.TotpSeed, request.Code, data.LastTotpStep, clock.UtcNow);
                if (used < 0) throw new GateException(401, "Unlock failed. Use a fresh Authenticator code.");
                data.LastTotpStep = used;
                Crypto.Write(path, candidate, Crypto.Salt(path), data);
                if (armedKey is not null) CryptographicOperations.ZeroMemory(armedKey);
                armedKey = candidate.ToArray();
                Clear(); key = candidate; candidate = [];
                var reader = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                var admin = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                readerHash = Hash(reader); adminHash = Hash(admin);
                deadline = clock.Tick + request.Minutes * 60_000L;
                expires = clock.UtcNow.AddMinutes(request.Minutes);
                attempts = 0;
                return new(reader, admin, expires);
            }
            finally { CryptographicOperations.ZeroMemory(candidate); }
        }
    }
    internal static string Hash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
    private void Check(string token, bool admin = false)
    {
        if (key is not null && (clock.Tick >= deadline || clock.UtcNow >= expires)) Clear();
        if (key is null || token.Length != 64) throw new GateException(401, "Locked or expired. Run SecretGate.exe unlock.");
        string hash = Hash(token);
        if (admin ? hash != adminHash : hash != readerHash && hash != adminHash)
            throw new GateException(403, "Access denied.");
    }
    internal object Status(string token)
    { lock (sync) { Check(token); return new { unlocked = true, expiresAt = expires }; } }
    internal static void ValidateName(string name)
    {
        if (!Regex.IsMatch(name, @"\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\z", RegexOptions.CultureInvariant))
            throw new GateException(400, "Names must be 1–128 ASCII letters, digits, dots, hyphens or underscores.");
    }
    internal string Read(string token, string name)
    {
        lock (sync)
        {
            Check(token); ValidateName(name);
            var data = Crypto.Read(path, key!);
            if (!data.Secrets.TryGetValue(name, out var value)) throw new GateException(404, "Secret not found.");
            return value;
        }
    }
    internal string[] List(string token)
    {
        lock (sync)
        {
            Check(token);
            return Crypto.Read(path, key!).Secrets.Keys.OrderBy(name => name, StringComparer.Ordinal).ToArray();
        }
    }
    internal void Put(string token, string name, string value)
    {
        lock (sync)
        {
            Check(token, admin: true); ValidateName(name);
            if (value is null || Encoding.UTF8.GetByteCount(value) > 1_048_576) throw new GateException(400, "Secret exceeds 1 MiB.");
            var data = Crypto.Read(path, key!); data.Secrets[name] = value;
            Crypto.Write(path, key!, Crypto.Salt(path), data);
        }
    }
    internal void Revoke(string token) { lock (sync) { Check(token); Clear(); } }
    internal void Seal(string token) { lock (sync) { Check(token); Clear(); ClearArmedKey(); } }
    internal void Sweep() { lock (sync) { if (key is not null && (clock.Tick >= deadline || clock.UtcNow >= expires)) Clear(); } }
    private void Clear()
    { if (key is not null) CryptographicOperations.ZeroMemory(key); key = null; readerHash = adminHash = null; }
    private void ClearArmedKey()
    { if (armedKey is not null) CryptographicOperations.ZeroMemory(armedKey); armedKey = null; }
    public void Dispose() { lock (sync) { Clear(); ClearArmedKey(); } }
}
