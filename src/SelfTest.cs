using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;

namespace SecretGate;

internal sealed class TestClock : IClock
{
    public DateTimeOffset UtcNow { get; set; } = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
    public long Tick { get; set; } = 1_000_000;
    public void Advance(int seconds) { UtcNow = UtcNow.AddSeconds(seconds); Tick += seconds * 1000L; }
}
internal static class SelfTest
{
    private static int passed;
    private static void Check(bool value, string label)
    { if (!value) throw new InvalidOperationException("FAILED: " + label); passed++; Console.WriteLine("PASS: " + label); }
    private static void Reject(Action action, int code, string label)
    {
        try { action(); } catch (GateException e) { Check(e.Status == code, label); return; }
        throw new InvalidOperationException("FAILED: " + label);
    }
    internal static async Task<int> Run()
    {
        var dir = Path.Combine(Path.GetTempPath(), "SecretGate-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "test.sgv");
            var clock = new TestClock();
            string seed = Crypto.Base32(Encoding.ASCII.GetBytes("12345678901234567890"));
            Check(Crypto.Totp(seed, 1) == "287082", "RFC 6238 SHA-1 vector");
            const string password = "Dummy-Testing-Password-Only-2026";
            string Code() => Crypto.Totp(seed, clock.UtcNow.ToUnixTimeSeconds() / 30);
            Vault.Create(path, password, seed, Code(), clock.UtcNow);
            using var vault = new Vault(path, clock);
            Check(vault.RequiresMasterPassword, "restart begins sealed");
            Reject(() => vault.Unlock(new("", Code())), 409, "code alone cannot unlock before first master password");
            Reject(() => vault.Unlock(new("wrong", Code())), 401, "wrong password rejected");
            Reject(() => vault.Unlock(new(password, "bad")), 401, "malformed OTP rejected");
            Reject(() => vault.Unlock(new(password, Code(), 61)), 400, "lifetime above one hour rejected");
            var session = vault.Unlock(new(password, Code(), 1));
            Check(!vault.RequiresMasterPassword, "successful initial approval remembers key in memory");
            Reject(() => vault.Unlock(new(password, Code())), 401, "OTP replay rejected");
            const string dummy = "dummy-value-DO-NOT-PRINT-983424";
            vault.Put(session.AdminToken, "dummy.secret", dummy);
            Check(vault.Read(session.Token, "dummy.secret") == dummy, "authorized read round trip");
            Check(vault.List(session.Token).SequenceEqual(new[] { "dummy.secret" }), "listing returns names only");
            Reject(() => vault.List(new string('0', 64)), 403, "listing rejects forged token");
            Reject(() => vault.Put(session.Token, "dummy.secret", "x"), 403, "reader cannot write");
            Reject(() => vault.Read(new string('0', 64), "dummy.secret"), 403, "forged token rejected");
            Reject(() => vault.Read(session.Token, "../data"), 400, "path traversal rejected");
            string disk = Encoding.Latin1.GetString(File.ReadAllBytes(path));
            Check(!disk.Contains(dummy) && !disk.Contains("dummy.secret") && !disk.Contains(seed), "values, names and TOTP seed encrypted on disk");
            byte[] key = Crypto.Derive(password, Crypto.Salt(path));
            var damaged = Path.Combine(dir, "damaged.sgv"); byte[] bytes = File.ReadAllBytes(path); bytes[^1] ^= 1; File.WriteAllBytes(damaged, bytes);
            bool tamper = false;
            try { Crypto.Read(damaged, key); } catch (CryptographicException) { tamper = true; }
            finally { CryptographicOperations.ZeroMemory(key); }
            Check(tamper, "modified ciphertext fails authentication");
            clock.Advance(61); vault.Sweep();
            Reject(() => vault.Read(session.Token, "dummy.secret"), 401, "expired token rejected");
            Reject(() => vault.List(session.Token), 401, "listing rejects expired token");
            var next = vault.Unlock(new("", Code(), 1));
            Check(vault.Read(next.Token, "dummy.secret") == dummy, "fresh code alone grants access after token expiry");
            Reject(() => vault.Unlock(new("", Code())), 401, "code-only approval still rejects OTP replay");
            using (var restarted = new Vault(path, clock))
            {
                Check(restarted.RequiresMasterPassword, "key is not persisted across app instances");
                Reject(() => restarted.Unlock(new("", Code())), 409, "new app instance rejects code-only approval");
            }
            clock.UtcNow = clock.UtcNow.AddDays(-1); clock.Tick += 60_000;
            Reject(() => vault.Read(next.Token, "dummy.secret"), 401, "clock rollback cannot extend lifetime");
            clock.UtcNow = DateTimeOffset.FromUnixTimeSeconds(1_800_000_180); clock.Tick += 300_000;
            var final = vault.Unlock(new(password, Code()));
            vault.Revoke(final.Token);
            Check(!vault.RequiresMasterPassword, "ordinary lock preserves code-only approval");
            Reject(() => vault.Read(final.Token, "dummy.secret"), 401, "explicit lock revokes access");
            for (int i = 0; i < 5; i++) Reject(() => vault.Unlock(new(password, "bad")), 401, "invalid OTP counted " + (i + 1));
            Reject(() => vault.Unlock(new(password, Code())), 429, "unlock attempts rate limited");
            clock.Advance(301);
            var apiSession = vault.Unlock(new(password, Code()));
            // A loopback ephemeral port is obtained then used only for this isolated test.
            var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0); listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port; listener.Stop();
            await using var app = Server.Build(vault, port); await app.StartAsync();
            try
            {
                using var http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{port}") };
                using var noHeader = await http.GetAsync("/health"); Check(noHeader.StatusCode == HttpStatusCode.Forbidden, "API requires client header");
                http.DefaultRequestHeaders.Add("X-SecretGate-Client", "1");
                using var unauth = await http.GetAsync("/v1/secrets/dummy.secret"); Check(unauth.StatusCode == HttpStatusCode.Unauthorized, "API rejects unauthenticated reads");
                using var noList = await http.GetAsync("/v1/secrets"); Check(noList.StatusCode == HttpStatusCode.Unauthorized, "API rejects unauthenticated listing");
                http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", apiSession.Token);
                var read = await http.GetFromJsonAsync<ReadResult>("/v1/secrets/dummy.secret"); Check(read?.Value == dummy, "API authorized read");
                var names = await http.GetFromJsonAsync<NamesResult>("/v1/secrets");
                Check(names?.Names.SequenceEqual(new[] { "dummy.secret" }) == true, "API lists names without values");
                using var put = await http.PutAsJsonAsync("/v1/secrets/dummy.secret", new SecretRequest("x")); Check(put.StatusCode == HttpStatusCode.Forbidden, "API denies reader writes");
                http.DefaultRequestHeaders.Add("Origin", "https://untrusted.example");
                using var cross = await http.GetAsync("/v1/secrets/dummy.secret"); Check(cross.StatusCode == HttpStatusCode.Forbidden, "browser origins blocked");
                http.DefaultRequestHeaders.Remove("Origin");
                http.DefaultRequestHeaders.Host = "untrusted.example:" + port;
                using var host = await http.GetAsync("/health"); Check(host.StatusCode == HttpStatusCode.Forbidden, "DNS rebinding Host rejected");
                http.DefaultRequestHeaders.Host = null;
                using var renew = await http.PostAsJsonAsync("/v1/renew", new { }); Check(renew.StatusCode == HttpStatusCode.NotFound, "no token renewal endpoint");
                Client.SetTestAddress(new Uri($"http://127.0.0.1:{port}"));
                var savedOutput = Console.Out;
                using var captured = new StringWriter();
                int childExit;
                try
                {
                    Console.SetOut(captured);
                    childExit = await Client.Run(["--secret", "SECRET_GATE_TEST=dummy.secret", "--",
                        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe"), "/d", "/c",
                        "if defined SECRET_GATE_TEST (echo %SECRET_GATE_TEST% & echo %SECRET_GATE_TEST% 1>&2 & exit /b 7) else (exit /b 8)"],
                        new CachedSession(apiSession.Token, apiSession.ExpiresAt));
                }
                finally { Console.SetOut(savedOutput); }
                Check(childExit == 7, "runner injects environment and preserves exit code");
                Check(!captured.ToString().Contains(dummy) && captured.ToString().Contains("Output suppressed"), "runner never prints child secret output");
                using var revoke = await http.PostAsJsonAsync("/v1/lock", new { }); Check(revoke.StatusCode == HttpStatusCode.NoContent, "API lock succeeds");
                using var after = await http.GetAsync("/v1/secrets/dummy.secret"); Check(after.StatusCode == HttpStatusCode.Unauthorized, "API rejects revoked token");
                clock.Advance(31);
                var codeOnly = await http.PostAsJsonAsync("/v1/unlock", new UnlockRequest("", Code()));
                var approved = await codeOnly.Content.ReadFromJsonAsync<UnlockResult>();
                Check(codeOnly.IsSuccessStatusCode && approved is not null, "API accepts fresh code-only approval while armed");
                http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", approved!.Token);
                using var seal = await http.PostAsJsonAsync("/v1/seal", new { });
                Check(seal.StatusCode == HttpStatusCode.NoContent && vault.RequiresMasterPassword, "seal clears remembered key");
                using var sealedRead = await http.GetAsync("/v1/secrets/dummy.secret");
                Check(sealedRead.StatusCode == HttpStatusCode.Unauthorized, "seal revokes tokens");
                Reject(() => vault.Unlock(new("", Code())), 409, "seal requires master password again");
            }
            finally { await app.StopAsync(); }
            byte[] protectedBytes = Dpapi.Protect(Encoding.UTF8.GetBytes(dummy));
            byte[] unprotected = Dpapi.Unprotect(protectedBytes);
            Check(Encoding.UTF8.GetString(unprotected) == dummy && !Encoding.Latin1.GetString(protectedBytes).Contains(dummy), "Windows DPAPI token protection round trip");
            CryptographicOperations.ZeroMemory(unprotected);
            Console.WriteLine($"All {passed} security checks passed using dummy data only.");
            return 0;
        }
        finally
        {
            // Only this newly created test directory is eligible for cleanup.
            if (Path.GetFileName(dir).StartsWith("SecretGate-test-", StringComparison.Ordinal)) Directory.Delete(dir, true);
        }
    }
}
