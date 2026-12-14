using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SecretGate;

internal sealed record CachedSession(string Token, DateTimeOffset ExpiresAt);
internal sealed record ReadResult(string Value);
internal sealed record HealthResult(bool Initialized, bool RequiresMasterPassword);
internal sealed record NamesResult(string[] Names);
internal static class Client
{
    private static readonly HttpClient Http = MakeHttp();
    private static HttpClient MakeHttp()
    {
        var client = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
        { BaseAddress = new Uri(Server.Address), Timeout = TimeSpan.FromSeconds(20) };
        client.DefaultRequestHeaders.Add("X-SecretGate-Client", "1");
        return client;
    }
    internal static async Task<T> Request<T>(HttpMethod method, string path, string? token = null, object? body = null)
    {
        using var request = new HttpRequestMessage(method, path);
        if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (body is not null) request.Content = JsonContent.Create(body);
        else if (method == HttpMethod.Post) request.Content = JsonContent.Create(new { });
        using var response = await Http.SendAsync(request);
        if (!response.IsSuccessStatusCode)
        {
            string message = response.StatusCode switch
            {
                HttpStatusCode.Unauthorized => "Locked, expired, or incorrect credentials. Use a fresh Authenticator code.",
                HttpStatusCode.TooManyRequests => "Too many unlock attempts. Wait five minutes.",
                HttpStatusCode.NotFound => "Secret not found.",
                HttpStatusCode.Forbidden => "Access denied.",
                HttpStatusCode.Conflict => "The app restarted or was sealed. Close this dialog and unlock again with the master password.",
                _ => "The vault rejected this operation."
            };
            throw new GateException((int)response.StatusCode, message);
        }
        if (response.StatusCode == HttpStatusCode.NoContent) return default!;
        return await response.Content.ReadFromJsonAsync<T>() ?? throw new InvalidOperationException("Invalid API response.");
    }
    internal static void Save(UnlockResult result)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new CachedSession(result.Token, result.ExpiresAt));
        try
        {
            Directory.CreateDirectory(Program.DataDir);
            var protectedBytes = Dpapi.Protect(bytes);
            var temp = Program.CachePath + "." + Guid.NewGuid().ToString("N");
            try
            {
                File.WriteAllBytes(temp, protectedBytes);
                File.Move(temp, Program.CachePath, true);
            }
            finally { if (File.Exists(temp)) File.Delete(temp); }
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    internal static CachedSession Load()
    {
        if (!File.Exists(Program.CachePath)) throw new GateException(401, "Locked. Run SecretGate.exe unlock in your own desktop session.");
        byte[] bytes;
        try { bytes = Dpapi.Unprotect(File.ReadAllBytes(Program.CachePath)); }
        catch (CryptographicException)
        { throw new GateException(401, "The saved approval cannot be opened under this Windows session. Run SecretGate.exe unlock again."); }
        try
        {
            var session = JsonSerializer.Deserialize<CachedSession>(bytes) ?? throw new GateException(401, "Session unavailable.");
            if (DateTimeOffset.UtcNow >= session.ExpiresAt) throw new GateException(401, "Expired. Run SecretGate.exe unlock.");
            return session;
        }
        catch (JsonException)
        { throw new GateException(401, "The saved approval is invalid. Run SecretGate.exe unlock again."); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    internal static void SetTestAddress(Uri address) => Http.BaseAddress = address;
    internal static async Task<int> Run(string[] args, CachedSession? suppliedSession = null)
    {
        int separator = Array.IndexOf(args, "--");
        if (separator < 2 || separator + 1 >= args.Length || separator % 2 != 0)
            throw new ArgumentException("Use: run --secret ENV_NAME=secret.name [--secret ENV=other] -- executable arguments");
        var session = suppliedSession ?? Load();
        var start = new ProcessStartInfo(args[separator + 1])
        { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
          RedirectStandardInput = true, CreateNoWindow = true };
        var values = new Dictionary<string, string>();
        for (int i = 0; i < separator; i += 2)
        {
            if (args[i] != "--secret") throw new ArgumentException("Expected --secret.");
            int equals = args[i + 1].IndexOf('=');
            if (equals < 1) throw new ArgumentException("Expected ENV_NAME=secret.name.");
            string env = args[i + 1][..equals], name = args[i + 1][(equals + 1)..];
            if (!Regex.IsMatch(env, @"\A[A-Za-z_][A-Za-z0-9_]*\z")) throw new ArgumentException("Invalid environment variable name.");
            Vault.ValidateName(name);
            var result = await Request<ReadResult>(HttpMethod.Get, "/v1/secrets/" + Uri.EscapeDataString(name), session.Token);
            values.Add(env, result.Value);
        }
        foreach (var pair in values) start.Environment[pair.Key] = pair.Value;
        foreach (string arg in args[(separator + 2)..]) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start command.");
        process.StandardInput.Close();
        // Discard bytes rather than collecting them or attempting incomplete redaction.
        Task stdout = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
        Task stderr = process.StandardError.BaseStream.CopyToAsync(Stream.Null);
        await Task.WhenAll(stdout, stderr, process.WaitForExitAsync());
        Console.WriteLine($"Command finished with exit code {process.ExitCode}. Output suppressed.");
        return process.ExitCode;
    }
    internal static async Task EnsureServer()
    {
        try { await Request<JsonElement>(HttpMethod.Get, "/health"); return; }
        catch (HttpRequestException) { }
        var executable = Environment.ProcessPath ?? throw new InvalidOperationException("Executable unavailable.");
        Process.Start(new ProcessStartInfo(executable, "serve")
        { UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden, WorkingDirectory = AppContext.BaseDirectory });
        for (int i = 0; i < 40; i++)
        {
            await Task.Delay(250);
            try { await Request<JsonElement>(HttpMethod.Get, "/health"); return; }
            catch (HttpRequestException) { }
        }
        throw new InvalidOperationException("Could not start the local vault API. Check whether port 47321 is in use.");
    }
}

internal static class Dpapi
{
    [StructLayout(LayoutKind.Sequential)] private struct Blob { public int Length; public IntPtr Data; }
    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(ref Blob input, string? description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out Blob output);
    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptUnprotectData(ref Blob input, IntPtr description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out Blob output);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
    internal static byte[] Protect(byte[] bytes) => Transform(bytes, true);
    internal static byte[] Unprotect(byte[] bytes) => Transform(bytes, false);
    private static byte[] Transform(byte[] bytes, bool protect)
    {
        var input = new Blob { Length = bytes.Length, Data = Marshal.AllocHGlobal(bytes.Length) };
        Blob output = default;
        try
        {
            Marshal.Copy(bytes, 0, input.Data, bytes.Length);
            bool ok = protect ? CryptProtectData(ref input, null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out output)
                : CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out output);
            if (!ok) throw new CryptographicException("Windows session protection failed.");
            byte[] result = new byte[output.Length]; Marshal.Copy(output.Data, result, 0, result.Length); return result;
        }
        finally
        {
            for (int i = 0; i < input.Length; i++) Marshal.WriteByte(input.Data, i, 0);
            Marshal.FreeHGlobal(input.Data);
            if (output.Data != IntPtr.Zero)
            { for (int i = 0; i < output.Length; i++) Marshal.WriteByte(output.Data, i, 0); LocalFree(output.Data); }
        }
    }
}
