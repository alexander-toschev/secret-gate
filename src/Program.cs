using System.Security.AccessControl;
using System.Security.Principal;

namespace SecretGate;

internal static class Program
{
    internal static string DataDir => Path.Combine(AppContext.BaseDirectory, "data");
    internal static string DbPath => Path.Combine(DataDir, "vault.sgv");
    internal static string CachePath => Path.Combine(DataDir, "reader.session");
    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            string command = args.FirstOrDefault()?.ToLowerInvariant() ?? "desktop";
            if (command == "self-test") return SelfTest.Run().GetAwaiter().GetResult();
            if (command == "layout-test") { ApplicationConfiguration.Initialize(); return Desktop.TestLayout(); }
            if (command is "help" or "--help" or "-h")
            {
                Console.WriteLine("SecretGate: desktop | setup | unlock | manage | serve | status | list | lock | seal | run\n" +
                    "run --secret ENV_NAME=secret.name [--secret ENV=other] -- executable arguments\n" +
                    "No command prints secret values or tokens. Child output is suppressed.\n" +
                    "API: http://127.0.0.1:47321 (local clients only)"); return 0;
            }
            if (command == "serve") return Serve().GetAwaiter().GetResult();
            if (command == "run") return Client.Run(args[1..]).GetAwaiter().GetResult();
            if (command == "list")
            {
                var session = Client.Load();
                var result = Client.Request<NamesResult>(HttpMethod.Get, "/v1/secrets", session.Token).GetAwaiter().GetResult();
                foreach (string name in result.Names) Console.WriteLine(name);
                if (result.Names.Length == 0) Console.WriteLine("No secrets stored.");
                return 0;
            }
            if (command == "status")
            {
                var session = Client.Load();
                Client.Request<System.Text.Json.JsonElement>(HttpMethod.Get, "/v1/status", session.Token).GetAwaiter().GetResult();
                Console.WriteLine($"Unlocked until {session.ExpiresAt.ToLocalTime():yyyy-MM-dd HH:mm:ss zzz}."); return 0;
            }
            if (command is "lock" or "seal")
            {
                var session = Client.Load();
                Client.Request<object>(HttpMethod.Post, "/v1/" + command, session.Token).GetAwaiter().GetResult();
                File.Delete(CachePath); Console.WriteLine(command == "seal"
                    ? "Sealed. Session tokens revoked and remembered encryption key cleared."
                    : "Locked. Tokens revoked; code-only approval remains available until restart or seal."); return 0;
            }
            if (command == "list\\") throw new ArgumentException("Use list without a trailing backslash: SecretGate.exe list");
            if (command is not ("desktop" or "setup" or "unlock" or "manage")) throw new ArgumentException("Unknown command. Use help.");
            ProtectDirectory();
            ApplicationConfiguration.Initialize();
            if (command == "setup") return Desktop.Setup() ? 0 : 1;
            if (!File.Exists(DbPath) && !Desktop.Setup()) return 1;
            Client.EnsureServer().GetAwaiter().GetResult();
            var approved = Desktop.Unlock();
            if (approved is null) return 1;
            if (command is "desktop" or "manage") Desktop.Manage(approved);
            else Console.WriteLine("Temporary access approved. No token or secret was displayed.");
            return 0;
        }
        catch (GateException e) { Console.Error.WriteLine(e.Message); return e.Status == 401 ? 2 : 1; }
        catch (ArgumentException e) { Console.Error.WriteLine(e.Message); return 1; }
        catch (HttpRequestException)
        { Console.Error.WriteLine("The local SecretGate API is not running or cannot be reached. Run SecretGate.exe unlock, approve access in the native dialog, then retry."); return 2; }
        catch (TaskCanceledException)
        { Console.Error.WriteLine("The local SecretGate API did not respond in time. Retry; if it remains unavailable, restart SecretGate and unlock again."); return 2; }
        catch (UnauthorizedAccessException)
        { Console.Error.WriteLine("Windows denied access to SecretGate data. Run it under the Windows account used to set up the vault."); return 1; }
        catch (Exception)
        { Console.Error.WriteLine("Operation failed. Check the local API, database and file permissions. No secret values were logged."); return 1; }
    }
    internal static void ProtectDirectory()
    {
        Directory.CreateDirectory(DataDir);
        var acl = new DirectorySecurity(); acl.SetAccessRuleProtection(true, false);
        foreach (var sid in new[] { WindowsIdentity.GetCurrent().User!,
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) })
            acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(DataDir).SetAccessControl(acl);
    }
    private static async Task<int> Serve()
    {
        ProtectDirectory();
        using var instance = new FileStream(Path.Combine(DataDir, "server.lock"), FileMode.OpenOrCreate,
            FileAccess.ReadWrite, FileShare.None);
        using var vault = new Vault(DbPath);
        using var timer = new System.Threading.Timer(_ => vault.Sweep(), null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));
        await using var app = Server.Build(vault);
        Console.WriteLine("SecretGate API listening on loopback only; starts locked. No secret values are logged.");
        await app.RunAsync(); return 0;
    }
}
