# SecretGate

SecretGate is a local Windows vault for command-line tools and coding agents.
You approve temporary access in a desktop dialog. The command-line runner
passes selected values to a trusted child process as environment variables
and discards its standard output and error.

**An approval grants read access to the entire vault.** Other processes
running as the same Windows user may also use that session. See the
[security model](SECURITY.md) before storing credentials.

## Build and test

Use Windows, PowerShell and the .NET 10 SDK specified in [global.json](global.json).
Run these commands from the repository root.

```powershell
dotnet build -c Release
.\bin\Release\net10.0-windows\SecretGate.exe self-test
```

The self-test uses synthetic data, a temporary vault and a loopback server.
It checks encryption, session expiry, revocation, API permissions and the runner.

## Install and set up

Publish to a new, private directory outside the checkout. This example builds
a self-contained executable for 64-bit Windows.

```powershell
$app = Join-Path $env:LOCALAPPDATA 'SecretGate'
dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o $app
Set-Location $app
.\SecretGate.exe setup
```

1. Choose a master password of at least 16 characters. Store it safely offline.
2. Follow the dialog to enroll a time-based authenticator and confirm setup.
3. Run `.\SecretGate.exe manage` and approve with a fresh code. Save a
   non-sensitive test value under the name `example.secret`.

The vault lives in `data\vault.sgv` next to the executable. Keep this directory
out of source control and release archives. Back up the encrypted vault
before upgrading. Losing the password or authenticator can prevent recovery.
Importing UTF-8 files leaves the original files in place.

## Run a command

From the installation directory, check the active session and try a command
that only checks whether the variable exists.

```powershell
.\SecretGate.exe status
.\SecretGate.exe list
.\SecretGate.exe run --secret EXAMPLE_KEY=example.secret -- cmd.exe /d /c "if not defined EXAMPLE_KEY exit /b 1"
.\SecretGate.exe seal
```

The runner reports the exit code. Repeat `--secret ENV=name` before `--` for
additional variables. Use `list` only where printing secret names is acceptable.

| Command | Effect |
| --- | --- |
| `unlock` | Approve a new session for up to 60 minutes, revoking the previous one. |
| `manage` | Approve access and open the vault editor. This is also the default action. |
| `lock` | Revoke the session. The server retains the key for code-only approval. |
| `seal` | Revoke the session and clear the remembered key. The next approval requires the master password and a fresh code. |

Both `lock` and `seal` require an active session. After expiry or a lock,
approve again before using `seal`. Restarting the background server also
clears the remembered key.
