# Security model

Use SecretGate on a trusted Windows desktop. It encrypts names and values
at rest with AES-256-GCM. The encryption key is derived from the master
password using PBKDF2-HMAC-SHA256 with 600,000 iterations.
The authenticator code gates application access. It does not contribute
to the encryption key of a copied vault.

## Trust boundaries

- The background server listens on `127.0.0.1:47321`. The API uses local
  HTTP. Keep the port private and avoid running untrusted local software.
- The reader session is cached with Windows DPAPI. Treat every process
  running under your account as trusted while access is active.
- Expiration blocks new reads. The server keeps a key in memory for later
  code-only approvals until you seal the vault or the server exits.
- A child process can copy values to files, send them over the network or
  pass them to descendants. Output suppression cannot prevent this.
  Revoking access cannot recall values already delivered.

## Reporting a vulnerability

Use **Security → Report a vulnerability** on GitHub if private reporting
is enabled. Otherwise, open an issue requesting a private contact channel
without disclosing the vulnerability. Use synthetic data in reports.
Never attach vault files, session caches, enrollment material or credentials.
