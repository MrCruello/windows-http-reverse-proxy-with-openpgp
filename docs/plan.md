# Plan: pgp-gateway, a Windows reverse proxy with OpenPGP v6 post-quantum sign-in

## Context
You want something like [passkey-gateway](https://github.com/MrCruello/passkey-gateway), with passkeys replaced by OpenPGP v6 keys ([RFC 9580](https://www.rfc-editor.org/rfc/rfc9580.html) and [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.txt)). The user proves their identity by decrypting and signing a secret.

**Your choices:** helper CLI, high-level algorithms only, Cloudflare Tunnel only, Rust.

## The NSA recommendation
The latest item I found is the [Dec 30, 2026 joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) (NSA, CISA, NIST and others), following the Dec 2 NSA advisory. It asks to move off Ed25519, P-256 and other prime curves below P-384, and points national security systems to CNSA 2.0 (CNSA 1.0 until 2.0 is available).

I read the statement as reproduced by NIST. NSA's own pages and advisory PDF returned 403, so the CNSA 2.0 parameter sets (ML-KEM-1024, ML-DSA-87) come from secondary sources.

| Item | Setting |
|---|---|
| Keys | v6 only |
| Signatures | ML-DSA-87+Ed448 (ID 31) |
| Encryption | ML-KEM-1024+X448 (ID 36) |
| Hash | SHA-512 |
| Symmetric | AES-256-GCM (SEIPD v2) |
| Everything else | rejected, including Ed25519, X25519 and ML-*-65/768 |

**This follows the direction but is not CNSA 2.0 compliant:**
- RFC 9980 offers ML-KEM and ML-DSA only combined with a classical curve. CNSA 2.0 lists neither Ed448 nor X448.
- The key-combining step inside RFC 9980 is fixed to SHA3-256.
- The crypto libraries are not assumed to be FIPS validated.
- Cloudflare ends TLS, so it controls the TLS settings and can see all traffic, including session cookies. A PGP sign-in does not protect against that.

## Sign-in protocol
The CLI starts the login and talks to a pinned gateway address. It does **not** take a challenge pasted from a web page: a fake page could relay a real challenge, have you sign it, and take your session. This differs from the "paste" wording of the option you picked.

1. `pgpgw login https://auth.example.com` requests a challenge for the user's fingerprint.
2. The gateway builds {random 32-byte secret, origin, challenge id, expiry}, signs it with its own key and encrypts it to the user's key.
3. The CLI decrypts, checks the gateway signature against the key pinned at enrollment, and checks origin and expiry.
4. The CLI signs {secret, origin, challenge id} with the user's key and sends it back.
5. The gateway verifies and returns a one-time URL (60 s). The CLI opens it in the browser, which shows the account name, asks for confirmation and sets the session cookie.

Challenges are single use, expire in 2 minutes, and are rate limited. Unknown fingerprints get the same response shape as known ones.

**Enrollment:** an admin issues a one-time token. `pgpgw enroll` generates a passphrase-protected key, pins the gateway key (fingerprint confirmed by the user), and registers the public key through the same challenge.

## Gateway behaviour (taken from passkey-gateway's README)
- One sign-in port plus one port per app, all on `127.0.0.1`; unknown `Host` headers refused.
- Each app domain gets its own session through a one-time code.
- Sessions end after 12 h idle or 7 days; only token hashes are stored.
- Every request checks session, user, app and access. Revoking closes open WebSockets and streams.
- Client-sent `X-Gateway-*` and forwarding headers are stripped, then set by the gateway. `/.pgp-gateway/` is reserved. Protected responses are marked not cacheable.
- Admin actions need a signature from the last 5 minutes. Audit log.
- Windows service under its own limited account; data in `C:\ProgramData\PgpGateway` with a restricted ACL.
- Commands: `setup`, `install`, `uninstall`, `start`, `stop`, `run`, `recover-admin`, `version`.

## Layout
Cargo workspace at the repository root:

| Crate | Contents |
|---|---|
| `crates/protocol` | challenge and response formats, algorithm policy |
| `crates/gateway` | `auth`, `proxy`, `store` (SQLite), `web`, `winsvc` |
| `crates/cli` | `pgpgw`: enroll, login |

Libraries: `sequoia-openpgp` 2.6 (LGPL-2.0-or-later) with the OpenSSL backend, `tokio`, `hyper`, `rusqlite`, `windows-service`, `clap`.

Sequoia supports post-quantum keys with its OpenSSL and RustCrypto backends, not Windows CNG. Do not go below 2.6.0: recent releases include security fixes. If the licence or the Windows build is a problem, the fallback is `rpgp` 0.23.1 (MIT/Apache).

## Order of work
1. **Feasibility check.** Generate both key types, then encrypt, sign, decrypt and verify, on Linux and on Windows. Settles the OpenSSL build and AES-GCM support. Stop and report if it fails.
2. `protocol` crate with the strict policy, tests first.
3. Challenge, enrollment, sessions and the CLI.
4. Reverse proxy, including WebSocket and streaming.
5. Admin pages, audit log, Windows service, installer docs and `cloudflared` setup.

## Verification
- `cargo test`: reject v4 keys, Ed25519, 65/768, SHA-256 signatures, a signature with one bad half, replayed or expired challenges, wrong origin, forged gateway signature.
- End to end with Playwright: enroll, log in, reach a test upstream, spoof identity headers, revoke access while a WebSocket is open.
- Windows: build, install the service, check the data folder ACL, run the end-to-end login. This container is Linux, so it needs a Windows CI runner (GitHub repository) or your Windows computer.
- Security review of the auth and proxy code before release.
- A real Cloudflare Tunnel test needs your domain and account. I will write the steps; you run them.

## Limits
- Keys are files protected by a passphrase. No hardware token support is planned.
- Signing in needs the CLI on that computer.
- No native app or API clients, and HTTP/WebSocket only, as in the original.
- No independent audit.

## Feasibility check results
`crates/protocol/tests/feasibility.rs` creates v6 ML-DSA-87+Ed448 and ML-KEM-1024+X448 keys with passphrase-protected secrets, then signs (SHA-512), encrypts (AES-256-GCM, SEIPD v2), decrypts and verifies.

- Needs OpenSSL 3.5 or newer for ML-KEM and ML-DSA, so OpenSSL is built from source (`openssl-sys` with `vendored`). `Cargo.lock` records the version.
- Building needs Perl, a C compiler and libclang; on Windows also NASM.
- CI runs the test on Linux and Windows.

## Step 3 notes
- Challenges use anonymous recipients, and an unknown fingerprint gets a challenge to a throwaway key, so the reply does not show who is enrolled.
- The gateway unlocks its signing key once at startup.
- Its passphrase is a file beside the database. Step 5 must restrict the folder (or protect the file with Windows DPAPI).
- Invites are issued with `pgp-gateway invite` until the admin pages exist.
- Per-app sessions through a one-time code arrive with the proxy in step 4.

## Step 4 notes
- Application and upstream addresses must be loopback: the hop to the application is plain HTTP.
- Application sessions end with the sign-in session they came from; using an application keeps it from going idle.
- Revoking access closes open responses and WebSockets within about 2 seconds.
- Protected responses get `Cache-Control: no-store`, replacing whatever the application sent.
- WebSockets must come from the application's own origin. Other cross-site request protection is left to the application.
- Adding or removing an application needs a restart.

## Step 5 notes
- The admin page manages users and access and shows the audit log. Applications are added on the command line, because a new one needs a restart.
- `setup` locks the data folder before writing secrets and refuses an existing folder with content. `install` refuses a folder not owned by Administrators or SYSTEM.
- The passphrase file is protected by the folder permissions only; DPAPI is not used.
