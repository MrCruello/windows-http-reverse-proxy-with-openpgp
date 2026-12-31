# windows-http-reverse-proxy-with-openpgp

A reverse proxy for Windows where users sign in with OpenPGP v6 post-quantum keys. Design: [docs/plan.md](docs/plan.md).

**Not independently audited** (see [docs/security-review.md](docs/security-review.md)). Sign-in, the reverse proxy, the admin page and the Windows service work in tests; it has not been run behind a real Cloudflare Tunnel. To install: [docs/install-windows.md](docs/install-windows.md).

## Try it
Building needs Rust, Perl, a C compiler and libclang (on Windows also NASM and CMake).

On the gateway machine, with `cloudflared` sending `https://auth.example.com` to `http://127.0.0.1:7000`:

```
pgp-gateway setup --origin https://auth.example.com    # prints the gateway fingerprint
pgp-gateway invite alice                               # prints a one-time token
pgp-gateway add-app wiki --origin https://wiki.example.com --listen 127.0.0.1:7001 --upstream 127.0.0.1:3000
pgp-gateway run
```

Send `https://wiki.example.com` to `http://127.0.0.1:7001` in `cloudflared`. After the user has enrolled, `pgp-gateway grant alice wiki` lets them in and `revoke` takes it away. Restart `run` after `add-app` or `remove-app`.

The application gets `X-Gateway-User` and `X-Gateway-User-Id`. It must listen on loopback only, or people could reach it without the gateway.

On the user's machine:

```
pgpgw enroll https://auth.example.com --fingerprint <gateway fingerprint>
pgpgw login https://auth.example.com
```

`--data` (gateway) and `--home` (client) choose where files are kept. The gateway's key passphrase is stored beside its database, so restrict who can read that folder.
