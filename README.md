# windows-http-reverse-proxy-with-openpgp

A reverse proxy for Windows where users sign in with OpenPGP v6 post-quantum keys. Design: [docs/plan.md](docs/plan.md).

**Not ready for use.** Enrollment and sign-in work. The reverse proxy, admin pages and Windows service are not written, and nothing has been audited.

## Try sign-in
Building needs Rust, Perl, a C compiler and libclang (on Windows also NASM and CMake).

On the gateway machine, with `cloudflared` sending `https://auth.example.com` to `http://127.0.0.1:7000`:

```
pgp-gateway setup --origin https://auth.example.com    # prints the gateway fingerprint
pgp-gateway invite alice                               # prints a one-time token
pgp-gateway run
```

On the user's machine:

```
pgpgw enroll https://auth.example.com --fingerprint <gateway fingerprint>
pgpgw login https://auth.example.com
```

`--data` (gateway) and `--home` (client) choose where files are kept. The gateway's key passphrase is stored beside its database, so restrict who can read that folder.
