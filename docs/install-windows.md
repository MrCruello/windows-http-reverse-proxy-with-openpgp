# Installing on Windows

Windows 10, 11 or Server 2016 and later, 64-bit. This software has had no independent audit.

## Get the programs
Open the latest successful `ci` run on `main` under the repository's Actions tab and download `pgp-gateway-windows`: `pgp-gateway.exe` (gateway), `pgpgw.exe` (for users) and `SHA256SUMS.txt`. The programs are not code-signed. Compare `Get-FileHash <file>` with the checksum.

## Set up the gateway
In an **elevated** PowerShell, in the folder with `pgp-gateway.exe`:

```
.\pgp-gateway.exe setup --origin https://auth.example.com
.\pgp-gateway.exe add-app wiki --origin https://wiki.example.com --listen 127.0.0.1:7001 --upstream 127.0.0.1:3000
.\pgp-gateway.exe invite alice --admin
.\pgp-gateway.exe install
.\pgp-gateway.exe start
```

- `setup` prints the gateway fingerprint. Give it to your users by a route other than the website.
- `install` copies the program to `C:\Program Files\PgpGateway` and creates the service `PgpGateway`, running as `NT SERVICE\PgpGateway`.
- Data is in `C:\ProgramData\PgpGateway`, open only to Administrators, SYSTEM and the service. It holds the gateway key and its passphrase: keep backups of it just as private.
- The log is `gateway.log` in that folder.
- Every command that reads the data needs an elevated prompt.

Applications must listen on `127.0.0.1` only, or people can reach them without signing in.

**Do not let untrusted people log on to this machine.** Any program on it can connect to an application directly and claim to be any user, or connect to the gateway and get around its rate limit.

## Cloudflare Tunnel
Install `cloudflared` on the same machine, create a tunnel, and give each address its own port:

```yaml
ingress:
  - hostname: auth.example.com
    service: http://127.0.0.1:7000
  - hostname: wiki.example.com
    service: http://127.0.0.1:7001
  - service: http_status:404
```

In the Cloudflare dashboard set the minimum TLS version to 1.3 (the client requires it). Cloudflare ends TLS, so it can read all traffic, including session cookies.

## Users
```
pgpgw enroll https://auth.example.com --fingerprint <gateway fingerprint>
pgpgw login https://auth.example.com
```

Keys are kept in `%APPDATA%\pgpgw`, encrypted with the passphrase. A lost key or passphrase cannot be recovered: an administrator removes the user and invites them again.

## Administration
Sign in as an administrator and open `https://auth.example.com/.pgp-gateway/admin` to invite or remove users, grant access and read the audit log. Changes are accepted for 5 minutes after `pgpgw login`.

Applications are added and removed on the command line (`add-app`, `remove-app`), then `stop` and `start`.

If no administrator can sign in: `.\pgp-gateway.exe recover-admin alice`.

## Update or remove
To update, `stop`, copy the new `pgp-gateway.exe` over the one in `C:\Program Files\PgpGateway`, and `start`. `uninstall` removes the service and keeps the data.
