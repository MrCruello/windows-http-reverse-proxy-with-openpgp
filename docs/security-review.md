# Security review, 2026-12-31

A self-review by the assistant that wrote the code, so **not an independent audit**. It covered the sign-in protocol, sessions, the proxy, the admin interface, the client and the Windows install, by reading the code, adding tests and running `cargo audit`.

## Fixed
| Severity | Problem | Fix |
|---|---|---|
| High | 1,000 unanswered challenges blocked everyone's sign-in for two minutes, repeatably. The per-client limit counted each IPv6 address separately, so one machine could do it. | IPv6 is limited per /64; a full table drops its oldest entry. |
| Medium | A protected application (or any page on a neighbouring host name) could make a signed-in browser send POST and similar requests to another one, because `SameSite=Lax` treats them as one site. | State-changing requests with a foreign `Origin` are refused. |
| Medium | 10,000 distinct clients made the gateway refuse every new one. | The counts are reset instead. |
| Medium | `setup` accepted an existing empty data folder, which its creator might still control. | `setup` requires a new folder. |
| Medium | Bundled SQLite had CVE-2026-119375 (RUSTSEC-2026-0459). Exposure was small: it needs crafted database files. | `rusqlite` 0.44. |
| Low | An error while accepting a connection ended the server. | It is logged and serving continues. |

## Open
- Any program on the gateway machine can reach an application directly and name any user in `X-Gateway-User`, or reach the gateway and forge the client address used for rate limiting. Do not let untrusted people log on to it.
- A flood from very many networks can still slow or block sign-in. That needs Cloudflare's protections.
- The gateway key's passphrase is a file protected by folder permissions only.
- A `GET` that changes something in an application is not protected from other sites.
- The service is not restarted automatically if it fails.
- Cloudflare ends TLS and can see all traffic.

## Checked without findings
Challenge single use, expiry, origin binding and algorithm policy; one-time codes; revocation of open streams and WebSockets; stripping of forged identity headers and gateway cookies; redirect targets; admin permissions; the bundled OpenSSL's runtime paths on Windows (it cannot load a configuration file planted by another user).

## Not covered
No fuzzing, no review of Sequoia or OpenSSL themselves, and no test behind a real Cloudflare Tunnel.
