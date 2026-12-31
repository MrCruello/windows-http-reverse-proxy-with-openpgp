//! Client side of enrollment and sign-in.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context, Result};
use pgp_gateway_protocol::{check_public_cert, generate_key, open_challenge, respond, Response};
use sequoia_openpgp as openpgp;

use openpgp::crypto::Password;
use openpgp::parse::Parse;
use openpgp::serialize::SerializeInto;
use openpgp::Cert;

const MAX_REPLY: u64 = 64 * 1024;

/// A gateway to talk to. `origin` is what challenges must be signed for.
pub struct Gateway {
    pub origin: String,
    /// Where requests are sent; differs from `origin` only for a local gateway.
    base: String,
    http: reqwest::blocking::Client,
}

impl Gateway {
    /// `connect` overrides where requests go, and may only name this computer.
    pub fn new(origin: &str, connect: Option<&str>) -> Result<Self> {
        let origin = origin.trim_end_matches('/').to_string();
        let host = origin
            .strip_prefix("https://")
            .context("the address must start with https://")?;
        let ok = |c: char| c.is_ascii_alphanumeric() || ".-:[]".contains(c);
        if host.is_empty() || !host.chars().all(ok) {
            bail!("the address must look like https://host[:port]");
        }
        let mut builder = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none());
        let base = match connect {
            Some(address) => {
                let address: std::net::SocketAddr = address.parse()?;
                if !address.ip().is_loopback() {
                    bail!("--connect may only name a loopback address");
                }
                builder = builder.no_proxy();
                format!("http://{address}")
            }
            None => {
                builder = builder
                    .https_only(true)
                    .min_tls_version(reqwest::tls::Version::TLS_1_3);
                origin.clone()
            }
        };
        Ok(Gateway {
            base,
            http: builder.build()?,
            origin,
        })
    }

    fn send(&self, request: reqwest::blocking::RequestBuilder) -> Result<Vec<u8>> {
        let host = self.origin.trim_start_matches("https://");
        let response = request.header("host", host).send()?;
        let status = response.status();
        if !status.is_success() {
            bail!("the gateway answered {status}");
        }
        let mut body = Vec::new();
        response.take(MAX_REPLY).read_to_end(&mut body)?;
        Ok(body)
    }

    fn post(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        let url = format!("{}/.pgp-gateway/api/{path}", self.base);
        self.send(self.http.post(url).body(body))
    }

    /// Fetches the gateway's key. The user must compare its fingerprint.
    pub fn key(&self) -> Result<Cert> {
        let url = format!("{}/.pgp-gateway/api/gateway-key", self.base);
        let cert = Cert::from_bytes(&self.send(self.http.get(url))?)?;
        check_public_cert(&cert)?;
        Ok(cert)
    }

    fn answer(
        &self,
        challenge: &[u8],
        user: &Cert,
        password: &Password,
        pinned: &Cert,
    ) -> Result<Response> {
        let now = SystemTime::now();
        let challenge = open_challenge(challenge, user, password, pinned, &self.origin, now)?;
        respond(&challenge, user, password)
    }

    /// Creates a key, registers it with the invite and stores it in `home`.
    /// `pinned` is the gateway key the user has confirmed.
    pub fn enroll(
        &self,
        home: &Path,
        token: &str,
        password: &Password,
        pinned: &Cert,
    ) -> Result<String> {
        let folder = self.folder(home);
        if folder.join("key.pgp").exists() {
            bail!("already enrolled; keys are in {}", folder.display());
        }
        let key = generate_key("pgpgw user", password)?;
        fs::create_dir_all(&folder)?;
        // Saved before registering, so a registered key is never lost.
        let pending = folder.join("key.pgp.new");
        write_private(&pending, &key.as_tsk().armored().to_vec()?)?;
        fs::write(folder.join("gateway.pgp"), pinned.armored().to_vec()?)?;

        let mut request = format!("{}\n", token.trim()).into_bytes();
        request.extend(key.armored().to_vec()?);
        let challenge = self.post("enroll/start", request)?;
        let response = self.answer(&challenge, &key, password, pinned)?;
        let name = self.post("enroll/finish", response.encode())?;
        fs::rename(&pending, folder.join("key.pgp"))?;
        Ok(String::from_utf8(name)?)
    }

    /// Signs in and returns the one-time address to open in a browser.
    pub fn login(&self, home: &Path, password: &Password) -> Result<String> {
        let folder = self.folder(home);
        let read = |name: &str| {
            fs::read(folder.join(name))
                .with_context(|| format!("not enrolled with {}: cannot read {name}", self.origin))
        };
        let key = Cert::from_bytes(&read("key.pgp")?)?;
        let pinned = Cert::from_bytes(&read("gateway.pgp")?)?;
        let fingerprint = key.fingerprint().to_hex().into_bytes();
        let challenge = self.post("challenge", fingerprint)?;
        let response = self.answer(&challenge, &key, password, &pinned)?;
        let code = String::from_utf8(self.post("respond", response.encode())?)?;
        // The address is built here; the gateway only supplies the code.
        if code.len() != 64 || !code.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("the gateway sent a malformed code");
        }
        Ok(format!("{}/.pgp-gateway/finish#{code}", self.origin))
    }

    fn folder(&self, home: &Path) -> PathBuf {
        let host = self.origin.trim_start_matches("https://");
        home.join(host.replace([':', '[', ']'], "_"))
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    /// reqwest takes its key exchange order from rustls's default provider.
    #[test]
    fn tls_offers_the_post_quantum_hybrid_first() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }
}
