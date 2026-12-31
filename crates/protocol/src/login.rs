//! The sign-in exchange.
//!
//! The gateway signs a random secret and encrypts it to the user. The CLI
//! decrypts it, checks the gateway's signature, and returns the secret with its
//! own signature over the secret, origin and challenge id.

use std::cmp::Ordering;
use std::io::{Read, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sequoia_openpgp as openpgp;

use openpgp::crypto::{self, KeyPair, Password, SessionKey};
use openpgp::packet::{PKESK, SKESK};
use openpgp::parse::stream::*;
use openpgp::parse::Parse;
use openpgp::serialize::stream::*;
use openpgp::types::{AEADAlgorithm, HashAlgorithm, SymmetricAlgorithm};
use openpgp::{anyhow::anyhow, anyhow::bail, Cert, Fingerprint, KeyHandle, Result};

use crate::keys::{check_cert, check_public_cert, signing_keypair};
use crate::GatewayPolicy;

/// How long a challenge can be answered.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(120);
/// How far the CLI's clock may run ahead of the gateway's.
const CLOCK_SKEW: Duration = Duration::from_secs(300);
/// No challenge or response is anywhere near this large.
const MAX_MESSAGE: usize = 64 * 1024;

const CHALLENGE_HEADER: &str = "pgp-gateway/v1 challenge";
const RESPONSE_HEADER: &str = "pgp-gateway/v1 response";

/// A challenge the CLI has decrypted and verified.
pub struct Challenge {
    origin: String,
    id: [u8; 16],
    secret: [u8; 32],
}

/// What the gateway remembers about a challenge. `verify` consumes it, so each
/// challenge gets one attempt.
pub struct Pending {
    user: Fingerprint,
    origin: String,
    id: [u8; 16],
    secret: [u8; 32],
    expires: SystemTime,
}

pub struct Response {
    pub id: [u8; 16],
    pub secret: [u8; 32],
    /// Detached OpenPGP signature, binary.
    pub signature: Vec<u8>,
}

/// The exact bytes the user signs.
fn signed_bytes(origin: &str, id: &[u8; 16], secret: &[u8; 32]) -> Vec<u8> {
    format!(
        "{RESPONSE_HEADER}\norigin: {origin}\nid: {}\nsecret: {}\n",
        openpgp::fmt::hex::encode(id),
        openpgp::fmt::hex::encode(secret),
    )
    .into_bytes()
}

/// Accepts `https://host[:port]` and nothing else.
pub fn check_origin(origin: &str) -> Result<()> {
    let host = origin.strip_prefix("https://").unwrap_or("");
    let ok = |c: char| c.is_ascii_alphanumeric() || ".-:[]".contains(c);
    if host.is_empty() || !host.chars().all(ok) {
        bail!("origin must look like https://host[:port]");
    }
    Ok(())
}

/// The gateway's signing key, unlocked once at startup so that unauthenticated
/// requests do not each pay the passphrase cost.
pub struct GatewayKey(KeyPair);

impl GatewayKey {
    pub fn unlock(gateway: &Cert, password: &Password) -> Result<Self> {
        check_cert(gateway)?;
        Ok(GatewayKey(signing_keypair(gateway, password)?))
    }
}

/// Gateway side. Returns the armored message and what to remember.
pub fn issue_challenge(
    gateway: &GatewayKey,
    user: &Cert,
    origin: &str,
    now: SystemTime,
) -> Result<(Vec<u8>, Pending)> {
    check_origin(origin)?;
    check_public_cert(user)?;
    let mut pending = Pending {
        user: user.fingerprint(),
        origin: origin.to_string(),
        id: [0; 16],
        secret: [0; 32],
        expires: now + CHALLENGE_TTL,
    };
    crypto::random(&mut pending.id)?;
    crypto::random(&mut pending.secret)?;
    let body = format!(
        "{CHALLENGE_HEADER}\norigin: {origin}\nid: {}\nsecret: {}\nexpires: {}\n",
        openpgp::fmt::hex::encode(pending.id),
        openpgp::fmt::hex::encode(pending.secret),
        pending.expires.duration_since(UNIX_EPOCH)?.as_secs(),
    );

    let policy = GatewayPolicy::new();
    let recipients = user
        .keys()
        .with_policy(&policy, None)
        .alive()
        .revoked(false)
        .for_transport_encryption()
        // Do not name the recipient on the outside of the message, so a
        // decoy for an unknown user looks like a real challenge.
        .map(|ka| Recipient::from(ka).set_key_handle(None))
        .collect::<Result<Vec<_>>>()?;
    let mut sink = Vec::new();
    let message = Armorer::new(Message::new(&mut sink)).build()?;
    let message = Encryptor::for_recipients(message, recipients)
        .symmetric_algo(SymmetricAlgorithm::AES256)
        .aead_algo(AEADAlgorithm::GCM)
        .build()?;
    let message = Signer::new(message, gateway.0.clone())?
        .hash_algo(HashAlgorithm::SHA512)?
        .add_intended_recipient(user)
        .build()?;
    let mut writer = LiteralWriter::new(message).build()?;
    writer.write_all(body.as_bytes())?;
    writer.finalize()?;
    Ok((sink, pending))
}

/// Accepts exactly one good signature.
fn one_good_signature(layer: Option<MessageLayer>) -> Result<()> {
    match layer {
        Some(MessageLayer::SignatureGroup { results }) if results.len() == 1 => {
            match results.into_iter().next() {
                Some(Ok(_)) => Ok(()),
                Some(Err(e)) => Err(anyhow!("bad signature: {e}")),
                None => bail!("no signature"),
            }
        }
        _ => bail!("expected exactly one signature"),
    }
}

struct Opener<'a> {
    user: &'a Cert,
    password: &'a Password,
    gateway: &'a Cert,
}

impl VerificationHelper for Opener<'_> {
    fn get_certs(&mut self, _ids: &[KeyHandle]) -> Result<Vec<Cert>> {
        Ok(vec![self.gateway.clone()])
    }

    fn check(&mut self, structure: MessageStructure) -> Result<()> {
        let mut layers = structure.into_iter();
        match layers.next() {
            Some(MessageLayer::Encryption {
                sym_algo: SymmetricAlgorithm::AES256,
                aead_algo: Some(AEADAlgorithm::GCM),
            }) => (),
            _ => bail!("challenge must be encrypted with AES-256-GCM"),
        }
        one_good_signature(layers.next())?;
        if layers.next().is_some() {
            bail!("unexpected extra message layer");
        }
        Ok(())
    }
}

impl DecryptionHelper for Opener<'_> {
    fn decrypt(
        &mut self,
        pkesks: &[PKESK],
        _skesks: &[SKESK],
        sym_algo: Option<SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
    ) -> Result<Option<Cert>> {
        let policy = GatewayPolicy::new();
        for ka in self
            .user
            .keys()
            .with_policy(&policy, None)
            .for_transport_encryption()
            .secret()
        {
            let mut pair = ka
                .key()
                .clone()
                .decrypt_secret(self.password)?
                .into_keypair()?;
            for pkesk in pkesks {
                if let Some((algo, session_key)) = pkesk.decrypt(&mut pair, sym_algo) {
                    if decrypt(algo, &session_key) {
                        return Ok(Some(self.user.clone()));
                    }
                }
            }
        }
        bail!("this challenge is not encrypted to your key")
    }
}

/// Reads `name: value` as the next line.
fn field<'a>(lines: &mut std::str::Split<'a, char>, name: &str) -> Result<&'a str> {
    lines
        .next()
        .and_then(|l| l.strip_prefix(name))
        .and_then(|l| l.strip_prefix(": "))
        .ok_or_else(|| anyhow!("missing field {name}"))
}

fn hex_field<const N: usize>(value: &str) -> Result<[u8; N]> {
    openpgp::fmt::hex::decode(value)?
        .try_into()
        .map_err(|_| anyhow!("field has the wrong length"))
}

/// CLI side. `gateway` is the certificate pinned at enrollment and `origin` the
/// address the CLI connected to.
pub fn open_challenge(
    message: &[u8],
    user: &Cert,
    password: &Password,
    gateway: &Cert,
    origin: &str,
    now: SystemTime,
) -> Result<Challenge> {
    if message.len() > MAX_MESSAGE {
        bail!("challenge is too large");
    }
    check_public_cert(gateway)?;
    check_cert(user)?;

    let policy = GatewayPolicy::new();
    let helper = Opener {
        user,
        password,
        gateway,
    };
    let mut plaintext = Vec::new();
    // Nothing is used until the whole message has been read and verified.
    DecryptorBuilder::from_bytes(message)?
        .with_policy(&policy, None, helper)?
        .take(MAX_MESSAGE as u64)
        .read_to_end(&mut plaintext)?;

    let text = std::str::from_utf8(&plaintext)?;
    let mut lines = text.split('\n');
    if lines.next() != Some(CHALLENGE_HEADER) {
        bail!("not a challenge");
    }
    let signed_origin = field(&mut lines, "origin")?;
    let id = hex_field(field(&mut lines, "id")?)?;
    let secret = hex_field(field(&mut lines, "secret")?)?;
    let expires: u64 = field(&mut lines, "expires")?.parse()?;
    if lines.next() != Some("") || lines.next().is_some() {
        bail!("unexpected data after the challenge");
    }
    check_origin(signed_origin)?;
    if signed_origin != origin {
        bail!("challenge is for {signed_origin}, not {origin}");
    }
    let expires = UNIX_EPOCH
        .checked_add(Duration::from_secs(expires))
        .ok_or_else(|| anyhow!("invalid expiry"))?;
    if now >= expires + CLOCK_SKEW {
        bail!("challenge has expired");
    }
    Ok(Challenge {
        origin: origin.to_string(),
        id,
        secret,
    })
}

/// CLI side: signs the answer to a verified challenge.
pub fn respond(challenge: &Challenge, user: &Cert, password: &Password) -> Result<Response> {
    let mut signature = Vec::new();
    let message = Message::new(&mut signature);
    let mut signer = Signer::new(message, signing_keypair(user, password)?)?
        .detached()
        .hash_algo(HashAlgorithm::SHA512)?
        .build()?;
    signer.write_all(&signed_bytes(
        &challenge.origin,
        &challenge.id,
        &challenge.secret,
    ))?;
    signer.finalize()?;
    Ok(Response {
        id: challenge.id,
        secret: challenge.secret,
        signature,
    })
}

impl Response {
    pub fn encode(&self) -> Vec<u8> {
        format!(
            "{RESPONSE_HEADER}\nid: {}\nsecret: {}\nsignature: {}\n",
            openpgp::fmt::hex::encode(self.id),
            openpgp::fmt::hex::encode(self.secret),
            openpgp::fmt::hex::encode(&self.signature),
        )
        .into_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MESSAGE {
            bail!("response is too large");
        }
        let mut lines = std::str::from_utf8(bytes)?.split('\n');
        if lines.next() != Some(RESPONSE_HEADER) {
            bail!("not a response");
        }
        let id = hex_field(field(&mut lines, "id")?)?;
        let secret = hex_field(field(&mut lines, "secret")?)?;
        let signature = openpgp::fmt::hex::decode(field(&mut lines, "signature")?)?;
        if lines.next() != Some("") || lines.next().is_some() {
            bail!("unexpected data after the response");
        }
        Ok(Response {
            id,
            secret,
            signature,
        })
    }
}

struct ResponseVerifier<'a>(&'a Cert);

impl VerificationHelper for ResponseVerifier<'_> {
    fn get_certs(&mut self, _ids: &[KeyHandle]) -> Result<Vec<Cert>> {
        Ok(vec![self.0.clone()])
    }

    fn check(&mut self, structure: MessageStructure) -> Result<()> {
        let mut layers = structure.into_iter();
        one_good_signature(layers.next())?;
        if layers.next().is_some() {
            bail!("unexpected extra signature layer");
        }
        Ok(())
    }
}

impl Pending {
    pub fn id(&self) -> [u8; 16] {
        self.id
    }

    /// Gateway side. `user` must be the certificate the challenge was issued for.
    pub fn verify(self, response: &Response, user: &Cert, now: SystemTime) -> Result<()> {
        if now >= self.expires {
            bail!("challenge has expired");
        }
        if response.id != self.id
            || crypto::mem::secure_cmp(&response.secret, &self.secret) != Ordering::Equal
        {
            bail!("response does not match the challenge");
        }
        if user.fingerprint() != self.user {
            bail!("challenge was issued to another certificate");
        }
        check_public_cert(user)?;
        let policy = GatewayPolicy::new();
        let mut verifier = DetachedVerifierBuilder::from_bytes(&response.signature)?.with_policy(
            &policy,
            None,
            ResponseVerifier(user),
        )?;
        verifier.verify_bytes(signed_bytes(&self.origin, &self.id, &self.secret))
    }
}
