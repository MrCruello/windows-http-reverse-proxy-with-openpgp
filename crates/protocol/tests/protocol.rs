//! What the gateway and CLI must accept, and everything they must refuse.

use std::io::Write;
use std::time::{Duration, SystemTime};

use pgp_gateway_protocol::{
    check_public_cert, generate_key, issue_challenge, open_challenge, respond, GatewayKey,
    Response, CHALLENGE_TTL,
};
use sequoia_openpgp as openpgp;

use openpgp::cert::{CertBuilder, CipherSuite};
use openpgp::crypto::{KeyPair, Password};
use openpgp::parse::Parse;
use openpgp::policy::StandardPolicy;
use openpgp::serialize::stream::*;
use openpgp::serialize::SerializeInto;
use openpgp::types::{AEADAlgorithm, HashAlgorithm, SymmetricAlgorithm};
use openpgp::{Cert, Profile};

const ORIGIN: &str = "https://auth.example.com";

fn password() -> Password {
    Password::from("test only")
}

fn key(name: &str) -> Cert {
    generate_key(name, &password()).unwrap()
}

fn public(cert: &Cert) -> Cert {
    Cert::from_bytes(&cert.armored().to_vec().unwrap()).unwrap()
}

fn other_suite(suite: CipherSuite, profile: Profile) -> Cert {
    CertBuilder::new()
        .set_profile(profile)
        .unwrap()
        .set_cipher_suite(suite)
        .add_userid("weak")
        .add_signing_subkey()
        .add_transport_encryption_subkey()
        .set_password(Some(password()))
        .generate()
        .unwrap()
        .0
}

fn keypair(cert: &Cert) -> KeyPair {
    let policy = StandardPolicy::new();
    cert.keys()
        .with_policy(&policy, None)
        .for_signing()
        .secret()
        .next()
        .unwrap()
        .key()
        .clone()
        .decrypt_secret(&password())
        .unwrap()
        .into_keypair()
        .unwrap()
}

/// Builds a challenge-shaped message by hand, so tests can break one rule.
fn seal(
    signer: Option<&Cert>,
    to: Option<&Cert>,
    aead: AEADAlgorithm,
    hash: HashAlgorithm,
    body: &[u8],
) -> Vec<u8> {
    let policy = StandardPolicy::new();
    let mut sink = Vec::new();
    let mut message = Armorer::new(Message::new(&mut sink)).build().unwrap();
    if let Some(to) = to {
        let recipients = to
            .keys()
            .with_policy(&policy, None)
            .for_transport_encryption();
        message = Encryptor::for_recipients(message, recipients)
            .symmetric_algo(SymmetricAlgorithm::AES256)
            .aead_algo(aead)
            .build()
            .unwrap();
    }
    if let Some(signer) = signer {
        message = Signer::new(message, keypair(signer))
            .unwrap()
            .hash_algo(hash)
            .unwrap()
            .build()
            .unwrap();
    }
    let mut writer = LiteralWriter::new(message).build().unwrap();
    writer.write_all(body).unwrap();
    writer.finalize().unwrap();
    sink
}

fn valid_body() -> String {
    format!(
        "pgp-gateway/v1 challenge\norigin: {ORIGIN}\nid: {}\nsecret: {}\nexpires: {}\n",
        "00".repeat(16),
        "00".repeat(32),
        u32::MAX,
    )
}

struct Setup {
    gateway: Cert,
    user: Cert,
}

impl Setup {
    fn new() -> Self {
        Setup {
            gateway: key("gateway"),
            user: key("user"),
        }
    }

    fn open(&self, message: &[u8]) -> openpgp::Result<pgp_gateway_protocol::Challenge> {
        open_challenge(
            message,
            &self.user,
            &password(),
            &public(&self.gateway),
            ORIGIN,
            SystemTime::now(),
        )
    }

    fn issue(&self) -> (Vec<u8>, pgp_gateway_protocol::Pending) {
        issue_challenge(
            &GatewayKey::unlock(&self.gateway, &password()).unwrap(),
            &public(&self.user),
            ORIGIN,
            SystemTime::now(),
        )
        .unwrap()
    }
}

#[test]
fn a_login_round_trip_succeeds() {
    let s = Setup::new();
    let (message, pending) = s.issue();
    let challenge = s.open(&message).unwrap();
    let response = respond(&challenge, &s.user, &password()).unwrap();
    let wire = Response::decode(&response.encode()).unwrap();
    pending
        .verify(&wire, &public(&s.user), SystemTime::now())
        .unwrap();
}

#[test]
fn only_the_two_high_level_algorithms_are_accepted() {
    check_public_cert(&public(&key("ok"))).unwrap();
    for (suite, profile) in [
        (CipherSuite::MLDSA65_Ed25519, Profile::RFC9580),
        (CipherSuite::Cv25519, Profile::RFC9580),
        (CipherSuite::Cv448, Profile::RFC9580),
        (CipherSuite::Cv25519, Profile::RFC4880),
    ] {
        let weak = public(&other_suite(suite, profile));
        assert!(
            check_public_cert(&weak).is_err(),
            "accepted {suite:?} {profile:?}"
        );
    }
}

#[test]
fn a_certificate_carrying_secret_keys_is_refused() {
    assert!(check_public_cert(&key("leaked")).is_err());
}

/// Control for the test below: the hand-built message is accepted when it
/// follows every rule, so each rejection is caused by the rule it breaks.
#[test]
fn a_hand_built_challenge_that_follows_the_rules_is_accepted() {
    let s = Setup::new();
    let body = valid_body();
    let message = seal(
        Some(&s.gateway),
        Some(&s.user),
        AEADAlgorithm::GCM,
        HashAlgorithm::SHA512,
        body.as_bytes(),
    );
    s.open(&message).unwrap();
}

#[test]
fn the_cli_refuses_bad_challenges() {
    let s = Setup::new();
    let (good, _) = s.issue();
    let stranger = key("stranger");
    let valid = valid_body();
    let body = valid.as_bytes();
    let gcm = AEADAlgorithm::GCM;
    let sha512 = HashAlgorithm::SHA512;
    let bad = [
        (
            "forged signer",
            seal(Some(&stranger), Some(&s.user), gcm, sha512, body),
        ),
        ("unsigned", seal(None, Some(&s.user), gcm, sha512, body)),
        (
            "unencrypted",
            seal(Some(&s.gateway), None, gcm, sha512, body),
        ),
        (
            "OCB",
            seal(
                Some(&s.gateway),
                Some(&s.user),
                AEADAlgorithm::OCB,
                sha512,
                body,
            ),
        ),
        (
            "SHA-256",
            seal(
                Some(&s.gateway),
                Some(&s.user),
                gcm,
                HashAlgorithm::SHA256,
                body,
            ),
        ),
        (
            "wrong content",
            seal(Some(&s.gateway), Some(&s.user), gcm, sha512, b"anything"),
        ),
        ("oversized", vec![b'a'; 70_000]),
    ];
    for (name, message) in bad {
        assert!(s.open(&message).is_err(), "accepted {name}");
    }

    let now = SystemTime::now();
    let gateway = public(&s.gateway);
    let wrong_origin = open_challenge(
        &good,
        &s.user,
        &password(),
        &gateway,
        "https://evil.example",
        now,
    );
    assert!(wrong_origin.is_err());
    let late = now + Duration::from_secs(3600);
    assert!(open_challenge(&good, &s.user, &password(), &gateway, ORIGIN, late).is_err());
    let wrong_password = Password::from("nope");
    assert!(open_challenge(&good, &s.user, &wrong_password, &gateway, ORIGIN, now).is_err());
}

#[test]
fn the_gateway_refuses_bad_responses() {
    let s = Setup::new();
    let user = public(&s.user);
    let now = SystemTime::now();
    let answer = || {
        let (message, pending) = s.issue();
        let challenge = s.open(&message).unwrap();
        (respond(&challenge, &s.user, &password()).unwrap(), pending)
    };

    // A response to one challenge does not answer another.
    let (first, _) = answer();
    let (_, other) = answer();
    assert!(other.verify(&first, &user, now).is_err());

    let (response, pending) = answer();
    let late = SystemTime::now() + CHALLENGE_TTL;
    assert!(pending.verify(&response, &user, late).is_err(), "expired");

    let (mut response, pending) = answer();
    response.secret[0] ^= 1;
    assert!(
        pending.verify(&response, &user, now).is_err(),
        "wrong secret"
    );

    let (response, pending) = answer();
    assert!(pending
        .verify(&response, &public(&key("stranger")), now)
        .is_err());

    // Each half of the composite signature must be checked: the packet ends
    // with 114 bytes of Ed448 followed by 4627 bytes of ML-DSA-87.
    for offset_from_end in [10, 4627 + 50] {
        let (mut response, pending) = answer();
        let at = response.signature.len() - offset_from_end;
        response.signature[at] ^= 1;
        assert!(
            pending.verify(&response, &user, now).is_err(),
            "offset {offset_from_end}"
        );
    }
}

#[test]
fn malformed_responses_are_refused() {
    for bytes in [
        &b""[..],
        b"pgp-gateway/v1 response\n",
        &[0xff; 100],
        &[b'a'; 70_000],
    ] {
        assert!(Response::decode(bytes).is_err());
    }
}
