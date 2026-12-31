//! Can Sequoia do what the design needs? Generate v6 ML-DSA-87+Ed448 and
//! ML-KEM-1024+X448 keys, then sign, encrypt, decrypt and verify.

use std::io::{Read, Write};

use sequoia_openpgp as openpgp;

use openpgp::cert::{CertBuilder, CipherSuite};
use openpgp::crypto::{Password, SessionKey};
use openpgp::packet::{Packet, PKESK, SEIP, SKESK};
use openpgp::parse::stream::*;
use openpgp::parse::{PacketParser, Parse};
use openpgp::policy::{Policy, StandardPolicy};
use openpgp::serialize::stream::*;
use openpgp::serialize::SerializeInto;
use openpgp::types::{AEADAlgorithm, HashAlgorithm, PublicKeyAlgorithm, SymmetricAlgorithm};
use openpgp::{Cert, KeyHandle, Profile, Result};

const PASSWORD: &str = "test only";

fn generate(uid: &str) -> Result<Cert> {
    let (cert, _revocation) = CertBuilder::new()
        .set_profile(Profile::RFC9580)?
        .set_cipher_suite(CipherSuite::MLDSA87_Ed448)
        .add_userid(uid)
        .add_signing_subkey()
        .add_transport_encryption_subkey()
        .set_password(Some(Password::from(PASSWORD)))
        .generate()?;
    // Round trip through the on-disk form, secrets still encrypted.
    let bytes = cert.as_tsk().armored().to_vec()?;
    Cert::from_bytes(&bytes)
}

fn signing_keypair(cert: &Cert, p: &dyn Policy) -> Result<openpgp::crypto::KeyPair> {
    cert.keys()
        .with_policy(p, None)
        .alive()
        .revoked(false)
        .for_signing()
        .secret()
        .next()
        .ok_or_else(|| openpgp::anyhow::anyhow!("no signing key"))?
        .key()
        .clone()
        .decrypt_secret(&Password::from(PASSWORD))?
        .into_keypair()
}

fn seal(p: &dyn Policy, from: &Cert, to: &Cert, plaintext: &[u8]) -> Result<Vec<u8>> {
    let recipients = to
        .keys()
        .with_policy(p, None)
        .supported()
        .alive()
        .revoked(false)
        .for_transport_encryption();
    let mut sink = Vec::new();
    let message = Armorer::new(Message::new(&mut sink)).build()?;
    let message = Encryptor::for_recipients(message, recipients)
        .symmetric_algo(SymmetricAlgorithm::AES256)
        .aead_algo(AEADAlgorithm::GCM)
        .build()?;
    let message = Signer::new(message, signing_keypair(from, p)?)?
        .hash_algo(HashAlgorithm::SHA512)?
        .add_intended_recipient(to)
        .build()?;
    let mut writer = LiteralWriter::new(message).build()?;
    writer.write_all(plaintext)?;
    writer.finalize()?;
    Ok(sink)
}

struct Opener<'a> {
    policy: &'a dyn Policy,
    me: &'a Cert,
    sender: &'a Cert,
    container: Option<(SymmetricAlgorithm, AEADAlgorithm)>,
    kem: Option<PublicKeyAlgorithm>,
    signature: Option<(PublicKeyAlgorithm, HashAlgorithm)>,
}

impl VerificationHelper for &mut Opener<'_> {
    fn inspect(&mut self, pp: &PacketParser) -> Result<()> {
        if let Packet::SEIP(SEIP::V2(seip)) = &pp.packet {
            self.container = Some((seip.symmetric_algo(), seip.aead()));
        }
        Ok(())
    }

    fn get_certs(&mut self, _ids: &[KeyHandle]) -> Result<Vec<Cert>> {
        Ok(vec![self.sender.clone()])
    }

    fn check(&mut self, structure: MessageStructure) -> Result<()> {
        for layer in structure {
            if let MessageLayer::SignatureGroup { results } = layer {
                if let Some(Ok(good)) = results.into_iter().next() {
                    self.signature = Some((good.sig.pk_algo(), good.sig.hash_algo()));
                    return Ok(());
                }
            }
        }
        Err(openpgp::anyhow::anyhow!("no valid signature"))
    }
}

impl DecryptionHelper for &mut Opener<'_> {
    fn decrypt(
        &mut self,
        pkesks: &[PKESK],
        _skesks: &[SKESK],
        sym_algo: Option<SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
    ) -> Result<Option<Cert>> {
        for ka in self
            .me
            .keys()
            .with_policy(self.policy, None)
            .for_transport_encryption()
            .secret()
        {
            let mut pair = ka
                .key()
                .clone()
                .decrypt_secret(&Password::from(PASSWORD))?
                .into_keypair()?;
            for pkesk in pkesks {
                if let Some((algo, session_key)) = pkesk.decrypt(&mut pair, sym_algo) {
                    if decrypt(algo, &session_key) {
                        self.kem = Some(pkesk.pk_algo());
                        return Ok(Some(self.me.clone()));
                    }
                }
            }
        }
        Err(openpgp::anyhow::anyhow!("no usable decryption key"))
    }
}

fn open<'a>(opener: &mut Opener<'a>, p: &'a StandardPolicy, message: &[u8]) -> Result<Vec<u8>> {
    let mut plaintext = Vec::new();
    DecryptorBuilder::from_bytes(message)?
        .with_policy(p, None, opener)?
        .read_to_end(&mut plaintext)?;
    Ok(plaintext)
}

#[test]
fn backend_supports_the_composite_algorithms() {
    assert!(PublicKeyAlgorithm::MLDSA87_Ed448.is_supported());
    assert!(PublicKeyAlgorithm::MLKEM1024_X448.is_supported());
    assert_eq!(u8::from(PublicKeyAlgorithm::MLDSA87_Ed448), 31);
    assert_eq!(u8::from(PublicKeyAlgorithm::MLKEM1024_X448), 36);
    assert!(AEADAlgorithm::GCM.is_supported());
}

#[test]
fn sign_encrypt_decrypt_verify() -> Result<()> {
    let policy = StandardPolicy::new();
    let gateway = generate("gateway")?;
    let user = generate("user")?;

    for cert in [&gateway, &user] {
        for ka in cert.keys() {
            assert_eq!(ka.key().version(), 6);
            assert!(matches!(
                ka.key().pk_algo(),
                PublicKeyAlgorithm::MLDSA87_Ed448 | PublicKeyAlgorithm::MLKEM1024_X448
            ));
        }
    }

    let sealed = seal(&policy, &gateway, &user, b"the secret")?;
    let mut opener = Opener {
        policy: &policy,
        me: &user,
        sender: &gateway,
        container: None,
        kem: None,
        signature: None,
    };
    assert_eq!(open(&mut opener, &policy, &sealed)?, b"the secret");
    assert_eq!(
        opener.container,
        Some((SymmetricAlgorithm::AES256, AEADAlgorithm::GCM))
    );
    assert_eq!(opener.kem, Some(PublicKeyAlgorithm::MLKEM1024_X448));
    assert_eq!(
        opener.signature,
        Some((PublicKeyAlgorithm::MLDSA87_Ed448, HashAlgorithm::SHA512))
    );

    // A message signed by somebody else must not verify.
    let stranger = generate("stranger")?;
    let forged = seal(&policy, &stranger, &user, b"the secret")?;
    assert!(open(&mut opener, &policy, &forged).is_err());
    Ok(())
}
