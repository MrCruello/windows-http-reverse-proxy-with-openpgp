use sequoia_openpgp as openpgp;

use openpgp::cert::amalgamation::{ValidAmalgamation, ValidateAmalgamation};
use openpgp::cert::{CertBuilder, CipherSuite};
use openpgp::crypto::{KeyPair, Password};
use openpgp::types::RevocationStatus;
use openpgp::{anyhow::anyhow, anyhow::bail, Cert, Profile, Result};

use crate::GatewayPolicy;

/// Creates a v6 key pair whose secret parts are encrypted with `password`.
/// Used for both users and the gateway.
pub fn generate_key(user_id: &str, password: &Password) -> Result<Cert> {
    let (cert, _revocation) = CertBuilder::new()
        .set_profile(Profile::RFC9580)?
        .set_cipher_suite(CipherSuite::MLDSA87_Ed448)
        .add_userid(user_id)
        .add_signing_subkey()
        .add_transport_encryption_subkey()
        .set_password(Some(password.clone()))
        .generate()?;
    Ok(cert)
}

/// Checks a certificate before it is stored or pinned. Every key in it must be
/// allowed, not just the ones we would use.
pub fn check_public_cert(cert: &Cert) -> Result<()> {
    if cert.is_tsk() {
        bail!("certificate contains secret keys; send only the public part");
    }
    check_cert(cert)
}

pub(crate) fn check_cert(cert: &Cert) -> Result<()> {
    let policy = GatewayPolicy::new();
    let valid = cert.with_policy(&policy, None)?;
    valid.alive()?;
    if matches!(valid.revocation_status(), RevocationStatus::Revoked(_)) {
        bail!("certificate is revoked");
    }
    for ka in cert.keys() {
        let ka = ka.with_policy(&policy, None)?;
        ka.alive()?;
        if matches!(ka.revocation_status(), RevocationStatus::Revoked(_)) {
            bail!("certificate has a revoked key");
        }
    }
    let signs = valid.keys().for_signing().next().is_some();
    let encrypts = valid.keys().for_transport_encryption().next().is_some();
    if !signs || !encrypts {
        bail!("certificate needs a signing key and an encryption key");
    }
    Ok(())
}

pub(crate) fn signing_keypair(tsk: &Cert, password: &Password) -> Result<KeyPair> {
    let policy = GatewayPolicy::new();
    let ka = tsk
        .keys()
        .with_policy(&policy, None)
        .alive()
        .revoked(false)
        .for_signing()
        .secret()
        .next()
        .ok_or_else(|| anyhow!("no usable signing key"))?;
    ka.key().clone().decrypt_secret(password)?.into_keypair()
}
