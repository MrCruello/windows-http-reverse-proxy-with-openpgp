use sequoia_openpgp as openpgp;

use openpgp::cert::amalgamation::key::ValidErasedKeyAmalgamation;
use openpgp::packet::{key, Signature, SEIP};
use openpgp::policy::{HashAlgoSecurity, Policy, StandardPolicy};
use openpgp::types::{AEADAlgorithm, HashAlgorithm, PublicKeyAlgorithm, SymmetricAlgorithm};
use openpgp::{anyhow::bail, Packet, Result};

/// The only signature algorithm: ML-DSA-87+Ed448 (ID 31).
const SIGN: PublicKeyAlgorithm = PublicKeyAlgorithm::MLDSA87_Ed448;
/// The only encryption algorithm: ML-KEM-1024+X448 (ID 36).
const ENCRYPT: PublicKeyAlgorithm = PublicKeyAlgorithm::MLKEM1024_X448;

/// Sequoia's standard policy, narrowed to one algorithm of each kind.
/// Anything must pass both.
#[derive(Debug)]
pub struct GatewayPolicy(StandardPolicy<'static>);

impl GatewayPolicy {
    pub fn new() -> Self {
        GatewayPolicy(StandardPolicy::new())
    }
}

impl Default for GatewayPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl Policy for GatewayPolicy {
    fn signature(&self, sig: &Signature, sec: HashAlgoSecurity) -> Result<()> {
        if sig.version() != 6 || sig.pk_algo() != SIGN || sig.hash_algo() != HashAlgorithm::SHA512 {
            bail!("only v6 ML-DSA-87+Ed448 signatures over SHA-512 are accepted");
        }
        self.0.signature(sig, sec)
    }

    fn key(&self, ka: &ValidErasedKeyAmalgamation<key::PublicParts>) -> Result<()> {
        if ka.key().version() != 6 || ![SIGN, ENCRYPT].contains(&ka.key().pk_algo()) {
            bail!("only v6 ML-DSA-87+Ed448 and ML-KEM-1024+X448 keys are accepted");
        }
        self.0.key(ka)
    }

    fn symmetric_algorithm(&self, algo: SymmetricAlgorithm) -> Result<()> {
        if algo != SymmetricAlgorithm::AES256 {
            bail!("only AES-256 is accepted");
        }
        self.0.symmetric_algorithm(algo)
    }

    fn aead_algorithm(&self, algo: AEADAlgorithm) -> Result<()> {
        if algo != AEADAlgorithm::GCM {
            bail!("only GCM is accepted");
        }
        self.0.aead_algorithm(algo)
    }

    fn packet(&self, packet: &Packet) -> Result<()> {
        match packet {
            Packet::SEIP(SEIP::V2(_)) => (),
            Packet::SEIP(_) => bail!("only SEIPD v2 encryption is accepted"),
            // Our messages are tiny; refusing compression rules out bombs.
            Packet::CompressedData(_) => bail!("compressed data is not accepted"),
            _ => (),
        }
        self.0.packet(packet)
    }

    fn s2k(&self, s2k: &openpgp::crypto::S2K, context: openpgp::policy::S2KContext) -> Result<()> {
        self.0.s2k(s2k, context)
    }
}
