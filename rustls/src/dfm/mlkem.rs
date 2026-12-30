use alloc::boxed::Box;
use alloc::vec::Vec;

use libcrux_ml_kem::{KEY_GENERATION_SEED_SIZE, SHARED_SECRET_SIZE, mlkem768};
use ring::rand::{SecureRandom as _, SystemRandom};
use zeroize::Zeroize;

use crate::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use crate::ffdhe_groups::FfdheGroup;
use crate::rand::GetRandomFailed;
use crate::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

pub(super) const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);
pub(super) const MLKEM768_ENCAP_LEN: usize = 1184;
pub(super) const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

const _: () = assert!(mlkem768::MlKem768PublicKey::len() == MLKEM768_ENCAP_LEN);
const _: () = assert!(mlkem768::MlKem768Ciphertext::len() == MLKEM768_CIPHERTEXT_LEN);
const _: () = assert!(SHARED_SECRET_SIZE == 32);
const _: () = assert!(KEY_GENERATION_SEED_SIZE == 64);

/// Pure-Rust [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) key
/// encapsulation mechanism backed by `libcrux-ml-kem`.
pub static MLKEM768: &dyn SupportedKxGroup = &MlKem768;

#[derive(Debug)]
struct MlKem768;

impl SupportedKxGroup for MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut seed = [0u8; KEY_GENERATION_SEED_SIZE];
        SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| GetRandomFailed)?;

        let (decaps_key, encaps_key) = mlkem768::generate_key_pair(seed).into_parts();
        seed.zeroize();

        Ok(Box::new(ActiveMlKem768 {
            decaps_key: Box::new(decaps_key),
            encaps_key_bytes: encaps_key.as_ref().to_vec(),
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let encaps_key =
            mlkem768::MlKem768PublicKey::try_from(client_share).map_err(|_| INVALID_KEY_SHARE)?;
        // FIPS 203 §7.2 encapsulation key modulus check.
        if !mlkem768::validate_public_key(&encaps_key) {
            return Err(INVALID_KEY_SHARE);
        }

        let mut seed = [0u8; SHARED_SECRET_SIZE];
        SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| GetRandomFailed)?;

        let (ciphertext, mut shared_secret) = mlkem768::encapsulate(&encaps_key, seed);
        seed.zeroize();

        let secret = SharedSecret::from(shared_secret.as_slice());
        shared_secret.zeroize();

        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: ciphertext.as_ref().to_vec(),
            secret,
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveMlKem768 {
    decaps_key: Box<mlkem768::MlKem768PrivateKey>,
    encaps_key_bytes: Vec<u8>,
}

impl ActiveKeyExchange for ActiveMlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let ciphertext =
            mlkem768::MlKem768Ciphertext::try_from(peer_pub_key).map_err(|_| INVALID_KEY_SHARE)?;

        let mut shared_secret = mlkem768::decapsulate(&self.decaps_key, &ciphertext);
        let secret = SharedSecret::from(shared_secret.as_slice());
        shared_secret.zeroize();

        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        &self.encaps_key_bytes
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }
}
