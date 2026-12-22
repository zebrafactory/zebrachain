//! Hybrid signing and verification with ML-DSA + ed25519.

use crate::always::*;
use crate::{Block, Hash, MutBlock, Secret, Seed};
use ml_dsa::{
    MlDsa44, SigningKey,
    signature::{Keypair, Signer},
};
use zeroize::Zeroize;

#[cfg(feature = "slh_dsa")]
use slh_dsa::{self, Sha2_128f};

fn build_ed25519_keypair(secret: &Secret, block_index: u64) -> ed25519_dalek::SigningKey {
    let seed = secret.derive_sub_secret_256(block_index, CONTEXT_ED25519);
    ed25519_dalek::SigningKey::from_bytes(seed.as_bytes())
}

fn build_ml_dsa_keypair(secret: &Secret, block_index: u64) -> ml_dsa::SigningKey<MlDsa44> {
    let seed = secret.derive_sub_secret_256(block_index, CONTEXT_ML_DSA);
    SigningKey::<MlDsa44>::from_seed(seed.as_bytes().into())
}

#[cfg(feature = "slh_dsa")]
fn build_slh_dsa_keypair(secret: &Secret, block_index: u64) -> slh_dsa::SigningKey<Sha2_128f> {
    let seed = secret.derive_sub_secret_384(block_index, CONTEXT_SLH_DSA);
    //slh_dsa::SigningKey::<Sha2_128f>::from_seed(seed.as_bytes().into())
    slh_dsa::SigningKey::<Sha2_128f>::slh_keygen_internal(
        &seed.as_bytes()[0..16],
        &seed.as_bytes()[16..32],
        &seed.as_bytes()[32..48],
    )
}

struct KeyPair {
    ed25519: ed25519_dalek::SigningKey,
    mldsa: ml_dsa::SigningKey<MlDsa44>,

    #[cfg(feature = "slh_dsa")]
    slh_dsa: slh_dsa::SigningKey<Sha2_128f>,
}

impl KeyPair {
    fn new(secret: &Secret, block_index: u64) -> Self {
        // Why use the block index as salt when deriving the keys? Say something went horribly
        // wrong and somehow every single block in the chain was signed with the same Secret.
        // Well, using the index as salt means that each block-wise position in the chain would
        // still be signed with different ed25519 and ML-DSA keys. So as long as this improperly
        // reused Secret is unknown to attackers, ZebraChain still has the security properties we
        // want.
        //
        // Defense in depth, yo. Also, a central design theme in ZebraChain is, "Don't reuse shit,
        // ever".
        Self {
            ed25519: build_ed25519_keypair(secret, block_index),
            mldsa: build_ml_dsa_keypair(secret, block_index),
            #[cfg(feature = "slh_dsa")]
            slh_dsa: build_slh_dsa_keypair(secret, block_index),
        }
    }

    /// Write Public Keys into buffer (both ed25519 and ML-DSA).
    fn write_pubkey(&self, dst: &mut [u8]) {
        assert_eq!(dst.len(), PUBKEY);
        dst[PUB_ED25519_RANGE].copy_from_slice(self.ed25519.verifying_key().as_bytes());
        dst[PUB_ML_DSA_RANGE].copy_from_slice(self.mldsa.verifying_key().encode().as_slice());

        #[cfg(feature = "slh_dsa")]
        dst[PUB_SLH_DSA_RANGE].copy_from_slice(&self.slh_dsa.verifying_key().to_bytes());
    }

    /// Returns hash of public key byte representation.
    ///
    /// Consumes instance because we should either make a signature or hash the pubkey, not both.
    fn pubkey_hash(self) -> Hash {
        let mut buf = [0; PUBKEY];
        self.write_pubkey(&mut buf);
        let pubkey_hash = Hash::compute(&buf);
        buf.zeroize(); // We treat the next public key as secret till use, so zeroize buf
        pubkey_hash
    }

    /// Sign a block being built up.
    ///
    /// Consumes instance because we should only make one signature per KeyPair.
    fn sign(self, block: &mut MutBlock) {
        // Write pubkey to buffer because we sign that:
        self.write_pubkey(block.as_mut_pubkey());

        // Compute ed25519 signature. Then write it to the buffer because ML-DSA signs the
        // the ed25519 signature plus the rest of the block (SIGNABLE2_RANGE):
        let sig = self.ed25519.sign(block.as_signable());
        block.as_mut_signature()[SIG_ED25519_RANGE].copy_from_slice(&sig.to_bytes());

        // Compute ML-DSA signature over SIGNABLE2_RANGE, then write it to the buffer:
        let sig = self
            .mldsa
            .expanded_key()
            .sign_deterministic(block.as_signable2(), SIGNING_CTX_ML_DSA)
            .unwrap();
        block.as_mut_signature()[SIG_ML_DSA_RANGE].copy_from_slice(sig.encode().as_slice());

        #[cfg(feature = "slh_dsa")]
        {
            let sig = self
                .slh_dsa
                .try_sign_with_context(block.as_signable3(), SIGNING_CTX_SLH_DSA, None)
                .unwrap();
            block.as_mut_signature()[SIG_SLH_DSA_RANGE].copy_from_slice(sig.to_bytes().as_slice());
        }
    }
}

pub(crate) struct SecretSigner {
    keypair: KeyPair,
    next_pubkey_hash: Hash,
}

impl SecretSigner {
    pub(crate) fn new(seed: &Seed, index: u64) -> Self {
        assert_ne!(seed.secret, seed.next_secret);
        Self {
            keypair: KeyPair::new(&seed.secret, index),
            next_pubkey_hash: KeyPair::new(&seed.next_secret, index + 1).pubkey_hash(),
        }
    }

    /// Sign a [MutBlock].
    pub(crate) fn sign(self, block: &mut MutBlock) {
        // First write next_pubkey_hash because that's part of what we sign:
        block.set_next_pubkey_hash(&self.next_pubkey_hash);
        self.keypair.sign(block);
    }
}

struct Hybrid<'a> {
    block: &'a Block<'a>,
}

impl<'a> Hybrid<'a> {
    fn new(block: &'a Block<'a>) -> Self {
        Self { block }
    }

    #[cfg(feature = "slh_dsa")]
    fn as_pub_slhdsa(&self) -> &[u8] {
        &self.block.as_pubkey()[PUB_SLH_DSA_RANGE]
    }

    fn as_pub_mldsa(&self) -> &[u8] {
        &self.block.as_pubkey()[PUB_ML_DSA_RANGE]
    }

    fn as_pub_ed25519(&self) -> &[u8] {
        &self.block.as_pubkey()[PUB_ED25519_RANGE]
    }

    #[cfg(feature = "slh_dsa")]
    fn as_sig_slhdsa(&self) -> &[u8] {
        &self.block.as_signature()[SIG_SLH_DSA_RANGE]
    }

    fn as_sig_mldsa(&self) -> &[u8] {
        &self.block.as_signature()[SIG_ML_DSA_RANGE]
    }

    fn as_sig_ed25519(&self) -> &[u8] {
        &self.block.as_signature()[SIG_ED25519_RANGE]
    }

    #[cfg(feature = "slh_dsa")]
    fn verify_slhdsa(&self) -> bool {
        let pubkey = slh_dsa::VerifyingKey::<Sha2_128f>::try_from(self.as_pub_slhdsa()).unwrap();
        let sig = slh_dsa::Signature::<Sha2_128f>::try_from(self.as_sig_slhdsa()).unwrap();
        pubkey
            .try_verify_with_context(self.block.as_signable3(), SIGNING_CTX_SLH_DSA, &sig)
            .is_ok()
        /*
        let pubenc = ml_dsa::EncodedVerifyingKey::<MlDsa44>::try_from(self.as_pub_mldsa()).unwrap();
        let pubkey = ml_dsa::VerifyingKey::<MlDsa44>::decode(&pubenc);
        let sigenc = ml_dsa::EncodedSignature::<MlDsa44>::try_from(self.as_sig_mldsa()).unwrap();
        if let Some(sig) = ml_dsa::Signature::<MlDsa44>::decode(&sigenc) {
            pubkey.verify_with_context(self.block.as_signable2(), SIGNING_CTX_ML_DSA, &sig)
        } else {
            false
        }
        */
    }

    fn verify_mldsa(&self) -> bool {
        let pubenc = ml_dsa::EncodedVerifyingKey::<MlDsa44>::try_from(self.as_pub_mldsa()).unwrap();
        let pubkey = ml_dsa::VerifyingKey::<MlDsa44>::decode(&pubenc);
        let sigenc = ml_dsa::EncodedSignature::<MlDsa44>::try_from(self.as_sig_mldsa()).unwrap();
        if let Some(sig) = ml_dsa::Signature::<MlDsa44>::decode(&sigenc) {
            pubkey.verify_with_context(self.block.as_signable2(), SIGNING_CTX_ML_DSA, &sig)
        } else {
            false
        }
    }

    fn verify_ed25519(&self) -> bool {
        let sigbuf = self.as_sig_ed25519();
        let pubkeybuf = self.as_pub_ed25519();
        let sig = ed25519_dalek::Signature::from_bytes(sigbuf.try_into().unwrap());
        match ed25519_dalek::VerifyingKey::from_bytes(pubkeybuf.try_into().unwrap()) {
            Ok(pubkey) => pubkey.verify_strict(self.block.as_signable(), &sig).is_ok(),
            _ => false,
        }
    }

    #[cfg(not(feature = "slh_dsa"))]
    fn verify(&self) -> bool {
        self.verify_ed25519() && self.verify_mldsa()
    }

    #[cfg(feature = "slh_dsa")]
    fn verify(&self) -> bool {
        self.verify_ed25519() && self.verify_mldsa() && self.verify_slhdsa()
    }
}

/// Verify the signature of a [Block].
pub(crate) fn verify_block_signature(block: &Block) -> bool {
    let hybrid = Hybrid::new(block);
    hybrid.verify()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_ed25519_keypair() {
        let secret = Secret::from_bytes([69; SECRET]);
        let key = build_ed25519_keypair(&secret, 0);
        assert_eq!(
            Hash::compute(key.verifying_key().as_bytes()),
            Hash::from_z32(
                b"VSG68HRIZOYYTXFLRF9QKF9MEHGWRQSY67OWLM8GCGS4T7B5PCK696RYP6XAH69HDM4DEXZD"
            )
            .unwrap()
        );

        let key = build_ed25519_keypair(&secret, 1);
        assert_eq!(
            Hash::compute(key.verifying_key().as_bytes()),
            Hash::from_z32(
                b"SLPPWVBNK7HPM4QG59YYJD7JW6XQSZ6UQDCIXCESL6HLDDB76TWHMEMA4TD9UO5N95L7X7GA"
            )
            .unwrap()
        );
    }

    #[test]
    fn test_build_ml_dsa_keypair() {
        let secret = Secret::from_bytes([69; SECRET]);

        let key0 = build_ml_dsa_keypair(&secret, 0);
        assert_eq!(
            Hash::compute(key0.verifying_key().encode().as_slice()),
            Hash::from_z32(
                b"5NE88TQG6PYDZB5FIMN967CQ6ZMIFUVM74FMKKHNOCWFCAOZDBLN9GVD6B4ZMSHNTIIJ4I4L"
            )
            .unwrap()
        );

        let key1 = build_ml_dsa_keypair(&secret, 1);
        assert_eq!(
            Hash::compute(key1.verifying_key().encode().as_slice()),
            Hash::from_z32(
                b"QYHK6ZNWUPF5W5DHBP5DOKL857K6QMBKJDZS6OIH8PYBFPI6TYLZLYALOOBJHKCLSYEHOGUS"
            )
            .unwrap()
        );
    }

    #[test]
    #[cfg(feature = "slh_dsa")]
    fn test_build_slh_dsa_keypair() {
        let secret = Secret::from_bytes([69; SECRET]);

        let key0 = build_slh_dsa_keypair(&secret, 0);
        assert_eq!(
            Hash::compute(&key0.verifying_key().to_bytes()),
            Hash::from_z32(
                b"V8F4BLV8AGOISFMKQU6YHWPCK4RLJ48ISBTICITMRWOCGPSX5Z5ZBD4FIROOPDVHYXY44NEV"
            )
            .unwrap()
        );

        let key1 = build_slh_dsa_keypair(&secret, 1);
        assert_eq!(
            Hash::compute(&key1.verifying_key().to_bytes()),
            Hash::from_z32(
                b"565EMWSMFXWC64XGJWNN44M5PM49DRVBBBUFJN9GUN8W6FWI7XYP4NLRUH55QWPNCGE644XZ"
            )
            .unwrap()
        );
    }

    #[test]
    fn test_keypair_new() {
        let secret = Secret::from_bytes([42; SECRET]);
        let pair = KeyPair::new(&secret, 0);

        let mut pubkey = [0u8; PUBKEY];
        pair.write_pubkey(&mut pubkey);

        #[cfg(not(feature = "slh_dsa"))]
        let z32 = b"QPFPESMUZSXJBXL7CQHZQBJA7YPS96GNHRKHPSWGRXSQKKX8C8ICUW7T7GERLDD75AZF6TBZ";

        #[cfg(feature = "slh_dsa")]
        let z32 = b"MJAR8KWKNMDF8ZJ89FOO8VWEGVMOS9Q9TNE7QCJ6HQH74Q6LTSW5T74NK9O68R66EGGEA7NO";

        assert_eq!(Hash::compute(&pubkey), Hash::from_z32(z32).unwrap());
    }

    #[test]
    fn test_keypair_pubkey_hash() {
        let pair = KeyPair::new(&Secret::from_bytes([69; SECRET]), 0);

        #[cfg(not(feature = "slh_dsa"))]
        assert_eq!(
            pair.pubkey_hash(),
            Hash::from_z32(
                b"NC6KJX8GHPTH8F47DE6ICK9A4BR4N5RMVBAFZCAVINXCWF4GCIM47D8IMNFBRA5Z4IIRLU8B"
            )
            .unwrap()
        );

        #[cfg(feature = "slh_dsa")]
        assert_eq!(
            pair.pubkey_hash(),
            Hash::from_z32(
                b"XIL9AIPXEW8YEJ7BDSARQN4DWOHNRE4FDGKFXM5DTE6JVSL6BTWLGQXRXJNRN8U99NWD7N69"
            )
            .unwrap()
        );
    }
}
