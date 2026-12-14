use crate::EntropyError;
use crate::always::*;
use blake2::{
    Blake2bMac,
    digest::{
        Mac,
        consts::{U16, U24, U32, U48},
    },
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};
pub use zf_zebrachaos::{Hash, HexError, Zbase32Error};

type Blake2bMac128 = Blake2bMac<U16>;
type Blake2bMac192 = Blake2bMac<U24>;
type Blake2bMac256 = Blake2bMac<U32>;
type Blake2bMac384 = Blake2bMac<U48>;

/// A 384-bit (48-byte) root secret with ZeroizeOnDrop and ConstantTimeEq.
///
/// This value should not be fed directly into any cryptographic primitives. Instead, a derived
/// [SubSecret] should be used.  See [Secret::derive_sub_secret_256()],
/// [Secret::derive_sub_secret_192()].
///
/// # Examples
///
/// ```
/// use zf_zebrachain::Secret;
/// let secret = Secret::generate().unwrap();
/// let new_entropy = Secret::generate().unwrap();
/// let next_secret = secret.mix(&new_entropy);
/// ```
#[derive(Zeroize, ZeroizeOnDrop, Eq, Clone)]
pub struct Secret {
    value: [u8; SECRET],
}

impl Secret {
    /// Return a `Secret` with entropy from [getrandom::fill()].
    pub fn generate() -> Result<Self, EntropyError> {
        let mut buf = [0; SECRET];
        match getrandom::fill(&mut buf) {
            Ok(_) => Ok(Self::from_bytes(buf)),
            Err(err) => Err(EntropyError::new(err)),
        }
    }

    /// Load from a slice.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, core::array::TryFromSliceError> {
        Ok(Self::from_bytes(bytes.try_into()?))
    }

    /// Create a `Secret` from provided bytes.
    pub fn from_bytes(value: [u8; SECRET]) -> Self {
        Self { value }
    }

    /// The raw bytes of the `Secret`.
    pub fn as_bytes(&self) -> &[u8; SECRET] {
        &self.value
    }

    /// Constant time check of whether every byte is a zero.
    pub fn is_zeros(&self) -> bool {
        // FIXME: Do this without comparing to another [u8; SECRET]
        self.value.ct_eq(&[0; SECRET]).into()
    }

    /// Keyed hashing using BLAKE2b-384. The mix*() methods all use this.
    #[doc(hidden)]
    pub fn keyed_hash(&self, input: &[u8]) -> Self {
        if input.len() < 8 {
            panic!(
                "Secret.keyed_hash(): input must be at least 8 bytes, got {}",
                input.len()
            );
        }
        let mut hasher =
            Blake2bMac384::new_with_salt_and_personal(Some(self.as_bytes()), &[], &[]).unwrap();
        hasher.update(input);
        let output = hasher.finalize();
        Self::from_bytes(output.into_bytes().into())
    }

    /// Mix new entropy with this secret to create the next secret.
    pub fn mix(&self, new_entropy: &Self) -> Self {
        self.keyed_hash(new_entropy.as_bytes())
    }

    /// Derive a new secret from this secret and context bytes.
    pub fn mix_with_context(&self, context: &[u8; CONTEXT]) -> Self {
        self.keyed_hash(context)
    }

    /// Derive a new secret from this secret and the bytes in `hash`.
    pub fn mix_with_hash(&self, hash: &Hash) -> Self {
        self.keyed_hash(hash.as_bytes())
    }

    /// Derive a 256-bit (32-byte) sub-secret from this secret, the block index, and context bytes.
    ///
    /// This is used for the XChaCha20Poly1305 key, the ed25519 seed, and the ML-DSA seed.
    pub fn derive_sub_secret_256(&self, block_index: u64, context: &[u8; CONTEXT]) -> SubSecret256 {
        let mut hasher = Blake2bMac256::new_with_salt_and_personal(
            Some(self.as_bytes()),
            &block_index.to_le_bytes(),
            &[],
        )
        .unwrap();
        hasher.update(context);
        let output = hasher.finalize();
        SubSecret::from_bytes(output.into_bytes().into())
    }

    /// Derive a 192-bit (24-byte) sub-secret from this secret, the block index, and context bytes.
    ///
    /// This is used for the XChaCha20Poly1305 nonce.
    pub fn derive_sub_secret_192(&self, block_index: u64, context: &[u8; CONTEXT]) -> SubSecret192 {
        let mut hasher = Blake2bMac192::new_with_salt_and_personal(
            Some(self.as_bytes()),
            &block_index.to_le_bytes(),
            &[],
        )
        .unwrap();
        hasher.update(context);
        let output = hasher.finalize();
        SubSecret::from_bytes(output.into_bytes().into())
    }

    /// Derive a 128-bit (16-byte) sub-secret from this secret, the block index, and context bytes.
    ///
    /// This is used for the XChaCha20Poly1305 nonce.
    pub fn derive_sub_secret_128(&self, block_index: u64, context: &[u8; CONTEXT]) -> SubSecret128 {
        let mut hasher = Blake2bMac128::new_with_salt_and_personal(
            Some(self.as_bytes()),
            &block_index.to_le_bytes(),
            &[],
        )
        .unwrap();
        hasher.update(context);
        let output = hasher.finalize();
        SubSecret::from_bytes(output.into_bytes().into())
    }
}

impl ConstantTimeEq for Secret {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.value.ct_eq(&other.value)
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl core::hash::Hash for Secret {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.value.hash(state)
    }
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str("Secret(<hidden>)")
    }
}

/// Simple buffer with ZeroizeOnDrop and ConstantTimeEq.
#[derive(Zeroize, ZeroizeOnDrop, Eq)]
pub struct SubSecret<const N: usize> {
    value: [u8; N],
}

impl<const N: usize> SubSecret<N> {
    /// Raw bytes of the sub-secret.
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.value
    }

    /// Create a sub-secret from bytes.
    pub fn from_bytes(value: [u8; N]) -> Self {
        Self { value }
    }
}

impl<const N: usize> ConstantTimeEq for SubSecret<N> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.value.ct_eq(&other.value)
    }
}

impl<const N: usize> PartialEq for SubSecret<N> {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl<const N: usize> core::hash::Hash for SubSecret<N> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.value.hash(state)
    }
}

impl<const N: usize> core::fmt::Debug for SubSecret<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str("SubSecret(<hidden>)")
    }
}

/// A 128-bit (16-byte) derived secret.
///
/// This is used for the 3 SLH-DSA 128 seeds.
pub type SubSecret128 = SubSecret<16>;

/// A 192-bit (24-byte) derived secret.
///
/// This is used for the XChaCha20Poly1305 nonce.
pub type SubSecret192 = SubSecret<24>;

/// A 256-bit (32-byte) derived secret.
///
/// This is used for the XChaCha20Poly1305 key, the ed25519 seed, and the ML-DSA seed.
pub type SubSecret256 = SubSecret<32>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_generate_secret() {
        let count = 1024;
        let mut hset = HashSet::new();
        for _ in 0..count {
            assert!(hset.insert(Secret::generate().unwrap()));
        }
        assert_eq!(hset.len(), count);
    }

    #[test]
    fn test_hash_display_fmt() {
        let hash = Hash::from_bytes([42; DIGEST]);
        assert_eq!(
            format!("{hash}"),
            "9CP6OELE9CP6OELE9CP6OELE9CP6OELE9CP6OELE9CP6OELE9CP6OELE9CP6OELE9CP6OELE"
        );
    }

    #[test]
    fn test_hash_debug_fmt() {
        let hash = Hash::from_bytes([42; DIGEST]);
        assert_eq!(
            format!("{hash:?}"),
            "Hash(\"9CP6OELE9CP6OELE9CP6OELE9CP6OELE9CP6OELE9CP6OELE9CP6OELE9CP6OELE9CP6OELE\")"
        );
    }

    #[test]
    fn test_secret_debug_fmt() {
        let secret = Secret::from_bytes([42; SECRET]);
        assert_eq!(format!("{secret:?}"), "Secret(<hidden>)");
    }

    #[test]
    fn test_sub_secret_192_debug_fmt() {
        let secret = SubSecret192::from_bytes([42; 24]);
        assert_eq!(format!("{secret:?}"), "SubSecret(<hidden>)");
    }

    #[test]
    fn test_sub_secret_256_debug_fmt() {
        let secret = SubSecret256::from_bytes([42; 32]);
        assert_eq!(format!("{secret:?}"), "SubSecret(<hidden>)");
    }

    #[test]
    fn test_secret_mix_with_context() {
        let secret = Secret::from_bytes([7; SECRET]);

        let h = secret.mix_with_context(CONTEXT_SECRET);
        assert_eq!(
            h.as_bytes(),
            &[
                35, 198, 160, 225, 60, 140, 148, 63, 70, 67, 122, 93, 231, 105, 254, 64, 219, 221,
                66, 14, 76, 187, 106, 200, 46, 90, 244, 81, 96, 219, 191, 201, 184, 255, 113, 3,
                37, 237, 232, 95, 87, 165, 31, 230, 252, 134, 92, 215
            ]
        );

        let h = secret.mix_with_context(CONTEXT_SECRET_NEXT);
        assert_eq!(
            h.as_bytes(),
            &[
                224, 253, 204, 214, 205, 142, 89, 112, 92, 146, 146, 185, 145, 251, 167, 27, 49,
                38, 81, 141, 56, 236, 60, 220, 149, 168, 87, 57, 63, 55, 29, 87, 119, 179, 104,
                169, 108, 200, 241, 6, 164, 13, 58, 138, 179, 121, 106, 182
            ]
        );

        let secret = Secret::from_bytes([8; SECRET]);

        let h = secret.mix_with_context(CONTEXT_SECRET);
        assert_eq!(
            h.as_bytes(),
            &[
                86, 253, 101, 159, 9, 23, 4, 5, 221, 93, 250, 90, 85, 65, 200, 106, 251, 232, 49,
                128, 1, 26, 40, 121, 134, 49, 243, 54, 121, 199, 28, 232, 230, 110, 203, 12, 21,
                28, 195, 64, 49, 22, 218, 219, 234, 145, 219, 91
            ]
        );

        let h = secret.mix_with_context(CONTEXT_SECRET_NEXT);
        assert_eq!(
            h.as_bytes(),
            &[
                115, 28, 65, 249, 166, 179, 234, 167, 239, 54, 59, 82, 134, 83, 141, 37, 77, 166,
                77, 122, 179, 238, 91, 24, 185, 40, 69, 213, 197, 219, 134, 147, 66, 115, 41, 107,
                159, 26, 210, 122, 45, 128, 152, 254, 57, 212, 225, 198
            ]
        );
    }

    #[test]
    fn test_secret_derive_sub_secret_192() {
        let mut hset: HashSet<SubSecret192> = HashSet::new();
        for _ in 0..69 {
            let secret = Secret::generate().unwrap();
            for block_index in 0..420 {
                for context in [
                    CONTEXT_ED25519,
                    CONTEXT_ML_DSA,
                    CONTEXT_BLOCK_KEY,
                    CONTEXT_BLOCK_NONCE,
                ] {
                    let subsecret = secret.derive_sub_secret_192(block_index, context);
                    assert!(hset.insert(subsecret));
                }
            }
        }
        assert_eq!(hset.len(), 69 * 420 * 4);
    }

    #[test]
    fn test_secret_derive_sub_secret_256() {
        let mut hset: HashSet<SubSecret256> = HashSet::new();
        for _ in 0..69 {
            let secret = Secret::generate().unwrap();
            for block_index in 0..420 {
                for context in [
                    CONTEXT_ED25519,
                    CONTEXT_ML_DSA,
                    CONTEXT_BLOCK_KEY,
                    CONTEXT_BLOCK_NONCE,
                ] {
                    let subsecret = secret.derive_sub_secret_256(block_index, context);
                    assert!(hset.insert(subsecret));
                }
            }
        }
        assert_eq!(hset.len(), 69 * 420 * 4);
    }
}
