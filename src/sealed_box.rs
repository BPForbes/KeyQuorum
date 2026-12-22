//! Anonymous sealing to an X25519 public key: libsodium's `crypto_box_seal`.
//!
//! The sealed bytes are stored and wire format (`.kqpb`, `.kqxb`, `wrapped_share`, sealed
//! bridge keys, parent-key shares), so they never change:
//!
//! ```text
//! ephemeral X25519 public key (32) || Poly1305 tag (16) || ciphertext
//! nonce = BLAKE2b-192(ephemeral public key || recipient public key)
//! key   = HSalsa20(X25519(ephemeral secret, recipient public key), 0)
//! ```
//!
//! This replaces the `crypto_box` crate, whose only release line (0.9) is held on
//! `curve25519-dalek` 4, which RUSTSEC-2026-0620 covers with no patched 4.x. Nothing here is a
//! new primitive: X25519 is `x25519-dalek`, XSalsa20-Poly1305 and HSalsa20 are the same
//! `crypto_secretbox` and `salsa20` crates `crypto_box` was built on, and BLAKE2b is `blake2`.
//! `sealed_box/tests.rs` holds letters sealed by `crypto_box` 0.9.1 and by libsodium.
//!
//! As in libsodium the whole clamped scalar is multiplied. `crypto_box` first reduced it modulo
//! the group order, which gives the same result for every key a generator makes and differs only
//! for a crafted public key with a small-order component.

#[allow(unused_imports)]
use crate::nostd::*;
use blake2::digest::consts::U24;
use blake2::{Blake2b, Digest};
use crypto_secretbox::aead::generic_array::GenericArray;
use crypto_secretbox::{AeadInPlace, Kdf, KeyInit, Nonce, Tag, XSalsa20Poly1305};
use salsa20::Salsa20;
use zeroize::{Zeroize, Zeroizing};

const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

/// Bytes a seal adds: the ephemeral public key and the Poly1305 tag.
pub const SEALBYTES: usize = KEY_LEN + TAG_LEN;

/// A box that does not open: the wrong key, or bytes that were changed or cut short.
/// Carries no further detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsealError;

/// An X25519 public key a payload is sealed to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey([u8; KEY_LEN]);

/// An X25519 secret key, zeroed when dropped.
#[derive(Clone)]
pub struct SecretKey(x25519_dalek::StaticSecret);

impl PublicKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn to_bytes(&self) -> [u8; KEY_LEN] {
        self.0
    }

    /// Seal `plaintext` to this key under a fresh ephemeral key pair. Does not judge the
    /// recipient key: a caller given one from outside checks
    /// [`crate::envelope::is_weak_x25519_public_key`] first.
    pub fn seal(&self, plaintext: &[u8]) -> Vec<u8> {
        self.seal_with(&SecretKey::generate(), plaintext)
    }

    fn seal_with(&self, ephemeral: &SecretKey, plaintext: &[u8]) -> Vec<u8> {
        let ephemeral_public = ephemeral.public_key();
        let mut out = Vec::with_capacity(SEALBYTES + plaintext.len());
        out.extend_from_slice(&ephemeral_public.0);
        out.extend_from_slice(&[0u8; TAG_LEN]);
        out.extend_from_slice(plaintext);
        let tag = shared_box(ephemeral, self)
            .encrypt_in_place_detached(&nonce(&ephemeral_public, self), &[], &mut out[SEALBYTES..])
            .expect("XSalsa20-Poly1305 without associated data cannot fail");
        out[KEY_LEN..SEALBYTES].copy_from_slice(&tag);
        out
    }
}

impl SecretKey {
    /// A new key from the crate's one random source ([`crate::crypto::fill_random`]).
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        crate::crypto::fill_random(&mut bytes[..]);
        Self::from(*bytes)
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(x25519_dalek::PublicKey::from(&self.0).to_bytes())
    }

    /// The secret bytes as they were given (not clamped).
    pub fn to_bytes(&self) -> [u8; KEY_LEN] {
        self.0.to_bytes()
    }

    /// Open a box sealed to this key.
    pub fn unseal(&self, sealed: &[u8]) -> Result<Vec<u8>, UnsealError> {
        if sealed.len() < SEALBYTES {
            return Err(UnsealError);
        }
        let (header, ciphertext) = sealed.split_at(SEALBYTES);
        let (ephemeral, tag) = header.split_at(KEY_LEN);
        let ephemeral = PublicKey(ephemeral.try_into().map_err(|_| UnsealError)?);
        let mut plaintext = ciphertext.to_vec();
        // The tag is checked before anything is decrypted, so a failure leaves only ciphertext.
        shared_box(self, &ephemeral)
            .decrypt_in_place_detached(
                &nonce(&ephemeral, &self.public_key()),
                &[],
                &mut plaintext,
                Tag::from_slice(tag),
            )
            .map_err(|_| UnsealError)?;
        Ok(plaintext)
    }
}

impl From<[u8; KEY_LEN]> for SecretKey {
    fn from(mut bytes: [u8; KEY_LEN]) -> Self {
        let secret = Self(x25519_dalek::StaticSecret::from(bytes));
        bytes.zeroize();
        secret
    }
}

/// The XSalsa20-Poly1305 key both sides derive: HSalsa20 of the X25519 shared secret.
fn shared_box(secret: &SecretKey, public: &PublicKey) -> XSalsa20Poly1305 {
    let shared = secret
        .0
        .diffie_hellman(&x25519_dalek::PublicKey::from(public.0));
    let mut key = <Salsa20 as Kdf>::kdf(
        GenericArray::from_slice(shared.as_bytes()),
        &GenericArray::default(),
    );
    let secretbox = XSalsa20Poly1305::new(&key);
    key.as_mut_slice().zeroize();
    secretbox
}

fn nonce(ephemeral: &PublicKey, recipient: &PublicKey) -> Nonce {
    let digest: [u8; 24] = Blake2b::<U24>::new()
        .chain_update(ephemeral.0)
        .chain_update(recipient.0)
        .finalize()
        .into();
    digest.into()
}

#[cfg(all(test, feature = "host"))]
#[path = "sealed_box/tests.rs"]
mod tests;
