use super::*;

/// The byte pattern the reference letters were made with.
fn pattern(seed: u8) -> [u8; 32] {
    core::array::from_fn(|i| seed.wrapping_mul(7).wrapping_add(i as u8 * 3))
}

fn recipient(seed: u8) -> SecretKey {
    SecretKey::from(pattern(seed + 100))
}

/// Made with `crypto_box` 0.9.1, the ephemeral key drawn as `pattern(seed)`: (seed, plaintext,
/// recipient public key, sealed). libsodium opens each of them too.
const CRYPTO_BOX_0_9: &[(u8, &[u8], &str, &str)] = &[
    (
        1,
        b"",
        "bd3cbcb1d49ab072133fb8519e755866b410e4fd8cfe672ea933964e9a88a235",
        "5dcf0d8a6a6141364cb5fd97e47c753e6f3fc72acc1550ed38a51cd9274a8d37a7c951d3\
         fda2ff13df4f75cc0f289fa1",
    ),
    (
        2,
        b"KeyQuorum sealed box",
        "30f3d8c06f2b445c0bc21321ac3bf6d9cdcbf1de9de962f56229d02f086d2e3c",
        "3ecb3343a84c62e98ab95c922173404ce08dae771ff993d2b0d17c6d8137bc1dd0fb0d42\
         4529194deec1a9e6982a40e05a6b3900942d6895785e23753b464a283072bab1",
    ),
    (
        3,
        &[0xab; 65],
        "a8754c2c97991eb95bf4004fa691377ce75905508349038e585a33b1b7d4024b",
        "2c38769d0f0d341de9b4010110b8e63fee904ae16feb30fc5a02595d077011507ee1d863\
         96f48e92190921e0cc417036e0bb3043b713984b560a55f541d698b9f847cf66ff675b23\
         5d1f93b6d9e641c64794d3030293237bb4c00555812956ebdbbb761d62756db40b206391\
         45772d983e",
    ),
];

/// Made with libsodium's `crypto_box_seal` to the public key of the bytes 1 to 32.
const LIBSODIUM: (&[u8], &str) = (
    b"sealed by libsodium",
    "82dfcbd7516a5b36f076517dd66f5578787a8019a2fd173594864a82dff8f8624887a4bd\
     c5d75fa05662a6d0cf2cf32d01162b71405fca59ab6de02445f53ab4a741c9",
);

#[test]
fn letters_sealed_by_crypto_box_and_libsodium_still_open() {
    for (seed, plaintext, public, sealed) in CRYPTO_BOX_0_9 {
        let key = recipient(*seed);
        assert_eq!(hex::encode(key.public_key().as_bytes()), *public);
        let opened = key.unseal(&hex::decode(sealed).expect("hex"));
        assert!(opened.as_deref() == Ok(*plaintext), "letter {seed}");
    }
    let key = SecretKey::from(core::array::from_fn(|i| i as u8 + 1));
    let opened = key.unseal(&hex::decode(LIBSODIUM.1).expect("hex"));
    assert!(opened.as_deref() == Ok(LIBSODIUM.0));
}

#[test]
fn sealing_writes_the_bytes_crypto_box_wrote() {
    for (seed, plaintext, _, sealed) in CRYPTO_BOX_0_9 {
        let ephemeral = SecretKey::from(pattern(*seed));
        let ours = recipient(*seed)
            .public_key()
            .seal_with(&ephemeral, plaintext);
        assert_eq!(hex::encode(ours), *sealed, "letter {seed}");
    }
}

#[test]
fn a_fresh_seal_opens_only_for_its_recipient_and_never_repeats() {
    let key = SecretKey::generate();
    let public = PublicKey::from_bytes(key.public_key().to_bytes());
    for len in [0usize, 1, 63, 64, 65, 4096] {
        let plaintext = vec![0x5a; len];
        let sealed = public.seal(&plaintext);
        assert_eq!(sealed.len(), len + SEALBYTES);
        assert_ne!(sealed, public.seal(&plaintext));
        assert!(key.unseal(&sealed) == Ok(plaintext));
        assert!(SecretKey::generate().unseal(&sealed) == Err(UnsealError));
    }
}

#[test]
fn a_changed_or_cut_box_does_not_open() {
    let key = SecretKey::generate();
    let sealed = key.public_key().seal(b"share");
    for index in 0..sealed.len() {
        // The top bit of the ephemeral key is not part of its coordinate, but the nonce
        // covers the whole key, so even that bit is caught.
        for bit in [0x01, 0x80] {
            let mut changed = sealed.clone();
            changed[index] ^= bit;
            assert!(key.unseal(&changed) == Err(UnsealError), "byte {index}");
        }
    }
    for len in 0..sealed.len() {
        assert!(
            key.unseal(&sealed[..len]) == Err(UnsealError),
            "length {len}"
        );
    }
}

#[test]
fn a_secret_key_keeps_the_bytes_it_was_given() {
    let bytes = pattern(9);
    assert!(SecretKey::from(bytes).to_bytes() == bytes);
}
