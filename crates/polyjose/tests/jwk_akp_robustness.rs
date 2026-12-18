//! Hostile-input checks for AKP / ML-DSA (RFC 9964; ADR 0078 §2, §3, §9;
//! RFC 8725 §3), black box (ADR 0008 layer 3): arbitrary members never
//! panic the importer, a key imports only when `priv` derives `pub`,
//! arbitrary signature octets and mutations of a valid signature (most of
//! them in its hint encoding) never verify, non-canonical `priv` is
//! `InvalidBase64`, and an AKP key is refused by the PEM/DER export.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a panic is a failed assertion

use std::sync::OnceLock;

use polyjose::Error;
use polyjose::jwa::SigningAlg;
use polyjose::jwk::Jwk;
use polyjose::jws::{VerifyOptions, verify_compact};
use polyjose::keys::{KeyFormat, generate_for};
use polyjose::util::b64url_encode;
use proptest::prelude::*;

const NAMES: [&str; 3] = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
const PUB_LENS: [usize; 3] = [1312, 1952, 2592];
/// The length of the hint encoding at the end of a signature, ω + k
/// octets (FIPS 204 Table 1: ω = 80, 55, 75 and k = 4, 6, 8; Algorithm 20,
/// HintBitPack).
const HINT_LENS: [usize; 3] = [84, 61, 83];
/// The signature lengths (FIPS 204 Table 2).
const SIG_LENS: [usize; 3] = [2420, 3309, 4627];

/// Per parameter set: the public key, the signing input
/// `header.payload` (RFC 7515 §5.1) and a valid signature over it, made
/// once for every case of the mutation property.
fn signed() -> &'static [(Jwk, String, Vec<u8>); 3] {
    static SIGNED: OnceLock<[(Jwk, String, Vec<u8>); 3]> = OnceLock::new();
    SIGNED.get_or_init(|| {
        NAMES.map(|name| {
            let key = generate_for(SigningAlg::from(name)).unwrap();
            let mut header = polyjose::header::Header::new();
            header.alg = Some(name.to_owned());
            let protected = polyjose::jws::ProtectedHeader::new(header).unwrap();
            let token = polyjose::jws::sign_compact(
                &protected,
                b"payload",
                &key,
                &polyjose::jws::SignOptions::new(),
            )
            .unwrap();
            let (input, signature) = token.rsplit_once('.').unwrap();
            let signature = polyjose::util::b64url_decode(signature).unwrap();
            (key.to_public().unwrap(), input.to_owned(), signature)
        })
    })
}

fn akp_text(alg: &str, public: &[u8], private: Option<&[u8]>) -> String {
    let mut text = format!(
        r#"{{"kty":"AKP","alg":"{alg}","pub":"{}""#,
        b64url_encode(public)
    );
    if let Some(private) = private {
        text.push_str(&format!(r#","priv":"{}""#, b64url_encode(private)));
    }
    text.push('}');
    text
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Any `alg` text, `pub` and `priv` octets: import returns a result
    /// (never a panic), and a private key is accepted only if `priv`
    /// derives `pub`, which random octets never do.
    #[test]
    fn import_of_arbitrary_members_never_panics_or_accepts_a_forged_pair(
        alg in prop_oneof![
            Just("ML-DSA-44".to_owned()),
            Just("ML-DSA-65".to_owned()),
            Just("ML-DSA-87".to_owned()),
            "[ -~]{0,12}",
        ],
        pub_len in prop_oneof![Just(1312usize), Just(1952), Just(2592), 0usize..40],
        public in proptest::collection::vec(any::<u8>(), 0..8),
        priv_len in prop_oneof![Just(32usize), 0usize..40],
        private in proptest::collection::vec(any::<u8>(), 0..8),
    ) {
        let fill = |seed: &[u8], len: usize| -> Vec<u8> {
            (0..len).map(|i| seed.get(i % seed.len().max(1)).copied().unwrap_or(0).wrapping_add(i as u8)).collect()
        };
        let text = akp_text(&alg, &fill(&public, pub_len), Some(&fill(&private, priv_len)));
        // A private key with random `pub`/`priv` must be refused.
        prop_assert!(Jwk::from_json(text.as_bytes()).is_err());
        // The same `pub` alone: Ok only for a known `alg` and exact length.
        let public_only = akp_text(&alg, &fill(&public, pub_len), None);
        let result = Jwk::from_json(public_only.as_bytes());
        let expected_ok = NAMES.iter().zip(PUB_LENS).any(|(n, l)| *n == alg && l == pub_len);
        prop_assert_eq!(result.is_ok(), expected_ok);
    }

    /// Arbitrary signature octets never verify under a generated public key,
    /// and the failure is `InvalidSignature` (ADR 0026 §2).
    #[test]
    fn arbitrary_signatures_never_verify(
        which in 0usize..3,
        sig in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let jwk = generate_for(SigningAlg::from(NAMES[which])).unwrap().to_public().unwrap();
        let alg = SigningAlg::from(NAMES[which]);
        let header = b64url_encode(format!(r#"{{"alg":"{}"}}"#, NAMES[which]).as_bytes());
        let token = format!("{header}.{}.{}", b64url_encode(b"payload"), b64url_encode(&sig));
        let allow = [alg];
        let opts = VerifyOptions::new(&allow).unwrap();
        prop_assert_eq!(verify_compact(&token, &jwk, &opts).err(), Some(Error::InvalidSignature));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(768))]

    /// A valid full-length signature with one to three octets changed
    /// never verifies and is always `InvalidSignature`, never a panic
    /// (ADR 0026 §2). Three changes in four fall in the last ω + k octets,
    /// the hint encoding, whose decoding (FIPS 204 Algorithm 21,
    /// HintBitUnpack) rejects malformed hints and whose every
    /// well-formed change alters w1' and so the challenge (Algorithm 8).
    #[test]
    fn mutated_signatures_never_verify(
        which in 0usize..3,
        edits in proptest::collection::vec(
            (prop_oneof![3 => Just(true), 1 => Just(false)], any::<prop::sample::Index>(), 1u8..=255),
            1..=3,
        ),
    ) {
        let (jwk, input, signature) = &signed()[which];
        prop_assert_eq!(signature.len(), SIG_LENS[which]);
        let mut mutated = signature.clone();
        let hint_start = mutated.len() - HINT_LENS[which];
        for (in_hint, index, flip) in &edits {
            let at = if *in_hint {
                hint_start + index.index(HINT_LENS[which])
            } else {
                index.index(mutated.len())
            };
            mutated[at] ^= flip;
        }
        // Edits may cancel out; only a changed signature must fail.
        prop_assume!(mutated != *signature);
        let token = format!("{input}.{}", b64url_encode(&mutated));
        let allow = [SigningAlg::from(NAMES[which])];
        let opts = VerifyOptions::new(&allow).unwrap();
        prop_assert_eq!(verify_compact(&token, jwk, &opts).err(), Some(Error::InvalidSignature));
    }
}

/// The unmutated signatures of the mutation property verify, so its
/// failures come from the mutation.
#[test]
fn mutation_property_signatures_verify() {
    for (which, (jwk, input, signature)) in signed().iter().enumerate() {
        let token = format!("{input}.{}", b64url_encode(signature));
        let allow = [SigningAlg::from(NAMES[which])];
        let opts = VerifyOptions::new(&allow).unwrap();
        assert!(
            verify_compact(&token, jwk, &opts).is_ok(),
            "{}",
            NAMES[which]
        );
    }
}

/// RFC 7515 §2 (canonical unpadded base64url) applies to `priv`: a
/// 43-character value whose last character has non-zero trailing bits is
/// `InvalidBase64`, before any length or derivation check (ADR 0078 §2).
#[test]
fn non_canonical_priv_trailing_bits_are_invalid_base64() {
    let key = generate_for(SigningAlg::MlDsa44).unwrap();
    let mut object = key.to_object();
    // 32 zero octets are 43 characters ending in `A`; `B` sets a trailing bit.
    object.insert("priv", format!("{}B", "A".repeat(42)));
    assert_eq!(Jwk::from_object(&object).err(), Some(Error::InvalidBase64));
    object.insert("priv", format!("{}A", "A".repeat(42)));
    assert_eq!(
        Jwk::from_object(&object).err(),
        Some(Error::InvalidKey("AKP private key priv does not match pub"))
    );
}

/// ADR 0078 §9: ML-DSA keys have no PEM/DER form.
#[test]
fn akp_keys_have_no_pem_or_der_form() {
    for name in NAMES {
        let key = generate_for(SigningAlg::from(name)).unwrap();
        let public = key.to_public().unwrap();
        for k in [&key, &public] {
            for format in [KeyFormat::Pkcs8, KeyFormat::Spki, KeyFormat::Sec1] {
                assert_eq!(
                    k.to_pem(format).err(),
                    Some(Error::UnsupportedAlgorithm),
                    "{name}"
                );
                assert_eq!(
                    k.to_der(format).err(),
                    Some(Error::UnsupportedAlgorithm),
                    "{name}"
                );
            }
        }
    }
}

/// RFC 8725 §3.1, §3.2: the header `alg` never selects the algorithm. An ML-DSA
/// token is refused under an allow-list without its name, and `none`,
/// a lower-case name and another parameter set never verify.
#[test]
fn alg_confusion_is_refused() {
    let key = generate_for(SigningAlg::MlDsa65)
        .unwrap()
        .to_public()
        .unwrap();
    let sig = b64url_encode(&vec![0u8; 3309]);
    let payload = b64url_encode(b"x");
    for header_alg in [
        "ML-DSA-65",
        "ML-DSA-44",
        "ml-dsa-65",
        "none",
        "ES256",
        "HS256",
    ] {
        let header = b64url_encode(format!(r#"{{"alg":"{header_alg}"}}"#).as_bytes());
        let token = format!("{header}.{payload}.{sig}");
        for allow in [
            vec![SigningAlg::ES256],
            vec![SigningAlg::HS256],
            vec![SigningAlg::MlDsa44],
        ] {
            let result = verify_compact(&token, &key, &VerifyOptions::new(&allow).unwrap());
            assert!(result.is_err(), "{header_alg} under {allow:?} verified");
        }
        let allow = [SigningAlg::MlDsa65];
        let result = verify_compact(&token, &key, &VerifyOptions::new(&allow).unwrap());
        assert!(result.is_err(), "{header_alg} with zero signature verified");
    }
}
