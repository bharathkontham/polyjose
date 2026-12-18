//! ML-DSA-44/65/87 for JWS and JWT (RFC 9964 §5; ADR 0078 §1, §3, §5),
//! black box (ADR 0008 layer 2): the RFC 9964 Appendix A.1 examples, hedged
//! signing, every JWS serialization, JWT with one key and with a mixed JWK
//! Set, the allow-list and key binding.
//!
//! The A.1 values are read from the committed conformance vectors
//! (`conformance/vectors/jws-rfc9964/`), which hold the RFC 9964
//! Appendix A.1 Figures 3–5 JWSs and public keys verbatim; the private key
//! is the printed all-zeros seed `priv`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a panic is a failed assertion

use polyjose::Error;
use polyjose::header::Header;
use polyjose::json::{self, Object, Value};
use polyjose::jwa::SigningAlg;
use polyjose::jwk::{Jwk, JwkSet};
use polyjose::jws::{
    ProtectedHeader, SignOptions, Signer, VerifyOptions, sign_compact, sign_flattened,
    sign_general, verify_compact, verify_json,
};
use polyjose::jwt::{self, Claims, FixedClock, IssueOptions, Keys, NumericDate, Policy};
use polyjose::util::{b64url_decode, b64url_encode};

/// RFC 9964 Appendix A.1, Figures 3, 4 and 5, as conformance vectors.
const A1: [(&str, &str); 3] = [
    (
        "ML-DSA-44",
        include_str!("../../../conformance/vectors/jws-rfc9964/a1-ml-dsa-44-verify.json"),
    ),
    (
        "ML-DSA-65",
        include_str!("../../../conformance/vectors/jws-rfc9964/a1-ml-dsa-65-verify.json"),
    ),
    (
        "ML-DSA-87",
        include_str!("../../../conformance/vectors/jws-rfc9964/a1-ml-dsa-87-verify.json"),
    ),
];

/// RFC 9964 Appendix A.1: the `priv` of every example, the all-zeros seed.
const ZERO_SEED: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// The RFC 7515 Appendix A.3 P-256 private key, for an ES256 signer beside
/// an ML-DSA one.
const P256: &str = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}"#;

/// One A.1 example: the algorithm, the JWS and the public AKP key.
struct Example {
    alg: SigningAlg,
    jws: String,
    public: Object,
}

impl Example {
    fn public_jwk(&self) -> Jwk {
        Jwk::from_object(&self.public).unwrap()
    }

    /// The printed private JWK: the public key with the all-zeros `priv`.
    fn private_jwk(&self) -> Jwk {
        let mut object = self.public.clone();
        object.insert("priv", ZERO_SEED);
        Jwk::from_object(&object).unwrap()
    }

    /// The public JWK with `extra` members (`use`, `key_ops`, ...).
    fn with(&self, private: bool, extra: &[(&str, Value)]) -> Jwk {
        let mut object = self.public.clone();
        if private {
            object.insert("priv", ZERO_SEED);
        }
        for (name, value) in extra {
            object.insert(*name, value.clone());
        }
        Jwk::from_object(&object).unwrap()
    }
}

fn examples() -> Vec<Example> {
    A1.iter()
        .map(|(alg, text)| {
            let vector = json::parse(text.as_bytes()).unwrap();
            let input = vector.get("input").unwrap();
            let example = Example {
                alg: SigningAlg::from(*alg),
                jws: input.get("jws").unwrap().as_str().unwrap().to_owned(),
                public: input.get("key").unwrap().as_object().unwrap().clone(),
            };
            assert!(example.alg.is_known(), "{alg}");
            example
        })
        .collect()
}

fn allow(alg: &SigningAlg) -> [SigningAlg; 1] {
    [alg.clone()]
}

fn protected(alg: &SigningAlg) -> ProtectedHeader {
    let mut header = Header::new();
    header.alg = Some(alg.as_str().to_owned());
    ProtectedHeader::new(header).unwrap()
}

/// RFC 9964 Appendix A.1: each JWS verifies with its printed public key
/// under the allow-list `[alg]` (RFC 8725 §3.1), and its header names the
/// RFC 7638 thumbprint of that key as `kid` (RFC 9964 §6).
#[test]
fn rfc9964_a1_jws_verify_with_the_printed_public_keys() {
    for ex in examples() {
        let key = ex.public_jwk();
        let verified = verify_compact(&ex.jws, &key, &VerifyOptions::new(&allow(&ex.alg)).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e:?}", ex.alg));
        assert_eq!(verified.alg, ex.alg);
        assert_eq!(
            *verified.payload,
            "It’s a dangerous business, Frodo, going out your door.".as_bytes()
        );
        let kid = verified.protected.as_ref().and_then(|h| h.kid.clone());
        assert_eq!(
            kid.as_deref(),
            Some(key.thumbprint_sha256().as_str()),
            "{}",
            ex.alg
        );
        // The private key verifies too (RFC 9964 §3: it carries `pub`).
        assert!(
            verify_compact(
                &ex.jws,
                &ex.private_jwk(),
                &VerifyOptions::new(&allow(&ex.alg)).unwrap()
            )
            .is_ok()
        );
    }
}

/// PRD 0011 acceptance 1: outside the allow-list the A.1 JWS is
/// `AlgorithmNotAllowed`; with one signature bit flipped it is
/// `InvalidSignature`.
#[test]
fn rfc9964_a1_jws_need_the_allow_list_and_an_intact_signature() {
    for ex in examples() {
        let key = ex.public_jwk();
        assert_eq!(
            verify_compact(
                &ex.jws,
                &key,
                &VerifyOptions::new(&[SigningAlg::ES256]).unwrap()
            )
            .err(),
            Some(Error::AlgorithmNotAllowed),
            "{}",
            ex.alg
        );
        let (input, signature) = ex.jws.rsplit_once('.').unwrap();
        let mut sig = b64url_decode(signature).unwrap();
        for bit in [0usize, 7, sig.len() * 4, sig.len() * 8 - 1] {
            sig[bit / 8] ^= 1 << (bit % 8);
            let tampered = format!("{input}.{}", b64url_encode(&sig));
            assert_eq!(
                verify_compact(
                    &tampered,
                    &key,
                    &VerifyOptions::new(&allow(&ex.alg)).unwrap()
                )
                .err(),
                Some(Error::InvalidSignature),
                "{} bit {bit}",
                ex.alg
            );
            sig[bit / 8] ^= 1 << (bit % 8);
        }
        // A key of another parameter set is not bound to the header `alg`.
        for other in examples().iter().filter(|o| o.alg != ex.alg) {
            assert_eq!(
                verify_compact(
                    &ex.jws,
                    &other.public_jwk(),
                    &VerifyOptions::new(&allow(&ex.alg)).unwrap()
                )
                .err(),
                Some(Error::KeyAlgorithmMismatch)
            );
        }
    }
}

/// RFC 9964 Appendix A.1, PRD 0011 acceptance 2: with a fixed RNG of 32
/// zero octets (the FIPS 204 deterministic variant, through the hedged code
/// path; ADR 0078 §5), signing each A.1 signing input with the all-zeros
/// seed reproduces the printed signature, and so the JWS, byte for byte.
#[cfg(feature = "insecure-test-vectors")]
#[test]
fn rfc9964_a1_signatures_are_reproduced_with_a_zero_rnd() {
    use polyjose::insecure_test_vectors::FixedRng;
    for ex in examples() {
        let key = ex.private_jwk();
        let (input, signature) = ex.jws.rsplit_once('.').unwrap();
        let mut rng = FixedRng::new([0u8; 32]);
        let sig =
            polyjose::jws::sign_reproducible(&ex.alg, &key, input.as_bytes(), &mut rng).unwrap();
        assert_eq!(rng.remaining(), 0, "{}: rnd is 32 octets", ex.alg);
        assert_eq!(sig, b64url_decode(signature).unwrap(), "{}", ex.alg);
        assert_eq!(format!("{input}.{}", b64url_encode(&sig)), ex.jws);
        // Key binding still runs: the public key and another algorithm are
        // refused, and the hook serves only the ML-DSA family.
        let mut rng = FixedRng::new([0u8; 32]);
        assert_eq!(
            polyjose::jws::sign_reproducible(&ex.alg, &ex.public_jwk(), input.as_bytes(), &mut rng),
            Err(Error::KeyAlgorithmMismatch)
        );
    }
    let p256 = Jwk::from_json(P256.as_bytes()).unwrap();
    let mut rng = FixedRng::new([0u8; 64]);
    assert_eq!(
        polyjose::jws::sign_reproducible(&SigningAlg::ES256, &p256, b"x", &mut rng),
        Err(Error::UnsupportedAlgorithm)
    );
}

/// ADR 0078 §5: without a fixed RNG, rnd comes from the OS CSPRNG, so two
/// signatures of the same input differ, and both verify.
#[test]
fn signing_is_hedged() {
    for ex in examples() {
        let key = ex.private_jwk();
        let a = sign_compact(&protected(&ex.alg), b"payload", &key, &SignOptions::new()).unwrap();
        let b = sign_compact(&protected(&ex.alg), b"payload", &key, &SignOptions::new()).unwrap();
        assert_ne!(a, b, "{}", ex.alg);
        let allowed = allow(&ex.alg);
        let opts = VerifyOptions::new(&allowed).unwrap();
        for token in [&a, &b] {
            assert!(verify_compact(token, &ex.public_jwk(), &opts).is_ok());
        }
    }
}

/// RFC 9964 §5, ADR 0078 §1: every JWS serialization, the general JSON
/// serialization also beside an ES256 signer (RFC 7515 §7.2.1), and
/// detached content (RFC 7515 Appendix F).
#[test]
fn every_serialization_signs_and_verifies() {
    let p256 = Jwk::from_json(P256.as_bytes()).unwrap();
    for ex in examples() {
        let key = ex.private_jwk();
        let public = ex.public_jwk();
        let allowed = allow(&ex.alg);
        let opts = VerifyOptions::new(&allowed).unwrap();
        let flattened = sign_flattened(
            &Signer::new(&key).protected(protected(&ex.alg)),
            b"payload",
            &SignOptions::new(),
        )
        .unwrap();
        assert_eq!(
            *verify_json(&flattened, &public, &opts).unwrap().payload,
            b"payload"
        );
        let general = sign_general(
            &[
                Signer::new(&p256).protected(protected(&SigningAlg::ES256)),
                Signer::new(&key).protected(protected(&ex.alg)),
            ],
            b"payload",
            &SignOptions::new(),
        )
        .unwrap();
        let verified = verify_json(&general, &public, &opts).unwrap();
        assert_eq!(verified.signature_index, 1, "{}", ex.alg);
        assert_eq!(verified.alg, ex.alg);
        let both = [SigningAlg::ES256, ex.alg.clone()];
        let p256_public = p256.to_public().unwrap();
        let es256 =
            verify_json(&general, &p256_public, &VerifyOptions::new(&both).unwrap()).unwrap();
        assert_eq!(es256.signature_index, 0);
        let detached = sign_compact(
            &protected(&ex.alg),
            b"detached",
            &key,
            &SignOptions::new().detached(true),
        )
        .unwrap();
        let verified = verify_compact(
            &detached,
            &public,
            &VerifyOptions::new(&allow(&ex.alg))
                .unwrap()
                .detached_payload(b"detached"),
        )
        .unwrap();
        assert_eq!(verified.alg, ex.alg);
    }
}

/// ADR 0078 §3 (ADR 0026 §2 step 8 amended): an ML-DSA key serves only the
/// algorithm its `alg` names; `use` and `key_ops` apply as for every key
/// (RFC 7517 §4.2–§4.3); a public key never signs; `none` stays refused.
#[test]
fn key_binding_at_sign_and_verify() {
    let all = examples();
    let ex65 = &all[1];
    assert_eq!(ex65.alg, SigningAlg::MlDsa65);
    let key = ex65.private_jwk();
    let token = sign_compact(&protected(&ex65.alg), b"x", &key, &SignOptions::new()).unwrap();
    for other in [SigningAlg::MlDsa44, SigningAlg::MlDsa87] {
        assert_eq!(
            sign_compact(&protected(&other), b"x", &key, &SignOptions::new()).err(),
            Some(Error::KeyAlgorithmMismatch),
            "sign {other}"
        );
        // A token relabelled as `other`, verified with `other` allowed.
        let relabelled = format!(
            "{}.{}",
            protected(&other).encoded(),
            token.split_once('.').unwrap().1
        );
        assert_eq!(
            verify_compact(
                &relabelled,
                &key,
                &VerifyOptions::new(&allow(&other)).unwrap()
            )
            .err(),
            Some(Error::KeyAlgorithmMismatch),
            "verify {other}"
        );
    }
    let mismatched = [
        ex65.with(true, &[("use", Value::from("enc"))]),
        ex65.with(
            true,
            &[("key_ops", Value::from(vec![Value::from("encrypt")]))],
        ),
        ex65.with(
            true,
            &[("key_ops", Value::from(vec![Value::from("verify")]))],
        ),
    ];
    let allowed = allow(&ex65.alg);
    let opts = VerifyOptions::new(&allowed).unwrap();
    for (i, bad) in mismatched.iter().enumerate() {
        assert_eq!(
            sign_compact(&protected(&ex65.alg), b"x", bad, &SignOptions::new()).err(),
            Some(Error::KeyAlgorithmMismatch),
            "sign {i}"
        );
        if i < 2 {
            assert_eq!(
                verify_compact(&token, bad, &opts).err(),
                Some(Error::KeyAlgorithmMismatch),
                "verify {i}"
            );
        }
    }
    // `key_ops: ["verify"]` still verifies, `["sign"]` still signs.
    assert!(verify_compact(&token, &mismatched[2], &opts).is_ok());
    let sign_only = ex65.with(true, &[("key_ops", Value::from(vec![Value::from("sign")]))]);
    assert!(sign_compact(&protected(&ex65.alg), b"x", &sign_only, &SignOptions::new()).is_ok());
    assert_eq!(
        sign_compact(
            &protected(&ex65.alg),
            b"x",
            &ex65.public_jwk(),
            &SignOptions::new()
        )
        .err(),
        Some(Error::KeyAlgorithmMismatch)
    );
    // An ES256 key with ML-DSA-65, and the ML-DSA key with ES256.
    let p256 = Jwk::from_json(P256.as_bytes()).unwrap();
    assert_eq!(
        sign_compact(&protected(&ex65.alg), b"x", &p256, &SignOptions::new()).err(),
        Some(Error::KeyAlgorithmMismatch)
    );
    assert_eq!(
        sign_compact(
            &protected(&SigningAlg::ES256),
            b"x",
            &key,
            &SignOptions::new()
        )
        .err(),
        Some(Error::KeyAlgorithmMismatch)
    );
    assert_eq!(
        sign_compact(
            &protected(&SigningAlg::None),
            b"x",
            &key,
            &SignOptions::new()
        )
        .err(),
        Some(Error::AlgorithmNotAllowed)
    );
}

/// RFC 9964 §5: the signature has the parameter set's length (FIPS 204
/// Table 2), and a signature of another length is `InvalidSignature`.
#[test]
fn signature_lengths_follow_fips_204() {
    for (ex, len) in examples().iter().zip([2420usize, 3309, 4627]) {
        let token = sign_compact(
            &protected(&ex.alg),
            b"x",
            &ex.private_jwk(),
            &SignOptions::new(),
        )
        .unwrap();
        let (input, sig) = token.rsplit_once('.').unwrap();
        let sig = b64url_decode(sig).unwrap();
        assert_eq!(sig.len(), len, "{}", ex.alg);
        let allowed = allow(&ex.alg);
        let opts = VerifyOptions::new(&allowed).unwrap();
        for bad in [
            &sig[..len - 1],
            &[sig.as_slice(), &[0]].concat()[..],
            &[][..],
        ] {
            assert_eq!(
                verify_compact(
                    &format!("{input}.{}", b64url_encode(bad)),
                    &ex.public_jwk(),
                    &opts
                )
                .err(),
                Some(Error::InvalidSignature),
                "{} {}",
                ex.alg,
                bad.len()
            );
        }
    }
}

fn claims() -> Claims {
    let mut c = Claims::new();
    c.iss = Some("polyjose".into());
    c.sub = Some("ml-dsa".into());
    c.exp = NumericDate::from_secs(2_000_000_000);
    c
}

/// RFC 7519 §7.1–§7.2 with ML-DSA (PRD 0011 R2): one key, and a mixed JWK
/// Set (RFC 7517 §5; owner decision 2026-12-18) whose AKP member is found
/// by `alg` and reported by `key_index` (ADR 0029 §4).
#[test]
fn jwt_signs_and_verifies_with_one_key_and_with_a_mixed_set() {
    let clock = FixedClock(1_700_000_000);
    let p256 = Jwk::from_json(P256.as_bytes()).unwrap();
    let all = examples();
    for (i, ex) in all.iter().enumerate() {
        let token = jwt::sign(
            &claims(),
            &IssueOptions::new(ex.alg.clone()),
            &ex.private_jwk(),
        )
        .unwrap();
        let allowed = allow(&ex.alg);
        let policy = Policy::new(&clock, &allowed).unwrap();
        let verified = jwt::verify(&token, Keys::One(&ex.public_jwk()), &policy).unwrap();
        assert_eq!(verified.alg, ex.alg);
        assert_eq!(verified.claims.sub.as_deref(), Some("ml-dsa"));
        assert_eq!(verified.key_index, None);

        // A mixed set: an EC key, then the three public AKP keys.
        let mut keys = vec![Value::from(p256.to_public().unwrap().to_object())];
        keys.extend(all.iter().map(|e| Value::from(e.public.clone())));
        let mut set = Object::new();
        set.insert("keys", keys);
        let set = JwkSet::from_object(&set).unwrap();
        assert_eq!(set.len(), 4);
        let verified = jwt::verify(&token, Keys::Set(&set), &policy).unwrap();
        assert_eq!(verified.key_index, Some(1 + i), "{}", ex.alg);
        // An ES256 token verifies against the same mixed set.
        let es256 = jwt::sign(&claims(), &IssueOptions::new(SigningAlg::ES256), &p256).unwrap();
        let es_policy = Policy::new(&clock, &[SigningAlg::ES256]).unwrap();
        assert_eq!(
            jwt::verify(&es256, Keys::Set(&set), &es_policy)
                .unwrap()
                .key_index,
            Some(0)
        );
        // Not allowed: the ML-DSA token under an ES256-only policy.
        assert_eq!(
            jwt::verify(&token, Keys::Set(&set), &es_policy).err(),
            Some(Error::AlgorithmNotAllowed)
        );
    }
}
