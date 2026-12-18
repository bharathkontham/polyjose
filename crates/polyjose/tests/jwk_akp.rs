//! AKP JWKs (RFC 9964 §3–§4, §6, §7.3–§7.4; ADR 0078 §2–§4, §6), black
//! box (ADR 0008 layer 2): each import rule and its error code in the
//! documented order, export and round trips, `to_public`, thumbprints, the
//! `alg` binding, mixed JWK Sets and the selector, and that no seed reaches
//! `Debug` or an error.
//!
//! The keys are the RFC 9964 Appendix A.1 examples (Figures 3–5, via the
//! committed conformance vectors) and keys generated with `generate_for`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a panic is a failed assertion

use polyjose::Error;
use polyjose::json::{self, Number, Object, Value};
use polyjose::jwa::SigningAlg;
use polyjose::jwk::{Jwk, JwkSelector, JwkSet, KeyAlg, KeyMaterial, KeyType, ThumbprintHash};
use polyjose::keys::generate_for;
use polyjose::util::{b64url_decode, b64url_encode};

/// RFC 9964 Appendix A.1 private JWKs (Figures 3–5) as printed, with
/// `kid`, from the committed thumbprint conformance vectors.
const A1: [&str; 3] = [
    include_str!("../../../conformance/vectors/jwk-thumbprint/rfc9964-a1-ml-dsa-44.json"),
    include_str!("../../../conformance/vectors/jwk-thumbprint/rfc9964-a1-ml-dsa-65.json"),
    include_str!("../../../conformance/vectors/jwk-thumbprint/rfc9964-a1-ml-dsa-87.json"),
];

/// The parameter sets: `alg` and `pub` length (FIPS 204 Table 2).
const SETS: [(&str, usize); 3] = [
    ("ML-DSA-44", 1312),
    ("ML-DSA-65", 1952),
    ("ML-DSA-87", 2592),
];

/// The printed private JWK of A.1 example `i` (with `kid`).
fn a1(i: usize) -> Object {
    let vector = json::parse(A1[i].as_bytes()).unwrap();
    vector
        .get("input")
        .and_then(|input| input.get("jwk"))
        .and_then(Value::as_object)
        .unwrap()
        .clone()
}

/// [`a1`] with member `name` set to `value`, or removed when `None`.
fn a1_with(i: usize, changes: &[(&str, Option<Value>)]) -> Object {
    let mut object = a1(i);
    for (name, value) in changes {
        match value {
            Some(value) => {
                object.insert(*name, value.clone());
            }
            None => {
                object.remove(name);
            }
        }
    }
    object
}

fn import(object: &Object) -> Result<Jwk, Error> {
    Jwk::from_object(object)
}

fn s(v: &str) -> Option<Value> {
    Some(Value::from(v))
}

/// A JSON number.
fn n(v: u64) -> Value {
    Value::from(Number::from_u64(v).unwrap())
}

/// RFC 9964 §3: a private and a public AKP key of each parameter set
/// import, `alg` selects the parameter set, and the material exposes `alg`
/// and `pub`.
#[test]
fn rfc9964_a1_keys_import() {
    for (i, (alg, pub_len)) in SETS.iter().enumerate() {
        let jwk = import(&a1(i)).unwrap();
        assert_eq!(jwk.key_type(), KeyType::Akp);
        assert_eq!(jwk.key_type().as_str(), "AKP");
        assert!(!jwk.is_public());
        assert_eq!(jwk.alg(), Some(&KeyAlg::Signing(SigningAlg::from(*alg))));
        let KeyMaterial::Akp(key) = jwk.material() else {
            panic!("{alg}: not AKP");
        };
        assert_eq!(key.alg(), SigningAlg::from(*alg));
        assert_eq!(key.public_key().len(), *pub_len);
        assert!(key.is_private());
        let public = jwk.to_public().unwrap();
        assert!(public.is_public());
    }
}

/// ADR 0078 §2 step 1: `alg` is REQUIRED (RFC 9964 §3) and selects the
/// parameter set. Missing or not a string → `InvalidKey`; anything but the
/// three ML-DSA names, another family's included → `UnsupportedAlgorithm`
/// (option C1), even when the key is malformed otherwise (it is checked
/// first, as an unknown `crv` is).
#[test]
fn alg_is_required_and_selects_the_parameter_set() {
    assert_eq!(
        import(&a1_with(0, &[("alg", None)])).err(),
        Some(Error::InvalidKey("alg is missing"))
    );
    for not_string in [
        n(44),
        Value::Null,
        Value::from(vec![Value::from("ML-DSA-44")]),
    ] {
        assert_eq!(
            import(&a1_with(0, &[("alg", Some(not_string.clone()))])).err(),
            Some(Error::InvalidKey("alg must be a string")),
            "{not_string:?}"
        );
    }
    for unsupported in [
        "ES256",
        "EdDSA",
        "HS256",
        "A128KW",
        "A128GCM",
        "x-unknown",
        "SLH-DSA-SHA2-128s",
        "HashML-DSA-44",
        "ml-dsa-44",
        "ML-DSA-44 ",
        "",
    ] {
        assert_eq!(
            import(&a1_with(0, &[("alg", s(unsupported))])).err(),
            Some(Error::UnsupportedAlgorithm),
            "{unsupported:?}"
        );
        // Malformed in every other way too: still the unsupported kind.
        let mut bare = Object::new();
        bare.insert("kty", "AKP");
        bare.insert("alg", unsupported);
        bare.insert("pub", "!");
        bare.insert("priv", n(7));
        assert_eq!(
            import(&bare).err(),
            Some(Error::UnsupportedAlgorithm),
            "{unsupported:?}"
        );
    }
}

/// ADR 0078 §2 steps 2–3 (RFC 9964 §3, §4, §7.3, §7.4), in order: `pub`
/// present, canonical base64url, the parameter set's length; then `priv`
/// canonical, 32 octets, and deriving `pub`.
#[test]
fn pub_and_priv_rules_in_order() {
    let missing = import(&a1_with(1, &[("pub", None)])).err();
    assert_eq!(missing, Some(Error::InvalidKey("pub is missing")));
    assert_eq!(
        import(&a1_with(1, &[("pub", Some(n(1)))])).err(),
        Some(Error::InvalidKey("pub must be a string"))
    );
    // Non-canonical base64url (RFC 7515 §2): padding, standard alphabet,
    // non-zero trailing bits.
    let public = a1(1).get("pub").unwrap().as_str().unwrap().to_owned();
    for bad in [
        format!("{public}="),
        public.replace('-', "+"),
        "AB".to_owned(),
    ] {
        assert_eq!(
            import(&a1_with(1, &[("pub", Some(Value::from(bad.as_str())))])).err(),
            Some(Error::InvalidBase64),
            "{}",
            &bad[bad.len().saturating_sub(4)..]
        );
    }
    // Each other parameter set's length, and one octet off.
    for (alg, pub_len) in SETS {
        for len in [SETS[0].1, SETS[1].1, SETS[2].1, pub_len - 1, pub_len + 1, 0] {
            if len == pub_len {
                continue;
            }
            let object = a1_with(
                SETS.iter().position(|(a, _)| *a == alg).unwrap(),
                &[("pub", Some(Value::from(b64url_encode(&vec![7u8; len]))))],
            );
            assert_eq!(
                import(&object).err(),
                Some(Error::InvalidKey("pub has the wrong length for alg")),
                "{alg} {len}"
            );
        }
    }
    // `priv`: canonical base64url, exactly 32 octets (RFC 9964 §4, §7.3).
    assert_eq!(
        import(&a1_with(1, &[("priv", Some(Value::from(true)))])).err(),
        Some(Error::InvalidKey("priv must be a string"))
    );
    assert_eq!(
        import(&a1_with(
            1,
            &[("priv", s("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="))]
        ))
        .err(),
        Some(Error::InvalidBase64)
    );
    for len in [0usize, 31, 33, 64] {
        assert_eq!(
            import(&a1_with(
                1,
                &[("priv", Some(Value::from(b64url_encode(&vec![0u8; len]))))]
            ))
            .err(),
            Some(Error::InvalidKey("priv must be 32 octets")),
            "{len}"
        );
    }
    // A seed that does not derive `pub` (RFC 9964 §7.4, ADR 0043 §3).
    assert_eq!(
        import(&a1_with(
            1,
            &[("priv", Some(Value::from(b64url_encode(&[1u8; 32]))))]
        ))
        .err(),
        Some(Error::InvalidKey("AKP private key priv does not match pub"))
    );
    let mut flipped = b64url_decode(&public).unwrap();
    flipped[100] ^= 0x10;
    assert_eq!(
        import(&a1_with(
            1,
            &[("pub", Some(Value::from(b64url_encode(&flipped))))]
        ))
        .err(),
        Some(Error::InvalidKey("AKP private key priv does not match pub"))
    );
    // ... and its public form alone is a valid (other) key.
    let other = a1_with(
        1,
        &[
            ("pub", Some(Value::from(b64url_encode(&flipped)))),
            ("priv", None),
        ],
    );
    assert!(import(&other).is_ok());
}

/// The documented precedence (jwk.rs check order): `pub` before `priv`,
/// lengths before the derivation, key members before `use`/`key_ops`, and
/// a malformed key is malformed whatever else is wrong (ADR 0018 Q3).
#[test]
fn errors_follow_the_documented_order() {
    let short_pub = Some(Value::from(b64url_encode(&[7u8; 10])));
    let short_priv = Some(Value::from(b64url_encode(&[7u8; 10])));
    assert_eq!(
        import(&a1_with(
            0,
            &[("pub", short_pub.clone()), ("priv", short_priv.clone())]
        ))
        .err(),
        Some(Error::InvalidKey("pub has the wrong length for alg"))
    );
    assert_eq!(
        import(&a1_with(
            0,
            &[("pub", s("!!")), ("priv", short_priv.clone())]
        ))
        .err(),
        Some(Error::InvalidBase64)
    );
    assert_eq!(
        import(&a1_with(
            0,
            &[
                ("priv", short_priv),
                ("use", s("sig")),
                ("key_ops", Some(Value::from(vec![Value::from("encrypt")])))
            ]
        ))
        .err(),
        Some(Error::InvalidKey("priv must be 32 octets"))
    );
    assert_eq!(
        import(&a1_with(
            0,
            &[
                ("use", s("sig")),
                ("key_ops", Some(Value::from(vec![Value::from("encrypt")])))
            ]
        ))
        .err(),
        Some(Error::InvalidKey("use and key_ops are inconsistent"))
    );
    assert_eq!(
        import(&a1_with(0, &[("kid", Some(n(1)))])).err(),
        Some(Error::InvalidKey("kid must be a string"))
    );
}

/// ADR 0078 §3: `alg` `ML-DSA-65` on any other key type is
/// `KeyAlgorithmMismatch` at import (RFC 7517 §4.4, RFC 8725 §3.1).
#[test]
fn ml_dsa_alg_on_other_key_types_is_a_mismatch() {
    let others = [
        r#"{"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow""#,
        r#"{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM""#,
        r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo""#,
        r#"{"kty":"OKP","crv":"X25519","x":"3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08""#,
        r#"{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB""#,
    ];
    for prefix in others {
        for (alg, _) in SETS {
            let json = format!(r#"{prefix},"alg":"{alg}"}}"#);
            assert_eq!(
                Jwk::from_json(json.as_bytes()).err(),
                Some(Error::KeyAlgorithmMismatch),
                "{alg} on {}",
                &prefix[..20]
            );
        }
    }
}

/// ADR 0078 §2: export writes `kty`, `alg`, `pub`, `priv`, then the other
/// members; import then export is member-for-member equal to the input and
/// stable; unknown members are kept (RFC 7517 §4) and `to_public` drops
/// `priv` and them.
#[test]
fn export_round_trips_and_to_public_drops_priv() {
    for i in 0..3 {
        let mut input = a1(i);
        input.insert("use", "sig");
        input.insert("x-extra", "kept");
        let jwk = import(&input).unwrap();
        let out = jwk.to_object();
        let names: Vec<&str> = out.iter().map(|(name, _)| name).collect();
        assert_eq!(
            names,
            ["kty", "alg", "pub", "priv", "use", "kid", "x-extra"]
        );
        assert_eq!(out.len(), input.len());
        for (name, value) in input.iter() {
            assert_eq!(out.get(name), Some(value), "{name}");
        }
        let again = Jwk::from_json(jwk.to_json().as_bytes()).unwrap();
        assert_eq!(*again.to_json(), *jwk.to_json());

        let public = jwk.to_public().unwrap();
        let public_json = public.to_json();
        assert!(!public_json.contains("\"priv\""));
        assert!(!public_json.contains("x-extra"));
        let names: Vec<String> = public
            .to_object()
            .iter()
            .map(|(n, _)| n.to_owned())
            .collect();
        assert_eq!(names, ["kty", "alg", "pub", "use", "kid"]);
        assert_eq!(public.alg(), jwk.alg());
        let KeyMaterial::Akp(key) = public.material() else {
            unreachable!()
        };
        assert!(!key.is_private());
    }
}

/// RFC 9964 §6, ADR 0078 §4: the RFC 7638 thumbprint covers `alg`, `kty`
/// and `pub`, gives the printed A.1 `kid` (SHA-256) for the private and the
/// public form, and every ADR 0054 §8 hash and the RFC 9278 URI work.
#[test]
fn thumbprints_are_the_printed_kids() {
    // SHA-384 and SHA-512 of the RFC 7638 §3 input {"alg","kty","pub"},
    // computed independently with Python's hashlib (scratch extractor of
    // 0036 T01) from the RFC text.
    let others = [
        (
            "ePMtrj-l0JtIw47h1Qee2lWbJZZFNIVVw8XSA3OD_oJyUyUjDGZlgfJ43yG_6ohO",
            "evrQ2tOyUaZPRwnJQbPNmRKoSS4vhVt7JJcG2duGfmy4orfCR1h8ScWI4rh9T0AYHJd2GzjdA7Za2m5HYlJH5A",
        ),
        (
            "5I7fpR-s14C__phSd40xXi8K2F29iBIaG28O1i4bPhqX0eb62mDnoIbeYrV4g-tW",
            "l_fg3WDmY6LkfgymSaFyUiSql8EJpOYf1mjd3VabcS89j9cSni3NTAaKeoPbiv1mnyPu2_GJCKdp4W0bP6W9iA",
        ),
        (
            "ma8npifO4jThb0wPIImEr6Uk0prPm94rLNzT0Sy3cf3PP7qKyDjLhIilLd2-gIjy",
            "TkmmQfRrR4ua-O92EpDwuaBJO996lOhzNjPtk5bO-XZprR9i_0cMmY-06hc0EKbIU0utjEFRiFpM9rshabsYwQ",
        ),
    ];
    for (i, (sha384, sha512)) in others.iter().enumerate() {
        let object = a1(i);
        let kid = object.get("kid").unwrap().as_str().unwrap().to_owned();
        let jwk = import(&object).unwrap();
        let public = jwk.to_public().unwrap();
        for key in [&jwk, &public] {
            assert_eq!(key.thumbprint_sha256(), kid);
            assert_eq!(key.thumbprint(ThumbprintHash::Sha384), *sha384);
            assert_eq!(key.thumbprint(ThumbprintHash::Sha512), *sha512);
            assert_eq!(
                key.thumbprint_uri(ThumbprintHash::Sha256),
                format!("urn:ietf:params:oauth:jwk-thumbprint:sha-256:{kid}")
            );
        }
        // `alg` is a required member for AKP: another value would change
        // the hash, so it is part of the input (unlike every other kty).
        let other_kid = import(&a1_with(i, &[("kid", None), ("use", s("sig"))])).unwrap();
        assert_eq!(other_kid.thumbprint_sha256(), kid);
    }
}

/// ADR 0078 §3 with mixed JWK Sets (RFC 7517 §5; owner decision
/// 2026-12-18): valid public and private AKP members import beside EC,
/// OKP, RSA and oct keys; a malformed AKP member and one with an
/// unsupported `alg` are skipped (ADR 0041, ADR 0029 §3), as is an unknown
/// `kty`; the selector finds exactly the member of an ML-DSA `alg`.
#[test]
fn mixed_sets_keep_valid_akp_members_and_skip_the_rest() {
    let ec = r#"{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","kid":"ec"}"#;
    let ed = r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"ed"}"#;
    let oct = r#"{"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow","kid":"oct"}"#;
    let public65 = a1_with(1, &[("priv", None)]).to_json();
    let private44 = a1(0).to_json();
    let malformed = a1_with(2, &[("pub", Some(Value::from(b64url_encode(&[1u8; 10]))))]).to_json();
    let no_alg = a1_with(2, &[("alg", None)]).to_json();
    let unsupported = a1_with(2, &[("alg", s("SLH-DSA-SHA2-128s"))]).to_json();
    let mismatched =
        a1_with(2, &[("priv", Some(Value::from(b64url_encode(&[9u8; 32]))))]).to_json();
    let unknown_kty = r#"{"kty":"XYZ","kid":"x"}"#;
    let json = format!(
        r#"{{"keys":[{ec},{malformed},{public65},{unsupported},{ed},{no_alg},{private44},{mismatched},{unknown_kty},{oct}]}}"#
    );
    let set = JwkSet::from_json(json.as_bytes()).unwrap();
    let kinds: Vec<(KeyType, Option<&str>)> = set
        .keys()
        .iter()
        .map(|k| (k.key_type(), k.alg().map(KeyAlg::as_str)))
        .collect();
    assert_eq!(
        kinds,
        [
            (KeyType::Ec, None),
            (KeyType::Akp, Some("ML-DSA-65")),
            (KeyType::Okp, None),
            (KeyType::Akp, Some("ML-DSA-44")),
            (KeyType::Oct, None),
        ]
    );
    assert_eq!(set.skipped(), 5);
    assert!(!set.keys()[3].is_public(), "a private AKP member is kept");

    let select = |alg: SigningAlg| {
        set.select(&JwkSelector::new().alg(KeyAlg::Signing(alg)).unwrap())
            .map(|(i, _)| i)
    };
    assert_eq!(select(SigningAlg::MlDsa65), Ok(1));
    assert_eq!(select(SigningAlg::MlDsa44), Ok(3));
    assert_eq!(select(SigningAlg::MlDsa87), Err(Error::NoMatchingKey));
    assert_eq!(select(SigningAlg::ES256), Ok(0));
    assert_eq!(select(SigningAlg::EdDSA), Ok(2));
    // The verification candidates of ML-DSA-65 are its member only.
    let candidates: Vec<usize> = set
        .verification_candidates(&SigningAlg::MlDsa65, None)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(candidates, [1]);
    // ADR 0057: an ML-DSA alg performs `sign` and `verify`.
    let sign = JwkSelector::new()
        .alg(KeyAlg::Signing(SigningAlg::MlDsa44))
        .unwrap()
        .key_op(polyjose::jwk::KeyOp::Sign)
        .unwrap();
    assert_eq!(set.select(&sign).map(|(i, _)| i), Ok(3));
    let encrypt = JwkSelector::new()
        .alg(KeyAlg::Signing(SigningAlg::MlDsa44))
        .unwrap()
        .key_op(polyjose::jwk::KeyOp::Encrypt)
        .unwrap();
    assert_eq!(set.select(&encrypt).err(), Some(Error::NoMatchingKey));
}

/// ADR 0078 §6, PRD 0011 acceptance 7: `Debug` of a private AKP key, of
/// its material and of every import error contains no seed, in base64url
/// or in hex.
#[test]
fn no_seed_in_debug_or_errors() {
    for (alg, _) in SETS {
        let jwk = generate_for(SigningAlg::from(alg)).unwrap();
        let object = jwk.to_object();
        let seed_b64 = object.get("priv").unwrap().as_str().unwrap().to_owned();
        let seed: Vec<u8> = b64url_decode(&seed_b64).unwrap();
        let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
        let debug = format!("{jwk:?} {:?}", jwk.material());
        assert!(debug.contains(r#"priv: "<redacted>""#), "{debug}");
        for marker in [seed_b64.as_str(), hex.as_str(), &format!("{:?}", seed)] {
            assert!(!debug.contains(marker), "{alg}: seed in Debug");
        }
        // Errors that read the seed: a mismatch and a wrong length.
        let mut wrong = object.clone();
        wrong.insert(
            "pub",
            b64url_encode(&vec![3u8; SETS.iter().find(|(a, _)| *a == alg).unwrap().1]),
        );
        let mut long = object.clone();
        long.insert("priv", format!("{seed_b64}AAAA"));
        for bad in [wrong, long] {
            let err = Jwk::from_object(&bad).unwrap_err();
            let text = format!("{err} {err:?}");
            assert!(
                !text.contains(&seed_b64[..20]) && !text.contains(&hex[..20]),
                "{alg}: {text}"
            );
        }
    }
}
