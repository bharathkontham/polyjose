//! The `polyjose-ffi` key objects (ADR 0075, ADR 0076, ADR 0080 §1), called from Rust as the
//! generated Kotlin and Swift call them.
//!
//! - Each `…_with_key` export, its members and the constructors give the result of their
//!   JWK-text twins on RFC inputs (RFC 7515 Appendix A.1, RFC 7516 Appendices A.3 and A.5,
//!   RFC 7519 §3.1, RFC 7638 §3.1); the surface's own tests and its conformance key mode cover
//!   every vector.
//! - **Release (ADR 0076 §3).** `release()` is idempotent; afterwards every member and every
//!   operation given the object fails with `InvalidKey` ("key was released"), never a panic; an
//!   operation that already took its `Arc` finishes; concurrent operations and a release from
//!   another thread never fail with anything but a correct result or `InvalidKey`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a panic is a failed assertion

use std::sync::{Arc, Barrier};

use polyjose_ffi::jwe::{
    jwe_decrypt_compact, jwe_decrypt_compact_with_key, jwe_decrypt_json_with_key,
    jwe_encrypt_compact_with_key,
};
use polyjose_ffi::jwk::{jwk_thumbprint, jwk_to_public};
use polyjose_ffi::jws::{
    jws_sign_compact, jws_sign_compact_with_key, jws_verify_compact_with_key,
    jws_verify_json_with_key,
};
use polyjose_ffi::jwt::{
    jwt_decrypt_nested_with_key, jwt_decrypt_nested_with_key_set, jwt_encrypt_nested,
    jwt_sign_with_key, jwt_verify_with_key, jwt_verify_with_key_set,
};
use polyjose_ffi::records::{
    JweDecryptOptions, JweEncryptOptions, JweEncryptWithKeyOptions, JweRecipient, JwsSignOptions,
    JwsVerifyOptions, JwtSignOptions, JwtVerifyOptions,
};
use polyjose_ffi::{Key, KeySet, PolyjoseError};

fn s(v: &str) -> String {
    v.to_owned()
}

/// Asserts that `result` is `InvalidKey` with the release detail (ADR 0076 §3).
fn assert_released<T>(what: &str, result: Result<T, PolyjoseError>) {
    match result {
        Err(e) => {
            assert!(
                matches!(e, PolyjoseError::InvalidKey { .. }),
                "{what}: expected InvalidKey, got {e:?}"
            );
            assert_eq!(e.code(), "InvalidKey", "{what}");
            assert!(e.to_string().contains("key was released"), "{what}: {e}");
        }
        Ok(_) => panic!("{what}: succeeded after release"),
    }
}

// --- RFC values -------------------------------------------------------------------------------

/// RFC 7515 Appendix A.1 (RFC 7517 Appendix A.3): the HMAC key.
const RFC7515_A1_KEY: &str = r#"{"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}"#;

/// RFC 7515 Appendix A.1.1: the JWS Compact Serialization (also the RFC 7519 §3.1 JWT).
const RFC7515_A1_JWS: &str = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

/// RFC 7515 Appendix A.1.1: `BASE64URL(UTF8(JWS Protected Header))`, kept verbatim.
const RFC7515_A1_PROTECTED_B64U: &str = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9";

/// RFC 7517 Appendix A.2: a P-256 private key (with `use` and `kid`).
const RFC7517_A2_P256_PRIVATE: &str = r#"{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","d":"870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE","use":"enc","kid":"1"}"#;

/// RFC 7638 §3.1: the RSA public key of the thumbprint example, and its SHA-256 thumbprint.
const RFC7638_RSA: &str = r#"{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}"#;
const RFC7638_THUMBPRINT: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

/// RFC 7516 Appendix A.3.3: the A128KW key, and the A.3 compact and A.5 flattened JWEs.
const RFC7516_A3_KEY: &str = r#"{"kty":"oct","k":"GawgguFyGrWKav7AX4VKUg"}"#;
const RFC7516_A3_JWE: &str = "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0.6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ.AxY8DCtDaGlsbGljb3RoZQ.KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY.U0m_YmjN04DJvceFICbCVQ";
const RFC7516_A5_JWE: &str = r#"{"protected":"eyJlbmMiOiJBMTI4Q0JDLUhTMjU2In0","unprotected":{"jku":"https://server.example.com/keys.jwks"},"header":{"alg":"A128KW","kid":"7"},"encrypted_key":"6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ","iv":"AxY8DCtDaGlsbGljb3RoZQ","ciphertext":"KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY","tag":"Mz-VPPyU4RlcuYv1IwIvzw"}"#;
const RFC7516_A3_PLAINTEXT: &[u8] = b"Live long and prosper.";

/// 60 s before the RFC 7519 §3.1 `exp`.
const BEFORE_EXP: i64 = 1_300_819_320;

fn a1_payload() -> Vec<u8> {
    polyjose_ffi::util::base64url_decode(s(
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
    ))
    .unwrap()
}

fn a1_sign_options() -> JwsSignOptions {
    JwsSignOptions {
        protected_header: None,
        protected_b64u: Some(s(RFC7515_A1_PROTECTED_B64U)),
        detached: false,
    }
}

fn verify_options(allowed_algs: &[&str]) -> JwsVerifyOptions {
    JwsVerifyOptions {
        allowed_algs: allowed_algs.iter().map(|a| s(a)).collect(),
        detached_payload: None,
        max_input_len: None,
        max_signatures: None,
    }
}

fn a3_decrypt_options() -> JweDecryptOptions {
    JweDecryptOptions {
        allowed_algs: vec![s("A128KW")],
        allowed_enc: vec![s("A128CBC-HS256")],
        max_pbes2_count: None,
        max_decompressed_len: None,
        max_input_len: None,
        max_recipients: None,
        understood_crit: None,
    }
}

fn encrypt_options() -> JweEncryptWithKeyOptions {
    JweEncryptWithKeyOptions {
        enc: s("A128CBC-HS256"),
        protected_header: None,
        shared_unprotected_header: None,
        aad: None,
        compress: false,
        header: None,
        apu: None,
        apv: None,
        p2c: None,
        p2s_len: None,
    }
}

fn jwt_options() -> JwtVerifyOptions {
    JwtVerifyOptions {
        allowed_algs: vec![s("HS256")],
        now: Some(BEFORE_EXP),
        issuers: None,
        audiences: None,
        subject: None,
        leeway: None,
        max_age: None,
        required_claims: None,
        allow_missing_exp: false,
        ignore_audience: false,
        typ: None,
        any_typ: false,
        profile: None,
        max_key_candidates: None,
        max_input_len: None,
    }
}

fn hs256_sign_options() -> JwtSignOptions {
    JwtSignOptions {
        alg: s("HS256"),
        typ: None,
        omit_typ: false,
        access_token: false,
        header: None,
    }
}

/// The RFC 7519 §3.1 JWT encrypted to the RFC 7516 A.3 key (RFC 7519 §5.2, Appendix A.2).
fn nested_jwt() -> String {
    jwt_encrypt_nested(
        s(RFC7515_A1_JWS),
        JweEncryptOptions {
            enc: s("A128CBC-HS256"),
            recipients: vec![JweRecipient {
                alg: s("A128KW"),
                key: s(RFC7516_A3_KEY),
                header: None,
                apu: None,
                apv: None,
                p2c: None,
                p2s_len: None,
            }],
            protected_header: None,
            shared_unprotected_header: None,
            aad: None,
            compress: false,
        },
    )
    .unwrap()
}

fn a1_set() -> Arc<KeySet> {
    KeySet::from_jwks(format!(r#"{{"keys":[{RFC7515_A1_KEY}]}}"#)).unwrap()
}

// --- Construction and members (ADR 0075 §1, §3) -----------------------------------------------

#[test]
fn both_constructors_import_as_the_jwk_operations_do() {
    // `from_jwk` is Swift's, `new` the Kotlin handle's primary constructor: the same import.
    for key in [
        Key::from_jwk(s(RFC7638_RSA), None).unwrap(),
        Key::new(s(RFC7638_RSA), None).unwrap(),
    ] {
        assert_eq!(key.kty().unwrap(), "RSA");
        assert_eq!(key.alg().unwrap().as_deref(), Some("RS256"));
        assert_eq!(key.kid().unwrap().as_deref(), Some("2011-04-29"));
        assert_eq!(key.crv().unwrap(), None);
        assert!(!key.is_private().unwrap());
        // RFC 7638 §3.1.
        assert_eq!(key.thumbprint(None).unwrap(), RFC7638_THUMBPRINT);
        assert_eq!(
            key.public_jwk().unwrap(),
            jwk_to_public(s(RFC7638_RSA)).unwrap()
        );
    }
    for result in [
        Key::from_jwk(s("not json"), None),
        Key::new(s("not json"), None),
    ] {
        assert!(matches!(result, Err(PolyjoseError::InvalidJson { .. })));
    }
    // ADR 0075 §3: an `alg` the key cannot serve fails at construction.
    for result in [
        Key::from_jwk(s(RFC7517_A2_P256_PRIVATE), Some(s("HS256"))),
        Key::new(s(RFC7517_A2_P256_PRIVATE), Some(s("HS256"))),
    ] {
        assert!(matches!(
            result,
            Err(PolyjoseError::KeyAlgorithmMismatch { .. })
        ));
    }
    for set in [
        KeySet::from_jwks(s(r#"{"keys":[]}"#)),
        KeySet::new(s(r#"{"keys":[]}"#)),
    ] {
        assert!(set.is_ok());
    }
    assert!(matches!(
        KeySet::new(s(r#"{"nokeys":1}"#)),
        Err(PolyjoseError::InvalidKey { .. })
    ));
}

#[test]
fn members_of_a_private_ec_key_are_public_data() {
    let key = Key::from_jwk(s(RFC7517_A2_P256_PRIVATE), Some(s("ECDH-ES"))).unwrap();
    assert_eq!(key.kty().unwrap(), "EC");
    assert_eq!(key.crv().unwrap().as_deref(), Some("P-256"));
    assert_eq!(key.alg().unwrap().as_deref(), Some("ECDH-ES"));
    assert!(key.is_private().unwrap());
    let public = key.public_jwk().unwrap();
    assert!(!public.contains("\"d\""), "{public}");
    assert_eq!(
        key.thumbprint(Some(s("SHA-384"))).unwrap(),
        jwk_thumbprint(s(RFC7517_A2_P256_PRIVATE), Some(s("SHA-384"))).unwrap()
    );
    // RFC 7518 §6.4: an `oct` key has no public part.
    let oct = Key::from_jwk(s(RFC7515_A1_KEY), None).unwrap();
    assert!(oct.is_private().unwrap());
    assert!(matches!(
        oct.public_jwk(),
        Err(PolyjoseError::UnsupportedAlgorithm { .. })
    ));
}

// --- Operations (ADR 0075 §2) -----------------------------------------------------------------

#[test]
fn every_operation_gives_the_result_of_its_jwk_twin() {
    let hmac = Key::from_jwk(s(RFC7515_A1_KEY), None).unwrap();
    let kek = Key::from_jwk(s(RFC7516_A3_KEY), None).unwrap();

    // RFC 7515 Appendix A.1: deterministic, so equal to the JWK path and to the RFC.
    let token =
        jws_sign_compact_with_key(a1_payload(), Arc::clone(&hmac), a1_sign_options()).unwrap();
    assert_eq!(token, RFC7515_A1_JWS);
    assert_eq!(
        token,
        jws_sign_compact(a1_payload(), s(RFC7515_A1_KEY), a1_sign_options()).unwrap()
    );
    let verified =
        jws_verify_compact_with_key(token, Arc::clone(&hmac), verify_options(&["HS256"])).unwrap();
    assert_eq!(verified.payload, a1_payload());
    // RFC 8725 §3.1: the key adds no algorithm to the allow-list.
    assert!(matches!(
        jws_verify_compact_with_key(
            s(RFC7515_A1_JWS),
            Arc::clone(&hmac),
            verify_options(&["HS384"])
        ),
        Err(PolyjoseError::AlgorithmNotAllowed { .. })
    ));
    let parts: Vec<&str> = RFC7515_A1_JWS.split('.').collect();
    let flattened = format!(
        r#"{{"protected":"{}","payload":"{}","signature":"{}"}}"#,
        parts[0], parts[1], parts[2]
    );
    let verified =
        jws_verify_json_with_key(flattened, Arc::clone(&hmac), verify_options(&["HS256"])).unwrap();
    assert_eq!(verified.signature_index, 0);

    // RFC 7516 Appendices A.3 and A.5.
    let decrypted =
        jwe_decrypt_compact_with_key(s(RFC7516_A3_JWE), Arc::clone(&kek), a3_decrypt_options())
            .unwrap();
    assert_eq!(decrypted.plaintext, RFC7516_A3_PLAINTEXT);
    let decrypted =
        jwe_decrypt_json_with_key(s(RFC7516_A5_JWE), Arc::clone(&kek), a3_decrypt_options())
            .unwrap();
    assert_eq!(decrypted.plaintext, RFC7516_A3_PLAINTEXT);
    let jwe = jwe_encrypt_compact_with_key(
        RFC7516_A3_PLAINTEXT.to_vec(),
        Arc::clone(&kek),
        s("A128KW"),
        encrypt_options(),
    )
    .unwrap();
    let decrypted = jwe_decrypt_compact(jwe, s(RFC7516_A3_KEY), a3_decrypt_options()).unwrap();
    assert_eq!(decrypted.plaintext, RFC7516_A3_PLAINTEXT);

    // RFC 7519 §3.1 and §5.2.
    let jwt = jwt_sign_with_key(
        s(r#"{"iss":"joe","exp":1300819380}"#),
        Arc::clone(&hmac),
        hs256_sign_options(),
    )
    .unwrap();
    let verified = jwt_verify_with_key(jwt, Arc::clone(&hmac), jwt_options()).unwrap();
    assert!(verified.claims.contains("\"joe\""));
    assert_eq!(verified.key_index, None);
    let verified = jwt_verify_with_key_set(s(RFC7515_A1_JWS), a1_set(), jwt_options()).unwrap();
    assert_eq!(verified.key_index, Some(0));
    let nested = jwt_decrypt_nested_with_key(
        nested_jwt(),
        Arc::clone(&kek),
        a3_decrypt_options(),
        Arc::clone(&hmac),
        jwt_options(),
    )
    .unwrap();
    assert!(nested.inner.claims.contains("\"joe\""));
    let nested = jwt_decrypt_nested_with_key_set(
        nested_jwt(),
        kek,
        a3_decrypt_options(),
        a1_set(),
        jwt_options(),
    )
    .unwrap();
    assert_eq!(nested.inner.key_index, Some(0));
}

// --- Release (ADR 0076 §3, ADR 0080 §1) -------------------------------------------------------

#[test]
fn after_release_every_member_and_every_operation_is_invalid_key() {
    let key = Key::from_jwk(s(RFC7515_A1_KEY), None).unwrap();
    let live = Key::from_jwk(s(RFC7516_A3_KEY), None).unwrap();
    let set = a1_set();
    key.release();
    key.release(); // idempotent
    set.release();
    set.release();

    assert_released("alg", key.alg());
    assert_released("kty", key.kty());
    assert_released("crv", key.crv());
    assert_released("kid", key.kid());
    assert_released("is_private", key.is_private());
    assert_released("public_jwk", key.public_jwk());
    assert_released("thumbprint", key.thumbprint(None));

    let k = || Arc::clone(&key);
    assert_released(
        "jws_sign_compact_with_key",
        jws_sign_compact_with_key(a1_payload(), k(), a1_sign_options()),
    );
    assert_released(
        "jws_verify_compact_with_key",
        jws_verify_compact_with_key(s(RFC7515_A1_JWS), k(), verify_options(&["HS256"])),
    );
    assert_released(
        "jws_verify_json_with_key",
        jws_verify_json_with_key(s("{}"), k(), verify_options(&["HS256"])),
    );
    assert_released(
        "jwe_encrypt_compact_with_key",
        jwe_encrypt_compact_with_key(b"x".to_vec(), k(), s("A128KW"), encrypt_options()),
    );
    assert_released(
        "jwe_decrypt_compact_with_key",
        jwe_decrypt_compact_with_key(s(RFC7516_A3_JWE), k(), a3_decrypt_options()),
    );
    assert_released(
        "jwe_decrypt_json_with_key",
        jwe_decrypt_json_with_key(s(RFC7516_A5_JWE), k(), a3_decrypt_options()),
    );
    assert_released(
        "jwt_sign_with_key",
        jwt_sign_with_key(s("{}"), k(), hs256_sign_options()),
    );
    assert_released(
        "jwt_verify_with_key",
        jwt_verify_with_key(s(RFC7515_A1_JWS), k(), jwt_options()),
    );
    assert_released(
        "jwt_verify_with_key_set",
        jwt_verify_with_key_set(s(RFC7515_A1_JWS), Arc::clone(&set), jwt_options()),
    );
    // Either key of a nested decrypt, released, is refused.
    assert_released(
        "jwt_decrypt_nested_with_key (decrypt key)",
        jwt_decrypt_nested_with_key(
            nested_jwt(),
            k(),
            a3_decrypt_options(),
            Arc::clone(&live),
            jwt_options(),
        ),
    );
    assert_released(
        "jwt_decrypt_nested_with_key (verify key)",
        jwt_decrypt_nested_with_key(
            nested_jwt(),
            Arc::clone(&live),
            a3_decrypt_options(),
            k(),
            jwt_options(),
        ),
    );
    assert_released(
        "jwt_decrypt_nested_with_key_set (decrypt key)",
        jwt_decrypt_nested_with_key_set(
            nested_jwt(),
            k(),
            a3_decrypt_options(),
            a1_set(),
            jwt_options(),
        ),
    );
    assert_released(
        "jwt_decrypt_nested_with_key_set (set)",
        jwt_decrypt_nested_with_key_set(
            nested_jwt(),
            Arc::clone(&live),
            a3_decrypt_options(),
            set,
            jwt_options(),
        ),
    );
    // The other key is untouched.
    assert_eq!(live.kty().unwrap(), "oct");
}

#[test]
fn release_during_concurrent_operations_gives_a_result_or_invalid_key() {
    // ADR 0076 §3, §8: 8 threads sign and verify with one key while another releases it. Every
    // call either succeeds with the right result or fails with `InvalidKey`; once a call has seen
    // the release, every later call of that thread fails with it.
    for _ in 0..20 {
        let key = Key::from_jwk(s(RFC7515_A1_KEY), None).unwrap();
        let start = Arc::new(Barrier::new(9));
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let key = Arc::clone(&key);
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    let mut released = false;
                    for _ in 0..50 {
                        match jws_sign_compact_with_key(
                            a1_payload(),
                            Arc::clone(&key),
                            a1_sign_options(),
                        ) {
                            Ok(token) => {
                                assert!(!released, "a call succeeded after the release");
                                assert_eq!(token, RFC7515_A1_JWS);
                            }
                            Err(e) => {
                                assert_eq!(e.code(), "InvalidKey", "{e:?}");
                                released = true;
                            }
                        }
                        match jws_verify_compact_with_key(
                            s(RFC7515_A1_JWS),
                            Arc::clone(&key),
                            verify_options(&["HS256"]),
                        ) {
                            Ok(v) => {
                                assert!(!released, "a call succeeded after the release");
                                assert_eq!(v.payload, a1_payload());
                            }
                            Err(e) => {
                                assert_eq!(e.code(), "InvalidKey", "{e:?}");
                                released = true;
                            }
                        }
                    }
                })
            })
            .collect();
        start.wait();
        std::thread::yield_now();
        key.release();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_released("after the run", key.kty());
    }
}
