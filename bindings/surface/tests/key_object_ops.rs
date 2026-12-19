//! The reusable key objects and their operations (ADR 0075, ADR 0076), through the public
//! surface only.
//!
//! The shapes the adapters code against are pinned first (`signatures_are_frozen`); then the
//! construction and algorithm binding of ADR 0075 §3, the members and printing of ADR 0076 §5–§6,
//! the release of ADR 0076 §3, and spot checks that each `…_with_key` operation answers as its
//! JWK-text twin. The full equivalence, vector by vector, is the key mode of the `rust-surface`
//! conformance runner (`tests/conformance.rs`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a panic is a failed assertion

use std::sync::Arc;

use polyjose::json::{self, Value};
use polyjose_surface::key_object::{Key, KeyHandle, KeySet, key_from_jwk, key_set_from_jwks};
use polyjose_surface::records::{
    JweDecryptOptions, JweDecrypted, JweEncryptOptions, JweEncryptWithKeyOptions, JweRecipient,
    JwsSignOptions, JwsVerified, JwsVerifyOptions, JwtNestedVerified, JwtSignOptions, JwtVerified,
    JwtVerifyOptions,
};
use polyjose_surface::{SecretString, SurfaceResult, jwe, jwk, jws, jwt};

/// RFC 7515 Appendix A.1's HMAC key.
const OCT: &str = r#"{"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}"#;
/// RFC 7515 Appendix A.1's JWS.
const A1_JWS: &str = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
/// RFC 7515 Appendix A.3's P-256 private key, with a `kid`.
const P256: &str = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI","kid":"a3"}"#;
/// RFC 8037 Appendix A.1's Ed25519 private key.
const ED25519: &str = r#"{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;
/// RFC 8037 Appendix A.4: "Example of Ed25519 signing" under `{"alg":"EdDSA"}` with [`ED25519`].
const A4_JWS: &str = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";

fn list(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| (*s).to_owned()).collect()
}

fn header(alg: &str) -> JwsSignOptions {
    JwsSignOptions {
        protected_header: Some(format!(r#"{{"alg":"{alg}"}}"#)),
        ..JwsSignOptions::default()
    }
}

/// The `input.jwk` of a conformance vector, as JSON text.
fn vector_jwk(relative: &str) -> String {
    let path = format!(
        "{}/../../conformance/vectors/{relative}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read(&path).unwrap();
    let vector = json::parse(&text).unwrap();
    vector.get("input").unwrap().get("jwk").unwrap().to_json()
}

/// RFC 9964 Appendix A.1's ML-DSA-44 private key (seed and `pub`).
fn ml_dsa_44() -> String {
    vector_jwk("jwk-thumbprint/rfc9964-a1-ml-dsa-44.json")
}

fn code<T: core::fmt::Debug>(result: SurfaceResult<T>) -> &'static str {
    result.unwrap_err().code()
}

// --- The shapes the adapters code against -----------------------------------------------------

#[test]
fn signatures_are_frozen() {
    // Construction (ADR 0075 §1).
    let _: fn(&str, Option<&str>) -> SurfaceResult<Key> = key_from_jwk;
    let _: fn(&str) -> SurfaceResult<KeySet> = key_set_from_jwks;
    // Members: public metadata, the public JWK and the thumbprint only (ADR 0076 §5).
    let _: fn(&Key) -> Option<&str> = Key::alg;
    let _: fn(&Key) -> &'static str = Key::kty;
    let _: fn(&Key) -> Option<&'static str> = Key::crv;
    let _: fn(&Key) -> Option<&str> = Key::kid;
    let _: fn(&Key) -> bool = Key::is_private;
    let _: fn(&Key) -> SurfaceResult<String> = Key::public_jwk;
    let _: fn(&Key, Option<&str>) -> SurfaceResult<String> = Key::thumbprint;
    // The release primitive (ADR 0076 §3).
    let _: fn(Key) -> KeyHandle<Key> = KeyHandle::new;
    let _: fn(KeySet) -> KeyHandle<KeySet> = KeyHandle::new;
    let _: fn(&KeyHandle<Key>) -> SurfaceResult<Arc<Key>> = KeyHandle::get;
    let _: fn(&KeyHandle<KeySet>) -> SurfaceResult<Arc<KeySet>> = KeyHandle::get;
    let _: fn(&KeyHandle<Key>) = KeyHandle::release;
    let _: fn(&KeyHandle<Key>) -> SurfaceResult<KeyHandle<Key>> = KeyHandle::share;
    let _: fn(&KeyHandle<KeySet>) -> SurfaceResult<KeyHandle<KeySet>> = KeyHandle::share;
    // The decrypt options check of the adapters' composed nested decrypts.
    let _: fn(&JweDecryptOptions) -> SurfaceResult<()> = jwe::check_jwe_decrypt_options;
    // The eleven operations (ADR 0075 §2).
    let _: fn(&[u8], &Key, &JwsSignOptions) -> SurfaceResult<String> =
        jws::jws_sign_compact_with_key;
    let _: fn(&str, &Key, &JwsVerifyOptions) -> SurfaceResult<JwsVerified> =
        jws::jws_verify_compact_with_key;
    let _: fn(&str, &Key, &JwsVerifyOptions) -> SurfaceResult<JwsVerified> =
        jws::jws_verify_json_with_key;
    let _: fn(&[u8], &Key, &str, &JweEncryptWithKeyOptions) -> SurfaceResult<String> =
        jwe::jwe_encrypt_compact_with_key;
    let _: fn(&str, &Key, &JweDecryptOptions) -> SurfaceResult<JweDecrypted> =
        jwe::jwe_decrypt_compact_with_key;
    let _: fn(&str, &Key, &JweDecryptOptions) -> SurfaceResult<JweDecrypted> =
        jwe::jwe_decrypt_json_with_key;
    let _: fn(&str, &Key, &JwtSignOptions) -> SurfaceResult<String> = jwt::jwt_sign_with_key;
    let _: fn(&str, &Key, &JwtVerifyOptions) -> SurfaceResult<JwtVerified> =
        jwt::jwt_verify_with_key;
    let _: fn(&str, &KeySet, &JwtVerifyOptions) -> SurfaceResult<JwtVerified> =
        jwt::jwt_verify_with_key_set;
    let _: fn(
        &str,
        &Key,
        &JweDecryptOptions,
        &Key,
        &JwtVerifyOptions,
    ) -> SurfaceResult<JwtNestedVerified> = jwt::jwt_decrypt_nested_with_key;
    let _: fn(
        &str,
        &Key,
        &JweDecryptOptions,
        &KeySet,
        &JwtVerifyOptions,
    ) -> SurfaceResult<JwtNestedVerified> = jwt::jwt_decrypt_nested_with_key_set;
    // The single-recipient encrypt record: its constructor and every member.
    let JweEncryptWithKeyOptions {
        enc: _,
        protected_header: _,
        shared_unprotected_header: _,
        aad: _,
        compress: _,
        header: _,
        apu: _,
        apv: _,
        p2c: _,
        p2s_len: _,
    } = JweEncryptWithKeyOptions::new("A256GCM".to_owned());
}

#[test]
fn the_operations_take_a_key_from_an_arc_or_from_a_handle() {
    // ADR 0076 §3: an adapter either holds an Arc or reads one from its handle; both lend `&Key`.
    let arc = Arc::new(key_from_jwk(OCT, None).unwrap());
    let handle = KeyHandle::new(key_from_jwk(OCT, None).unwrap());
    let verify = JwsVerifyOptions::new(list(&["HS256"]));
    let from_arc = jws::jws_verify_compact_with_key(A1_JWS, &arc, &verify).unwrap();
    let from_handle = jws::jws_verify_compact_with_key(A1_JWS, &handle.get().unwrap(), &verify);
    assert_eq!(
        from_arc.payload.as_bytes(),
        from_handle.unwrap().payload.as_bytes()
    );
}

// --- Construction and algorithm binding (ADR 0075 §1, §3; RFC 8725 §3.1) ------------------------

#[test]
fn construction_fails_with_the_code_of_the_jwk_path() {
    // A bad key fails at construction with the code the JWK-text path gives at its
    // first operation. The full list is every import-rejection vector, in conformance.rs.
    let bad = [
        // `d` that is not the private key of `x`/`y` (ADR 0043).
        r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"}"#,
        r#"{"kty":"oct"}"#,
        r#"{"kty":"oct","k":"AyM1","alg":"RSA-OAEP"}"#,
        r#"{"kty":"OKP","crv":"Ed448","x":"AA"}"#,
        r#"["not","an","object"]"#,
        "{",
    ];
    for jwk_text in bad {
        let text_path = jwk::jwk_parse(jwk_text).unwrap_err();
        let object_path = key_from_jwk(jwk_text, None).unwrap_err();
        assert_eq!(object_path, text_path, "{jwk_text}");
        // A malformed key is reported as malformed whatever `alg` is given.
        assert_eq!(
            key_from_jwk(jwk_text, Some("ES256")).unwrap_err(),
            text_path
        );
    }
}

#[test]
fn alg_at_construction_binds_the_key_or_fails_there() {
    // Served by the key: bound.
    let key = key_from_jwk(P256, Some("ES256")).unwrap();
    assert_eq!(key.alg(), Some("ES256"));
    assert_eq!(key_from_jwk(P256, None).unwrap().alg(), None);
    // Registered but not served by the key's family or curve.
    for alg in [
        "ES384",
        "HS256",
        "EdDSA",
        "RSA-OAEP-256",
        "A256GCM",
        "ML-DSA-44",
    ] {
        assert_eq!(
            code(key_from_jwk(P256, Some(alg))),
            "KeyAlgorithmMismatch",
            "{alg}"
        );
    }
    // Not a JWS or JWE algorithm polyjose implements: the code the JWK path gives the name.
    for alg in ["", "none-such", "es256", "RSA1_5", "RSA-OAEP", "Ed448"] {
        assert_eq!(
            code(key_from_jwk(P256, Some(alg))),
            "UnsupportedAlgorithm",
            "{alg:?}"
        );
    }
    // A JWK `alg` must equal the given one (RFC 7517 §4.4).
    let hs256 = r#"{"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow","alg":"HS256"}"#;
    assert_eq!(
        key_from_jwk(hs256, Some("HS256")).unwrap().alg(),
        Some("HS256")
    );
    assert_eq!(
        code(key_from_jwk(hs256, Some("HS512"))),
        "KeyAlgorithmMismatch"
    );
    assert_eq!(
        code(key_from_jwk(hs256, Some("Foo"))),
        "UnsupportedAlgorithm"
    );
}

#[test]
fn akp_keys_bind_to_their_own_parameter_set() {
    // ADR 0078 §3: an ML-DSA-44 key named ML-DSA-65 at construction is a mismatch.
    let key = ml_dsa_44();
    assert_eq!(
        key_from_jwk(&key, Some("ML-DSA-44")).unwrap().alg(),
        Some("ML-DSA-44")
    );
    assert_eq!(key_from_jwk(&key, None).unwrap().alg(), Some("ML-DSA-44"));
    for alg in ["ML-DSA-65", "ML-DSA-87", "ES256", "ECDH-ES"] {
        assert_eq!(
            code(key_from_jwk(&key, Some(alg))),
            "KeyAlgorithmMismatch",
            "{alg}"
        );
    }
    // An AKP key without its required `alg` fails as on the JWK path (RFC 9964 §3), whatever
    // `alg` is given: the given one never stands in for it.
    let mut object = json::parse(key.as_bytes()).unwrap().into_object().unwrap();
    object.remove("alg");
    let without = Value::from(object).to_json();
    let text_path = jwk::jwk_parse(&without).unwrap_err();
    assert_eq!(
        key_from_jwk(&without, Some("ML-DSA-44")).unwrap_err(),
        text_path
    );
}

#[test]
fn a_bound_key_refuses_every_other_algorithm() {
    // An ES256-bound key used for ES384; `oct` bound to HS256 used for A256KW; an EdDSA
    // key with an allow-list without EdDSA.
    let es256 = key_from_jwk(P256, Some("ES256")).unwrap();
    assert_eq!(
        code(jws::jws_sign_compact_with_key(
            b"p",
            &es256,
            &header("ES384")
        )),
        "KeyAlgorithmMismatch"
    );
    let token = jws::jws_sign_compact_with_key(b"p", &es256, &header("ES256")).unwrap();
    let allow = JwsVerifyOptions::new(list(&["ES256", "ES384"]));
    jws::jws_verify_compact_with_key(&token, &es256, &allow).unwrap();
    // An Ed25519 key serves `EdDSA` and `Ed25519` (RFC 9864 §2.2). Bound to `Ed25519`, it refuses
    // an `EdDSA` JWS even when the allow-list has both; unbound, it verifies it.
    let both = JwsVerifyOptions::new(list(&["EdDSA", "Ed25519"]));
    let bound = key_from_jwk(ED25519, Some("Ed25519")).unwrap();
    assert_eq!(
        code(jws::jws_verify_compact_with_key(A4_JWS, &bound, &both)),
        "KeyAlgorithmMismatch"
    );
    let unbound = key_from_jwk(ED25519, None).unwrap();
    jws::jws_verify_compact_with_key(A4_JWS, &unbound, &both).unwrap();

    let hs256 = key_from_jwk(OCT, Some("HS256")).unwrap();
    assert_eq!(
        code(jwe::jwe_encrypt_compact_with_key(
            b"p",
            &hs256,
            "A256KW",
            &JweEncryptWithKeyOptions::new("A256GCM".to_owned()),
        )),
        "KeyAlgorithmMismatch"
    );

    let ed = key_from_jwk(ED25519, None).unwrap();
    assert_eq!(
        code(jws::jws_verify_compact_with_key(
            A4_JWS,
            &ed,
            &JwsVerifyOptions::new(list(&["ES256"]))
        )),
        "AlgorithmNotAllowed"
    );
}

#[test]
fn verify_and_decrypt_keep_their_allow_lists_and_refuse_none() {
    // ADR 0075 §3, RFC 8725 §3.1-§3.2: the key never stands in for an allow-list.
    let key = key_from_jwk(OCT, Some("HS256")).unwrap();
    for allowed in [list(&[]), list(&["none"])] {
        let options = JwsVerifyOptions::new(allowed.clone());
        let text = jws::jws_verify_compact(A1_JWS, OCT, &options).unwrap_err();
        let object = jws::jws_verify_compact_with_key(A1_JWS, &key, &options).unwrap_err();
        assert_eq!((object.code(), &object), ("AlgorithmNotAllowed", &text));
        let mut jwt_options = JwtVerifyOptions::new(allowed.clone());
        jwt_options.now = Some(1_300_819_000);
        assert_eq!(
            code(jwt::jwt_verify_with_key(A1_JWS, &key, &jwt_options)),
            "AlgorithmNotAllowed"
        );
        let decrypt = JweDecryptOptions::new(allowed, list(&["A256GCM"]));
        assert_eq!(
            jwe::jwe_decrypt_compact_with_key("a.b.c.d.e", &key, &decrypt).unwrap_err(),
            jwe::jwe_decrypt_compact("a.b.c.d.e", OCT, &decrypt).unwrap_err()
        );
    }
    // An unsecured JWS (RFC 7519 §6.1) is never accepted.
    let unsecured = "eyJhbGciOiJub25lIn0.eyJpc3MiOiJqb2UifQ.";
    let options = JwsVerifyOptions::new(list(&["HS256", "none"]));
    assert_eq!(
        jws::jws_verify_compact_with_key(unsecured, &key, &options).unwrap_err(),
        jws::jws_verify_compact(unsecured, OCT, &options).unwrap_err()
    );
}

#[test]
fn the_decrypt_options_check_fails_where_the_nested_text_path_fails_first() {
    // conformance/README.md "Step order": the JWE policy is built before the verify key is read,
    // so an empty decrypt allow-list wins over a bad verify JWK; the check gives that error.
    let empty_algs = JweDecryptOptions::new(list(&[]), list(&["A256GCM"]));
    let empty_enc = JweDecryptOptions::new(list(&["dir"]), list(&[]));
    let verify = JwtVerifyOptions::new(list(&["HS256"]));
    for decrypt in [&empty_algs, &empty_enc] {
        let text =
            jwt::jwt_decrypt_nested("a.b.c.d.e", OCT, decrypt, r#"{"kty":"bogus"}"#, &verify)
                .unwrap_err();
        let check = jwe::check_jwe_decrypt_options(decrypt).unwrap_err();
        assert_eq!((check.code(), &check), ("AlgorithmNotAllowed", &text));
    }
    let fine = JweDecryptOptions::new(list(&["dir", "NOPE"]), list(&["A256GCM"]));
    jwe::check_jwe_decrypt_options(&fine).unwrap();
}

// --- Members and printing (ADR 0076 §5, §6) -------------------------------------------------------

#[test]
fn members_answer_as_the_jwk_operations_do() {
    for jwk_text in [OCT, P256, ED25519, &ml_dsa_44()] {
        let key = key_from_jwk(jwk_text, None).unwrap();
        assert_eq!(
            key.public_jwk().map_err(|e| e.code()),
            jwk::jwk_to_public(jwk_text).map_err(|e| e.code()),
            "{}",
            key.kty()
        );
        for hash in [None, Some("sha-384"), Some("SHA-512"), Some("sha-1")] {
            assert_eq!(
                key.thumbprint(hash),
                jwk::jwk_thumbprint(jwk_text, hash),
                "{hash:?}"
            );
        }
        assert!(key.is_private());
    }
    let ec = key_from_jwk(P256, Some("ES256")).unwrap();
    assert_eq!(
        (ec.kty(), ec.crv(), ec.kid(), ec.alg()),
        ("EC", Some("P-256"), Some("a3"), Some("ES256"))
    );
    // The public JWK of a bound key carries the bound `alg` (RFC 7517 §4.4).
    assert!(ec.public_jwk().unwrap().contains(r#""alg":"ES256""#));
    let public = key_from_jwk(&ec.public_jwk().unwrap(), None).unwrap();
    assert!(!public.is_private());
    assert_eq!(public.public_jwk().unwrap(), ec.public_jwk().unwrap());
    let okp = key_from_jwk(ED25519, None).unwrap();
    assert_eq!((okp.kty(), okp.crv()), ("OKP", Some("Ed25519")));
    let akp = key_from_jwk(&ml_dsa_44(), None).unwrap();
    assert_eq!((akp.kty(), akp.crv()), ("AKP", None));
    let oct = key_from_jwk(OCT, None).unwrap();
    assert_eq!((oct.kty(), oct.crv(), oct.kid()), ("oct", None, None));
    assert_eq!(code(oct.public_jwk()), "UnsupportedAlgorithm");
}

/// A marker in a secret member (ADR 0030 §5, ADR 0076 §6): 44 base64url characters, so the `k`
/// it spells decodes.
const MARKER: &str = "pjSECRETmarker7f3apjSECRETmarker7f3apjSECRET";

#[test]
fn no_debug_output_or_error_holds_a_secret() {
    let marked = format!(r#"{{"kty":"oct","k":"{MARKER}","kid":"m"}}"#);
    let key = key_from_jwk(&marked, None).unwrap();
    let handle = KeyHandle::new(key_from_jwk(&marked, None).unwrap());
    let set = key_set_from_jwks(&format!(r#"{{"keys":[{marked}]}}"#)).unwrap();
    let mut printed = vec![
        format!("{key:?}"),
        format!("{key:#?}"),
        format!("{handle:?}"),
        format!("{set:?}"),
    ];
    assert_eq!(
        printed[0],
        r#"Key { kty: "oct", crv: None, alg: None, kid: Some("m"), is_private: true }"#
    );
    assert_eq!(printed[3], "KeySet { keys: 1, skipped: 0 }");
    // Errors from construction, operations and release.
    let bad = format!(r#"{{"kty":"oct","k":"{MARKER}","alg":"ES256"}}"#);
    let mut errors = vec![
        key_from_jwk(&bad, None).unwrap_err(),
        key_from_jwk(&marked, Some("RS256")).unwrap_err(),
        jws::jws_verify_compact_with_key(A1_JWS, &key, &JwsVerifyOptions::new(list(&["HS256"])))
            .unwrap_err(),
        jwe::jwe_encrypt_compact_with_key(
            b"p",
            &key,
            "A128KW",
            &JweEncryptWithKeyOptions::new("A256GCM".to_owned()),
        )
        .unwrap_err(),
    ];
    handle.release();
    errors.push(handle.get().unwrap_err());
    for e in &errors {
        printed.extend([format!("{e:?}"), e.to_string()]);
    }
    for text in printed {
        assert!(!text.contains(MARKER), "leaks the key: {text}");
        assert!(!text.contains("pjSECRET"), "leaks part of the key: {text}");
    }
}

// --- Release (ADR 0076 §3) ----------------------------------------------------------------------

#[test]
fn every_operation_through_a_released_handle_is_invalid_key() {
    let key = KeyHandle::new(key_from_jwk(OCT, None).unwrap());
    let set = KeyHandle::new(key_set_from_jwks(&format!(r#"{{"keys":[{OCT}]}}"#)).unwrap());
    key.release();
    set.release();
    let err = key.get().unwrap_err();
    assert_eq!(
        (err.code(), err.message()),
        ("InvalidKey", "invalid key: key was released")
    );
    assert_eq!(set.get().unwrap_err(), err);
}

#[test]
fn one_key_serves_concurrent_operations_on_several_threads() {
    // ADR 0076 §8: immutable and Send + Sync.
    let handle = Arc::new(KeyHandle::new(
        key_from_jwk(ED25519, Some("EdDSA")).unwrap(),
    ));
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let handle = Arc::clone(&handle);
            std::thread::spawn(move || {
                let key = handle.get().unwrap();
                let token = jws::jws_sign_compact_with_key(
                    b"Example of Ed25519 signing",
                    &key,
                    &header("EdDSA"),
                )
                .unwrap();
                assert_eq!(token, A4_JWS);
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
}

// --- Each operation answers as its JWK-text twin (spot checks; the vectors are in conformance.rs)

#[test]
fn signing_gives_the_exact_rfc_output_on_both_paths() {
    // RFC 8037 A.4 (EdDSA) and RFC 7515 A.1's HS256 key: deterministic, so exact octets.
    let ed = key_from_jwk(ED25519, None).unwrap();
    let payload = b"Example of Ed25519 signing";
    assert_eq!(
        jws::jws_sign_compact_with_key(payload, &ed, &header("EdDSA")).unwrap(),
        jws::jws_sign_compact(payload, ED25519, &header("EdDSA")).unwrap()
    );
    let oct = key_from_jwk(OCT, None).unwrap();
    let mut sign = JwtSignOptions::new("HS256".to_owned());
    sign.header = Some(r#"{"x5u":"https://example.com/k"}"#.to_owned());
    let claims = r#"{"iss":"joe","exp":1300819380}"#;
    assert_eq!(
        jwt::jwt_sign_with_key(claims, &oct, &sign).unwrap(),
        jwt::jwt_sign(claims, OCT, &sign).unwrap()
    );
}

#[test]
fn encrypting_to_a_private_key_uses_its_public_part_with_its_use_and_key_ops() {
    // RFC 7518 §4.6: ECDH-ES to the P-256 key, then decrypted with the same object.
    let key = key_from_jwk(P256, None).unwrap();
    let options = JweEncryptWithKeyOptions::new("A128GCM".to_owned());
    let token = jwe::jwe_encrypt_compact_with_key(b"plaintext", &key, "ECDH-ES", &options).unwrap();
    let decrypt = JweDecryptOptions::new(list(&["ECDH-ES"]), list(&["A128GCM"]));
    let decrypted = jwe::jwe_decrypt_compact_with_key(&token, &key, &decrypt).unwrap();
    assert_eq!(decrypted.plaintext.as_bytes(), b"plaintext");
    // The `kid` goes into the header as it does from the JWK path.
    assert_eq!(decrypted.header, {
        let text = jwe::jwe_encrypt_compact(
            b"plaintext",
            &JweEncryptOptions::new(
                "A128GCM".to_owned(),
                vec![JweRecipient::new(
                    "ECDH-ES".to_owned(),
                    SecretString::from(P256.to_owned()),
                )],
            ),
        )
        .unwrap();
        let header = jwe::jwe_decrypt_compact(&text, P256, &decrypt)
            .unwrap()
            .header;
        assert_ne!(header, "");
        header.replace(&epk_of(&header), &epk_of(&decrypted.header))
    });
    // `use` and `key_ops` refuse as on the JWK path: the public part keeps them.
    for extra in [
        r#","use":"sig""#,
        r#","key_ops":["sign"]"#,
        r#","key_ops":["deriveKey"]"#,
    ] {
        let jwk_text = P256.replace(r#","kid":"a3""#, &format!(r#","kid":"a3"{extra}"#));
        let object = key_from_jwk(&jwk_text, None)
            .and_then(|k| jwe::jwe_encrypt_compact_with_key(b"p", &k, "ECDH-ES", &options));
        let text = jwe::jwe_encrypt_compact(
            b"p",
            &JweEncryptOptions::new(
                "A128GCM".to_owned(),
                vec![JweRecipient::new(
                    "ECDH-ES".to_owned(),
                    SecretString::from(jwk_text.clone()),
                )],
            ),
        );
        assert_eq!(object.map(|_| ()), text.map(|_| ()), "{extra}");
    }
}

/// The `epk` member of a JWE header, which differs on every encryption (RFC 7518 §4.6.1.1).
fn epk_of(header: &str) -> String {
    json::parse(header.as_bytes())
        .unwrap()
        .get("epk")
        .unwrap()
        .to_json()
}

#[test]
fn an_akp_key_fails_every_jwe_operation_as_on_the_jwk_path() {
    // ADR 0078 §3: an AKP key serves no JWE algorithm.
    let text = ml_dsa_44();
    let key = key_from_jwk(&text, None).unwrap();
    let options = JweEncryptWithKeyOptions::new("A128GCM".to_owned());
    for alg in ["ECDH-ES", "RSA-OAEP-256", "dir", "A128KW"] {
        let object = jwe::jwe_encrypt_compact_with_key(b"p", &key, alg, &options).unwrap_err();
        let jwk_path = jwe::jwe_encrypt_compact(
            b"p",
            &JweEncryptOptions::new(
                "A128GCM".to_owned(),
                vec![JweRecipient::new(
                    alg.to_owned(),
                    SecretString::from(text.clone()),
                )],
            ),
        )
        .unwrap_err();
        assert_eq!(object, jwk_path, "{alg}");
    }
    // Decrypting with it: a real ECDH-ES JWE to another key.
    let p256 = key_from_jwk(P256, None).unwrap();
    let token = jwe::jwe_encrypt_compact_with_key(b"p", &p256, "ECDH-ES", &options).unwrap();
    let decrypt = JweDecryptOptions::new(list(&["ECDH-ES"]), list(&["A128GCM"]));
    assert_eq!(
        jwe::jwe_decrypt_compact_with_key(&token, &key, &decrypt).unwrap_err(),
        jwe::jwe_decrypt_compact(&token, &text, &decrypt).unwrap_err()
    );
}

#[test]
fn key_sets_select_as_the_jwks_path_does() {
    // ADR 0029 §4: the verifying member's index; NoMatchingKey without a candidate.
    let jwks = format!(r#"{{"keys":[{P256},{OCT}]}}"#);
    let set = key_set_from_jwks(&jwks).unwrap();
    let mut options = JwtVerifyOptions::new(list(&["HS256"]));
    options.now = Some(1_300_819_000);
    let object = jwt::jwt_verify_with_key_set(A1_JWS, &set, &options).unwrap();
    let text = jwt::jwt_verify_with_jwks(A1_JWS, &jwks, &options).unwrap();
    assert_eq!(object, text);
    assert_eq!(object.key_index, Some(1));
    let empty = key_set_from_jwks(r#"{"keys":[]}"#).unwrap();
    assert_eq!(
        code(jwt::jwt_verify_with_key_set(A1_JWS, &empty, &options)),
        "NoMatchingKey"
    );
    assert_eq!(
        key_set_from_jwks(r#"{"nokeys":[]}"#).unwrap_err(),
        jwt::jwt_verify_with_jwks(A1_JWS, r#"{"nokeys":[]}"#, &options).unwrap_err()
    );
}
