//! A reused AKP `Jwk` that keeps its decoded ML-DSA public key (ADR 0081),
//! seen only through the public API: the kept key changes nothing a caller
//! can observe. Results and error codes are the same at the first and at
//! every later verification, shared across threads, after a clone, and
//! through a JWK Set; `Debug` is the same before and after a verification.
//! The decode counts are asserted by the unit tests in `jwk/akp.rs` and
//! `jws/mldsa.rs`, which can read the crate's test counters.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a panic is a failed assertion

use polyjose::jwa::SigningAlg;
use polyjose::jwk::{Jwk, JwkSet};
use polyjose::jws::{ProtectedHeader, SignOptions, VerifyOptions, sign_compact, verify_compact};
use polyjose::keys::generate_for;

const ALGS: [SigningAlg; 3] = [
    SigningAlg::MlDsa44,
    SigningAlg::MlDsa65,
    SigningAlg::MlDsa87,
];

fn token(alg: &SigningAlg, key: &Jwk, payload: &[u8]) -> String {
    let mut header = polyjose::header::Header::new();
    header.alg = Some(alg.as_str().to_owned());
    let protected = ProtectedHeader::new(header).unwrap();
    sign_compact(&protected, payload, key, &SignOptions::new()).unwrap()
}

/// The token with its signature's first character changed.
fn tampered(token: &str) -> String {
    let (head, sig) = token.rsplit_once('.').unwrap();
    let first = if sig.starts_with('A') { 'B' } else { 'A' };
    format!("{head}.{first}{}", &sig[1..])
}

/// The result, as a comparable value: the payload or the error's `Debug`
/// (its code and text, never key material).
fn outcome(token: &str, key: &Jwk, alg: &SigningAlg) -> Result<Vec<u8>, String> {
    let allow = [alg.clone()];
    let options = VerifyOptions::new(&allow).unwrap();
    verify_compact(token, key, &options)
        .map(|v| v.payload.to_vec())
        .map_err(|e| format!("{e:?}"))
}

#[test]
fn first_and_later_verifications_give_the_same_results_and_codes() {
    for alg in ALGS {
        let private = generate_for(alg.clone()).unwrap();
        let other = generate_for(alg.clone()).unwrap().to_public().unwrap();
        let good = token(&alg, &private, b"payload");
        let bad = tampered(&good);
        let wrong_payload = {
            let other_token = token(&alg, &private, b"other payload");
            let (head, _) = good.rsplit_once('.').unwrap();
            let (_, sig) = other_token.rsplit_once('.').unwrap();
            format!("{head}.{sig}")
        };
        for key in [
            Jwk::from_json(private.to_public().unwrap().to_json().as_bytes()).unwrap(),
            private.clone(),
        ] {
            // Failures first: a failed first verification must not change
            // what a later one answers, nor a later one's code.
            let expected = (
                outcome(&bad, &key, &alg),
                outcome(&wrong_payload, &key, &alg),
                outcome(&good, &other, &alg),
            );
            assert!(expected.0.is_err() && expected.1.is_err() && expected.2.is_err());
            for round in 0..3 {
                assert_eq!(outcome(&bad, &key, &alg), expected.0, "{alg} round {round}");
                assert_eq!(
                    outcome(&wrong_payload, &key, &alg),
                    expected.1,
                    "{alg} round {round}"
                );
                assert_eq!(outcome(&good, &key, &alg), Ok(b"payload".to_vec()));
                assert_eq!(outcome(&good, &other, &alg), expected.2, "{alg}");
            }
        }
    }
}

#[test]
fn a_shared_key_verifies_correctly_from_many_threads() {
    const THREADS: usize = 8;
    const ROUNDS: usize = 20;
    for alg in ALGS {
        let private = generate_for(alg.clone()).unwrap();
        let good = token(&alg, &private, b"shared");
        let bad = tampered(&good);
        let public = Jwk::from_json(private.to_public().unwrap().to_json().as_bytes()).unwrap();
        let barrier = std::sync::Barrier::new(THREADS);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..THREADS)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        for _ in 0..ROUNDS {
                            assert_eq!(outcome(&good, &public, &alg), Ok(b"shared".to_vec()));
                            assert!(outcome(&bad, &public, &alg).is_err());
                        }
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
        });
    }
}

#[test]
fn debug_is_the_same_before_and_after_a_verification() {
    for alg in ALGS {
        let private = generate_for(alg.clone()).unwrap();
        let good = token(&alg, &private, b"debug");
        for key in [
            private.clone(),
            Jwk::from_json(private.to_public().unwrap().to_json().as_bytes()).unwrap(),
        ] {
            let before = format!("{key:?}");
            assert_eq!(outcome(&good, &key, &alg), Ok(b"debug".to_vec()));
            assert_eq!(outcome(&good, &key, &alg), Ok(b"debug".to_vec()));
            assert_eq!(format!("{key:?}"), before, "{alg}");
            assert!(!before.contains(private.to_json().as_str()));
        }
    }
}

#[test]
fn clones_and_set_members_verify_like_the_source() {
    for alg in ALGS {
        let private = generate_for(alg.clone()).unwrap();
        let good = token(&alg, &private, b"copies");
        let public = Jwk::from_json(private.to_public().unwrap().to_json().as_bytes()).unwrap();
        assert_eq!(outcome(&good, &public, &alg), Ok(b"copies".to_vec()));
        let copy = public.clone();
        let derived = private.to_public().unwrap();
        for round in 0..3 {
            for key in [&copy, &derived, &public] {
                assert_eq!(outcome(&good, key, &alg), Ok(b"copies".to_vec()), "{round}");
            }
        }
        let set = JwkSet::from_json(
            format!(
                r#"{{"keys":[{}]}}"#,
                private.to_public().unwrap().to_json().as_str()
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(set.len(), 1);
        for member in set.keys() {
            for _ in 0..3 {
                assert_eq!(outcome(&good, member, &alg), Ok(b"copies".to_vec()));
            }
        }
    }
}
