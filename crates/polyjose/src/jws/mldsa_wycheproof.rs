//! Wycheproof's ML-DSA suites through polyjose's JWK import and JWS
//! signing and verification (ADR 0008 layer 1; RFC 9964 §3–§5).
//!
//! - **Keys** are imported as AKP JWKs (RFC 9964 §3–§4): a verify group's
//!   `publicKey` as `{"kty":"AKP","alg":…,"pub":…}`, a sign group's
//!   `privateSeed` with its `publicKey` as the private JWK (`priv` is the
//!   seed; import checks that it derives `pub`, ADR 0078 §2).
//! - **Verification** runs key binding (ADR 0026 §2 step 8) and the family
//!   dispatch (step 9) over `msg` as the JWS Signing Input, with the empty
//!   context (RFC 9964 §5).
//! - **Signing** is checked byte for byte. FIPS 204's deterministic variant
//!   is the hedged signer with `rnd` = 32 zero octets (FIPS 204 §3.4,
//!   Algorithm 2 step 5); the `Randomized` tests give their own `rnd`. A
//!   test-only fixed RNG supplies it through the signing code path every
//!   signature takes (ADR 0041 §3, ADR 0078 §5); with the
//!   `insecure-test-vectors` feature, the public hook
//!   `jws::sign_reproducible` must give the same bytes.
//!
//! What doesn't fit JOSE is counted and skipped, with the reason, and the
//! counts are asserted so that a silent skip fails:
//!
//! - `Internal` tests give only μ, for ML-DSA.Sign_internal (FIPS 204
//!   Algorithm 7); a JWS signs the message (RFC 9964 §5).
//! - Tests with a non-empty `ctx`, `InvalidContext` included: RFC 9964 §5
//!   makes the context the empty string, and polyjose never takes one
//!   (ADR 0078 §1).
//!
//! A sign group whose seed isn't 32 octets has no public key, so the test
//! gives the JWK the suite's first (valid) public key: import then fails on
//! the seed length alone (RFC 9964 §4, §7.3: `InvalidKey`).
//!
//! It is a unit-test module, not an integration test, because the loader
//! (`crate::test_support::wycheproof`) is `cfg(test)` only.

use crate::Error;
use crate::jwa::SigningAlg;
use crate::jwk::Jwk;
use crate::rng::CryptoRngAdapter;
use crate::rng::insecure_test_vectors::FixedRng;
use crate::test_support::wycheproof::{self, Expected, Group, Outcome, Suite, Summary, Test};
use crate::util::b64url_encode;

use super::alg::{self, Operation};
use super::mldsa;

/// Why a test doesn't fit JOSE, or `None` if it runs.
fn skip_reason(test: &Test) -> Option<&'static str> {
    let input = test.ml_dsa();
    if input.msg.is_none() {
        Some("Internal: mu only (FIPS 204 Algorithm 7); a JWS signs the message, RFC 9964 §5")
    } else if input.ctx.as_ref().is_some_and(|ctx| !ctx.is_empty()) {
        Some("non-empty ctx: RFC 9964 §5 fixes the empty context, ADR 0078 §1")
    } else {
        None
    }
}

/// Loads `name`, removes the tests that don't fit JOSE and returns the
/// suite with the number removed for each [`skip_reason`].
fn fitting(name: &str) -> (Suite, usize, usize) {
    let mut suite = wycheproof::load(name);
    let (mut internal, mut context) = (0, 0);
    for group in &mut suite.groups {
        group.tests.retain(|test| match skip_reason(test) {
            None => true,
            Some(reason) => {
                if reason.starts_with("Internal") {
                    internal += 1;
                } else {
                    context += 1;
                }
                false
            }
        });
    }
    // Every ML-DSA result is valid or invalid; none is acceptable, so no
    // deviation list is needed.
    assert!(suite.tests().all(|(_, t)| t.result != Expected::Acceptable));
    (suite, internal, context)
}

/// The suite's algorithm (`ML-DSA-44`, …), as a known [`SigningAlg`].
fn suite_alg(suite: &Suite) -> SigningAlg {
    let alg = SigningAlg::from(suite.algorithm.as_deref().unwrap_or_default());
    assert!(alg.is_known(), "{:?}", suite.algorithm);
    alg
}

/// The AKP JWK `{"kty":"AKP","alg":alg,"pub":…[,"priv":…]}` (RFC 9964 §3–§4).
fn akp_jwk(alg: &SigningAlg, public: &[u8], seed: Option<&[u8]>) -> crate::Result<Jwk> {
    let private = seed
        .map(|seed| format!(r#","priv":"{}""#, b64url_encode(seed)))
        .unwrap_or_default();
    let json = format!(
        r#"{{"kty":"AKP","alg":"{}","pub":"{}"{private}}}"#,
        alg.as_str(),
        b64url_encode(public)
    );
    Jwk::from_json(json.as_bytes())
}

/// Key binding and verification, as JWS verification runs them
/// (ADR 0026 §2 steps 8–9). A rejection is always the signature's.
fn verify(alg: &SigningAlg, key: &Jwk, msg: &[u8], sig: &[u8], id: u32) -> Outcome {
    alg::bind_key(alg, key, Operation::Verify).unwrap_or_else(|e| panic!("tcId {id}: {e:?}"));
    let result = (alg::FAMILIES.verify)(alg, key, msg, sig);
    if let Err(e) = &result {
        assert_eq!(*e, Error::InvalidSignature, "tcId {id}");
    }
    Outcome::of(&result)
}

fn run_verify(name: &str) -> (Summary, usize) {
    let (suite, internal, context) = fitting(name);
    assert_eq!(internal, 0, "{name}: verify tests always have msg");
    let alg = suite_alg(&suite);
    let summary = wycheproof::assert_conforms(&suite, &[], |group: &Group, test: &Test| {
        let id = test.tc_id;
        let input = test.ml_dsa();
        let msg = input.msg.as_deref().unwrap_or_default();
        let public = group.ml_dsa_public_key.as_deref().unwrap_or_default();
        let key = match akp_jwk(&alg, public, None) {
            Ok(key) => key,
            Err(e) => {
                // RFC 9964 §3, §7.3: `pub` must have the parameter set's
                // length; only those keys fail import.
                assert!(
                    test.has_flag("IncorrectPublicKeyLength"),
                    "tcId {id}: {e:?}"
                );
                assert_eq!(e.code(), "InvalidKey", "tcId {id}");
                return Outcome::Reject;
            }
        };
        verify(&alg, &key, msg, &input.sig, id)
    });
    (summary, context)
}

fn run_sign(name: &str) -> (Summary, usize, usize) {
    let (suite, internal, context) = fitting(name);
    let alg = suite_alg(&suite);
    let valid_public = suite
        .groups
        .iter()
        .find_map(|g| g.ml_dsa_public_key.clone())
        .unwrap_or_default();
    let summary = wycheproof::assert_conforms(&suite, &[], |group: &Group, test: &Test| {
        let id = test.tc_id;
        let input = test.ml_dsa();
        let msg = input.msg.as_deref().unwrap_or_default();
        let seed = group.private_seed.as_deref().unwrap_or_default();
        let public = group.ml_dsa_public_key.as_deref().unwrap_or(&valid_public);
        let key = match akp_jwk(&alg, public, Some(seed)) {
            Ok(key) => key,
            Err(e) => {
                // RFC 9964 §4, §7.3: the seed is exactly 32 octets.
                assert!(
                    test.has_flag("IncorrectPrivateKeyLength"),
                    "tcId {id}: {e:?}"
                );
                assert_eq!(e.code(), "InvalidKey", "tcId {id}");
                return Outcome::Reject;
            }
        };
        let rnd = input.rnd.clone().unwrap_or_else(|| vec![0; 32]);
        alg::bind_key(&alg, &key, Operation::Sign).unwrap_or_else(|e| panic!("tcId {id}: {e:?}"));
        let mut rng = FixedRng::new(rnd.clone());
        let sig = mldsa::sign_with_rng(&alg, &key, msg, &mut CryptoRngAdapter::fixed(&mut rng))
            .unwrap_or_else(|e| panic!("tcId {id}: {e:?}"));
        assert!(sig == input.sig, "tcId {id}: not the expected signature");
        #[cfg(feature = "insecure-test-vectors")]
        {
            let hook = super::sign_reproducible(&alg, &key, msg, &mut FixedRng::new(rnd))
                .unwrap_or_else(|e| panic!("tcId {id}: {e:?}"));
            assert!(hook == input.sig, "tcId {id}: sign_reproducible differs");
        }
        // The expected signature verifies with the private and the public key.
        assert_eq!(verify(&alg, &key, msg, &input.sig, id), Outcome::Accept);
        let public = key
            .to_public()
            .unwrap_or_else(|| panic!("tcId {id}: no public form"));
        verify(&alg, &public, msg, &input.sig, id)
    });
    (summary, internal, context)
}

/// Expected counts per parameter set: `(set, run, accepted, internal
/// skipped, context skipped)`, from the vendored files.
const SIGN_COUNTS: [(u32, usize, usize, usize, usize); 3] =
    [(44, 74, 71, 8, 4), (65, 84, 81, 17, 4), (87, 75, 72, 17, 4)];

/// `(set, run, accepted, context skipped)`.
const VERIFY_COUNTS: [(u32, usize, usize, usize); 3] =
    [(44, 173, 75, 7), (65, 203, 77, 7), (87, 234, 69, 7)];

#[test]
fn wycheproof_mldsa_sign_seed() {
    for (set, run, accepted, internal, context) in SIGN_COUNTS {
        let (summary, skipped_internal, skipped_context) =
            run_sign(&format!("mldsa_{set}_sign_seed"));
        assert_eq!(
            (
                summary.tests,
                summary.accepted,
                summary.rejected,
                summary.deviations
            ),
            (run, accepted, run - accepted, 0),
            "ML-DSA-{set}"
        );
        // The rejections are exactly the three IncorrectPrivateKeyLength
        // seeds (0, 31, 33 octets).
        assert_eq!(run - accepted, 3, "ML-DSA-{set}");
        assert_eq!(
            (skipped_internal, skipped_context),
            (internal, context),
            "ML-DSA-{set}"
        );
    }
}

#[test]
fn wycheproof_mldsa_verify() {
    for (set, run, accepted, context) in VERIFY_COUNTS {
        let (summary, skipped_context) = run_verify(&format!("mldsa_{set}_verify"));
        assert_eq!(
            (
                summary.tests,
                summary.accepted,
                summary.rejected,
                summary.deviations
            ),
            (run, accepted, run - accepted, 0),
            "ML-DSA-{set}"
        );
        assert_eq!(skipped_context, context, "ML-DSA-{set}");
    }
}

/// The skip rule itself: an `Internal` test and a non-empty `ctx` are
/// skipped, an empty `ctx` runs.
#[test]
fn only_internal_and_context_tests_are_skipped() {
    let suite = wycheproof::load("mldsa_44_sign_seed");
    let reason = |id: u32| {
        suite
            .tests()
            .find(|(_, t)| t.tc_id == id)
            .map(|(_, t)| skip_reason(t))
            .unwrap_or_else(|| panic!("no tcId {id}"))
    };
    // tcId 1 is the baseline, 2 the same with an explicit empty context,
    // 5 InvalidContext (a 256-octet ctx).
    assert_eq!(reason(1), None);
    assert_eq!(reason(2), None);
    assert!(reason(5).is_some_and(|r| r.starts_with("non-empty ctx")));
    let internal = suite
        .tests()
        .find(|(_, t)| t.has_flag("Internal"))
        .map(|(_, t)| skip_reason(t));
    assert!(
        internal
            .flatten()
            .is_some_and(|r| r.starts_with("Internal"))
    );
}
