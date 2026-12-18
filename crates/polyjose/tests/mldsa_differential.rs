//! Differential test of ML-DSA against `fips204`, an independent FIPS 204
//! implementation used only as a test oracle (ADR 0077 §5, ADR 0016 §5).
//!
//! For random seeds, payloads and `rnd` values, per parameter set:
//!
//! 1. **Same public key.** `fips204` derives `pk` from the seed (FIPS 204
//!    Algorithm 6); the AKP JWK `{"pub": pk, "priv": seed}` imports, which
//!    polyjose allows only when its own derivation gives the same `pk`
//!    (RFC 9964 §4).
//! 2. **polyjose → fips204.** A compact JWS signed by polyjose (hedged,
//!    RFC 9964 §5) verifies with `fips204` over its JWS Signing Input with
//!    the empty context.
//! 3. **fips204 → polyjose.** A `fips204` signature over the same Signing
//!    Input, with the empty context, verifies through `verify_compact`.
//! 4. With `insecure-test-vectors`: polyjose's signature with the same
//!    `rnd` (`jws::sign_reproducible`) equals `fips204`'s byte for byte.
//!
//! The case count stays far below the 1,000-case bound of the fast suite:
//! every case expands three keys and makes four ML-DSA signatures or
//! verifications.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a panic is a failed assertion

use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use polyjose::header::Header;
use polyjose::jwa::SigningAlg;
use polyjose::jwk::Jwk;
use polyjose::jws::{ProtectedHeader, SignOptions, VerifyOptions, sign_compact, verify_compact};
use polyjose::util::{b64url_decode, b64url_encode};
use proptest::prelude::*;

/// Cases per parameter set.
const CASES: u32 = 128;

fn protected(alg: &SigningAlg) -> ProtectedHeader {
    let mut header = Header::new();
    header.alg = Some(alg.as_str().to_owned());
    ProtectedHeader::new(header).unwrap()
}

fn akp(alg: &SigningAlg, public: &[u8], seed: &[u8]) -> Jwk {
    let json = format!(
        r#"{{"kty":"AKP","alg":"{}","pub":"{}","priv":"{}"}}"#,
        alg.as_str(),
        b64url_encode(public),
        b64url_encode(seed)
    );
    Jwk::from_json(json.as_bytes())
        .unwrap_or_else(|e| panic!("{alg:?}: fips204's pk does not import: {e:?}"))
}

/// The JWS Signing Input and signature of a compact JWS (RFC 7515 §5.1).
fn split(jws: &str) -> (&str, Vec<u8>) {
    let dot = jws.rfind('.').unwrap();
    (&jws[..dot], b64url_decode(&jws[dot + 1..]).unwrap())
}

/// Runs the four checks of the module docs for one parameter set: `$m` is
/// the `fips204` module, `$alg` the JWS algorithm.
macro_rules! differential {
    ($m:ident, $alg:expr, $seed:expr, $payload:expr, $rnd:expr) => {{
        let alg: SigningAlg = $alg;
        let (seed, payload, rnd): ([u8; 32], Vec<u8>, [u8; 32]) = ($seed, $payload, $rnd);
        let (pk, sk) = fips204::$m::KG::keygen_from_seed(&seed);
        let pk_bytes = pk.clone().into_bytes();
        // 1. Same public key.
        let key = akp(&alg, &pk_bytes, &seed);
        let allow = [alg.clone()];
        let opts = VerifyOptions::new(&allow).unwrap();

        // 2. polyjose → fips204.
        let jws = sign_compact(&protected(&alg), &payload, &key, &SignOptions::new()).unwrap();
        let (input, sig) = split(&jws);
        let sig: [u8; fips204::$m::SIG_LEN] = sig.try_into().expect("signature length");
        assert!(
            pk.verify(input.as_bytes(), &sig, &[]),
            "{alg:?}: fips204 rejects polyjose's signature"
        );

        // 3. fips204 → polyjose, over the same Signing Input.
        let theirs = sk.try_sign_with_seed(&rnd, input.as_bytes(), &[]).unwrap();
        let token = format!("{input}.{}", b64url_encode(&theirs));
        let verified = verify_compact(&token, &key.to_public().unwrap(), &opts)
            .unwrap_or_else(|e| panic!("{alg:?}: polyjose rejects fips204's signature: {e:?}"));
        assert_eq!(*verified.payload, payload[..]);

        // 4. Same rnd, same signature (FIPS 204 Algorithm 2 is
        // deterministic given rnd).
        #[cfg(feature = "insecure-test-vectors")]
        {
            let mut rng = polyjose::insecure_test_vectors::FixedRng::new(rnd);
            let ours =
                polyjose::jws::sign_reproducible(&alg, &key, input.as_bytes(), &mut rng).unwrap();
            assert!(
                ours[..] == theirs[..],
                "{alg:?}: signatures with the same rnd differ"
            );
        }
    }};
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(CASES))]

    #[test]
    fn ml_dsa_44_matches_fips204(seed: [u8; 32], payload in proptest::collection::vec(any::<u8>(), 0..512), rnd: [u8; 32]) {
        differential!(ml_dsa_44, SigningAlg::MlDsa44, seed, payload, rnd);
    }

    #[test]
    fn ml_dsa_65_matches_fips204(seed: [u8; 32], payload in proptest::collection::vec(any::<u8>(), 0..512), rnd: [u8; 32]) {
        differential!(ml_dsa_65, SigningAlg::MlDsa65, seed, payload, rnd);
    }

    #[test]
    fn ml_dsa_87_matches_fips204(seed: [u8; 32], payload in proptest::collection::vec(any::<u8>(), 0..512), rnd: [u8; 32]) {
        differential!(ml_dsa_87, SigningAlg::MlDsa87, seed, payload, rnd);
    }
}

/// A key pair from another seed never imports: polyjose compares the
/// public key it derives with `pub` (RFC 9964 §4), here against
/// `fips204`'s key for a seed one bit away.
#[test]
fn a_neighbouring_seed_does_not_derive_the_public_key() {
    let seed = [0x5a; 32];
    let mut other = seed;
    other[31] ^= 1;
    let (pk, _) = fips204::ml_dsa_65::KG::keygen_from_seed(&other);
    let json = format!(
        r#"{{"kty":"AKP","alg":"ML-DSA-65","pub":"{}","priv":"{}"}}"#,
        b64url_encode(&pk.into_bytes()),
        b64url_encode(&seed)
    );
    assert_eq!(
        Jwk::from_json(json.as_bytes()).unwrap_err().code(),
        "InvalidKey"
    );
}
