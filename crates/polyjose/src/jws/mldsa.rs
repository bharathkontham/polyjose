//! ML-DSA family: `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` (RFC 9964 §5),
//! with `AKP` keys only (RFC 9964 §3; ADR 0078).
//!
//! Implements the family contract documented in `jws/alg.rs` on the
//! RustCrypto `ml-dsa` crate (ADR 0077).
//!
//! - **Pure ML-DSA with the empty context** (RFC 9964 §5: "The ctx
//!   parameter MUST be the empty string"): FIPS 204 Algorithm 2
//!   (ML-DSA.Sign) and Algorithm 3 (ML-DSA.Verify), over the JWS Signing
//!   Input as the message M. No HashML-DSA (RFC 9964 §7.2), no external μ
//!   and no context option (ADR 0078 §1).
//! - **Hedged signing** (ADR 0078 §5): the 32-octet `rnd` of every
//!   signature comes from the OS CSPRNG through `rng::CryptoRngAdapter`
//!   (ADR 0005), the FIPS 204 default ("hedged") variant. RFC 9964 §7
//!   defers the choice to RFC 9881, whose §9 notes that randomized signing
//!   "is easier to harden against fault and hardware side-channel
//!   attacks". There is no deterministic mode in a normal build: the
//!   `insecure-test-vectors` fixed RNG fed 32 zero octets reproduces the
//!   FIPS 204 deterministic variant through this same code path, for the
//!   RFC 9964 Appendix A.1 vectors only (ADR 0041 §3).
//! - **One key expansion (ADR 0078 §6).** JWK import expands the seed into
//!   the `ExpandedSigningKey` (FIPS 204 Algorithm 6), checks its public key
//!   against `pub` and keeps it; `sign` uses it and never expands the seed
//!   again.
//! - **A reused key decodes `pub` once** (ADR 0081, amending ADR 0078 §6):
//!   a key imported on its own runs pkDecode (FIPS 204 Algorithm 23) at its
//!   first verification and keeps the decoded key (`AkpKey::verify`). A
//!   JWK Set member decodes `pub` for every verification, so a JWK Set of
//!   public AKP keys holds only their bytes (ADR 0081 §4, ADR 0078 option
//!   B2).

use crate::error::{Error, Result};
use crate::jwa::SigningAlg;
use crate::jwk::{AkpKey, Jwk, KeyMaterial};
use crate::rng::CryptoRngAdapter;

/// Signs `signing_input` with ML-DSA (FIPS 204 Algorithm 2, hedged; RFC 9964
/// §5), returning the encoded signature σ (FIPS 204 Algorithm 26 sigEncode:
/// 2420, 3309 or 4627 octets).
///
/// Key binding has checked that `key` is the private `AKP` key of `alg`.
/// The 32-octet `rnd` comes from the OS CSPRNG (ADR 0005, ADR 0078 §5), and
/// the key is the one JWK import expanded from the seed (ADR 0078 §6).
///
/// # Errors
///
/// - [`Error::RandomnessUnavailable`] if the OS CSPRNG fails; no signature
///   is returned (ADR 0005).
/// - [`Error::KeyAlgorithmMismatch`] only if key binding was bypassed:
///   `alg` or `key` is not this family's, or `key` is not a private key
///   (`alg.rs` contract).
pub(crate) fn sign(alg: &SigningAlg, key: &Jwk, signing_input: &[u8]) -> Result<Vec<u8>> {
    sign_with_rng(alg, key, signing_input, &mut CryptoRngAdapter::os())
}

/// [`sign`] with the randomness for `rnd` drawn from `rng`. [`sign`] always
/// passes [`CryptoRngAdapter::os`]; only tests, and the
/// `insecure-test-vectors` reproduction of published vectors
/// (`jws::sign_reproducible`), pass another source.
///
/// # Errors
///
/// As [`sign`]: [`Error::RandomnessUnavailable`] if `rng` fails.
pub(crate) fn sign_with_rng(
    alg: &SigningAlg,
    key: &Jwk,
    signing_input: &[u8],
    rng: &mut CryptoRngAdapter<'_>,
) -> Result<Vec<u8>> {
    akp_key(alg, key)?.sign(signing_input, rng)
}

/// Validates an ML-DSA signature over `signing_input` (FIPS 204
/// Algorithm 3 with the empty context, RFC 9964 §5).
///
/// Key binding has checked that `key` is the `AKP` key of `alg`. The key is
/// decoded, or its decoded key kept from an earlier verification is used
/// (ADR 0081 §1), before the signature, so a bad key wins over a bad
/// signature (ADR 0026 §2 steps 8 and 9; [`AkpKey::verify`]).
///
/// # Errors
///
/// - [`Error::InvalidKey`] if `pub` is not the parameter set's length
///   (RFC 9964 §3; JWK import refuses such a key first).
/// - [`Error::InvalidSignature`] if the signature is not the parameter
///   set's length, does not decode (FIPS 204 Algorithm 27 sigDecode: a
///   malformed hint, Algorithm 21), fails the ‖z‖∞ < γ1 − β check of
///   verification (Algorithm 8; the `ml-dsa` crate makes it when
///   it decodes the signature), or does not validate.
/// - [`Error::KeyAlgorithmMismatch`] only if key binding was bypassed
///   (`alg.rs` contract).
pub(crate) fn verify(
    alg: &SigningAlg,
    key: &Jwk,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<()> {
    akp_key(alg, key)?.verify(signing_input, signature)
}

/// The `AKP` key in `key`, if it is the key of `alg`.
///
/// Key binding guarantees it (ADR 0026 §2 step 8, ADR 0078 §3); anything
/// else is [`Error::KeyAlgorithmMismatch`], never a panic (`alg.rs`
/// contract).
fn akp_key<'k>(alg: &SigningAlg, key: &'k Jwk) -> Result<&'k AkpKey> {
    match key.material() {
        KeyMaterial::Akp(akp) if akp.akp_alg().signing_alg() == *alg => Ok(akp),
        _ => Err(Error::KeyAlgorithmMismatch),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwk::AkpAlg;
    use crate::rng::insecure_test_vectors::FixedRng;
    use crate::test_counters::{ml_dsa_expansions, ml_dsa_public_decodes as decodes};

    const ALL: [(SigningAlg, AkpAlg, usize); 3] = [
        (SigningAlg::MlDsa44, AkpAlg::MlDsa44, 2420),
        (SigningAlg::MlDsa65, AkpAlg::MlDsa65, 3309),
        (SigningAlg::MlDsa87, AkpAlg::MlDsa87, 4627),
    ];

    /// The private AKP JWK of the 32-octet `seed` for `alg`.
    fn private_key(alg: AkpAlg, seed: &[u8; 32]) -> Jwk {
        let public = crate::jwk::akp_public_key_of_seed(alg, seed);
        let e = crate::util::b64url_encode;
        let json = format!(
            r#"{{"kty":"AKP","alg":"{}","pub":"{}","priv":"{}"}}"#,
            alg.as_str(),
            e(&public),
            e(seed)
        );
        Jwk::from_json(json.as_bytes()).unwrap()
    }

    #[test]
    fn signatures_have_the_fips_204_length_and_verify() {
        for (alg, akp, len) in ALL {
            let key = private_key(akp, &[3; 32]);
            let sig = sign(&alg, &key, b"input").unwrap();
            assert_eq!(sig.len(), len, "{alg}");
            assert_eq!(verify(&alg, &key, b"input", &sig), Ok(()), "{alg}");
            let public = key.to_public().unwrap();
            assert_eq!(verify(&alg, &public, b"input", &sig), Ok(()), "{alg}");
            assert_eq!(
                verify(&alg, &public, b"inpuT", &sig),
                Err(Error::InvalidSignature)
            );
        }
    }

    #[test]
    fn signing_is_hedged() {
        // ADR 0078 §5: rnd comes from the OS CSPRNG, so two signatures of
        // one input differ, and both verify.
        for (alg, akp, _) in ALL {
            let key = private_key(akp, &[4; 32]);
            let a = sign(&alg, &key, b"input").unwrap();
            let b = sign(&alg, &key, b"input").unwrap();
            assert_ne!(a, b, "{alg}");
            assert_eq!(verify(&alg, &key, b"input", &b), Ok(()));
        }
    }

    #[test]
    fn a_zero_rnd_is_the_deterministic_variant() {
        // FIPS 204 Algorithm 2: rnd = {0}^32 is the "optional deterministic
        // variant", reached through the hedged path with a fixed RNG.
        for (alg, akp, _) in ALL {
            let key = private_key(akp, &[5; 32]);
            let sign_zero = || {
                let mut fixed = FixedRng::new(vec![0u8; 32]);
                let sig = sign_with_rng(
                    &alg,
                    &key,
                    b"input",
                    &mut CryptoRngAdapter::fixed(&mut fixed),
                )
                .unwrap();
                assert_eq!(fixed.remaining(), 0, "{alg}: rnd is exactly 32 octets");
                sig
            };
            assert_eq!(sign_zero(), sign_zero(), "{alg}");
        }
    }

    #[test]
    fn rng_failure_returns_no_signature() {
        // ADR 0005: fail closed, with no signature, through rng.rs's
        // failing source; and a fixed RNG that runs dry fails the same way.
        for (alg, akp, _) in ALL {
            let key = private_key(akp, &[6; 32]);
            for e in [
                getrandom::Error::UNSUPPORTED,
                getrandom::Error::ERRNO_NOT_POSITIVE,
            ] {
                assert_eq!(
                    sign_with_rng(&alg, &key, b"input", &mut CryptoRngAdapter::failing(e)),
                    Err(Error::RandomnessUnavailable),
                    "{alg}"
                );
            }
            let mut short = FixedRng::new(vec![0u8; 31]);
            assert_eq!(
                sign_with_rng(
                    &alg,
                    &key,
                    b"input",
                    &mut CryptoRngAdapter::fixed(&mut short)
                ),
                Err(Error::RandomnessUnavailable),
                "{alg}"
            );
        }
    }

    #[test]
    fn signing_never_expands_the_seed_again() {
        // ADR 0078 §6: import expands the seed once; signing, cloning and
        // the public part do not.
        for (alg, akp, _) in ALL {
            let (key, imports) = ml_dsa_expansions::count(|| private_key(akp, &[8; 32]));
            assert_eq!(imports, 1, "{alg}: import expands once");
            let (sigs, signs) = ml_dsa_expansions::count(|| {
                let copy = key.clone();
                (
                    sign(&alg, &key, b"one").unwrap(),
                    sign(&alg, &copy, b"two").unwrap(),
                )
            });
            assert_eq!(signs, 0, "{alg}: sign and clone never expand");
            assert_eq!(verify(&alg, &key, b"one", &sigs.0), Ok(()));
            assert_eq!(verify(&alg, &key, b"two", &sigs.1), Ok(()));
        }
    }

    /// The AKP key inside `key`.
    fn akp(key: &Jwk) -> &AkpKey {
        match key.material() {
            KeyMaterial::Akp(akp) => akp,
            _ => panic!("not an AKP key"),
        }
    }

    #[test]
    fn a_reused_key_decodes_pub_once() {
        // ADR 0081 §1: a key imported on its own (`Jwk::from_json`,
        // `Jwk::from_object`) decodes `pub` at its first verification only.
        for (alg, akp_alg, _) in ALL {
            let private = private_key(akp_alg, &[11; 32]);
            let sig = sign(&alg, &private, b"input").unwrap();
            let public_json = private.to_public().unwrap().to_json();
            let public = Jwk::from_json(public_json.as_bytes()).unwrap();
            let object = crate::json::parse(public_json.as_bytes())
                .unwrap()
                .into_object()
                .unwrap();
            let from_object = Jwk::from_object(&object).unwrap();
            for key in [&private, &public, &from_object] {
                let (results, n) = decodes::count(|| {
                    [
                        verify(&alg, key, b"input", &sig),
                        verify(&alg, key, b"input", &sig),
                        verify(&alg, key, b"inpuT", &sig),
                    ]
                });
                assert_eq!(n, 1, "{alg}: 1 decode for 3 verifications");
                assert_eq!(
                    results,
                    [Ok(()), Ok(()), Err(Error::InvalidSignature)],
                    "{alg}"
                );
                // A malformed signature with the kept key: still
                // InvalidSignature, and no decode.
                let (result, n) = decodes::count(|| verify(&alg, key, b"input", &[0u8; 3]));
                assert_eq!((result, n), (Err(Error::InvalidSignature), 0), "{alg}");
            }
        }
    }

    #[test]
    fn a_bad_signature_first_still_fills_the_slot_once() {
        // ADR 0081 §1: the key is decoded before the signature (ADR 0026
        // §2 steps 8 and 9), so a first verification with a malformed
        // signature decodes and keeps the key, and the codes are unchanged.
        for (alg, akp_alg, len) in ALL {
            let private = private_key(akp_alg, &[12; 32]);
            let sig = sign(&alg, &private, b"input").unwrap();
            let key = private.to_public().unwrap();
            let (results, n) = decodes::count(|| {
                [
                    verify(&alg, &key, b"input", &vec![0xff; len]),
                    verify(&alg, &key, b"input", &sig),
                ]
            });
            assert_eq!(n, 1, "{alg}");
            assert_eq!(results, [Err(Error::InvalidSignature), Ok(())], "{alg}");
        }
    }

    #[test]
    fn concurrent_first_verifications_decode_once() {
        // ADR 0081 §2: eight threads verifying with one shared key at once
        // decode `pub` once between them (the per-key lock). The
        // counter is per thread, so the per-thread counts are summed.
        const THREADS: usize = 8;
        for (alg, akp_alg, _) in ALL {
            let private = private_key(akp_alg, &[13; 32]);
            let sig = sign(&alg, &private, b"input").unwrap();
            let key = private.to_public().unwrap();
            let barrier = std::sync::Barrier::new(THREADS);
            let total: u64 = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..THREADS)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            let (result, n) = decodes::count(|| verify(&alg, &key, b"input", &sig));
                            assert_eq!(result, Ok(()));
                            n
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).sum()
            });
            assert_eq!(total, 1, "{alg}: one decode for {THREADS} threads");
        }
    }

    #[test]
    fn a_clone_and_the_public_part_decode_at_their_own_first_verification() {
        // ADR 0081 §5: `Clone` of `Jwk`, `KeyMaterial` and `AkpKey`, and
        // `to_public()`, start with an empty slot, even after the source
        // has verified.
        for (alg, akp_alg, _) in ALL {
            let private = private_key(akp_alg, &[14; 32]);
            let sig = sign(&alg, &private, b"input").unwrap();
            assert_eq!(verify(&alg, &private, b"input", &sig), Ok(()));
            let public = private.to_public().unwrap();
            assert_eq!(verify(&alg, &public, b"input", &sig), Ok(()));
            for (name, copy) in [
                ("Jwk clone", private.clone()),
                ("public Jwk clone", public.clone()),
                ("to_public", private.to_public().unwrap()),
                ("to_public of a public key", public.to_public().unwrap()),
            ] {
                let (results, n) = decodes::count(|| {
                    [
                        verify(&alg, &copy, b"input", &sig),
                        verify(&alg, &copy, b"input", &sig),
                    ]
                });
                assert_eq!(results, [Ok(()), Ok(())], "{alg} {name}");
                assert_eq!(n, 1, "{alg} {name}: one decode of its own");
            }
            let akp_copy = akp(&private).clone();
            let material = private.material().clone();
            let KeyMaterial::Akp(material_copy) = &material else {
                panic!("not an AKP key")
            };
            for (name, copy) in [
                ("AkpKey clone", &akp_copy),
                ("KeyMaterial clone", material_copy),
            ] {
                let (results, n) =
                    decodes::count(|| [copy.verify(b"input", &sig), copy.verify(b"input", &sig)]);
                assert_eq!(results, [Ok(()), Ok(())], "{alg} {name}");
                assert_eq!(n, 1, "{alg} {name}: one decode of its own");
            }
            // The source still uses its own kept key.
            assert_eq!(
                decodes::count(|| verify(&alg, &private, b"input", &sig)).1,
                0
            );
        }
    }

    #[test]
    fn debug_does_not_change_when_a_key_verifies() {
        // ADR 0081 §5: neither the decoded key nor whether it is kept is
        // printed.
        for (alg, akp_alg, _) in ALL {
            let private = private_key(akp_alg, &[15; 32]);
            let sig = sign(&alg, &private, b"input").unwrap();
            let public = private.to_public().unwrap();
            for key in [&private, &public] {
                let before = (format!("{key:?}"), format!("{:?}", akp(key)));
                assert_eq!(verify(&alg, key, b"input", &sig), Ok(()));
                let after = (format!("{key:?}"), format!("{:?}", akp(key)));
                assert_eq!(before, after, "{alg}");
            }
        }
    }

    #[test]
    fn the_family_refuses_what_binding_would() {
        // `alg.rs` contract: a key of another parameter set, a public key
        // for signing, or another family's key is KeyAlgorithmMismatch.
        let key65 = private_key(AkpAlg::MlDsa65, &[9; 32]);
        let sig = sign(&SigningAlg::MlDsa65, &key65, b"x").unwrap();
        for alg in [SigningAlg::MlDsa44, SigningAlg::MlDsa87, SigningAlg::ES256] {
            assert_eq!(sign(&alg, &key65, b"x"), Err(Error::KeyAlgorithmMismatch));
            assert_eq!(
                verify(&alg, &key65, b"x", &sig),
                Err(Error::KeyAlgorithmMismatch)
            );
        }
        let public = key65.to_public().unwrap();
        assert_eq!(
            sign(&SigningAlg::MlDsa65, &public, b"x"),
            Err(Error::KeyAlgorithmMismatch)
        );
        let oct = crate::jws::alg::test_keys::oct(32, "");
        assert_eq!(
            sign(&SigningAlg::MlDsa65, &oct, b"x"),
            Err(Error::KeyAlgorithmMismatch)
        );
    }

    #[test]
    fn malformed_signatures_are_invalid_signature() {
        // FIPS 204 Algorithm 27: a wrong length or an encoding that does not
        // decode is an invalid signature, never a panic.
        for (alg, akp, len) in ALL {
            let key = private_key(akp, &[10; 32]).to_public().unwrap();
            for bad in [
                vec![],
                vec![0u8; len - 1],
                vec![0u8; len + 1],
                vec![0xff; len],
            ] {
                assert_eq!(
                    verify(&alg, &key, b"x", &bad),
                    Err(Error::InvalidSignature),
                    "{alg} {}",
                    bad.len()
                );
            }
        }
    }
}
