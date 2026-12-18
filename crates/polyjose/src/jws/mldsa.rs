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
//! - **Public keys are decoded per verify** (ADR 0078 §6, option B2):
//!   pkDecode (FIPS 204 Algorithm 23) runs on `pub` for every
//!   verification, so a JWK Set of public AKP keys holds only their bytes.

use ml_dsa::{
    EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, VerifyingKey,
};

use crate::error::{Error, Result};
use crate::jwa::SigningAlg;
use crate::jwk::{AkpAlg, AkpKey, Jwk, KeyMaterial};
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
/// decoded before the signature, so a bad key wins over a bad signature
/// (ADR 0026 §2 steps 8 and 9).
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
    let akp = akp_key(alg, key)?;
    match akp.akp_alg() {
        AkpAlg::MlDsa44 => verify_with::<MlDsa44>(akp.public_key(), signing_input, signature),
        AkpAlg::MlDsa65 => verify_with::<MlDsa65>(akp.public_key(), signing_input, signature),
        AkpAlg::MlDsa87 => verify_with::<MlDsa87>(akp.public_key(), signing_input, signature),
    }
}

/// [`verify`] on the encoded public key `public` of parameter set `P`.
///
/// In order: pkDecode of the key (FIPS 204 Algorithm 23; every string of
/// the right length decodes, so only the length can fail), sigDecode of the
/// signature (Algorithm 27), then ML-DSA.Verify with the empty context
/// (Algorithm 3, RFC 9964 §5).
fn verify_with<P: MlDsaParams>(
    public: &[u8],
    signing_input: &[u8],
    signature: &[u8],
) -> Result<()> {
    let encoded = EncodedVerifyingKey::<P>::try_from(public)
        .map_err(|_| Error::InvalidKey("pub has the wrong length for alg"))?;
    let public = VerifyingKey::<P>::decode(&encoded);
    let signature = Signature::<P>::try_from(signature).map_err(|_| Error::InvalidSignature)?;
    if public.verify_with_context(signing_input, &[], &signature) {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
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
    use crate::rng::insecure_test_vectors::FixedRng;
    use crate::test_counters::ml_dsa_expansions;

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
