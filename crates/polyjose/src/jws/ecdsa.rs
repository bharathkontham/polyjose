//! ECDSA family: ES256, ES384, ES512 (RFC 7518 §3.4) and ES256K
//! (RFC 8812 §3.2), with fixed-length R‖S signatures.
//!
//! Implements the family contract documented in `jws/alg.rs`, on the
//! RustCrypto curve crates (`p256`, `p384`, `p521`, `k256`, ADR 0002):
//!
//! | `alg`  | curve     | hash    | R‖S octets |
//! |--------|-----------|---------|------------|
//! | ES256  | P-256     | SHA-256 | 64         |
//! | ES384  | P-384     | SHA-384 | 96         |
//! | ES512  | P-521     | SHA-512 | 132        |
//! | ES256K | secp256k1 | SHA-256 | 64         |
//!
//! - **Signature form.** The JWS Signature is R ‖ S, each a big-endian
//!   integer of exactly the curve's field size (RFC 7518 §3.4 steps 2–3,
//!   RFC 8812 §3.2), never ASN.1 DER.
//! - **S form (ADR 0026 §5).** Signing emits low-S on every curve. Verify
//!   normalizes S before checking, so a high-S signature is valid exactly
//!   when its low-S twin is. Consequence: a JWS's bytes are malleable
//!   (s ↔ n − s), so the raw token is no uniqueness or replay key
//!   (RFC 8725 §3.10 spirit); use the claims (`jti`).
//! - **Randomness (ADR 0005).** Signing is hedged RFC 6979: the nonce is
//!   derived from the key, the message hash and fresh OS randomness
//!   (`ecdsa`'s `try_sign_with_rng`, RFC 6979 §3.6), so neither a weak RNG
//!   nor a repeated message can leak the key.
//! - **Keys.** For verification the public point is rebuilt from the JWK
//!   `x`/`y` and checked on the curve; import already checks it
//!   (ADR 0041 §4), and the family checks again where it builds the key
//!   (ADR 0007). For signing, JWK import built the curve crate's
//!   `SigningKey` once: it checked that `d` is exactly the field size and
//!   in [1, n − 1] (SEC 1 v2 §3.2.1), derived d·G and compared it with
//!   (`x`, `y`) (ADR 0043 §3), and kept the key in the [`EcKey`]. Signing
//!   uses that key, so no signature derives d·G again. It wipes its scalar
//!   on drop.
//! - **Platform keys (ADR 0071 §3).** A platform key returns an ASN.1 DER
//!   `Ecdsa-Sig-Value`; [`der_to_fixed`] turns it into the JWS form.

use crate::error::{Error, Result};
use crate::jwa::SigningAlg;
use crate::jwk::{EcCurve, EcKey, EcSigningKey, Jwk, KeyMaterial};
use crate::rng::CryptoRngAdapter;

/// Signs `signing_input` with hedged RFC 6979 ECDSA (ADR 0005), returning
/// R‖S of exactly 64/96/132/64 octets for ES256/384/512/256K
/// (RFC 7518 §3.4, RFC 8812 §3.2), with S in low form (ADR 0026 §5).
///
/// Key binding has checked that `key` is an `EC` private key on the
/// curve `alg` requires (RFC 7518 §3.4, RFC 8812 §3.3).
///
/// The key is derived once, at import: JWK import built the curve crate's
/// `SigningKey` from `d` (SEC 1 v2 §3.2.1), checked that its public point
/// d·G is (`x`, `y`) (ADR 0043 §3) and kept it in the [`EcKey`]. This
/// signs with that key and never builds one from `d` again.
///
/// # Errors
///
/// - [`Error::RandomnessUnavailable`] if the OS CSPRNG fails (ADR 0005).
/// - [`Error::KeyAlgorithmMismatch`] only if key binding was bypassed:
///   `alg` or `key` is not this family's, `key` is on another curve, or it
///   is not a private key (`alg.rs` contract).
pub(crate) fn sign(alg: &SigningAlg, key: &Jwk, signing_input: &[u8]) -> Result<Vec<u8>> {
    sign_with_rng(alg, key, signing_input, &mut CryptoRngAdapter::os())
}

/// [`sign`], with the added entropy of the hedged RFC 6979 nonce drawn
/// from `rng`. [`sign`] always passes [`CryptoRngAdapter::os`]; only tests
/// pass another source, explicitly (ADR 0041 §3).
fn sign_with_rng(
    alg: &SigningAlg,
    key: &Jwk,
    signing_input: &[u8],
    rng: &mut CryptoRngAdapter<'_>,
) -> Result<Vec<u8>> {
    let ec = bound_ec_key(alg, key)?;
    // Key binding refuses a public key for signing; this is the guard.
    let signing_key = ec.signing_key().ok_or(Error::KeyAlgorithmMismatch)?;
    // Import builds the signing key on the key's own curve; matching both
    // keeps a signature on the curve `alg` names in any case.
    match (ec.crv(), signing_key) {
        (EcCurve::P256, EcSigningKey::P256(key)) => p256_ops::sign(key, signing_input, rng),
        (EcCurve::P384, EcSigningKey::P384(key)) => p384_ops::sign(key, signing_input, rng),
        (EcCurve::P521, EcSigningKey::P521(key)) => p521_ops::sign(key, signing_input, rng),
        (EcCurve::Secp256k1, EcSigningKey::Secp256k1(key)) => {
            k256_ops::sign(key, signing_input, rng)
        }
        _ => Err(Error::KeyAlgorithmMismatch),
    }
}

/// Validates an R‖S signature over `signing_input` (RFC 7518 §3.4,
/// RFC 8812 §3.2; RFC 7515 §5.2 step 8). A high-S signature is valid
/// exactly when its low-S twin is (ADR 0026 §5).
///
/// Key binding has checked the key's family and curve as for [`sign`].
/// The key is checked before the signature (ADR 0026 §2: step 8, then 9).
///
/// # Errors
///
/// - [`Error::InvalidSignature`] if the signature is not exactly
///   64/96/132/64 octets (DER is never accepted), has r = 0 or s = 0, or
///   does not validate.
/// - [`Error::InvalidKey`] if the public point is not on the curve or is
///   the identity.
pub(crate) fn verify(
    alg: &SigningAlg,
    key: &Jwk,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<()> {
    let ec = bound_ec_key(alg, key)?;
    let (x, y) = (ec.x(), ec.y());
    match ec.crv() {
        EcCurve::P256 => p256_ops::verify(x, y, signing_input, signature),
        EcCurve::P384 => p384_ops::verify(x, y, signing_input, signature),
        EcCurve::P521 => p521_ops::verify(x, y, signing_input, signature),
        EcCurve::Secp256k1 => k256_ops::verify(x, y, signing_input, signature),
    }
}

/// Converts a platform key's ECDSA signature, an ASN.1 DER
/// `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` (RFC 3279
/// §2.2.3, SEC 1 v2 §C.5), to the JWS Signature of
/// `alg`: R ‖ S, each exactly the field size, 64, 96 or 132 octets for
/// ES256, ES384, ES512 (RFC 7518 §3.4 steps 2–3), with S in low form
/// (ADR 0026 §5).
///
/// Parsed with polyjose's strict DER reader (`keys::der`; X.690 §10):
/// definite lengths in the fewest octets, minimal non-negative INTEGERs,
/// the SEQUENCE tag and nothing after it or after `s`. The curve crate's
/// `Signature::from_scalars` then requires 0 < r, s < n, and
/// `normalize_s` gives the low-S twin; no scalar arithmetic is done here
/// (ADR 0071 §3).
///
/// # Errors
///
/// [`Error::InvalidSignature`] for anything but such a value (BER, a
/// wrong tag, trailing octets, a negative or non-minimal INTEGER, r or s
/// zero, at least n, or longer than the field), and
/// [`Error::KeyAlgorithmMismatch`] for an `alg` other than ES256, ES384 or
/// ES512 (a platform key serves no other ECDSA algorithm, ADR 0071 §2).
pub(crate) fn der_to_fixed(alg: &SigningAlg, der: &[u8]) -> Result<Vec<u8>> {
    let invalid = |_| Error::InvalidSignature;
    let mut outer = crate::keys::der::Reader::new(der).map_err(invalid)?;
    let mut value = outer.sequence().map_err(invalid)?;
    outer.finish().map_err(invalid)?;
    let r = value.unsigned_integer().map_err(invalid)?;
    let s = value.unsigned_integer().map_err(invalid)?;
    value.finish().map_err(invalid)?;
    match alg {
        SigningAlg::ES256 => p256_ops::fixed_from_scalars(r, s),
        SigningAlg::ES384 => p384_ops::fixed_from_scalars(r, s),
        SigningAlg::ES512 => p521_ops::fixed_from_scalars(r, s),
        _ => Err(Error::KeyAlgorithmMismatch),
    }
}

/// The `EC` key of `key`, if it is on the curve `alg` names: ES256 P-256,
/// ES384 P-384, ES512 P-521 (RFC 7518 §3.4), ES256K secp256k1
/// (RFC 8812 §3.3).
///
/// Key binding guarantees this; anything else is
/// [`Error::KeyAlgorithmMismatch`], never a signature on the wrong curve
/// or a panic (the family contract in `jws/alg.rs`).
fn bound_ec_key<'k>(alg: &SigningAlg, key: &'k Jwk) -> Result<&'k EcKey> {
    let curve = match alg {
        SigningAlg::ES256 => EcCurve::P256,
        SigningAlg::ES384 => EcCurve::P384,
        SigningAlg::ES512 => EcCurve::P521,
        SigningAlg::ES256K => EcCurve::Secp256k1,
        _ => return Err(Error::KeyAlgorithmMismatch),
    };
    match key.material() {
        KeyMaterial::Ec(ec) if ec.crv() == curve => Ok(ec),
        _ => Err(Error::KeyAlgorithmMismatch),
    }
}

/// Detail for an `x` or `y` that is not exactly the field size
/// (RFC 7518 §6.2.1.2–§6.2.1.3).
const COORDINATE_LENGTH: &str = "EC coordinate has the wrong length for crv";
/// Detail for a public point that is off the curve (SEC 1 v2 §3.2.2.1).
const POINT_INVALID: &str = "EC point is not on the curve";

/// The per-curve primitives. Each curve crate exposes its ECDSA types only
/// as concrete aliases (`pXXX::ecdsa::{Signature, SigningKey,
/// VerifyingKey}`; p521 0.14 has no newtype wrapper), so one module is
/// generated per curve with identical code.
macro_rules! curve_ops {
    ($(#[$doc:meta])* $module:ident, $krate:ident) => {
        $(#[$doc])*
        pub(super) mod $module {
            use $krate::ecdsa::signature::{RandomizedSigner, Verifier};
            use $krate::ecdsa::{Signature, SigningKey, VerifyingKey};
            use $krate::{FieldBytes, Sec1Point};

            use super::{COORDINATE_LENGTH, POINT_INVALID};
            use crate::error::{Error, Result};
            use crate::rng::CryptoRngAdapter;

            /// RFC 7518 §3.4 signing with `key`, the signing key JWK
            /// import built once (`jwk::EcSigningKey`, ADR 0043 §3): ECDSA
            /// with the curve's hash and a hedged RFC 6979 nonce
            /// (`try_sign_with_rng`, never the deterministic
            /// `Signer::sign`; ADR 0005), S normalized to low form
            /// (ADR 0026 §5), serialized as R‖S of exactly twice the field
            /// size.
            ///
            /// # Errors
            ///
            /// [`Error::RandomnessUnavailable`] if `rng` fails. With a valid
            /// key that is the only way `try_sign_with_rng` can fail in
            /// `ecdsa` 0.17.1 (resolved through the curve crates; p521
            /// 0.14.1 requires at least 0.17.1): it draws one field element
            /// of entropy and then signs infallibly.
            pub(crate) fn sign(
                key: &SigningKey,
                signing_input: &[u8],
                rng: &mut CryptoRngAdapter<'_>,
            ) -> Result<Vec<u8>> {
                let signature: Signature = key
                    .try_sign_with_rng(rng, signing_input)
                    .map_err(|_| Error::RandomnessUnavailable)?;
                Ok(signature.normalize_s().to_bytes().to_vec())
            }

            /// R ‖ S for the DER magnitudes `r` and `s` (minimal,
            /// big-endian, as `keys::der` returns them): each left-padded
            /// to the field size (RFC 7518 §3.4 step 2), checked to be in
            /// [1, n − 1] by `Signature::from_scalars` (SEC 1 v2 §4.1.4
            /// step 1), and S normalized to low form (ADR 0026 §5).
            ///
            /// # Errors
            ///
            /// [`Error::InvalidSignature`] for a magnitude longer than the
            /// field, or r or s outside [1, n − 1].
            #[allow(dead_code, reason = "ES256K has no platform-key path (ADR 0071 §2)")]
            pub(crate) fn fixed_from_scalars(r: &[u8], s: &[u8]) -> Result<Vec<u8>> {
                let signature = Signature::from_scalars(padded(r)?, padded(s)?)
                    .map_err(|_| Error::InvalidSignature)?;
                Ok(signature.normalize_s().to_bytes().to_vec())
            }

            /// `magnitude` left-padded with zeros to the field size
            /// (I2OSP, RFC 8017 §4.1, as RFC 7518 §3.4 step 2 requires).
            #[allow(dead_code, reason = "ES256K has no platform-key path (ADR 0071 §2)")]
            fn padded(magnitude: &[u8]) -> Result<FieldBytes> {
                let mut field = FieldBytes::default();
                let start = field
                    .len()
                    .checked_sub(magnitude.len())
                    .ok_or(Error::InvalidSignature)?;
                field
                    .get_mut(start..)
                    .ok_or(Error::InvalidSignature)?
                    .copy_from_slice(magnitude);
                Ok(field)
            }

            /// The public key at (`x`, `y`) (RFC 7518 §6.2.1.2–§6.2.1.3):
            /// the uncompressed SEC 1 point (SEC 1 v2 §2.3.3), which the
            /// curve crate checks for reduced coordinates on the curve
            /// (SEC 1 v2 §3.2.2.1). The identity has no affine form.
            ///
            /// # Errors
            ///
            /// [`Error::InvalidKey`] for a coordinate that is not exactly
            /// the field size or a point that is not on the curve.
            pub(crate) fn verifying_key(x: &[u8], y: &[u8]) -> Result<VerifyingKey> {
                let (Ok(x), Ok(y)) = (<&FieldBytes>::try_from(x), <&FieldBytes>::try_from(y))
                else {
                    return Err(Error::InvalidKey(COORDINATE_LENGTH));
                };
                let point = Sec1Point::from_affine_coordinates(x, y, false);
                VerifyingKey::from_sec1_point(&point).map_err(|_| Error::InvalidKey(POINT_INVALID))
            }

            /// RFC 7518 §3.4 validation: the key first, then R‖S of exactly
            /// twice the field size with r and s in [1, n − 1]
            /// (`Signature::from_slice`, SEC 1 v2 §4.1.4 step 1), S
            /// normalized to low form (ADR 0026 §5), then ECDSA
            /// verification with the curve's hash.
            ///
            /// # Errors
            ///
            /// [`Error::InvalidKey`] from [`verifying_key`]; otherwise
            /// [`Error::InvalidSignature`].
            pub(crate) fn verify(
                x: &[u8],
                y: &[u8],
                signing_input: &[u8],
                signature: &[u8],
            ) -> Result<()> {
                let key = verifying_key(x, y)?;
                let signature =
                    Signature::from_slice(signature).map_err(|_| Error::InvalidSignature)?;
                key.verify(signing_input, &signature.normalize_s())
                    .map_err(|_| Error::InvalidSignature)
            }
        }
    };
}

curve_ops!(
    /// ES256: P-256 with SHA-256 (RFC 7518 §3.4).
    p256_ops,
    p256
);
curve_ops!(
    /// ES384: P-384 with SHA-384 (RFC 7518 §3.4).
    p384_ops,
    p384
);
curve_ops!(
    /// ES512: P-521 with SHA-512 (RFC 7518 §3.4).
    p521_ops,
    p521
);
curve_ops!(
    /// ES256K: secp256k1 with SHA-256 (RFC 8812 §3.2).
    k256_ops,
    k256
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::b64url_decode;

    use SigningAlg as A;

    fn jwk(json: &str) -> Jwk {
        Jwk::from_json(json.as_bytes()).unwrap()
    }

    fn b64(s: &str) -> Vec<u8> {
        b64url_decode(s).unwrap()
    }

    /// An `EC` JWK of `crv` with `x`, `y` and, if given, `d`.
    fn ec_jwk(crv: &str, x: &str, y: &str, d: Option<&str>) -> Jwk {
        let d = d.map(|d| format!(r#","d":"{d}""#)).unwrap_or_default();
        jwk(&format!(
            r#"{{"kty":"EC","crv":"{crv}","x":"{x}","y":"{y}"{d}}}"#
        ))
    }

    // RFC 7515 Appendix A.3: ES256.
    const A3_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
    const A3_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
    const A3_D: &str = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI";
    const A3_INPUT: &str = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
    const A3_SIG: &str =
        "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

    // RFC 7515 Appendix A.4: ES512.
    const A4_X: &str =
        "AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk";
    const A4_Y: &str =
        "ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDly79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2";
    const A4_D: &str =
        "AY5pb7A0UFiB3RELSD64fTLOSV_jazdF7fLYyuTw8lOfRhWg6Y6rUrPAxerEzgdRhajnu0ferB0d53vM9mE15j2C";
    const A4_INPUT: &str = "eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA";
    const A4_SIG: &str = "AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZqwqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8KpEHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn";

    // RFC 7520 §3.2 (the P-521 private key, with its `kid` and `use`) and
    // §4.3 (ES512, Figure 27).
    const RFC7520_KEY: &str = r#"{"kty":"EC","kid":"bilbo.baggins@hobbiton.example","use":"sig","crv":"P-521","x":"AHKZLLOsCOzz5cY97ewNUajB957y-C-U88c3v13nmGZx6sYl_oJXu9A5RkTKqjqvjyekWF-7ytDyRXYgCF5cj0Kt","y":"AdymlHvOiLxXkEhayXQnNCvDX4h9htZaCJN34kfmC6pV5OhQHiraVySsUdaQkAgDPrwQrJmbnX9cwlGfP-HqHZR1","d":"AAhRON2r9cqXX1hg-RoI6R1tX5p2rUAYdmpHZoC1XNM56KtscrX6zbKipQrCW9CGZH3T4ubpnoTKLDYJ_fF3_rJt"}"#;
    const RFC7520_INPUT: &str = "eyJhbGciOiJFUzUxMiIsImtpZCI6ImJpbGJvLmJhZ2dpbnNAaG9iYml0b24uZXhhbXBsZSJ9.SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IHlvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9hZCwgYW5kIGlmIHlvdSBkb24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXigJlzIG5vIGtub3dpbmcgd2hlcmUgeW91IG1pZ2h0IGJlIHN3ZXB0IG9mZiB0by4";
    const RFC7520_SIG: &str = "AE_R_YZCChjn4791jSQCrdPZCNYqHXCTZH0-JZGYNlaAjP2kqaluUIIUnC9qvbu9Plon7KRTzoNEuT4Va2cmL1eJAQy3mtPBu_u_sDDyYjnAMDxXPn7XrT0lw-kvAD890jl8e2puQens_IEKBpHABlsbEPX6sFY8OcGDqoRuBomu9xQ2";

    fn a3_public() -> Jwk {
        ec_jwk("P-256", A3_X, A3_Y, None)
    }

    fn a4_public() -> Jwk {
        ec_jwk("P-521", A4_X, A4_Y, None)
    }

    /// (alg, public key, signing input, signature) of every RFC example.
    fn rfc_vectors() -> Vec<(SigningAlg, Jwk, &'static str, Vec<u8>)> {
        vec![
            (A::ES256, a3_public(), A3_INPUT, b64(A3_SIG)),
            (A::ES512, a4_public(), A4_INPUT, b64(A4_SIG)),
            (A::ES512, jwk(RFC7520_KEY), RFC7520_INPUT, b64(RFC7520_SIG)),
        ]
    }

    #[test]
    fn rfc7515_a3_es256_verifies() {
        let sig = b64(A3_SIG);
        assert_eq!(sig.len(), 64);
        assert_eq!(
            verify(&A::ES256, &a3_public(), A3_INPUT.as_bytes(), &sig),
            Ok(())
        );
    }

    #[test]
    fn rfc7515_a3_is_a_high_s_signature_and_its_twin_verifies_too() {
        // A.3's S starts 0xC5, above n/2: the RFC's own example only
        // verifies because S is normalized first (ADR 0026 §5). Its low-S
        // twin (n - s) is valid as well.
        let sig = p256::ecdsa::Signature::from_slice(&b64(A3_SIG)).unwrap();
        let low = sig.normalize_s();
        assert_ne!(low, sig, "A.3 is expected to be high-S");
        let low = low.to_bytes().to_vec();
        assert_eq!(
            verify(&A::ES256, &a3_public(), A3_INPUT.as_bytes(), &low),
            Ok(())
        );
    }

    #[test]
    fn rfc7515_a4_es512_verifies() {
        let sig = b64(A4_SIG);
        assert_eq!(sig.len(), 132);
        assert_eq!(
            verify(&A::ES512, &a4_public(), A4_INPUT.as_bytes(), &sig),
            Ok(())
        );
    }

    #[test]
    fn rfc7520_4_3_es512_verifies_with_the_3_2_key() {
        let sig = b64(RFC7520_SIG);
        assert_eq!(sig.len(), 132);
        let key = jwk(RFC7520_KEY);
        assert_eq!(
            verify(&A::ES512, &key, RFC7520_INPUT.as_bytes(), &sig),
            Ok(())
        );
        // The public part alone verifies the same way.
        let public = key.to_public().unwrap();
        assert_eq!(
            verify(&A::ES512, &public, RFC7520_INPUT.as_bytes(), &sig),
            Ok(())
        );
    }

    #[test]
    fn a3_any_one_bit_flip_of_the_signature_fails() {
        // RFC 7515 §5.2 step 8: every bit of R‖S matters.
        let key = a3_public();
        let sig = b64(A3_SIG);
        for bit in 0..sig.len() * 8 {
            let mut flipped = sig.clone();
            flipped[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(
                verify(&A::ES256, &key, A3_INPUT.as_bytes(), &flipped),
                Err(Error::InvalidSignature),
                "bit {bit}"
            );
        }
    }

    #[test]
    fn rfc_vectors_reject_a_flipped_bit_in_signature_or_input() {
        for (alg, key, input, sig) in rfc_vectors() {
            let n = sig.len();
            // The first, last and middle bits of R and of S.
            for bit in [0, 7, n * 2, n * 4 - 1, n * 4, n * 6, n * 8 - 1] {
                let mut flipped = sig.clone();
                flipped[bit / 8] ^= 1 << (bit % 8);
                assert_eq!(
                    verify(&alg, &key, input.as_bytes(), &flipped),
                    Err(Error::InvalidSignature),
                    "{alg} signature bit {bit}"
                );
            }
            for at in [0, input.len() / 2, input.len() - 1] {
                let mut tampered = input.as_bytes().to_vec();
                tampered[at] ^= 1;
                assert_eq!(
                    verify(&alg, &key, &tampered, &sig),
                    Err(Error::InvalidSignature),
                    "{alg} input byte {at}"
                );
            }
        }
    }

    /// The ASN.1 DER `ECDSA-Sig-Value` (RFC 3279 §2.2.3) of an R‖S
    /// signature of one-byte-length form: what a non-JOSE signer emits.
    fn der(rs: &[u8]) -> Vec<u8> {
        let (r, s) = rs.split_at(rs.len() / 2);
        let int = |v: &[u8]| {
            let v: Vec<u8> = v.iter().copied().skip_while(|&b| b == 0).collect();
            let mut out = vec![0x02];
            let pad = v.first().is_some_and(|&b| b >= 0x80);
            out.push(u8::try_from(v.len() + usize::from(pad)).unwrap());
            if pad {
                out.push(0);
            }
            out.extend(v);
            out
        };
        let body = [int(r), int(s)].concat();
        [vec![0x30, u8::try_from(body.len()).unwrap()], body].concat()
    }

    #[test]
    fn verify_requires_the_exact_r_s_length_and_never_accepts_der() {
        // RFC 7518 §3.4: "If the JWS Signature value is not a 64-octet
        // sequence, the validation has failed" (132 for ES512).
        for (alg, key, input, sig) in rfc_vectors() {
            let n = sig.len();
            let mut long = sig.clone();
            long.push(0);
            let mut zero_prefixed = vec![0];
            zero_prefixed.extend(&sig);
            let wrong = [
                Vec::new(),
                sig[..n - 1].to_vec(),
                long,
                zero_prefixed,
                [sig.clone(), sig.clone()].concat(),
                sig[..n / 2].to_vec(),
            ];
            for bad in &wrong {
                assert_eq!(
                    verify(&alg, &key, input.as_bytes(), bad),
                    Err(Error::InvalidSignature),
                    "{alg}: {} octets",
                    bad.len()
                );
            }
        }
        let der = der(&b64(A3_SIG));
        assert_eq!(der.len(), 71);
        assert_eq!(
            verify(&A::ES256, &a3_public(), A3_INPUT.as_bytes(), &der),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn verify_rejects_zero_r_or_s() {
        // CVE-2022-21449: (r, s) = (0, 0) verified any message in some JDKs.
        // SEC 1 v2 §4.1.4 step 1: r and s must be in [1, n - 1].
        for (alg, key, input, sig) in rfc_vectors() {
            let half = sig.len() / 2;
            let zero_r = [vec![0; half], sig[half..].to_vec()].concat();
            let zero_s = [sig[..half].to_vec(), vec![0; half]].concat();
            for bad in [vec![0; sig.len()], zero_r, zero_s] {
                assert_eq!(
                    verify(&alg, &key, input.as_bytes(), &bad),
                    Err(Error::InvalidSignature),
                    "{alg}"
                );
            }
        }
    }

    #[test]
    fn verify_rejects_r_or_s_not_below_the_group_order() {
        // SEC 1 v2 §4.1.4 step 1. P-256 n (SEC 2 v2 §2.4.2).
        let n = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        let sig = b64(A3_SIG);
        let all_ones = vec![0xff; 32];
        for bad in [
            [n.clone(), sig[32..].to_vec()].concat(),
            [sig[..32].to_vec(), n.clone()].concat(),
            [all_ones.clone(), all_ones].concat(),
        ] {
            assert_eq!(
                verify(&A::ES256, &a3_public(), A3_INPUT.as_bytes(), &bad),
                Err(Error::InvalidSignature)
            );
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn public_point_is_checked_at_use() {
        // Import already rejects these (ADR 0041 §4); the family checks
        // again where it builds the key (defence in depth, ADR 0007).
        let (x, y) = (b64(A3_X), b64(A3_Y));
        let mut y_off = y.clone();
        y_off[31] ^= 1;
        let point_error =
            |r: Result<p256::ecdsa::VerifyingKey>| r.map(|_| ()).map_err(|e| e.code());
        assert_eq!(point_error(p256_ops::verifying_key(&x, &y)), Ok(()));
        assert_eq!(
            point_error(p256_ops::verifying_key(&x, &y_off)),
            Err("InvalidKey")
        );
        // The identity has no affine form; (0, 0) is the usual attempt.
        assert_eq!(
            point_error(p256_ops::verifying_key(&[0; 32], &[0; 32])),
            Err("InvalidKey")
        );
        assert_eq!(
            point_error(p256_ops::verifying_key(&x[1..], &y)),
            Err("InvalidKey")
        );
        assert!(p384_ops::verifying_key(&[0; 48], &[0; 48]).is_err());
        assert!(p521_ops::verifying_key(&[0; 66], &[0; 66]).is_err());
        assert!(k256_ops::verifying_key(&[0; 32], &[0; 32]).is_err());
        let (x, mut y) = (b64(A4_X), b64(A4_Y));
        y[65] ^= 1;
        assert!(p521_ops::verifying_key(&x, &y).is_err());
        // An off-curve key fails as InvalidKey before the signature is
        // looked at (ADR 0026 §2: step 8 before step 9).
        assert_eq!(
            p256_ops::verify(&b64(A3_X), &y_off, A3_INPUT.as_bytes(), b"not a signature")
                .map_err(|e| e.code()),
            Err("InvalidKey")
        );
    }

    #[test]
    fn a_key_of_another_curve_or_family_is_refused_not_used() {
        // bind_key rules these out (ADR 0026 §2 step 8); the family still
        // refuses them rather than using the wrong curve or panicking.
        let sig = b64(A3_SIG);
        let input = A3_INPUT.as_bytes();
        let oct = crate::jws::alg::test_keys::oct(32, "");
        let cases = [
            (A::ES384, a3_public()),
            (A::ES256K, a3_public()),
            (A::ES256, a4_public()),
            (A::ES256, oct),
            (A::HS256, a3_public()),
        ];
        for (alg, key) in &cases {
            assert_eq!(
                verify(alg, key, input, &sig),
                Err(Error::KeyAlgorithmMismatch),
                "{alg}"
            );
        }
    }

    use crate::rng::insecure_test_vectors::FixedRng;

    const ALL: [SigningAlg; 4] = [A::ES256, A::ES384, A::ES512, A::ES256K];

    /// R‖S length per `alg` (RFC 7518 §3.4, RFC 8812 §3.2).
    fn signature_len(alg: &SigningAlg) -> usize {
        match alg {
            A::ES256 | A::ES256K => 64,
            A::ES384 => 96,
            _ => 132,
        }
    }

    /// A JWK for a private scalar `d`, with (`x`, `y`) = d·G computed by
    /// the curve crate.
    fn derived_jwk(crv: &str, d: &[u8], xy: (Vec<u8>, Vec<u8>)) -> Jwk {
        let e = crate::util::b64url_encode;
        ec_jwk(crv, &e(&xy.0), &e(&xy.1), Some(&e(d)))
    }

    /// A private key per `alg`: the RFC 7515 A.3 (P-256) and A.4 (P-521)
    /// keys, and keys derived from fixed scalars for P-384 and secp256k1,
    /// which have no published JWK.
    fn private_key(alg: &SigningAlg) -> Jwk {
        macro_rules! derived {
            ($krate:ident, $crv:literal, $d:expr) => {{
                use $krate::elliptic_curve::sec1::ToSec1Point;
                let d: &[u8] = $d;
                let public = $krate::SecretKey::from_slice(d).unwrap().public_key();
                let point = public.to_sec1_point(false);
                let xy = (point.x().unwrap().to_vec(), point.y().unwrap().to_vec());
                derived_jwk($crv, d, xy)
            }};
        }
        match alg {
            A::ES256 => ec_jwk("P-256", A3_X, A3_Y, Some(A3_D)),
            A::ES512 => ec_jwk("P-521", A4_X, A4_Y, Some(A4_D)),
            A::ES384 => derived!(p384, "P-384", &[0x38; 48]),
            _ => derived!(k256, "secp256k1", &[0x6b; 32]),
        }
    }

    /// Whether `sig` is in low-S form, and its high-S twin (r, n − s),
    /// built with the curve crate's own scalar arithmetic.
    fn low_s_and_twin(alg: &SigningAlg, sig: &[u8]) -> (bool, Vec<u8>) {
        macro_rules! twin {
            ($krate:ident) => {{
                use $krate::elliptic_curve::ff::PrimeField;
                let sig = $krate::ecdsa::Signature::from_slice(sig).unwrap();
                let (r, s) = sig.split_scalars();
                let twin =
                    $krate::ecdsa::Signature::from_scalars(r.to_repr(), (-*s).to_repr()).unwrap();
                (sig.normalize_s() == sig, twin.to_bytes().to_vec())
            }};
        }
        match alg {
            A::ES256 => twin!(p256),
            A::ES384 => twin!(p384),
            A::ES512 => twin!(p521),
            _ => twin!(k256),
        }
    }

    #[test]
    fn rfc_private_keys_sign_what_their_public_keys_verify() {
        for (alg, key) in [
            (A::ES256, private_key(&A::ES256)),
            (A::ES512, private_key(&A::ES512)),
            (A::ES512, jwk(RFC7520_KEY)),
        ] {
            let sig = sign(&alg, &key, b"RFC 7515 \xc2\xa75.1").unwrap();
            assert_eq!(sig.len(), signature_len(&alg));
            let public = key.to_public().unwrap();
            assert_eq!(verify(&alg, &public, b"RFC 7515 \xc2\xa75.1", &sig), Ok(()));
            assert_eq!(
                verify(&alg, &public, b"RFC 7515 \xc2\xa75.2", &sig),
                Err(Error::InvalidSignature)
            );
        }
    }

    #[test]
    fn two_hundred_signatures_per_curve_are_low_s_and_verify_in_both_forms() {
        // ADR 0026 §5: emit low-S on every curve (k256 does by itself,
        // P-256/384/521 are normalized), and accept the high-S twin.
        for alg in &ALL {
            let key = private_key(alg);
            let public = key.to_public().unwrap();
            let mut seen = std::collections::BTreeSet::new();
            for i in 0u32..200 {
                let input = format!("eyJhbGciOiJFUzI1NiJ9.{i}");
                let sig = sign(alg, &key, input.as_bytes()).unwrap();
                assert_eq!(sig.len(), signature_len(alg), "{alg} #{i}");
                let (low, twin) = low_s_and_twin(alg, &sig);
                assert!(low, "{alg} #{i}: high-S emitted");
                assert_ne!(twin, sig);
                assert_eq!(
                    verify(alg, &public, input.as_bytes(), &sig),
                    Ok(()),
                    "{alg} #{i}"
                );
                assert_eq!(
                    verify(alg, &public, input.as_bytes(), &twin),
                    Ok(()),
                    "{alg} #{i} twin"
                );
                assert!(seen.insert(sig), "{alg} #{i}: repeated signature");
            }
        }
    }

    #[test]
    fn signing_is_hedged_not_deterministic() {
        // ADR 0005: try_sign_with_rng mixes fresh randomness into the
        // RFC 6979 nonce, so the same message signs differently each time
        // (deterministic Signer::sign would repeat; 2^-256 odds otherwise).
        for alg in &ALL {
            let key = private_key(alg);
            let a = sign(alg, &key, b"same input").unwrap();
            let b = sign(alg, &key, b"same input").unwrap();
            assert_ne!(a, b, "{alg}");
        }
    }

    #[test]
    fn signing_draws_exactly_one_field_element_of_entropy() {
        // The added entropy is one field element (RFC 6979 §3.6's k'),
        // taken from the adapter passed in: the same bytes give the same
        // signature, other bytes another, and too few bytes fail closed.
        for alg in &ALL {
            let key = private_key(alg);
            let len = signature_len(alg) / 2;
            let sign_fixed = |bytes: Vec<u8>| {
                let mut fixed = FixedRng::new(bytes);
                let sig = sign_with_rng(
                    alg,
                    &key,
                    b"input",
                    &mut CryptoRngAdapter::fixed(&mut fixed),
                );
                (sig, fixed.remaining())
            };
            let (a, left) = sign_fixed(vec![1; len]);
            assert_eq!(left, 0, "{alg}");
            let a = a.unwrap();
            assert_eq!(sign_fixed(vec![1; len]).0.as_ref(), Ok(&a), "{alg}");
            assert_ne!(sign_fixed(vec![2; len]).0.as_ref(), Ok(&a), "{alg}");
            assert_eq!(
                sign_fixed(vec![1; len - 1]).0,
                Err(Error::RandomnessUnavailable),
                "{alg}"
            );
            let public = key.to_public().unwrap();
            assert_eq!(verify(alg, &public, b"input", &a), Ok(()));
        }
    }

    #[test]
    fn a_getrandom_failure_is_randomness_unavailable_on_every_curve() {
        // ADR 0005: fail closed, with no signature, through rng.rs's
        // fail_closed injection point.
        let injected = [
            getrandom::Error::UNSUPPORTED,
            getrandom::Error::UNEXPECTED,
            getrandom::Error::new_custom(7),
        ];
        for alg in &ALL {
            let key = private_key(alg);
            for e in injected {
                assert_eq!(
                    sign_with_rng(alg, &key, b"input", &mut CryptoRngAdapter::failing(e)),
                    Err(Error::RandomnessUnavailable),
                    "{alg} {e:?}"
                );
            }
        }
    }

    #[test]
    fn private_scalar_is_checked_where_import_builds_the_signing_key() {
        // RFC 7518 §6.2.2.1: d is exactly ceil(log2(n)/8) octets, and
        // SEC 1 v2 §3.2.1: d is in [1, n - 1]. JWK import builds the
        // signing key once and checks both there (a short d is never
        // zero-padded into another key), so `sign` never sees such a d.
        let e = crate::util::b64url_encode;
        let detail = |crv: &str, x: &str, y: &str, d: &[u8]| {
            let d = e(d);
            let json = format!(r#"{{"kty":"EC","crv":"{crv}","x":"{x}","y":"{y}","d":"{d}"}}"#);
            match Jwk::from_json(json.as_bytes()) {
                Err(Error::InvalidKey(detail)) => detail,
                other => panic!("{crv} {d}: {other:?}"),
            }
        };
        let n256 = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        let d = b64(A3_D);
        let short = &d[1..];
        assert_eq!(
            detail("P-256", A3_X, A3_Y, short),
            "d has the wrong length for crv"
        );
        assert_eq!(
            detail("P-256", A3_X, A3_Y, &[vec![0], d.clone()].concat()),
            "d has the wrong length for crv"
        );
        for bad in [vec![0; 32], n256] {
            assert_eq!(
                detail("P-256", A3_X, A3_Y, &bad),
                "EC private key d is out of range"
            );
        }
        // Every curve: a d one octet short (the key's own d without its
        // first octet, never zero-padded back) or one octet long is the
        // wrong length; 0 and all-ones (at least n) are out of range.
        for alg in &ALL {
            let key = private_key(alg);
            let KeyMaterial::Ec(ec) = key.material() else {
                panic!("{alg}");
            };
            let (crv, x, y) = (ec.crv().as_str(), e(ec.x()), e(ec.y()));
            let len = ec.crv().coordinate_len();
            let d = ec.d().expect("a private key");
            assert_eq!(d.len(), len, "{alg}");
            for bad in [d[1..].to_vec(), [&[0][..], d].concat()] {
                assert_eq!(
                    detail(crv, &x, &y, &bad),
                    "d has the wrong length for crv",
                    "{alg} {} octets",
                    bad.len()
                );
            }
            for bad in [vec![0; len], vec![0xff; len]] {
                assert_eq!(
                    detail(crv, &x, &y, &bad),
                    "EC private key d is out of range",
                    "{alg}"
                );
            }
        }
    }

    #[test]
    fn signing_uses_the_key_import_built_for_every_curve() {
        // ADR 0043 §3: import builds the signing key of `d` on the key's own
        // curve once and keeps it, so its public point d·G is (x, y); `sign`
        // uses it, and the signature verifies under the public key alone.
        // The public part drops it with `d`.
        macro_rules! point {
            ($key:expr) => {{
                let point = $key.verifying_key().to_sec1_point(false);
                (point.x().unwrap().to_vec(), point.y().unwrap().to_vec())
            }};
        }
        for alg in &ALL {
            let key = private_key(alg);
            let KeyMaterial::Ec(ec) = key.material() else {
                panic!("{alg}");
            };
            let (x, y) = match (alg, ec.signing_key()) {
                (A::ES256, Some(EcSigningKey::P256(k))) => point!(k),
                (A::ES384, Some(EcSigningKey::P384(k))) => point!(k),
                (A::ES512, Some(EcSigningKey::P521(k))) => point!(k),
                (A::ES256K, Some(EcSigningKey::Secp256k1(k))) => point!(k),
                _ => panic!("{alg}: no signing key on its curve"),
            };
            assert_eq!((x.as_slice(), y.as_slice()), (ec.x(), ec.y()), "{alg}");
            let public = key.to_public().unwrap();
            let sig = sign(alg, &key, b"input").unwrap();
            assert_eq!(verify(alg, &public, b"input", &sig), Ok(()), "{alg}");
            let KeyMaterial::Ec(public) = public.material() else {
                panic!("{alg}");
            };
            assert!(
                public.signing_key().is_none() && public.d().is_none(),
                "{alg}"
            );
            assert_eq!(
                sign(alg, &key.to_public().unwrap(), b"input"),
                Err(Error::KeyAlgorithmMismatch),
                "{alg}"
            );
        }
    }

    #[test]
    fn signing_refuses_a_key_of_another_curve_family_or_without_d() {
        // bind_key rules these out (ADR 0026 §2 step 8); the family never
        // signs with the wrong curve or panics.
        let cases = [
            (A::ES384, private_key(&A::ES256)),
            (A::ES256K, private_key(&A::ES256)),
            (A::ES256, private_key(&A::ES256).to_public().unwrap()),
            (A::ES256, crate::jws::alg::test_keys::oct(32, "")),
            (A::HS256, private_key(&A::ES256)),
        ];
        for (alg, key) in &cases {
            assert_eq!(
                sign(alg, key, b"x"),
                Err(Error::KeyAlgorithmMismatch),
                "{alg}"
            );
        }
    }

    #[test]
    fn sign_compact_then_verify_compact_for_every_alg() {
        // End to end through the public API (RFC 7515 §7.1, §5.1, §5.2):
        // the token verifies, and so does its high-S twin (ADR 0026 §5);
        // a DER signature or a changed payload does not.
        use crate::jws::{
            ProtectedHeader, SignOptions, VerifyOptions, sign_compact, verify_compact,
        };
        use crate::util::b64url_encode;
        for alg in &ALL {
            let key = private_key(alg);
            let header = format!(r#"{{"alg":"{alg}"}}"#);
            let protected =
                ProtectedHeader::from_encoded(&b64url_encode(header.as_bytes())).unwrap();
            let jws = sign_compact(&protected, b"payload", &key, &SignOptions::new()).unwrap();
            let (head, sig) = jws.rsplit_once('.').unwrap();
            let sig = b64(sig);
            assert_eq!(sig.len(), signature_len(alg), "{alg}");
            let algs = [alg.clone()];
            let opts = VerifyOptions::new(&algs).unwrap();
            let public = key.to_public().unwrap();
            let verified = verify_compact(&jws, &public, &opts).unwrap();
            assert_eq!(
                (&verified.alg, verified.payload.as_slice()),
                (alg, &b"payload"[..])
            );
            let with_sig = |sig: &[u8]| format!("{head}.{}", b64url_encode(sig));
            let (_, twin) = low_s_and_twin(alg, &sig);
            assert!(
                verify_compact(&with_sig(&twin), &public, &opts).is_ok(),
                "{alg} twin"
            );
            if *alg != A::ES512 {
                // (The one-byte-length DER helper fits up to P-384.)
                assert_eq!(
                    verify_compact(&with_sig(&der(&sig)), &public, &opts).err(),
                    Some(Error::InvalidSignature),
                    "{alg} DER"
                );
            }
            let (first, _) = head.split_once('.').unwrap();
            let other = format!(
                "{first}.{}.{}",
                b64url_encode(b"payloaD"),
                b64url_encode(&sig)
            );
            assert_eq!(
                verify_compact(&other, &public, &opts).err(),
                Some(Error::InvalidSignature),
                "{alg} payload"
            );
        }
    }

    /// Tester additions: the malformed-signature and key-order rules on all
    /// four curves, not only the RFC vectors' P-256 and P-521.
    mod all_curves {
        use super::*;

        #[test]
        fn malformed_signatures_are_invalid_signature_on_every_curve() {
            for alg in &ALL {
                let private = private_key(alg);
                let public = private.to_public().unwrap();
                let sig = sign(alg, &private, b"input").unwrap();
                let n = sig.len();
                assert_eq!(n, signature_len(alg));
                assert_eq!(verify(alg, &public, b"input", &sig), Ok(()));
                let half = n / 2;
                let mut long = sig.clone();
                long.push(0);
                let mut flipped = sig.clone();
                flipped[n - 1] ^= 1;
                let mut flipped_r = sig.clone();
                flipped_r[0] ^= 0x80;
                let bad = [
                    Vec::new(),
                    sig[..n - 1].to_vec(),
                    long,
                    vec![0; n],
                    [vec![0; half], sig[half..].to_vec()].concat(),
                    [sig[..half].to_vec(), vec![0; half]].concat(),
                    vec![0xff; n],
                    der(&sig),
                    flipped,
                    flipped_r,
                ];
                for b in &bad {
                    assert_eq!(
                        verify(alg, &public, b"input", b),
                        Err(Error::InvalidSignature),
                        "{alg}: {} octets",
                        b.len()
                    );
                }
                assert_eq!(
                    verify(alg, &public, b"inpuu", &sig),
                    Err(Error::InvalidSignature),
                    "{alg}"
                );
            }
        }

        #[test]
        fn an_off_curve_key_beats_a_bad_signature_on_every_curve() {
            // ADR 0026 §2: step 8 (key) before step 9 (signature).
            macro_rules! check {
                ($ops:ident, $alg:expr) => {{
                    let key = private_key(&$alg);
                    let public = key.to_public().unwrap();
                    let KeyMaterial::Ec(ec) = public.material() else {
                        unreachable!()
                    };
                    let mut y = ec.y().to_vec();
                    *y.last_mut().unwrap() ^= 1;
                    for sig in [&b"junk"[..], &[]] {
                        assert_eq!(
                            $ops::verify(ec.x(), &y, b"input", sig).map_err(|e| e.code()),
                            Err("InvalidKey")
                        );
                    }
                    assert_eq!(
                        $ops::verify(ec.x(), &y[1..], b"input", b"junk").map_err(|e| e.code()),
                        Err("InvalidKey")
                    );
                }};
            }
            check!(p256_ops, A::ES256);
            check!(p384_ops, A::ES384);
            check!(p521_ops, A::ES512);
            check!(k256_ops, A::ES256K);
        }
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            // ADR 0008 layer 2: bounded case counts in the fast suite. Each
            // case covers all four curves, so 100 cases per curve.
            #![proptest_config(ProptestConfig::with_cases(100))]

            /// RFC 7518 §3.4, RFC 8812 §3.2: what `sign` emits verifies with
            /// the public key, is low-S, and any one-bit change of the
            /// signature or the input breaks it.
            #[test]
            fn sign_then_verify_round_trips_and_detects_changes(
                input in proptest::collection::vec(any::<u8>(), 0..512),
                bit in any::<usize>(),
            ) {
                for alg in &ALL {
                    let key = private_key(alg);
                    let public = key.to_public().unwrap();
                    let sig = sign(alg, &key, &input).unwrap();
                    prop_assert_eq!(sig.len(), signature_len(alg));
                    prop_assert!(low_s_and_twin(alg, &sig).0);
                    prop_assert_eq!(verify(alg, &public, &input, &sig), Ok(()));
                    let mut flipped = sig.clone();
                    let bit = bit % (sig.len() * 8);
                    flipped[bit / 8] ^= 1 << (bit % 8);
                    prop_assert_eq!(verify(alg, &public, &input, &flipped), Err(Error::InvalidSignature));
                    let mut changed = input.clone();
                    changed.push(0);
                    prop_assert_eq!(verify(alg, &public, &changed, &sig), Err(Error::InvalidSignature));
                }
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(256))]

            /// Untrusted signature octets of any length never panic and
            /// fail only as `InvalidSignature` (RFC 7515 §5.2 step 8; the
            /// family contract in `jws/alg.rs`).
            #[test]
            fn arbitrary_signature_bytes_are_invalid_signature(
                sig in proptest::collection::vec(any::<u8>(), 0..200),
            ) {
                for alg in &ALL {
                    let public = private_key(alg).to_public().unwrap();
                    prop_assert_eq!(verify(alg, &public, b"input", &sig), Err(Error::InvalidSignature));
                }
            }
        }
    }

    mod wycheproof {
        //! Wycheproof `ecdsa_*_p1363` suites (ADR 0008 layer 1): R‖S
        //! signatures, the JOSE form (RFC 7518 §3.4, RFC 8812 §3.2). No
        //! test deviates: every `valid` one verifies, high-S included
        //! (ADR 0026 §5), and every `invalid` one fails. The deviation lists
        //! are empty on purpose; an entry needs an RFC or ADR reason.

        use super::*;
        use crate::test_support::wycheproof::{self, Deviation, Expected, Outcome, Summary};

        const P256: &[Deviation] = &[];
        const P384: &[Deviation] = &[];
        const P521: &[Deviation] = &[];
        const SECP256K1: &[Deviation] = &[];

        /// Runs `suite` through the family's `verify` with each group's
        /// JWK (`publicKeyJwk`, or one rebuilt from `wx`/`wy`), checks that
        /// every rejection is a signature or key error, and returns the
        /// summary and the number of valid high-S signatures accepted.
        fn run(suite: &str, alg: SigningAlg, deviations: &[Deviation]) -> (Summary, usize) {
            let suite = wycheproof::load(suite);
            let mut high_s = 0;
            let summary = wycheproof::assert_conforms(&suite, deviations, |group, test| {
                let (msg, sig) = test.signature();
                let result = Jwk::from_json(group.verification_jwk().as_bytes())
                    .and_then(|key| verify(&alg, &key, msg, sig));
                match &result {
                    Ok(()) if test.result == Expected::Valid => {
                        high_s += usize::from(!low_s_and_twin(&alg, sig).0);
                    }
                    Ok(()) => {}
                    Err(e) => assert!(
                        matches!(e, Error::InvalidSignature | Error::InvalidKey(_)),
                        "tcId {}: {e:?}",
                        test.tc_id
                    ),
                }
                Outcome::of(&result)
            });
            (summary, high_s)
        }

        fn summary(tests: usize, accepted: usize) -> Summary {
            Summary {
                tests,
                accepted,
                rejected: tests - accepted,
                deviations: 0,
            }
        }

        #[test]
        fn p256() {
            let (s, high_s) = run("ecdsa_secp256r1_sha256_p1363", A::ES256, P256);
            assert_eq!(s, summary(262, 173));
            assert!(high_s > 0, "no high-S valid test exercised");
        }

        #[test]
        fn p384() {
            let (s, high_s) = run("ecdsa_secp384r1_sha384_p1363", A::ES384, P384);
            assert_eq!(s, summary(280, 193));
            assert!(high_s > 0, "no high-S valid test exercised");
        }

        #[test]
        fn p521() {
            let (s, high_s) = run("ecdsa_secp521r1_sha512_p1363", A::ES512, P521);
            assert_eq!(s, summary(318, 231));
            assert!(high_s > 0, "no high-S valid test exercised");
        }

        #[test]
        fn secp256k1() {
            // k256 alone rejects high-S by default; polyjose normalizes
            // first, so Wycheproof's valid high-S cases verify (ADR 0026 §5).
            let (s, high_s) = run("ecdsa_secp256k1_sha256_p1363", A::ES256K, SECP256K1);
            assert_eq!(s, summary(252, 167));
            assert!(high_s > 0, "no high-S valid test exercised");
        }
    }

    mod der_to_fixed {
        //! The platform-key converter [`der_to_fixed`] (ADR 0071 §3): a
        //! strict DER `Ecdsa-Sig-Value` (RFC 3279 §2.2.3, X.690 §10) to
        //! fixed-width R‖S with low S (RFC 7518 §3.4, ADR 0026 §5).

        use super::*;
        use crate::keys::der::Reader;

        /// The raw DER `r` and `s` magnitudes of `der`, as the converter
        /// reads them.
        fn magnitudes(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
            let mut outer = Reader::new(der).unwrap();
            let mut value = outer.sequence().unwrap();
            let r = value.unsigned_integer().unwrap().to_vec();
            let s = value.unsigned_integer().unwrap().to_vec();
            (r, s)
        }

        fn padded(magnitude: &[u8], len: usize) -> Vec<u8> {
            let mut out = vec![0; len - magnitude.len()];
            out.extend_from_slice(magnitude);
            out
        }

        #[test]
        fn output_is_fixed_width_low_s_and_verifies() {
            // RFC 7518 §3.4: 64, 96, 132 octets, whatever the DER lengths.
            for alg in [A::ES256, A::ES384, A::ES512] {
                let key = private_key(&alg);
                let field = signature_len(&alg) / 2;
                let mut high = 0;
                for i in 0..64u8 {
                    let input = [b"der-to-fixed ".as_slice(), &[i]].concat();
                    let rs = sign(&alg, &key, &input).unwrap();
                    let (low, twin) = low_s_and_twin(&alg, &rs);
                    assert!(low);
                    // The DER of the low-S signature and of its high-S twin.
                    for (form, expect_change) in [(rs.clone(), false), (twin.clone(), true)] {
                        let fixed = der_to_fixed(&alg, &der_long(&form)).unwrap();
                        assert_eq!(fixed.len(), 2 * field, "{alg}");
                        assert_eq!(fixed, rs, "{alg}: S not normalized to the low form");
                        high += usize::from(expect_change && form != rs);
                        verify(&alg, &key, &input, &fixed).unwrap();
                    }
                }
                assert_eq!(high, 64, "{alg}");
            }
        }

        /// [`der`] with the long length form where the body needs it
        /// (P-521, X.690 §8.1.3.5).
        fn der_long(rs: &[u8]) -> Vec<u8> {
            let (r, s) = rs.split_at(rs.len() / 2);
            let int = |v: &[u8]| {
                let v: Vec<u8> = v.iter().copied().skip_while(|&b| b == 0).collect();
                let v = if v.is_empty() { vec![0] } else { v };
                let pad = v[0] >= 0x80;
                let mut out = vec![0x02, u8::try_from(v.len() + usize::from(pad)).unwrap()];
                if pad {
                    out.push(0);
                }
                out.extend(v);
                out
            };
            let body = [int(r), int(s)].concat();
            let len = u8::try_from(body.len()).unwrap();
            let head = if len >= 0x80 {
                vec![0x30, 0x81, len]
            } else {
                vec![0x30, len]
            };
            [head, body].concat()
        }

        #[test]
        fn non_strict_der_is_rejected() {
            let alg = A::ES256;
            let key = private_key(&alg);
            let rs = sign(&alg, &key, b"strict").unwrap();
            let good = der_long(&rs);
            assert!(der_to_fixed(&alg, &good).is_ok());
            let (r, s) = magnitudes(&good);
            let int = |v: &[u8]| [vec![0x02, u8::try_from(v.len()).unwrap()], v.to_vec()].concat();
            let seq =
                |body: Vec<u8>| [vec![0x30, u8::try_from(body.len()).unwrap()], body].concat();
            let n = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
            let mut cases: Vec<(&str, Vec<u8>)> = vec![
                ("trailing octet", [good.clone(), vec![0]].concat()),
                (
                    "octet after s",
                    seq([int(&r), int(&s), vec![0x05, 0x00]].concat()),
                ),
                ("wrong outer tag", [vec![0x31], good[1..].to_vec()].concat()),
                (
                    "wrong inner tag",
                    seq([vec![0x04], int(&r)[1..].to_vec(), int(&s)].concat()),
                ),
                (
                    "indefinite length",
                    [vec![0x30, 0x80], good[2..].to_vec(), vec![0, 0]].concat(),
                ),
                (
                    "long length form for a short body",
                    [vec![0x30, 0x81], good[1..].to_vec()].concat(),
                ),
                (
                    "non-minimal r",
                    seq([int(&[[0u8].as_slice(), &[0u8], &r].concat()), int(&s)].concat()),
                ),
                ("r zero", seq([int(&[0]), int(&s)].concat())),
                ("s zero", seq([int(&r), int(&[0])].concat())),
                (
                    "r equal to n",
                    seq([int(&[[0u8].as_slice(), &n].concat()), int(&s)].concat()),
                ),
                ("negative s", seq([int(&r), int(&[0x80, 1])].concat())),
                (
                    "r longer than the field",
                    seq([int(&[[1u8].as_slice(), &padded(&r, 32)].concat()), int(&s)].concat()),
                ),
                ("only r", seq(int(&r))),
                ("empty", Vec::new()),
                ("raw R||S", rs.clone()),
            ];
            cases.push((
                "length past the input",
                [vec![0x30, 0x7f], good[2..].to_vec()].concat(),
            ));
            for (what, input) in cases {
                assert_eq!(
                    der_to_fixed(&alg, &input),
                    Err(Error::InvalidSignature),
                    "{what}"
                );
            }
            // No ECDSA algorithm but these three has a platform-key path.
            assert_eq!(
                der_to_fixed(&A::ES256K, &good),
                Err(Error::KeyAlgorithmMismatch)
            );
            assert_eq!(
                der_to_fixed(&A::RS256, &good),
                Err(Error::KeyAlgorithmMismatch)
            );
        }

        mod wycheproof {
            //! Wycheproof's ASN.1 `ecdsa_*_test` suites (ADR 0008 layer 1)
            //! through [`der_to_fixed`] and then the family's `verify`: a
            //! test is accepted only if the converter accepts its DER and
            //! the converted signature verifies. Every signature that is
            //! not a strict DER `Ecdsa-Sig-Value` (BER lengths,
            //! non-minimal INTEGERs, trailing octets, wrong tags, r or s
            //! zero or at least n) is rejected by the converter itself.

            use super::super::*;
            use super::magnitudes;
            use crate::test_support::wycheproof::{self, Deviation, Expected, Outcome, Summary};

            const P256: &[Deviation] = &[];
            const P384: &[Deviation] = &[];
            const P521: &[Deviation] = &[];

            /// The Wycheproof flags of a signature that is not a strict
            /// DER `Ecdsa-Sig-Value` or whose r or s is out of range: the
            /// converter itself must refuse every such test (X.690 §10,
            /// SEC 1 v2 §4.1.4 step 1). `ModifiedInteger` is not here: it
            /// includes r replaced by n − r, a well-formed in-range value
            /// that only `verify` can refuse (its negations are refused by
            /// the converter as negative INTEGERs).
            const NOT_STRICT_DER: &[&str] = &[
                "BerEncodedSignature",
                "InvalidEncoding",
                "InvalidTypesInSignature",
                "MissingZero",
                "IntegerOverflow",
                "RangeCheck",
            ];

            /// Runs `suite`, returning the summary, the number of `invalid`
            /// tests the converter itself refused, and the number of valid
            /// high-S signatures converted to low S and accepted.
            fn run(
                suite: &str,
                alg: SigningAlg,
                deviations: &[Deviation],
            ) -> (Summary, usize, usize) {
                let suite = wycheproof::load(suite);
                let field = signature_len(&alg) / 2;
                let (mut by_converter, mut high_s) = (0, 0);
                let summary = wycheproof::assert_conforms(&suite, deviations, |group, test| {
                    let (msg, sig) = test.signature();
                    let key = Jwk::from_json(group.verification_jwk().as_bytes()).unwrap();
                    let fixed = der_to_fixed(&alg, sig);
                    match &fixed {
                        Ok(fixed) => {
                            assert_eq!(fixed.len(), 2 * field, "tcId {}", test.tc_id);
                            let (r, s) = magnitudes(sig);
                            let raw = [super::padded(&r, field), super::padded(&s, field)].concat();
                            if test.result == Expected::Valid && raw != *fixed {
                                high_s += 1;
                            }
                        }
                        Err(e) => {
                            assert_eq!(*e, Error::InvalidSignature, "tcId {}", test.tc_id);
                            by_converter += usize::from(test.result == Expected::Invalid);
                        }
                    }
                    if NOT_STRICT_DER.iter().any(|flag| test.has_flag(flag)) {
                        assert!(
                            fixed.is_err(),
                            "tcId {}: converted {:?}",
                            test.tc_id,
                            test.flags
                        );
                    }
                    let result = fixed.and_then(|fixed| verify(&alg, &key, msg, &fixed));
                    Outcome::of(&result)
                });
                (summary, by_converter, high_s)
            }

            #[test]
            fn p256() {
                let (s, by_converter, high_s) = run("ecdsa_secp256r1_sha256", A::ES256, P256);
                assert_eq!((s.tests, s.accepted, s.deviations), (484, 174, 0));
                assert!(by_converter > 0 && high_s > 0, "{by_converter} {high_s}");
            }

            #[test]
            fn p384() {
                let (s, by_converter, high_s) = run("ecdsa_secp384r1_sha384", A::ES384, P384);
                assert_eq!((s.tests, s.accepted, s.deviations), (504, 194, 0));
                assert!(by_converter > 0 && high_s > 0, "{by_converter} {high_s}");
            }

            #[test]
            fn p521() {
                let (s, by_converter, high_s) = run("ecdsa_secp521r1_sha512", A::ES512, P521);
                assert_eq!((s.tests, s.accepted, s.deviations), (542, 232, 0));
                assert!(by_converter > 0 && high_s > 0, "{by_converter} {high_s}");
            }
        }
    }
}
