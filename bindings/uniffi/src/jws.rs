//! The JWS exports (ADR 0030 §4, "JWS"): `jws_sign_compact`, `jws_sign_flattened`,
//! `jws_sign_general`, `jws_verify_compact` and `jws_verify_json` (RFC 7515, RFC 7797, RFC 8037),
//! and the key-object operations `jws_sign_compact_with_key`, `jws_verify_compact_with_key` and
//! `jws_verify_json_with_key` (ADR 0075 §2), which take a [`Key`] instead of JWK text.
//!
//! Each export is a type conversion and one call into `polyjose_surface::jws` (ADR 0030 §1,
//! "the adapter test"). Verification takes the caller's allow-list and key only: no header
//! member selects an algorithm or a key (RFC 8725 §3.1, ADR 0007, ADR 0026 §2).
//!
//! **Secrets (ADR 0030 §7).** Payloads are treated as secret, and keys may be private.
//! - **Inputs.** The key `String` is moved into a [`Zeroizing`] owner, and records holding a key
//!   or a detached payload ([`JwsSigner`], [`JwsVerifyOptions`]) are converted into the
//!   surface's records, whose secret fields are `SecretString`/`SecretBytes`, in the first
//!   statements. A payload `Vec<u8>` is moved into a [`Zeroizing`] owner the same way. UniFFI
//!   0.32.2 lifted each `Vec<u8>` argument, and each `String` inside a record argument, by
//!   copying it out of a `RustBuffer` that it then freed unwiped: 1 copy each (ADR 0030 §7.1,
//!   §7.3; restated in ADR 0058).
//! - **Outputs.** [`JwsVerified::payload`] is copied once from the surface's `SecretBytes`, which
//!   is wiped when the surface record drops (ADR 0030 §7.2, ADR 0049 §4). UniFFI 0.32.2 then
//!   writes the record into a buffer that grows as it is written and drops the record, and the
//!   host frees the final `RustBuffer`, all unwiped. So the payload leaves **at least 2** full
//!   Rust-heap copies (the adapter's vector and the host-freed buffer), plus a full or partial
//!   copy for each move of the growing buffer, depending on the size and the platform allocator
//!   (2 to 3 full copies measured on macOS). These are the measured residual of ADR 0058, which
//!   supersedes ADR 0030 §7.3 for outputs; the adapter cannot reach them without `unsafe`.
//!   Callers should wipe the `ByteArray`/`Data` they receive (ADR 0030 §7.4). The signed
//!   serializations are the surface's plain `String`s (they are the transmitted token).

use std::sync::Arc;

use polyjose_surface::records as surface;
use zeroize::Zeroizing;

use crate::PolyjoseError;
use crate::key_object::Key;
use crate::platform_key::{HostKey, PlatformKey};
use crate::records::{JwsSignOptions, JwsSigner, JwsVerified, JwsVerifyOptions};

/// Signs `payload` with `key` into a JWS Compact Serialization (ADR 0030 §4; RFC 7515 §5.1,
/// §7.1).
///
/// The JWS Protected Header is `options.protected_header` (serialized by the core) or
/// `options.protected_b64u` (signed over exactly as given, RFC 7515 Appendix A.1);
/// `options.detached` leaves the payload part empty (RFC 7515 Appendix F).
///
/// # Errors
///
/// `InvalidHeader` for both or neither header form (ADR 0030 §4) or a missing `alg` (RFC 7515
/// §4.1.1); `UnsupportedAlgorithm` for unknown algorithms; `AlgorithmNotAllowed` for `none`
/// (RFC 8725 §3.2); `KeyAlgorithmMismatch` (`RS*` and `PS*` need an RSA private key, ADR 0067 §2)
/// and the core's key errors.
#[uniffi::export]
pub fn jws_sign_compact(
    payload: Vec<u8>,
    key: String,
    options: JwsSignOptions,
) -> Result<String, PolyjoseError> {
    let payload = Zeroizing::new(payload);
    let key = Zeroizing::new(key);
    let options = surface::JwsSignOptions::from(options);
    Ok(polyjose_surface::jws::jws_sign_compact(
        &payload, &key, &options,
    )?)
}

/// Signs `payload` with the host's platform key into a JWS Compact Serialization (ADR 0071 §5;
/// RFC 7515 §5.1, §7.1): `jws_sign_compact` with the private-key step done by `key`.
///
/// `options` are those of `jws_sign_compact`. The `alg` must be ES256, ES384, ES512, RS256,
/// RS384, RS512, PS256, PS384 or PS512, bound to `key` by its `algorithms()` and public JWK
/// (RFC 8725 §3.1). polyjose calls `key.sign` once and verifies the signature against the public
/// JWK before it returns the token (ADR 0071 §3).
///
/// # Errors
///
/// `InvalidHeader` for both or neither header form (ADR 0030 §4); `UnsupportedAlgorithm` for an
/// `alg` a platform key may not serve; `InvalidKey` for a public JWK that does not import or holds
/// a private member; `KeyAlgorithmMismatch` for an `alg` the key is not bound to; `KeyNotFound`
/// and `UserAuthenticationRequired` from the key; `PlatformKeyFailed` for any other failure of the
/// key, any other exception it throws and a signature that does not verify (ADR 0071 §3, §6).
#[uniffi::export]
pub fn jws_sign_compact_with_platform_key(
    payload: Vec<u8>,
    key: Arc<dyn PlatformKey>,
    options: JwsSignOptions,
) -> Result<String, PolyjoseError> {
    let payload = Zeroizing::new(payload);
    let key = HostKey(key);
    let options = surface::JwsSignOptions::from(options);
    Ok(polyjose_surface::jws::jws_sign_compact_with_platform_key(
        &payload, &key, &options,
    )?)
}

/// Signs `payload` with `signer` into a flattened JWS JSON Serialization (ADR 0030 §4; RFC 7515
/// §7.2.2). `detached` leaves the `payload` member out (RFC 7515 Appendix F).
///
/// # Errors
///
/// `InvalidHeader` for both header forms, a missing `alg` or a member in both headers (RFC 7515
/// §4, §5.2 step 4); the errors of [`jws_sign_compact`] otherwise.
#[uniffi::export]
pub fn jws_sign_flattened(
    payload: Vec<u8>,
    signer: JwsSigner,
    detached: bool,
) -> Result<String, PolyjoseError> {
    let payload = Zeroizing::new(payload);
    let signer = surface::JwsSigner::from(signer);
    Ok(polyjose_surface::jws::jws_sign_flattened(
        &payload, &signer, detached,
    )?)
}

/// Signs `payload` with every signer into a general JWS JSON Serialization, signatures in list
/// order (ADR 0030 §4; RFC 7515 §7.2.1). `detached` leaves the `payload` member out (RFC 7515
/// Appendix F).
///
/// # Errors
///
/// `InvalidFormat` for an empty `signers` (RFC 7515 §7.2.1); the errors of
/// [`jws_sign_flattened`] for each signer.
#[uniffi::export]
pub fn jws_sign_general(
    payload: Vec<u8>,
    signers: Vec<JwsSigner>,
    detached: bool,
) -> Result<String, PolyjoseError> {
    let payload = Zeroizing::new(payload);
    let signers: Vec<surface::JwsSigner> = signers.into_iter().map(Into::into).collect();
    Ok(polyjose_surface::jws::jws_sign_general(
        &payload, &signers, detached,
    )?)
}

/// Verifies the JWS Compact Serialization `token` with `key` (ADR 0030 §4; RFC 7515 §5.2,
/// §7.1).
///
/// Only an `alg` in `options.allowed_algs` is accepted, and `none` never is (RFC 8725 §3.1,
/// ADR 0007). `options.detached_payload` is RFC 7515 Appendix F; unset limits are the core's
/// defaults (ADR 0026 §7).
///
/// # Errors
///
/// `AlgorithmNotAllowed`, `InvalidFormat`, `InvalidHeader`, `UnknownCritical`,
/// `KeyAlgorithmMismatch`, `InvalidSignature` and the other verification errors of the core, in
/// the core's order.
#[uniffi::export]
pub fn jws_verify_compact(
    token: String,
    key: String,
    options: JwsVerifyOptions,
) -> Result<JwsVerified, PolyjoseError> {
    let key = Zeroizing::new(key);
    let options = surface::JwsVerifyOptions::from(options);
    Ok(polyjose_surface::jws::jws_verify_compact(&token, &key, &options)?.into())
}

/// Verifies the flattened or general JWS JSON Serialization `jws` with `key`; the result names
/// the first signature that `key` verifies (ADR 0030 §4; RFC 7515 §5.2, §7.2; ADR 0026 §3).
///
/// **`unprotected_header` is not integrity-protected** (ADR 0049 §2; RFC 7515 §7.2.1): never
/// trust `typ`, `cty`, `kid` or `crit` from it; read them from `protected_header`.
///
/// # Errors
///
/// Those of [`jws_verify_compact`]; `InvalidFormat` also for more signatures than
/// `options.max_signatures` allows (ADR 0026 §7). When no signature verifies, the code of the
/// one that got furthest (ADR 0026 §3).
#[uniffi::export]
pub fn jws_verify_json(
    jws: String,
    key: String,
    options: JwsVerifyOptions,
) -> Result<JwsVerified, PolyjoseError> {
    let key = Zeroizing::new(key);
    let options = surface::JwsVerifyOptions::from(options);
    Ok(polyjose_surface::jws::jws_verify_json(&jws, &key, &options)?.into())
}

/// Signs `payload` with the reusable `key` into a JWS Compact Serialization (ADR 0075 §2;
/// RFC 7515 §5.1, §7.1): [`jws_sign_compact`] with a key parsed once by `Key.fromJwk`.
///
/// # Errors
///
/// `InvalidKey` for a released key (ADR 0076 §3); those of [`jws_sign_compact`] otherwise, among
/// them `KeyAlgorithmMismatch` for an `alg` the key does not serve or is not bound to (RFC 8725
/// §3.1, ADR 0075 §3).
#[uniffi::export]
pub fn jws_sign_compact_with_key(
    payload: Vec<u8>,
    key: Arc<Key>,
    options: JwsSignOptions,
) -> Result<String, PolyjoseError> {
    let payload = Zeroizing::new(payload);
    let key = key.get()?;
    let options = surface::JwsSignOptions::from(options);
    Ok(polyjose_surface::jws::jws_sign_compact_with_key(
        &payload, &key, &options,
    )?)
}

/// Verifies the JWS Compact Serialization `token` with the reusable `key` (ADR 0075 §2;
/// RFC 7515 §5.2, §7.1): [`jws_verify_compact`] with a key parsed once by `Key.fromJwk`.
///
/// Only an `alg` in `options.allowed_algs` is accepted, and `none` never is: the key adds no
/// algorithm to the allow-list (RFC 8725 §3.1, ADR 0007, ADR 0075 §3).
///
/// # Errors
///
/// `InvalidKey` for a released key (ADR 0076 §3); those of [`jws_verify_compact`] otherwise.
#[uniffi::export]
pub fn jws_verify_compact_with_key(
    token: String,
    key: Arc<Key>,
    options: JwsVerifyOptions,
) -> Result<JwsVerified, PolyjoseError> {
    let key = key.get()?;
    let options = surface::JwsVerifyOptions::from(options);
    Ok(polyjose_surface::jws::jws_verify_compact_with_key(&token, &key, &options)?.into())
}

/// Verifies the flattened or general JWS JSON Serialization `jws` with the reusable `key`
/// (ADR 0075 §2; RFC 7515 §5.2, §7.2): [`jws_verify_json`] with a key parsed once by
/// `Key.fromJwk`.
///
/// **`unprotected_header` is not integrity-protected** (ADR 0049 §2; RFC 7515 §7.2.1).
///
/// # Errors
///
/// `InvalidKey` for a released key (ADR 0076 §3); those of [`jws_verify_json`] otherwise.
#[uniffi::export]
pub fn jws_verify_json_with_key(
    jws: String,
    key: Arc<Key>,
    options: JwsVerifyOptions,
) -> Result<JwsVerified, PolyjoseError> {
    let key = key.get()?;
    let options = surface::JwsVerifyOptions::from(options);
    Ok(polyjose_surface::jws::jws_verify_json_with_key(&jws, &key, &options)?.into())
}
