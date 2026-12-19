//! The reusable key objects (ADR 0075 §1, ADR 0076, ADR 0080 §1): [`Key`], built once from a
//! JWK, and [`KeySet`], built once from a JWK Set, for the `…_with_key` and `…_with_key_set`
//! operations of [`jws`](crate::jws), [`jwe`](crate::jwe) and [`jwt`](crate::jwt).
//!
//! Each object holds the surface's release primitive,
//! [`KeyHandle`](polyjose_surface::key_object::KeyHandle), and every member is one surface call
//! on the key it hands out (ADR 0030 §1).
//!
//! - **Release (ADR 0076 §3, ADR 0080 §1).** `release()` drops the object's reference to the key.
//!   It is idempotent, and every later member call and every operation given the object fails with
//!   `InvalidKey` ("key was released"). An operation already running holds its own `Arc` and
//!   finishes; the key is wiped when the last reference drops (ADR 0076 §2). The Rust object
//!   itself is freed by the host: Swift on `deinit`, where Swift names `release()` `close()`
//!   (`uniffi.toml`, ADR 0080 §4); Kotlin by the cleaner of the generated class, which the
//!   hand-written `Key` and `KeySet` wrap and never destroy by hand (ADR 0080 §2).
//! - **Secrets (ADR 0030 §7, ADR 0076 §1, §5, §7).** The JWK text is moved into a [`Zeroizing`]
//!   owner in the constructor's first statement, as every JWK argument is: UniFFI 0.32.2 lifts a
//!   bare `String` argument without a copy, so that owner is the only Rust-heap copy of the text
//!   (ADR 0058). The parsed key is never copied: operations borrow it from an `Arc`. No member
//!   returns private key material. Measured with the ADR 0058 method (macOS, with the JVM's
//!   `rustbuffer_alloc` lowering and Swift's `rustbuffer_from_bytes` lowering): construction,
//!   `release()` with the free, and signing, verifying or decrypting with the object leave 0
//!   unwiped Rust-heap copies of an `oct`, P-256 or ML-DSA-44 key's secret; an RSA key keeps the
//!   `rsa` crate's own residual (SECURITY.md), to which the object adds none. Result payloads
//!   and plaintexts leave the copies the module docs of [`jws`](crate::jws) and
//!   [`jwe`](crate::jwe) state, the same as the JWK-text operations.
//! - **Printing (ADR 0076 §6).** The objects export no `Debug`, so the generated Kotlin
//!   `toString()` and Swift `description` are the default object forms, with no key member.

use std::sync::Arc;

use polyjose_surface::key_object::{self as surface, KeyHandle};
use zeroize::Zeroizing;

use crate::PolyjoseError;

/// A key parsed once from a JWK, for the `…_with_key` operations (ADR 0075 §1).
///
/// Build it with `fromJwk`, pass it to the `…WithKey` operations instead of JWK text, and call
/// `close()` when it is no longer needed: that wipes the key as soon as no operation is using it
/// (ADR 0076 §3). After `close()`, every member and every operation given the key fails with
/// `InvalidKey`. The key is bound to what its JWK allows, and to `alg` when one is given
/// (ADR 0075 §3; RFC 8725 §3.1); verify and decrypt still take their allow-lists, and `none` is
/// always refused.
#[derive(uniffi::Object)]
pub struct Key(KeyHandle<surface::Key>);

impl Key {
    /// The key for one operation: its own `Arc`, or `InvalidKey` after `release()` (ADR 0076 §3).
    pub(crate) fn get(&self) -> Result<Arc<surface::Key>, PolyjoseError> {
        Ok(self.0.get()?)
    }

    /// The body of both constructors: imports the JWK text, which the constructor moved into its
    /// `Zeroizing` owner first (ADR 0058), bound to `alg` when given (ADR 0075 §1, §3).
    fn import(jwk: &Zeroizing<String>, alg: Option<&str>) -> Result<Arc<Self>, PolyjoseError> {
        Ok(Arc::new(Self(KeyHandle::new(surface::key_from_jwk(
            jwk, alg,
        )?))))
    }
}

#[uniffi::export]
impl Key {
    /// Parses the JWK JSON text `jwk` once, optionally binding it to the algorithm `alg`
    /// (ADR 0075 §1, §3; RFC 7517 §4, §4.4; RFC 8725 §3.1).
    ///
    /// The import is the one every JWK operation runs, with the same checks and codes, so a key
    /// those operations refuse is refused here. With `alg`, a JWK without `alg` is bound to it and
    /// a JWK with `alg` must have that value.
    ///
    /// # Errors
    ///
    /// The JWK import errors (`InvalidJson`, `InvalidBase64`, `InvalidKey`,
    /// `UnsupportedAlgorithm`, `KeyAlgorithmMismatch`); then `UnsupportedAlgorithm` for an `alg`
    /// polyjose does not implement, and `KeyAlgorithmMismatch` for one the key cannot serve or
    /// that differs from the JWK's own `alg`.
    #[uniffi::constructor(default(alg = None))]
    pub fn from_jwk(jwk: String, alg: Option<String>) -> Result<Arc<Self>, PolyjoseError> {
        let jwk = Zeroizing::new(jwk);
        Self::import(&jwk, alg.as_deref())
    }

    /// `from_jwk` as the primary constructor of the internal-use Kotlin `KeyHandle`, which the
    /// hand-written Kotlin `Key.fromJwk` calls (ADR 0080 §2). Swift has `fromJwk` only, and
    /// Kotlin this one only (`uniffi.toml` `exclude`): UniFFI 0.32.2 writes an alternate
    /// constructor of a renamed object with the object's Rust name as its return type, which does
    /// not compile, and a primary constructor names no return type.
    ///
    /// # Errors
    ///
    /// Those of `from_jwk`.
    #[uniffi::constructor(default(alg = None))]
    pub fn new(jwk: String, alg: Option<String>) -> Result<Arc<Self>, PolyjoseError> {
        let jwk = Zeroizing::new(jwk);
        Self::import(&jwk, alg.as_deref())
    }

    /// The algorithm the key is bound to: the JWK's `alg` (RFC 7517 §4.4) or the one given to
    /// `fromJwk`; none for a key bound to its family only (ADR 0075 §3).
    ///
    /// # Errors
    ///
    /// `InvalidKey` after `release()` (ADR 0076 §3).
    pub fn alg(&self) -> Result<Option<String>, PolyjoseError> {
        Ok(self.get()?.alg().map(str::to_owned))
    }

    /// The key type (`kty`, RFC 7517 §4.1): `oct`, `RSA`, `EC`, `OKP` or `AKP`.
    ///
    /// # Errors
    ///
    /// `InvalidKey` after `release()` (ADR 0076 §3).
    pub fn kty(&self) -> Result<String, PolyjoseError> {
        Ok(self.get()?.kty().to_owned())
    }

    /// The curve of an `EC` or `OKP` key (`crv`, RFC 7518 §6.2.1.1, RFC 8037 §2); none for other
    /// key types.
    ///
    /// # Errors
    ///
    /// `InvalidKey` after `release()` (ADR 0076 §3).
    pub fn crv(&self) -> Result<Option<String>, PolyjoseError> {
        Ok(self.get()?.crv().map(str::to_owned))
    }

    /// The key ID (`kid`, RFC 7517 §4.5).
    ///
    /// # Errors
    ///
    /// `InvalidKey` after `release()` (ADR 0076 §3).
    pub fn kid(&self) -> Result<Option<String>, PolyjoseError> {
        Ok(self.get()?.kid().map(str::to_owned))
    }

    /// Whether the key holds secret material: a private RSA, EC, OKP or AKP key, or any `oct`
    /// key (RFC 7518 §6.4).
    ///
    /// # Errors
    ///
    /// `InvalidKey` after `release()` (ADR 0076 §3).
    pub fn is_private(&self) -> Result<bool, PolyjoseError> {
        Ok(self.get()?.is_private())
    }

    /// The public JWK as JSON text, as `jwkToPublic` writes it (RFC 7517 §4; ADR 0076 §5).
    ///
    /// # Errors
    ///
    /// `InvalidKey` after `release()` (ADR 0076 §3); `UnsupportedAlgorithm` for an `oct` key,
    /// which has no public part (RFC 7518 §6.4).
    pub fn public_jwk(&self) -> Result<String, PolyjoseError> {
        Ok(self.get()?.public_jwk()?)
    }

    /// The JWK Thumbprint under `hash`, base64url encoded, as `jwkThumbprint` computes it
    /// (RFC 7638 §3; RFC 9278 §5: none is SHA-256).
    ///
    /// For an `oct` key the hash input is the secret `k`: never publish the thumbprint of a
    /// password or another low-entropy `oct` key (RFC 7638 §7).
    ///
    /// # Errors
    ///
    /// `InvalidKey` after `release()` (ADR 0076 §3); `UnsupportedAlgorithm` for a hash name the
    /// core does not accept.
    #[uniffi::method(default(hash = None))]
    pub fn thumbprint(&self, hash: Option<String>) -> Result<String, PolyjoseError> {
        Ok(self.get()?.thumbprint(hash.as_deref())?)
    }

    /// Drops this object's reference to the key, which is wiped as soon as no operation uses it
    /// (ADR 0076 §2, §3). Idempotent. Afterwards every member and every operation given this key
    /// fails with `InvalidKey`.
    pub fn release(&self) {
        self.0.release();
    }
}

/// A JWK Set parsed once, for `jwtVerifyWithKeySet` and `jwtDecryptNestedWithKeySet`
/// (ADR 0075 §1; RFC 7517 §5).
///
/// Key selection is that of the JWK Set operations (ADR 0029). Call `close()` when it is no
/// longer needed (ADR 0076 §3); afterwards every operation given the set fails with `InvalidKey`.
#[derive(uniffi::Object)]
pub struct KeySet(KeyHandle<surface::KeySet>);

impl KeySet {
    /// The set for one operation: its own `Arc`, or `InvalidKey` after `release()` (ADR 0076 §3).
    pub(crate) fn get(&self) -> Result<Arc<surface::KeySet>, PolyjoseError> {
        Ok(self.0.get()?)
    }

    /// The body of both constructors: imports the JWK Set text from its `Zeroizing` owner
    /// (RFC 7517 §5, ADR 0058).
    fn import(jwks: &Zeroizing<String>) -> Result<Arc<Self>, PolyjoseError> {
        Ok(Arc::new(Self(KeyHandle::new(surface::key_set_from_jwks(
            jwks,
        )?))))
    }
}

#[uniffi::export]
impl KeySet {
    /// Parses the JWK Set JSON text `jwks` once, as `jwtVerifyWithJwks` imports it: members the
    /// core cannot use are skipped (RFC 7517 §5, ADR 0029 §3).
    ///
    /// # Errors
    ///
    /// `InvalidJson`, and `InvalidKey` for a missing or non-array `keys` member.
    #[uniffi::constructor]
    pub fn from_jwks(jwks: String) -> Result<Arc<Self>, PolyjoseError> {
        let jwks = Zeroizing::new(jwks);
        Self::import(&jwks)
    }

    /// `from_jwks` as the primary constructor of the internal-use Kotlin `KeySetHandle`, which the
    /// hand-written Kotlin `KeySet.fromJwks` calls; Swift has `fromJwks` only (see `Key::new`,
    /// ADR 0080 §2).
    ///
    /// # Errors
    ///
    /// Those of `from_jwks`.
    #[uniffi::constructor]
    pub fn new(jwks: String) -> Result<Arc<Self>, PolyjoseError> {
        let jwks = Zeroizing::new(jwks);
        Self::import(&jwks)
    }

    /// Drops this object's reference to the set, whose keys are wiped as soon as no operation
    /// uses them (ADR 0076 §2, §3). Idempotent. Afterwards every operation given this set fails
    /// with `InvalidKey`.
    pub fn release(&self) {
        self.0.release();
    }
}
