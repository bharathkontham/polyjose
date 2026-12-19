//! Reusable key objects (ADR 0075 §1, §3; ADR 0076): a [`Key`] built once from a JWK and a
//! [`KeySet`] built once from a JWK Set, for the `…_with_key` and `…_with_key_set` operations of
//! [`jws`](crate::jws), [`jwe`](crate::jwe) and [`jwt`](crate::jwt), plus the [`KeyHandle`] the
//! adapters release them through.
//!
//! # What a key object is
//!
//! - **The core's parsed key, once.** [`key_from_jwk`] runs the import of every JWK operation
//!   (RFC 7517 §4, RFC 7518 §6, RFC 8037 §2, RFC 9964 §3; every check of the core's import), so a
//!   key that the JWK-text path refuses at its first operation is refused here, with the same
//!   code. Each operation then borrows the parsed key and calls the same core function as its
//!   JWK-text twin (ADR 0075 §2).
//! - **Immutable, `Send + Sync`, never cloned.** Neither [`Key`] nor [`KeySet`] implements
//!   `Clone` (proved at compile time below). Adapters share one by `Arc` (ADR 0076 §1, §8), so no
//!   operation copies the secret or runs the core's stack wipe of a stored signing key.
//! - **Wiped on the last drop.** The core key wipes its secrets when it drops (`ZeroizeOnDrop`),
//!   so the secret goes when the last `Arc` does (ADR 0076 §2).
//! - **No secret out.** The members return public metadata, the public JWK and the thumbprint,
//!   never a private member (ADR 0076 §5), and `Debug` prints public metadata only (ADR 0076 §6).
//!
//! # Algorithm binding (ADR 0075 §3, RFC 8725 §3.1)
//!
//! A key is bound to what its JWK allows (`kty`, `crv`, `alg`, `use`, `key_ops`), exactly as on
//! the JWK-text path. An `alg` given to [`key_from_jwk`] also binds it to that one algorithm, so
//! every operation with another algorithm fails with `KeyAlgorithmMismatch` in the core's key
//! binding. Verify and decrypt still need their allow-lists: a key never adds an algorithm to
//! one, and `none` is always refused (ADR 0007).
//!
//! # Release (ADR 0076 §3)
//!
//! [`KeyHandle`] holds an `Arc` that [`KeyHandle::release`] drops; afterwards
//! [`KeyHandle::get`] fails with `InvalidKey` ("key was released"). An operation that already
//! took its own `Arc` from the handle completes, and the key is wiped when it finishes.
//!
//! ```
//! use polyjose_surface::jws::jws_sign_compact_with_key;
//! use polyjose_surface::key_object::{KeyHandle, key_from_jwk};
//! use polyjose_surface::records::JwsSignOptions;
//!
//! let jwk = r#"{"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}"#;
//! let handle = KeyHandle::new(key_from_jwk(jwk, Some("HS256"))?);
//! let options = JwsSignOptions {
//!     protected_header: Some(r#"{"alg":"HS256"}"#.to_owned()),
//!     ..JwsSignOptions::default()
//! };
//! // The operation holds its own `Arc` clone for as long as it runs.
//! let key = handle.get()?;
//! let token = jws_sign_compact_with_key(b"payload", &key, &options)?;
//! assert_eq!(token.split('.').count(), 3);
//!
//! handle.release();
//! handle.release(); // idempotent
//! let err = handle.get().unwrap_err();
//! assert_eq!((err.code(), err.message()), ("InvalidKey", "invalid key: key was released"));
//! # Ok::<(), polyjose_surface::SurfaceError>(())
//! ```

use core::fmt;
use std::borrow::Cow;
use std::sync::{Arc, PoisonError, RwLock};

use polyjose::Error;
use polyjose::json::{self, Value};
use polyjose::jwk::{Jwk, JwkSet, KeyAlg, KeyMaterial};
use zeroize::ZeroizeOnDrop;

use crate::error::SurfaceResult;
use crate::jwk::{public_of, thumbprint_hash};

/// The `InvalidKey` detail of a key used after its release (ADR 0076 §3).
const RELEASED: &str = "key was released";

/// The detail of a JWK that is valid JSON but not an object, the core's own (RFC 7517 §4).
const NOT_AN_OBJECT: &str = "a JWK must be a JSON object";

/// A key parsed once from a JWK, for the `…_with_key` operations (ADR 0075 §1).
///
/// Built by [`key_from_jwk`]. It holds the core [`Jwk`], which every operation but encryption
/// borrows, and, for an RSA, EC or OKP private key, its public part, made once here: encryption
/// needs only the public key (RFC 7518 §4.3, §4.6) and the core's recipient takes its own copy of
/// the key it encrypts to, so a reused key never copies its secret to encrypt.
///
/// Not `Clone`: share it by `Arc` (ADR 0076 §1).
pub struct Key {
    jwk: Jwk,
    /// The public part of a private RSA, EC or OKP key (RFC 7517 §4, RFC 7518 §6.2.1, §6.3.1,
    /// RFC 8037 §2), made once at construction, for encryption only. `None` for a public key,
    /// which is its own public part, for an `oct` key, which has none (RFC 7518 §6.4), and for an
    /// `AKP` key, which serves no JWE algorithm (RFC 9964 §3).
    public: Option<Jwk>,
}

impl Key {
    /// The algorithm the key is bound to (ADR 0075 §3): the JWK's `alg` (RFC 7517 §4.4), or the
    /// `alg` given to [`key_from_jwk`]; `None` for a key bound to its family only.
    pub fn alg(&self) -> Option<&str> {
        self.jwk.alg().map(KeyAlg::as_str)
    }

    /// The key type, as registered (`kty`, RFC 7517 §4.1, RFC 7518 §6.1, RFC 8037 §2,
    /// RFC 9964 §3): `oct`, `RSA`, `EC`, `OKP` or `AKP`.
    pub fn kty(&self) -> &'static str {
        self.jwk.key_type().as_str()
    }

    /// The curve of an `EC` or `OKP` key (`crv`, RFC 7518 §6.2.1.1, RFC 8037 §2); `None` for
    /// other key types.
    pub fn crv(&self) -> Option<&'static str> {
        match self.jwk.material() {
            KeyMaterial::Ec(key) => Some(key.crv().as_str()),
            KeyMaterial::Okp(key) => Some(key.crv().as_str()),
            _ => None,
        }
    }

    /// The key ID (`kid`, RFC 7517 §4.5).
    pub fn kid(&self) -> Option<&str> {
        self.jwk.kid()
    }

    /// Whether the key holds secret material: a private RSA, EC, OKP or AKP key, or any `oct`
    /// key, which is secret by nature (RFC 7518 §6.4).
    pub fn is_private(&self) -> bool {
        !self.jwk.is_public()
    }

    /// The public JWK, as [`jwk_to_public`](crate::jwk::jwk_to_public) writes it from the same
    /// JWK (RFC 7517 §4, RFC 7518 §6.2.2, §6.3.2, RFC 8037 §2): no private member, `kid`, `use`,
    /// `key_ops`, `alg` (the bound one included) and the `x5*` members kept, unknown members
    /// dropped.
    ///
    /// # Errors
    ///
    /// `UnsupportedAlgorithm` for an `oct` key, which has no public part (RFC 7518 §6.4), as
    /// [`jwk_to_public`](crate::jwk::jwk_to_public) answers.
    pub fn public_jwk(&self) -> SurfaceResult<String> {
        match &self.public {
            Some(public) => Ok(public.to_json().as_str().to_owned()),
            None => public_of(&self.jwk),
        }
    }

    /// The JWK Thumbprint under `hash`, base64url encoded (RFC 7638 §3; RFC 9278 §5: `None` is
    /// SHA-256), as [`jwk_thumbprint`](crate::jwk::jwk_thumbprint) computes it from the same JWK.
    /// A private key has the thumbprint of its public key (RFC 7638 §3.2.1).
    ///
    /// # Security
    ///
    /// For an `oct` key the hash input is the secret `k`: never publish the thumbprint of a
    /// password or any other low-entropy `oct` key (RFC 7638 §7, ADR 0057 §4).
    ///
    /// # Errors
    ///
    /// `UnsupportedAlgorithm` for a `hash` name the core does not accept (ADR 0054 §8.2).
    pub fn thumbprint(&self, hash: Option<&str>) -> SurfaceResult<String> {
        Ok(self.jwk.thumbprint(thumbprint_hash(hash)?))
    }

    /// The parsed key, borrowed by the operations (ADR 0075 §2).
    pub(crate) fn jwk(&self) -> &Jwk {
        &self.jwk
    }

    /// The key a JWE recipient encrypts to (RFC 7518 §4), which the core's recipient copies:
    ///
    /// - the public part of a private RSA, EC or OKP key, made at construction, so only public
    ///   data is copied;
    /// - for a private `AKP` key, which serves no JWE algorithm (RFC 9964 §3) and so keeps no
    ///   public copy, its public part made now: the core then refuses it as it refuses the key
    ///   on the JWK-text path, and the secret is never copied;
    /// - the key itself when it is public or `oct` (the `oct` key is copied by the core's
    ///   recipient, as on the JWK-text path).
    pub(crate) fn encryption_jwk(&self) -> Cow<'_, Jwk> {
        match (&self.public, self.jwk.material()) {
            (Some(public), _) => Cow::Borrowed(public),
            (None, KeyMaterial::Akp(_)) if !self.jwk.is_public() => self
                .jwk
                .to_public()
                .map_or(Cow::Borrowed(&self.jwk), Cow::Owned),
            (None, _) => Cow::Borrowed(&self.jwk),
        }
    }
}

/// Public metadata only (ADR 0076 §6): `kty`, `crv`, the bound `alg`, `kid` and whether the key
/// is private. Never a key member.
impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("kty", &self.kty())
            .field("crv", &self.crv())
            .field("alg", &self.alg())
            .field("kid", &self.kid())
            .field("is_private", &self.is_private())
            .finish()
    }
}

/// Both fields are core keys, which wipe their secrets on drop (ADR 0076 §2).
impl ZeroizeOnDrop for Key {}

/// A JWK Set parsed once, for [`jwt_verify_with_key_set`](crate::jwt::jwt_verify_with_key_set)
/// and [`jwt_decrypt_nested_with_key_set`](crate::jwt::jwt_decrypt_nested_with_key_set)
/// (ADR 0075 §1; RFC 7517 §5).
///
/// Built by [`key_set_from_jwks`]. Selection is the core's, unchanged (ADR 0029, ADR 0054). Not
/// `Clone`: share it by `Arc` (ADR 0076 §1).
pub struct KeySet {
    set: JwkSet,
}

impl KeySet {
    /// The parsed set, borrowed by the operations (ADR 0075 §2).
    pub(crate) fn set(&self) -> &JwkSet {
        &self.set
    }
}

/// The member counts only (ADR 0076 §6): never a key member.
impl fmt::Debug for KeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySet")
            .field("keys", &self.set.len())
            .field("skipped", &self.set.skipped())
            .finish()
    }
}

/// The core set wipes its members' secrets on drop (ADR 0076 §2).
impl ZeroizeOnDrop for KeySet {}

/// Builds a [`Key`] from the JWK JSON text `jwk`, optionally bound to the algorithm `alg`
/// (ADR 0075 §1, §3; RFC 7517 §4, §4.4; RFC 8725 §3.1).
///
/// The text is parsed by the core's I-JSON parser and imported by the core's JWK import, with
/// every check of the JWK-text operations, in the core's check order. With `alg`:
///
/// - a JWK without `alg` is imported as if it had that `alg` member, so the core checks that its
///   family serves it, and every operation is then bound to it;
/// - a JWK with `alg` must have that same value.
///
/// An `AKP` key always names its algorithm in the JWK (RFC 9964 §3); without it the import fails
/// as on the JWK-text path, whatever `alg` is given. The JWK text is borrowed, not copied
/// (ADR 0030 §7.1).
///
/// # Errors
///
/// In this order, the first being the outcome:
///
/// 1. every import error of the JWK-text operations (`InvalidJson`, `InvalidBase64`,
///    `InvalidKey`, `UnsupportedAlgorithm`, `KeyAlgorithmMismatch`), so a malformed key is
///    reported as malformed whatever `alg` says;
/// 2. `UnsupportedAlgorithm` for an `alg` that is not a JWS or JWE algorithm polyjose implements
///    (`RSA1_5`, `RSA-OAEP` and unregistered names among them), the code the JWK-text path gives
///    such a name;
/// 3. `KeyAlgorithmMismatch` for an `alg` the key's type or curve cannot serve, or that differs
///    from the JWK's own `alg` (RFC 7517 §4.4, RFC 8725 §3.1).
pub fn key_from_jwk(jwk: &str, alg: Option<&str>) -> SurfaceResult<Key> {
    let mut object = json::parse(jwk.as_bytes())?
        .into_object()
        .ok_or(Error::InvalidJson(NOT_AN_OBJECT))?;
    let given = alg.map(KeyAlg::from);
    // The JWK's own `alg` (RFC 7517 §4.4) wins; an `AKP` key's is required (RFC 9964 §3), so the
    // given one never stands in for a missing one.
    let bind = given.is_some()
        && !object.contains("alg")
        && object.get("kty").and_then(Value::as_str) != Some("AKP");
    if let (true, Some(alg)) = (bind, alg) {
        object.insert("alg", alg);
    }
    let jwk = Jwk::from_object(&object)?;
    if let Some(given) = given {
        if matches!(given, KeyAlg::Unknown(_)) {
            return Err(Error::UnsupportedAlgorithm.into());
        }
        if jwk.alg() != Some(&given) {
            return Err(Error::KeyAlgorithmMismatch.into());
        }
    }
    // Kept for encryption only (RFC 7518 §4.3, §4.6): never for a public key, which is its own,
    // nor for an `AKP` key, which serves no JWE algorithm (RFC 9964 §3). Every other operation
    // borrows `jwk` itself.
    let public = match jwk.material() {
        _ if jwk.is_public() => None,
        KeyMaterial::Akp(_) => None,
        _ => jwk.to_public(),
    };
    Ok(Key { jwk, public })
}

/// Builds a [`KeySet`] from the JWK Set JSON text `jwks` (ADR 0075 §1; RFC 7517 §5).
///
/// The set is imported exactly as [`jwt_verify_with_jwks`](crate::jwt::jwt_verify_with_jwks)
/// imports it: members the core cannot use are skipped (RFC 7517 §5, ADR 0029 §3, ADR 0041 §2),
/// and an RSA private member is imported as is (ADR 0067 §4).
///
/// # Errors
///
/// The set's import errors: `InvalidJson`, and `InvalidKey` for a missing or non-array `keys`.
pub fn key_set_from_jwks(jwks: &str) -> SurfaceResult<KeySet> {
    Ok(KeySet {
        set: JwkSet::from_json(jwks.as_bytes())?,
    })
}

/// The release primitive of a key object (ADR 0076 §3): an `Arc` that the adapter's release
/// drops, for a [`Key`] or a [`KeySet`].
///
/// - [`get`](Self::get) clones the `Arc`, so an operation holds its own reference for as long as
///   it runs; a release while it runs does not free the key under it, and the key is wiped when
///   the last reference drops (ADR 0076 §2).
/// - [`release`](Self::release) drops the handle's reference. It is idempotent, and every later
///   [`get`](Self::get) fails with `InvalidKey` ("key was released"), never a panic.
///
/// It is framework-free: an adapter holds one inside its own object (a napi or wasm-bindgen
/// class, a UniFFI object) and calls [`release`](Self::release) from the host's release idiom
/// (`dispose()`, `close()`, `deinit`), or reads the key once with [`get`](Self::get) and passes
/// `&*key` to the operations, which take `&Key` and `&KeySet` (ADR 0075 §2).
pub struct KeyHandle<T> {
    slot: RwLock<Option<Arc<T>>>,
}

impl<T> KeyHandle<T> {
    /// A handle that owns `value` until [`release`](Self::release).
    pub fn new(value: T) -> Self {
        Self {
            slot: RwLock::new(Some(Arc::new(value))),
        }
    }

    /// A new reference to the key, for one operation (ADR 0076 §3).
    ///
    /// # Errors
    ///
    /// `InvalidKey` ("key was released") after [`release`](Self::release) (ADR 0076 §3,
    /// ADR 0030 §5: a core code).
    pub fn get(&self) -> SurfaceResult<Arc<T>> {
        // Nothing panics while the lock is held, so a poisoned lock still holds a valid slot.
        let slot = self.slot.read().unwrap_or_else(PoisonError::into_inner);
        slot.clone().ok_or(Error::InvalidKey(RELEASED).into())
    }

    /// A second handle on the same key, with its own reference (ADR 0076 §1, §3): an adapter
    /// takes one synchronously when an operation starts and must outlive an `await` before it
    /// reaches the operations (the JS facade's nested decrypt with one key object and one JWK).
    /// Releasing either handle drops only its own reference, so a release of this one while the
    /// share is held does not end the operation; the key is never copied.
    ///
    /// # Errors
    ///
    /// `InvalidKey` ("key was released") after [`release`](Self::release), as [`get`](Self::get).
    pub fn share(&self) -> SurfaceResult<Self> {
        Ok(Self {
            slot: RwLock::new(Some(self.get()?)),
        })
    }

    /// Drops the handle's reference (ADR 0076 §3). Idempotent. The key is wiped now if no
    /// operation holds a reference, else when the last one finishes (ADR 0076 §2).
    pub fn release(&self) {
        let taken = self
            .slot
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        // Dropped after the lock is released, so the wipe never runs under it.
        drop(taken);
    }
}

/// The key's own `Debug` (public metadata only, ADR 0076 §6), or `released`.
impl<T: fmt::Debug> fmt::Debug for KeyHandle<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let slot = self.slot.read().unwrap_or_else(PoisonError::into_inner);
        match slot.as_deref() {
            Some(value) => f.debug_tuple("KeyHandle").field(value).finish(),
            None => f.write_str("KeyHandle(released)"),
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Compile-time guarantees (ADR 0076 §1, §2, §8)
// ------------------------------------------------------------------------------------------------

/// Compiles only for `T: Send + Sync` (ADR 0076 §8).
const fn assert_send_sync<T: Send + Sync>() {}

/// Compiles only for `T: ZeroizeOnDrop` (ADR 0076 §2).
const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

const _: () = {
    assert_send_sync::<Key>();
    assert_send_sync::<KeySet>();
    assert_send_sync::<KeyHandle<Key>>();
    assert_send_sync::<KeyHandle<KeySet>>();
    assert_zeroize_on_drop::<Key>();
    assert_zeroize_on_drop::<KeySet>();
    assert_zeroize_on_drop::<Jwk>();
    assert_zeroize_on_drop::<JwkSet>();
};

/// Proves that a type does not implement `Clone` (ADR 0076 §1: copies are `Arc` clones only).
///
/// `NotClone::<_>::check` names one of two blanket implementations. For a type that is not
/// `Clone` only the first applies; for a `Clone` type both do, the inference of `_` is ambiguous,
/// and the crate does not compile.
trait NotClone<Marker> {
    fn check() {}
}

impl<T: ?Sized> NotClone<()> for T {}

/// The marker of the implementation that only `Clone` types have.
struct IsClone;

impl<T: Clone> NotClone<IsClone> for T {}

const _: fn() = || {
    <Key as NotClone<_>>::check();
    <KeySet as NotClone<_>>::check();
    <KeyHandle<Key> as NotClone<_>>::check();
    <KeyHandle<KeySet> as NotClone<_>>::check();
};

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test code: a panic is a failed assertion

    use super::*;

    /// RFC 7515 Appendix A.1's HMAC key.
    const OCT: &str = r#"{"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}"#;

    #[test]
    fn get_hands_out_arc_clones_of_one_key() {
        let handle = KeyHandle::new(key_from_jwk(OCT, None).unwrap());
        let first = handle.get().unwrap();
        let second = handle.get().unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        // The handle's own reference plus the two taken.
        assert_eq!(Arc::strong_count(&first), 3);
    }

    #[test]
    fn release_is_idempotent_and_every_later_get_is_invalid_key() {
        let handle = KeyHandle::new(key_from_jwk(OCT, None).unwrap());
        handle.release();
        handle.release();
        for _ in 0..2 {
            let err = handle.get().unwrap_err();
            assert_eq!(err.code(), "InvalidKey");
            assert_eq!(err, Error::InvalidKey(RELEASED).into());
        }
        assert_eq!(format!("{handle:?}"), "KeyHandle(released)");
    }

    #[test]
    fn an_operation_holding_its_reference_outlives_the_release() {
        let handle = KeyHandle::new(key_from_jwk(OCT, None).unwrap());
        let in_flight = handle.get().unwrap();
        let weak = Arc::downgrade(&in_flight);
        handle.release();
        // The key is still there for the operation that holds it ...
        assert_eq!(in_flight.kty(), "oct");
        assert_eq!(weak.strong_count(), 1);
        // ... and goes (and is wiped) when that operation drops its reference.
        drop(in_flight);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn a_share_holds_the_key_through_a_release_of_the_original() {
        let handle = KeyHandle::new(key_from_jwk(OCT, None).unwrap());
        let share = handle.share().unwrap();
        assert!(Arc::ptr_eq(&handle.get().unwrap(), &share.get().unwrap()));
        let weak = Arc::downgrade(&share.get().unwrap());
        handle.release();
        assert_eq!(handle.get().unwrap_err().code(), "InvalidKey");
        // The share keeps the key, and only its own release lets it go (and be wiped).
        assert_eq!(share.get().unwrap().kty(), "oct");
        share.release();
        assert!(weak.upgrade().is_none());
        // A released handle has nothing to share.
        assert_eq!(
            handle.share().unwrap_err(),
            Error::InvalidKey(RELEASED).into()
        );
    }

    #[test]
    fn release_from_another_thread_while_one_holds_the_key() {
        let handle = Arc::new(KeyHandle::new(key_from_jwk(OCT, None).unwrap()));
        let key = handle.get().unwrap();
        let releaser = Arc::clone(&handle);
        std::thread::spawn(move || releaser.release())
            .join()
            .unwrap();
        assert_eq!(key.thumbprint(None).unwrap().len(), 43);
        assert_eq!(handle.get().unwrap_err().code(), "InvalidKey");
    }

    #[test]
    fn the_encryption_key_of_a_private_asymmetric_key_is_its_public_part() {
        // RFC 7515 Appendix A.3's P-256 private key, with a `kid`.
        let ec = key_from_jwk(
            r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI","kid":"k"}"#,
            None,
        )
        .unwrap();
        assert!(ec.is_private());
        assert!(ec.public.is_some());
        assert!(
            matches!(ec.encryption_jwk(), Cow::Borrowed(j) if j.is_public() && j.kid() == Some("k"))
        );
        // An `oct` key has no public part, and a public key is its own.
        let oct = key_from_jwk(OCT, None).unwrap();
        assert!(oct.public.is_none());
        assert!(matches!(oct.encryption_jwk(), Cow::Borrowed(j) if core::ptr::eq(j, oct.jwk())));
        let public = key_from_jwk(&ec.public_jwk().unwrap(), None).unwrap();
        assert!(public.public.is_none());
        assert!(
            matches!(public.encryption_jwk(), Cow::Borrowed(j) if core::ptr::eq(j, public.jwk()))
        );
    }

    #[test]
    fn an_akp_key_keeps_no_public_copy_and_never_lends_its_secret_to_encrypt() {
        // RFC 9964 §3: AKP serves no JWE algorithm. A private AKP key keeps no second `Jwk`, and
        // an encryption attempt gets a public part made for it, never the private key.
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../conformance/vectors/jwk-thumbprint/rfc9964-a1-ml-dsa-44.json"
        );
        let vector = json::parse(&std::fs::read(path).unwrap()).unwrap();
        let jwk = vector.get("input").unwrap().get("jwk").unwrap().to_json();
        let key = key_from_jwk(&jwk, None).unwrap();
        assert!(key.is_private());
        assert!(key.public.is_none());
        assert!(matches!(key.encryption_jwk(), Cow::Owned(j) if j.is_public()));
        let public = key_from_jwk(&key.public_jwk().unwrap(), None).unwrap();
        assert!(public.public.is_none());
        assert!(
            matches!(public.encryption_jwk(), Cow::Borrowed(j) if core::ptr::eq(j, public.jwk()))
        );
    }
}
