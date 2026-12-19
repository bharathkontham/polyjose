//! The key objects (ADR 0075 §1, ADR 0076): `keyFromJwk`, `keySetFromJwks` and the wasm-bindgen
//! classes `KeyHandle` and `KeySetHandle` that they return.
//!
//! A handle wraps the surface's release primitive,
//! [`KeyHandle`](polyjose_surface::key_object::KeyHandle), around the surface [`Key`] or
//! [`KeySet`]. The facade's `Key` and `KeySet` classes hold one each and never hand it to the
//! caller; the handles are backend contract, not public API (`bindings/ts-common/BACKEND.md`).
//!
//! - **One owner (ADR 0076 §1).** Every `…WithKey` export borrows the handle and takes one `Arc`
//!   reference for the duration of its surface call ([`JsKey::take`]); no export copies the key.
//! - **Release (ADR 0076 §3).** `release()` drops the handle's reference and is idempotent; every
//!   later use throws `InvalidKey` ("key was released") from the surface, never a trap. The facade
//!   never calls the generated `free()`: the JS object goes to wasm-bindgen's
//!   `FinalizationRegistry`, which frees the emptied handle when it is collected.
//! - **The constructor's input (ADR 0031 §3).** The JWK or JWK Set text is taken by value and moved
//!   into `Zeroizing` in the first statement, so its only wasm-memory copy is wiped on return.
//! - **No secret out (ADR 0076 §5).** The members return public metadata, the public JWK and the
//!   thumbprint only, so they may return owned strings.

use std::sync::Arc;

use polyjose_surface::SurfaceResult;
use polyjose_surface::key_object::{self as op, Key, KeyHandle, KeySet};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::error::polyjose_error;

/// The handle of one [`Key`] (ADR 0075 §1), the backend side of the facade's `Key`.
#[wasm_bindgen(js_name = KeyHandle)]
pub struct JsKey {
    handle: KeyHandle<Key>,
}

impl JsKey {
    /// A reference to the key for one operation (ADR 0076 §3), or the thrown `InvalidKey` after
    /// release.
    pub(crate) fn take(&self) -> Result<Arc<Key>, JsValue> {
        self.handle.get().map_err(polyjose_error)
    }

    /// Reads one member of the key, or throws the surface error (`InvalidKey` after release).
    fn read<T>(&self, member: impl FnOnce(&Key) -> SurfaceResult<T>) -> Result<T, JsValue> {
        self.handle
            .get()
            .and_then(|key| member(&key))
            .map_err(polyjose_error)
    }
}

#[wasm_bindgen(js_class = KeyHandle)]
impl JsKey {
    /// The bound algorithm (RFC 7517 §4.4, ADR 0075 §3), or `undefined` for a key bound to its
    /// family.
    #[wasm_bindgen(js_name = alg)]
    pub fn alg(&self) -> Result<Option<String>, JsValue> {
        self.read(|key| Ok(key.alg().map(str::to_owned)))
    }

    /// The key type (`kty`, RFC 7517 §4.1).
    #[wasm_bindgen(js_name = kty)]
    pub fn kty(&self) -> Result<String, JsValue> {
        self.read(|key| Ok(key.kty().to_owned()))
    }

    /// The curve of an `EC` or `OKP` key (RFC 7518 §6.2.1.1, RFC 8037 §2), else `undefined`.
    #[wasm_bindgen(js_name = crv)]
    pub fn crv(&self) -> Result<Option<String>, JsValue> {
        self.read(|key| Ok(key.crv().map(str::to_owned)))
    }

    /// The key ID (`kid`, RFC 7517 §4.5), or `undefined`.
    #[wasm_bindgen(js_name = kid)]
    pub fn kid(&self) -> Result<Option<String>, JsValue> {
        self.read(|key| Ok(key.kid().map(str::to_owned)))
    }

    /// Whether the key holds secret material (a private key, or any `oct` key, RFC 7518 §6.4).
    #[wasm_bindgen(js_name = isPrivate)]
    pub fn is_private(&self) -> Result<bool, JsValue> {
        self.read(|key| Ok(key.is_private()))
    }

    /// The public JWK as JSON text (RFC 7517 §4); `UnsupportedAlgorithm` for an `oct` key, which
    /// has none (RFC 7518 §6.4). Public data only (ADR 0076 §5).
    #[wasm_bindgen(js_name = publicJwk)]
    pub fn public_jwk(&self) -> Result<String, JsValue> {
        self.read(Key::public_jwk)
    }

    /// The JWK Thumbprint under `hash` (RFC 7638 §3; RFC 9278 §5: absent is SHA-256).
    #[wasm_bindgen(js_name = thumbprint)]
    pub fn thumbprint(&self, hash: Option<String>) -> Result<String, JsValue> {
        self.read(|key| key.thumbprint(hash.as_deref()))
    }

    /// A second handle on the same key, with its own reference (the surface's
    /// [`share`](KeyHandle::share), ADR 0076 §3), taken synchronously when a facade call starts.
    /// The facade releases it when that call settles, so a `release()` of this handle in between
    /// does not end the call. Throws `InvalidKey` after release.
    #[wasm_bindgen(js_name = share)]
    pub fn share(&self) -> Result<JsKey, JsValue> {
        self.handle
            .share()
            .map(|handle| JsKey { handle })
            .map_err(polyjose_error)
    }

    /// Drops the handle's reference (ADR 0076 §3). Idempotent; the key is wiped now if no
    /// operation holds it.
    #[wasm_bindgen(js_name = release)]
    pub fn release(&self) {
        self.handle.release();
    }
}

/// The handle of one [`KeySet`] (ADR 0075 §1), the backend side of the facade's `KeySet`.
#[wasm_bindgen(js_name = KeySetHandle)]
pub struct JsKeySet {
    handle: KeyHandle<KeySet>,
}

impl JsKeySet {
    /// A reference to the set for one operation (ADR 0076 §3), or the thrown `InvalidKey`.
    pub(crate) fn take(&self) -> Result<Arc<KeySet>, JsValue> {
        self.handle.get().map_err(polyjose_error)
    }
}

#[wasm_bindgen(js_class = KeySetHandle)]
impl JsKeySet {
    /// A second handle on the same set, as [`JsKey::share`]. Throws `InvalidKey` after release.
    #[wasm_bindgen(js_name = share)]
    pub fn share(&self) -> Result<JsKeySet, JsValue> {
        self.handle
            .share()
            .map(|handle| JsKeySet { handle })
            .map_err(polyjose_error)
    }

    /// Drops the handle's reference (ADR 0076 §3). Idempotent.
    #[wasm_bindgen(js_name = release)]
    pub fn release(&self) {
        self.handle.release();
    }
}

/// Builds a key object from the JWK `jwk`, bound to `alg` when given (ADR 0075 §1, §3;
/// RFC 7517 §4, RFC 8725 §3.1), with every check of the JWK operations and their codes.
#[wasm_bindgen(js_name = keyFromJwk)]
pub fn key_from_jwk(jwk: String, alg: Option<String>) -> Result<JsKey, JsValue> {
    let jwk = Zeroizing::new(jwk);
    let key = op::key_from_jwk(&jwk, alg.as_deref()).map_err(polyjose_error)?;
    Ok(JsKey {
        handle: KeyHandle::new(key),
    })
}

/// Builds a key set object from the JWK Set `jwks` (ADR 0075 §1; RFC 7517 §5), imported as
/// `jwtVerifyWithJwks` imports it.
#[wasm_bindgen(js_name = keySetFromJwks)]
pub fn key_set_from_jwks(jwks: String) -> Result<JsKeySet, JsValue> {
    let jwks = Zeroizing::new(jwks);
    let set = op::key_set_from_jwks(&jwks).map_err(polyjose_error)?;
    Ok(JsKeySet {
        handle: KeyHandle::new(set),
    })
}
