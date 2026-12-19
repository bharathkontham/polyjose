//! The key objects (ADR 0075 §1, ADR 0076): `keyFromJwk`, `keySetFromJwks` and the napi classes
//! `KeyHandle` and `KeySetHandle` that they resolve to.
//!
//! A handle wraps the surface's release primitive,
//! [`KeyHandle`](polyjose_surface::key_object::KeyHandle), around the surface [`Key`] or
//! [`KeySet`]. The facade's `Key` and `KeySet` classes hold one each and never hand it to the
//! caller; the handles are backend contract, not public API (`bindings/ts-common/BACKEND.md`).
//!
//! - **One owner, `Arc` clones only (ADR 0076 §1).** Every `…WithKey` function takes its own
//!   reference with [`KeyHandle::take`] on the JS thread, before its task is queued (ADR 0076 §3), so
//!   a `release()` while the task runs on the libuv pool does not free the key under it. No
//!   operation copies the key.
//! - **Release (ADR 0076 §3).** `release()` drops the handle's reference; it is idempotent. Every
//!   later use is `InvalidKey` ("key was released") from the surface, as a rejected Promise (an
//!   operation) or a thrown coded error (a member), never a crash. When V8 collects the handle,
//!   napi drops it, which releases it too (the fallback, never the timely wipe).
//! - **The constructor's input (ADR 0031 §2, ADR 0030 §7.1).** The JWK or JWK Set text is moved
//!   into a `Zeroizing` task field on the JS thread and wiped when the task drops; the surface
//!   parses it once, on the pool.
//! - **No secret out (ADR 0076 §5).** The members return public metadata, the public JWK and the
//!   thumbprint only.

use std::sync::Arc;

use napi::Env;
use napi::bindgen_prelude::{AsyncTask, ClassInstance, JavaScriptClassExt};
use napi_derive::napi;
use polyjose_surface::SurfaceResult;
use polyjose_surface::key_object::{self as op, Key, KeyHandle as Handle, KeySet};
use zeroize::Zeroizing;

use crate::error::{Code, coded};
use crate::task::{ToJs, surface_task};

/// The handle of one [`Key`] (ADR 0075 §1), the backend side of the facade's `Key`.
#[napi]
pub struct KeyHandle {
    handle: Handle<Key>,
}

impl KeyHandle {
    /// A reference to the key for one operation, taken on the JS thread before its task is
    /// queued (ADR 0076 §3); `InvalidKey` after [`release`](Self::release).
    pub(crate) fn take(&self) -> SurfaceResult<Arc<Key>> {
        self.handle.get()
    }

    /// Reads one member of the key, or throws the coded surface error (`InvalidKey` after
    /// release; ADR 0030 §5).
    fn read<T>(&self, member: impl FnOnce(&Key) -> SurfaceResult<T>) -> napi::Result<T, Code> {
        self.handle
            .get()
            .and_then(|key| member(&key))
            .map_err(|e| coded(&e))
    }
}

#[napi]
impl KeyHandle {
    /// The bound algorithm (RFC 7517 §4.4, ADR 0075 §3), or `null` for a key bound to its family.
    #[napi]
    pub fn alg(&self) -> napi::Result<Option<String>, Code> {
        self.read(|key| Ok(key.alg().map(str::to_owned)))
    }

    /// The key type (`kty`, RFC 7517 §4.1).
    #[napi]
    pub fn kty(&self) -> napi::Result<String, Code> {
        self.read(|key| Ok(key.kty().to_owned()))
    }

    /// The curve of an `EC` or `OKP` key (RFC 7518 §6.2.1.1, RFC 8037 §2), else `null`.
    #[napi]
    pub fn crv(&self) -> napi::Result<Option<String>, Code> {
        self.read(|key| Ok(key.crv().map(str::to_owned)))
    }

    /// The key ID (`kid`, RFC 7517 §4.5), or `null`.
    #[napi]
    pub fn kid(&self) -> napi::Result<Option<String>, Code> {
        self.read(|key| Ok(key.kid().map(str::to_owned)))
    }

    /// Whether the key holds secret material (a private key, or any `oct` key, RFC 7518 §6.4).
    #[napi]
    pub fn is_private(&self) -> napi::Result<bool, Code> {
        self.read(|key| Ok(key.is_private()))
    }

    /// The public JWK as JSON text (RFC 7517 §4); `UnsupportedAlgorithm` for an `oct` key, which
    /// has none (RFC 7518 §6.4). Public data only (ADR 0076 §5).
    #[napi]
    pub fn public_jwk(&self) -> napi::Result<String, Code> {
        self.read(Key::public_jwk)
    }

    /// The JWK Thumbprint under `hash` (RFC 7638 §3; RFC 9278 §5: absent is SHA-256).
    #[napi]
    pub fn thumbprint(&self, hash: Option<String>) -> napi::Result<String, Code> {
        self.read(|key| key.thumbprint(hash.as_deref()))
    }

    /// A second handle on the same key, with its own reference (the surface's
    /// [`share`](Handle::share), ADR 0076 §3), taken on the JS thread when a facade call starts.
    /// The facade releases it when that call settles, so a `release()` of this handle in between
    /// does not end the call. Throws the coded `InvalidKey` after release.
    #[napi]
    pub fn share(&self) -> napi::Result<KeyHandle, Code> {
        self.handle
            .share()
            .map(|handle| KeyHandle { handle })
            .map_err(|e| coded(&e))
    }

    /// Drops the handle's reference (ADR 0076 §3). Idempotent; an operation already queued keeps
    /// its own reference and completes, and the key is wiped when the last one drops.
    #[napi]
    pub fn release(&self) {
        self.handle.release();
    }
}

/// The handle of one [`KeySet`] (ADR 0075 §1), the backend side of the facade's `KeySet`.
#[napi]
pub struct KeySetHandle {
    handle: Handle<KeySet>,
}

impl KeySetHandle {
    /// A reference to the set for one operation, taken on the JS thread (ADR 0076 §3).
    pub(crate) fn take(&self) -> SurfaceResult<Arc<KeySet>> {
        self.handle.get()
    }
}

#[napi]
impl KeySetHandle {
    /// A second handle on the same set, as [`KeyHandle::share`]. Throws the coded `InvalidKey`
    /// after release.
    #[napi]
    pub fn share(&self) -> napi::Result<KeySetHandle, Code> {
        self.handle
            .share()
            .map(|handle| KeySetHandle { handle })
            .map_err(|e| coded(&e))
    }

    /// Drops the handle's reference (ADR 0076 §3). Idempotent.
    #[napi]
    pub fn release(&self) {
        self.handle.release();
    }
}

/// Runs one surface operation with the reference a task took on the JS thread, or fails with the
/// error taking it gave (`InvalidKey` after release, ADR 0076 §3). Borrows; never clones the key.
pub(crate) fn with<T, R>(
    taken: &SurfaceResult<Arc<T>>,
    operation: impl FnOnce(&T) -> SurfaceResult<R>,
) -> SurfaceResult<R> {
    match taken {
        Ok(value) => operation(value),
        Err(e) => Err(e.clone()),
    }
}

/// A new key resolves as a new `KeyHandle` instance, which owns it from then on.
impl<'env> ToJs<'env> for Key {
    type Js = ClassInstance<'env, KeyHandle>;

    fn to_js(self, env: &'env Env) -> napi::Result<Self::Js> {
        KeyHandle {
            handle: Handle::new(self),
        }
        .into_instance(env)
    }
}

/// A new key set resolves as a new `KeySetHandle` instance.
impl<'env> ToJs<'env> for KeySet {
    type Js = ClassInstance<'env, KeySetHandle>;

    fn to_js(self, env: &'env Env) -> napi::Result<Self::Js> {
        KeySetHandle {
            handle: Handle::new(self),
        }
        .into_instance(env)
    }
}

surface_task! {
    /// `keyFromJwk`: a key object from JWK text, optionally bound to `alg` (ADR 0075 §1, §3).
    KeyFromJwkTask { jwk: Zeroizing<String>, alg: Option<String> } -> Key
        = |t| op::key_from_jwk(&t.jwk, t.alg.as_deref())
}

/// Builds a key object from the JWK `jwk`, bound to `alg` when given (ADR 0075 §1, §3;
/// RFC 7517 §4, RFC 8725 §3.1). The key is imported with every check of the JWK operations, so it
/// fails here with their codes. Resolves to a `KeyHandle`.
#[napi]
pub fn key_from_jwk(jwk: String, alg: Option<String>) -> AsyncTask<KeyFromJwkTask> {
    AsyncTask::new(KeyFromJwkTask {
        jwk: Zeroizing::new(jwk),
        alg,
    })
}

surface_task! {
    /// `keySetFromJwks`: a key set object from JWK Set text (ADR 0075 §1; RFC 7517 §5).
    KeySetFromJwksTask { jwks: Zeroizing<String> } -> KeySet
        = |t| op::key_set_from_jwks(&t.jwks)
}

/// Builds a key set object from the JWK Set `jwks` (ADR 0075 §1; RFC 7517 §5), imported as
/// `jwtVerifyWithJwks` imports it. Resolves to a `KeySetHandle`.
#[napi]
pub fn key_set_from_jwks(jwks: String) -> AsyncTask<KeySetFromJwksTask> {
    AsyncTask::new(KeySetFromJwksTask {
        jwks: Zeroizing::new(jwks),
    })
}

#[cfg(test)]
mod tests {
    use napi::ScopedTask;

    use super::*;
    use crate::tests::{RFC7517_A2_P256_PRIVATE, wipes_on_drop};

    fn key(jwk: &str, alg: Option<&str>) -> SurfaceResult<Key> {
        let mut task = KeyFromJwkTask {
            jwk: Zeroizing::new(jwk.to_owned()),
            alg: alg.map(str::to_owned),
        };
        task.compute().unwrap()
    }

    fn handle(jwk: &str) -> KeyHandle {
        KeyHandle {
            handle: Handle::new(key(jwk, None).unwrap()),
        }
    }

    #[test]
    fn the_members_read_the_surface_key() {
        let key = handle(RFC7517_A2_P256_PRIVATE);
        assert_eq!(key.kty().unwrap(), "EC");
        assert_eq!(key.crv().unwrap().as_deref(), Some("P-256"));
        assert_eq!(key.kid().unwrap().as_deref(), Some("1"));
        assert_eq!(key.alg().unwrap(), None);
        assert!(key.is_private().unwrap());
        let public = key.public_jwk().unwrap();
        assert!(!public.contains(r#""d""#), "{public}");
        assert_eq!(key.thumbprint(None).unwrap().len(), 43);
    }

    #[test]
    fn an_alg_binds_the_key_or_fails_with_the_core_code() {
        let bound = key(RFC7517_A2_P256_PRIVATE, Some("ES256")).unwrap();
        assert_eq!(bound.alg(), Some("ES256"));
        let err = key(RFC7517_A2_P256_PRIVATE, Some("RS256")).unwrap_err();
        assert_eq!(err.code(), "KeyAlgorithmMismatch");
        assert_eq!(key("{}", None).unwrap_err().code(), "InvalidKey");
    }

    #[test]
    fn after_release_every_member_and_take_is_invalid_key() {
        let key = handle(RFC7517_A2_P256_PRIVATE);
        let in_flight = key.take().unwrap();
        key.release();
        key.release();
        assert_eq!(key.take().unwrap_err().code(), "InvalidKey");
        let err = key.kty().unwrap_err();
        assert_eq!(err.status.as_str(), "InvalidKey");
        assert_eq!(err.reason, "invalid key: key was released");
        assert_eq!(key.public_jwk().unwrap_err().status.as_str(), "InvalidKey");
        // A reference taken before the release still holds the key.
        assert_eq!(in_flight.kty(), "EC");
    }

    #[test]
    fn a_key_set_is_built_and_released() {
        let mut task = KeySetFromJwksTask {
            jwks: Zeroizing::new(format!(r#"{{"keys":[{RFC7517_A2_P256_PRIVATE}]}}"#)),
        };
        let set = KeySetHandle {
            handle: Handle::new(task.compute().unwrap().unwrap()),
        };
        assert!(set.take().is_ok());
        set.release();
        assert_eq!(set.take().unwrap_err().code(), "InvalidKey");
        let mut bad = KeySetFromJwksTask {
            jwks: Zeroizing::new("[]".to_owned()),
        };
        assert!(bad.compute().unwrap().is_err());
    }

    /// RFC 7515 Appendix A.1: the HMAC key, protected header and JWS.
    const A1_KEY: &str = r#"{"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}"#;
    const A1_PROTECTED_B64U: &str = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9";
    const A1_PAYLOAD: &[u8] =
        b"{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}";
    const A1_JWS: &str = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    #[test]
    fn with_key_tasks_make_one_surface_call_with_the_taken_reference() {
        use polyjose_surface::records as surface;

        let key = handle(A1_KEY);
        let mut sign = crate::jws::JwsSignCompactWithKeyTask {
            payload: Zeroizing::new(A1_PAYLOAD.to_vec()),
            key: key.take(),
            options: surface::JwsSignOptions {
                protected_b64u: Some(A1_PROTECTED_B64U.into()),
                ..Default::default()
            },
        };
        let mut verify = crate::jws::JwsVerifyCompactWithKeyTask {
            token: Zeroizing::new(A1_JWS.to_owned()),
            key: key.take(),
            options: surface::JwsVerifyOptions::new(vec!["HS256".into()]),
        };
        // Released while both tasks are queued: they hold their own references (ADR 0076 §3).
        key.release();
        assert_eq!(sign.compute().unwrap().unwrap(), A1_JWS);
        assert_eq!(
            verify.compute().unwrap().unwrap().payload.as_bytes(),
            A1_PAYLOAD
        );
        // A task queued after the release fails with InvalidKey, from compute, as a rejection.
        let mut late = crate::jwt::JwtVerifyWithKeyTask {
            token: Zeroizing::new(A1_JWS.to_owned()),
            key: key.take(),
            options: surface::JwtVerifyOptions::new(vec!["HS256".into()]),
        };
        assert_eq!(late.compute().unwrap().unwrap_err().code(), "InvalidKey");
    }

    #[test]
    fn with_key_jwe_round_trips_and_keeps_the_allow_lists() {
        use polyjose_surface::records as surface;

        let key = handle(r#"{"kty":"oct","k":"GawgguFyGrWKav7AX4VKUg"}"#);
        let mut encrypt = crate::jwe::JweEncryptCompactWithKeyTask {
            plaintext: Zeroizing::new(b"polyjose".to_vec()),
            key: key.take(),
            alg: Zeroizing::new("A128KW".to_owned()),
            options: surface::JweEncryptWithKeyOptions::new("A128GCM".into()),
        };
        let token = encrypt.compute().unwrap().unwrap();
        let mut decrypt = crate::jwe::JweDecryptCompactWithKeyTask {
            token: Zeroizing::new(token.clone()),
            key: key.take(),
            options: surface::JweDecryptOptions::new(vec!["A128KW".into()], vec!["A128GCM".into()]),
        };
        assert_eq!(
            decrypt.compute().unwrap().unwrap().plaintext.as_bytes(),
            b"polyjose"
        );
        let mut refused = crate::jwe::JweDecryptCompactWithKeyTask {
            token: Zeroizing::new(token),
            key: key.take(),
            options: surface::JweDecryptOptions::new(vec!["dir".into()], vec!["A128GCM".into()]),
        };
        assert_eq!(
            refused.compute().unwrap().unwrap_err().code(),
            "AlgorithmNotAllowed"
        );
    }

    #[test]
    fn with_key_task_inputs_are_held_in_zeroizing_owners() {
        let key = handle(A1_KEY);
        let task = crate::jwe::JweEncryptCompactWithKeyTask {
            plaintext: Zeroizing::new(Vec::new()),
            key: key.take(),
            alg: Zeroizing::new(String::new()),
            options: polyjose_surface::records::JweEncryptWithKeyOptions::new(String::new()),
        };
        wipes_on_drop(&task.plaintext);
    }

    #[test]
    fn constructor_inputs_are_held_in_zeroizing_owners() {
        let task = KeyFromJwkTask {
            jwk: Zeroizing::new(String::new()),
            alg: None,
        };
        wipes_on_drop(&task.jwk);
        let task = KeySetFromJwksTask {
            jwks: Zeroizing::new(String::new()),
        };
        wipes_on_drop(&task.jwks);
    }
}
