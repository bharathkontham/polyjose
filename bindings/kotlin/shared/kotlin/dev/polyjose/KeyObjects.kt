// Java sees the top-level functions of this file as static methods of `dev.polyjose.PolyjoseKeys`
// (not the default `KeyObjectsKt`).
@file:JvmName("PolyjoseKeys")

package dev.polyjose

// The Kotlin key objects (ADR 0075 §1-§2, ADR 0076, ADR 0080 §2): `Key`, `KeySet` and the eleven
// `…WithKey`/`…WithKeySet` operations, hand-written over the generated `KeyHandle` and
// `KeySetHandle` and their `…WithKeyHandle`/`…WithKeySetHandle` functions (renamed in
// bindings/uniffi/uniffi.toml). Each member and each function is one generated call plus the
// reachability fence [keepReachable]: no JOSE logic, policy, validation or default of its own
// (ADR 0080 §2, amending ADR 0030 §1 for Kotlin).
//
// Why wrappers (ADR 0080, Context): UniFFI 0.32.2 lowers an object argument without checking that
// it was destroyed, so the generated `close()` followed by a call that passes the object would use
// freed Rust memory. Here `close()` calls the Rust `release()`, which empties the key and wipes it;
// the generated handle is never destroyed by hand, so the Rust object behind it is freed only by
// its cleaner, once nothing can reach it. A released key gives `PolyjoseException.InvalidKey`
// (ADR 0076 §3).

/**
 * Keeps [handle] strongly reachable until this call, so its cleaner cannot free the Rust object
 * while a generated call that was given it is still running (ADR 0080 §2).
 *
 * UniFFI 0.32.2 reads the handle's native pointer when it lowers the argument and does not use the
 * object afterwards, so the JIT may treat the object as unreachable during the native call; an
 * object passed only as a temporary could then be collected and freed under it. This fence is an
 * empty `synchronized` block on the handle, after the call has returned: a monitor operation on an
 * object that escaped (the handle is registered with its cleaner) is a synchronization action
 * that neither HotSpot, ART nor R8 removes, so the handle is reachable up to it. It is the same
 * code on every supported platform (Android API 23 and later, JVM 17 and later), unlike
 * `java.lang.ref.Reference.reachabilityFence`, which Android has only from API 28.
 */
internal fun keepReachable(handle: Any) {
    synchronized(handle) {}
}

/**
 * A key parsed once from a JWK, for the `…WithKey` operations (ADR 0075 §1; RFC 7517 §4).
 *
 * Build it with [fromJwk], pass it to [jwsSignCompactWithKey] and the other `…WithKey` functions
 * instead of JWK text, and [close] it when it is no longer needed, or use it in `use {}`.
 *
 * - **Binding (ADR 0075 §3; RFC 8725 §3.1).** The key is bound to what its JWK allows (`kty`,
 *   `crv`, `alg`, `use`, `key_ops`), and to the `alg` given to [fromJwk]. Verify and decrypt still
 *   take their allow-lists: a key never adds an algorithm to one, and `none` is always refused.
 * - **Release (ADR 0076 §3).** [close] drops this object's reference to the key, which is wiped as
 *   soon as no operation is using it. It is idempotent. Afterwards every member and every
 *   operation given the key throws `PolyjoseException.InvalidKey` ("key was released"). A key
 *   that is never closed is freed, and wiped, by the garbage collector at an unknown time:
 *   [close] is the only timely wipe.
 * - **Threads (ADR 0076 §8).** A key may be used from several threads at once.
 * - **Printing (ADR 0076 §6).** [toString] is the default object form, with no key member.
 *
 * Hand-written over the generated `KeyHandle` (ADR 0080 §2). `KeyHandle`, `KeySetHandle` and the
 * `…WithKeyHandle` and `…WithKeySetHandle` functions are internal-use names, not API: use `Key`,
 * `KeySet` and the `…WithKey` functions. In particular never call the generated `close()` of a
 * `KeyHandle` and then pass it on (ADR 0080 §3).
 */
class Key private constructor(internal val handle: KeyHandle) : AutoCloseable {
    /**
     * The algorithm the key is bound to: the JWK's `alg` (RFC 7517 §4.4) or the one given to
     * [fromJwk]; `null` for a key bound to its family only (ADR 0075 §3).
     *
     * @throws PolyjoseException.InvalidKey after [close] (ADR 0076 §3).
     */
    fun alg(): String? = try { handle.alg() } finally { keepReachable(handle) }

    /**
     * The key type (`kty`, RFC 7517 §4.1): `oct`, `RSA`, `EC`, `OKP` or `AKP`.
     *
     * @throws PolyjoseException.InvalidKey after [close] (ADR 0076 §3).
     */
    fun kty(): String = try { handle.kty() } finally { keepReachable(handle) }

    /**
     * The curve of an `EC` or `OKP` key (`crv`, RFC 7518 §6.2.1.1, RFC 8037 §2); `null` for other
     * key types.
     *
     * @throws PolyjoseException.InvalidKey after [close] (ADR 0076 §3).
     */
    fun crv(): String? = try { handle.crv() } finally { keepReachable(handle) }

    /**
     * The key ID (`kid`, RFC 7517 §4.5).
     *
     * @throws PolyjoseException.InvalidKey after [close] (ADR 0076 §3).
     */
    fun kid(): String? = try { handle.kid() } finally { keepReachable(handle) }

    /**
     * Whether the key holds secret material: a private RSA, EC, OKP or AKP key, or any `oct` key
     * (RFC 7518 §6.4).
     *
     * @throws PolyjoseException.InvalidKey after [close] (ADR 0076 §3).
     */
    fun isPrivate(): Boolean = try { handle.isPrivate() } finally { keepReachable(handle) }

    /**
     * The public JWK as JSON text, as [jwkToPublic] writes it (RFC 7517 §4; ADR 0076 §5).
     *
     * @throws PolyjoseException.InvalidKey after [close] (ADR 0076 §3).
     * @throws PolyjoseException.UnsupportedAlgorithm for an `oct` key, which has no public part
     *   (RFC 7518 §6.4).
     */
    fun publicJwk(): String = try { handle.publicJwk() } finally { keepReachable(handle) }

    /**
     * The JWK Thumbprint under [hash], base64url encoded, as [jwkThumbprint] computes it (RFC 7638
     * §3; RFC 9278 §5: `null` is SHA-256). For an `oct` key the hash input is the secret `k`: never
     * publish the thumbprint of a password or another low-entropy `oct` key (RFC 7638 §7).
     *
     * @throws PolyjoseException.InvalidKey after [close] (ADR 0076 §3).
     * @throws PolyjoseException.UnsupportedAlgorithm for a hash name the core does not accept.
     */
    fun thumbprint(hash: String? = null): String = try { handle.thumbprint(hash) } finally { keepReachable(handle) }

    /**
     * Drops this object's reference to the key, which is wiped as soon as no operation is using it
     * (ADR 0076 §2, §3). Idempotent. Calls the Rust `release()`, never the generated `close()`
     * (ADR 0080 §2).
     */
    override fun close() = try { handle.release() } finally { keepReachable(handle) }

    companion object {
        /**
         * Parses the JWK JSON text [jwk] once, optionally binding it to the algorithm [alg]
         * (ADR 0075 §1, §3; RFC 7517 §4, §4.4; RFC 8725 §3.1). The import is the one every JWK
         * operation runs, with the same checks and codes. With [alg], a JWK without `alg` is bound
         * to it, and a JWK with `alg` must have that value.
         *
         * @throws PolyjoseException the JWK import errors (`InvalidJson`, `InvalidBase64`,
         *   `InvalidKey`, `UnsupportedAlgorithm`, `KeyAlgorithmMismatch`); then
         *   `UnsupportedAlgorithm` for an [alg] polyjose does not implement and
         *   `KeyAlgorithmMismatch` for one the key cannot serve or that differs from its JWK's.
         */
        @JvmStatic
        @JvmOverloads
        fun fromJwk(jwk: String, alg: String? = null): Key = Key(KeyHandle(jwk, alg))
    }
}

/**
 * A JWK Set parsed once, for [jwtVerifyWithKeySet] and [jwtDecryptNestedWithKeySet] (ADR 0075 §1;
 * RFC 7517 §5). Key selection is that of the JWK Set operations (ADR 0029).
 *
 * [close] it when it is no longer needed, or use it in `use {}`: afterwards every operation given
 * the set throws `PolyjoseException.InvalidKey` (ADR 0076 §3). Release, threads and printing are
 * as for [Key].
 *
 * Hand-written over the generated `KeySetHandle`, which is not API (ADR 0080 §2, §3).
 */
class KeySet private constructor(internal val handle: KeySetHandle) : AutoCloseable {
    /**
     * Drops this object's reference to the set, whose keys are wiped as soon as no operation is
     * using them (ADR 0076 §2, §3). Idempotent. Calls the Rust `release()`, never the generated
     * `close()` (ADR 0080 §2).
     */
    override fun close() = try { handle.release() } finally { keepReachable(handle) }

    companion object {
        /**
         * Parses the JWK Set JSON text [jwks] once, as [jwtVerifyWithJwks] imports it: members the
         * core cannot use are skipped (RFC 7517 §5, ADR 0029 §3).
         *
         * @throws PolyjoseException `InvalidJson`, and `InvalidKey` for a missing or non-array
         *   `keys` member.
         */
        @JvmStatic
        fun fromJwks(jwks: String): KeySet = KeySet(KeySetHandle(jwks))
    }
}

/**
 * Signs [payload] with the reusable [key] into a JWS Compact Serialization (ADR 0075 §2; RFC 7515
 * §5.1, §7.1): [jwsSignCompact] with a key parsed once.
 *
 * @throws PolyjoseException `InvalidKey` for a closed key (ADR 0076 §3); those of
 *   [jwsSignCompact] otherwise.
 */
fun jwsSignCompactWithKey(payload: ByteArray, key: Key, options: JwsSignOptions): String {
    val handle = key.handle
    try {
        return jwsSignCompactWithKeyHandle(payload, handle, options)
    } finally {
        keepReachable(handle)
    }
}

/**
 * Verifies the JWS Compact Serialization [token] with the reusable [key] (ADR 0075 §2; RFC 7515
 * §5.2, §7.1): [jwsVerifyCompact] with a key parsed once. Only an `alg` in
 * `options.allowedAlgs` is accepted, and `none` never is (RFC 8725 §3.1).
 *
 * @throws PolyjoseException `InvalidKey` for a closed key (ADR 0076 §3); those of
 *   [jwsVerifyCompact] otherwise.
 */
fun jwsVerifyCompactWithKey(token: String, key: Key, options: JwsVerifyOptions): JwsVerified {
    val handle = key.handle
    try {
        return jwsVerifyCompactWithKeyHandle(token, handle, options)
    } finally {
        keepReachable(handle)
    }
}

/**
 * Verifies the flattened or general JWS JSON Serialization [jws] with the reusable [key]
 * (ADR 0075 §2; RFC 7515 §5.2, §7.2): [jwsVerifyJson] with a key parsed once.
 *
 * @throws PolyjoseException `InvalidKey` for a closed key (ADR 0076 §3); those of [jwsVerifyJson]
 *   otherwise.
 */
fun jwsVerifyJsonWithKey(jws: String, key: Key, options: JwsVerifyOptions): JwsVerified {
    val handle = key.handle
    try {
        return jwsVerifyJsonWithKeyHandle(jws, handle, options)
    } finally {
        keepReachable(handle)
    }
}

/**
 * Encrypts [plaintext] into a JWE Compact Serialization for the one recipient [key], with the key
 * management algorithm [alg] (ADR 0075 §2; RFC 7516 §5.1, §7.1): [jweEncryptCompact] with one
 * recipient whose key was parsed once.
 *
 * @throws PolyjoseException `InvalidKey` for a closed key (ADR 0076 §3); those of
 *   [jweEncryptCompact] otherwise.
 */
fun jweEncryptCompactWithKey(plaintext: ByteArray, key: Key, alg: String, options: JweEncryptWithKeyOptions): String {
    val handle = key.handle
    try {
        return jweEncryptCompactWithKeyHandle(plaintext, handle, alg, options)
    } finally {
        keepReachable(handle)
    }
}

/**
 * Decrypts the JWE Compact Serialization [token] with the reusable [key] (ADR 0075 §2; RFC 7516
 * §5.2, §7.1): [jweDecryptCompact] with a key parsed once.
 *
 * @throws PolyjoseException `InvalidKey` for a closed key (ADR 0076 §3); those of
 *   [jweDecryptCompact] otherwise.
 */
fun jweDecryptCompactWithKey(token: String, key: Key, options: JweDecryptOptions): JweDecrypted {
    val handle = key.handle
    try {
        return jweDecryptCompactWithKeyHandle(token, handle, options)
    } finally {
        keepReachable(handle)
    }
}

/**
 * Decrypts the flattened or general JWE JSON Serialization [jwe] with the reusable [key]
 * (ADR 0075 §2; RFC 7516 §5.2, §7.2): [jweDecryptJson] with a key parsed once.
 *
 * @throws PolyjoseException `InvalidKey` for a closed key (ADR 0076 §3); those of
 *   [jweDecryptJson] otherwise.
 */
fun jweDecryptJsonWithKey(jwe: String, key: Key, options: JweDecryptOptions): JweDecrypted {
    val handle = key.handle
    try {
        return jweDecryptJsonWithKeyHandle(jwe, handle, options)
    } finally {
        keepReachable(handle)
    }
}

/**
 * Signs the JWT Claims Set [claims] (JSON text) with the reusable [key] into a compact JWS
 * (ADR 0075 §2; RFC 7519 §7.1): [jwtSign] with a key parsed once.
 *
 * @throws PolyjoseException `InvalidKey` for a closed key (ADR 0076 §3); those of [jwtSign]
 *   otherwise.
 */
fun jwtSignWithKey(claims: String, key: Key, options: JwtSignOptions): String {
    val handle = key.handle
    try {
        return jwtSignWithKeyHandle(claims, handle, options)
    } finally {
        keepReachable(handle)
    }
}

/**
 * Verifies the compact JWS [token] as a JWT with the reusable [key], then validates its claims
 * (ADR 0075 §2; RFC 7519 §7.2; RFC 8725 §3.1): [jwtVerify] with a key parsed once.
 *
 * @throws PolyjoseException `InvalidKey` for a closed key (ADR 0076 §3); those of [jwtVerify]
 *   otherwise.
 */
fun jwtVerifyWithKey(token: String, key: Key, options: JwtVerifyOptions): JwtVerified {
    val handle = key.handle
    try {
        return jwtVerifyWithKeyHandle(token, handle, options)
    } finally {
        keepReachable(handle)
    }
}

/**
 * Verifies the compact JWS [token] as a JWT against the reusable [keySet], then validates its
 * claims (ADR 0075 §2; RFC 7519 §7.2; ADR 0029): [jwtVerifyWithJwks] with a set parsed once.
 *
 * @throws PolyjoseException `InvalidKey` for a closed set (ADR 0076 §3); those of
 *   [jwtVerifyWithJwks] otherwise.
 */
fun jwtVerifyWithKeySet(token: String, keySet: KeySet, options: JwtVerifyOptions): JwtVerified {
    val handle = keySet.handle
    try {
        return jwtVerifyWithKeySetHandle(token, handle, options)
    } finally {
        keepReachable(handle)
    }
}

/**
 * Decrypts the nested JWT [token] with the reusable [decryptKey], then verifies and validates the
 * inner JWT with the reusable [key] (ADR 0075 §2; RFC 7519 §5.2, §7.2 step 8; RFC 8725 §3.3):
 * [jwtDecryptNested] with both keys parsed once.
 *
 * @throws PolyjoseException `InvalidKey` for a closed key (ADR 0076 §3); those of
 *   [jwtDecryptNested] otherwise.
 */
fun jwtDecryptNestedWithKey(
    token: String,
    decryptKey: Key,
    decryptOptions: JweDecryptOptions,
    key: Key,
    options: JwtVerifyOptions,
): JwtNestedVerified {
    val decryptHandle = decryptKey.handle
    val handle = key.handle
    try {
        return jwtDecryptNestedWithKeyHandle(token, decryptHandle, decryptOptions, handle, options)
    } finally {
        keepReachable(decryptHandle)
        keepReachable(handle)
    }
}

/**
 * Decrypts the nested JWT [token] with the reusable [decryptKey], then verifies and validates the
 * inner JWT against the reusable [keySet] (ADR 0075 §2; RFC 7519 §5.2, §7.2 step 8; ADR 0029):
 * [jwtDecryptNestedWithJwks] with the key and the set parsed once.
 *
 * @throws PolyjoseException `InvalidKey` for a closed key or set (ADR 0076 §3); those of
 *   [jwtDecryptNestedWithJwks] otherwise.
 */
fun jwtDecryptNestedWithKeySet(
    token: String,
    decryptKey: Key,
    decryptOptions: JweDecryptOptions,
    keySet: KeySet,
    options: JwtVerifyOptions,
): JwtNestedVerified {
    val decryptHandle = decryptKey.handle
    val handle = keySet.handle
    try {
        return jwtDecryptNestedWithKeySetHandle(token, decryptHandle, decryptOptions, handle, options)
    } finally {
        keepReachable(decryptHandle)
        keepReachable(handle)
    }
}
