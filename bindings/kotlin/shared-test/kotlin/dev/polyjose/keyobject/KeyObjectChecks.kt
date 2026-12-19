package dev.polyjose.keyobject

import dev.polyjose.JweDecryptOptions
import dev.polyjose.JweEncryptOptions
import dev.polyjose.JweEncryptWithKeyOptions
import dev.polyjose.JweRecipient
import dev.polyjose.JwsSignOptions
import dev.polyjose.JwsVerifyOptions
import dev.polyjose.JwtSignOptions
import dev.polyjose.JwtVerifyOptions
import dev.polyjose.Key
import dev.polyjose.KeySet
import dev.polyjose.PolyjoseException
import dev.polyjose.UniffiLib
import dev.polyjose.base64urlDecode
import dev.polyjose.jweDecryptCompact
import dev.polyjose.jweDecryptCompactWithKey
import dev.polyjose.jweDecryptJson
import dev.polyjose.jweDecryptJsonWithKey
import dev.polyjose.jweEncryptCompact
import dev.polyjose.jweEncryptCompactWithKey
import dev.polyjose.jwkGenerateForAlg
import dev.polyjose.jwkThumbprint
import dev.polyjose.jwkToPublic
import dev.polyjose.jwsSignCompact
import dev.polyjose.jwsSignCompactWithKey
import dev.polyjose.jwsSignCompactWithPlatformKey
import dev.polyjose.jwsVerifyCompact
import dev.polyjose.jwsVerifyCompactWithKey
import dev.polyjose.jwsVerifyJsonWithKey
import dev.polyjose.jwtDecryptNested
import dev.polyjose.jwtDecryptNestedWithKey
import dev.polyjose.jwtDecryptNestedWithKeySet
import dev.polyjose.jwtEncryptNested
import dev.polyjose.jwtSign
import dev.polyjose.jwtSignWithKey
import dev.polyjose.jwtVerify
import dev.polyjose.jwtVerifyWithKey
import dev.polyjose.jwtVerifyWithKeySet
import dev.polyjose.platformkey.PlatformKeyChecks
import java.lang.ref.WeakReference
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONObject

/**
 * The Kotlin key objects (ADR 0075, ADR 0076, ADR 0080 §5) through the hand-written `Key`, `KeySet`
 * and `…WithKey` functions. Shared by `:polyjose-jvm`'s `KeyObjectTest` (host JVM) and
 * `:polyjose`'s `KeyObjectInstrumentedTest` (the emulator), both against the release-built native
 * library. Plain Kotlin and `org.json` only (shared-test/README.md). Each check is a name and a
 * function that throws on failure.
 *
 * [nativeBytes] is the host's count of native heap bytes in use (the JVM asks the C allocator, the
 * emulator `Debug.getNativeHeapAllocatedSize()`), so the GC check can show that the cleaner freed
 * the Rust objects of keys that were never closed. It is `null` only on a host whose allocator
 * gives no statistics (the JVM on Windows): the GC check then shows every wrapper and handle
 * collected but not the freed bytes, says so in its name and its log line, and passes on the
 * collection alone. [log] writes a line to the test log (standard output on the JVM, logcat on the
 * device).
 */
object KeyObjectChecks {
    fun all(vectorText: (String) -> String, nativeBytes: (() -> Long)?, log: (String) -> Unit = ::println): List<Pair<String, () -> Unit>> = listOf(
        "members of the RFC 7638 and RFC 7517 keys are public data" to ::members,
        "every …WithKey operation gives the result of its JWK-text twin" to ::operationsMatchJwkText,
        "verify and decrypt keep their allow-lists, and none is refused" to ::allowListsStay,
        "a key bound to an algorithm refuses every other, as its JWK-text twin does" to ::boundKeyRefusesOtherAlgs,
        "after close(), every member and every operation is InvalidKey" to ::useAfterClose,
        "close() twice and close() after use {} are no-ops" to ::closeIsIdempotent,
        "close() during 8 threads of sign and verify, 100 times" to ::closeDuringConcurrentUse,
        "8 threads closing one Key or KeySet together, and a KeySet closed during 8 threads of jwtVerifyWithKeySet" to ::concurrentCloseOfSameObject,
        "the handle is not public API of Key and KeySet" to ::handleIsNotPublic,
        (
            if (nativeBytes != null) {
                "10,000 unclosed and temporary keys are collected and freed by the cleaner"
            } else {
                "10,000 unclosed and temporary keys are collected (freed bytes not measured: no allocator statistics on this host)"
            }
        ) to { gcFreesUnclosedKeys(nativeBytes, log) },
        "RFC 9964 A.1: ML-DSA key objects verify the RFC signatures and round-trip; AKP is refused for JWE" to { akpKeys(vectorText) },
        "Key.fromJwk(platformKey.publicJwk()) verifies the platform key's signature" to ::platformKeyPublicJwk,
        "no key object or error shows a secret (oct, EC and AKP markers)" to ::noSecretShown,
    )

    // --- RFC values ------------------------------------------------------------------------------

    /** RFC 7515 Appendix A.1 (RFC 7517 Appendix A.3): the HMAC key. */
    private const val RFC7515_A1_KEY = """{"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}"""

    /** RFC 7515 Appendix A.1.1: the JWS Compact Serialization, also the RFC 7519 §3.1 JWT. */
    private const val RFC7515_A1_JWS =
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

    /** RFC 7515 Appendix A.1.1: `BASE64URL(UTF8(JWS Protected Header))`, kept verbatim. */
    private const val RFC7515_A1_PROTECTED_B64U = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"

    /** RFC 7517 Appendix A.2: a P-256 private key, with `use` and `kid`. */
    private const val RFC7517_A2_P256 =
        """{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","d":"870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE","use":"enc","kid":"1"}"""

    /** RFC 7638 §3.1: the RSA public key and its SHA-256 thumbprint. */
    private const val RFC7638_RSA =
        """{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}"""
    private const val RFC7638_THUMBPRINT = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"

    /** RFC 7516 Appendix A.3.3: the A128KW key; the A.3 compact JWE and the A.5 flattened one. */
    private const val RFC7516_A3_KEY = """{"kty":"oct","k":"GawgguFyGrWKav7AX4VKUg"}"""
    private const val RFC7516_A3_JWE =
        "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0.6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ.AxY8DCtDaGlsbGljb3RoZQ.KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY.U0m_YmjN04DJvceFICbCVQ"
    private const val RFC7516_A5_JWE =
        """{"protected":"eyJlbmMiOiJBMTI4Q0JDLUhTMjU2In0","unprotected":{"jku":"https://server.example.com/keys.jwks"},"header":{"alg":"A128KW","kid":"7"},"encrypted_key":"6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ","iv":"AxY8DCtDaGlsbGljb3RoZQ","ciphertext":"KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY","tag":"Mz-VPPyU4RlcuYv1IwIvzw"}"""
    private val RFC7516_A3_PLAINTEXT = "Live long and prosper.".toByteArray()

    /** 60 s before the RFC 7519 §3.1 `exp`. */
    private const val BEFORE_EXP = 1_300_819_320L

    private val A1_PAYLOAD = base64urlDecode(RFC7515_A1_JWS.split('.')[1])
    private val A1_SIGN = JwsSignOptions(protectedB64u = RFC7515_A1_PROTECTED_B64U)
    private val HS256 = JwsVerifyOptions(allowedAlgs = listOf("HS256"))
    private val A3_DECRYPT = JweDecryptOptions(allowedAlgs = listOf("A128KW"), allowedEnc = listOf("A128CBC-HS256"))
    private val A3_ENCRYPT = JweEncryptWithKeyOptions(enc = "A128CBC-HS256")
    private val JWT_OPTIONS = JwtVerifyOptions(allowedAlgs = listOf("HS256"), now = BEFORE_EXP)
    private val JWT_SIGN = JwtSignOptions(alg = "HS256")
    private val A1_SET = """{"keys":[$RFC7515_A1_KEY]}"""

    private val nested: String by lazy {
        jwtEncryptNested(RFC7515_A1_JWS, JweEncryptOptions(enc = "A128CBC-HS256", recipients = listOf(JweRecipient(alg = "A128KW", key = RFC7516_A3_KEY))))
    }

    // --- Members and operations (ADR 0075 §1-§3) ------------------------------------------------

    private fun members() {
        Key.fromJwk(RFC7638_RSA).use { key ->
            check(key.kty() == "RSA" && key.alg() == "RS256" && key.kid() == "2011-04-29" && key.crv() == null) { "RFC 7638 key metadata" }
            check(!key.isPrivate()) { "the RFC 7638 key is public" }
            check(key.thumbprint() == RFC7638_THUMBPRINT) { "RFC 7638 §3.1 thumbprint: ${key.thumbprint()}" }
            check(key.publicJwk() == jwkToPublic(RFC7638_RSA)) { "publicJwk differs from jwkToPublic" }
        }
        Key.fromJwk(RFC7517_A2_P256, "ECDH-ES").use { key ->
            check(key.kty() == "EC" && key.crv() == "P-256" && key.alg() == "ECDH-ES" && key.isPrivate()) { "RFC 7517 A.2 metadata" }
            check(!JSONObject(key.publicJwk()).has("d")) { "the public JWK holds d" }
            check(key.thumbprint("SHA-384") == jwkThumbprint(RFC7517_A2_P256, "SHA-384")) { "SHA-384 thumbprint differs" }
        }
        // ADR 0075 §3: an `alg` the key cannot serve fails at construction.
        expectCode("KeyAlgorithmMismatch", "P-256 bound to HS256") { Key.fromJwk(RFC7517_A2_P256, "HS256") }
        expectCode("InvalidJson", "a key that is not JSON") { Key.fromJwk("not json") }
        expectCode("InvalidKey", "a set without keys") { KeySet.fromJwks("""{"nokeys":1}""") }
        // RFC 7518 §6.4: an oct key has no public part.
        Key.fromJwk(RFC7515_A1_KEY).use { expectCode("UnsupportedAlgorithm", "publicJwk of oct") { it.publicJwk() } }
    }

    private fun operationsMatchJwkText() {
        Key.fromJwk(RFC7515_A1_KEY).use { hmac ->
            Key.fromJwk(RFC7516_A3_KEY).use { kek ->
                KeySet.fromJwks(A1_SET).use { set ->
                    // RFC 7515 Appendix A.1 is deterministic: equal to the RFC and to the JWK path.
                    val token = jwsSignCompactWithKey(A1_PAYLOAD, hmac, A1_SIGN)
                    check(token == RFC7515_A1_JWS && token == jwsSignCompact(A1_PAYLOAD, RFC7515_A1_KEY, A1_SIGN)) { "RFC 7515 A.1 sign" }
                    check(jwsVerifyCompactWithKey(token, hmac, HS256).payload.contentEquals(A1_PAYLOAD)) { "verify compact" }
                    val parts = token.split('.')
                    val flattened = """{"protected":"${parts[0]}","payload":"${parts[1]}","signature":"${parts[2]}"}"""
                    check(jwsVerifyJsonWithKey(flattened, hmac, HS256).signatureIndex == 0u) { "verify JSON" }
                    // RFC 7516 Appendices A.3 and A.5.
                    check(jweDecryptCompactWithKey(RFC7516_A3_JWE, kek, A3_DECRYPT).plaintext.contentEquals(RFC7516_A3_PLAINTEXT)) { "A.3" }
                    check(jweDecryptJsonWithKey(RFC7516_A5_JWE, kek, A3_DECRYPT).plaintext.contentEquals(jweDecryptJson(RFC7516_A5_JWE, RFC7516_A3_KEY, A3_DECRYPT).plaintext)) { "A.5" }
                    val jwe = jweEncryptCompactWithKey(RFC7516_A3_PLAINTEXT, kek, "A128KW", A3_ENCRYPT)
                    check(jweDecryptCompact(jwe, RFC7516_A3_KEY, A3_DECRYPT).plaintext.contentEquals(RFC7516_A3_PLAINTEXT)) { "encrypt round trip" }
                    // RFC 7519 §3.1, §5.2, §7.
                    val jwt = jwtSignWithKey("""{"iss":"joe","exp":1300819380}""", hmac, JWT_SIGN)
                    check(jwtVerifyWithKey(jwt, hmac, JWT_OPTIONS).claims == jwtVerify(jwt, RFC7515_A1_KEY, JWT_OPTIONS).claims) { "JWT round trip" }
                    check(jwtVerifyWithKeySet(RFC7515_A1_JWS, set, JWT_OPTIONS).keyIndex == 0u) { "JWT with a key set" }
                    val inner = jwtDecryptNestedWithKey(nested, kek, A3_DECRYPT, hmac, JWT_OPTIONS).inner
                    check(inner.claims == jwtDecryptNested(nested, RFC7516_A3_KEY, A3_DECRYPT, RFC7515_A1_KEY, JWT_OPTIONS).inner.claims) { "nested JWT" }
                    check(jwtDecryptNestedWithKeySet(nested, kek, A3_DECRYPT, set, JWT_OPTIONS).inner.keyIndex == 0u) { "nested JWT with a set" }
                }
            }
        }
    }

    private fun allowListsStay() {
        Key.fromJwk(RFC7515_A1_KEY).use { hmac ->
            // RFC 8725 §3.1, ADR 0075 §3: the key adds no algorithm to the allow-list.
            expectCode("AlgorithmNotAllowed", "HS256 outside [HS384]") { jwsVerifyCompactWithKey(RFC7515_A1_JWS, hmac, JwsVerifyOptions(allowedAlgs = listOf("HS384"))) }
            val unsecured = "eyJhbGciOiJub25lIn0." + RFC7515_A1_JWS.split('.')[1] + "."
            for (allowed in listOf(listOf("HS256"), listOf("none"))) {
                val text = failure { jwsVerifyCompact(unsecured, RFC7515_A1_KEY, JwsVerifyOptions(allowedAlgs = allowed)) }
                val keyed = failure { jwsVerifyCompactWithKey(unsecured, hmac, JwsVerifyOptions(allowedAlgs = allowed)) }
                check(keyed == text) { "alg none with $allowed: key objects give $keyed, JWK text $text" }
            }
        }
        Key.fromJwk(RFC7516_A3_KEY).use { kek ->
            expectCode("AlgorithmNotAllowed", "A128CBC-HS256 outside [A256GCM]") {
                jweDecryptCompactWithKey(RFC7516_A3_JWE, kek, JweDecryptOptions(allowedAlgs = listOf("A128KW"), allowedEnc = listOf("A256GCM")))
            }
        }
    }

    // --- Release (ADR 0076 §3, ADR 0080 §5) ------------------------------------------------------

    private fun useAfterClose() {
        val key = Key.fromJwk(RFC7515_A1_KEY)
        val live = Key.fromJwk(RFC7516_A3_KEY)
        val set = KeySet.fromJwks(A1_SET)
        key.close()
        set.close()
        val cases: List<Pair<String, () -> Any?>> = listOf(
            "alg" to { key.alg() },
            "kty" to { key.kty() },
            "crv" to { key.crv() },
            "kid" to { key.kid() },
            "isPrivate" to { key.isPrivate() },
            "publicJwk" to { key.publicJwk() },
            "thumbprint" to { key.thumbprint() },
            "jwsSignCompactWithKey" to { jwsSignCompactWithKey(A1_PAYLOAD, key, A1_SIGN) },
            "jwsVerifyCompactWithKey" to { jwsVerifyCompactWithKey(RFC7515_A1_JWS, key, HS256) },
            "jwsVerifyJsonWithKey" to { jwsVerifyJsonWithKey("{}", key, HS256) },
            "jweEncryptCompactWithKey" to { jweEncryptCompactWithKey(RFC7516_A3_PLAINTEXT, key, "A128KW", A3_ENCRYPT) },
            "jweDecryptCompactWithKey" to { jweDecryptCompactWithKey(RFC7516_A3_JWE, key, A3_DECRYPT) },
            "jweDecryptJsonWithKey" to { jweDecryptJsonWithKey(RFC7516_A5_JWE, key, A3_DECRYPT) },
            "jwtSignWithKey" to { jwtSignWithKey("{}", key, JWT_SIGN) },
            "jwtVerifyWithKey" to { jwtVerifyWithKey(RFC7515_A1_JWS, key, JWT_OPTIONS) },
            "jwtVerifyWithKeySet" to { jwtVerifyWithKeySet(RFC7515_A1_JWS, set, JWT_OPTIONS) },
            "jwtDecryptNestedWithKey (decrypt key)" to { jwtDecryptNestedWithKey(nested, key, A3_DECRYPT, live, JWT_OPTIONS) },
            "jwtDecryptNestedWithKey (verify key)" to { jwtDecryptNestedWithKey(nested, live, A3_DECRYPT, key, JWT_OPTIONS) },
            "jwtDecryptNestedWithKeySet (decrypt key)" to { KeySet.fromJwks(A1_SET).use { jwtDecryptNestedWithKeySet(nested, key, A3_DECRYPT, it, JWT_OPTIONS) } },
            "jwtDecryptNestedWithKeySet (set)" to { jwtDecryptNestedWithKeySet(nested, live, A3_DECRYPT, set, JWT_OPTIONS) },
        )
        for ((what, call) in cases) {
            val error = try {
                call()
                throw AssertionError("$what: succeeded after close()")
            } catch (e: PolyjoseException.InvalidKey) {
                e
            }
            check(error.message.orEmpty().contains("key was released")) { "$what: ${error.message}" }
        }
        check(live.kty() == "oct") { "the other key was released too" }
        live.close()
    }

    /**
     * ADR 0075 §3, RFC 8725 §3.1: a key bound to one algorithm, by `Key.fromJwk(jwk, alg)`, refuses
     * every other algorithm with the code of the same JWK carrying that `alg` member.
     */
    private fun boundKeyRefusesOtherAlgs() {
        fun withAlg(jwk: String, alg: String) = JSONObject(jwk).put("alg", alg).toString()
        val hs256Twin = withAlg(RFC7515_A1_KEY, "HS256")
        Key.fromJwk(RFC7515_A1_KEY, "HS256").use { bound ->
            val sign384 = JwsSignOptions(protectedHeader = """{"alg":"HS384"}""")
            val twin = failure { jwsSignCompact(A1_PAYLOAD, hs256Twin, sign384) }
            val keyed = failure { jwsSignCompactWithKey(A1_PAYLOAD, bound, sign384) }
            check(twin == "KeyAlgorithmMismatch" && keyed == twin) { "HS256-bound key signs HS384: key object $keyed, JWK text $twin" }
            val jwt = failure { jwtSignWithKey("{}", bound, JwtSignOptions(alg = "HS384")) }
            check(jwt == "KeyAlgorithmMismatch") { "HS256-bound key signs a JWT as HS384: $jwt" }
            check(jwsSignCompactWithKey(A1_PAYLOAD, bound, A1_SIGN) == RFC7515_A1_JWS) { "the bound algorithm itself must work" }
        }
        // Verifying: the token says HS256, the allow-list allows it, the key is bound to HS384.
        val hs384 = withAlg(RFC7515_A1_KEY, "HS384")
        Key.fromJwk(RFC7515_A1_KEY, "HS384").use { bound ->
            val twin = failure { jwsVerifyCompact(RFC7515_A1_JWS, hs384, HS256) }
            val keyed = failure { jwsVerifyCompactWithKey(RFC7515_A1_JWS, bound, HS256) }
            check(keyed == twin && keyed != "") { "HS384-bound key verifies an HS256 token: key object $keyed, JWK text $twin" }
            val jwt = failure { jwtVerifyWithKey(RFC7515_A1_JWS, bound, JWT_OPTIONS) }
            check(jwt == twin) { "JWT: $jwt, expected $twin" }
        }
        // Encrypting: a key bound to A128KW does not serve A256KW.
        Key.fromJwk(RFC7516_A3_KEY, "A128KW").use { bound ->
            val twin = failure { jweEncryptCompact(RFC7516_A3_PLAINTEXT, JweEncryptOptions(enc = "A128CBC-HS256", recipients = listOf(JweRecipient(alg = "A256KW", key = withAlg(RFC7516_A3_KEY, "A128KW"))))) }
            val keyed = failure { jweEncryptCompactWithKey(RFC7516_A3_PLAINTEXT, bound, "A256KW", A3_ENCRYPT) }
            check(keyed == twin) { "A128KW-bound key encrypts as A256KW: key object $keyed, JWK text $twin" }
        }
    }

    /**
     * ADR 0076 §3, §8: `close()` called by 8 threads at once on one `Key` and one `KeySet`
     * throws nothing, and afterwards every use is `InvalidKey`; then a `KeySet` closed during 8
     * threads of `jwtVerifyWithKeySet` gives each call the right result or `InvalidKey`.
     */
    private fun concurrentCloseOfSameObject() {
        repeat(100) { round ->
            val key = Key.fromJwk(RFC7515_A1_KEY)
            val set = KeySet.fromJwks(A1_SET)
            val start = CyclicBarrier(8)
            val failures = java.util.Collections.synchronizedList(mutableListOf<String>())
            (0 until 8).map {
                Thread {
                    try {
                        start.await()
                        key.close()
                        set.close()
                    } catch (e: Throwable) {
                        failures += "round $round: $e"
                    }
                }.apply { start() }
            }.forEach { it.join() }
            check(failures.isEmpty()) { failures.joinToString("\n") }
            expectCode("InvalidKey", "round $round key after the closes") { key.kty() }
            expectCode("InvalidKey", "round $round set after the closes") { jwtVerifyWithKeySet(RFC7515_A1_JWS, set, JWT_OPTIONS) }
        }
        repeat(100) { round ->
            val set = KeySet.fromJwks(A1_SET)
            val start = CyclicBarrier(9)
            val failures = java.util.Collections.synchronizedList(mutableListOf<String>())
            val threads = (0 until 8).map {
                Thread {
                    try {
                        start.await()
                        var released = false
                        repeat(25) {
                            try {
                                val verified = jwtVerifyWithKeySet(RFC7515_A1_JWS, set, JWT_OPTIONS)
                                check(!released) { "a call succeeded after one saw the release" }
                                check(verified.alg == "HS256") { "wrong result" }
                            } catch (e: PolyjoseException.InvalidKey) {
                                released = true
                            }
                        }
                    } catch (e: Throwable) {
                        failures += "round $round: $e"
                    }
                }.apply { start() }
            }
            start.await()
            Thread.yield()
            set.close()
            threads.forEach { it.join() }
            check(failures.isEmpty()) { failures.joinToString("\n") }
        }
    }

    /**
     * ADR 0080 §2: the generated handle is not API. Every declared field of `Key` and `KeySet` is
     * private, no public member is named `handle`, and the constructors are private (`fromJwk` and
     * `fromJwks` are the only way in).
     */
    private fun handleIsNotPublic() {
        for (type in listOf(Key::class.java, KeySet::class.java)) {
            for (field in type.declaredFields) {
                check(java.lang.reflect.Modifier.isPrivate(field.modifiers) || field.name == "Companion") { "${type.simpleName}.${field.name} is not private" }
            }
            for (method in type.methods) {
                check(method.name != "getHandle" && method.name != "handle") { "${type.simpleName}.${method.name} is public" }
                check(method.returnType.simpleName !in setOf("KeyHandle", "KeySetHandle") || method.name.contains('$')) { "${type.simpleName}.${method.name} returns a handle" }
            }
            check(type.constructors.none { java.lang.reflect.Modifier.isPublic(it.modifiers) && it.parameterTypes.none { p -> p.name == "kotlin.jvm.internal.DefaultConstructorMarker" } }) {
                "${type.simpleName} has a public constructor"
            }
        }
    }

    private fun closeIsIdempotent() {
        val key = Key.fromJwk(RFC7515_A1_KEY)
        key.close()
        key.close()
        expectCode("InvalidKey", "after two close()") { key.kty() }
        val used = Key.fromJwk(RFC7515_A1_KEY).use { it.also { k -> check(k.kty() == "oct") { "inside use {}" } } }
        used.close()
        expectCode("InvalidKey", "close() after use {}") { jwsSignCompactWithKey(A1_PAYLOAD, used, A1_SIGN) }
        KeySet.fromJwks(A1_SET).apply { close(); close() }
    }

    /**
     * ADR 0076 §3, §8, ADR 0080 §5: 8 threads sign and verify with one key while the test thread
     * closes it. A call gives the correct result or `InvalidKey`, never another error (no
     * `IllegalStateException`) or a crash, and once a thread has seen `InvalidKey` every later call
     * of that thread gives it too.
     */
    private fun closeDuringConcurrentUse() {
        repeat(100) { round ->
            val key = Key.fromJwk(RFC7515_A1_KEY)
            val start = CyclicBarrier(9)
            val failures = java.util.Collections.synchronizedList(mutableListOf<String>())
            val threads = (0 until 8).map { t ->
                Thread {
                    try {
                        start.await()
                        var released = false
                        repeat(25) {
                            for (sign in listOf(true, false)) {
                                try {
                                    if (sign) {
                                        check(jwsSignCompactWithKey(A1_PAYLOAD, key, A1_SIGN) == RFC7515_A1_JWS) { "wrong token" }
                                    } else {
                                        check(jwsVerifyCompactWithKey(RFC7515_A1_JWS, key, HS256).payload.contentEquals(A1_PAYLOAD)) { "wrong payload" }
                                    }
                                    check(!released) { "a call succeeded after one saw the release" }
                                } catch (e: PolyjoseException.InvalidKey) {
                                    released = true
                                }
                            }
                        }
                    } catch (e: Throwable) {
                        failures += "round $round thread $t: $e"
                    }
                }.apply { start() }
            }
            start.await()
            Thread.yield()
            key.close()
            threads.forEach { it.join() }
            check(failures.isEmpty()) { failures.joinToString("\n") }
            expectCode("InvalidKey", "round $round after the threads") { key.kty() }
        }
    }

    /**
     * ADR 0080 §2, §5: keys that are never closed, and keys passed only as temporaries to a
     * `…WithKey` call (`jwsVerifyCompactWithKey(t, Key.fromJwk(j), o)`), under a thread that keeps
     * calling `System.gc()`: no crash and no failed call; a `WeakReference` to every wrapper and
     * every handle is cleared; and native memory stays flat, so the handles' cleaner freed the Rust
     * objects (the wrapper never destroys its handle, so `uniffiIsDestroyed` cannot show it). The
     * bound is self-calibrated: the native bytes of 100 live keys give a per-key cost, and what is
     * left after the 10,000 must be under 10% of what they would hold if none was freed. With no
     * [nativeBytes] (a host without allocator statistics, see [KeyObjectChecks]) the byte bound is
     * skipped, and the log line says so; the collection of every wrapper and handle is still checked.
     */
    private fun gcFreesUnclosedKeys(nativeBytes: (() -> Long)?, log: (String) -> Unit) {
        // An ML-DSA-65 private key holds its expanded signing key (ADR 0078 §6): tens of KiB, so a
        // leak of the 5,000 built here would show far above the allocator's noise.
        val big = jwkGenerateForAlg("ML-DSA-65")
        val ec = jwkGenerateForAlg("ES256")
        val ecPublic = jwkToPublic(ec)
        val ecToken = jwsSignCompact(A1_PAYLOAD, ec, JwsSignOptions(protectedHeader = """{"alg":"ES256"}"""))
        val es256 = JwsVerifyOptions(allowedAlgs = listOf("ES256"))
        log("key objects: the handles' cleaner is ${UniffiLib.CLEANER.javaClass.simpleName}")

        repeat(500) { Key.fromJwk(big).kty() }
        drain()
        // Without allocator statistics there is no baseline: limit stays Long.MAX_VALUE, so only the
        // collection below decides, and the log line after it names what did not run.
        var baseline = 0L
        var perKey = 0L
        if (nativeBytes != null) {
            baseline = settled(nativeBytes)
            val held = List(100) { Key.fromJwk(big) }
            perKey = (nativeBytes() - baseline) / held.size
            held.forEach { it.close() }
            check(perKey > 16 * 1024) { "100 live ML-DSA-65 keys hold only $perKey native bytes each; the check would not see a leak" }
        }

        val wrappers = ArrayList<WeakReference<Any>>(10_000)
        val handles = ArrayList<WeakReference<Any>>(10_000)
        val stop = AtomicBoolean(false)
        val pressure = Thread {
            while (!stop.get()) {
                System.gc()
                Thread.sleep(1)
            }
        }.apply { start() }
        // The keys are made on a worker thread that has ended before the collection below, so no
        // stale register of a live frame can still hold the last one.
        var failure: Throwable? = null
        val worker = Thread {
            try {
                makeKeys(big, ecPublic, ecToken, es256, wrappers, handles)
            } catch (e: Throwable) {
                failure = e
            }
        }
        try {
            worker.start()
            worker.join()
        } finally {
            stop.set(true)
            pressure.join()
        }
        failure?.let { throw AssertionError("making the 10,000 keys failed: $it", it) }
        val limit = if (nativeBytes != null) baseline + perKey * 500 else Long.MAX_VALUE
        var rounds = 0
        while ((wrappers.any { it.get() != null } || handles.any { it.get() != null } || (nativeBytes != null && nativeBytes() > limit)) && rounds < 500) {
            drain()
            rounds++
        }
        check(wrappers.none { it.get() != null }) { "${wrappers.count { it.get() != null }} of 10,000 wrappers were not collected" }
        check(handles.none { it.get() != null }) { "${handles.count { it.get() != null }} of 10,000 handles were not collected" }
        if (nativeBytes == null) {
            log(
                "key objects: all 10,000 wrappers and handles were collected; the native-bytes bound did NOT run " +
                    "(no allocator statistics on this host), so the cleaner's frees are not measured here",
            )
            return
        }
        val after = settled(nativeBytes)
        log(
            "key objects: native bytes ${baseline / 1024} KiB before, ${after / 1024} KiB after 10,000 keys " +
                "(${perKey / 1024} KiB per live ML-DSA-65 key; a leak of the 5,000 would be ${perKey * 5_000 / 1024} KiB)",
        )
        check(after <= limit) { "native memory grew from $baseline to $after bytes over 10,000 dropped keys (limit $limit)" }
    }

    /** Half the keys built and dropped unclosed, half passed only as temporary arguments. */
    private fun makeKeys(
        big: String,
        ecPublic: String,
        ecToken: String,
        es256: JwsVerifyOptions,
        wrappers: MutableList<WeakReference<Any>>,
        handles: MutableList<WeakReference<Any>>,
    ) {
        for (i in 0 until 10_000) {
            if (i % 2 == 0) {
                val key = Key.fromJwk(big)
                wrappers += WeakReference(key)
                handles += WeakReference(key.handle)
                check(key.kty() == "AKP") { "kty" }
            } else {
                // The key is only a temporary argument: nothing but the call keeps it reachable.
                val verified = jwsVerifyCompactWithKey(ecToken, Key.fromJwk(ecPublic).also { wrappers += WeakReference(it); handles += WeakReference(it.handle) }, es256)
                check(verified.payload.contentEquals(A1_PAYLOAD)) { "temporary key $i: wrong payload" }
            }
        }
    }

    private fun drain() {
        System.gc()
        System.runFinalization()
        Thread.sleep(20)
    }

    /** The smallest of a few readings after collections, so a transient allocation does not count. */
    private fun settled(nativeBytes: () -> Long): Long = (0 until 5).minOf { drain(); nativeBytes() }

    // --- AKP keys (RFC 9964) ---------------------------------------------------------------------

    private fun akpKeys(vectorText: (String) -> String) {
        for (n in listOf(44, 65, 87)) {
            val alg = "ML-DSA-$n"
            val verify = JSONObject(vectorText("jws-rfc9964/a1-ml-dsa-$n-verify.json")).getJSONObject("input")
            val private = JSONObject(vectorText("jwk-thumbprint/rfc9964-a1-ml-dsa-$n.json")).getJSONObject("input").getJSONObject("jwk").toString()
            val options = JwsVerifyOptions(allowedAlgs = listOf(alg))
            // RFC 9964 Appendix A.1: the RFC's JWS verifies with the printed public key and with the private one.
            for (jwk in listOf(verify.getJSONObject("key").toString(), private)) {
                Key.fromJwk(jwk).use { key ->
                    val verified = jwsVerifyCompactWithKey(verify.getString("jws"), key, options)
                    check(verified.alg == alg && verified.payload.contentEquals(jwsVerifyCompact(verify.getString("jws"), jwk, options).payload)) { "$alg: RFC signature" }
                }
            }
            Key.fromJwk(private).use { key ->
                check(key.kty() == "AKP" && key.alg() == alg && key.isPrivate()) { "$alg: metadata" }
                val token = jwsSignCompactWithKey(A1_PAYLOAD, key, JwsSignOptions(protectedHeader = """{"alg":"$alg"}"""))
                check(jwsVerifyCompact(token, jwkToPublic(private), options).payload.contentEquals(A1_PAYLOAD)) { "$alg: JWS round trip" }
                val jwt = jwtSignWithKey("""{"sub":"akp"}""", key, JwtSignOptions(alg = alg))
                check(jwtVerify(jwt, jwkToPublic(private), JwtVerifyOptions(allowedAlgs = listOf(alg), now = BEFORE_EXP, allowMissingExp = true)).alg == alg) { "$alg: JWT round trip" }
                // RFC 9964 §3: AKP serves no JWE algorithm, with the code of the JWK path.
                val text = failure { jweEncryptCompact(A1_PAYLOAD, JweEncryptOptions(enc = "A256GCM", recipients = listOf(JweRecipient(alg = "ECDH-ES", key = private)))) }
                val keyed = failure { jweEncryptCompactWithKey(A1_PAYLOAD, key, "ECDH-ES", JweEncryptWithKeyOptions(enc = "A256GCM")) }
                check(keyed == text) { "$alg for JWE: key objects give $keyed, JWK text $text" }
            }
        }
    }

    // --- Platform keys (ADR 0075 §4) -------------------------------------------------------------

    private fun platformKeyPublicJwk() {
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val platformKey = PlatformKeyChecks.SoftKey(pair, listOf("ES256"))
        val token = jwsSignCompactWithPlatformKey(A1_PAYLOAD, platformKey, JwsSignOptions(protectedHeader = """{"alg":"ES256"}"""))
        Key.fromJwk(platformKey.publicJwk()).use { key ->
            check(!key.isPrivate()) { "the platform key's public JWK built a private key" }
            check(jwsVerifyCompactWithKey(token, key, JwsVerifyOptions(allowedAlgs = listOf("ES256"))).payload.contentEquals(A1_PAYLOAD)) { "platform signature" }
        }
    }

    // --- Secrets (ADR 0076 §6, ADR 0065 rule) ----------------------------------------------------

    private const val MARKER = "pjKeyObjSecretMarker7f3a"

    /**
     * No key object prints a secret: the default `toString()` of `Key`, `KeySet` and their
     * handles holds no key member, and no error from a call with a marked key shows the marker.
     * The markers are in an `oct` key's `k`, a P-256 key's `d` (a real private key, its `d` the
     * secret looked for) and an AKP key's `priv`.
     */
    private fun noSecretShown() {
        val octSecret = MARKER + "A".repeat(43 - MARKER.length)
        val oct = """{"kty":"oct","k":"$octSecret"}"""
        val ec = jwkGenerateForAlg("ES256")
        val akp = jwkGenerateForAlg("ML-DSA-44")
        val secrets = listOf(oct to octSecret, ec to JSONObject(ec).getString("d"), akp to JSONObject(akp).getString("priv"))
        for ((jwk, secret) in secrets) {
            val key = Key.fromJwk(jwk)
            val printed = listOf(key.toString(), "$key", key.handle.toString())
            check(printed.none { it.contains(secret) || it.contains(MARKER) }) { "a printed key shows its secret: $printed" }
            check(key.toString().startsWith("dev.polyjose.Key@")) { "Key.toString() is not the default object form: $key" }
            val calls: List<Pair<String, () -> Any?>> = listOf(
                "bound to an algorithm it cannot serve" to { Key.fromJwk(jwk, "RSA-OAEP-256") },
                "sign under PS256" to { jwsSignCompactWithKey(A1_PAYLOAD, key, JwsSignOptions(protectedHeader = """{"alg":"PS256"}""")) },
                "after close()" to { key.close(); key.kty() },
            )
            for ((what, call) in calls) {
                val error = try {
                    call()
                    throw AssertionError("$what: succeeded")
                } catch (e: PolyjoseException) {
                    e
                }
                for (rendered in listOf(error.code(), error.message.orEmpty(), error.toString(), error.localizedMessage.orEmpty())) {
                    check(!rendered.contains(secret) && !rendered.contains(MARKER)) { "$what (${error.code()}): the error shows the secret" }
                }
            }
        }
        val set = KeySet.fromJwks("""{"keys":[$oct]}""")
        check(!set.toString().contains(MARKER) && !set.handle.toString().contains(MARKER)) { "a printed KeySet shows a secret" }
        set.close()
    }

    // --- Helpers ---------------------------------------------------------------------------------

    /** The code of the call's `PolyjoseException`. */
    private fun failure(call: () -> Any?): String = try {
        call()
        throw AssertionError("succeeded, expected an error")
    } catch (e: PolyjoseException) {
        e.code()
    }

    private fun expectCode(code: String, what: String, call: () -> Any?) {
        val got = try {
            call()
            throw AssertionError("$what: succeeded, expected $code")
        } catch (e: PolyjoseException) {
            e.code()
        }
        check(got == code) { "$what: $got, expected $code" }
    }
}
