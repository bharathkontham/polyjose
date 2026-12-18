package dev.polyjose.mldsa

import dev.polyjose.JwsSignOptions
import dev.polyjose.JwsSigner
import dev.polyjose.JwsVerifyOptions
import dev.polyjose.JwtSignOptions
import dev.polyjose.JwtVerifyOptions
import dev.polyjose.JwkSelector
import dev.polyjose.Key
import dev.polyjose.PolyjoseException
import dev.polyjose.base64urlDecode
import dev.polyjose.base64urlEncode
import dev.polyjose.jwkGenerateForAlg
import dev.polyjose.jwkParse
import dev.polyjose.jwkThumbprint
import dev.polyjose.jwkToPem
import dev.polyjose.jwkToPublic
import dev.polyjose.jwksSelect
import dev.polyjose.jwsSignCompact
import dev.polyjose.jwsSignFlattened
import dev.polyjose.jwsSignCompactWithKey
import dev.polyjose.jwsVerifyCompact
import dev.polyjose.jwsVerifyCompactWithKey
import dev.polyjose.jwtSign
import dev.polyjose.jwtSignWithKey
import dev.polyjose.jwtVerify
import dev.polyjose.jwtVerifyWithJwks
import org.json.JSONObject

/**
 * ML-DSA (RFC 9964) through the generated Kotlin (ADR 0078 §8):
 * the existing algorithm-agnostic operations carry `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` with
 * AKP keys, with no binding change. Shared by `:polyjose-jvm`'s `MlDsaTest` (JUnit 5, host JVM)
 * and `:polyjose`'s `MlDsaInstrumentedTest` (the emulator), both against the release-built native
 * library. Plain Kotlin and `org.json` only, no test framework (shared-test/README.md). Each check
 * is a name and a function that throws on failure.
 */
object MlDsaChecks {
    /** The three ML-DSA parameter sets of RFC 9964 §2 (FIPS 204 Table 1), as JOSE `alg` names. */
    val ALGS = listOf("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")

    /** The smallest thread stack the platforms hand out by default (Apple secondary threads). */
    const val SMALL_STACK_BYTES = 512L * 1024

    /**
     * Every check, by name. [vectorText] returns the text of a file under `conformance/vectors/`
     * by its `/`-separated path (the JVM reads the checkout, Android the test APK's assets); [log]
     * writes a line to the test log (standard output on the JVM, logcat on the device).
     */
    fun all(vectorText: (String) -> String, log: (String) -> Unit = ::println): List<Pair<String, () -> Unit>> = listOf(
        "ML-DSA-44/65/87: generate, compact sign, verify with the public JWK" to ::generateSignVerify,
        "ML-DSA-44/65/87: JWT verified with a JWK Set of EC, AKP and OKP keys reports the AKP index" to ::jwtWithMixedSet,
        "ML-DSA-44/65/87: a priv of the wrong length is InvalidKey" to ::wrongLengthPriv,
        "RFC 9964 A.1: each key's thumbprint is its kid" to { rfc9964Thumbprints(vectorText) },
        "ML-DSA-87: generate, sign and verify on a 512 KiB thread" to ::mlDsa87OnSmallStack,
        "ML-DSA-87: a key object built, used and closed on a 512 KiB thread" to { mlDsa87KeyObjectOnSmallStack(log) },
        "a marked AKP priv appears in no error and no printed record" to ::markedPrivIsNeverShown,
    )

    private val PAYLOAD = "polyjose ML-DSA".toByteArray()
    private const val CLAIMS = """{"sub":"mldsa","exp":4000000000}"""
    private const val NOW = 2_000_000_000L

    /** RFC 9964 §3, FIPS 204 Table 2: the octets of `pub` per parameter set; `priv` is the 32-octet seed (§4). */
    private val PUB_OCTETS = mapOf("ML-DSA-44" to 1312, "ML-DSA-65" to 1952, "ML-DSA-87" to 2592)

    private fun header(alg: String) = JwsSignOptions(protectedHeader = """{"alg":"$alg"}""")

    /** Generates [alg]'s key (ADR 0078 §7), signs a compact JWS (RFC 7515 §7.1) and verifies it with the public form. */
    private fun signAndVerify(alg: String) {
        val key = jwkGenerateForAlg(alg)
        val jwk = JSONObject(key)
        check(members(jwk).keys == setOf("kty", "alg", "pub", "priv")) { "$alg: generated members ${members(jwk).keys}" }
        check(jwk.getString("kty") == "AKP" && jwk.getString("alg") == alg) { "$alg: generated kty/alg ${jwk.getString("kty")}/${jwk.getString("alg")}" }
        val token = jwsSignCompact(PAYLOAD, key, header(alg))
        val public = jwkToPublic(key)
        check(!JSONObject(public).has("priv")) { "$alg: the public form keeps priv" }
        val verified = jwsVerifyCompact(token, public, JwsVerifyOptions(allowedAlgs = listOf(alg)))
        check(verified.alg == alg) { "$alg: verified as ${verified.alg}" }
        check(verified.payload.contentEquals(PAYLOAD)) { "$alg: the verified payload differs" }
        // A key round-trips through import (RFC 9964 §3-§4).
        check(members(JSONObject(jwkParse(key))) == members(jwk)) { "$alg: the generated key imports as a different key" }
    }

    /** A JWK's members as a map (Android's `org.json` has neither `keySet` nor `similar`). */
    private fun members(jwk: JSONObject): Map<String, Any?> = jwk.keys().asSequence().associateWith { jwk.get(it) }

    private fun generateSignVerify() {
        for (alg in ALGS) {
            signAndVerify(alg)
            val key = jwkGenerateForAlg(alg)
            val pubOctets = base64urlDecode(JSONObject(key).getString("pub")).size
            check(pubOctets == PUB_OCTETS[alg]) { "$alg: pub has $pubOctets octets" }
            check(base64urlDecode(JSONObject(key).getString("priv")).size == 32) { "$alg: priv is not 32 octets" }
            // RFC 8725 §3.1: the name must be in the allow-list.
            val token = jwsSignCompact(PAYLOAD, key, header(alg))
            val other = ALGS.first { it != alg }
            expectCode("AlgorithmNotAllowed", "$alg verified under [$other]") {
                jwsVerifyCompact(token, jwkToPublic(key), JwsVerifyOptions(allowedAlgs = listOf(other)))
            }
        }
    }

    /**
     * RFC 7517 §5: a set holds keys of several types. The JWT (RFC 7519 §7.2) verifies with the AKP
     * member at index 1 (ADR 0029, ADR 0078 §3: only an AKP key of the same `alg` serves an ML-DSA
     * name), and an ES256 JWT with the same set uses the EC member at index 0.
     */
    private fun jwtWithMixedSet() {
        val ec = jwkGenerateForAlg("ES256")
        val okp = jwkGenerateForAlg("EdDSA")
        for (alg in ALGS) {
            val akp = jwkGenerateForAlg(alg)
            val jwks = """{"keys":[${jwkToPublic(ec)},${jwkToPublic(akp)},${jwkToPublic(okp)}]}"""
            val token = jwtSign(CLAIMS, akp, JwtSignOptions(alg = alg))
            val verified = jwtVerifyWithJwks(token, jwks, JwtVerifyOptions(allowedAlgs = listOf(alg), now = NOW))
            check(verified.keyIndex == 1u) { "$alg: key index ${verified.keyIndex}, expected 1" }
            check(verified.alg == alg) { "$alg: verified as ${verified.alg}" }
            check(JSONObject(verified.claims).getString("sub") == "mldsa") { "$alg: claims ${verified.claims}" }
            val es256 = jwtSign(CLAIMS, ec, JwtSignOptions(alg = "ES256"))
            val byEc = jwtVerifyWithJwks(es256, jwks, JwtVerifyOptions(allowedAlgs = listOf("ES256", alg), now = NOW))
            check(byEc.keyIndex == 0u) { "ES256 beside $alg: key index ${byEc.keyIndex}, expected 0" }
        }
    }

    /** RFC 9964 §4, ADR 0078 §2: `priv` is the 32-octet seed; 31 or 33 octets is `InvalidKey`, at import and at sign. */
    private fun wrongLengthPriv() {
        for (alg in ALGS) {
            val jwk = JSONObject(jwkGenerateForAlg(alg))
            for (octets in listOf(31, 33)) {
                val bad = JSONObject(jwk.toString()).put("priv", base64urlEncode(ByteArray(octets) { 7 })).toString()
                expectCode("InvalidKey", "$alg with a $octets-octet priv: import") { jwkParse(bad) }
                expectCode("InvalidKey", "$alg with a $octets-octet priv: sign") { jwsSignCompact(PAYLOAD, bad, header(alg)) }
            }
        }
    }

    /**
     * RFC 9964 §6, Appendix A.1: the thumbprint (RFC 7638) of each private key, and of its public
     * form, is its printed `kid` (`jwk-thumbprint/rfc9964-a1-ml-dsa-*.json`).
     */
    private fun rfc9964Thumbprints(vectorText: (String) -> String) {
        for (n in listOf(44, 65, 87)) {
            val vector = JSONObject(vectorText("jwk-thumbprint/rfc9964-a1-ml-dsa-$n.json"))
            val jwk = vector.getJSONObject("input").getJSONObject("jwk")
            val kid = jwk.getString("kid")
            check(kid == vector.getJSONObject("expect").getString("thumbprint")) { "ML-DSA-$n: the vector's kid is not its thumbprint" }
            val key = jwk.toString()
            check(jwkThumbprint(key, null) == kid) { "ML-DSA-$n: the private key's thumbprint is not its kid" }
            check(jwkThumbprint(jwkToPublic(key), null) == kid) { "ML-DSA-$n: the public form's thumbprint is not its kid" }
        }
    }

    /**
     * ML-DSA-87, the largest parameter set, generates, signs and verifies on a thread
     * with a 512 KiB stack (`Thread(null, r, "mldsa", 512 * 1024)`); the native call runs on that
     * thread's stack. A crash here is a blocking finding, never a skip.
     */
    private fun mlDsa87OnSmallStack() {
        var failure: Throwable? = null
        val thread = Thread(null, {
            try {
                signAndVerify("ML-DSA-87")
            } catch (e: Throwable) {
                failure = e
            }
        }, "mldsa", SMALL_STACK_BYTES)
        thread.start()
        thread.join()
        failure?.let { throw AssertionError("ML-DSA-87 on a ${SMALL_STACK_BYTES / 1024} KiB thread failed: $it", it) }
    }

    /**
     * ML-DSA-87 through a key object (ADR 0075, ADR 0076) on a thread with a 512 KiB stack:
     * `Key.fromJwk` of a private JWK, `jwsSignCompactWithKey`, `jwtSignWithKey`, then
     * `jwsVerifyCompactWithKey` twice with the same key (the first verification of a reused key
     * may build what later ones reuse, ADR 0081 §6), then `close()`; every native call runs on that
     * thread's stack. The log line names the thread's stack size. A crash is a blocking finding.
     */
    private fun mlDsa87KeyObjectOnSmallStack(log: (String) -> Unit) {
        val jwk = jwkGenerateForAlg("ML-DSA-87")
        val public = jwkToPublic(jwk)
        var failure: Throwable? = null
        val thread = Thread(null, {
            try {
                val key = Key.fromJwk(jwk)
                val token = jwsSignCompactWithKey(PAYLOAD, key, header("ML-DSA-87"))
                val jwt = jwtSignWithKey(CLAIMS, key, JwtSignOptions(alg = "ML-DSA-87"))
                val options = JwsVerifyOptions(allowedAlgs = listOf("ML-DSA-87"))
                repeat(2) { round ->
                    val verified = jwsVerifyCompactWithKey(token, key, options)
                    check(verified.payload.contentEquals(PAYLOAD)) { "verification ${round + 1}: the payload differs" }
                }
                key.close()
                check(jwtVerify(jwt, public, JwtVerifyOptions(allowedAlgs = listOf("ML-DSA-87"), now = NOW)).alg == "ML-DSA-87") { "the JWT does not verify" }
            } catch (e: Throwable) {
                failure = e
            }
        }, "mldsa-key", SMALL_STACK_BYTES)
        thread.start()
        thread.join()
        failure?.let { throw AssertionError("ML-DSA-87 key object on a ${SMALL_STACK_BYTES / 1024} KiB thread failed: $it", it) }
        log("ML-DSA-87 key object: fromJwk, sign, JWT sign, verify twice, close on a ${SMALL_STACK_BYTES / 1024} KiB thread (\"${thread.name}\"): passed")
    }

    /**
     * ADR 0030 §5, ADR 0065, ADR 0078 §6: an AKP private key's `priv` never shows in an error's
     * `code()`, `message`, `localizedMessage` or `toString()`, nor in a printed `JwsSigner`.
     * - A marked `priv` (43 base64url characters, 32 octets) that does not derive the key's `pub`
     *   (`InvalidKey`, RFC 9964 §4) through every operation that takes a key.
     * - A valid generated key, whose real `priv` is the marker, through calls that fail after the
     *   import: an `alg` of another parameter set (`KeyAlgorithmMismatch`, ADR 0078 §3), a JWT
     *   `alg` of another family, a key with no PEM form.
     */
    private fun markedPrivIsNeverShown() {
        val valid = jwkGenerateForAlg("ML-DSA-44")
        val pub = JSONObject(valid).getString("pub")
        val marked = """{"kty":"AKP","alg":"ML-DSA-44","pub":"$pub","priv":"$MARKER${"A".repeat(22)}"}"""
        val markedCases: List<Pair<String, () -> Any>> = listOf(
            "import" to { jwkParse(marked) },
            "public form" to { jwkToPublic(marked) },
            "thumbprint" to { jwkThumbprint(marked, null) },
            "sign compact" to { jwsSignCompact(PAYLOAD, marked, header("ML-DSA-44")) },
            "sign flattened" to { jwsSignFlattened(PAYLOAD, JwsSigner(key = marked, protectedHeader = """{"alg":"ML-DSA-44"}"""), false) },
            "jwt sign" to { jwtSign(CLAIMS, marked, JwtSignOptions(alg = "ML-DSA-44")) },
            "jwks select" to { jwksSelect("""{"keys":[$marked]}""", JwkSelector(alg = "ML-DSA-44")) },
        )
        assertNoSecretInErrors(MARKER, markedCases)
        expectCode("InvalidKey", "the marked key") { jwkParse(marked) }

        val priv = JSONObject(valid).getString("priv")
        val token = jwsSignCompact(PAYLOAD, valid, header("ML-DSA-44"))
        val validCases: List<Pair<String, () -> Any>> = listOf(
            "sign under ML-DSA-65" to { jwsSignCompact(PAYLOAD, valid, header("ML-DSA-65")) },
            "verify under ML-DSA-65" to { jwsVerifyCompact(token, valid, JwsVerifyOptions(allowedAlgs = listOf("ML-DSA-65"))) },
            "jwt sign ES256" to { jwtSign(CLAIMS, valid, JwtSignOptions(alg = "ES256")) },
            "to PEM" to { jwkToPem(valid, "pkcs8") },
        )
        assertNoSecretInErrors(priv, validCases)

        for ((what, key) in listOf("marked" to marked, "valid" to valid)) {
            val printed = JwsSigner(key = key).toString()
            val secret = JSONObject(key).getString("priv")
            check(!printed.contains(secret)) { "JwsSigner with the $what AKP key prints its priv" }
            check(printed.contains("key=<redacted, ${key.toByteArray(Charsets.UTF_8).size} bytes>")) { "JwsSigner with the $what AKP key: $printed" }
        }
    }

    private const val MARKER = "pj-SECRET-marker-7f3a"

    private fun assertNoSecretInErrors(secret: String, cases: List<Pair<String, () -> Any>>) {
        for ((what, call) in cases) {
            val error = try {
                call()
                throw AssertionError("$what: the call succeeded; the marker test needs a failing call")
            } catch (e: PolyjoseException) {
                e
            }
            for (rendered in listOf(error.code(), error.message.orEmpty(), error.toString(), error.localizedMessage.orEmpty())) {
                check(!rendered.contains(secret)) { "$what (${error.code()}): the error shows the priv" }
            }
        }
    }

    private fun expectCode(code: String, what: String, call: () -> Any) {
        val error = try {
            call()
            throw AssertionError("$what: succeeded, expected $code")
        } catch (e: PolyjoseException) {
            e
        }
        check(error.code() == code) { "$what: ${error.code()}, expected $code" }
    }
}
