import Foundation
import Polyjose
import Security
import XCTest

/// The reusable key objects through the generated Swift (ADR 0075 §1-§4, ADR 0076 §3, §6;
/// ADR 0080 §4-§5), on macOS (`swift test`) and the iOS Simulator (the package scheme):
/// - `Key` and `KeySet` members, and the eleven `…WithKey` / `…WithKeySet` operations, give the
///   results of their JWK-text twins on RFC inputs (RFC 7515 Appendix A.1, RFC 7516 Appendices A.3
///   and A.5, RFC 7517 Appendix A.2, RFC 7519 §3.1, RFC 7638 §3.1, RFC 9964 Appendix A.1);
/// - verify and decrypt keep their allow-lists, and `none` is refused (RFC 8725 §3.1);
/// - `close()` (the Rust `release()`): afterwards every member and every operation given the
///   object is `PolyjoseError.InvalidKey`, never a crash; a second `close()` is a no-op; a close
///   during concurrent calls lets in-flight calls finish (ADR 0076 §3, §8);
/// - ARC frees an unclosed key on `deinit` (ADR 0076 §3);
/// - no printing path and no error text shows key material (ADR 0076 §6, ADR 0065, ADR 0030 §5).
/// The conformance key mode (conformance/README.md "Key mode") is in ``ConformanceRunner``.
final class KeyObjectTests: XCTestCase {
    // MARK: - RFC values

    /// RFC 7515 Appendix A.1 (RFC 7517 Appendix A.3): the HMAC key.
    static let rfc7515A1Key =
        #"{"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}"#
    /// RFC 7515 Appendix A.1.1: the JWS Compact Serialization (also the RFC 7519 §3.1 JWT).
    static let rfc7515A1Jws =
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    /// RFC 7515 Appendix A.1.1: `BASE64URL(UTF8(JWS Protected Header))`, kept verbatim.
    static let rfc7515A1ProtectedB64u = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"
    /// RFC 7515 Appendix A.1.1: the payload's base64url form.
    static let rfc7515A1PayloadB64u =
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
    /// RFC 7517 Appendix A.2: a P-256 private key (with `use` and `kid`).
    static let rfc7517A2P256Private =
        #"{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","d":"870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE","use":"enc","kid":"1"}"#
    /// RFC 7517 Appendix A.2: the private scalar `d` of that key.
    static let rfc7517A2D = "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE"
    /// RFC 7638 §3.1: the RSA public key of the thumbprint example, and its SHA-256 thumbprint.
    static let rfc7638Rsa =
        #"{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}"#
    static let rfc7638Thumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    /// RFC 7516 Appendix A.3.3: the A128KW key, and the A.3 compact and A.5 flattened JWEs.
    static let rfc7516A3Key = #"{"kty":"oct","k":"GawgguFyGrWKav7AX4VKUg"}"#
    static let rfc7516A3Jwe =
        "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0.6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ.AxY8DCtDaGlsbGljb3RoZQ.KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY.U0m_YmjN04DJvceFICbCVQ"
    static let rfc7516A5Jwe =
        #"{"protected":"eyJlbmMiOiJBMTI4Q0JDLUhTMjU2In0","unprotected":{"jku":"https://server.example.com/keys.jwks"},"header":{"alg":"A128KW","kid":"7"},"encrypted_key":"6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ","iv":"AxY8DCtDaGlsbGljb3RoZQ","ciphertext":"KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY","tag":"Mz-VPPyU4RlcuYv1IwIvzw"}"#
    static let rfc7516A3Plaintext = Data("Live long and prosper.".utf8)
    /// 60 s before the RFC 7519 §3.1 `exp`.
    static let beforeExp: Int64 = 1_300_819_320

    static func a1Payload() throws -> Data { try base64urlDecode(text: rfc7515A1PayloadB64u) }
    static let a1SignOptions = JwsSignOptions(protectedB64u: rfc7515A1ProtectedB64u)
    static let a3DecryptOptions = JweDecryptOptions(allowedAlgs: ["A128KW"], allowedEnc: ["A128CBC-HS256"])
    static let a3EncryptOptions = JweEncryptWithKeyOptions(enc: "A128CBC-HS256")
    static let jwtOptions = JwtVerifyOptions(allowedAlgs: ["HS256"], now: beforeExp)
    static let hs256 = JwtSignOptions(alg: "HS256")
    static var a1Jwks: String { #"{"keys":[\#(rfc7515A1Key)]}"# }

    static func verifyOptions(_ algs: [String]) -> JwsVerifyOptions { JwsVerifyOptions(allowedAlgs: algs) }

    /// The RFC 7519 §3.1 JWT encrypted to the RFC 7516 A.3 key (RFC 7519 §5.2, Appendix A.2), with
    /// JWK text (the nested encryption has no key-object form, ADR 0075 §2).
    static func nestedJwt() throws -> String {
        try jwtEncryptNested(
            signedJwt: rfc7515A1Jws,
            options: JweEncryptOptions(enc: "A128CBC-HS256", recipients: [JweRecipient(alg: "A128KW", key: rfc7516A3Key)]))
    }

    // MARK: - Helpers

    /// The `PolyjoseError` `call` throws; a success or another error fails the test.
    func polyjoseError(_ what: String, _ call: () throws -> Any, file: StaticString = #filePath, line: UInt = #line) -> PolyjoseError? {
        do {
            _ = try call()
            XCTFail("\(what): the call succeeded", file: file, line: line)
        } catch let error as PolyjoseError {
            return error
        } catch {
            XCTFail("\(what): not a PolyjoseError: \(error)", file: file, line: line)
        }
        return nil
    }

    func expectCode(_ what: String, _ code: String, _ call: () throws -> Any, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(polyjoseError(what, call, file: file, line: line)?.code(), code, what, file: file, line: line)
    }

    /// `call` is `PolyjoseError.InvalidKey` with the release detail (ADR 0076 §3).
    func expectReleased(_ what: String, _ call: () throws -> Any, file: StaticString = #filePath, line: UInt = #line) {
        guard let error = polyjoseError(what, call, file: file, line: line) else { return }
        guard case .InvalidKey = error else {
            return XCTFail("\(what): expected InvalidKey, got \(error.code())", file: file, line: line)
        }
        XCTAssertEqual(error.code(), "InvalidKey", what, file: file, line: line)
        XCTAssertTrue(error.description.contains("key was released"), "\(what): \(error.description)", file: file, line: line)
    }

    /// A vector file of the bundled corpus (conformance/vectors), parsed.
    static func vector(_ path: String) throws -> JSONValue {
        let vectors = try XCTUnwrap(Bundle.module.url(forResource: "vectors", withExtension: nil))
        return try JSONValue.parse(try Data(contentsOf: vectors.appendingPathComponent(path)))
    }

    // MARK: - Construction and members (ADR 0075 §1, §3)

    func testMembersOfAnRsaPublicKey() throws {
        let key = try Key.fromJwk(jwk: Self.rfc7638Rsa)
        XCTAssertEqual(try key.kty(), "RSA")
        XCTAssertEqual(try key.alg(), "RS256")
        XCTAssertEqual(try key.kid(), "2011-04-29")
        XCTAssertNil(try key.crv())
        XCTAssertFalse(try key.isPrivate())
        // RFC 7638 §3.1, under the default hash and named.
        XCTAssertEqual(try key.thumbprint(), Self.rfc7638Thumbprint)
        XCTAssertEqual(try key.thumbprint(hash: "SHA-256"), Self.rfc7638Thumbprint)
        XCTAssertEqual(try key.publicJwk(), try jwkToPublic(jwk: Self.rfc7638Rsa))
        expectCode("not JSON", "InvalidJson") { try Key.fromJwk(jwk: "not json") }
        expectCode("an unknown hash", "UnsupportedAlgorithm") { try key.thumbprint(hash: "MD5") }
    }

    func testMembersOfAPrivateEcKeyArePublicData() throws {
        // RFC 7517 Appendix A.2, bound to ECDH-ES (ADR 0075 §3).
        let key = try Key.fromJwk(jwk: Self.rfc7517A2P256Private, alg: "ECDH-ES")
        XCTAssertEqual(try key.kty(), "EC")
        XCTAssertEqual(try key.crv(), "P-256")
        XCTAssertEqual(try key.alg(), "ECDH-ES")
        XCTAssertEqual(try key.kid(), "1")
        XCTAssertTrue(try key.isPrivate())
        let publicJwk = try key.publicJwk()
        XCTAssertFalse(try JSONValue.parse(publicJwk).has("d"), publicJwk)
        XCTAssertFalse(publicJwk.contains(Self.rfc7517A2D))
        XCTAssertEqual(try key.thumbprint(hash: "SHA-384"), try jwkThumbprint(jwk: Self.rfc7517A2P256Private, hash: "SHA-384"))
        // Unbound, the key has no alg; an alg the key cannot serve fails at construction.
        XCTAssertNil(try Key.fromJwk(jwk: Self.rfc7517A2P256Private).alg())
        expectCode("EC key bound to HS256", "KeyAlgorithmMismatch") { try Key.fromJwk(jwk: Self.rfc7517A2P256Private, alg: "HS256") }
        expectCode("an alg polyjose lacks", "UnsupportedAlgorithm") { try Key.fromJwk(jwk: Self.rfc7517A2P256Private, alg: "ES999") }
        // RFC 7518 §6.4: an `oct` key is secret and has no public part.
        let oct = try Key.fromJwk(jwk: Self.rfc7515A1Key)
        XCTAssertTrue(try oct.isPrivate())
        expectCode("oct publicJwk", "UnsupportedAlgorithm") { try oct.publicJwk() }
    }

    func testKeySetConstruction() throws {
        XCTAssertNoThrow(try KeySet.fromJwks(jwks: #"{"keys":[]}"#))
        expectCode("no keys member", "InvalidKey") { try KeySet.fromJwks(jwks: #"{"nokeys":1}"#) }
        expectCode("not JSON", "InvalidJson") { try KeySet.fromJwks(jwks: "[") }
    }

    // MARK: - The eleven operations (ADR 0075 §2)

    func testEveryOperationGivesTheResultOfItsJwkTwin() throws {
        let hmac = try Key.fromJwk(jwk: Self.rfc7515A1Key)
        let kek = try Key.fromJwk(jwk: Self.rfc7516A3Key)
        let set = try KeySet.fromJwks(jwks: Self.a1Jwks)
        let payload = try Self.a1Payload()

        // RFC 7515 Appendix A.1: HS256 is deterministic, so equal to the RFC and to the JWK path.
        let token = try jwsSignCompactWithKey(payload: payload, key: hmac, options: Self.a1SignOptions)
        XCTAssertEqual(token, Self.rfc7515A1Jws)
        XCTAssertEqual(token, try jwsSignCompact(payload: payload, key: Self.rfc7515A1Key, options: Self.a1SignOptions))

        let verify = Self.verifyOptions(["HS256"])
        XCTAssertEqual(
            try jwsVerifyCompactWithKey(token: token, key: hmac, options: verify),
            try jwsVerifyCompact(token: token, key: Self.rfc7515A1Key, options: verify))
        let parts = Self.rfc7515A1Jws.split(separator: ".").map(String.init)
        let flattened = #"{"protected":"\#(parts[0])","payload":"\#(parts[1])","signature":"\#(parts[2])"}"#
        let json = try jwsVerifyJsonWithKey(jws: flattened, key: hmac, options: verify)
        XCTAssertEqual(json, try jwsVerifyJson(jws: flattened, key: Self.rfc7515A1Key, options: verify))
        XCTAssertEqual(json.payload, payload)
        XCTAssertEqual(json.signatureIndex, 0)

        // RFC 7516 Appendices A.3 and A.5.
        let compact = try jweDecryptCompactWithKey(token: Self.rfc7516A3Jwe, key: kek, options: Self.a3DecryptOptions)
        XCTAssertEqual(compact.plaintext, Self.rfc7516A3Plaintext)
        XCTAssertEqual(compact, try jweDecryptCompact(token: Self.rfc7516A3Jwe, key: Self.rfc7516A3Key, options: Self.a3DecryptOptions))
        let general = try jweDecryptJsonWithKey(jwe: Self.rfc7516A5Jwe, key: kek, options: Self.a3DecryptOptions)
        XCTAssertEqual(general.plaintext, Self.rfc7516A3Plaintext)
        XCTAssertEqual(general, try jweDecryptJson(jwe: Self.rfc7516A5Jwe, key: Self.rfc7516A3Key, options: Self.a3DecryptOptions))
        // Encryption is randomized (RFC 7516 §5.1): a round trip through the JWK path.
        let jwe = try jweEncryptCompactWithKey(plaintext: Self.rfc7516A3Plaintext, key: kek, alg: "A128KW", options: Self.a3EncryptOptions)
        XCTAssertEqual(jwe.split(separator: ".", omittingEmptySubsequences: false).count, 5)
        XCTAssertEqual(
            try jweDecryptCompact(token: jwe, key: Self.rfc7516A3Key, options: Self.a3DecryptOptions).plaintext, Self.rfc7516A3Plaintext)

        // RFC 7519 §3.1 and §5.2: HS256 JWTs are deterministic too.
        let claims = #"{"iss":"joe","exp":1300819380}"#
        let jwt = try jwtSignWithKey(claims: claims, key: hmac, options: Self.hs256)
        XCTAssertEqual(jwt, try jwtSign(claims: claims, key: Self.rfc7515A1Key, options: Self.hs256))
        let verified = try jwtVerifyWithKey(token: jwt, key: hmac, options: Self.jwtOptions)
        XCTAssertEqual(verified, try jwtVerify(token: jwt, key: Self.rfc7515A1Key, options: Self.jwtOptions))
        XCTAssertNil(verified.keyIndex)
        let bySet = try jwtVerifyWithKeySet(token: Self.rfc7515A1Jws, keySet: set, options: Self.jwtOptions)
        XCTAssertEqual(bySet, try jwtVerifyWithJwks(token: Self.rfc7515A1Jws, jwks: Self.a1Jwks, options: Self.jwtOptions))
        XCTAssertEqual(bySet.keyIndex, 0)

        let nested = try Self.nestedJwt()
        let one = try jwtDecryptNestedWithKey(
            token: nested, decryptKey: kek, decryptOptions: Self.a3DecryptOptions, key: hmac, options: Self.jwtOptions)
        XCTAssertEqual(
            one,
            try jwtDecryptNested(
                token: nested, decryptKey: Self.rfc7516A3Key, decryptOptions: Self.a3DecryptOptions, key: Self.rfc7515A1Key,
                options: Self.jwtOptions))
        XCTAssertTrue(one.inner.claims.contains(#""joe""#))
        let withSet = try jwtDecryptNestedWithKeySet(
            token: nested, decryptKey: kek, decryptOptions: Self.a3DecryptOptions, keySet: set, options: Self.jwtOptions)
        XCTAssertEqual(
            withSet,
            try jwtDecryptNestedWithJwks(
                token: nested, decryptKey: Self.rfc7516A3Key, decryptOptions: Self.a3DecryptOptions, jwks: Self.a1Jwks,
                options: Self.jwtOptions))
        XCTAssertEqual(withSet.inner.keyIndex, 0)
    }

    /// RFC 8725 §3.1: a key object adds no algorithm to an allow-list, and `none` is refused.
    func testVerifyKeepsItsAllowList() throws {
        let hmac = try Key.fromJwk(jwk: Self.rfc7515A1Key)
        let kek = try Key.fromJwk(jwk: Self.rfc7516A3Key)
        let set = try KeySet.fromJwks(jwks: Self.a1Jwks)
        expectCode("jws HS256 outside [HS384]", "AlgorithmNotAllowed") {
            try jwsVerifyCompactWithKey(token: Self.rfc7515A1Jws, key: hmac, options: Self.verifyOptions(["HS384"]))
        }
        expectCode("jwt HS256 outside [HS384]", "AlgorithmNotAllowed") {
            try jwtVerifyWithKey(token: Self.rfc7515A1Jws, key: hmac, options: JwtVerifyOptions(allowedAlgs: ["HS384"], now: Self.beforeExp))
        }
        expectCode("jwt set HS256 outside [HS384]", "AlgorithmNotAllowed") {
            try jwtVerifyWithKeySet(
                token: Self.rfc7515A1Jws, keySet: set, options: JwtVerifyOptions(allowedAlgs: ["HS384"], now: Self.beforeExp))
        }
        expectCode("jwe A128KW outside [A256KW]", "AlgorithmNotAllowed") {
            try jweDecryptCompactWithKey(
                token: Self.rfc7516A3Jwe, key: kek, options: JweDecryptOptions(allowedAlgs: ["A256KW"], allowedEnc: ["A128CBC-HS256"]))
        }
        // RFC 7515 Appendix A.5: an Unsecured JWS, refused with the same code as the JWK path.
        let unsecured = "eyJhbGciOiJub25lIn0.\(Self.rfc7515A1PayloadB64u)."
        for algs in [["HS256"], ["none"]] {
            let text = polyjoseError("none via JWK, \(algs)") {
                try jwsVerifyCompact(token: unsecured, key: Self.rfc7515A1Key, options: Self.verifyOptions(algs))
            }
            let object = polyjoseError("none via a key object, \(algs)") {
                try jwsVerifyCompactWithKey(token: unsecured, key: hmac, options: Self.verifyOptions(algs))
            }
            XCTAssertNotNil(object)
            XCTAssertEqual(object?.code(), text?.code(), "\(algs)")
            let jwt = polyjoseError("none JWT via a key object, \(algs)") {
                try jwtVerifyWithKey(token: unsecured, key: hmac, options: JwtVerifyOptions(allowedAlgs: algs, now: Self.beforeExp))
            }
            XCTAssertNotNil(jwt)
        }
    }

    // MARK: - Release (ADR 0076 §3, ADR 0080 §4-§5)

    func testAfterCloseEveryMemberAndEveryOperationIsInvalidKey() throws {
        let key = try Key.fromJwk(jwk: Self.rfc7515A1Key)
        let live = try Key.fromJwk(jwk: Self.rfc7516A3Key)
        let set = try KeySet.fromJwks(jwks: Self.a1Jwks)
        let liveSet = try KeySet.fromJwks(jwks: Self.a1Jwks)
        let nested = try Self.nestedJwt()
        let payload = try Self.a1Payload()
        key.close()
        key.close()  // a no-op
        set.close()
        set.close()

        expectReleased("alg") { try key.alg() as Any }
        expectReleased("kty") { try key.kty() }
        expectReleased("crv") { try key.crv() as Any }
        expectReleased("kid") { try key.kid() as Any }
        expectReleased("isPrivate") { try key.isPrivate() }
        expectReleased("publicJwk") { try key.publicJwk() }
        expectReleased("thumbprint") { try key.thumbprint() }

        expectReleased("jwsSignCompactWithKey") { try jwsSignCompactWithKey(payload: payload, key: key, options: Self.a1SignOptions) }
        expectReleased("jwsVerifyCompactWithKey") {
            try jwsVerifyCompactWithKey(token: Self.rfc7515A1Jws, key: key, options: Self.verifyOptions(["HS256"]))
        }
        expectReleased("jwsVerifyJsonWithKey") { try jwsVerifyJsonWithKey(jws: "{}", key: key, options: Self.verifyOptions(["HS256"])) }
        expectReleased("jweEncryptCompactWithKey") {
            try jweEncryptCompactWithKey(plaintext: Data("x".utf8), key: key, alg: "A128KW", options: Self.a3EncryptOptions)
        }
        expectReleased("jweDecryptCompactWithKey") {
            try jweDecryptCompactWithKey(token: Self.rfc7516A3Jwe, key: key, options: Self.a3DecryptOptions)
        }
        expectReleased("jweDecryptJsonWithKey") { try jweDecryptJsonWithKey(jwe: Self.rfc7516A5Jwe, key: key, options: Self.a3DecryptOptions) }
        expectReleased("jwtSignWithKey") { try jwtSignWithKey(claims: "{}", key: key, options: Self.hs256) }
        expectReleased("jwtVerifyWithKey") { try jwtVerifyWithKey(token: Self.rfc7515A1Jws, key: key, options: Self.jwtOptions) }
        expectReleased("jwtVerifyWithKeySet") { try jwtVerifyWithKeySet(token: Self.rfc7515A1Jws, keySet: set, options: Self.jwtOptions) }
        // Either key of a nested decrypt, closed, is refused.
        expectReleased("jwtDecryptNestedWithKey (decrypt key)") {
            try jwtDecryptNestedWithKey(token: nested, decryptKey: key, decryptOptions: Self.a3DecryptOptions, key: live, options: Self.jwtOptions)
        }
        expectReleased("jwtDecryptNestedWithKey (verify key)") {
            try jwtDecryptNestedWithKey(token: nested, decryptKey: live, decryptOptions: Self.a3DecryptOptions, key: key, options: Self.jwtOptions)
        }
        expectReleased("jwtDecryptNestedWithKeySet (decrypt key)") {
            try jwtDecryptNestedWithKeySet(
                token: nested, decryptKey: key, decryptOptions: Self.a3DecryptOptions, keySet: liveSet, options: Self.jwtOptions)
        }
        expectReleased("jwtDecryptNestedWithKeySet (set)") {
            try jwtDecryptNestedWithKeySet(
                token: nested, decryptKey: live, decryptOptions: Self.a3DecryptOptions, keySet: set, options: Self.jwtOptions)
        }
        // The other objects are untouched.
        XCTAssertEqual(try live.kty(), "oct")
        XCTAssertEqual(
            try jwtVerifyWithKeySet(token: Self.rfc7515A1Jws, keySet: liveSet, options: Self.jwtOptions).keyIndex, 0)
    }

    func testCloseIsIdempotentOnALiveKeyAndAfterUse() throws {
        let key = try Key.fromJwk(jwk: Self.rfc7515A1Key)
        XCTAssertEqual(try jwsSignCompactWithKey(payload: try Self.a1Payload(), key: key, options: Self.a1SignOptions), Self.rfc7515A1Jws)
        for _ in 0..<3 { key.close() }
        expectReleased("kty after three closes") { try key.kty() }
        let set = try KeySet.fromJwks(jwks: Self.a1Jwks)
        for _ in 0..<3 { set.close() }
        expectReleased("set after three closes") { try jwtVerifyWithKeySet(token: Self.rfc7515A1Jws, keySet: set, options: Self.jwtOptions) }
    }

    /// ADR 0076 §3, §8: 8 threads sign and verify with one key while another thread closes it,
    /// 100 times. Every call gives the right result or `InvalidKey`; once a thread has seen
    /// `InvalidKey`, none of its later calls succeeds; no crash.
    func testCloseDuringConcurrentUse() throws {
        let payload = try Self.a1Payload()
        let tally = Tally()
        for _ in 0..<100 {
            tally.resetCompleted()  // every thread of the last run has finished
            let key = try Key.fromJwk(jwk: Self.rfc7515A1Key)
            let go = DispatchSemaphore(value: 0)
            let done = DispatchGroup()
            for _ in 0..<8 {
                done.enter()
                let thread = Thread {
                    go.wait()
                    var released = false
                    for _ in 0..<20 {
                        let sign = Result { try jwsSignCompactWithKey(payload: payload, key: key, options: Self.a1SignOptions) }
                        released = tally.record(sign, released) { $0 == Self.rfc7515A1Jws }
                        let verify = Result {
                            try jwsVerifyCompactWithKey(token: Self.rfc7515A1Jws, key: key, options: Self.verifyOptions(["HS256"]))
                        }
                        released = tally.record(verify, released) { $0.payload == payload && $0.alg == "HS256" }
                    }
                    done.leave()
                }
                thread.start()
            }
            for _ in 0..<8 { go.signal() }
            // Close once some calls have completed, so the close lands among the calls.
            while tally.completed < 8 { sched_yield() }
            key.close()
            done.wait()
            expectReleased("kty after the run") { try key.kty() }
        }
        XCTAssertEqual(tally.problems, [])
        XCTAssertGreaterThan(tally.successes, 0)
        XCTAssertGreaterThan(tally.released, 0)
        print("polyjose key objects: close during use, 100 runs: \(tally.successes) calls succeeded, \(tally.released) were InvalidKey")
    }

    // MARK: - Bound keys and concurrent close of one object (ADR 0075 §3, ADR 0076 §3, §8)

    /// RFC 8725 §3.1: a key bound to one algorithm by `Key.fromJwk(jwk:alg:)` refuses every other
    /// one, with the code of the same JWK carrying that `alg` member.
    func testBoundKeyRefusesOtherAlgorithms() throws {
        func withAlg(_ jwk: String, _ alg: String) throws -> String {
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jwk.utf8)) as? [String: Any])
            object["alg"] = alg
            return String(decoding: try JSONSerialization.data(withJSONObject: object), as: UTF8.self)
        }
        let payload = try Self.a1Payload()
        let hs256 = try Key.fromJwk(jwk: Self.rfc7515A1Key, alg: "HS256")
        let sign384 = JwsSignOptions(protectedHeader: #"{"alg":"HS384"}"#)
        let signTwin = polyjoseError("HS384 with an HS256 JWK") { try jwsSignCompact(payload: payload, key: try withAlg(Self.rfc7515A1Key, "HS256"), options: sign384) }
        let signKeyed = polyjoseError("HS384 with an HS256-bound key") { try jwsSignCompactWithKey(payload: payload, key: hs256, options: sign384) }
        XCTAssertEqual(signTwin?.code(), "KeyAlgorithmMismatch")
        XCTAssertEqual(signKeyed?.code(), signTwin?.code())
        expectCode("JWT as HS384 with an HS256-bound key", "KeyAlgorithmMismatch") {
            try jwtSignWithKey(claims: "{}", key: hs256, options: JwtSignOptions(alg: "HS384"))
        }
        XCTAssertEqual(try jwsSignCompactWithKey(payload: payload, key: hs256, options: Self.a1SignOptions), Self.rfc7515A1Jws)

        // The token says HS256 and the allow-list allows it, but the key is bound to HS384.
        let hs384 = try Key.fromJwk(jwk: Self.rfc7515A1Key, alg: "HS384")
        let verifyTwin = polyjoseError("HS256 token, HS384 JWK") {
            try jwsVerifyCompact(token: Self.rfc7515A1Jws, key: try withAlg(Self.rfc7515A1Key, "HS384"), options: Self.verifyOptions(["HS256"]))
        }
        let verifyKeyed = polyjoseError("HS256 token, HS384-bound key") {
            try jwsVerifyCompactWithKey(token: Self.rfc7515A1Jws, key: hs384, options: Self.verifyOptions(["HS256"]))
        }
        XCTAssertNotNil(verifyTwin)
        XCTAssertEqual(verifyKeyed?.code(), verifyTwin?.code())
        let jwt = polyjoseError("HS256 JWT, HS384-bound key") { try jwtVerifyWithKey(token: Self.rfc7515A1Jws, key: hs384, options: Self.jwtOptions) }
        XCTAssertEqual(jwt?.code(), verifyTwin?.code())

        // A key bound to A128KW does not serve A256KW.
        let kek = try Key.fromJwk(jwk: Self.rfc7516A3Key, alg: "A128KW")
        let encryptTwin = polyjoseError("A256KW with an A128KW JWK") {
            try jweEncryptCompact(
                plaintext: Self.rfc7516A3Plaintext,
                options: JweEncryptOptions(enc: "A128CBC-HS256", recipients: [JweRecipient(alg: "A256KW", key: try withAlg(Self.rfc7516A3Key, "A128KW"))]))
        }
        let encryptKeyed = polyjoseError("A256KW with an A128KW-bound key") {
            try jweEncryptCompactWithKey(plaintext: Self.rfc7516A3Plaintext, key: kek, alg: "A256KW", options: Self.a3EncryptOptions)
        }
        XCTAssertNotNil(encryptTwin)
        XCTAssertEqual(encryptKeyed?.code(), encryptTwin?.code())
    }

    /// ADR 0076 §3, §8: 8 threads close one `Key` and one `KeySet` together, 100 times: nothing
    /// throws or crashes, and every use afterwards is `InvalidKey`. Then a `KeySet` closed during
    /// 8 threads of `jwtVerifyWithKeySet`: every call is right or `InvalidKey`.
    func testConcurrentCloseOfOneObject() throws {
        for _ in 0..<100 {
            let key = try Key.fromJwk(jwk: Self.rfc7515A1Key)
            let set = try KeySet.fromJwks(jwks: Self.a1Jwks)
            let go = DispatchSemaphore(value: 0)
            let done = DispatchGroup()
            for _ in 0..<8 {
                done.enter()
                Thread {
                    go.wait()
                    key.close()
                    set.close()
                    done.leave()
                }.start()
            }
            for _ in 0..<8 { go.signal() }
            done.wait()
            expectReleased("key after the closes") { try key.kty() }
            expectReleased("set after the closes") { try jwtVerifyWithKeySet(token: Self.rfc7515A1Jws, keySet: set, options: Self.jwtOptions) }
        }
        let tally = Tally()
        for _ in 0..<100 {
            tally.resetCompleted()
            let set = try KeySet.fromJwks(jwks: Self.a1Jwks)
            let go = DispatchSemaphore(value: 0)
            let done = DispatchGroup()
            for _ in 0..<8 {
                done.enter()
                Thread {
                    go.wait()
                    var released = false
                    for _ in 0..<25 {
                        let verified = Result { try jwtVerifyWithKeySet(token: Self.rfc7515A1Jws, keySet: set, options: Self.jwtOptions) }
                        released = tally.record(verified, released) { $0.alg == "HS256" }
                    }
                    done.leave()
                }.start()
            }
            for _ in 0..<8 { go.signal() }
            while tally.completed < 8 { sched_yield() }
            set.close()
            done.wait()
        }
        XCTAssertEqual(tally.problems, [])
    }

    // MARK: - ARC (ADR 0076 §3)

    func testDeinitFreesAnUnclosedKey() throws {
        weak var weakKey: Key?
        weak var weakUsed: Key?
        weak var weakSet: KeySet?
        try {
            let key = try Key.fromJwk(jwk: Self.rfc7515A1Key)
            weakKey = key
            XCTAssertEqual(try key.kty(), "oct")
        }()
        XCTAssertNil(weakKey, "the key outlived its scope")
        try {
            let key = try Key.fromJwk(jwk: Self.rfc7515A1Key)
            weakUsed = key
            XCTAssertEqual(
                try jwsSignCompactWithKey(payload: try Self.a1Payload(), key: key, options: Self.a1SignOptions), Self.rfc7515A1Jws)
            XCTAssertEqual(try jwtVerifyWithKey(token: Self.rfc7515A1Jws, key: key, options: Self.jwtOptions).alg, "HS256")
        }()
        XCTAssertNil(weakUsed, "the key passed to operations outlived its scope")
        try {
            let set = try KeySet.fromJwks(jwks: Self.a1Jwks)
            weakSet = set
            XCTAssertEqual(try jwtVerifyWithKeySet(token: Self.rfc7515A1Jws, keySet: set, options: Self.jwtOptions).keyIndex, 0)
        }()
        XCTAssertNil(weakSet, "the key set outlived its scope")
        // A temporary key, passed only as an argument, is retained for the call.
        for _ in 0..<100 {
            XCTAssertEqual(
                try jwsSignCompactWithKey(payload: try Self.a1Payload(), key: try Key.fromJwk(jwk: Self.rfc7515A1Key), options: Self.a1SignOptions),
                Self.rfc7515A1Jws)
        }
    }

    // MARK: - AKP keys (RFC 9964; ADR 0078 §3)

    /// RFC 9964 Appendix A.1: key objects from the public JWKs verify the RFC example signatures;
    /// from the private JWKs they give the printed `kid` as thumbprint (RFC 9964 §6), and sign
    /// compact JWS and JWTs their public key objects verify.
    func testAkpKeyObjectsVerifyTheRfcSignaturesAndRoundTrip() throws {
        let payload = Data("polyjose ML-DSA".utf8)
        for n in [44, 65, 87] {
            let alg = "ML-DSA-\(n)"
            let verifyVector = try Self.vector("jws-rfc9964/a1-ml-dsa-\(n)-verify.json")
            let input = try XCTUnwrap(verifyVector["input"])
            let rfcPublic = try Key.fromJwk(jwk: try XCTUnwrap(input["key"]).description)
            XCTAssertEqual(try rfcPublic.kty(), "AKP")
            XCTAssertFalse(try rfcPublic.isPrivate())
            let verified = try jwsVerifyCompactWithKey(
                token: try XCTUnwrap(input["jws"]?.stringValue), key: rfcPublic, options: Self.verifyOptions([alg]))
            XCTAssertEqual(verified.alg, alg)
            XCTAssertEqual(base64urlEncode(data: verified.payload), verifyVector["expect"]?["payload_b64u"]?.stringValue, alg)

            let jwk = try XCTUnwrap(try Self.vector("jwk-thumbprint/rfc9964-a1-ml-dsa-\(n).json")["input"]?["jwk"])
            let key = try Key.fromJwk(jwk: jwk.description)
            XCTAssertEqual(try key.kty(), "AKP")
            XCTAssertEqual(try key.alg(), alg)
            XCTAssertNil(try key.crv())
            XCTAssertTrue(try key.isPrivate())
            XCTAssertEqual(try key.thumbprint(), jwk["kid"]?.stringValue, alg)
            let publicJwk = try key.publicJwk()
            XCTAssertFalse(try JSONValue.parse(publicJwk).has("priv"), alg)
            let publicKey = try Key.fromJwk(jwk: publicJwk)

            let header = JwsSignOptions(protectedHeader: #"{"alg":"\#(alg)"}"#)
            let token = try jwsSignCompactWithKey(payload: payload, key: key, options: header)
            XCTAssertEqual(try jwsVerifyCompactWithKey(token: token, key: publicKey, options: Self.verifyOptions([alg])).payload, payload)
            XCTAssertEqual(try jwsVerifyCompact(token: token, key: publicJwk, options: Self.verifyOptions([alg])).payload, payload)
            let jwt = try jwtSignWithKey(claims: #"{"sub":"mldsa","exp":4000000000}"#, key: key, options: JwtSignOptions(alg: alg))
            let claims = try jwtVerifyWithKey(token: jwt, key: publicKey, options: JwtVerifyOptions(allowedAlgs: [alg], now: 2_000_000_000))
            XCTAssertEqual(try JSONValue.parse(claims.claims)["sub"]?.stringValue, "mldsa")
            // RFC 8725 §3.1: another ML-DSA name is not in the allow-list.
            let other = n == 44 ? "ML-DSA-65" : "ML-DSA-44"
            expectCode("\(alg) token under [\(other)]", "AlgorithmNotAllowed") {
                try jwsVerifyCompactWithKey(token: token, key: publicKey, options: Self.verifyOptions([other]))
            }
            key.close()
            publicKey.close()
            rfcPublic.close()
        }
    }

    /// RFC 9964 §3, ADR 0078 §3: an AKP key serves no JWE algorithm; the key object is refused
    /// with the code the JWK path gives for the same key and `alg`.
    func testAkpKeyObjectIsRefusedForJwe() throws {
        let input = try XCTUnwrap(try Self.vector("jwe/negative-structure/encrypt-akp-key-mismatch.json")["input"])
        let jwk = try XCTUnwrap(input["recipients"]?.arrayValue?.first?["key"]).description
        let key = try Key.fromJwk(jwk: jwk)
        for alg in ["ECDH-ES", "RSA-OAEP-256", "A128KW", "dir"] {
            let text = polyjoseError("JWK path, \(alg)") {
                try jweEncryptCompact(plaintext: Data("x".utf8), options: JweEncryptOptions(enc: "A128GCM", recipients: [JweRecipient(alg: alg, key: jwk)]))
            }
            let object = polyjoseError("key object, \(alg)") {
                try jweEncryptCompactWithKey(plaintext: Data("x".utf8), key: key, alg: alg, options: JweEncryptWithKeyOptions(enc: "A128GCM"))
            }
            XCTAssertNotNil(text?.code())
            XCTAssertEqual(object?.code(), text?.code(), alg)
        }
        XCTAssertEqual(
            polyjoseError("ECDH-ES") {
                try jweEncryptCompactWithKey(plaintext: Data("x".utf8), key: key, alg: "ECDH-ES", options: JweEncryptWithKeyOptions(enc: "A128GCM"))
            }?.code(), "KeyAlgorithmMismatch")
    }

    // MARK: - Platform keys (ADR 0075 §4)

    /// A key object from an `AppleKey`'s `publicJwk()` verifies what the platform key signed.
    /// Non-permanent software `SecKey`s, as ``AppleKeyTests`` uses (ADR 0072 §6.1).
    func testKeyFromAnAppleKeysPublicJwkVerifiesItsSignature() throws {
        let payload = Data("hardware-backed keys".utf8)
        for (type, bits, alg) in [(kSecAttrKeyTypeECSECPrimeRandom, 256, "ES256"), (kSecAttrKeyTypeRSA, 2048, "RS256")] {
            let appleKey = try AppleKey(secKey: try AppleKeyTests.secKey(type, bits), algorithm: alg)
            let key = try Key.fromJwk(jwk: try appleKey.publicJwk())
            XCTAssertFalse(try key.isPrivate(), alg)
            let token = try jwsSignCompactWithPlatformKey(
                payload: payload, key: appleKey, options: JwsSignOptions(protectedHeader: #"{"alg":"\#(alg)"}"#))
            XCTAssertEqual(try jwsVerifyCompactWithKey(token: token, key: key, options: Self.verifyOptions([alg])).payload, payload, alg)
            let jwt = try jwtSignWithPlatformKey(claims: #"{"sub":"apple-key"}"#, key: appleKey, options: JwtSignOptions(alg: alg))
            let options = JwtVerifyOptions(allowedAlgs: [alg], now: 1_700_000_000, allowMissingExp: true)
            XCTAssertEqual(try jwtVerifyWithKey(token: jwt, key: key, options: options).claims, #"{"sub":"apple-key"}"#, alg)
        }
    }

    // MARK: - README

    /// The README's "Reuse a key" example, with a fixed clock (RFC 7519 §4.1.4).
    func testReadmeReuseAKey() throws {
        let privateKey = try jwkGenerateForAlg(alg: "ES256")
        let publicKey = try jwkToPublic(jwk: privateKey)
        let now: Int64 = 1_700_000_000
        let signingKey = try Key.fromJwk(jwk: privateKey, alg: "ES256")
        let verifyKey = try Key.fromJwk(jwk: publicKey)
        let token = try jwtSignWithKey(
            claims: #"{"sub":"user-123","exp":\#(now + 300)}"#, key: signingKey, options: JwtSignOptions(alg: "ES256"))
        let verified = try jwtVerifyWithKey(token: token, key: verifyKey, options: JwtVerifyOptions(allowedAlgs: ["ES256"], now: now))
        XCTAssertEqual(try JSONValue.parse(verified.claims)["sub"]?.stringValue, "user-123")
        signingKey.close()
        expectReleased("the closed signing key") { try jwtSignWithKey(claims: "{}", key: signingKey, options: JwtSignOptions(alg: "ES256")) }
    }

    // MARK: - Secrets never printed (ADR 0076 §6, ADR 0065, ADR 0030 §5)

    /// The marker of ``SecurityTests``: canonical base64url (30 octets), a valid `k`.
    static let marker = "UE9MWUpPU0VNQVJLRVJzZWNyZXRrZXltYXRlcmlh"
    /// The marker, base64url-decoded.
    static let decodedMarker = "POLYJOSEMARKER"
    static let octMarkerKey = #"{"kty":"oct","k":"\#(marker)"}"#
    /// A P-256 key whose `d` is the marker: a private scalar that does not match the public point.
    static let ecMarkerKey =
        #"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"\#(marker)"}"#

    /// Every printed form of `value`: interpolation, `String(describing:)`, `String(reflecting:)`,
    /// `print`, `debugPrint`, `dump`, each `Mirror` child, and an error's `localizedDescription`
    /// and `description`.
    static func printed(_ value: Any) -> [String] {
        var dumped = "", printedText = "", debugText = ""
        dump(value, to: &dumped)
        print(value, to: &printedText)
        debugPrint(value, to: &debugText)
        var forms = ["\(value)", String(describing: value), String(reflecting: value), dumped, printedText, debugText]
        forms += Mirror(reflecting: value).children.map { "\($0.label ?? ""): \(String(describing: $0.value))" }
        if let value = value as? CustomDebugStringConvertible { forms.append(value.debugDescription) }
        if let value = value as? CustomStringConvertible { forms.append(value.description) }
        if let error = value as? Error { forms.append(error.localizedDescription) }
        return forms
    }

    func assertNoSecret(_ secrets: [String], in value: Any, _ what: String, file: StaticString = #filePath, line: UInt = #line) {
        for text in Self.printed(value) {
            for secret in secrets {
                XCTAssertFalse(text.contains(secret), "\(what): a secret shows in \(text)", file: file, line: line)
            }
        }
    }

    /// `oct`, EC and AKP key objects holding a known secret, and a key set of them: no printed
    /// form of the objects, and no error text of a failed construction, a failed operation or a
    /// use after `close()`, shows the secret.
    func testKeyObjectsAndTheirErrorsNeverShowKeyMaterial() throws {
        let akpJwk = try jwkGenerateForAlg(alg: "ML-DSA-44")
        let akpPriv = try XCTUnwrap(JSONValue.parse(akpJwk)["priv"]?.stringValue)
        let secrets = [Self.marker, Self.decodedMarker, Self.rfc7517A2D, akpPriv]
        let oct = try Key.fromJwk(jwk: Self.octMarkerKey)
        let ec = try Key.fromJwk(jwk: Self.rfc7517A2P256Private)
        let akp = try Key.fromJwk(jwk: akpJwk)
        let set = try KeySet.fromJwks(jwks: #"{"keys":[\#(Self.octMarkerKey),\#(Self.rfc7517A2P256Private),\#(akpJwk)]}"#)
        for (name, object) in [("oct", oct as Any), ("EC", ec), ("AKP", akp), ("KeySet", set)] {
            assertNoSecret(secrets, in: object, name)
        }

        var errors: [PolyjoseError] = []
        func record(_ what: String, _ call: () throws -> Any) {
            if let error = polyjoseError(what, call) { errors.append(error) }
        }
        // At construction: an alg the key cannot serve, a `d` that does not match the point.
        record("oct as ES256") { try Key.fromJwk(jwk: Self.octMarkerKey, alg: "ES256") }
        record("EC as HS256") { try Key.fromJwk(jwk: Self.rfc7517A2P256Private, alg: "HS256") }
        record("AKP as ML-DSA-65") { try Key.fromJwk(jwk: akpJwk, alg: "ML-DSA-65") }
        record("marked EC d") { try Key.fromJwk(jwk: Self.ecMarkerKey) }
        record("marked set member, not JSON") { try KeySet.fromJwks(jwks: #"{"keys":[\#(Self.octMarkerKey)"#) }
        // In an operation with a live key.
        record("oct signs ES256") { try jwsSignCompactWithKey(payload: Data(), key: oct, options: JwsSignOptions(protectedHeader: #"{"alg":"ES256"}"#)) }
        record("oct verifies a bad signature") {
            try jwsVerifyCompactWithKey(token: "eyJhbGciOiJIUzI1NiJ9.e30.AAAA", key: oct, options: Self.verifyOptions(["HS256"]))
        }
        record("EC encrypts with A128KW") { try jweEncryptCompactWithKey(plaintext: Data(), key: ec, alg: "A128KW", options: Self.a3EncryptOptions) }
        record("AKP signs as ML-DSA-65") {
            try jwsSignCompactWithKey(payload: Data(), key: akp, options: JwsSignOptions(protectedHeader: #"{"alg":"ML-DSA-65"}"#))
        }
        record("AKP JWT as ES256") { try jwtSignWithKey(claims: "{}", key: akp, options: JwtSignOptions(alg: "ES256")) }
        record("set: the wrong key") {
            try jwtVerifyWithKeySet(token: Self.rfc7515A1Jws, keySet: set, options: JwtVerifyOptions(allowedAlgs: ["HS256"], now: Self.beforeExp))
        }
        // After close.
        for key in [oct, ec, akp] { key.close() }
        set.close()
        for (name, key) in [("oct", oct), ("EC", ec), ("AKP", akp)] {
            record("\(name) kty after close") { try key.kty() }
            record("\(name) publicJwk after close") { try key.publicJwk() }
            record("\(name) sign after close") { try jwtSignWithKey(claims: "{}", key: key, options: Self.hs256) }
        }
        record("set after close") { try jwtVerifyWithKeySet(token: Self.rfc7515A1Jws, keySet: set, options: Self.jwtOptions) }
        XCTAssertGreaterThanOrEqual(errors.count, 20, "too few calls failed; the marker test checks nothing")
        for error in errors { assertNoSecret(secrets, in: error, "error \(error.code())") }
        // The closed objects print as before.
        for (name, object) in [("oct", oct as Any), ("EC", ec), ("AKP", akp), ("KeySet", set)] {
            assertNoSecret(secrets, in: object, "\(name) after close")
        }
    }
}

/// What the concurrent-close threads saw, under a lock.
private final class Tally: @unchecked Sendable {
    private let lock = NSLock()
    private var _completed = 0
    private var _successes = 0
    private var _released = 0
    private var _problems: [String] = []

    var completed: Int { lock.withLock { _completed } }
    var successes: Int { lock.withLock { _successes } }
    var released: Int { lock.withLock { _released } }
    var problems: [String] { lock.withLock { _problems } }

    func resetCompleted() { lock.withLock { _completed = 0 } }

    /// Records one call's result; returns whether the thread has now seen the release.
    func record<T>(_ result: Result<T, Error>, _ released: Bool, _ correct: (T) -> Bool) -> Bool {
        lock.withLock {
            _completed += 1
            switch result {
            case .success(let value):
                if released { _problems.append("a call succeeded after the thread saw the release") }
                if !correct(value) { _problems.append("a call returned a wrong result") }
                _successes += 1
                return released
            case .failure(let error as PolyjoseError):
                if case .InvalidKey = error, error.description.contains("key was released") {
                    _released += 1
                } else {
                    _problems.append("expected InvalidKey, got \(error.code())")
                }
                return true
            case .failure(let error):
                _problems.append("not a PolyjoseError: \(error)")
                return true
            }
        }
    }
}
