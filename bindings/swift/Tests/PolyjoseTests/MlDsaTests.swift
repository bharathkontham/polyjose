import Foundation
import Polyjose
import XCTest

/// ML-DSA (RFC 9964) through the generated Swift (ADR 0078 §8): the existing algorithm-agnostic
/// operations carry `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` with AKP keys, with no binding
/// change. Runs on macOS (`swift test`) and on the iOS Simulator
/// (bindings/swift/scripts/test-simulators.sh), both against the XCFramework's release-built
/// static library. The redaction cases are in ``SecurityTests`` and ``RedactionTests``.
final class MlDsaTests: XCTestCase {
    /// ML-DSA-44/65/87: generate (ADR 0078 §7), compact sign (RFC 7515 §7.1), verify with the
    /// public form under `[alg]`; another ML-DSA name in the allow-list is `AlgorithmNotAllowed`
    /// (RFC 8725 §3.1).
    func testGenerateSignVerify() throws {
        for alg in mlDsaAlgs {
            let key = try mlDsaSignAndVerify(alg)
            let jwk = try JSONValue.parse(key)
            XCTAssertEqual(try base64urlDecode(text: XCTUnwrap(jwk["pub"]?.stringValue)).count, mlDsaPubOctets[alg], alg)
            XCTAssertEqual(try base64urlDecode(text: XCTUnwrap(jwk["priv"]?.stringValue)).count, 32, alg)
            let token = try jwsSignCompact(payload: mlDsaPayload, key: key, options: header(alg))
            let other = mlDsaAlgs.first { $0 != alg }!
            XCTAssertEqual(
                try code {
                    try jwsVerifyCompact(token: token, key: jwkToPublic(jwk: key), options: JwsVerifyOptions(allowedAlgs: [other]))
                }, "AlgorithmNotAllowed", alg)
        }
    }

    /// RFC 7517 §5: a set holds keys of several types. The JWT (RFC 7519 §7.2) verifies with the
    /// AKP member at index 1 (ADR 0029; ADR 0078 §3: only an AKP key of the same `alg` serves an
    /// ML-DSA name), and an ES256 JWT with the same set uses the EC member at index 0.
    func testJwtWithMixedJwkSet() throws {
        let ec = try jwkGenerateForAlg(alg: "ES256")
        let okp = try jwkGenerateForAlg(alg: "EdDSA")
        for alg in mlDsaAlgs {
            let akp = try jwkGenerateForAlg(alg: alg)
            let jwks = #"{"keys":[\#(try jwkToPublic(jwk: ec)),\#(try jwkToPublic(jwk: akp)),\#(try jwkToPublic(jwk: okp))]}"#
            let token = try jwtSign(claims: mlDsaClaims, key: akp, options: JwtSignOptions(alg: alg))
            let verified = try jwtVerifyWithJwks(
                token: token, jwks: jwks, options: JwtVerifyOptions(allowedAlgs: [alg], now: mlDsaNow))
            XCTAssertEqual(verified.keyIndex, 1, alg)
            XCTAssertEqual(verified.alg, alg)
            XCTAssertEqual(try JSONValue.parse(verified.claims)["sub"]?.stringValue, "mldsa")
            let es256 = try jwtSign(claims: mlDsaClaims, key: ec, options: JwtSignOptions(alg: "ES256"))
            let byEc = try jwtVerifyWithJwks(
                token: es256, jwks: jwks, options: JwtVerifyOptions(allowedAlgs: ["ES256", alg], now: mlDsaNow))
            XCTAssertEqual(byEc.keyIndex, 0, "ES256 beside \(alg)")
        }
    }

    /// RFC 9964 §4, ADR 0078 §2: `priv` is the 32-octet seed; 31 or 33 octets is `InvalidKey`, at
    /// import and at sign.
    func testWrongLengthPrivIsInvalidKey() throws {
        for alg in mlDsaAlgs {
            let pub = try XCTUnwrap(JSONValue.parse(try jwkGenerateForAlg(alg: alg))["pub"]?.stringValue)
            for octets in [31, 33] {
                let priv = base64urlEncode(data: Data(repeating: 7, count: octets))
                let bad = #"{"kty":"AKP","alg":"\#(alg)","pub":"\#(pub)","priv":"\#(priv)"}"#
                XCTAssertEqual(try code { try jwkParse(jwk: bad) }, "InvalidKey", "\(alg), \(octets)-octet priv: import")
                XCTAssertEqual(
                    try code { try jwsSignCompact(payload: mlDsaPayload, key: bad, options: header(alg)) }, "InvalidKey",
                    "\(alg), \(octets)-octet priv: sign")
            }
        }
    }

    /// RFC 9964 §6, Appendix A.1: the thumbprint (RFC 7638) of each private key, and of its public
    /// form, is its printed `kid` (`jwk-thumbprint/rfc9964-a1-ml-dsa-*.json`, the bundled vectors).
    func testRfc9964ThumbprintsAreTheKids() throws {
        let vectors = try XCTUnwrap(Bundle.module.url(forResource: "vectors", withExtension: nil))
        for n in [44, 65, 87] {
            let url = vectors.appendingPathComponent("jwk-thumbprint/rfc9964-a1-ml-dsa-\(n).json")
            let vector = try JSONValue.parse(try Data(contentsOf: url))
            let jwk = try XCTUnwrap(vector["input"]?["jwk"])
            let kid = try XCTUnwrap(jwk["kid"]?.stringValue)
            XCTAssertEqual(kid, vector["expect"]?["thumbprint"]?.stringValue)
            XCTAssertEqual(try jwkThumbprint(jwk: jwk.description, hash: nil), kid, "ML-DSA-\(n) private")
            XCTAssertEqual(try jwkThumbprint(jwk: jwkToPublic(jwk: jwk.description), hash: nil), kid, "ML-DSA-\(n) public")
        }
    }

    /// ML-DSA-87, the largest parameter set, generates, signs and verifies on a
    /// `Thread` whose `stackSize` is 512 KiB, the default of Apple's secondary threads. A crash here
    /// is a blocking finding, never a skip.
    func testMlDsa87OnA512KiBThread() throws {
        let outcome = ThreadOutcome()
        let done = DispatchSemaphore(value: 0)
        let thread = Thread {
            outcome.stack = pthread_get_stacksize_np(pthread_self())
            do { _ = try mlDsaSignAndVerify("ML-DSA-87") } catch { outcome.failure = "\(error)" }
            done.signal()
        }
        thread.stackSize = mlDsaSmallStack
        thread.name = "mldsa"
        thread.start()
        done.wait()
        print("polyjose ML-DSA-87: Thread stack \(outcome.stack) bytes")
        XCTAssertGreaterThan(outcome.stack, 0)
        XCTAssertLessThanOrEqual(outcome.stack, mlDsaSmallStack + mlDsaStackSlack, "the thread did not get the small stack")
        XCTAssertNil(outcome.failure)
    }

    /// Key objects (ADR 0075, ADR 0078 §6, ADR 0081 §6) on a 512 KiB `Thread`: `Key.fromJwk` of the
    /// RFC 9964 Appendix A.1 ML-DSA-87 private JWK, a compact JWS and a JWT signed with it
    /// (RFC 7515 §7.1, RFC 7519 §7.1), each verified twice with one public key object (the second
    /// verify reuses that object's key), then `close()`. A crash here is a blocking finding.
    func testMlDsa87KeyObjectOnA512KiBThread() throws {
        let vectors = try XCTUnwrap(Bundle.module.url(forResource: "vectors", withExtension: nil))
        let vector = try JSONValue.parse(try Data(contentsOf: vectors.appendingPathComponent("jwk-thumbprint/rfc9964-a1-ml-dsa-87.json")))
        let jwk = try XCTUnwrap(vector["input"]?["jwk"]).description
        let outcome = ThreadOutcome()
        let done = DispatchSemaphore(value: 0)
        let thread = Thread {
            outcome.stack = pthread_get_stacksize_np(pthread_self())
            do { try mlDsa87KeyObjectSignAndVerify(jwk) } catch { outcome.failure = "\(error)" }
            done.signal()
        }
        thread.stackSize = mlDsaSmallStack
        thread.name = "mldsa-key-object"
        thread.start()
        done.wait()
        print("polyjose ML-DSA-87 key object on a \(mlDsaSmallStack / 1024) KiB thread: Thread stack \(outcome.stack) bytes")
        XCTAssertGreaterThan(outcome.stack, 0)
        XCTAssertLessThanOrEqual(outcome.stack, mlDsaSmallStack + mlDsaStackSlack, "the thread did not get the small stack")
        XCTAssertNil(outcome.failure)
    }

    /// The same inside a Swift `Task`, on the cooperative pool's threads.
    func testMlDsa87InASwiftTask() async throws {
        let stack = try await Task.detached { () throws -> Int in
            let stack = pthread_get_stacksize_np(pthread_self())
            _ = try mlDsaSignAndVerify("ML-DSA-87")
            return stack
        }.value
        print("polyjose ML-DSA-87: Task (cooperative pool) thread stack \(stack) bytes")
        XCTAssertGreaterThan(stack, 0)
        XCTAssertLessThanOrEqual(stack, mlDsaSmallStack + mlDsaStackSlack, "the cooperative pool's stack is larger than 512 KiB")
    }

    private func header(_ alg: String) -> JwsSignOptions { JwsSignOptions(protectedHeader: #"{"alg":"\#(alg)"}"#) }

    /// The `code()` of the `PolyjoseError` that `call` throws; a success or another error fails.
    private func code(_ call: () throws -> Any) throws -> String {
        do {
            _ = try call()
        } catch let error as PolyjoseError {
            return error.code()
        }
        XCTFail("the call succeeded")
        return ""
    }
}

/// The three ML-DSA parameter sets of RFC 9964 §2 (FIPS 204 Table 1), as JOSE `alg` names.
private let mlDsaAlgs = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
/// RFC 9964 §3, FIPS 204 Table 2: the octets of `pub` per parameter set.
private let mlDsaPubOctets = ["ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592]
private let mlDsaPayload = Data("polyjose ML-DSA".utf8)
private let mlDsaClaims = #"{"sub":"mldsa","exp":4000000000}"#
private let mlDsaNow: Int64 = 2_000_000_000
/// The default stack of Apple's secondary threads.
private let mlDsaSmallStack = 512 * 1024
/// `pthread_get_stacksize_np` reports a little more than the requested size (536,576 bytes for a
/// 512 KiB `Thread` and for the cooperative pool on macOS 27, measured): one 16 KiB page of slack.
private let mlDsaStackSlack = 16 * 1024

/// What the small-stack thread saw; read after the semaphore, which orders the writes before it.
private final class ThreadOutcome: @unchecked Sendable {
    var stack = 0
    var failure: String?
}

/// Generates `alg`'s key (exactly `kty`, `alg`, `pub`, `priv`; RFC 9964 §3-§4), signs a compact
/// JWS, verifies it with the public form under `[alg]` and re-imports the key; returns the key.
/// A free function, so a `Thread` block or a detached `Task` can call it.
private func mlDsaSignAndVerify(_ alg: String) throws -> String {
    struct Mismatch: Error, CustomStringConvertible { let description: String }
    let key = try jwkGenerateForAlg(alg: alg)
    let jwk = try JSONValue.parse(key)
    let names = (jwk.objectMembers ?? []).map(\.0).sorted()
    guard names == ["alg", "kty", "priv", "pub"], jwk["kty"]?.stringValue == "AKP", jwk["alg"]?.stringValue == alg else {
        throw Mismatch(description: "\(alg): generated members \(names)")
    }
    let token = try jwsSignCompact(payload: mlDsaPayload, key: key, options: JwsSignOptions(protectedHeader: #"{"alg":"\#(alg)"}"#))
    let publicKey = try jwkToPublic(jwk: key)
    guard try !JSONValue.parse(publicKey).has("priv") else { throw Mismatch(description: "\(alg): the public form keeps priv") }
    let verified = try jsonVerify(token, publicKey, alg)
    guard verified.alg == alg, verified.payload == mlDsaPayload else {
        throw Mismatch(description: "\(alg): verified as \(verified.alg) with another payload")
    }
    guard JSONValue.equal(try JSONValue.parse(try jwkParse(jwk: key)), jwk) else {
        throw Mismatch(description: "\(alg): the generated key imports as a different key")
    }
    return key
}

/// The key-object steps of ``MlDsaTests/testMlDsa87KeyObjectOnA512KiBThread()``: import, sign
/// a compact JWS and a JWT, verify each twice with one public key object, verify after close is
/// `InvalidKey`. A free function, so a `Thread` block can call it.
private func mlDsa87KeyObjectSignAndVerify(_ jwk: String) throws {
    struct Mismatch: Error, CustomStringConvertible { let description: String }
    let alg = "ML-DSA-87"
    let key = try Key.fromJwk(jwk: jwk)
    let publicKey = try Key.fromJwk(jwk: try key.publicJwk())
    let token = try jwsSignCompactWithKey(
        payload: mlDsaPayload, key: key, options: JwsSignOptions(protectedHeader: #"{"alg":"\#(alg)"}"#))
    let jwt = try jwtSignWithKey(claims: mlDsaClaims, key: key, options: JwtSignOptions(alg: alg))
    for round in 1...2 {
        let verified = try jwsVerifyCompactWithKey(token: token, key: publicKey, options: JwsVerifyOptions(allowedAlgs: [alg]))
        guard verified.alg == alg, verified.payload == mlDsaPayload else {
            throw Mismatch(description: "verify \(round): \(verified.alg) with another payload")
        }
        let claims = try jwtVerifyWithKey(token: jwt, key: publicKey, options: JwtVerifyOptions(allowedAlgs: [alg], now: mlDsaNow))
        guard try JSONValue.parse(claims.claims)["sub"]?.stringValue == "mldsa" else {
            throw Mismatch(description: "JWT verify \(round): other claims")
        }
    }
    key.close()
    publicKey.close()
    do {
        _ = try jwsVerifyCompactWithKey(token: token, key: publicKey, options: JwsVerifyOptions(allowedAlgs: [alg]))
        throw Mismatch(description: "a closed key verified")
    } catch let error as PolyjoseError {
        guard error.code() == "InvalidKey" else { throw Mismatch(description: "after close: \(error.code())") }
    }
}

private func jsonVerify(_ token: String, _ key: String, _ alg: String) throws -> JwsVerified {
    try jwsVerifyCompact(token: token, key: key, options: JwsVerifyOptions(allowedAlgs: [alg]))
}
