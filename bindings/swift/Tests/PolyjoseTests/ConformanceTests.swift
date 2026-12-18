import Foundation
import Polyjose
import XCTest

/// Runs every conformance vector through the Swift API (ADR 0008 layer 4, ADR 0034) and writes the
/// ADR 0034 §2 results document:
/// - to the file named by `POLYJOSE_CONFORMANCE_OUT`, when set (the macOS run:
///   bindings/swift/test.sh sets it to `target/conformance/swift-macos.json`);
/// - and to standard output as one line, prefixed `POLYJOSE-CONFORMANCE-RESULTS `, which the
///   simulator driver extracts (feature 0009 T03), since a simulator has no checkout to write to.
///
/// Each passing vector with a key-object form also runs with key objects, and must give the same
/// outcome (conformance/README.md "Key mode"); that run is compared here, prints
/// `key mode: <N> vectors, all equal`, and adds nothing to the document.
///
/// The vectors are the test bundle's copy (`Bundle.module`, Resources/vectors), and
/// `vectors_digest` is computed over those bundled bytes, the very bytes parsed (ADR 0060 §2), so
/// parity proves the bundle matches the checkout. An empty corpus fails and writes nothing (ADR
/// 0060 §3).
final class ConformanceTests: XCTestCase {
    /// The line prefix of the printed results document.
    static let marker = "POLYJOSE-CONFORMANCE-RESULTS "

    /// The ADR 0034 §2 runner name of this platform (ADR 0046 §4: macOS and the iOS Simulator;
    /// `swift-tvos-sim` only if that run is ever brought back). Nil elsewhere: no results document.
    static var runnerName: String? {
        #if os(macOS)
            return "swift-macos"
        #elseif os(iOS) && targetEnvironment(simulator)
            return "swift-ios-sim"
        #elseif os(tvOS) && targetEnvironment(simulator)
            return "swift-tvos-sim"
        #else
            return nil
        #endif
    }

    func testEveryConformanceVector() throws {
        let vectors = try XCTUnwrap(
            Bundle.module.url(forResource: "vectors", withExtension: nil), "the test bundle has no vectors resource")
        let schemaURL = try XCTUnwrap(
            Bundle.module.url(forResource: "schema", withExtension: "json"), "the test bundle has no schema.json")
        let corpus = try VectorCorpus.load(from: vectors)
        guard !corpus.files.isEmpty else {
            return XCTFail("no vector file (*.json) was read under \(vectors.path); nothing is written (ADR 0060 §3)")
        }
        let digest = try VectorsDigest.digest(of: corpus.files)
        let runner = ConformanceRunner(schema: try SchemaChecker(schema: JSONValue.parse(try Data(contentsOf: schemaURL))))

        let results = (corpus.files.map(runner.run)
            + corpus.unreadable.map { ConformanceRunner.Result.fail(id: $0.id, reason: $0.reason) })
            .sorted { Array($0.id.utf8).lexicographicallyPrecedes(Array($1.id.utf8)) }

        if let name = Self.runnerName {
            let document = Self.document(runner: name, digest: digest, results: results)
            // The document must be a JSON text JSONSerialization reads back, one entry per file.
            let reread = try JSONValue.parse(document)
            XCTAssertEqual(reread["results"]?.arrayValue?.count, corpus.files.count + corpus.unreadable.count)
            if let out = ProcessInfo.processInfo.environment["POLYJOSE_CONFORMANCE_OUT"], !out.isEmpty {
                let url = URL(fileURLWithPath: out)
                try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
                try Data((document + "\n").utf8).write(to: url)
            }
            Self.printLine(Self.marker + document)
        } else {
            print("conformance: no ADR 0034 runner name for this platform; no results document")
        }

        let failed = results.filter { $0.status == .fail }
        let skipped = results.filter { $0.status == .skipped }.count
        print(
            "conformance (\(Self.runnerName ?? "swift")): \(results.count - failed.count - skipped) passed, "
                + "\(failed.count) failed, \(skipped) skipped of \(results.count); vectors_digest \(digest)")
        for failure in failed { XCTFail("FAIL \(failure.reason ?? failure.id)") }

        // The key mode (conformance/README.md "Key mode"; ADR 0075 §2): every passing vector with
        // a key-object form gives the same outcome through key objects. Not in the document.
        var keyModeEqual = 0
        for result in results {
            switch result.keyMode {
            case .equal?: keyModeEqual += 1
            case .differs(let message)?: XCTFail("KEY MODE \(result.id): \(message)")
            case nil: break
            }
        }
        XCTAssertGreaterThan(keyModeEqual, 0, "key mode: no vector has a key-object form")
        if !results.contains(where: { if case .differs? = $0.keyMode { return true } else { return false } }) {
            print("conformance (\(Self.runnerName ?? "swift")): key mode: \(keyModeEqual) vectors, all equal")
        }
    }

    /// Every expected error code of a vector is one of the binding's `errorCodes()` (ADR 0030 §5).
    func testEveryExpectedErrorCodeIsABindingCode() throws {
        let vectors = try XCTUnwrap(Bundle.module.url(forResource: "vectors", withExtension: nil))
        let codes = Set(errorCodes())
        var checked = 0
        for file in try VectorCorpus.load(from: vectors).files {
            guard let value = try? JSONValue.parse(file.bytes),
                case .bool(false) = value["expect"]?["ok"] ?? .null,
                let code = value["expect"]?["error"]?.stringValue
            else { continue }
            XCTAssertTrue(codes.contains(code), "\(file.path): expected code \(code) is not in errorCodes()")
            checked += 1
        }
        XCTAssertGreaterThan(checked, 0)
    }

    /// Writes `line` and a LF to standard output in one piece. A plain `print` of a line this long
    /// (over 100 KB) is split by stdio buffering, and XCTest's own output lands in between
    /// (measured with `swift test`), so pending stdio output is flushed first and the line goes to
    /// the file descriptor directly.
    static func printLine(_ line: String) {
        fflush(nil)
        FileHandle.standardOutput.write(Data((line + "\n").utf8))
    }

    /// The ADR 0034 §2 / ADR 0060 §1 results document as one line of JSON
    /// (conformance/schema/results.schema.json).
    static func document(runner: String, digest: String, results: [ConformanceRunner.Result]) -> String {
        JSONValue.object([
            ("runner", .string(runner)),
            ("polyjose", .string(Polyjose.version())),
            ("vectors_digest", .string(digest)),
            ("features", .array(ConformanceRunner.bindingFeatures.map(JSONValue.string))),
            ("error_codes", .array(errorCodes().map(JSONValue.string))),
            ("results", .array(results.map(\.json))),
        ]).description
    }
}
