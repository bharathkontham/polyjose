# Shared Kotlin test sources

`kotlin/` is a source directory of both test source sets: `:polyjose-jvm`'s `test` (JUnit 5, on the
host JVM) and `:polyjose`'s `androidTest` (instrumented, on the emulator). Code here uses no
JVM-only API (no `java.nio.file`, no `java.io.File`) and no test framework, so it compiles in both.

## The conformance runner (`dev.polyjose.conformance`)

The Kotlin runner of ADR 0034: it runs every file of `conformance/vectors/` through the generated
Kotlin API, following the "Binding runners" rules and operation mapping of
[`conformance/README.md`](../../../conformance/README.md), and returns the results document,
`vectors_digest` included (ADR 0060).

| File | Does |
|---|---|
| `Runner.kt` | `Runner.run(runner, inputs, schemaJson)`: validates, skips (only `feature:` reasons, ADR 0034 §3, ADR 0056), runs and compares each vector; returns a `ResultsDocument` whose `toJson()` is the results file |
| `Operations.kt` | one handler per vector `operation`, calling the generated API; outcomes compare by `PolyjoseException.code()` (ADR 0030 §5) |
| `VectorsDigest.kt` | the ADR 0060 digest, with `java.security.MessageDigest` |
| `Json.kt`, `Schema.kt` | a strict RFC 8259 scan (duplicate members fail, value spans kept) over `org.json` values, and the `vectors.schema.json` keyword subset |
| `VectorInput.kt` | what a host hands in: `VectorBytes(path, bytes)` per regular `*.json` file, or `VectorUnreadable(path, problem)` for a symbolic link or an unreadable file |

A host:

1. finds every regular `*.json` file under the vectors (recursively), reads each **once** as raw
   bytes and passes `VectorBytes("<path relative to conformance/vectors, / separators>", bytes)`;
   links and unreadable files go in as `VectorUnreadable` (a `fail`, no digest line);
2. passes the text of `conformance/schema/vectors.schema.json` (the runner validates every vector against it);
3. calls `Runner.run("jvm" | "android-emulator", inputs, schema)` and writes `toJson()` to
   `target/conformance/<runner>.json`, then fails on any entry in `failures`.

The run throws, and the host must write no file, when no vector file was read (ADR 0060 §3).

- **JVM:** `jvm/src/test/kotlin/dev/polyjose/ConformanceTest.kt` reads
  `polyjose.vectors` and its sibling `schema/vectors.schema.json`, and writes `polyjose.conformanceResults`.
- **Android** (feature 0008 T03): the same runner over the test APK's assets. The bytes hashed must
  be the bundled bytes it parsed, so a bundle that differs from the checkout fails parity.

## ML-DSA checks (`dev.polyjose.mldsa`)

`MlDsaChecks.all(vectorText, log)` (RFC 9964; ADR 0078 §8): ML-DSA-44/65/87 generate, sign
and verify, a JWT verified with a mixed JWK Set (EC, AKP, OKP), a wrong-length `priv`, the RFC 9964
A.1 thumbprints, ML-DSA-87 on a 512 KiB thread (also through a `Key` object, which logs the thread
size), and a marked `priv` absent from errors and printed records. `vectorText` reads a file under
`conformance/vectors/` by its `/`-separated path; `log` writes to the test log. Hosts:
`jvm/src/test/kotlin/dev/polyjose/MlDsaTest.kt` and
`android/src/androidTest/kotlin/dev/polyjose/MlDsaInstrumentedTest.kt`.

## Key-object checks (`dev.polyjose.keyobject`)

`KeyObjectChecks.all(vectorText, nativeBytes, log)` (ADR 0075, ADR 0076, ADR 0080 §5): the
members and the eleven `…WithKey` operations against their JWK-text twins on RFC inputs, the
allow-lists, use after `close()` of every member and operation (`InvalidKey`), double close, close
during 8 concurrent threads (100 rounds), 10,000 unclosed and temporary keys under `System.gc()`
pressure (every wrapper and handle collected, native memory flat, so the cleaner freed them), the
RFC 9964 A.1 AKP keys, a platform key's public JWK as a `Key`, and no secret in any printed key or
error. `nativeBytes` is the host's native heap count, or `null` where the allocator gives none (the
JVM on Windows: the GC check then checks the collection only, and its name and log line say the
freed bytes were not measured). Hosts:
`jvm/src/test/kotlin/dev/polyjose/KeyObjectTest.kt` (the C allocator's statistics on macOS and
glibc Linux, none on Windows) and
`android/src/androidTest/kotlin/dev/polyjose/KeyObjectInstrumentedTest.kt`
(`Debug.getNativeHeapAllocatedSize()`).

The conformance runner's key mode (conformance/README.md "Key mode") runs every passing vector with
a key-object form again with `Key`/`KeySet` objects and compares the outcomes in the runner;
`ResultsDocument.keyModeEqual` and `keyModeFailures` hold the result, never the results file.
