package dev.polyjose

import dev.polyjose.mldsa.MlDsaChecks
import java.nio.file.Files
import java.nio.file.Paths
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory

/**
 * ML-DSA (RFC 9964) on the host JVM against the release-built host library (feature 0036 T04;
 * PRD 0011 R9, R13): every check of the shared [MlDsaChecks], as one JUnit test each, the RFC 9964
 * A.1 keys read from the checkout's `conformance/vectors/`.
 */
class MlDsaTest {
    @TestFactory
    fun mlDsaChecks(): List<DynamicTest> {
        val vectors = Paths.get(
            System.getProperty("polyjose.vectors") ?: error("system property polyjose.vectors is not set (bindings/kotlin/jvm/build.gradle.kts)"),
        )
        val read = { path: String -> String(Files.readAllBytes(vectors.resolve(path)), Charsets.UTF_8) }
        return MlDsaChecks.all(read).map { (name, check) -> DynamicTest.dynamicTest(name) { check() } }
    }
}
