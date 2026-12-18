package dev.polyjose

import androidx.test.platform.app.InstrumentationRegistry
import dev.polyjose.mldsa.MlDsaChecks
import org.junit.Assert.fail
import org.junit.Test

/**
 * ML-DSA (RFC 9964) on the device against the AAR's release-built `libpolyjose_ffi.so` (feature
 * 0036 T04; PRD 0011 R9, R13): every check of the shared [MlDsaChecks], the 512 KiB thread
 * included, the RFC 9964 A.1 keys read from the test APK's `conformance/vectors/` assets. A failure
 * names each check that failed.
 */
class MlDsaInstrumentedTest {
    @Test
    fun everyMlDsaCheckPasses() {
        val assets = InstrumentationRegistry.getInstrumentation().context.assets
        val read = { path: String -> assets.open("conformance/vectors/$path").use { String(it.readBytes(), Charsets.UTF_8) } }
        val failures = MlDsaChecks.all(read).mapNotNull { (name, check) ->
            try {
                check()
                null
            } catch (e: Throwable) {
                "$name: $e"
            }
        }
        if (failures.isNotEmpty()) fail(failures.joinToString("\n"))
    }
}
