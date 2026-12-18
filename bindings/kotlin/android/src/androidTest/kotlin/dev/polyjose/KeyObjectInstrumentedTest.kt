package dev.polyjose

import android.os.Debug
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import dev.polyjose.keyobject.KeyObjectChecks
import org.junit.Assert.fail
import org.junit.Test

/**
 * The key objects (ADR 0075, ADR 0076, ADR 0080 §5) on the device against the AAR's release-built
 * `libpolyjose_ffi.so`: every check of the shared [KeyObjectChecks], the RFC 9964 A.1 keys read from
 * the test APK's `conformance/vectors/` assets. The native byte count of the GC check is the
 * allocator's own, `Debug.getNativeHeapAllocatedSize()`. A failure names each check that failed.
 */
class KeyObjectInstrumentedTest {
    @Test
    fun everyKeyObjectCheckPasses() {
        val assets = InstrumentationRegistry.getInstrumentation().context.assets
        val read = { path: String -> assets.open("conformance/vectors/$path").use { String(it.readBytes(), Charsets.UTF_8) } }
        // Logged under the tag scripts/run-instrumented.sh prints after the run (the cleaner, the
        // native bytes).
        val failures = KeyObjectChecks.all(read, { Debug.getNativeHeapAllocatedSize() }) { Log.i("polyjose-t04", it) }.mapNotNull { (name, check) ->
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
