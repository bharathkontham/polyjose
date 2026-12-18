package dev.polyjose

import com.sun.jna.Native
import com.sun.jna.Platform
import com.sun.jna.Pointer
import com.sun.jna.Structure
import dev.polyjose.keyobject.KeyObjectChecks
import java.nio.file.Files
import java.nio.file.Paths
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory

/**
 * The key objects (ADR 0075, ADR 0076, ADR 0080 §5) on the host JVM against the release-built host
 * library: every check of the shared [KeyObjectChecks], as one JUnit test each. The native byte
 * count of the GC check is the C allocator's own: `malloc_zone_statistics` on macOS, `mallinfo2`
 * on Linux (glibc), which count the Rust heap and not the Java heap.
 */
class KeyObjectTest {
    @TestFactory
    fun keyObjectChecks(): List<DynamicTest> {
        val vectors = Paths.get(
            System.getProperty("polyjose.vectors") ?: error("system property polyjose.vectors is not set (bindings/kotlin/jvm/build.gradle.kts)"),
        )
        val read = { path: String -> String(Files.readAllBytes(vectors.resolve(path)), Charsets.UTF_8) }
        return KeyObjectChecks.all(read, ::mallocBytesInUse).map { (name, check) -> DynamicTest.dynamicTest(name) { check() } }
    }

    /** `malloc_statistics_t` of macOS `<malloc/malloc.h>`. */
    @Structure.FieldOrder("blocksInUse", "sizeInUse", "maxSizeInUse", "sizeAllocated")
    class MallocStatistics : Structure() {
        @JvmField var blocksInUse: Int = 0
        @JvmField var sizeInUse: Long = 0
        @JvmField var maxSizeInUse: Long = 0
        @JvmField var sizeAllocated: Long = 0
    }

    /** `struct mallinfo2` of glibc `<malloc.h>`: ten `size_t` fields, `uordblks` the bytes in use. */
    @Structure.FieldOrder("arena", "ordblks", "smblks", "hblks", "hblkhd", "usmblks", "fsmblks", "uordblks", "fordblks", "keepcost")
    class MallInfo2 : Structure(), Structure.ByValue {
        @JvmField var arena: Long = 0
        @JvmField var ordblks: Long = 0
        @JvmField var smblks: Long = 0
        @JvmField var hblks: Long = 0
        @JvmField var hblkhd: Long = 0
        @JvmField var usmblks: Long = 0
        @JvmField var fsmblks: Long = 0
        @JvmField var uordblks: Long = 0
        @JvmField var fordblks: Long = 0
        @JvmField var keepcost: Long = 0
    }

    /** macOS libSystem (each object registers only what its platform has). */
    private object LibSystem {
        init {
            Native.register("System")
        }

        @JvmStatic external fun malloc_zone_statistics(zone: Pointer?, stats: MallocStatistics)
    }

    /** glibc. */
    private object Glibc {
        init {
            Native.register("c")
        }

        @JvmStatic external fun mallinfo2(): MallInfo2
    }

    private fun mallocBytesInUse(): Long = when {
        Platform.isMac() -> MallocStatistics().also { LibSystem.malloc_zone_statistics(null, it) }.sizeInUse
        Platform.isLinux() -> Glibc.mallinfo2().let { it.uordblks + it.hblkhd }
        else -> error("no allocator statistics on ${System.getProperty("os.name")}")
    }
}
