package dev.polyjose

import com.sun.jna.Native
import com.sun.jna.Platform
import com.sun.jna.Pointer
import com.sun.jna.Structure
import dev.polyjose.keyobject.KeyObjectChecks
import java.lang.reflect.Modifier
import java.nio.file.Files
import java.nio.file.Paths
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestFactory

/**
 * The key objects (ADR 0075, ADR 0076, ADR 0080 §5) on the host JVM against the release-built host
 * library: every check of the shared [KeyObjectChecks], as one JUnit test each. The native byte
 * count of the GC check is the C allocator's own: `malloc_zone_statistics` on macOS, `mallinfo2`
 * on Linux (glibc 2.33 or later), which count the Rust heap and not the Java heap. Windows (the
 * `win32-x86-64` host of binding-android.yml) has no such figure: the Rust heap there is the
 * process heap, which `HeapWalk` counts only slowly and the process memory counters only coarsely
 * (freed pages stay committed), so on Windows alone the GC check runs without the byte bound and
 * its name and log line say so. Any other host fails.
 */
class KeyObjectTest {
    @TestFactory
    fun keyObjectChecks(): List<DynamicTest> {
        val vectors = Paths.get(
            System.getProperty("polyjose.vectors") ?: error("system property polyjose.vectors is not set (bindings/kotlin/jvm/build.gradle.kts)"),
        )
        val read = { path: String -> String(Files.readAllBytes(vectors.resolve(path)), Charsets.UTF_8) }
        return KeyObjectChecks.all(read, nativeBytes()).map { (name, check) -> DynamicTest.dynamicTest(name) { check() } }
    }

    /**
     * Java finds the eleven key-object functions as static methods of `dev.polyjose.PolyjoseKeys`
     * (`@file:JvmName` of KeyObjects.kt), and a call through that class works as the Kotlin call.
     */
    @Test
    fun javaCallersFindTheKeyObjectFunctionsOnPolyjoseKeys() {
        val keys = Class.forName("dev.polyjose.PolyjoseKeys")
        val statics = keys.methods.filter { Modifier.isStatic(it.modifiers) }.map { it.name }.toSet()
        val eleven = listOf(
            "jwsSignCompactWithKey", "jwsVerifyCompactWithKey", "jwsVerifyJsonWithKey", "jweEncryptCompactWithKey",
            "jweDecryptCompactWithKey", "jweDecryptJsonWithKey", "jwtSignWithKey", "jwtVerifyWithKey", "jwtVerifyWithKeySet",
            "jwtDecryptNestedWithKey", "jwtDecryptNestedWithKeySet",
        )
        for (name in eleven) assertTrue(name in statics, "PolyjoseKeys.$name is a static method")
        Key.fromJwk(jwkGenerateForAlg("HS256")).use { key ->
            val sign = keys.getMethod("jwtSignWithKey", String::class.java, Key::class.java, JwtSignOptions::class.java)
            val token = sign.invoke(null, """{"sub":"java"}""", key, JwtSignOptions(alg = "HS256")) as String
            val options = JwtVerifyOptions(allowedAlgs = listOf("HS256"), allowMissingExp = true)
            assertEquals("HS256", jwtVerifyWithKey(token, key, options).alg)
        }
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

    /**
     * The host's native-bytes reading for the GC check: `null` (no byte bound) on Windows only, by
     * name; a host that is none of macOS, Linux and Windows fails rather than skipping the bound.
     */
    private fun nativeBytes(): (() -> Long)? = when {
        Platform.isMac() -> { -> MallocStatistics().also { LibSystem.malloc_zone_statistics(null, it) }.sizeInUse }
        Platform.isLinux() -> { -> Glibc.mallinfo2().let { it.uordblks + it.hblkhd } }
        Platform.isWindows() -> null.also { println("key objects: Windows has no allocator statistics; the GC check runs without its native-bytes bound") }
        else -> error("no allocator statistics on ${System.getProperty("os.name")}")
    }
}
