package dev.polyjose.sample

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Runs on the emulator against the minified release build of the sample (testBuildType
 * "release"): if R8 had removed or renamed what JNA or the UniFFI-generated Kotlin need, these
 * calls would fail to load the library, bind a native method or read a `Structure` (ADR 0033 §2).
 * AndroidJUnitRunner runs it as a plain JUnit 4 class.
 */
class R8ProbeTest {
    /** The library loads through JNA and returns a version string (ADR 0030 §4). */
    @Test
    fun theLibraryLoadsAndReportsItsVersion() {
        assertTrue(R8Probe.libraryVersion().isNotEmpty())
    }

    /** An ES256 compact JWS round trip returns the signed payload (RFC 7515 §7.1, RFC 7518 §3.4). */
    @Test
    fun anEs256RoundTripReturnsThePayload() {
        val payload = "polyjose R8 sample".toByteArray()
        assertArrayEquals(payload, R8Probe.es256RoundTrip(payload))
    }

    /** A JWK that is not JSON fails with the stable code InvalidJson (RFC 7517 §4, ADR 0033 §3). */
    @Test
    fun anInvalidJwkIsReportedByItsCode() {
        assertEquals("InvalidJson", R8Probe.invalidJwkCode())
    }

    /**
     * An app class implementing `PlatformKey`, renamed by R8, is called back from Rust and signs
     * an ES256 JWS that verifies (ADR 0071 §5, RFC 7515 §7.1).
     */
    @Test
    fun anAppPlatformKeySignsAfterMinification() {
        val payload = "polyjose R8 platform key".toByteArray()
        assertArrayEquals(payload, R8Probe.platformKeyRoundTrip(payload))
    }

    /** A `PlatformKeyException` thrown by an app class reaches Rust and comes back as KeyNotFound. */
    @Test
    fun anAppPlatformKeyErrorIsReportedByItsCode() {
        assertEquals("KeyNotFound", R8Probe.platformKeyNotFoundCode())
    }

    /**
     * The hand-written key objects survive minification (ADR 0080 §6): a sign and verify with key
     * objects returns the payload, and a closed key gives the code InvalidKey (ADR 0076 §3).
     */
    @Test
    fun keyObjectsWorkAfterMinification() {
        val payload = "polyjose R8 key object".toByteArray()
        val (verified, code) = R8Probe.keyObjectRoundTrip(payload)
        assertArrayEquals(payload, verified)
        assertEquals("InvalidKey", code)
    }

    /**
     * Keys passed only as temporaries, under GC pressure, all verify and are all collected: the
     * reachability fence of the minified forwarders holds (ADR 0080 §2, §6).
     */
    @Test
    fun temporaryKeysVerifyAndAreCollectedAfterMinification() {
        val (verified, reachable) = R8Probe.temporaryKeys(2_000)
        assertEquals(2_000, verified)
        assertEquals(0, reachable)
    }
}
