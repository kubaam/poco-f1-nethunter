package com.ambry.nhcommander

import com.ambry.nhcommander.domain.AllowlistValidator
import com.ambry.nhcommander.domain.CommandSanitizer
import com.ambry.nhcommander.domain.ValidationResult
import com.ambry.nhcommander.model.AllowlistEntry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AllowlistValidatorTest {

    private val allowlist = listOf(
        AllowlistEntry("127.0.0.1/32", "loopback", "2026-12-22T00:00:00Z"),
        AllowlistEntry("192.168.50.0/24", "lab-lan", "2026-12-22T00:00:00Z"),
        AllowlistEntry("lab-router.local", "router", "2026-12-22T00:00:00Z"),
    )

    @Test
    fun allowsExactAndCidrContainment() {
        assertTrue(AllowlistValidator.checkTarget("127.0.0.1", allowlist) is ValidationResult.Allowed)
        assertTrue(AllowlistValidator.checkTarget("192.168.50.42", allowlist) is ValidationResult.Allowed)
        assertTrue(AllowlistValidator.checkTarget("192.168.50.0/28", allowlist) is ValidationResult.Allowed)
        assertTrue(AllowlistValidator.checkTarget("lab-router.local", allowlist) is ValidationResult.Allowed)
    }

    @Test
    fun rejectsOutOfScopeTargets() {
        assertTrue(AllowlistValidator.checkTarget("192.168.51.1", allowlist) is ValidationResult.Rejected)
        assertTrue(AllowlistValidator.checkTarget("8.8.8.8", allowlist) is ValidationResult.Rejected)
        assertTrue(AllowlistValidator.checkTarget("example.com", allowlist) is ValidationResult.Rejected)
    }

    @Test
    fun rejectsShellMetacharacters() {
        assertTrue(AllowlistValidator.checkTarget("127.0.0.1;id", allowlist) is ValidationResult.Rejected)
        assertTrue(AllowlistValidator.checkTarget("127.0.0.1\$(whoami)", allowlist) is ValidationResult.Rejected)
        assertTrue(AllowlistValidator.checkTarget("", allowlist) is ValidationResult.Rejected)
    }

    @Test
    fun sanitizesInterfaceAndQuotesValues() {
        assertEquals("'a'\\''b'", CommandSanitizer.shq("a'b"))
        assertEquals("wlan0", CommandSanitizer.sanitizeInterface("wlan0"))
        assertNull(CommandSanitizer.sanitizeInterface("wlan0;rm -rf /"))
    }
}
