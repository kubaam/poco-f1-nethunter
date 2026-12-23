package com.ambry.nhcommander

import com.ambry.nhcommander.domain.CommandSanitizer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TargetValidatorTest {

    @Test
    fun allowsAnyValidIpCidrOrHostname() {
        assertEquals("127.0.0.1", CommandSanitizer.validateTargetSyntax("127.0.0.1").getOrNull())
        assertEquals("8.8.8.8", CommandSanitizer.validateTargetSyntax("8.8.8.8").getOrNull())
        assertEquals("192.168.50.0/24", CommandSanitizer.validateTargetSyntax("192.168.50.0/24").getOrNull())
        assertEquals("example.com", CommandSanitizer.validateTargetSyntax("Example.COM").getOrNull())
        assertEquals("::1", CommandSanitizer.validateTargetSyntax("::1").getOrNull())
    }

    @Test
    fun rejectsShellMetacharactersAndEmptyInputs() {
        assertTrue(CommandSanitizer.validateTargetSyntax("127.0.0.1;id").isFailure)
        assertTrue(CommandSanitizer.validateTargetSyntax("127.0.0.1\$(whoami)").isFailure)
        assertTrue(CommandSanitizer.validateTargetSyntax("").isFailure)
        assertTrue(CommandSanitizer.validateTargetSyntax("bad host").isFailure)
    }

    @Test
    fun sanitizesInterfaceAndQuotesValues() {
        assertEquals("'a'\\''b'", CommandSanitizer.shq("a'b"))
        assertEquals("wlan0", CommandSanitizer.sanitizeInterface("wlan0"))
        assertNull(CommandSanitizer.sanitizeInterface("wlan0;rm -rf /"))
    }

    @Test
    fun validatesNetHunterServiceAndKexBuilders() {
        assertTrue(CommandSanitizer.buildServiceControl("ssh", "start")!!.contains("service 'ssh' 'start'"))
        assertTrue(CommandSanitizer.buildServiceControl("all", "start")!!.contains("/root/start-services.sh"))
        assertNull(CommandSanitizer.buildServiceControl("ssh;id", "start"))
        assertNull(CommandSanitizer.buildServiceControl("ssh", "rm"))

        assertTrue(CommandSanitizer.buildKexControl("start")!!.contains("tigervncserver :1 -localhost yes"))
        assertTrue(CommandSanitizer.buildKexControl("stop")!!.contains("-kill :1"))
        assertNull(CommandSanitizer.buildKexControl("evil"))

        assertTrue(CommandSanitizer.buildNiktoScan("10.10.10.1").contains("nikto -h 'http://10.10.10.1'"))
        assertTrue(CommandSanitizer.buildPacketCapture("wlan0", 10).contains("timeout 10 tcpdump"))
    }
}
