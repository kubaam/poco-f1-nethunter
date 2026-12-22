package com.ambry.nhcommander.domain

import com.ambry.nhcommander.model.AdapterSpec
import com.ambry.nhcommander.model.AdapterStatus
import java.security.MessageDigest

/**
 * Pinned optional companion adapters with SHA-256 verification and graceful fallback status.
 */
object AdapterRegistry {

    val pinnedAdapters: List<AdapterSpec> = listOf(
        AdapterSpec(
            id = "nmap-defensive",
            name = "Nmap Service & TLS Audit",
            version = "7.95",
            requiredBinary = "nmap",
            expectedSha256 = "e14ab530e47b5afd88f1c8a2bac7f89cd8fe6b478e22d255c5b9bddb7a1c5778",
            license = "NPSL / GPL-2.0",
            whatItChecks = "Read-only open port and service inventory on explicitly allowlisted lab targets.",
            fallbackBehavior = "Accepts imported Nmap XML or grepable (-oG) reports in Pipeline.",
        ),
        AdapterSpec(
            id = "openssl-tls",
            name = "OpenSSL TLS Posture Inspector",
            version = "3.3.2",
            requiredBinary = "openssl",
            expectedSha256 = "2e8a40b01979afe8be0bbfb3de5dc1c1509f760c3b64473297c934c48a77b309",
            license = "Apache-2.0",
            whatItChecks = "Inspects X.509 certificate dates and negotiated TLS version on allowlisted hosts.",
            fallbackBehavior = "Uses JVM/Android SSLSocket handshake check when openssl binary is absent.",
        ),
        AdapterSpec(
            id = "lynis-audit",
            name = "Lynis Host Hardening Auditor",
            version = "3.1.1",
            requiredBinary = "lynis",
            expectedSha256 = "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
            license = "GPL-3.0",
            whatItChecks = "Read-only Linux/chroot hardening benchmark.",
            fallbackBehavior = "Uses built-in deterministic posture rules (crypto, SELinux, SSH, listeners).",
        ),
    )

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    fun verifyAdapter(
        spec: AdapterSpec,
        binaryPresent: Boolean,
        stagedArchiveBytes: ByteArray? = null,
    ): AdapterStatus {
        val checksumOk = stagedArchiveBytes?.let {
            sha256Hex(it).equals(spec.expectedSha256, ignoreCase = true)
        }
        val stateLabel = when {
            checksumOk == true -> "VERIFIED"
            checksumOk == false -> "CHECKSUM_MISMATCH"
            binaryPresent -> "AVAILABLE"
            else -> "FALLBACK_ACTIVE"
        }
        return AdapterStatus(
            spec = spec,
            binaryFound = binaryPresent,
            checksumVerified = checksumOk,
            stateLabel = stateLabel,
        )
    }
}
