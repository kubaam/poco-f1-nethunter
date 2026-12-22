package com.ambry.nhcommander.domain

import com.ambry.nhcommander.model.AllowlistEntry

sealed class ValidationResult {
    data class Allowed(val normalized: String, val reason: String) : ValidationResult()
    data class Rejected(val reason: String) : ValidationResult()
}

/**
 * Pure Kotlin explicit target allowlist validator.
 * Supports IPv4 addresses, IPv4 CIDRs (/0..32), IPv6 loopback (::1, ::1/128), and RFC-1123 hostnames.
 * Rejects empty inputs, whitespace, and shell metacharacters.
 */
object AllowlistValidator {
    private val SHELL_META = Regex("""[;&|`$><\\\n\r\t\u0000'"(){}\[\]*?~!]""")
    private val HOSTNAME = Regex(
        """^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"""
    )

    fun defaultEntries(timestampUtc: String): List<AllowlistEntry> = listOf(
        AllowlistEntry("127.0.0.1/32", "local-loopback-v4", timestampUtc),
        AllowlistEntry("::1/128", "local-loopback-v6", timestampUtc),
        AllowlistEntry("localhost", "local-host", timestampUtc),
    )

    fun validateSyntax(raw: String): Result<String> {
        val cleaned = raw.trim()
        if (cleaned.isEmpty()) {
            return Result.failure(IllegalArgumentException("Target must not be empty."))
        }
        if (SHELL_META.containsMatchIn(cleaned) || cleaned.contains(' ')) {
            return Result.failure(IllegalArgumentException("Target contains disallowed whitespace or shell metacharacters."))
        }
        if (cleaned == "::1" || cleaned == "::1/128") {
            return Result.success(cleaned)
        }
        if (parseIpv4Cidr(cleaned) != null) {
            return Result.success(cleaned)
        }
        if (HOSTNAME.matches(cleaned)) {
            return Result.success(cleaned.lowercase())
        }
        return Result.failure(IllegalArgumentException("Invalid IPv4, CIDR, or hostname: '$cleaned'."))
    }

    fun checkTarget(rawTarget: String, allowlist: List<AllowlistEntry>): ValidationResult {
        val normalized = validateSyntax(rawTarget).getOrElse {
            return ValidationResult.Rejected(it.message ?: "Invalid target syntax.")
        }

        val exact = allowlist.firstOrNull { it.value.equals(normalized, ignoreCase = true) }
        if (exact != null) {
            return ValidationResult.Allowed(normalized, "Matched allowlist rule '${exact.value}'.")
        }

        if (normalized == "::1" && allowlist.any { it.value == "::1/128" || it.value == "::1" }) {
            return ValidationResult.Allowed(normalized, "Matched IPv6 loopback allowlist rule.")
        }

        val candCidr = parseIpv4Cidr(normalized)
        if (candCidr != null) {
            for (rule in allowlist) {
                val allowedCidr = parseIpv4Cidr(rule.value) ?: continue
                if (isSubnetOf(candCidr, allowedCidr)) {
                    return ValidationResult.Allowed(
                        normalized,
                        "Target $normalized is inside allowlisted scope ${rule.value}.",
                    )
                }
            }
        }

        return ValidationResult.Rejected(
            "Target '$normalized' is outside the explicit lab allowlist. Add it under Readiness/Audit before running.",
        )
    }

    private data class Ipv4Cidr(val network: Long, val prefix: Int) {
        val mask: Long = if (prefix == 0) 0L else (-1L shl (32 - prefix)) and 0xFFFFFFFFL
        val maskedNetwork: Long = network and mask
    }

    private fun parseIpv4Cidr(value: String): Ipv4Cidr? {
        val parts = value.split("/")
        if (parts.size > 2) return null
        val ipVal = parseIpv4(parts[0]) ?: return null
        val prefix = if (parts.size == 2) {
            parts[1].toIntOrNull()?.takeIf { it in 0..32 } ?: return null
        } else {
            32
        }
        return Ipv4Cidr(ipVal, prefix)
    }

    private fun parseIpv4(ip: String): Long? {
        val octets = ip.split(".")
        if (octets.size != 4) return null
        var result = 0L
        for (o in octets) {
            val n = o.toIntOrNull() ?: return null
            if (n !in 0..255) return null
            result = (result shl 8) or n.toLong()
        }
        return result
    }

    private fun isSubnetOf(candidate: Ipv4Cidr, parent: Ipv4Cidr): Boolean {
        if (candidate.prefix < parent.prefix) return false
        return (candidate.maskedNetwork and parent.mask) == parent.maskedNetwork
    }
}
