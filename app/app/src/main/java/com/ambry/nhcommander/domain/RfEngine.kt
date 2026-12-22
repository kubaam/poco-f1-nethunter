package com.ambry.nhcommander.domain

import com.ambry.nhcommander.model.RfAdapterCapability
import java.util.concurrent.ConcurrentHashMap

/**
 * Parses real Linux nl80211 (`iw dev`, `iw list`, `iw reg get`, `rfkill list`) and sysfs outputs,
 * and enforces bounded per-interface circuit-breaker recovery state.
 */
object RfEngine {

    data class IwDevInfo(
        val phy: String,
        val interfaceName: String,
        val type: String = "managed",
        val txPower: String = "unknown",
    )

    data class IwListPhy(
        val phy: String,
        val bands: List<String>,
        val ht: Boolean,
        val vht: Boolean,
        val he: Boolean,
        val dfs: Boolean,
        val monitorSupported: Boolean,
        val supportedModes: List<String>,
        val txFramesSupported: Boolean,
    )

    fun parseIwDev(lines: List<String>): List<IwDevInfo> {
        val out = mutableListOf<IwDevInfo>()
        var curPhy = "phy0"
        var curIf: String? = null
        var curType = "managed"
        var curPow = "unknown"

        fun flush() {
            val name = curIf ?: return
            out += IwDevInfo(curPhy, name, curType, curPow)
        }

        for (raw in lines) {
            val l = raw.trim()
            when {
                l.startsWith("phy#") -> curPhy = "phy" + l.substringAfter("#").trim()
                l.startsWith("Interface ") -> {
                    flush()
                    curIf = l.substringAfter("Interface ").trim()
                    curType = "managed"
                    curPow = "unknown"
                }
                l.startsWith("type ") -> curType = l.substringAfter("type ").trim()
                l.startsWith("txpower ") -> curPow = l.substringAfter("txpower ").trim()
            }
        }
        flush()
        return out
    }

    fun parseIwList(lines: List<String>): Map<String, IwListPhy> {
        val map = mutableMapOf<String, IwListPhy>()
        var phy: String? = null
        val bands = linkedSetOf<String>()
        var ht = false
        var vht = false
        var he = false
        var dfs = false
        var monitor = false
        val modes = mutableListOf<String>()
        var txFrames = false
        var section = ""

        fun flush() {
            val p = phy ?: return
            map[p] = IwListPhy(
                phy = p,
                bands = bands.toList(),
                ht = ht,
                vht = vht,
                he = he,
                dfs = dfs,
                monitorSupported = monitor,
                supportedModes = modes.toList(),
                txFramesSupported = txFrames,
            )
        }

        for (raw in lines) {
            val l = raw.trim()
            if (l.isEmpty()) continue
            if (l.startsWith("Wiphy ")) {
                flush()
                phy = l.substringAfter("Wiphy ").trim()
                bands.clear(); ht = false; vht = false; he = false; dfs = false
                monitor = false; modes.clear(); txFrames = false; section = ""
                continue
            }
            if (phy == null) continue
            when {
                l.startsWith("Supported interface modes:") -> section = "modes"
                l.startsWith("Supported TX frame types:") -> section = "tx_frames"
                l.startsWith("Supported RX frame types:") -> section = "rx_frames"
                l.startsWith("Band ") -> section = "band"
                section == "band" && (l == "Frequencies:" || l == "Bitrates (non-HT):") -> Unit
                l.endsWith(":") && !l.startsWith("*") && section != "tx_frames" -> section = ""
                section == "modes" && l.startsWith("* ") -> {
                    val m = l.removePrefix("* ").trim()
                    modes += m
                    if (m == "monitor") monitor = true
                }
                section == "tx_frames" && l.startsWith("* ") -> txFrames = true
                section == "band" -> {
                    val freqMatch = Regex("""\*\s+(\d{4})(?:\.\d+)?\s*MHz""").find(l)
                    if (freqMatch != null) {
                        val mhz = freqMatch.groupValues[1].toIntOrNull() ?: 0
                        when (mhz) {
                            in 2400..2500 -> bands += "2.4"
                            in 5000..5900 -> bands += "5"
                            in 5925..7125 -> bands += "6"
                        }
                    }
                    if (l.contains("radar detection") || l.contains("DFS")) dfs = true
                    if (l.startsWith("HT")) ht = true
                    if (l.startsWith("VHT")) vht = true
                    if (l.startsWith("HE ")) he = true
                }
            }
        }
        flush()
        return map
    }

    fun parseRegDomain(lines: List<String>): String {
        for (raw in lines) {
            val l = raw.trim()
            if (l.startsWith("country ")) {
                val cc = l.removePrefix("country ").substringBefore(":").trim()
                if (cc != "00" && cc.isNotBlank()) return cc
            }
        }
        return lines.firstOrNull { it.trim().startsWith("country ") }
            ?.trim()?.removePrefix("country ")?.substringBefore(":")?.trim()
            ?: "UNKNOWN"
    }

    fun buildRfAdapters(
        iwDevLines: List<String>,
        iwListLines: List<String>,
        regDomLines: List<String>,
        rfkillLines: List<String>,
        wlanDriver: String,
        bluetoothSummary: String,
    ): List<RfAdapterCapability> {
        val devs = parseIwDev(iwDevLines)
        val phys = parseIwList(iwListLines)
        val regDom = parseRegDomain(regDomLines)
        val rfkillText = rfkillLines.joinToString("\n").lowercase()
        val wifiBlocked = rfkillText.contains("wireless lan") && rfkillText.contains("soft blocked: yes")
        val btBlocked = rfkillText.contains("bluetooth") && rfkillText.contains("soft blocked: yes")

        val result = mutableListOf<RfAdapterCapability>()
        for (d in devs) {
            val p = phys[d.phy]
            val monSup = p?.monitorSupported == true
            val monAct = d.type == "monitor"
            val injStatus = when {
                monSup && (p?.txFramesSupported == true) -> "nl80211 monitor + TX frames advertised"
                monSup -> "Monitor mode supported (${d.phy}); TX frame flags dependent on driver"
                else -> "UNSUPPORTED by ${wlanDriver.ifBlank { "kernel driver" }}"
            }
            val rem = when {
                wifiBlocked -> "Run soft-reset (`rfkill unblock wifi`) to wake interface."
                !monSup -> "Driver '$wlanDriver' lacks monitor mode; use external USB OTG adapter (mt76/ath9k_htc) for monitor capture."
                else -> null
            }
            result += RfAdapterCapability(
                interfaceName = d.interfaceName,
                phy = d.phy,
                transport = "wifi",
                driver = wlanDriver.ifBlank { "nl80211" },
                busType = if (wlanDriver.contains("icnss")) "SoC/platform" else "USB/nl80211",
                bandsGhz = p?.bands ?: emptyList(),
                htSupported = p?.ht == true,
                vhtSupported = p?.vht == true,
                heSupported = p?.he == true,
                dfsSupported = p?.dfs == true,
                monitorSupported = monSup,
                monitorActive = monAct,
                injectionStatus = injStatus,
                rfkillBlocked = wifiBlocked,
                supportedModes = p?.supportedModes ?: emptyList(),
                regulatoryDomain = regDom,
                txPower = d.txPower,
                posture = if (wifiBlocked) "warn" else "pass",
                remediation = rem,
            )
        }

        if (bluetoothSummary.isNotBlank()) {
            val btEnabled = bluetoothSummary.contains("enabled: true", ignoreCase = true) ||
                bluetoothSummary.contains("state: ON", ignoreCase = true)
            result += RfAdapterCapability(
                interfaceName = "hci0",
                phy = "android-bt",
                transport = "ble",
                driver = "Android Bluetooth / BlueZ",
                busType = "HCI/SoC",
                bandsGhz = listOf("2.4"),
                monitorSupported = false,
                monitorActive = false,
                injectionStatus = "BLE GATT audit is strictly read-only",
                rfkillBlocked = btBlocked,
                regulatoryDomain = regDom,
                posture = if (btEnabled && !btBlocked) "pass" else "warn",
                remediation = if (btBlocked) "BlueZ rfkill is soft-blocked; Android HAL handles BLE unless an external USB BT dongle is attached." else null,
            )
        }
        return result
    }

    fun buildSoftResetCommand(rawIface: String): String? {
        val clean = CommandSanitizer.sanitizeInterface(rawIface) ?: return null
        return if (clean.startsWith("hci")) {
            "rfkill unblock bluetooth 2>/dev/null || true; hciconfig ${CommandSanitizer.shq(clean)} reset 2>&1 || echo 'HCI reset skipped (Android HAL controls internal BT)'"
        } else {
            "rfkill unblock wifi 2>/dev/null || true; ip link set ${CommandSanitizer.shq(clean)} down && sleep 1 && ip link set ${CommandSanitizer.shq(clean)} up && echo 'SOFT_RESET_OK'"
        }
    }
}

/** Tracks consecutive faults per radio/interface to prevent rapid retry storms. */
class InterfaceCircuitBreaker(
    private val threshold: Int = 3,
    private val cooldownMs: Long = 20_000L,
) {
    private val faults = ConcurrentHashMap<String, Int>()
    private val openUntil = ConcurrentHashMap<String, Long>()

    fun isOpen(iface: String): Boolean {
        val deadline = openUntil[iface] ?: return false
        if (System.currentTimeMillis() < deadline) return true
        openUntil.remove(iface)
        faults[iface] = 0
        return false
    }

    fun recordSuccess(iface: String) {
        faults[iface] = 0
        openUntil.remove(iface)
    }

    fun recordFault(iface: String): Boolean {
        val next = (faults[iface] ?: 0) + 1
        faults[iface] = next
        if (next >= threshold) {
            openUntil[iface] = System.currentTimeMillis() + cooldownMs
            return true
        }
        return false
    }
}
