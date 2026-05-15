package com.example.detector.checkers

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import androidx.annotation.RequiresPermission
import com.example.detector.model.DetectionCategory
import com.example.detector.model.DetectionResult
import java.net.NetworkInterface

internal class VpnChecker(context: Context) : BaseChecker(context) {

    companion object {
        private val VPN_INTERFACE_KEYWORDS = listOf(
            "tun",
            "tap",
            "ppp",
            "p2p",
            "ipsec",
            "wg",
            "vpn",
            "utun",
            "mullvad",
            "proton",
            "vnic"
        )

        private val KNOWN_VPN_PACKAGES = listOf(
            "com.wireguard.android",
            "com.nordvpn.android",
            "com.expressvpn.vpn",
            "ch.protonvpn.android",
            "net.mullvad.mullvadvpn",
            "com.surfshark.vpnclient.android",
            "de.blinkt.openvpn",
            "org.outline.android.client",
            "org.amnezia.vpn",
            "com.v2ray.ang",
            "app.hiddify.com",
            "com.github.kr328.clash",
            "com.happproxy"
        )
    }

    @RequiresPermission(Manifest.permission.ACCESS_NETWORK_STATE)
    override fun check(): DetectionResult {
        val details = mutableMapOf<String, Any>()
        val categories = mutableSetOf<DetectionCategory>()
        val signals = mutableListOf<Float>()

        // ACTIVE VPN TRANSPORT (Основной маркер)
        val transportVpn = hasActiveVpnTransport()
        details["transport_vpn"] = transportVpn
        if (transportVpn) {
            categories += DetectionCategory.VPN
            signals += 0.95f
        }

        // NETWORK CAPABILITIES ALIVE CHECK (Доп. проверка флагов)
        val hasVpnCapability = checkVpnCapabilityAlternative()
        details["vpn_capability_alternative"] = hasVpnCapability
        if (hasVpnCapability) {
            categories += DetectionCategory.VPN
            signals += 0.90f
        }

        // VPN INTERFACES (Низкоуровневый детект)
        val vpnInterfaces = detectVpnInterfaces()
        details["vpn_interfaces"] = vpnInterfaces
        if (vpnInterfaces.isNotEmpty()) {
            categories += DetectionCategory.VPN
            signals += 0.85f // живой tun-интерфейс - это почти 100% VPN
        }

        // VPN APPS (Косвенный маркер)
        val vpnApps = detectVpnApps()
        details["vpn_apps"] = vpnApps
        if (vpnApps.isNotEmpty()) {
            categories += DetectionCategory.VPN_APP
            signals += 0.20f
        }

        // ALWAYS ON VPN
        val alwaysOn = detectAlwaysOnVpn()
        details["always_on_vpn"] = alwaysOn
        if (alwaysOn) {
            categories += DetectionCategory.VPN
            signals += 0.6f
        }

        val confidence = calculateConfidence(signals)
        return DetectionResult(
            isAnonymizerDetected = confidence >= 0.5f,
            categories = categories,
            details = details,
            confidence = confidence
        )
    }

    @RequiresPermission(Manifest.permission.ACCESS_NETWORK_STATE)
    private fun hasActiveVpnTransport(): Boolean {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val network = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(network) ?: return false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } catch (_: Exception) {
            false
        }
    }

    private fun checkVpnCapabilityAlternative(): Boolean {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val activeNetwork = cm.activeNetwork ?: return false

            val linkProperties = cm.getLinkProperties(activeNetwork)
            val interfaceName = linkProperties?.interfaceName?.lowercase() ?: ""

            val hasVpnInterfaceName = VPN_INTERFACE_KEYWORDS.any { keyword ->
                interfaceName.contains(keyword)
            }

            val caps = cm.getNetworkCapabilities(activeNetwork)
            val hasMissingVpnCapability =
                caps != null && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)

            hasVpnInterfaceName || hasMissingVpnCapability
        } catch (_: Exception) {
            false
        }
    }

    private fun detectVpnInterfaces(): List<String> {
        return try {
            NetworkInterface.getNetworkInterfaces()
                ?.toList()
                ?.filter { iface ->
                    iface.isUp && !iface.isLoopback && VPN_INTERFACE_KEYWORDS.any { keyword ->
                        iface.name.contains(keyword, ignoreCase = true)
                    }
                }
                ?.map { it.name }
                ?: emptyList()
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun detectVpnApps(): List<String> {
        return KNOWN_VPN_PACKAGES.filter { pkg ->
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    packageManager.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    packageManager.getPackageInfo(pkg, 0)
                }
                true
            } catch (_: PackageManager.NameNotFoundException) {
                false
            } catch (_: Exception) {
                false
            }
        }
    }

    private fun detectAlwaysOnVpn(): Boolean {
        return try {
            val value = Settings.Secure.getString(contentResolver, "always_on_vpn_app")
            !value.isNullOrEmpty()
        } catch (_: Exception) {
            false
        }
    }
}