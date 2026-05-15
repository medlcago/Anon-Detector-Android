package com.example.detector.checkers

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.provider.Settings
import com.example.detector.model.DetectionCategory
import com.example.detector.model.DetectionResult
import java.net.*

internal class ProxyChecker(context: Context) : BaseChecker(context) {

    companion object {
        private val ORBOT_PACKAGES = listOf(
            "org.torproject.android",
            "org.torproject.torbrowser",
            "org.torproject.torbrowser_alpha"
        )
        private val PSIPHON_PACKAGES = listOf(
            "com.psiphon3",
            "com.psiphon3.subscription",
            "ca.psiphon.conduit"
        )

        private val ORBOT_SOCKS_PORTS = listOf(9050, 9051, 9150)
        private val ORBOT_HTTP_PORTS = listOf(8118, 8218)

        // 60577 - специфичный порт Psiphon Core
        private val PSIPHON_PORTS = listOf(1080, 8080, 443, 60577)

        // Дополнительные порты локальных прокси (Hiddify, v2rayNG, Sing-box и др.) ---
        private val ADDITIONAL_PROXY_PORTS = listOf(
            12334,  // Hiddify (mixed)
            12337,  // Hiddify
            10808, // v2rayNG / Matsuri (SOCKS5 дефолт)
            10809, // v2rayNG / Matsuri (HTTP дефолт)
            2080,  // SagerNet / AnXray (SOCKS5)
            2081,  // SagerNet / AnXray (HTTP)
            64533, // Clash/ClashMeta (mixed)
            1081   // Альтернативный SOCKS5
        )

        private const val SOCKET_TIMEOUT_MS = 250
    }

    override fun check(): DetectionResult {
        val details = mutableMapOf<String, Any>()
        val categories = mutableSetOf<DetectionCategory>()
        val signals = mutableListOf<Float>()

        // Системный прокси (Wi-Fi / Глобальные настройки)
        val systemProxy = checkSystemProxy()
        if (systemProxy.isNotEmpty()) {
            details["system_proxy"] = systemProxy
            categories.add(DetectionCategory.PROXY)
            signals += 0.70f
        }

        // JVM ProxySelector
        val jvmProxy = checkJvmProxy()
        if (jvmProxy.isNotEmpty()) {
            details["jvm_proxy"] = jvmProxy
            categories.add(DetectionCategory.PROXY)
            signals += 0.60f
        }

        // Переменные окружения и System Properties
        val envAndPropProxy = checkEnvAndPropertiesProxy()
        if (envAndPropProxy.isNotEmpty()) {
            details["env_and_properties_proxy"] = envAndPropProxy
            categories.add(DetectionCategory.PROXY)
            signals += 0.50f
        }


        // ДЕТЕКТ СЛЕДОВ ORBOT (TOR)
        val orbotInstalled = checkPackages(ORBOT_PACKAGES)
        if (orbotInstalled.isNotEmpty()) {
            details["orbot_installed"] = orbotInstalled
            categories.addAll(listOf(DetectionCategory.ORBOT, DetectionCategory.TOR))
            signals += 0.35f
        }

        val orbotRunning = checkPorts(ORBOT_SOCKS_PORTS + ORBOT_HTTP_PORTS)
        if (orbotRunning.isNotEmpty()) {
            details["orbot_running_ports"] = orbotRunning
            categories.addAll(listOf(DetectionCategory.ORBOT, DetectionCategory.TOR))
            signals += 0.95f
        }


        if (checkOrbotVpnService()) {
            details["orbot_vpn_service_available"] = true
            categories.add(DetectionCategory.ORBOT)
            signals += 0.30f
        }

        // ДЕТЕКТ СЛЕДОВ PSIPHON
        val psiphonInstalled = checkPackages(PSIPHON_PACKAGES)
        if (psiphonInstalled.isNotEmpty()) {
            details["psiphon_installed"] = psiphonInstalled
            categories.add(DetectionCategory.PSIPHON)
            signals += 0.35f
        }

        val psiphonRunning = checkPorts(PSIPHON_PORTS)
        if (psiphonRunning.isNotEmpty()) {
            details["psiphon_running_ports"] = psiphonRunning
            if (psiphonRunning.contains(60577)) {
                categories.add(DetectionCategory.PSIPHON)
            } else {
                categories.addAll(listOf(DetectionCategory.PSIPHON, DetectionCategory.PROXY))
            }
            signals += 0.85f
        }


        // ДЕТЕКТ ДОПОЛНИТЕЛЬНЫХ ЛОКАЛЬНЫХ ПРОКСИ (Hiddify, v2ray, etc.)
        val additionalProxiesRunning = checkPorts(ADDITIONAL_PROXY_PORTS)
        if (additionalProxiesRunning.isNotEmpty()) {
            details["additional_local_proxy_ports"] = additionalProxiesRunning
            categories.add(DetectionCategory.PROXY)
            signals += 0.85f
        }

        val confidence = calculateConfidence(signals)
        return DetectionResult(
            isAnonymizerDetected = confidence >= 0.5f,
            categories = categories,
            details = details,
            confidence = confidence
        )
    }

    private fun checkSystemProxy(): Map<String, String> {
        val result = mutableMapOf<String, String>()
        try {
            val host = Settings.Global.getString(contentResolver, Settings.Global.HTTP_PROXY)
            if (!host.isNullOrEmpty() && host != ":0") {
                result["http_proxy"] = host
            }
        } catch (_: Exception) {
        }
        return result
    }

    private fun checkJvmProxy(): List<String> {
        return try {
            val proxies = ProxySelector.getDefault().select(URI("https://www.google.com"))
            proxies
                .filter { it.type() != Proxy.Type.DIRECT }
                .map {
                    val addr = it.address() as? InetSocketAddress
                    "${it.type()} ${addr?.hostName}:${addr?.port}"
                }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun checkEnvAndPropertiesProxy(): Map<String, String> {
        val result = mutableMapOf<String, String>()
        val keys = listOf(
            "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
            "SOCKS_PROXY", "socks_proxy"
        )

        keys.forEach { key ->
            val v = System.getenv(key)
            if (!v.isNullOrEmpty()) result["env_$key"] = v
        }

        val systemProps = listOf(
            "http.proxyHost", "http.proxyPort",
            "https.proxyHost", "https.proxyPort",
            "socksProxyHost", "socksProxyPort"
        )
        systemProps.forEach { prop ->
            val v = System.getProperty(prop)
            if (!v.isNullOrEmpty()) result["prop_$prop"] = v
        }

        return result
    }

    private fun checkPackages(packages: List<String>): List<String> =
        packages.filter { pkg ->
            try {
                packageManager.getPackageInfo(pkg, 0)
                true
            } catch (_: PackageManager.NameNotFoundException) {
                false
            } catch (_: Exception) {
                false
            }
        }

    private fun checkPorts(ports: List<Int>): List<Int> =
        ports.filter { port ->
            isPortOpen("127.0.0.1", port, SOCKET_TIMEOUT_MS)
        }

    private fun checkOrbotVpnService(): Boolean {
        return try {
            val intent = Intent("org.torproject.android.intent.action.START")
            val infos = packageManager.queryIntentServices(intent, 0)
            infos.isNotEmpty()
        } catch (_: Exception) {
            false
        }
    }

    private fun isPortOpen(host: String, port: Int, timeoutMs: Int): Boolean {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host, port), timeoutMs)
                true
            }
        } catch (_: Exception) {
            false
        }
    }
}