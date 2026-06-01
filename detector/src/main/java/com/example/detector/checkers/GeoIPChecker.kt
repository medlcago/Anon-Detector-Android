package com.example.detector.checkers

import android.content.Context
import com.example.detector.model.DetectionCategory
import com.example.detector.model.DetectionResult
import com.example.detector.utils.IpApi

internal class GeoIPChecker(
    context: Context,
    private val ipApi: IpApi,
    private val homeCountryCode: String = "RU"
) : BaseChecker(context) {
    override fun check(): DetectionResult {
        if (!isNetworkAvailable()) {
            return DetectionResult(
                detected = false,
                confidence = 0f,
                details = mapOf("error" to "Network unavailable"),
                valid = false,
                checkerName = this.javaClass.simpleName
            )
        }

        try {
            val homeCountry = homeCountryCode.uppercase()
            if (homeCountry.isBlank()) {
                return DetectionResult(
                    detected = false,
                    confidence = 0f,
                    details = mapOf("error" to "Home country code unavailable"),
                    valid = false,
                    checkerName = this.javaClass.simpleName
                )
            }

            val ipInfo = ipApi.getCurrentIpInfo()

            if (ipInfo.ip.isBlank() || ipInfo.countryCode.isBlank()) {
                return DetectionResult(
                    detected = false,
                    confidence = 0f,
                    details = mapOf("error" to "Invalid IP info received"),
                    valid = false,
                    checkerName = this.javaClass.simpleName
                )
            }

            val ipCountry = ipInfo.countryCode.uppercase()
            val mismatch = homeCountry != ipCountry

            return DetectionResult(
                detected = mismatch,
                confidence = if (mismatch) 0.6f else 0f,
                categories = if (mismatch) setOf(DetectionCategory.GEO_ANOMALY) else emptySet(),
                details = mapOf(
                    "homeCountry" to homeCountry,
                    "ipCountry" to ipCountry,
                    "ip" to ipInfo.ip
                ),
                valid = true,
                checkerName = this.javaClass.simpleName
            )
        } catch (e: Exception) {
            return DetectionResult(
                detected = false,
                confidence = 0f,
                details = mapOf(
                    "error" to "IpCountryChecker error: ${e.message}"
                ),
                valid = false,
                checkerName = this.javaClass.simpleName
            )
        }
    }

    private fun isNetworkAvailable(): Boolean {
        val network = connectivityManager.activeNetwork ?: return false
        val capabilities = connectivityManager.getNetworkCapabilities(network) ?: return false

        return capabilities.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                capabilities.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    }
}