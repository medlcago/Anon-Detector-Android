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
        try {
            val homeCountry = homeCountryCode.uppercase()
            if (homeCountry.isBlank()) {
                return DetectionResult(
                    detected = false,
                    confidence = 0f,
                    details = mapOf(
                        "reason" to "home country code unavailable"
                    )
                )
            }

            val ipInfo = ipApi.getCurrentIpInfo()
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
                )
            )
        } catch (e: Exception) {
            return DetectionResult(
                detected = false,
                confidence = 0f,
                details = mapOf(
                    "IpCountryChecker error" to (e.message ?: "unknown")
                )
            )
        }

    }
}