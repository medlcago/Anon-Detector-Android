package com.example.detector

import android.content.Context
import com.example.detector.checkers.ProxyChecker
import com.example.detector.checkers.VpnChecker
import com.example.detector.model.DetectionResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.withContext

class AnonymizerDetector(private val context: Context) {
    suspend fun detect(): DetectionResult = withContext(Dispatchers.IO) {
        val vpnDeferred = async { VpnChecker(context).check() }
        val proxyDeferred = async { ProxyChecker(context).check() }

        val results = listOf(
            vpnDeferred.await(),
            proxyDeferred.await(),
        )

        mergeResults(results)
    }


    private fun mergeResults(results: List<DetectionResult>): DetectionResult {
        val allCategories = results.flatMap { it.categories }.toSet()
        val allDetails = results.fold(mutableMapOf<String, Any>()) { acc, r ->
            acc.apply { putAll(r.details) }
        }

        val confidence = if (results.isEmpty()) 0f
        else results.sumOf { it.confidence.toDouble() }.toFloat() / results.size

        val detected = results.any { it.isAnonymizerDetected }
                || confidence > 0.35f

        return DetectionResult(
            isAnonymizerDetected = detected,
            categories = allCategories,
            details = allDetails,
            confidence = confidence.coerceIn(0f, 1f)
        )
    }
}