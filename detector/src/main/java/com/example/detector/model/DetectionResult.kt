package com.example.detector.model

data class DetectionResult(
    val isAnonymizerDetected: Boolean,
    val categories: Set<DetectionCategory> = emptySet(),
    val details: Map<String, Any> = emptyMap(),
    val confidence: Float = 0f  // 0.0 - 1.0
) {
    companion object {
        fun clean() = DetectionResult(
            isAnonymizerDetected = false,
            confidence = 0f
        )
    }

    override fun toString(): String = buildString {
        appendLine("=== Detection Result ===")
        appendLine("Detected   : $isAnonymizerDetected")
        appendLine("Confidence : ${"%.0f".format(confidence * 100)}%")
        appendLine("Categories : ${categories.joinToString()}")
        appendLine("Details    :")
        details.forEach { (k, v) -> appendLine("  $k → $v") }
    }
}
