package com.example.detector.checkers

import android.content.ContentResolver
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import com.example.detector.model.DetectionResult

abstract class BaseChecker(protected val context: Context) {
    abstract fun check(): DetectionResult
    protected val packageManager get(): PackageManager = context.packageManager
    protected val contentResolver get(): ContentResolver = context.contentResolver
    protected val connectivityManager get(): ConnectivityManager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    /**
     * Общий метод расчета уверенности на основе списка сигналов.
     * Берет самый сильный сигнал и накидывает по 5% за каждый дополнительный маркер.
     */
    protected fun calculateConfidence(signals: List<Float>): Float {
        if (signals.isEmpty()) return 0f
        val strongest = signals.maxOrNull() ?: 0f
        val amplification = (signals.size - 1) * 0.05f
        return (strongest + amplification).coerceIn(0f, 1f)
    }
}