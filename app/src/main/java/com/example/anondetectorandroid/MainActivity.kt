package com.example.anondetectorandroid

import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.graphics.toColorInt
import androidx.lifecycle.lifecycleScope
import com.example.detector.AnonymizerDetector
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private lateinit var btnCheck: Button
    private lateinit var progressBar: ProgressBar
    private lateinit var tvStatus: TextView
    private lateinit var tvConfidence: TextView
    private lateinit var tvCategories: TextView
    private lateinit var tvDetails: TextView
    private lateinit var resultCard: LinearLayout


    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)


        setContentView(R.layout.activity_main)

        btnCheck = findViewById(R.id.btnCheck)
        progressBar = findViewById(R.id.progressBar)

        tvStatus = findViewById(R.id.tvStatus)
        tvConfidence = findViewById(R.id.tvConfidence)
        tvCategories = findViewById(R.id.tvCategories)
        tvDetails = findViewById(R.id.tvDetails)

        resultCard = findViewById(R.id.resultCard)

        btnCheck.setOnClickListener {
            runDetection()
        }
    }

    private fun runDetection() {

        progressBar.visibility = View.VISIBLE
        btnCheck.isEnabled = false

        lifecycleScope.launch {

            try {

                val result =
                    AnonymizerDetector(applicationContext).detect(homeCountryCode = "RU")

                val detected = result.detected

                tvStatus.text =
                    if (detected)
                        getString(R.string.status_detected)
                    else
                        getString(R.string.status_clean)

                resultCard.setBackgroundColor(
                    if (detected)
                        "#FFCDD2".toColorInt()
                    else
                        "#C8E6C9".toColorInt()
                )

                tvConfidence.text = getString(
                    R.string.confidence_template,
                    (result.confidence * 100).toInt()
                )

                tvCategories.text =
                    if (result.categories.isEmpty())
                        getString(R.string.categories_none)
                    else
                        getString(
                            R.string.categories_template,
                            result.categories.joinToString()
                        )

                tvDetails.text = buildString {

                    appendLine("=== Technical Details ===")
                    appendLine()

                    result.details.forEach { (k, v) ->
                        appendLine("$k: $v")
                    }
                }

            } catch (e: Exception) {

                tvStatus.text = getString(R.string.status_error)

                tvDetails.text =
                    e.stackTraceToString()
            }

            progressBar.visibility = View.GONE
            btnCheck.isEnabled = true
        }
    }
}