package com.example.detector.utils

import com.example.detector.model.IpInfo
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject

class ApiMyIP(
    private val client: OkHttpClient = OkHttpClient()
) : IpApi {
    companion object {
        const val BASE_API_URL = "https://api.myip.com/"
    }

    override fun getCurrentIpInfo(): IpInfo {
        val request = Request.Builder()
            .url(BASE_API_URL)
            .get()
            .build()



        client.newCall(request).execute().use { response ->
            if (!response.isSuccessful) {
                throw IllegalStateException(
                    "api.myip.com returned ${response.code}"
                )
            }

            val body = response.body.string()
            if (body.isEmpty()) {
                throw IllegalStateException("Empty response body")
            }

            val json = JSONObject(body)

            return IpInfo(
                ip = json.getString("ip"),
                country = json.getString("country"),
                countryCode = json.getString("cc")
            )
        }
    }
}