package com.example.detector.utils

import com.example.detector.model.IpInfo

interface IpApi {
    fun getCurrentIpInfo(): IpInfo
}