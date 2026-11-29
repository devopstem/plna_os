package com.plna.sdk

/**
 * Thin Kotlin facade over the frozen PLNA SDK C ABI (1.0, level 1).
 *
 * On PLNA devices, ART loads [libplna_sdk_jni.so] (built from jni/*.cpp + c_api)
 * when the first native method is invoked — not at process start.
 *
 * Calls return 0 on success and -1 on error. JSON results are written into the
 * supplied [ByteArray] and are not resized. No Android SDK dependencies.
 */
class PlnaClient private constructor(private val handle: Long) {

    fun notify(title: String, body: String): Int = nativeNotify(handle, title, body)

    fun dataEnsureSchema(sql: String, out: ByteArray): Int =
        nativeDataEnsureSchema(handle, sql, out)

    fun dataExec(sql: String, paramsJson: String, out: ByteArray): Int =
        nativeDataExec(handle, sql, paramsJson, out)

    fun dataQuery(sql: String, out: ByteArray): Int = nativeDataQuery(handle, sql, out)

    fun netResolve(host: String, out: ByteArray): Int = nativeNetResolve(handle, host, out)

    fun httpGet(host: String, path: String, out: ByteArray): Int =
        nativeHttpGet(handle, host, path, out)

    fun wifiStatus(out: ByteArray): Int = nativeWifiStatus(handle, out)

    fun cameraCaptureStill(width: Int, height: Int, out: ByteArray): Int =
        nativeCameraCaptureStill(handle, width, height, out)

    fun voicePushIntent(transcript: String, intent: String): Int =
        nativeVoicePushIntent(handle, transcript, intent)

    fun voiceLastIntent(out: ByteArray): Int = nativeVoiceLastIntent(handle, out)

    fun bleNearest(out: ByteArray): Int = nativeBleNearest(handle, out)

    fun mqttPublish(topic: String, payloadJson: String): Int =
        nativeMqttPublish(handle, topic, payloadJson)

    fun powerBattery(out: ByteArray): Int = nativePowerBattery(handle, out)

    fun locFix(out: ByteArray): Int = nativeLocFix(handle, out)

    fun audioPlayTone(hz: Int): Int = nativeAudioPlayTone(handle, hz)

    fun close() {
        if (handle != 0L) {
            nativeDestroy(handle)
        }
    }

    companion object {
        init {
            // System.loadLibrary("plna_sdk_jni") — wired by PLNA app loader when .plna starts.
        }

        /** SDK ABI version. Same string as plna_sdk_version(), "1.0.0" at this freeze. */
        fun sdkVersion(): String = nativeSdkVersion()

        /** [token] is the capability string from securityd / sealed memfd — not a filesystem path. */
        fun create(root: String, token: String): PlnaClient? {
            val h = nativeCreate(root, token)
            return if (h != 0L) PlnaClient(h) else null
        }

        @JvmStatic private external fun nativeSdkVersion(): String

        @JvmStatic private external fun nativeCreate(root: String, token: String): Long

        @JvmStatic private external fun nativeDestroy(handle: Long)

        @JvmStatic private external fun nativeNotify(handle: Long, title: String, body: String): Int

        @JvmStatic
        private external fun nativeDataEnsureSchema(handle: Long, sql: String, out: ByteArray): Int

        @JvmStatic
        private external fun nativeDataExec(
            handle: Long,
            sql: String,
            paramsJson: String,
            out: ByteArray,
        ): Int

        @JvmStatic
        private external fun nativeDataQuery(handle: Long, sql: String, out: ByteArray): Int

        @JvmStatic
        private external fun nativeNetResolve(handle: Long, host: String, out: ByteArray): Int

        @JvmStatic
        private external fun nativeHttpGet(handle: Long, host: String, path: String, out: ByteArray): Int

        @JvmStatic private external fun nativeWifiStatus(handle: Long, out: ByteArray): Int

        @JvmStatic
        private external fun nativeCameraCaptureStill(
            handle: Long,
            width: Int,
            height: Int,
            out: ByteArray,
        ): Int

        @JvmStatic
        private external fun nativeVoicePushIntent(
            handle: Long,
            transcript: String,
            intent: String,
        ): Int

        @JvmStatic private external fun nativeVoiceLastIntent(handle: Long, out: ByteArray): Int

        @JvmStatic private external fun nativeBleNearest(handle: Long, out: ByteArray): Int

        @JvmStatic
        private external fun nativeMqttPublish(
            handle: Long,
            topic: String,
            payloadJson: String,
        ): Int

        @JvmStatic private external fun nativePowerBattery(handle: Long, out: ByteArray): Int

        @JvmStatic private external fun nativeLocFix(handle: Long, out: ByteArray): Int

        @JvmStatic private external fun nativeAudioPlayTone(handle: Long, hz: Int): Int
    }
}
