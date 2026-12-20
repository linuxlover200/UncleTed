package com.hamoon.uncleted.services

import android.content.Context
import android.util.Base64
import android.util.Log
import com.hamoon.uncleted.core.DefenseCoordinator
import com.hamoon.uncleted.crypto.CryptoPreferences
import com.hamoon.uncleted.crypto.SecureWireValidator
import com.hamoon.uncleted.util.EventLogger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * Polls the Cloudflare Worker relay for Ed25519-signed !UT: commands.
 * Unauthenticated transport; zero trust in Render/Cloudflare because every packet
 * is verified on-device via SecureWireValidator (signature + timestamp + monotonic seq).
 */
object RelayCommandPoller {

    private const val TAG = "RelayCommandPoller"
    const val DEFAULT_COMMAND_URL = "https://uncleted-ohttp-relay.monty-bolza.workers.dev/command"

    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(6, TimeUnit.SECONDS)
        .retryOnConnectionFailure(false)
        .build()

    suspend fun pollOnce(context: Context, url: String = DEFAULT_COMMAND_URL): Boolean =
        withContext(Dispatchers.IO) {
            try {
                val request = Request.Builder().url(url).get().build()
                val bodyStr = httpClient.newCall(request).execute().use { resp ->
                    if (!resp.isSuccessful) return@withContext false
                    resp.body?.string() ?: return@withContext false
                }

                val cmd = JSONObject(bodyStr).optString("command", "").trim()
                if (!cmd.startsWith("!UT:")) return@withContext false

                val base64Payload = cmd.removePrefix("!UT:").split("\\s+".toRegex())[0]
                val rawBytes = Base64.decode(base64Payload, Base64.NO_WRAP)
                if (rawBytes.size != SecureWireValidator.WIRE_PACKET_SIZE) return@withContext false

                val trustedPubKeyBase64 = CryptoPreferences.getTrustedPublicKey(context) ?: return@withContext false
                val trustedPubKeyBytes = Base64.decode(trustedPubKeyBase64, Base64.NO_WRAP)

                val lastSeq = CryptoPreferences.getLastRecordedSequence(context)
                val verified = SecureWireValidator(trustedPubKeyBytes).verifyAndParse(rawBytes, lastSeq)
                    ?: return@withContext false

                CryptoPreferences.setLastRecordedSequence(context, verified.sequence)
                EventLogger.log(context, "RELAY DISPATCH: Ed25519 packet verified (OpCode: ${verified.opCode}, Seq: ${verified.sequence})")

                val strategy = DefenseCoordinator.resolveStrategy(context)
                when (verified.opCode.toInt()) {
                    0x01 -> {
                        strategy.executeWipe("RELAY_ED25519_WIPE")
                        PanicActionService.trigger(context, "REMOTE_WIPE", PanicActionService.Severity.CRITICAL)
                    }
                    0x02 -> {
                        strategy.setUsbDataPortEnabled(false)
                        strategy.evictMemoryKeysAndLock()
                    }
                    0x03 -> {
                        strategy.disableBiometrics(true)
                        strategy.evictMemoryKeysAndLock()
                    }
                    0x04 -> {
                        PanicActionService.trigger(context, "REMOTE_EVIDENCE", PanicActionService.Severity.HIGH)
                    }
                    else -> Log.w(TAG, "Unknown OpCode: ${verified.opCode}")
                }
                true
            } catch (e: Exception) {
                Log.d(TAG, "Relay poll skipped: ${e.message}")
                false
            }
        }
}
