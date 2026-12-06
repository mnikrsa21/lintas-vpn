package app.lintas.vpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.core.content.edit
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * SSH transport settings, edited in Dokumen.
 *
 * The whole record is encrypted at rest with an Android Keystore key, because
 * it holds a password, an optional private key and the proxy credentials.
 */
data class SshSettings(
    val host: String = "",
    val port: Int = 22,
    val user: String = "",
    val password: String = "",
    val privateKey: String = "",
    val hostKeyPin: String = "",
    val payload: String = "",
    val proxyKind: String = PROXY_NONE,
    val proxyHost: String = "",
    val proxyPort: Int = 0,
    val proxyUser: String = "",
    val proxyPassword: String = "",
) {
    val hasCredentials: Boolean
        get() = password.isNotEmpty() || privateKey.isNotBlank()

    val isConfigured: Boolean
        get() = host.isNotBlank() && user.isNotBlank() && port in 1..65535 && hasCredentials

    val proxyEnabled: Boolean
        get() = proxyKind != PROXY_NONE && proxyHost.isNotBlank() && proxyPort in 1..65535

    fun toJson(): String = JSONObject().apply {
        put("host", host)
        put("port", port)
        put("user", user)
        put("password", password)
        put("privateKey", privateKey)
        put("hostKeyPin", hostKeyPin)
        put("payload", payload)
        put("proxyKind", proxyKind)
        put("proxyHost", proxyHost)
        put("proxyPort", proxyPort)
        put("proxyUser", proxyUser)
        put("proxyPassword", proxyPassword)
    }.toString()

    companion object {
        const val PROXY_NONE = "none"
        const val PROXY_HTTP = "http"
        const val PROXY_SOCKS5 = "socks5"

        fun fromJson(raw: String): SshSettings {
            val json = JSONObject(raw)
            return SshSettings(
                host = json.optString("host"),
                port = json.optInt("port", 22),
                user = json.optString("user"),
                password = json.optString("password"),
                privateKey = json.optString("privateKey"),
                hostKeyPin = json.optString("hostKeyPin"),
                payload = json.optString("payload"),
                proxyKind = json.optString("proxyKind", PROXY_NONE),
                proxyHost = json.optString("proxyHost"),
                proxyPort = json.optInt("proxyPort"),
                proxyUser = json.optString("proxyUser"),
                proxyPassword = json.optString("proxyPassword"),
            )
        }
    }
}

object SshSettingsStore {
    private const val PREFS = "lintas_ssh"
    private const val KEY = "settings_v1"
    private const val ALIAS = "lintas_ssh_settings"
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128

    fun load(context: Context): SshSettings {
        val stored = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY, null) ?: return SshSettings()
        return runCatching {
            val payload = Base64.decode(stored, Base64.NO_WRAP)
            require(payload.size > IV_BYTES)
            val iv = payload.copyOfRange(0, IV_BYTES)
            val ciphertext = payload.copyOfRange(IV_BYTES, payload.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(TAG_BITS, iv))
            SshSettings.fromJson(String(cipher.doFinal(ciphertext), Charsets.UTF_8))
        }.getOrDefault(SshSettings())
    }

    fun save(context: Context, settings: SshSettings) {
        runCatching {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, secretKey())
            val ciphertext = cipher.doFinal(settings.toJson().toByteArray(Charsets.UTF_8))
            val payload = cipher.iv + ciphertext
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit {
                putString(KEY, Base64.encodeToString(payload, Base64.NO_WRAP))
            }
        }
    }

    fun clear(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit { remove(KEY) }
    }

    private fun secretKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getKey(ALIAS, null) as? SecretKey)?.let { return it }

        val generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            "AndroidKeyStore",
        )
        generator.init(
            KeyGenParameterSpec.Builder(
                ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }
}
