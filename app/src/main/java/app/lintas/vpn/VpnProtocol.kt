package app.lintas.vpn

import android.content.Context

enum class VpnProtocol(val wireValue: String, val label: String) {
    WIREGUARD("wireguard", "WireGuard"),
    MASQUE("masque", "MASQUE"),
    SSH("ssh", "SSH");

    companion object {
        fun fromWire(value: String?): VpnProtocol =
            entries.firstOrNull { it.wireValue == value } ?: WIREGUARD
    }
}

object VpnPreferences {
    private const val PREFS = "lintas_settings"
    private const val KEY_PROTOCOL = "vpn_protocol"
    private const val KEY_EXCLUDED_APPS = "split_tunnel_excluded_apps"
    private const val KEY_DNS_RESOLVER = "dns_resolver"
    private const val KEY_DNS_CACHE = "dns_cache"

    fun loadProtocol(context: Context): VpnProtocol {
        val value = prefs(context).getString(KEY_PROTOCOL, null)
        return VpnProtocol.fromWire(value)
    }

    fun saveProtocol(context: Context, protocol: VpnProtocol) {
        prefs(context).edit()
            .putString(KEY_PROTOCOL, protocol.wireValue)
            .apply()
    }

    fun loadDnsResolver(context: Context): String =
        resolveStoredDns(prefs(context).getString(KEY_DNS_RESOLVER, null))

    fun saveDnsResolver(context: Context, settings: String) {
        prefs(context).edit()
            .putString(KEY_DNS_RESOLVER, DnsResolver.settings(settings))
            .apply()
    }

    fun resetDnsResolver(context: Context) {
        prefs(context).edit().remove(KEY_DNS_RESOLVER).apply()
    }

    /**
     * Whether the tunnel keeps recently used names warm ahead of their TTL.
     * Off by default: Android's own resolver already caches answers, and this
     * one only adds value by refreshing before that cache expires.
     */
    fun loadDnsCache(context: Context): Boolean =
        prefs(context).getBoolean(KEY_DNS_CACHE, false)

    fun saveDnsCache(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_DNS_CACHE, enabled).apply()
    }

    fun loadExcludedApps(context: Context): Set<String> =
        prefs(context).getStringSet(KEY_EXCLUDED_APPS, emptySet())?.toSet().orEmpty()

    fun saveExcludedApps(context: Context, packages: Set<String>) {
        prefs(context).edit()
            .putStringSet(KEY_EXCLUDED_APPS, packages)
            .apply()
    }

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}

/**
 * The resolver set to actually use, given whatever was stored.
 *
 * A value written by an older build, or one that was edited by hand, must not
 * leave the tunnel without a working resolver: anything that fails validation
 * is replaced by the default rather than surfaced as a failure later. A value
 * from a build that stored a single address is read as that one address, which
 * still leaves the tunnel with a resolver.
 */
internal fun resolveStoredDns(stored: String?): String = DnsResolver.settings(stored.orEmpty())
