package app.lintas.vpn

/**
 * Pure decisions the VPN service makes while a transport is coming up, kept
 * out of the service so they can be tested without Android.
 */
internal object TransportHandshake {
    /**
     * How many one-second stats ticks a transport gets before its connect
     * attempt is treated as failed.
     *
     * WireGuard proves itself with a single handshake round trip, so a short
     * window fails fast on a blocked UDP port. MASQUE completes QUIC/TLS first
     * and only then sends the CONNECT-IP request, which on a slow link needs
     * more than one round trip; failing at five ticks tears down handshakes
     * that are still in progress.
     */
    fun timeoutTicks(transport: TunnelTransport): Int = when (transport) {
        TunnelTransport.MASQUE -> 15
        // SSH needs the TCP connect, key exchange, authentication and the first
        // direct-tcpip channel before anything can be proven.
        TunnelTransport.SSH -> 20
        else -> 5
    }

    /**
     * Whether the natives report the transport itself as usable.
     *
     * `stats` is the array from `NativeCore.stats`: index 5 is the established
     * flag added with the CONNECT-IP tracking. Cores from before that change
     * return five entries, so fall back to "any datagram received" there.
     */
    fun established(stats: LongArray?): Boolean {
        if (stats == null || stats.size < 2) return false
        if (stats.size >= 6) return stats[5] != 0L
        return stats.getOrElse(2) { 0L } > 0L
    }
}
