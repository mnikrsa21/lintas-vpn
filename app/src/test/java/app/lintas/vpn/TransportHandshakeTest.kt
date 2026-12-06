package app.lintas.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TransportHandshakeTest {
    @Test fun masqueGetsMoreTicksThanWireGuard() {
        assertTrue(
            TransportHandshake.timeoutTicks(TunnelTransport.MASQUE) >
                TransportHandshake.timeoutTicks(TunnelTransport.WIREGUARD),
        )
        assertEquals(5, TransportHandshake.timeoutTicks(TunnelTransport.WIREGUARD))
        assertEquals(15, TransportHandshake.timeoutTicks(TunnelTransport.MASQUE))
        assertTrue(
            TransportHandshake.timeoutTicks(TunnelTransport.SSH) >
                TransportHandshake.timeoutTicks(TunnelTransport.MASQUE),
        )
    }

    @Test fun establishedComesFromTheNativeFlag() {
        // [packets, tx, netRx, netTx, rx, established]
        val connecting = longArrayOf(0, 0, 3, 0, 0, 0)
        val connected = longArrayOf(0, 0, 3, 0, 0, 1)

        assertFalse(TransportHandshake.established(connecting))
        assertTrue(TransportHandshake.established(connected))
    }

    @Test fun oldCoresFallBackToReceivedDatagrams() {
        // Five counters only: no established flag to read.
        val legacyHandshakeOnly = longArrayOf(0, 0, 0, 0, 0)
        val legacyWithTraffic = longArrayOf(0, 0, 4, 0, 0)

        assertFalse(TransportHandshake.established(legacyHandshakeOnly))
        assertTrue(TransportHandshake.established(legacyWithTraffic))
    }

    @Test fun missingStatsAreNotEstablished() {
        assertFalse(TransportHandshake.established(null))
        assertFalse(TransportHandshake.established(longArrayOf(1)))
    }
}
