package app.lintas.vpn

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class TunnelStatus {
    IDLE,
    CONNECTING,
    CONNECTED,
    ERROR,
}

enum class TunnelTransport {
    SPIKE,
    WIREGUARD,
    MASQUE,
    SSH,
}

enum class ProbeStatus {
    IDLE,
    RUNNING,
    SUCCESS,
    FAILURE,
}

data class ProbeState(
    val status: ProbeStatus = ProbeStatus.IDLE,
    val latencyMs: Long? = null,
    val message: String? = null,
    /** The resolver address the last probe actually queried. */
    val target: String? = null,
)

data class TunnelState(
    val status: TunnelStatus = TunnelStatus.IDLE,
    val transport: TunnelTransport? = null,
    val packets: Long = 0L,
    val bytes: Long = 0L,
    val rxBytes: Long = 0L,
    val netRxPackets: Long = 0L,
    val startedAtMillis: Long? = null,
    val error: String? = null,
    val suggestMasque: Boolean = false,
    val suggestWireGuard: Boolean = false,
    val reconnecting: Boolean = false,
    val holding: Boolean = false,
    val waitingForNetwork: Boolean = false,
    val nextRetryAtMillis: Long? = null,
)

object VpnController {
    private val _state = MutableStateFlow(TunnelState())
    val state: StateFlow<TunnelState> = _state.asStateFlow()
    private val _probeState = MutableStateFlow(ProbeState())
    val probeState: StateFlow<ProbeState> = _probeState.asStateFlow()

    fun start(context: Context, protocol: VpnProtocol = VpnProtocol.WIREGUARD) {
        _state.value = TunnelState(status = TunnelStatus.CONNECTING)
        _probeState.value = ProbeState()
        val action = when (protocol) {
            VpnProtocol.MASQUE -> LintasVpnService.ACTION_START_MASQUE
            VpnProtocol.SSH -> LintasVpnService.ACTION_START_SSH
            VpnProtocol.WIREGUARD -> LintasVpnService.ACTION_START
        }
        val intent = Intent(context, LintasVpnService::class.java).setAction(action)
        ContextCompat.startForegroundService(context, intent)
    }

    fun stop(context: Context) {
        val intent = Intent(context, LintasVpnService::class.java)
            .setAction(LintasVpnService.ACTION_STOP)
        runCatching { context.startService(intent) }
    }

    /**
     * Switches transport without tearing down the TUN. Used by the suggestion
     * chip while a session is held, so the user can still escape a blocked
     * protocol without stopping and re-establishing the VPN.
     */
    fun switchProtocol(context: Context, protocol: VpnProtocol) {
        val intent = Intent(context, LintasVpnService::class.java)
            .setAction(LintasVpnService.ACTION_SWITCH)
            .putExtra(LintasVpnService.EXTRA_PROTOCOL, protocol.wireValue)
        runCatching { ContextCompat.startForegroundService(context, intent) }
    }

    fun probe(context: Context) {
        if (_state.value.status != TunnelStatus.CONNECTED || _probeState.value.status == ProbeStatus.RUNNING) {
            return
        }
        _probeState.value = ProbeState(status = ProbeStatus.RUNNING)
        val intent = Intent(context, LintasVpnService::class.java)
            .setAction(LintasVpnService.ACTION_PROBE)
        runCatching { context.startService(intent) }
            .onFailure { error ->
                _probeState.value = ProbeState(
                    status = ProbeStatus.FAILURE,
                    message = error.message ?: "Tidak bisa memulai uji koneksi",
                )
            }
    }

    internal fun probeSuccess(latencyMs: Long, target: String? = null) {
        _probeState.value = ProbeState(status = ProbeStatus.SUCCESS, latencyMs = latencyMs, target = target)
    }

    internal fun probeFailure(message: String) {
        _probeState.value = ProbeState(status = ProbeStatus.FAILURE, message = message)
    }

    internal fun connecting(reconnecting: Boolean = false) {
        _state.update {
            it.copy(
                status = TunnelStatus.CONNECTING,
                error = null,
                suggestMasque = false,
                suggestWireGuard = false,
                reconnecting = reconnecting,
                holding = false,
                waitingForNetwork = false,
                nextRetryAtMillis = null,
            )
        }
        if (_probeState.value.status != ProbeStatus.IDLE) {
            _probeState.value = ProbeState()
        }
    }

    /**
     * The tunnel is kept open while the transport is retried. Unlike [error],
     * this is not terminal: the service keeps trying until the user stops it.
     */
    internal fun holding(
        suggestMasque: Boolean = false,
        suggestWireGuard: Boolean = false,
        waitingForNetwork: Boolean = false,
        nextRetryAtMillis: Long? = null,
    ) {
        _state.update {
            it.copy(
                status = TunnelStatus.CONNECTING,
                error = null,
                suggestMasque = suggestMasque,
                suggestWireGuard = suggestWireGuard,
                reconnecting = true,
                holding = true,
                waitingForNetwork = waitingForNetwork,
                nextRetryAtMillis = nextRetryAtMillis,
            )
        }
        if (_probeState.value.status != ProbeStatus.IDLE) {
            _probeState.value = ProbeState()
        }
    }

    internal fun clearNextRetryAt() {
        _state.update { it.copy(nextRetryAtMillis = null) }
    }

    internal fun connected(transport: TunnelTransport) {
        val startedAt = _state.value.startedAtMillis ?: System.currentTimeMillis()
        _state.update {
            it.copy(
                status = TunnelStatus.CONNECTED,
                transport = transport,
                startedAtMillis = startedAt,
                error = null,
                suggestMasque = false,
                suggestWireGuard = false,
                reconnecting = false,
                holding = false,
                waitingForNetwork = false,
                nextRetryAtMillis = null,
            )
        }
    }

    internal fun updateStats(packets: Long, bytes: Long, rxBytes: Long, netRxPackets: Long) {
        _state.update {
            it.copy(
                packets = packets,
                bytes = bytes,
                rxBytes = rxBytes,
                netRxPackets = netRxPackets,
            )
        }
    }

    internal fun idle() {
        _state.value = TunnelState()
        _probeState.value = ProbeState()
    }

    internal fun error(message: String, suggestMasque: Boolean = false) {
        _state.value = TunnelState(
            status = TunnelStatus.ERROR,
            error = message,
            suggestMasque = suggestMasque,
        )
        _probeState.value = ProbeState()
    }
}
