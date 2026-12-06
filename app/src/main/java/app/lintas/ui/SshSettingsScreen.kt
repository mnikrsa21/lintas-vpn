package app.lintas.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.lintas.ui.theme.Paper
import app.lintas.ui.theme.PaperInk
import app.lintas.ui.theme.PaperLineStrong
import app.lintas.ui.theme.PaperMuted
import app.lintas.ui.theme.StampOrange
import app.lintas.vpn.SshSettings
import app.lintas.vpn.SshSettingsStore

/**
 * Editor for the SSH transport. Everything is written when the screen is
 * closed, so a half-typed password is never persisted mid-keystroke.
 */
@Composable
fun SshSettingsScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    var settings by remember { mutableStateOf(SshSettingsStore.load(context)) }

    fun save() = SshSettingsStore.save(context, settings)

    BackHandler {
        save()
        onBack()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(Paper)
            .verticalScroll(rememberScrollState())
            .imePadding()
            .navigationBarsPadding()
            .padding(horizontal = 20.dp, vertical = 6.dp),
    ) {
        ScreenHeader(
            title = "SSH",
            subtitle = "AKUN DAN RUTE",
            onBack = {
                save()
                onBack()
            },
        )
        Spacer(Modifier.height(12.dp))
        Text(
            "Server SSH milik akun VPN. Lalu lintas aplikasi diubah menjadi " +
                "kanal TCP lewat server tersebut; UDP selain DNS tidak didukung.",
            style = MaterialTheme.typography.bodySmall.copy(fontSize = 10.5.sp, lineHeight = 15.sp),
            color = PaperMuted,
        )

        Spacer(Modifier.height(14.dp))
        Field("Host", settings.host) { settings = settings.copy(host = it.trim()) }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Field("Port", settings.port.toString(), Modifier.weight(1f), numeric = true) {
                settings = settings.copy(port = it.toIntOrNull() ?: 0)
            }
            Spacer(Modifier.width(0.dp))
        }
        Field("Username", settings.user) { settings = settings.copy(user = it.trim()) }
        Field("Password", settings.password, secret = true) {
            settings = settings.copy(password = it)
        }
        Field(
            "Private key (opsional)",
            settings.privateKey,
            multiline = true,
            hint = "Kosongkan untuk memakai password",
        ) { settings = settings.copy(privateKey = it) }
        Field(
            "Host key pin (opsional)",
            settings.hostKeyPin,
            hint = "SHA256:… dari server",
        ) { settings = settings.copy(hostKeyPin = it.trim()) }
        Field(
            "Payload saat connect (opsional)",
            settings.payload,
            multiline = true,
            hint = "[crlf][host][port]",
        ) { settings = settings.copy(payload = it) }

        Spacer(Modifier.height(10.dp))
        Text(
            "PROXY",
            style = MaterialTheme.typography.labelSmall.copy(
                fontSize = 8.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 1.sp,
            ),
            color = PaperMuted,
        )
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.padding(top = 6.dp),
        ) {
            ProxyChoice("Tanpa", SshSettings.PROXY_NONE, settings.proxyKind) {
                settings = settings.copy(proxyKind = it)
            }
            ProxyChoice("HTTP", SshSettings.PROXY_HTTP, settings.proxyKind) {
                settings = settings.copy(proxyKind = it)
            }
            ProxyChoice("SOCKS5", SshSettings.PROXY_SOCKS5, settings.proxyKind) {
                settings = settings.copy(proxyKind = it)
            }
        }
        if (settings.proxyKind != SshSettings.PROXY_NONE) {
            Field("Host proxy", settings.proxyHost) {
                settings = settings.copy(proxyHost = it.trim())
            }
            Field("Port proxy", settings.proxyPort.toString(), numeric = true) {
                settings = settings.copy(proxyPort = it.toIntOrNull() ?: 0)
            }
            Field("Username proxy", settings.proxyUser) {
                settings = settings.copy(proxyUser = it.trim())
            }
            Field("Password proxy", settings.proxyPassword, secret = true) {
                settings = settings.copy(proxyPassword = it)
            }
        }

        Spacer(Modifier.height(14.dp))
        Text(
            if (settings.isConfigured) {
                "Siap dipakai. Pilih SSH di Dokumen lalu sambungkan."
            } else {
                "Isi host, username, dan password atau private key."
            },
            style = MaterialTheme.typography.bodySmall.copy(fontSize = 10.5.sp),
            color = if (settings.isConfigured) PaperMuted else StampOrange,
        )
        Spacer(Modifier.height(10.dp))
        Button(
            onClick = {
                save()
                onBack()
            },
            colors = ButtonDefaults.buttonColors(containerColor = PaperInk),
            shape = RoundedCornerShape(2.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("SIMPAN", style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp))
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun Field(
    label: String,
    value: String,
    modifier: Modifier = Modifier.fillMaxWidth(),
    numeric: Boolean = false,
    secret: Boolean = false,
    multiline: Boolean = false,
    hint: String? = null,
    onChange: (String) -> Unit,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        placeholder = hint?.let { { Text(it) } },
        singleLine = !multiline,
        minLines = if (multiline) 3 else 1,
        visualTransformation = if (secret) {
            PasswordVisualTransformation()
        } else {
            VisualTransformation.None
        },
        keyboardOptions = KeyboardOptions(
            keyboardType = if (numeric) KeyboardType.Number else KeyboardType.Text,
        ),
        shape = RoundedCornerShape(2.dp),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = StampOrange,
            unfocusedBorderColor = PaperLineStrong,
            focusedLabelColor = StampOrange,
            unfocusedLabelColor = PaperMuted,
            focusedContainerColor = Paper.copy(alpha = 0.35f),
            unfocusedContainerColor = Paper.copy(alpha = 0.35f),
            cursorColor = StampOrange,
        ),
        modifier = modifier.padding(top = 8.dp),
    )
}

@Composable
private fun ProxyChoice(
    label: String,
    value: String,
    selected: String,
    onSelect: (String) -> Unit,
) {
    val active = value == selected
    Text(
        label,
        style = MaterialTheme.typography.labelSmall.copy(fontSize = 9.sp),
        color = if (active) Paper else PaperMuted,
        modifier = Modifier
            .selectable(active) { onSelect(value) }
            .background(if (active) PaperInk else Color.Transparent, RoundedCornerShape(2.dp))
            .padding(horizontal = 10.dp, vertical = 6.dp),
    )
}
