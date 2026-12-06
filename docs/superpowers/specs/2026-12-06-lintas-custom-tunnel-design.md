# Lintas Custom Tunnel: Payload, Proxy, SSH, Relay

**Date:** 2026-12-06
**Status:** Phase 2 implemented (SSH + tun2socks, built on CI); relay blocked
on a server-side daemon
**Scope:** A user-configurable connect path that writes a payload once, optionally
through a proxy, for two new modes: SSH and WARP-over-WebSocket.

## Goal

Let the user enter the same connection recipe they use today with
"SSH + payload + proxy" clients:

1. open a TCP connection to the tunnel target, optionally through an
   HTTP CONNECT or SOCKS5 proxy;
2. write a custom payload once, before the real protocol starts;
3. run SSH (or, in relay mode, a WebSocket carrying WireGuard) over that
   stream;
4. route the VPN TUN through it.

The default WARP path is unchanged and stays the default.

## Non-goals

- No shell on the SSH server. The app uses only standard SSH session and
  `direct-tcpip` channels.
- No SOCKS5 UDP ASSOCIATE. Both custom modes are TCP streams; see **UDP**.
- No in-app APK install or update; the existing rule stands.
- No change to WARP registration, split tunneling, or the DNS cache design.

## Server requirements

| Mode | Needs | Works with an SSH VPN account (no root) |
|---|---|---|
| `warp` (existing) | Cloudflare WARP | yes (unrelated) |
| `ssh` | Any SSH server that accepts password/key auth and `direct-tcpip` | **yes** |
| `relay` | A VPS running the Lintas relay daemon | **no** |

`relay` mode cannot work without the companion daemon. wstunnel is **not**
wire-compatible with the framing below; the daemon is the reference server.

## Modes

`VpnProtocol` gains `RELAY` and `SSH`; `CustomTunnelSettings.mode` decides which
connect path the service takes. Selecting `relay` forces WireGuard: MASQUE
stays on its normal UDP path and is never carried over the relay.

### `ssh`

```
TUN packets
  -> smoltcp TCP/IP stack (in-app)
  -> one SSH direct-tcpip channel per TCP flow
  -> SSH transport over the proxy/payload stream
  -> SSH server
```

- SSH client: `russh`, password or OpenSSH private key, optional pinned host
  key fingerprint (SHA-256, trust-on-first-use otherwise).
- Each TCP flow gets its own `direct-tcpip` channel; no local ports are opened
  and no server tun device is needed.
- Keepalive every 20 s; a failed keepalive hands the transport back to the
  existing reconnect state machine.
- `stats.established` is set when authentication succeeds, so the existing
  handshake watchdog has a real signal. The first flow may still be opening.

### `relay`

```
WireGuard datagrams
  -> 2-byte big-endian length prefix + datagram
  -> WebSocket binary frame (RFC 6455)
  -> TCP (optionally through the proxy) + payload
  -> relay daemon on a VPS
```

- The payload is written before the WebSocket upgrade; the client then performs
  the upgrade itself (path and TLS configured).
- Frames may carry more than one datagram; the reader keeps a byte buffer and
  splits on the length prefix, so a partial frame is never mistaken for a
  packet boundary.
- The existing `wireguard_loop` keeps its crypto and timers; only the socket
  write/read side is swapped for the framed stream.

## Settings

Stored in `lintas_settings`. Passwords and private keys are **not** stored
there; they go through a Keystore-backed AES-GCM store, the same mechanism as
`WarpIdentityStore`.

| Key | Type | Notes |
|---|---|---|
| `tunnel_mode` | `warp` \| `relay` \| `ssh` | default `warp` |
| `custom_payload` | string | max 8192 expanded bytes |
| `proxy_kind` | `none` \| `http` \| `socks5` | |
| `proxy_host`, `proxy_port` | string, int | |
| `proxy_user` | string | |
| `ssh_host`, `ssh_port` | string, int | port defaults to 22 |
| `ssh_user` | string | |
| `ssh_auth` | `password` \| `key` | |
| `ssh_host_key` | string | pinned `SHA256:...`, empty = TOFU |
| `relay_host`, `relay_port`, `relay_path`, `relay_tls` | string, int, string, bool | |
| `secrets` (encrypted) | `proxy_password`, `ssh_password`, `ssh_key_pem` | |

The Dokumen page gets a "Tunnel kustom" row that opens a full-screen editor,
mirroring the DNS and split-tunnel screens.

## Payload grammar

Implemented in `core/src/custom/payload.rs`.

| Token | Expands to |
|---|---|
| `[crlf]` `[lf]` `[cr]` | `\r\n`, `\n`, `\r` |
| `\r` `\n` `\t` `\\` | escapes |
| `[host]` `[port]` | tunnel target |
| `[user]` `[pass]` | SSH/proxy credentials |
| `[auth]` | Base64 of `user:pass` |
| `[ua]` | user agent (`Lintas`) |
| `[random]` / `[random=N]` | 8 / N alphanumeric bytes, N capped at 256 |

Tokens are case-insensitive. Unknown tokens stay literal. An unterminated
`[...]` is emitted as written. Expansion is capped at 8192 bytes.

Example (a proxy that wants a Host header before the tunnel starts):

```
GET / HTTP/1.1[crlf]Host: [host][crlf]User-Agent: [ua][crlf]Connection: keep-alive[crlf][crlf]
```

## Proxy rules

Implemented in `core/src/custom/proxy.rs`.

- **HTTP**: `CONNECT host:port HTTP/1.1` with `Host`, `Proxy-Connection`, and
  `Proxy-Authorization: Basic` when credentials are set. Only a `200` status is
  accepted; the full status line is surfaced on failure.
- **SOCKS5**: no-auth or username/password (RFC 1929). Domain, IPv4, and IPv6
  targets are supported in the CONNECT request; all reply address types are
  parsed.
- Timeouts are applied to connect, read, and write. The socket keeps them; the
  protocol layer may raise them later.
- A proxy with no host/port is treated as disabled.

## UDP

SSH cannot carry UDP, so `ssh` mode:

- intercepts outbound UDP/53 and resolves it with DNS-over-TCP (2-byte length
  prefix) through an SSH channel, reusing the existing `DnsCache`;
- drops every other UDP packet and increments a new `udp_unsupported` stat;
- drops ICMP;
- surfaces one line in Sesi: "Mode SSH tidak membawa UDP." Games, HTTP/3, and
  QUIC-only apps will fall back to TCP or fail.

This is a protocol limit, not an implementation shortcut. The relay mode has no
such limit because it carries WireGuard, which is UDP itself.

## Failure handling

- Proxy handshake, payload write, SSH auth: 10 s / 5 s / 15 s.
- Any failure calls the existing `onRoundExhausted` path with an Indonesian
  message naming the stage (`"Proxy menolak CONNECT"`, `"SSH menolak sandi"`,
  `"Relay tidak menjawab"`).
- After a successful first connect, the tunnel-hold rule still applies: a later
  reconnect failure keeps the TUN up and retries, as the WARP path does.
- Every stage is written to `DiagnosticLog` with the payload and secrets
  **redacted**.

## Security

- Never log payload bytes, passwords, private keys, or `Proxy-Authorization`.
- Host key pinning: first connect stores the fingerprint; a later mismatch is a
  hard failure with a reset action, never a silent proceed.
- Secrets use the Android Keystore store; deleting the tunnel config deletes
  them.
- No `REQUEST_INSTALL_PACKAGES`, no new exported components.

## Phases

**Phase 1 — primitives (this change)**
- `core/src/custom/{mod,base64,payload,proxy}.rs`
- 17 unit tests, runnable without Android:
  `rustc --edition 2021 --test core/src/custom/mod.rs -o /tmp/custom_tests`

**Phase 2 — SSH mode (implemented)**
- Add `russh`, `tokio`, `smoltcp` to `core/Cargo.toml`.
- `core/src/custom/ssh.rs`: session, auth, host key pin, `direct-tcpip`.
- `core/src/custom/tun2socks.rs`: smoltcp device over the TUN fd, flow table,
  DNS-over-TCP.
- JNI: `NativeCore.startSsh(...)`; service connect path and reconnect wiring.
- Settings model, encrypted secrets, Dokumen editor.

Known limits of this cut:
- TCP over IPv4 only. IPv6 TCP destinations and non-DNS UDP are dropped;
  apps fall back to IPv4, and the "UDP tidak didukung" counters are logged.
- DNS is answered by re-framing each query as DNS-over-TCP to the resolver
  Android registered. Strict Private DNS (DoT) cannot pass.
- Flow tests and a local `sshd` run still need an emulator with a TUN; the
  build itself is verified on CI.

**Phase 3 — relay mode**
- `core/src/custom/ws.rs`: upgrade, binary frames, length-prefixed datagrams.
- `NativeCore.startRelay(...)`; WireGuard loop socket swap.
- Reference relay daemon (outside this repo or under `tools/`).

**Phase 4 — verification**
- Emulator with a local `sshd`; payload/proxy against a local CONNECT proxy.
- Block the direct SSH port with iptables and prove the proxy path is used.
- Confirm WARP default behavior is byte-for-byte unchanged when mode is `warp`.

## Open questions

1. Does the user's SSH provider accept `direct-tcpip`? A provider that disables
   it leaves only SOCKS via the server, which still needs the same channel.
2. Which port/protocol the provider's payload expects (443? HTTP proxy? CDN?).
3. Relay protocol: ship a small Lintas daemon, or implement wstunnel's wire
   format for compatibility?
