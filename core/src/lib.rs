use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jint, jlong, jlongArray, jstring};
use jni::JNIEnv;

mod custom;
mod dns;
mod masque;

/// How long a handshake restarted after session expiry gets a reply before
/// the path is treated as dead and handed back to the service to reconnect.
const WIREGUARD_RECOVERY_TIMEOUT: Duration = Duration::from_secs(30);

/// Packets handled per poll wakeup before yielding back to `poll`.
///
/// Reading a single datagram per wakeup caps throughput at one packet per
/// loop iteration. Draining a bounded batch keeps latency low for interactive
/// traffic while letting bulk transfers use the socket buffers.
const DRAIN_BATCH: usize = 64;

/// WireGuard message types that prove a peer holds the current session keys.
/// A handshake initiation (1) or cookie reply (3) arrives without one.
const WIREGUARD_HANDSHAKE_RESPONSE: u8 = 2;
const WIREGUARD_DATA: u8 = 4;

/// How often the DNS cache is swept and asked for refresh queries. One second
/// is far below the shortest refresh window, so a name is never refreshed late
/// because this tick missed it.
const REFRESH_TICK: Duration = Duration::from_secs(1);

/// Tracks the window a restarted handshake has to succeed.
///
/// boringtun reports `ConnectionExpired` once a session is older than
/// `REJECT_AFTER_TIME * 3`, then refuses to make progress: every later timer
/// tick returns the same error and its own retry logic is bypassed. The first
/// report restarts the handshake, which puts boringtun back in charge of
/// retransmissions, and the deadline here decides when the path is really dead.
struct RecoveryDeadline {
    deadline: Option<Instant>,
}

impl RecoveryDeadline {
    fn new() -> Self {
        Self { deadline: None }
    }

    /// Starts the window on the first expiry. Returns true only then; once the
    /// handshake restarts, boringtun retransmits it on its own schedule.
    fn arm(&mut self, now: Instant) -> bool {
        if self.deadline.is_some() {
            return false;
        }
        self.deadline = Some(now + WIREGUARD_RECOVERY_TIMEOUT);
        true
    }

    fn clear(&mut self) {
        self.deadline = None;
    }

    fn expired(&self, now: Instant) -> bool {
        matches!(self.deadline, Some(deadline) if now >= deadline)
    }
}

pub(crate) struct Stats {
    pub(crate) packets: AtomicU64,
    pub(crate) bytes: AtomicU64,
    pub(crate) rx_bytes: AtomicU64,
    pub(crate) net_rx_packets: AtomicU64,
    pub(crate) net_tx_packets: AtomicU64,
    /// Packets thrown away because the TUN was not writable when the transport
    /// had one ready. This is real loss, chosen over parking the loop.
    pub(crate) dropped_rx: AtomicU64,
    /// Times the loop stopped reading the TUN because the QUIC send queue was
    /// full. No packet is lost here: it stays in the kernel queue and the
    /// socket becomes unreadable, which is what applies back-pressure.
    pub(crate) tx_deferred: AtomicU64,
    /// Highest packet count seen arriving on the tunnel socket in one loop
    /// iteration. A large value means the socket buffer is acting as a queue,
    /// which is what makes latency grow under load.
    pub(crate) net_rx_burst: AtomicU64,
    /// quiche's smoothed RTT for the active path, in milliseconds. A rising
    /// value is a path problem, not an application one.
    pub(crate) rtt_ms: AtomicU64,
    /// Congestion window of the active path, in bytes. A collapsed window
    /// explains throughput that stays low after a loss burst.
    pub(crate) cwnd_bytes: AtomicU64,
    /// QUIC packets the connection gave up on, and packets it had to send
    /// again. Both climbing means the path is dropping data.
    pub(crate) lost_packets: AtomicU64,
    pub(crate) retrans_packets: AtomicU64,
    /// Set once the transport itself is up: a first authenticated WireGuard
    /// packet, or an accepted MASQUE CONNECT-IP request. Receiving any UDP
    /// packet is not enough, since that includes handshake replies.
    pub(crate) established: AtomicBool,
    /// Queries the DNS cache answered without leaving the device.
    pub(crate) dns_hits: AtomicU64,
    /// Names currently in the DNS cache.
    pub(crate) dns_entries: AtomicU64,
    /// Background refreshes the DNS cache has sent.
    pub(crate) dns_refreshes: AtomicU64,
}

impl Stats {
    fn new() -> Self {
        Self {
            packets: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            net_rx_packets: AtomicU64::new(0),
            net_tx_packets: AtomicU64::new(0),
            dropped_rx: AtomicU64::new(0),
            tx_deferred: AtomicU64::new(0),
            net_rx_burst: AtomicU64::new(0),
            rtt_ms: AtomicU64::new(0),
            cwnd_bytes: AtomicU64::new(0),
            lost_packets: AtomicU64::new(0),
            retrans_packets: AtomicU64::new(0),
            established: AtomicBool::new(false),
            dns_hits: AtomicU64::new(0),
            dns_entries: AtomicU64::new(0),
            dns_refreshes: AtomicU64::new(0),
        }
    }

    fn publish_dns(&self, cache: &dns::DnsCache) {
        self.dns_hits.store(cache.hits(), Ordering::Relaxed);
        self.dns_entries.store(cache.entries(), Ordering::Relaxed);
        self.dns_refreshes
            .store(cache.refresh_count(), Ordering::Relaxed);
    }
}

struct Handle {
    stop: Arc<AtomicBool>,
    stats: Arc<Stats>,
    alive: Arc<AtomicBool>,
    last_error: Arc<Mutex<Option<String>>>,
    thread: Option<JoinHandle<()>>,
}

fn packet_loop(fd: i32, stop: Arc<AtomicBool>, stats: Arc<Stats>) {
    let mut buffer = vec![0u8; 65_536];
    let mut poll_fd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };

    while !stop.load(Ordering::Relaxed) {
        let ready = unsafe { libc::poll(&mut poll_fd, 1, 500) };
        if ready <= 0 {
            continue;
        }
        if poll_fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            break;
        }
        if poll_fd.revents & libc::POLLIN == 0 {
            continue;
        }

        let read =
            unsafe { libc::read(fd, buffer.as_mut_ptr() as *mut libc::c_void, buffer.len()) };

        if read > 0 {
            stats.packets.fetch_add(1, Ordering::Relaxed);
            stats.bytes.fetch_add(read as u64, Ordering::Relaxed);
        } else if read < 0 {
            let errno = std::io::Error::last_os_error();
            match errno.raw_os_error() {
                Some(libc::EINTR) | Some(libc::EAGAIN) => continue,
                _ => break,
            }
        }
    }
}

fn wireguard_loop(
    tun_fd: i32,
    udp_fd: i32,
    mut tunn: Tunn,
    reserved: [u8; 3],
    peer: SocketAddr,
    stop: Arc<AtomicBool>,
    stats: Arc<Stats>,
    dns: Arc<Mutex<dns::DnsCache>>,
) -> Result<()> {
    let mut tun_buf = vec![0u8; 65_536];
    let mut udp_buf = vec![0u8; 65_536];
    let mut out = vec![0u8; 65_536 + 64];
    let mut last_refresh = Instant::now();

    let mut poll_fds = [
        libc::pollfd {
            fd: tun_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: udp_fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    // Set when boringtun reports the session as expired. The tunnel is no
    // longer usable, so a fresh handshake is started and the path is given
    // WIREGUARD_RECOVERY_TIMEOUT to answer before the service reconnects.
    let mut recovery = RecoveryDeadline::new();

    while !stop.load(Ordering::Relaxed) {
        let ready = unsafe { libc::poll(poll_fds.as_mut_ptr(), 2, 250) };

        if ready < 0 {
            let errno = std::io::Error::last_os_error();
            if errno.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            bail!("poll failed: {errno}");
        }

        if ready > 0 {
            if poll_fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                bail!("tun device closed");
            }
            if poll_fds[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                bail!("udp socket closed");
            }

            if poll_fds[0].revents & libc::POLLIN != 0 {
                // Drain the TUN in a bounded batch, but only while more data is
                // already queued: the fd is blocking, so a plain second read
                // would hang the loop and stop timers and incoming packets.
                for _ in 0..DRAIN_BATCH {
                    let read = unsafe {
                        libc::read(
                            tun_fd,
                            tun_buf.as_mut_ptr() as *mut libc::c_void,
                            tun_buf.len(),
                        )
                    };
                    if read <= 0 {
                        break;
                    }
                    let packet = &tun_buf[..read as usize];

                    // A DNS answer the cache still holds is written straight
                    // back to the TUN: it never leaves the device, so it costs
                    // neither the resolver's latency nor a trip through WARP.
                    // The cheap packet check keeps this off the bulk path: the
                    // cache is only consulted for UDP port 53.
                    let cached = if dns::is_dns_query(packet) {
                        let mut cache = dns.lock().unwrap();
                        let reply = cache.intercept_outbound(packet, Instant::now());
                        if reply.is_some() {
                            stats.publish_dns(&cache);
                        }
                        reply
                    } else {
                        None
                    };
                    if let Some(reply) = cached {
                        tun_write(tun_fd, &reply, &stats);
                        if !readable(tun_fd) {
                            break;
                        }
                        continue;
                    }

                    stats.packets.fetch_add(1, Ordering::Relaxed);
                    stats.bytes.fetch_add(read as u64, Ordering::Relaxed);

                    match tunn.encapsulate(packet, &mut out) {
                        TunnResult::WriteToNetwork(packet) => {
                            inject_client_id(packet, reserved);
                            udp_send(udp_fd, packet, peer, &stats);
                        }
                        TunnResult::WriteToTunnelV4(packet, _) => {
                            tun_write(tun_fd, packet, &stats);
                        }
                        TunnResult::WriteToTunnelV6(packet, _) => {
                            tun_write(tun_fd, packet, &stats);
                        }
                        _ => {}
                    }
                    if !readable(tun_fd) {
                        break;
                    }
                }
            }

            if poll_fds[1].revents & libc::POLLIN != 0 {
                let mut burst = 0u64;
                for _ in 0..DRAIN_BATCH {
                    let read = unsafe {
                        libc::recv(
                            udp_fd,
                            udp_buf.as_mut_ptr() as *mut libc::c_void,
                            udp_buf.len(),
                            0,
                        )
                    };
                    if read <= 0 {
                        break;
                    }
                    burst += 1;
                    stats.net_rx_packets.fetch_add(1, Ordering::Relaxed);
                    strip_client_id(&mut udp_buf[..read as usize]);

                    // Only a handshake response or a data packet proves the
                    // peer holds the session keys. A handshake initiation or
                    // cookie reply can also arrive here without a live session.
                    let authenticated_datagram =
                        matches!(udp_buf[0], WIREGUARD_HANDSHAKE_RESPONSE | WIREGUARD_DATA);
                    let mut first_result = true;
                    let mut datagram: &[u8] = &udp_buf[..read as usize];
                    loop {
                        match tunn.decapsulate(None, datagram, &mut out) {
                            TunnResult::Done => {
                                // A data-typed datagram with an empty payload is
                                // an authenticated keepalive. A Done after a
                                // queued flush carries no such proof.
                                if first_result && authenticated_datagram {
                                    stats.established.store(true, Ordering::Relaxed);
                                    recovery.clear();
                                }
                                break;
                            }
                            TunnResult::Err(_) => break,
                            TunnResult::WriteToNetwork(packet) => {
                                if first_result && authenticated_datagram {
                                    stats.established.store(true, Ordering::Relaxed);
                                    recovery.clear();
                                }
                                inject_client_id(packet, reserved);
                                udp_send(udp_fd, packet, peer, &stats);
                                datagram = &[];
                                first_result = false;
                            }
                            TunnResult::WriteToTunnelV4(packet, _) => {
                                // The datagram was decrypted, so the session is
                                // live no matter what type carried it.
                                stats.established.store(true, Ordering::Relaxed);
                                recovery.clear();
                                if dns::is_dns_response(packet)
                                    && consume_dns_inbound(&dns, &stats, packet)
                                {
                                    datagram = &[];
                                    first_result = false;
                                    continue;
                                }
                                tun_write(tun_fd, packet, &stats);
                                datagram = &[];
                                first_result = false;
                            }
                            TunnResult::WriteToTunnelV6(packet, _) => {
                                stats.established.store(true, Ordering::Relaxed);
                                recovery.clear();
                                if dns::is_dns_response(packet)
                                    && consume_dns_inbound(&dns, &stats, packet)
                                {
                                    datagram = &[];
                                    first_result = false;
                                    continue;
                                }
                                tun_write(tun_fd, packet, &stats);
                                datagram = &[];
                                first_result = false;
                            }
                        }
                    }
                    if !readable(udp_fd) {
                        break;
                    }
                }
                stats.net_rx_burst.fetch_max(burst, Ordering::Relaxed);
            }
        }

        match tunn.update_timers(&mut out) {
            TunnResult::WriteToNetwork(packet) => {
                inject_client_id(packet, reserved);
                udp_send(udp_fd, packet, peer, &stats);
            }
            TunnResult::WriteToTunnelV4(packet, _) => {
                tun_write(tun_fd, packet, &stats);
            }
            TunnResult::WriteToTunnelV6(packet, _) => {
                tun_write(tun_fd, packet, &stats);
            }
            TunnResult::Err(WireGuardError::ConnectionExpired) => {
                // boringtun zeroes every session once REJECT_AFTER_TIME * 3
                // has passed without a handshake and then refuses to make
                // progress. Restart one, which puts boringtun back in charge of
                // retransmissions, and let the deadline below decide whether the
                // path is actually dead instead of silently staying up.
                if recovery.arm(Instant::now()) {
                    logcat("wireguard: session expired; restarting handshake");
                    match tunn.format_handshake_initiation(&mut out, true) {
                        TunnResult::WriteToNetwork(packet) => {
                            inject_client_id(packet, reserved);
                            udp_send(udp_fd, packet, peer, &stats);
                        }
                        TunnResult::Err(error) => {
                            return Err(anyhow!("wireguard handshake restart failed: {error:?}"));
                        }
                        _ => {}
                    }
                }
            }
            TunnResult::Err(error) => {
                logcat(&format!("wireguard: timer error {error:?}"));
            }
            TunnResult::Done => {}
        }

        if recovery.expired(Instant::now()) {
            bail!(
                "WireGuard session expired and the handshake got no reply for {}s",
                WIREGUARD_RECOVERY_TIMEOUT.as_secs()
            );
        }

        // Refresh names before their TTL runs out, so the next lookup for a
        // name this app already used is answered instantly.
        if last_refresh.elapsed() >= REFRESH_TICK {
            last_refresh = Instant::now();
            let now = Instant::now();
            let queries = {
                let mut cache = dns.lock().unwrap();
                cache.expire(now);
                let queries = cache.maybe_refresh(now);
                stats.publish_dns(&cache);
                queries
            };
            for query in queries {
                match tunn.encapsulate(&query, &mut out) {
                    TunnResult::WriteToNetwork(packet) => {
                        inject_client_id(packet, reserved);
                        udp_send(udp_fd, packet, peer, &stats);
                    }
                    TunnResult::Err(error) => {
                        // A refresh query is best effort; the next lookup falls
                        // back to the network instead of losing anything.
                        logcat(&format!("dns: refresh encrypt failed {error:?}"));
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(())
}

/// Non-blocking "is there more data?" check used to stop a drain batch before
/// a blocking read would park the loop.
fn readable(fd: i32) -> bool {
    let mut poll_fd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    unsafe { libc::poll(&mut poll_fd, 1, 0) > 0 }
}

fn udp_send(fd: i32, packet: &[u8], peer: SocketAddr, stats: &Stats) {
    let sent = match peer {
        SocketAddr::V4(address) => {
            let sockaddr = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: address.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(address.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                libc::sendto(
                    fd,
                    packet.as_ptr() as *const libc::c_void,
                    packet.len(),
                    0,
                    &sockaddr as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(address) => {
            let sockaddr = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: address.port().to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr {
                    s6_addr: address.ip().octets(),
                },
                sin6_scope_id: 0,
            };
            unsafe {
                libc::sendto(
                    fd,
                    packet.as_ptr() as *const libc::c_void,
                    packet.len(),
                    0,
                    &sockaddr as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if sent > 0 {
        stats.net_tx_packets.fetch_add(1, Ordering::Relaxed);
    }
}

fn consume_dns_inbound(
    dns: &Arc<Mutex<dns::DnsCache>>,
    stats: &Stats,
    packet: &[u8],
) -> bool {
    let mut cache = dns.lock().unwrap();
    let consumed = cache.observe_inbound(packet, Instant::now());
    if consumed {
        stats.publish_dns(&cache);
    }
    consumed
}

fn tun_write(fd: i32, packet: &[u8], stats: &Stats) {    stats
        .rx_bytes
        .fetch_add(packet.len() as u64, Ordering::Relaxed);
    // The TUN fd is blocking; parking here would stop this loop from reading
    // the next datagram and from running boringtun's timers. Drop instead of
    // stalling, and account for it so the loss is visible in the log.
    if !writable(fd) {
        stats.dropped_rx.fetch_add(1, Ordering::Relaxed);
        return;
    }
    unsafe {
        libc::write(fd, packet.as_ptr() as *const libc::c_void, packet.len());
    }
}

/// Non-blocking "can a write go through now?" check for the blocking TUN fd.
fn writable(fd: i32) -> bool {
    let mut poll_fd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    unsafe { libc::poll(&mut poll_fd, 1, 0) > 0 }
}

fn inject_client_id(packet: &mut [u8], reserved: [u8; 3]) {
    if packet.len() >= 4 && (1..=4).contains(&packet[0]) {
        packet[1..4].copy_from_slice(&reserved);
    }
}

fn strip_client_id(packet: &mut [u8]) {
    if packet.len() >= 4 && (1..=4).contains(&packet[0]) {
        packet[1..4].fill(0);
    }
}

#[cfg(target_os = "android")]
#[link(name = "log")]
extern "C" {
    fn __android_log_write(
        prio: i32,
        tag: *const std::os::raw::c_char,
        text: *const std::os::raw::c_char,
    ) -> i32;
}

fn logcat(message: &str) {
    #[cfg(target_os = "android")]
    {
        if let Ok(text) = std::ffi::CString::new(message) {
            unsafe {
                __android_log_write(
                    3,
                    b"LintasCore\0".as_ptr() as *const std::os::raw::c_char,
                    text.as_ptr(),
                );
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = message;
    }
}

fn read_string(env: &mut JNIEnv, value: JString) -> Option<String> {
    env.get_string(&value).ok().map(|text| text.into())
}

fn read_bytes(env: &JNIEnv, array: JByteArray) -> Vec<u8> {
    let length = env.get_array_length(&array).unwrap_or(0) as usize;
    if length == 0 {
        return Vec::new();
    }
    let mut buffer = vec![0i8; length];
    if env.get_byte_array_region(&array, 0, &mut buffer).is_err() {
        return Vec::new();
    }
    buffer.into_iter().map(|value| value as u8).collect()
}

#[no_mangle]
pub extern "system" fn Java_app_lintas_core_NativeCore_start(
    _env: JNIEnv,
    _class: JClass,
    tun_fd: jint,
) -> jlong {
    if tun_fd < 0 {
        return 0;
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(Stats::new());

    let alive = Arc::new(AtomicBool::new(true));
    let thread_stop = stop.clone();
    let thread_stats = stats.clone();
    let thread_alive = alive.clone();
    let spawned = thread::Builder::new()
        .name("lintas-packet-loop".to_string())
        .spawn(move || {
            packet_loop(tun_fd, thread_stop, thread_stats);
            thread_alive.store(false, Ordering::Relaxed);
        });

    match spawned {
        Ok(thread) => Box::into_raw(Box::new(Handle {
            stop,
            stats,
            alive,
            last_error: Arc::new(Mutex::new(None)),
            thread: Some(thread),
        })) as jlong,
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "system" fn Java_app_lintas_core_NativeCore_startWireGuard(
    mut env: JNIEnv,
    _class: JClass,
    tun_fd: jint,
    udp_fd: jint,
    private_key: JByteArray,
    peer_public_key: JByteArray,
    reserved: JByteArray,
    peer_address: JString,
    peer_port: jint,
    dns_resolvers: JString,
    dns_local: JString,
    dns_cache_enabled: jboolean,
) -> jlong {
    if tun_fd < 0 || udp_fd < 0 {
        return 0;
    }

    let private_bytes = read_bytes(&env, private_key);
    let peer_bytes = read_bytes(&env, peer_public_key);
    let reserved_bytes = read_bytes(&env, reserved);

    if private_bytes.len() != 32 || peer_bytes.len() != 32 {
        return 0;
    }

    let peer_host: String = match env.get_string(&peer_address) {
        Ok(value) => value.into(),
        Err(_) => return 0,
    };
    let peer_ip: IpAddr = match peer_host.parse() {
        Ok(value) => value,
        Err(_) => return 0,
    };
    let peer = SocketAddr::new(peer_ip, peer_port as u16);

    let mut private_key_array = [0u8; 32];
    private_key_array.copy_from_slice(&private_bytes);
    let mut peer_key_array = [0u8; 32];
    peer_key_array.copy_from_slice(&peer_bytes);
    let mut reserved_array = [0u8; 3];
    if reserved_bytes.len() == 3 {
        reserved_array.copy_from_slice(&reserved_bytes);
    }

    let tunn = Tunn::new(
        StaticSecret::from(private_key_array),
        PublicKey::from(peer_key_array),
        None,
        Some(25),
        0,
        None,
    );

    let stop = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(Stats::new());
    let dns = Arc::new(Mutex::new(dns::DnsCache::new(
        dns_cache_enabled != 0,
        &read_string(&mut env, dns_resolvers).unwrap_or_default(),
        &read_string(&mut env, dns_local).unwrap_or_default(),
    )));

    let alive = Arc::new(AtomicBool::new(true));
    let last_error = Arc::new(Mutex::new(None));
    let thread_stop = stop.clone();
    let thread_stats = stats.clone();
    let thread_dns = dns.clone();
    let thread_alive = alive.clone();
    let thread_error = last_error.clone();
    let spawned = thread::Builder::new()
        .name("lintas-wireguard".to_string())
        .spawn(move || {
            if let Err(error) = wireguard_loop(
                tun_fd,
                udp_fd,
                tunn,
                reserved_array,
                peer,
                thread_stop,
                thread_stats,
                thread_dns,
            ) {
                let message = format!("{error:?}");
                logcat(&format!("wireguard: {message}"));
                if let Ok(mut slot) = thread_error.lock() {
                    *slot = Some(message);
                }
            }
            thread_alive.store(false, Ordering::Relaxed);
        });

    match spawned {
        Ok(thread) => Box::into_raw(Box::new(Handle {
            stop,
            stats,
            alive,
            last_error,
            thread: Some(thread),
        })) as jlong,
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "system" fn Java_app_lintas_core_NativeCore_startMasque(
    mut env: JNIEnv,
    _class: JClass,
    tun_fd: jint,
    udp_fd: jint,
    cert_path: JString,
    key_path: JString,
    peer_address: JString,
    peer_port: jint,
    local_address: JString,
    local_port: jint,
    sni: JString,
    endpoint_pub_key_pem: JString,
    dns_resolvers: JString,
    dns_local: JString,
    dns_cache_enabled: jboolean,
) -> jlong {
    if tun_fd < 0 || udp_fd < 0 {
        return 0;
    }

    let Some(cert_path) = read_string(&mut env, cert_path) else {
        return 0;
    };
    let Some(key_path) = read_string(&mut env, key_path) else {
        return 0;
    };
    let Some(peer_host) = read_string(&mut env, peer_address) else {
        return 0;
    };
    let Some(local_host) = read_string(&mut env, local_address) else {
        return 0;
    };
    let Some(sni) = read_string(&mut env, sni) else {
        return 0;
    };
    let endpoint_pub_key_pem =
        read_string(&mut env, endpoint_pub_key_pem).filter(|value| !value.trim().is_empty());

    let peer_ip: IpAddr = match peer_host.parse() {
        Ok(value) => value,
        Err(_) => return 0,
    };
    let local_ip: IpAddr = match local_host.parse() {
        Ok(value) => value,
        Err(_) => return 0,
    };
    let peer = SocketAddr::new(peer_ip, peer_port as u16);
    let local = SocketAddr::new(local_ip, local_port as u16);

    let config = masque::MasqueConfig {
        tun_fd,
        udp_fd,
        cert_path,
        key_path,
        peer,
        local,
        sni,
        endpoint_pub_key_pem,
        dns_resolvers: read_string(&mut env, dns_resolvers).unwrap_or_default(),
        dns_local: read_string(&mut env, dns_local).unwrap_or_default(),
        dns_cache_enabled: dns_cache_enabled != 0,
    };

    let stop = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(Stats::new());

    let alive = Arc::new(AtomicBool::new(true));
    let last_error = Arc::new(Mutex::new(None));
    let thread_stop = stop.clone();
    let thread_stats = stats.clone();
    let thread_alive = alive.clone();
    let thread_error = last_error.clone();
    let spawned = thread::Builder::new()
        .name("lintas-masque".to_string())
        .spawn(move || {
            if let Err(error) = masque::run(config, thread_stop, thread_stats) {
                let message = format!("{error:?}");
                logcat(&format!("masque: {message}"));
                if let Ok(mut slot) = thread_error.lock() {
                    *slot = Some(message);
                }
            }
            thread_alive.store(false, Ordering::Relaxed);
        });

    match spawned {
        Ok(thread) => Box::into_raw(Box::new(Handle {
            stop,
            stats,
            alive,
            last_error,
            thread: Some(thread),
        })) as jlong,
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "system" fn Java_app_lintas_core_NativeCore_startSsh(
    mut env: JNIEnv,
    _class: JClass,
    tun_fd: jint,
    tcp_fd: jint,
    ssh_host: JString,
    ssh_port: jint,
    ssh_user: JString,
    ssh_password: JString,
    ssh_key_pem: JString,
    host_key_pin: JString,
    proxy_kind: JString,
    proxy_host: JString,
    proxy_port: jint,
    proxy_username: JString,
    proxy_password: JString,
    payload: JString,
    local_ipv4: JString,
    mtu: jint,
) -> jlong {
    if tun_fd < 0 || tcp_fd < 0 {
        return 0;
    }

    let Some(host) = read_string(&mut env, ssh_host) else {
        return 0;
    };
    let Some(user) = read_string(&mut env, ssh_user) else {
        return 0;
    };
    let password = read_string(&mut env, ssh_password).unwrap_or_default();
    let key_pem = read_string(&mut env, ssh_key_pem).unwrap_or_default();
    if password.is_empty() && key_pem.trim().is_empty() {
        return 0;
    }
    let Some(local) = read_string(&mut env, local_ipv4) else {
        return 0;
    };
    let local_ipv4: IpAddr = match local.parse() {
        Ok(address) => address,
        Err(_) => return 0,
    };
    let IpAddr::V4(local_ipv4) = local_ipv4 else {
        return 0;
    };

    let kind = read_string(&mut env, proxy_kind).unwrap_or_default();
    let proxy_kind = match kind.trim().to_ascii_lowercase().as_str() {
        "http" => Some(custom::proxy::ProxyKind::Http),
        "socks5" | "socks" => Some(custom::proxy::ProxyKind::Socks5),
        _ => None,
    };
    let proxy = custom::proxy::ProxyConfig {
        kind: proxy_kind,
        host: read_string(&mut env, proxy_host).unwrap_or_default(),
        port: proxy_port.max(0) as u16,
        username: read_string(&mut env, proxy_username).unwrap_or_default(),
        password: read_string(&mut env, proxy_password).unwrap_or_default(),
    };

    let payload_template = read_string(&mut env, payload).unwrap_or_default();
    let context = custom::payload::PayloadContext {
        host: &host,
        port: ssh_port.max(0) as u16,
        user: &user,
        password: &password,
        user_agent: "Lintas",
    };
    let payload = custom::payload::expand(&payload_template, &context);

    let options = custom::ssh::SshOptions {
        host,
        port: ssh_port.max(0) as u16,
        user,
        password,
        key_pem,
        host_key_pin: read_string(&mut env, host_key_pin).unwrap_or_default(),
        proxy: Some(proxy).filter(|config| config.is_enabled()),
        payload,
        local_ipv4: local_ipv4.octets(),
        mtu: mtu.max(576) as usize,
    };

    let stop = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(Stats::new());
    let alive = Arc::new(AtomicBool::new(true));
    let last_error = Arc::new(Mutex::new(None));
    let thread_stop = stop.clone();
    let thread_stats = stats.clone();
    let thread_alive = alive.clone();
    let thread_error = last_error.clone();
    let spawned = thread::Builder::new()
        .name("lintas-ssh".to_string())
        .spawn(move || {
            if let Err(error) = custom::ssh::run(options, tun_fd, tcp_fd, thread_stop, thread_stats)
            {
                let message = format!("{error:?}");
                logcat(&format!("ssh: {message}"));
                if let Ok(mut slot) = thread_error.lock() {
                    *slot = Some(message);
                }
            }
            thread_alive.store(false, Ordering::Relaxed);
        });

    match spawned {
        Ok(thread) => Box::into_raw(Box::new(Handle {
            stop,
            stats,
            alive,
            last_error,
            thread: Some(thread),
        })) as jlong,
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "system" fn Java_app_lintas_core_NativeCore_stop(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if handle == 0 {
        return;
    }

    let mut boxed = unsafe { Box::from_raw(handle as *mut Handle) };
    boxed.stop.store(true, Ordering::Relaxed);
    if let Some(thread) = boxed.thread.take() {
        let _ = thread.join();
    }
    boxed.alive.store(false, Ordering::Relaxed);
    std::mem::forget(boxed);
}

#[no_mangle]
pub extern "system" fn Java_app_lintas_core_NativeCore_isRunning(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jboolean {
    if handle == 0 {
        return 0;
    }
    let state = unsafe { &*(handle as *const Handle) };
    if state.alive.load(Ordering::Relaxed) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "system" fn Java_app_lintas_core_NativeCore_lastError(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let message = if handle == 0 {
        String::new()
    } else {
        let state = unsafe { &*(handle as *const Handle) };
        state
            .last_error
            .lock()
            .ok()
            .and_then(|error| error.clone())
            .unwrap_or_default()
    };
    env.new_string(message)
        .map(|value| value.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_app_lintas_core_NativeCore_stats(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jlongArray {
    let (
        packets,
        tx_bytes,
        rx_bytes,
        net_rx,
        net_tx,
        established,
        dropped,
        burst,
        tx_deferred,
        rtt_ms,
        cwnd_bytes,
        lost,
        retrans,
        dns_hits,
        dns_entries,
        dns_refreshes,
    ) = if handle == 0 {
        (0, 0, 0, 0, 0, false, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    } else {
        let state = unsafe { &*(handle as *const Handle) };
        (
            state.stats.packets.load(Ordering::Relaxed),
            state.stats.bytes.load(Ordering::Relaxed),
            state.stats.rx_bytes.load(Ordering::Relaxed),
            state.stats.net_rx_packets.load(Ordering::Relaxed),
            state.stats.net_tx_packets.load(Ordering::Relaxed),
            state.stats.established.load(Ordering::Relaxed),
            state.stats.dropped_rx.load(Ordering::Relaxed),
            state.stats.net_rx_burst.load(Ordering::Relaxed),
            state.stats.tx_deferred.load(Ordering::Relaxed),
            state.stats.rtt_ms.load(Ordering::Relaxed),
            state.stats.cwnd_bytes.load(Ordering::Relaxed),
            state.stats.lost_packets.load(Ordering::Relaxed),
            state.stats.retrans_packets.load(Ordering::Relaxed),
            state.stats.dns_hits.load(Ordering::Relaxed),
            state.stats.dns_entries.load(Ordering::Relaxed),
            state.stats.dns_refreshes.load(Ordering::Relaxed),
        )
    };

    match env.new_long_array(16) {
        Ok(array) => {
            let values = [
                packets as jlong,
                tx_bytes as jlong,
                net_rx as jlong,
                net_tx as jlong,
                rx_bytes as jlong,
                established as jlong,
                dropped as jlong,
                burst as jlong,
                tx_deferred as jlong,
                rtt_ms as jlong,
                cwnd_bytes as jlong,
                lost as jlong,
                retrans as jlong,
                dns_hits as jlong,
                dns_entries as jlong,
                dns_refreshes as jlong,
            ];
            if env.set_long_array_region(&array, 0, &values).is_err() {
                return std::ptr::null_mut();
            }
            array.into_raw() as jlongArray
        }
        Err(_) => std::ptr::null_mut(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_window_arms_once_and_expires() {
        let start = Instant::now();
        let mut recovery = RecoveryDeadline::new();

        assert!(!recovery.expired(start));
        assert!(recovery.arm(start), "first expiry starts the window");
        assert!(
            !recovery.arm(start + Duration::from_secs(1)),
            "repeated expiries must not restart the handshake"
        );
        assert!(!recovery.expired(start + WIREGUARD_RECOVERY_TIMEOUT / 2));
        assert!(recovery.expired(start + WIREGUARD_RECOVERY_TIMEOUT));
    }

    #[test]
    fn a_reply_closes_the_recovery_window() {
        let start = Instant::now();
        let mut recovery = RecoveryDeadline::new();

        recovery.arm(start);
        recovery.clear();

        assert!(!recovery.expired(start + WIREGUARD_RECOVERY_TIMEOUT * 2));
        assert!(recovery.arm(start + WIREGUARD_RECOVERY_TIMEOUT * 2));
    }

    #[test]
    fn wireguard_handshake_and_packet_roundtrip() {
        let a_secret = StaticSecret::from([1u8; 32]);
        let b_secret = StaticSecret::from([2u8; 32]);
        let a_public = PublicKey::from(&a_secret);
        let b_public = PublicKey::from(&b_secret);

        let mut a = Tunn::new(a_secret, b_public, None, None, 0, None);
        let mut b = Tunn::new(b_secret, a_public, None, None, 1, None);

        let packet = [
            0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 0x0a, 0x00,
            0x00, 0x01, 0x0a, 0x00, 0x00, 0x02,
        ];
        let mut a_out = vec![0u8; 2048];
        let mut b_out = vec![0u8; 2048];

        let init = match a.encapsulate(&packet, &mut a_out) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            _ => panic!("expected handshake initiation"),
        };

        let response = match b.decapsulate(None, &init, &mut b_out) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            _ => panic!("expected handshake response"),
        };
        assert_eq!(response[0], 2);

        let _ = a.decapsulate(None, &response, &mut a_out);
        let data = loop {
            match a.decapsulate(None, &[], &mut a_out) {
                TunnResult::WriteToNetwork(p) => break p.to_vec(),
                TunnResult::Done => panic!("queued packet was not flushed"),
                TunnResult::Err(e) => panic!("unexpected error: {e:?}"),
                _ => panic!("unexpected result while flushing"),
            }
        };
        assert_eq!(data[0], 4);

        match b.decapsulate(None, &data, &mut b_out) {
            TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                assert_eq!(p, packet);
            }
            _ => panic!("expected packet to be written to tunnel"),
        }
    }
}
