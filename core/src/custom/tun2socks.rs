//! Userspace TCP/IP over an SSH session.
//!
//! Android hands the tunnel a raw IP descriptor. There is no kernel TCP stack
//! behind it, so this module runs one in userspace with smoltcp: every TCP SYN
//! becomes a listening socket, and once accepted the flow is carried by an SSH
//! `direct-tcpip` channel.
//!
//! UDP cannot cross an SSH connection. DNS is the exception that matters: each
//! query is re-framed as DNS-over-TCP, resolved through the same SSH session,
//! and written back to the tunnel as a UDP reply. Every other datagram is
//! dropped.

use std::collections::HashMap;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use russh::{client, ChannelMsg};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{
    ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken,
};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpCidr, IpListenEndpoint};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;

use crate::Stats;

/// Per-direction smoltcp buffer. Two of these per flow, so keep it modest:
/// Android can have dozens of flows open at once.
const SOCKET_BUFFER: usize = 64 * 1024;
/// Bytes buffered per flow per direction before we stop draining the source.
const PENDING_LIMIT: usize = 256 * 1024;
/// Chunks queued between the packet loop and a channel task.
const FLOW_CHANNEL: usize = 32;
/// Largest DNS answer we will carry in one reply.
const MAX_DNS: usize = 65535;

enum ToSsh {
    Data(Vec<u8>),
    Eof,
}

enum FromSsh {
    Data(Vec<u8>),
    Eof,
    Closed,
}

struct Flow {
    handle: SocketHandle,
    to_ssh: mpsc::Sender<ToSsh>,
    from_ssh: mpsc::Receiver<FromSsh>,
    /// Cancelled when the socket closes, so a parked channel task cannot
    /// outlive the flow.
    task: tokio::task::JoinHandle<()>,
    /// SSH -> app bytes that did not fit in the smoltcp send buffer.
    pending_up: Vec<u8>,
    /// App -> SSH bytes queued for the channel task.
    pending_down: Vec<u8>,
    active: bool,
    sent_eof: bool,
    upstream_eof: bool,
    dead: bool,
}

/// A smoltcp device backed by the tunnel descriptor.
struct TunDevice {
    fd: RawFd,
    queue: VecDeque<Vec<u8>>,
    frame: Vec<u8>,
    mtu: usize,
    stats: Arc<Stats>,
}

struct TunRx<'a> {
    buffer: &'a [u8],
}

impl RxToken for TunRx<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(self.buffer)
    }
}

struct TunTx {
    fd: RawFd,
    stats: Arc<Stats>,
}

impl TxToken for TunTx {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        if unsafe { libc::write(self.fd, buffer.as_ptr().cast(), len) } < 0 {
            self.stats.dropped_rx.fetch_add(1, Ordering::Relaxed);
        } else {
            self.stats.rx_bytes.fetch_add(len as u64, Ordering::Relaxed);
        }
        result
    }
}

impl Device for TunDevice {
    type RxToken<'a>
        = TunRx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = TunTx
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.queue.pop_front()?;
        self.frame.clear();
        self.frame.extend_from_slice(&packet);
        Some((
            TunRx {
                buffer: &self.frame,
            },
            TunTx {
                fd: self.fd,
                stats: self.stats.clone(),
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(TunTx {
            fd: self.fd,
            stats: self.stats.clone(),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::ignored();
        caps
    }
}

pub(crate) async fn run<H>(
    session: Arc<client::Handle<H>>,
    tun_fd: i32,
    local_ipv4: Ipv4Addr,
    mtu: usize,
    stop: Arc<AtomicBool>,
    stats: Arc<Stats>,
) -> Result<()>
where
    H: client::Handler + Send + Sync + 'static,
{
    let dup = unsafe { libc::dup(tun_fd) };
    if dup < 0 {
        bail!("ssh: cannot duplicate tunnel descriptor");
    }
    // Android hands the tunnel a blocking descriptor. Tokio's readiness loop
    // needs it non-blocking, otherwise the first read parks the whole runtime
    // thread and the smoltcp poll that writes replies never runs.
    let flags = unsafe { libc::fcntl(dup, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(dup, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        unsafe { libc::close(dup) };
        bail!("ssh: cannot configure tunnel descriptor");
    }
    let owned = unsafe { OwnedFd::from_raw_fd(dup) };
    let tun = unsafe { AsyncFd::register(owned) }
        .map_err(|error| anyhow::anyhow!("ssh: cannot poll tunnel: {error}"))?;
    let dev_fd = tun.get_ref().as_raw_fd();

    let mut device = TunDevice {
        fd: dev_fd,
        queue: VecDeque::new(),
        frame: Vec::new(),
        mtu,
        stats: stats.clone(),
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = 0x51_53_48_5f_54_55_4e;
    let mut iface = Interface::new(config, &mut device, Instant::now());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(local_ipv4.into(), 32));
    });

    let mut sockets: SocketSet<'static> = SocketSet::new(Vec::new());
    let mut flows: HashMap<u16, Flow> = HashMap::new();
    let mut buffer = vec![0u8; mtu + 128];
    let mut dropped_udp: u64 = 0;

    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(20)) => {}
            ready = tun.readable() => {
                let mut guard = ready?;
                loop {
                    let read = guard.try_io(|inner| {
                        let fd = inner.get_ref().as_raw_fd();
                        let n = unsafe {
                            libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len())
                        };
                        if n < 0 {
                            Err(std::io::Error::last_os_error())
                        } else {
                            Ok(n as usize)
                        }
                    });
                    let n = match read {
                        Ok(Ok(n)) if n > 0 => n,
                        _ => break,
                    };
                    let packet = &buffer[..n];
                    stats.packets.fetch_add(1, Ordering::Relaxed);
                    stats.bytes.fetch_add(n as u64, Ordering::Relaxed);

                    if let Some(request) = parse_dns(packet) {
                        answer_dns(session.clone(), request, dev_fd);
                        continue;
                    }
                    if packet_is_udp(packet) {
                        dropped_udp += 1;
                        if dropped_udp % 256 == 1 {
                            crate::logcat("ssh: dropping UDP; SSH carries TCP only");
                        }
                        continue;
                    }
                    if let Some((local_port, remote)) = parse_syn(packet) {
                        ensure_flow(
                            local_port,
                            remote,
                            local_ipv4,
                            &session,
                            &mut sockets,
                            &mut flows,
                        );
                    }
                    if device.queue.len() < 512 {
                        device.queue.push_back(packet.to_vec());
                    }
                }
            }
        }

        iface.poll(Instant::now(), &mut device, &mut sockets);
        pump(&mut sockets, &mut flows);
    }

    Ok(())
}

fn ensure_flow<H>(
    local_port: u16,
    remote: (IpAddr, u16),
    local_ipv4: Ipv4Addr,
    session: &Arc<client::Handle<H>>,
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<u16, Flow>,
) where
    H: client::Handler + Send + Sync + 'static,
{
    if let Some(existing) = flows.get(&local_port) {
        let state = sockets.get::<tcp::Socket>(existing.handle).state();
        if state != tcp::State::Closed {
            return;
        }
    }
    if let Some(old) = flows.remove(&local_port) {
        old.task.abort();
        sockets.remove(old.handle);
    }

    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; SOCKET_BUFFER]),
        tcp::SocketBuffer::new(vec![0u8; SOCKET_BUFFER]),
    );
    let listen = IpListenEndpoint {
        addr: Some(local_ipv4.into()),
        port: local_port,
    };
    if socket.listen(listen).is_err() {
        return;
    }
    let handle = sockets.add(socket);

    let (to_ssh, to_rx) = mpsc::channel(FLOW_CHANNEL);
    let (from_tx, from_ssh) = mpsc::channel(FLOW_CHANNEL);
    let task = tokio::spawn(flow_task(
        session.clone(),
        remote.0,
        remote.1,
        to_rx,
        from_tx,
    ));

    flows.insert(
        local_port,
        Flow {
            handle,
            to_ssh,
            from_ssh,
            task,
            pending_up: Vec::new(),
            pending_down: Vec::new(),
            active: false,
            sent_eof: false,
            upstream_eof: false,
            dead: false,
        },
    );
}

/// Moves bytes between the smoltcp sockets and the SSH channel tasks.
fn pump(sockets: &mut SocketSet<'static>, flows: &mut HashMap<u16, Flow>) {
    for flow in flows.values_mut() {
        let socket = sockets.get_mut::<tcp::Socket>(flow.handle);
        flow.active |= socket.is_active();

        while flow.pending_up.len() < PENDING_LIMIT {
            match flow.from_ssh.try_recv() {
                Ok(FromSsh::Data(bytes)) => flow.pending_up.extend_from_slice(&bytes),
                Ok(FromSsh::Eof) => {
                    flow.upstream_eof = true;
                    break;
                }
                Ok(FromSsh::Closed) => {
                    socket.abort();
                    flow.dead = true;
                    break;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    socket.abort();
                    flow.dead = true;
                    break;
                }
            }
        }
        if flow.dead {
            continue;
        }

        while !flow.pending_up.is_empty() {
            match socket.send_slice(&flow.pending_up) {
                Ok(0) => break,
                Ok(n) => {
                    flow.pending_up.drain(..n);
                }
                Err(_) => break,
            }
        }
        if flow.upstream_eof && flow.pending_up.is_empty() {
            socket.close();
        }

        while flow.pending_down.len() < PENDING_LIMIT && socket.can_recv() {
            let mut chunk = [0u8; 16384];
            match socket.recv_slice(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => flow.pending_down.extend_from_slice(&chunk[..n]),
            }
        }

        while !flow.pending_down.is_empty() {
            let take = flow.pending_down.len().min(32 * 1024);
            let chunk = flow.pending_down[..take].to_vec();
            match flow.to_ssh.try_send(ToSsh::Data(chunk)) {
                Ok(()) => {
                    flow.pending_down.drain(..take);
                }
                Err(_) => break,
            }
        }

        if flow.active && flow.pending_down.is_empty() && !socket.may_recv() && !flow.sent_eof {
            let _ = flow.to_ssh.try_send(ToSsh::Eof);
            flow.sent_eof = true;
        }

        if socket.state() == tcp::State::Closed {
            flow.dead = true;
        }
    }

    let dead: Vec<u16> = flows
        .iter()
        .filter(|(_, flow)| flow.dead)
        .map(|(port, _)| *port)
        .collect();
    for port in dead {
        if let Some(flow) = flows.remove(&port) {
            flow.task.abort();
            sockets.remove(flow.handle);
        }
    }
}

async fn flow_task<H>(
    session: Arc<client::Handle<H>>,
    remote_ip: IpAddr,
    remote_port: u16,
    mut from_app: mpsc::Receiver<ToSsh>,
    to_app: mpsc::Sender<FromSsh>,
) where
    H: client::Handler + Send + Sync + 'static,
{
    let opened = session
        .channel_open_direct_tcpip(
            remote_ip.to_string(),
            remote_port as u32,
            "127.0.0.1",
            0,
        )
        .await;
    let mut channel = match opened {
        Ok(channel) => channel,
        Err(error) => {
            crate::logcat(&format!("ssh: direct-tcpip {remote_ip}:{remote_port} failed: {error}"));
            let _ = to_app.send(FromSsh::Closed).await;
            return;
        }
    };

    let mut app_closed = false;
    loop {
        tokio::select! {
            item = from_app.recv(), if !app_closed => match item {
                Some(ToSsh::Data(bytes)) => {
                    if channel.data(&bytes[..]).await.is_err() {
                        break;
                    }
                }
                Some(ToSsh::Eof) | None => {
                    app_closed = true;
                    let _ = channel.eof().await;
                }
            },
            message = channel.wait() => match message {
                Some(ChannelMsg::Data { data }) => {
                    if to_app.send(FromSsh::Data(data.to_vec())).await.is_err() {
                        break;
                    }
                }
                Some(ChannelMsg::Eof) => {
                    if to_app.send(FromSsh::Eof).await.is_err() {
                        break;
                    }
                }
                Some(ChannelMsg::Close) | None => break,
                _ => {}
            }
        }
    }
    let _ = to_app.send(FromSsh::Closed).await;
}

// ---------------------------------------------------------------------------
// Packet parsing
// ---------------------------------------------------------------------------

fn packet_is_udp(packet: &[u8]) -> bool {
    packet.len() >= 20 && packet[0] >> 4 == 4 && packet[9] == 17
}

/// Returns the destination port and the source endpoint when this is the
/// opening SYN of a TCP flow.
fn parse_syn(packet: &[u8]) -> Option<(u16, (IpAddr, u16))> {
    if packet.len() < 40 || packet[0] >> 4 != 4 || packet[9] != 6 {
        return None;
    }
    let header = ((packet[0] & 0x0f) as usize) * 4;
    if header < 20 || packet.len() < header + 20 {
        return None;
    }
    let tcp = &packet[header..];
    let flags = tcp[13];
    if flags & 0x02 == 0 || flags & 0x10 != 0 {
        return None;
    }
    let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dest_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    Some((dest_port, (IpAddr::V4(source), source_port)))
}

struct DnsRequest {
    server: Ipv4Addr,
    client: Ipv4Addr,
    client_port: u16,
    query: Vec<u8>,
}

fn parse_dns(packet: &[u8]) -> Option<DnsRequest> {
    if packet.len() < 28 || packet[0] >> 4 != 4 || packet[9] != 17 {
        return None;
    }
    let header = ((packet[0] & 0x0f) as usize) * 4;
    if header < 20 || packet.len() < header + 8 {
        return None;
    }
    let udp = &packet[header..];
    let dest_port = u16::from_be_bytes([udp[2], udp[3]]);
    if dest_port != 53 {
        return None;
    }
    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total < header + 8 || total > packet.len() {
        return None;
    }
    let query = udp[8..total - header].to_vec();
    if query.is_empty() || query.len() > MAX_DNS {
        return None;
    }
    Some(DnsRequest {
        server: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        client: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        client_port: u16::from_be_bytes([udp[0], udp[1]]),
        query,
    })
}

fn answer_dns<H>(session: Arc<client::Handle<H>>, request: DnsRequest, fd: RawFd)
where
    H: client::Handler + Send + Sync + 'static,
{
    tokio::spawn(async move {
        let result = tokio::time::timeout(
            Duration::from_secs(12),
            dns_over_tcp(session, request.server, &request.query),
        )
        .await;
        if let Ok(Ok(answer)) = result {
            let reply = dns_reply(&request, &answer);
            unsafe {
                libc::write(fd, reply.as_ptr().cast(), reply.len());
            }
        }
    });
}

async fn dns_over_tcp<H>(
    session: Arc<client::Handle<H>>,
    server: Ipv4Addr,
    query: &[u8],
) -> Result<Vec<u8>>
where
    H: client::Handler + Send + Sync + 'static,
{
    let mut channel = session
        .channel_open_direct_tcpip(server.to_string(), 53, "127.0.0.1", 0)
        .await?;
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    channel.data(&framed[..]).await?;

    let mut buffer = Vec::new();
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => {
                buffer.extend_from_slice(&data);
                if buffer.len() >= 2 {
                    let len = u16::from_be_bytes([buffer[0], buffer[1]]) as usize;
                    if buffer.len() >= len + 2 {
                        let _ = channel.eof().await;
                        return Ok(buffer[2..len + 2].to_vec());
                    }
                }
            }
            Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
            _ => {}
        }
    }
    bail!("DNS over TCP closed before a reply")
}

/// Builds an IPv4/UDP datagram carrying `answer`, addressed back to the app.
/// The UDP checksum is zero, which is legal for IPv4 and saves a pseudo-header
/// pass over every reply.
fn dns_reply(request: &DnsRequest, answer: &[u8]) -> Vec<u8> {
    let udp_len = 8 + answer.len();
    let total = 20 + udp_len;
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&request.server.octets());
    packet[16..20].copy_from_slice(&request.client.octets());
    let checksum = ipv4_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet[20..22].copy_from_slice(&53u16.to_be_bytes());
    packet[22..24].copy_from_slice(&request.client_port.to_be_bytes());
    packet[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[28..].copy_from_slice(answer);
    packet
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in header.chunks(2) {
        sum += ((pair[0] as u32) << 8) | *pair.get(1).unwrap_or(&0) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
