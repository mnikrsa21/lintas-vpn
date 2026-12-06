//! SSH transport for the custom tunnel.
//!
//! The Android service dials and protects the TCP socket (directly or to the
//! configured proxy) and hands the descriptor here. This module performs the
//! proxy handshake, writes the payload, authenticates SSH, and then hands the
//! session to [`tun2socks`], which turns every TCP flow into a `direct-tcpip`
//! channel.
//!
//! SSH carries TCP only. UDP (other than DNS, which [`tun2socks`] tunnels over
//! TCP) cannot leave the device in this mode.

use std::net::TcpStream;
use std::os::fd::FromRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use russh::client;
use russh::keys::*;

use super::proxy::{self, ProxyConfig, Target};
use super::tun2socks;
use crate::Stats;

/// Everything needed to bring up one SSH session.
pub struct SshOptions {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    /// OpenSSH private key (PEM). Takes precedence over the password.
    pub key_pem: String,
    /// Expected `SHA256:...` host key fingerprint. Empty accepts any key.
    pub host_key_pin: String,
    pub proxy: Option<ProxyConfig>,
    pub payload: Vec<u8>,
    pub local_ipv4: [u8; 4],
    pub mtu: usize,
}

/// Verifies the host key against the user's pin and remembers what was seen,
/// so the UI can show the fingerprint when no pin is configured.
struct Handler {
    pin: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        if let Ok(mut slot) = self.seen.lock() {
            *slot = Some(fingerprint.clone());
        }
        Ok(match &self.pin {
            None => true,
            Some(pin) => pin == &fingerprint,
        })
    }
}

type Session = client::Handle<Handler>;

/// Runs the SSH transport until `stop` is set or the connection dies.
///
/// `tun_fd` and `tcp_fd` stay owned by the Android service; this duplicates
/// both so closing them from Kotlin cannot pull a descriptor out from under a
/// running loop.
pub(crate) fn run(
    options: SshOptions,
    tun_fd: i32,
    tcp_fd: i32,
    stop: Arc<AtomicBool>,
    stats: Arc<Stats>,
) -> Result<()> {
    let dup = unsafe { libc::dup(tcp_fd) };
    if dup < 0 {
        bail!("ssh: cannot duplicate transport socket");
    }
    let mut stream = unsafe { TcpStream::from_raw_fd(dup) };

    let target = Target {
        host: &options.host,
        port: options.port,
    };
    proxy::handshake(
        &mut stream,
        target,
        options.proxy.as_ref(),
        &options.payload,
        Duration::from_secs(15),
    )
    .context("proxy/payload handshake")?;
    stream.set_nonblocking(true)?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("ssh runtime")?;

    runtime.block_on(async move {
        let stream = tokio::net::TcpStream::from_std(stream)?;
        let session = connect(&options, stream).await?;
        stats.established.store(true, Ordering::Relaxed);
        let local = std::net::Ipv4Addr::from(options.local_ipv4);
        tun2socks::run(session, tun_fd, local, options.mtu, stop, stats).await
    })
}

async fn connect(options: &SshOptions, stream: tokio::net::TcpStream) -> Result<Arc<Session>> {
    let seen = Arc::new(Mutex::new(None));
    let handler = Handler {
        pin: match options.host_key_pin.trim() {
            "" => None,
            pin => Some(pin.to_string()),
        },
        seen: seen.clone(),
    };
    let config = Arc::new(client::Config {
        keepalive_interval: Some(Duration::from_secs(20)),
        keepalive_max: 3,
        nodelay: true,
        ..Default::default()
    });

    let mut session = client::connect_stream(config, stream, handler)
        .await
        .context("SSH handshake")?;

    let accepted = if !options.key_pem.trim().is_empty() {
        let key = decode_secret_key(&options.key_pem, None).context("SSH private key")?;
        let hash = session.best_supported_rsa_hash().await?.flatten();
        session
            .authenticate_publickey(
                options.user.clone(),
                PrivateKeyWithHashAlg::new(Arc::new(key), hash),
            )
            .await?
            .success()
    } else {
        session
            .authenticate_password(options.user.clone(), options.password.clone())
            .await?
            .success()
    };

    if !accepted {
        bail!("SSH authentication rejected");
    }

    if let Ok(slot) = seen.lock() {
        if let Some(fingerprint) = slot.as_deref() {
            crate::logcat(&format!("ssh: host key {fingerprint}"));
        }
    }

    Ok(Arc::new(session))
}
