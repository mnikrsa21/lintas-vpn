//! TCP dialing for the custom tunnel transports.
//!
//! Both custom modes start the same way: open a TCP stream to the SSH server
//! or relay, optionally through an HTTP CONNECT or SOCKS5 proxy, then write
//! the user's payload once. This module owns that sequence; the caller keeps
//! the returned stream and runs SSH or WebSocket on it.
//!
//! Everything here is blocking and std-only, matching the rest of the core:
//! the transport threads own their streams and poll them directly.

use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use super::base64;

/// How large a proxy reply header is allowed to be. CONNECT replies are tiny;
/// anything past this is not a proxy we should wait for.
const MAX_PROXY_HEADER: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyKind {
    Http,
    Socks5,
}

/// An upstream proxy, as entered in Dokumen.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    pub kind: Option<ProxyKind>,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl ProxyConfig {
    pub fn is_enabled(&self) -> bool {
        self.kind.is_some() && !self.host.trim().is_empty() && self.port != 0
    }
}

/// Where the tunnel itself connects to.
#[derive(Clone, Copy, Debug)]
pub struct Target<'a> {
    pub host: &'a str,
    pub port: u16,
}

/// Opens the tunnel stream, performs the proxy handshake, and writes `payload`
/// once. The returned stream is positioned right after the payload, ready for
/// SSH or WebSocket.
///
/// The socket keeps the connect/read/write timeouts set here. The protocol
/// layer above resets them if a longer idle read is wanted.
pub fn open(
    target: Target,
    proxy: Option<&ProxyConfig>,
    payload: &[u8],
    timeout: Duration,
) -> io::Result<TcpStream> {
    let proxy = proxy.filter(|config| config.is_enabled());
    let mut stream = match proxy {
        None => dial(target.host, target.port, timeout)?,
        Some(config) => dial(&config.host, config.port, timeout)?,
    };
    handshake(&mut stream, target, proxy, payload, timeout)?;
    Ok(stream)
}

/// Performs the proxy handshake and writes the payload on a stream that is
/// already connected to the proxy (or to the target when no proxy is set).
///
/// The Android service dials and protects the socket itself, so the custom
/// transports call this instead of [`open`].
pub fn handshake(
    stream: &mut TcpStream,
    target: Target,
    proxy: Option<&ProxyConfig>,
    payload: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.set_nodelay(true)?;

    if let Some(config) = proxy.filter(|config| config.is_enabled()) {
        match config.kind {
            Some(ProxyKind::Http) => http_connect(stream, target, config)?,
            Some(ProxyKind::Socks5) => socks5_connect(stream, target, config)?,
            None => {}
        }
    }

    if !payload.is_empty() {
        stream.write_all(payload)?;
        stream.flush()?;
    }
    Ok(())
}

fn dial(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let addresses = (host.trim(), port).to_socket_addrs()?;
    let mut last_error = None;

    for address in addresses {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                stream.set_nodelay(true)?;
                return Ok(stream);
            }
            Err(error) => last_error = Some(error),
        }
    }

    Err(last_error.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("{host}:{port} did not resolve to an address"),
        )
    }))
}

fn http_connect(stream: &mut TcpStream, target: Target, config: &ProxyConfig) -> io::Result<()> {
    let authority = authority(target.host, target.port);
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    );
    if !config.username.is_empty() || !config.password.is_empty() {
        let credentials = format!("{}:{}", config.username, config.password);
        let encoded = base64::encode(credentials.as_bytes());
        request.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes())?;
    stream.flush()?;

    let reply = read_http_header(stream)?;
    let status_line = reply.lines().next().unwrap_or_default();
    let status = status_line.split_whitespace().nth(1).unwrap_or_default();
    if status != "200" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("HTTP proxy refused CONNECT: {status_line}"),
        ));
    }
    Ok(())
}

fn read_http_header(stream: &mut TcpStream) -> io::Result<String> {
    let mut header = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte)? {
            0 => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "HTTP proxy closed before replying",
                ))
            }
            _ => header.push(byte[0]),
        }
        if header.len() > MAX_PROXY_HEADER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP proxy reply header is too large",
            ));
        }
        if header.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&header).into_owned())
}

fn socks5_connect(stream: &mut TcpStream, target: Target, config: &ProxyConfig) -> io::Result<()> {
    let wants_auth = !config.username.is_empty() || !config.password.is_empty();
    let greeting: &[u8] = if wants_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream.write_all(greeting)?;
    stream.flush()?;

    let mut method = [0u8; 2];
    stream.read_exact(&mut method)?;
    if method[0] != 0x05 {
        return Err(invalid("SOCKS5 proxy replied with an unknown version"));
    }

    match method[1] {
        0x00 => {}
        0x02 => {
            if !wants_auth {
                return Err(invalid("SOCKS5 proxy demanded credentials we do not have"));
            }
            authenticate_socks5(stream, config)?;
        }
        0xff => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 proxy offered no acceptable authentication method",
            ))
        }
        other => {
            return Err(invalid(format!(
                "SOCKS5 proxy selected unsupported auth method {other:#04x}"
            )))
        }
    }

    write_socks5_request(stream, target)?;
    read_socks5_reply(stream)
}

fn authenticate_socks5(stream: &mut TcpStream, config: &ProxyConfig) -> io::Result<()> {
    let user = config.username.as_bytes();
    let password = config.password.as_bytes();
    if user.len() > 255 || password.len() > 255 {
        return Err(invalid("SOCKS5 credentials are longer than 255 bytes"));
    }

    let mut request = Vec::with_capacity(3 + user.len() + password.len());
    request.push(0x01);
    request.push(user.len() as u8);
    request.extend_from_slice(user);
    request.push(password.len() as u8);
    request.extend_from_slice(password);
    stream.write_all(&request)?;
    stream.flush()?;

    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply)?;
    if reply[0] != 0x01 || reply[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS5 proxy rejected the credentials",
        ));
    }
    Ok(())
}

fn write_socks5_request(stream: &mut TcpStream, target: Target) -> io::Result<()> {
    let host = target
        .host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');

    let mut request = vec![0x05, 0x01, 0x00];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => {
            request.push(0x01);
            request.extend_from_slice(&address.octets());
        }
        Ok(IpAddr::V6(address)) => {
            request.push(0x04);
            request.extend_from_slice(&address.octets());
        }
        Err(_) => {
            if host.is_empty() || host.len() > 255 {
                return Err(invalid("SOCKS5 target host has an invalid length"));
            }
            request.push(0x03);
            request.push(host.len() as u8);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&target.port.to_be_bytes());
    stream.write_all(&request)?;
    stream.flush()
}

fn read_socks5_reply(stream: &mut TcpStream) -> io::Result<()> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    if head[0] != 0x05 {
        return Err(invalid("SOCKS5 proxy replied with an unknown version"));
    }
    if head[1] != 0x00 {
        return Err(socks5_failure(head[1]));
    }

    match head[3] {
        0x01 => {
            let mut address = [0u8; 4];
            stream.read_exact(&mut address)?;
        }
        0x04 => {
            let mut address = [0u8; 16];
            stream.read_exact(&mut address)?;
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length)?;
            let mut address = vec![0u8; length[0] as usize];
            stream.read_exact(&mut address)?;
        }
        other => {
            return Err(invalid(format!(
                "SOCKS5 proxy replied with unsupported address type {other:#04x}"
            )))
        }
    }

    let mut port = [0u8; 2];
    stream.read_exact(&mut port)?;
    Ok(())
}

fn socks5_failure(code: u8) -> io::Error {
    let reason = match code {
        0x01 => "general failure",
        0x02 => "connection not allowed",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown error",
    };
    io::Error::new(
        io::ErrorKind::ConnectionRefused,
        format!("SOCKS5 connect failed: {reason}"),
    )
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn authority(host: &str, port: u16) -> String {
    let host = host.trim();
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn target() -> Target<'static> {
        Target {
            host: "127.0.0.1",
            port: 22,
        }
    }

    #[test]
    fn direct_connection_writes_the_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut payload = [0u8; 8];
            stream.read_exact(&mut payload).unwrap();
            stream.write_all(&payload).unwrap();
            payload
        });

        let mut stream = open(
            Target {
                host: "127.0.0.1",
                port: address.port(),
            },
            None,
            b"GET /x\r\n",
            TIMEOUT,
        )
        .unwrap();

        let mut echo = [0u8; 8];
        stream.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, b"GET /x\r\n");
        assert_eq!(&server.join().unwrap(), b"GET /x\r\n");
    }

    #[test]
    fn http_connect_sends_authority_and_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let header = read_test_header(&mut stream);
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .unwrap();
            let mut payload = [0u8; 4];
            stream.read_exact(&mut payload).unwrap();
            stream.write_all(&payload).unwrap();
            header
        });

        let proxy = ProxyConfig {
            kind: Some(ProxyKind::Http),
            host: "127.0.0.1".to_string(),
            port: address.port(),
            username: "user".to_string(),
            password: "pass".to_string(),
        };

        let mut stream = open(
            Target {
                host: "ssh.example",
                port: 443,
            },
            Some(&proxy),
            b"SSH\n",
            TIMEOUT,
        )
        .unwrap();

        let mut echo = [0u8; 4];
        stream.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, b"SSH\n");

        let header = server.join().unwrap();
        assert!(header.starts_with("CONNECT ssh.example:443 HTTP/1.1\r\n"));
        assert!(header.contains("Host: ssh.example:443\r\n"));
        assert!(header.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
        assert!(header.ends_with("\r\n\r\n"));
    }

    #[test]
    fn http_connect_reports_a_refusal() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_test_header(&mut stream);
            stream
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .unwrap();
        });

        let proxy = ProxyConfig {
            kind: Some(ProxyKind::Http),
            host: "127.0.0.1".to_string(),
            port: address.port(),
            ..ProxyConfig::default()
        };

        let error = open(target(), Some(&proxy), b"", TIMEOUT).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("407"));
        server.join().unwrap();
    }

    #[test]
    fn socks5_without_auth_connects() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            stream.write_all(&[0x05, 0x00]).unwrap();

            let mut request = [0u8; 10];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request[..4], [0x05, 0x01, 0x00, 0x01]);
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .unwrap();

            let mut payload = [0u8; 3];
            stream.read_exact(&mut payload).unwrap();
            stream.write_all(&payload).unwrap();
        });

        let proxy = ProxyConfig {
            kind: Some(ProxyKind::Socks5),
            host: "127.0.0.1".to_string(),
            port: address.port(),
            ..ProxyConfig::default()
        };

        let mut stream = open(target(), Some(&proxy), b"abc", TIMEOUT).unwrap();
        let mut echo = [0u8; 3];
        stream.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, b"abc");
        server.join().unwrap();
    }

    #[test]
    fn socks5_with_credentials_authenticates() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            let mut greeting = [0u8; 4];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [0x05, 0x02, 0x00, 0x02]);
            stream.write_all(&[0x05, 0x02]).unwrap();

            // ver, ulen=4, "user", plen=4, "pass"
            let mut auth = [0u8; 11];
            stream.read_exact(&mut auth).unwrap();
            assert_eq!(&auth[..2], [0x01, 0x04]);
            assert_eq!(&auth[2..6], b"user");
            assert_eq!(auth[6], 0x04);
            assert_eq!(&auth[7..], b"pass");
            stream.write_all(&[0x01, 0x00]).unwrap();

            let mut request = [0u8; 10];
            stream.read_exact(&mut request).unwrap();
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .unwrap();
        });

        let proxy = ProxyConfig {
            kind: Some(ProxyKind::Socks5),
            host: "127.0.0.1".to_string(),
            port: address.port(),
            username: "user".to_string(),
            password: "pass".to_string(),
        };

        let stream = open(target(), Some(&proxy), b"", TIMEOUT).unwrap();
        drop(stream);
        server.join().unwrap();
    }

    #[test]
    fn a_disabled_proxy_is_ignored() {
        let proxy = ProxyConfig {
            kind: None,
            host: "127.0.0.1".to_string(),
            port: 1080,
            ..ProxyConfig::default()
        };
        assert!(!proxy.is_enabled());

        let empty = ProxyConfig {
            kind: Some(ProxyKind::Socks5),
            host: "  ".to_string(),
            port: 1080,
            ..ProxyConfig::default()
        };
        assert!(!empty.is_enabled());
    }

    fn read_test_header(stream: &mut TcpStream) -> String {
        let mut header = Vec::new();
        let mut byte = [0u8; 1];
        while !header.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            header.push(byte[0]);
        }
        String::from_utf8(header).unwrap()
    }
}
