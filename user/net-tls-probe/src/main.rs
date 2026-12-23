//! Guest-side TLS client probe: rustls + cyxia-net-transport::webpki.
//!
//! Two modes, chosen by a short probe of the test-CA port (no arguments are
//! passed by `posix exec`):
//!   * test-CA mode: gateway 10.0.2.2:18443 + the embedded test root;
//!   * public mode: `/proc/cyxia/network-dns` → guest UDP A query for
//!     example.com → connect IPv4:443 → pinned 113-root WebPkiServerVerifier.
//! It is a probe, not a general HTTPS client.
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cyxia_net_transport::dns::{
    self, Address, DatagramTransport, DnsError, QueryType, Received, RetryPolicy,
};
use cyxia_net_transport::webpki::{self, TrustedTime};
use rustls::pki_types::CertificateDer;
use rustls::{ClientConnection, RootCertStore, StreamOwned};

static TEST_ROOT_DER: &[u8] = include_bytes!("../fixtures/test-root.der");
const HOSTNAME: &str = "www.example.test";
const PUBLIC_HOST: &str = "example.com";
const SERVER_IP: [u8; 4] = [10, 0, 2, 2];
const SERVER_PORT: u16 = 18443;

type Fallible<T> = Result<T, (&'static str, String)>;

fn main() {
    match run() {
        Ok(prefix) => println!("{prefix} done result=OK"),
        Err((prefix, stage, message)) => {
            let message = message.replace('\n', " ");
            println!("{prefix} done result=FAIL stage={stage} error={message}");
            std::process::exit(2);
        }
    }
}

fn run() -> Result<&'static str, (&'static str, &'static str, String)> {
    let pinned = webpki::pinned_root_store()
        .map_err(|e| ("NETTLS_PROBE", "pinned-roots", format!("{e:?}")))?;
    println!(
        "NETTLS_PROBE pinned-roots count={} sha256={}",
        pinned.len(),
        webpki::ROOTS_SHA256
    );

    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ("NETTLS_PROBE", "time", "clock before unix epoch".to_string()))?
        .as_secs();
    let time = TrustedTime::wall_clock(seconds);
    println!("NETTLS_PROBE time-source={:?} unix={seconds}", time.source());

    let test_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(SERVER_IP), SERVER_PORT));
    if let Ok(stream) = TcpStream::connect_timeout(&test_addr, Duration::from_millis(400)) {
        run_test_ca(stream, time)
            .map_err(|(stage, message)| ("NETTLS_PROBE", stage, message))?;
        return Ok("NETTLS_PROBE");
    }
    run_public(pinned, time)
        .map_err(|(stage, message)| ("NETHTTPS_PROBE", stage, message))?;
    Ok("NETHTTPS_PROBE")
}

fn run_test_ca(stream: TcpStream, time: TrustedTime) -> Fallible<()> {
    // The test-only CA root; the pinned Mozilla bundle was checked above.
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(TEST_ROOT_DER))
        .map_err(|e| ("test-root", format!("{e:?}")))?;
    let mut config =
        webpki::client_config(roots, time).map_err(|e| ("client-config", format!("{e:?}")))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    println!("NETTLS_PROBE tcp-connected");
    let _ = stream.set_nodelay(true);
    let name = webpki::server_name(HOSTNAME).map_err(|e| ("server-name", format!("{e:?}")))?;
    let connection =
        ClientConnection::new(Arc::new(config), name).map_err(|e| ("client", format!("{e:?}")))?;
    let mut tls: StreamOwned<ClientConnection, TcpStream> = StreamOwned::new(connection, stream);
    let request = format!("GET / HTTP/1.1\r\nHost: {HOSTNAME}\r\nConnection: close\r\n\r\n");
    tls.write_all(request.as_bytes())
        .map_err(|e| ("tls-write", format!("{e:?}")))?;
    tls.flush().map_err(|e| ("tls-flush", format!("{e:?}")))?;
    println!(
        "NETTLS_PROBE tls-handshake-ok protocol={:?} alpn={:?}",
        tls.conn.protocol_version(),
        tls.conn.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned())
    );

    let mut response = Vec::new();
    tls.read_to_end(&mut response)
        .map_err(|e| ("tls-read", format!("{e:?}")))?;
    println!("NETTLS_PROBE tls-received bytes={}", response.len());
    let first = response
        .split(|b| *b == b'\n')
        .next()
        .map(|line| String::from_utf8_lossy(line).trim_end().to_string())
        .unwrap_or_default();
    println!("NETTLS_PROBE http-line={first}");
    if !first.starts_with("HTTP/1.1 200") {
        return Err(("http-status", first));
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

struct StdUdpTransport {
    socket: UdpSocket,
}

impl DatagramTransport for StdUdpTransport {
    fn send_to(&mut self, server: [u8; 4], datagram: &[u8]) -> Result<(), DnsError> {
        let destination = SocketAddrV4::new(Ipv4Addr::from(server), dns::DNS_PORT);
        self.socket
            .send_to(datagram, destination)
            .map(|_| ())
            .map_err(|_| DnsError::Transport)
    }

    fn recv_from(&mut self, timeout_ms: u32, out: &mut [u8]) -> Result<Option<Received>, DnsError> {
        let started = Instant::now();
        let timeout = Duration::from_millis(u64::from(timeout_ms));
        loop {
            match self.socket.recv_from(out) {
                Ok((len, SocketAddr::V4(source))) => {
                    return Ok(Some(Received { source: source.ip().octets(), len }));
                }
                Ok((_, SocketAddr::V6(_))) => continue,
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    if started.elapsed() >= timeout {
                        return Ok(None);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return Err(DnsError::Transport),
            }
        }
    }
}

fn read_dns_server() -> Fallible<[u8; 4]> {
    let raw = std::fs::read_to_string("/proc/cyxia/network-dns")
        .map_err(|e| ("dns-file", format!("{e:?}")))?;
    let line = raw.trim();
    if !line.starts_with("CYXIA_NETDNS v1 ") {
        return Err(("dns-state", line.to_string()));
    }
    for token in line.split_whitespace() {
        if let Some(value) = token.strip_prefix("server=") {
            if let Ok(ip) = value.parse::<Ipv4Addr>() {
                println!("NETHTTPS_PROBE dns-source path=/proc/cyxia/network-dns server={value}");
                return Ok(ip.octets());
            }
        }
    }
    Err(("dns-server", line.to_string()))
}

fn run_public(pinned: RootCertStore, time: TrustedTime) -> Fallible<()> {
    let server = read_dns_server()?;
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|e| ("dns-socket", format!("{e:?}")))?;
    socket
        .set_nonblocking(true)
        .map_err(|e| ("dns-socket", format!("{e:?}")))?;
    let mut transport = StdUdpTransport { socket };

    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ("dns-id", "clock before unix epoch".to_string()))?
        .subsec_nanos() as u16;
    let mut id_seed = seed ^ (std::process::id() as u16).rotate_left(7);
    let mut next_id = move || {
        id_seed = id_seed.wrapping_add(0x9e37);
        id_seed
    };
    let answer = dns::resolve(
        &mut transport,
        server,
        PUBLIC_HOST,
        QueryType::A,
        &mut next_id,
        RetryPolicy { attempts: 2, timeout_ms: 1500 },
    )
    .map_err(|e| ("dns-query", format!("{e:?}")))?;

    let addresses: Vec<[u8; 4]> = answer
        .addresses()
        .iter()
        .filter_map(|address| match address {
            Address::V4(octets) => Some(*octets),
            Address::V6(_) => None,
        })
        .collect();
    let ip = *addresses
        .first()
        .ok_or_else(|| ("dns-answer", format!("{:?}", answer)))?;
    println!(
        "NETHTTPS_PROBE dns-answer name={PUBLIC_HOST} qtype=A count={} cname-hops={} a={}",
        addresses.len(),
        answer.cname_hops,
        Ipv4Addr::from(ip)
    );

    let address = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), 443));
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(20))
        .map_err(|e| ("connect", format!("{e:?}")))?;
    println!("NETHTTPS_PROBE tcp-connected ip={} port=443", Ipv4Addr::from(ip));
    let _ = stream.set_nodelay(true);

    let mut config = webpki::client_config(pinned, time)
        .map_err(|e| ("client-config", format!("{e:?}")))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = webpki::server_name(PUBLIC_HOST)
        .map_err(|e| ("server-name", format!("{e:?}")))?;
    let connection =
        ClientConnection::new(Arc::new(config), name).map_err(|e| ("client", format!("{e:?}")))?;
    let mut tls: StreamOwned<ClientConnection, TcpStream> = StreamOwned::new(connection, stream);
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {PUBLIC_HOST}\r\nUser-Agent: cyxia-net-tls-probe\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes())
        .map_err(|e| ("tls-write", format!("{e:?}")))?;
    tls.flush().map_err(|e| ("tls-flush", format!("{e:?}")))?;
    println!(
        "NETHTTPS_PROBE tls-handshake-ok protocol={:?} alpn={:?}",
        tls.conn.protocol_version(),
        tls.conn.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned())
    );

    let (chain_len, leaf_sha256) = match tls.conn.peer_certificates() {
        Some(certs) if !certs.is_empty() => (certs.len(), sha256_hex(certs[0].as_ref())),
        _ => return Err(("certificate", "no peer certificate after handshake".to_string())),
    };
    println!("NETHTTPS_PROBE cert-chain length={chain_len} leaf-sha256={leaf_sha256}");
    println!("NETHTTPS_PROBE cert-verified hostname={PUBLIC_HOST} verifier=WebPkiServerVerifier");

    let mut response = Vec::new();
    tls.read_to_end(&mut response)
        .map_err(|e| ("tls-read", format!("{e:?}")))?;
    println!("NETHTTPS_PROBE tls-received bytes={}", response.len());
    let first = response
        .split(|b| *b == b'\n')
        .next()
        .map(|line| String::from_utf8_lossy(line).trim_end().to_string())
        .unwrap_or_default();
    println!("NETHTTPS_PROBE http-line={first}");
    if !first.starts_with("HTTP/1.1 200") {
        return Err(("http-status", first));
    }
    Ok(())
}
