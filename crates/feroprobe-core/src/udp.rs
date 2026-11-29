//! UDP scanning.
//!
//! Each port gets a datagram from a *connected* UDP socket. Connecting lets
//! the OS hand us the ICMP "port unreachable" a closed port triggers, as a
//! "connection refused" error, so no raw sockets or root are needed:
//!
//! - **open**: the service answered with data
//! - **closed**: ICMP port unreachable came back
//! - **filtered**: another ICMP unreachable error (host, network, prohibited)
//! - **open|filtered**: no answer at all, which is normal for many UDP
//!   services that ignore unexpected packets, but also for firewalled ports
//!
//! For a few well-known services a protocol-specific payload is sent, so that
//! they actually answer and can be reported as open.
//!
//! Note that hosts rate-limit ICMP errors (Linux allows about 1000 per second
//! with small bursts), so scanning many closed ports quickly can turn some of
//! them into open|filtered. Lower `--concurrency` for more accurate results.

use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::time::Instant;

use futures::stream::{self, StreamExt};
#[cfg(target_os = "linux")]
use socket2::Socket;
use tokio::net::UdpSocket;

use crate::connect::is_network_error;
use crate::model::{HostResult, PortResult, PortState, Protocol, ScanConfig, elapsed_ms, reason};
use crate::rtt::{AsyncWindow, Outcome};
use crate::target::Target;
use crate::timing::pace;

/// A payload likely to make the service on `port` reply, or empty.
pub fn payload_for(port: u16) -> &'static [u8] {
    match port {
        // mDNS: a DNS-SD service type list query (RFC 6763 9), the -sV
        // probe (transaction ID "FP", IDS rule 9100030); a responder
        // ignores the root query below.
        5353 => &MDNS_SERVICES_QUERY,
        // SIP: an OPTIONS request (RFC 3261 11), FeroProbe's User-Agent
        // (IDS rule 9100044), answered by SIP servers and phones.
        5060 => SIP_OPTIONS_REQUEST,
        // DNS: standard query for the root NS records.
        53 => &[
            0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x02, 0x00, 0x01,
        ],
        // NTP: version 4 client request.
        123 => &NTP_REQUEST,
        // SNMP v1 GetRequest for sysDescr.0 with community "public".
        161 => &[
            0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0,
            0x19, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c,
            0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
        ],
        // NetBIOS name service: NODE STATUS request for "*" (RFC 1002
        // 4.2.17), transaction ID "FP", the same request `nbstat` sends.
        137 => &NBSTAT_REQUEST,
        // SSDP (UPnP) discovery.
        1900 => b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n",
        // Ports with no service-specific probe carry FeroProbe's
        // recognizable marker instead of an empty datagram, so the scan is
        // easy for the network owner to identify. See `packet::UDP_MARKER`.
        _ => crate::packet::UDP_MARKER,
    }
}

/// SIP OPTIONS request from FeroProbe (`rport` so the reply comes back to
/// the probe's own port).
const SIP_OPTIONS_REQUEST: &[u8] = b"OPTIONS sip:feroprobe.invalid SIP/2.0\r\n\
Via: SIP/2.0/UDP feroprobe.invalid;rport;branch=z9hG4bKferoprobe\r\n\
Max-Forwards: 70\r\n\
From: <sip:feroprobe@feroprobe.invalid>;tag=feroprobe\r\n\
To: <sip:feroprobe.invalid>\r\n\
Call-ID: feroprobe@feroprobe.invalid\r\n\
CSeq: 1 OPTIONS\r\n\
User-Agent: FeroProbe\r\n\
Content-Length: 0\r\n\r\n";

/// DNS-SD query: ID "FP", one question, PTR
/// _services._dns-sd._udp.local, class IN.
const MDNS_SERVICES_QUERY: [u8; 46] =
    *b"FP\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01";

/// NetBIOS NODE STATUS request: header (ID "FP", one question), the name
/// "*" padded with NULs, first-level encoded ("CK" then "AA" x 15), type
/// NBSTAT (0x21), class IN.
const NBSTAT_REQUEST: [u8; 50] = {
    let mut p = [0u8; 50];
    p[0] = b'F';
    p[1] = b'P';
    p[5] = 1; // QDCOUNT
    p[12] = 32;
    p[13] = b'C';
    p[14] = b'K';
    let mut i = 15;
    while i < 45 {
        p[i] = b'A';
        i += 1;
    }
    // p[45] = 0: end of name.
    p[47] = 0x21;
    p[49] = 1;
    p
};

const NTP_REQUEST: [u8; 48] = {
    let mut p = [0u8; 48];
    p[0] = 0x23; // LI 0, version 4, mode 3 (client)
    p
};

/// Whether the error is the OS reporting an ICMP port unreachable.
fn is_port_unreachable(e: &io::Error) -> bool {
    // Windows reports it on connected UDP sockets as a connection reset.
    e.kind() == ErrorKind::ConnectionRefused
        || (cfg!(windows) && e.kind() == ErrorKind::ConnectionReset)
}

/// ICMP errors other than "port unreachable" that mean a filter or router
/// rejected the probe, beyond the ones [`is_network_error`] knows.
fn is_udp_filtered(e: &io::Error) -> bool {
    // Linux maps ICMP "protocol unreachable" (code 2) to ENOPROTOOPT.
    #[cfg(target_os = "linux")]
    if e.raw_os_error() == Some(libc::ENOPROTOOPT) {
        return true;
    }
    is_network_error(e)
}

/// Whether the reply was larger than our buffer. Windows reports this as an
/// error (WSAEMSGSIZE) instead of truncating; either way the port answered.
pub(crate) fn is_truncated_reply(e: &io::Error) -> bool {
    cfg!(windows) && e.raw_os_error() == Some(10040)
}

/// The source port a UDP probe to `addr` really uses with `-g` (`None`:
/// a random one). Probing this machine's own `-g` port from that port
/// would send the probe to the probing socket itself, so that one probe
/// uses a random port. On Windows, sockets sharing a UDP port do not each
/// get their own peer's answers, so `-g` does not apply to UDP there (the
/// command line warns).
pub(crate) fn effective_sport(sport: Option<u16>, addr: SocketAddr) -> Option<u16> {
    sport.filter(|&p| !cfg!(windows) && !(p == addr.port() && is_this_machine(addr.ip())))
}

/// Whether `ip` is one of this machine's own addresses: loopback, or an
/// address the system would send from to reach it (so a probe to it
/// comes straight back here).
fn is_this_machine(ip: IpAddr) -> bool {
    crate::discovery::is_localhost(ip) || crate::netif::route_source(ip).is_ok_and(|src| src == ip)
}

/// A UDP socket connected to `addr`. On Linux it also asks for all ICMP
/// errors (`IP_RECVERR`): by default Linux drops "soft" ones such as host
/// unreachable on UDP sockets, which would turn filtered ports into
/// open|filtered.
///
/// `sport` is the local port (`-g`); `None` lets the system pick one.
/// Sockets sharing a fixed port are told to allow it: each is connected to
/// a different target port, so answers still reach the right one.
pub(crate) async fn connected_socket(
    addr: SocketAddr,
    sport: Option<u16>,
) -> io::Result<UdpSocket> {
    let sock = crate::netif::udp_receiver(addr.is_ipv6())?;
    #[cfg(target_os = "linux")]
    enable_recverr(&sock, addr.is_ipv4())?;
    // nmap's raw UDP probes: no "don't fragment", random TTL.
    crate::raw::nmap_ip_header(&sock, addr.is_ipv6());
    if sport.is_some() {
        sock.set_reuse_address(true)?;
        // BSD and macOS share a UDP port only with SO_REUSEPORT.
        #[cfg(all(unix, not(target_os = "linux"), not(target_os = "android")))]
        sock.set_reuse_port(true)?;
    }
    // A fixed port is bound on the address the probe leaves from, like a
    // raw probe's source, so a service holding the port on another local
    // address (a DNS stub on 127.0.0.53:53, say) does not get in the way.
    let bind = match sport {
        Some(p) => match crate::netif::route_source(addr.ip()) {
            // A link-local source needs the target's interface (scope).
            Ok(IpAddr::V6(src)) if crate::target::is_link_local(src) => {
                let scope = match addr {
                    SocketAddr::V6(v6) => v6.scope_id(),
                    SocketAddr::V4(_) => 0,
                };
                SocketAddr::V6(SocketAddrV6::new(src, p, 0, scope))
            }
            Ok(ip) => SocketAddr::new(ip, p),
            Err(_) => crate::netif::any_addr(addr.ip(), p),
        },
        // Not bound to the -e interface under --spoof-mac (see
        // netif::udp_receiver): its address still picks the source.
        None if addr.is_ipv4()
            && crate::spoofmac::get().is_some()
            && crate::netif::interface().is_some() =>
        {
            crate::netif::route_source(addr.ip()).map_or_else(
                |_| crate::netif::any_addr(addr.ip(), 0),
                |ip| SocketAddr::new(ip, 0),
            )
        }
        None => crate::netif::any_addr(addr.ip(), 0),
    };
    sock.bind(&bind.into()).map_err(|e| match sport {
        // Kind Other, so the probe reports a local failure rather than
        // classifying it as a network answer (EACCES reads as filtered).
        Some(p) if e.kind() == io::ErrorKind::AddrInUse => {
            io::Error::other(format!("source port {p} (-g) is in use by another program"))
        }
        Some(p) if e.kind() == io::ErrorKind::PermissionDenied => io::Error::other(format!(
            "source port {p} (-g): ports below 1024 need root on this system"
        )),
        Some(p) => io::Error::other(format!("binding source port {p} (-g): {e}")),
        None => e,
    })?;
    let sock = UdpSocket::from_std(sock.into())?;
    sock.connect(addr).await?;
    Ok(sock)
}

#[cfg(target_os = "linux")]
fn enable_recverr(sock: &Socket, ipv4: bool) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let (level, name) = if ipv4 {
        (libc::IPPROTO_IP, libc::IP_RECVERR)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVERR)
    };
    let on: libc::c_int = 1;
    // SAFETY: valid socket fd, and a pointer/length pair for a c_int.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            name,
            (&raw const on).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Send a UDP probe to `addr` from `sock`'s address and port on a raw
/// socket, with the checksum spoiled for `--badsum`.
#[cfg(target_os = "linux")]
fn send_raw(sock: &UdpSocket, addr: SocketAddr, payload: &[u8], badsum: bool) -> io::Result<()> {
    use socket2::{Domain, Protocol as SockProto};
    let local = sock.local_addr()?;
    let mut seg =
        crate::packet::udp_packet(local.ip(), addr.ip(), local.port(), addr.port(), payload);
    if badsum {
        crate::packet_opts::spoil_checksum(crate::packet::IPPROTO_UDP, &mut seg);
    }
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let raw = crate::raw::raw_socket_in(domain, SockProto::UDP)?;
    let _ = raw.set_recv_buffer_size(1);
    crate::raw::nmap_ip_header(&raw, addr.is_ipv6());
    crate::raw::send_with_backoff(&raw, &seg, crate::target::socket_addr(addr.ip(), 0))
}

#[cfg(not(target_os = "linux"))]
fn send_raw(_: &UdpSocket, _: SocketAddr, _: &[u8], _: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "--badsum and --spoof-mac UDP probes are only supported on Linux",
    ))
}

/// Probe a single UDP port. Each try waits for the host's current adaptive
/// timeout (see [`crate::rtt`]), and every answer's round-trip time feeds
/// that estimate.
pub async fn probe_udp(addr: SocketAddr, cfg: &ScanConfig) -> io::Result<PortResult> {
    probe_udp_in(addr, cfg, None).await
}

/// [`probe_udp`] as one probe of a scan: each try takes a place in the
/// scan's congestion windows (host `h`) first.
pub(crate) async fn probe_udp_in(
    addr: SocketAddr,
    cfg: &ScanConfig,
    window: Option<(&AsyncWindow, usize)>,
) -> io::Result<PortResult> {
    let result = probe_udp_tries(addr, cfg, window).await;
    if let Some((w, h)) = window {
        w.settled(h);
    }
    result
}

async fn probe_udp_tries(
    addr: SocketAddr,
    cfg: &ScanConfig,
    window: Option<(&AsyncWindow, usize)>,
) -> io::Result<PortResult> {
    let result = |state, reason, rtt_ms| PortResult {
        port: addr.port(),
        protocol: Protocol::Udp,
        state,
        reason,
        rtt_ms,
        service: None,
        scripts: Vec::new(),
    };
    let classify = |e: io::Error, rtt| {
        if is_port_unreachable(&e) {
            Ok(result(PortState::Closed, reason::PORT_UNREACH, rtt))
        } else if is_udp_filtered(&e) {
            Ok(result(PortState::Filtered, reason::UNREACHABLE, rtt))
        } else {
            Err(io::Error::new(
                e.kind(),
                format!("udp probe to {addr}: {e}"),
            ))
        }
    };
    // Creating, binding and connecting the socket can already fail for
    // network reasons (no route, IPv6 disabled); classify those too.
    let sport = effective_sport(cfg.source_port, addr);
    let sock = match connected_socket(addr, sport).await {
        Ok(s) => s,
        Err(e) => return classify(e, None),
    };

    // --data and friends replace the usual payload, as in nmap.
    let opts = crate::packet_opts::get();
    let payload = opts.udp_payload(addr.port());
    let mut buf = [0u8; 2048];
    for tryno in 0..=cfg.retries {
        // cfg.retries is a cap: resend only as often as the host's losses
        // call for (see rtt::Congestion::allowed_tryno).
        let allowed = window.map_or(cfg.first_retries(), |(w, h)| w.allowed_tryno(h));
        if tryno > allowed {
            break;
        }
        let slot = match window {
            Some((w, h)) => match w.acquire(h, tryno).await {
                Some(slot) => Some(slot),
                // The host needs no more probes (proven up in discovery).
                None => break,
            },
            None => None,
        };
        pace(cfg.scan_delay).await;
        let start = Instant::now();
        if opts.badsum || (addr.is_ipv4() && crate::spoofmac::get().is_some()) {
            // The system's UDP socket always writes a correct checksum and
            // its own Ethernet header, so a --badsum or --spoof-mac probe
            // goes out on a raw socket from the same port; answers and ICMP
            // errors still reach the connected socket.
            if let Err(e) = send_raw(&sock, addr, payload, opts.badsum) {
                return classify(e, None);
            }
        } else {
            if let Err(e) = sock.send(payload).await {
                return classify(e, None);
            }
            crate::packet_trace::log("SENT", || {
                format!(
                    "UDP localhost > {addr} len={}{}",
                    payload.len(),
                    crate::packet_trace::kernel_header_note(
                        opts.ttl,
                        &opts.ip_options,
                        addr.ip(),
                        false
                    )
                )
            });
        }
        let outcome = tokio::time::timeout(cfg.probe_timeout(addr.ip()), sock.recv(&mut buf)).await;
        // Data or an ICMP error both answer the probe and time the round
        // trip. As in nmap's UDP scan, where silence means open|filtered,
        // an ICMP error counts like any other answer for the windows.
        let answered = outcome.is_ok();
        // Every try uses the same socket and payload, so an answer after a
        // resend may belong to the earlier copy: only first tries are timed
        // (Karn's rule).
        if answered && tryno == 0 {
            cfg.observe_rtt(addr.ip(), start.elapsed());
        }
        if let Some(slot) = slot {
            let how = if answered {
                Outcome::Answered
            } else {
                Outcome::TimedOut
            };
            slot.finish(start, tryno, how);
        }
        match outcome {
            Ok(Ok(n)) => {
                crate::packet_trace::log("RCVD", || format!("UDP {addr} > localhost len={n}"));
                return Ok(result(
                    PortState::Open,
                    reason::UDP_RESPONSE,
                    Some(elapsed_ms(start)),
                ));
            }
            Ok(Err(e)) if is_truncated_reply(&e) => {
                return Ok(result(
                    PortState::Open,
                    reason::UDP_RESPONSE,
                    Some(elapsed_ms(start)),
                ));
            }
            Ok(Err(e)) => {
                // The kernel reports an ICMP error for the datagram this way.
                crate::packet_trace::log("RCVD", || {
                    let text = e.to_string();
                    let text = text.split(" (os error").next().unwrap_or(&text);
                    format!("UDP {addr} => {text}")
                });
                return classify(e, Some(elapsed_ms(start)));
            }
            Err(_) => continue,
        }
    }
    Ok(result(PortState::OpenFiltered, reason::NO_RESPONSE, None))
}

/// Scan every UDP port on every target.
pub async fn udp_scan(
    targets: &[Target],
    ports: &[u16],
    cfg: &ScanConfig,
) -> io::Result<Vec<HostResult>> {
    let mut hosts: Vec<HostResult> = targets
        .iter()
        .map(|t| HostResult::new(t.addr, t.hostname.clone()))
        .collect();
    let jobs = ports
        .iter()
        .flat_map(|&port| (0..targets.len()).map(move |h| (h, port)));
    let window = AsyncWindow::new(cfg, vec![ports.len(); targets.len()])
        .for_udp(cfg)
        .with_addrs(targets.iter().map(|t| t.addr).collect());
    let window = &window;
    let mut results = stream::iter(jobs)
        .map(|(h, port)| {
            let addr = crate::target::socket_addr(targets[h].addr, port);
            async move { (h, probe_udp_in(addr, cfg, Some((window, h))).await) }
        })
        .buffer_unordered(cfg.concurrency.max(1));
    while let Some((h, r)) = results.next().await {
        hosts[h].ports.push(r?);
        crate::progress::tick(1);
    }
    for host in &mut hosts {
        host.sort_ports();
    }
    Ok(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn open_closed_and_silent() {
        // An echo server: answers, so the port is open.
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let open = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n.max(1)], from).await;
            }
        });
        // Bound but never reads: silent, so open|filtered.
        let silent_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent = silent_sock.local_addr().unwrap().port();
        // Nothing bound: the kernel answers with ICMP port unreachable.
        let closed = {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.local_addr().unwrap().port()
        };

        let cfg = ScanConfig {
            rtt: crate::rtt::RttTimeouts::fixed(Duration::from_millis(300)),
            retries: 0,
            ..Default::default()
        };
        let target = Target::new("127.0.0.1".parse().unwrap());
        let hosts = udp_scan(&[target], &[open, silent, closed], &cfg)
            .await
            .unwrap();
        let state_of = |p| hosts[0].ports.iter().find(|r| r.port == p).unwrap().state;
        assert_eq!(state_of(open), PortState::Open);
        assert_eq!(state_of(silent), PortState::OpenFiltered);
        assert_eq!(state_of(closed), PortState::Closed);
        assert!(hosts[0].ports.iter().all(|p| p.protocol == Protocol::Udp));
        drop(silent_sock);
    }

    #[test]
    fn payloads() {
        assert_eq!(payload_for(123).len(), 48);
        assert!(payload_for(53).len() > 12);
        // NetBIOS NODE STATUS for "*", ID "FP": what rule 9100013 matches.
        let mut nbstat = b"FP\0\0\0\x01\0\0\0\0\0\0\x20CK".to_vec();
        nbstat.extend([b'A'; 30]);
        nbstat.extend([0, 0, 0x21, 0, 1]);
        assert_eq!(payload_for(137), &nbstat[..]);
        // Ports with no service-specific probe carry the FeroProbe marker.
        assert_eq!(payload_for(9999), crate::packet::UDP_MARKER);
    }

    /// -g: every UDP probe leaves from the one source port, and each
    /// socket still gets its own port's answer. Not on Windows, where -g
    /// does not apply to UDP.
    #[cfg(not(windows))]
    #[tokio::test]
    async fn fixed_source_port_is_shared() {
        // Echo servers that report the sender's port back.
        let mut ports = Vec::new();
        for _ in 0..3 {
            let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            ports.push(echo.local_addr().unwrap().port());
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((_, from)) = echo.recv_from(&mut buf).await {
                    let _ = echo.send_to(&from.port().to_be_bytes(), from).await;
                }
            });
        }
        // A free port to send from.
        let sport = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut socks = Vec::new();
        for &p in &ports {
            let addr = SocketAddr::from(([127, 0, 0, 1], p));
            socks.push(connected_socket(addr, Some(sport)).await.unwrap());
        }
        for s in &socks {
            assert_eq!(s.local_addr().unwrap().port(), sport);
            s.send(b"x").await.unwrap();
        }
        for (s, &p) in socks.iter().zip(&ports) {
            let mut buf = [0u8; 16];
            let n = tokio::time::timeout(Duration::from_secs(2), s.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], &sport.to_be_bytes(), "answer from {p}");
            assert_eq!(s.peer_addr().unwrap().port(), p);
        }
    }
}
