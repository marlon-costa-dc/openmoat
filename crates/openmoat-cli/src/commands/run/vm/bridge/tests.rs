use std::io::{BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use super::*;

/// A stand-in for the run's listener: answers each connection with what it
/// read, upper-cased, once the peer stops sending.
fn run_listener() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut conn = conn;
                let mut got = Vec::new();
                let _ = conn.read_to_end(&mut got);
                let _ = conn.write_all(&got.to_ascii_uppercase());
            });
        }
    });
    port
}

/// The guest's side of a vsock connection to `port`: a socket pair whose
/// other end the host's handler takes, as the VM monitor would hand it.
fn vsock_to(listener_port: u16) -> impl Fn(u32) -> std::io::Result<UnixStream> + Send + 'static {
    move |port| {
        let (guest, host) = UnixStream::pair()?;
        std::thread::spawn(move || host_connection(port, host, listener_port));
        Ok(guest)
    }
}

/// Through the guest's loopback port, over "vsock", to the run's listener.
fn through_guest(
    send: &[u8],
    connect: impl Fn(u32) -> std::io::Result<UnixStream> + Send + 'static,
) -> (Vec<u8>, Option<Kind>) {
    let local = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = local.local_addr().unwrap();
    let forwarder = std::thread::spawn(move || {
        let (conn, _) = local.accept().unwrap();
        forward_by_kind(conn, &connect).ok()
    });
    let mut client = TcpStream::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    client.write_all(send).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut back = Vec::new();
    let _ = client.read_to_end(&mut back);
    (back, forwarder.join().unwrap())
}

#[test]
fn the_first_bytes_tell_a_guard_request_from_proxy_traffic() {
    let mut guard = Vec::from(GUARD_MAGIC);
    guard.extend_from_slice(b"rest");
    let (kind, first) = classify(&mut &guard[..]).unwrap();
    assert_eq!((kind, first.as_slice()), (Kind::Guard, GUARD_MAGIC));
    let (kind, first) = classify(&mut &b"CONNECT example.org:443"[..]).unwrap();
    assert_eq!((kind, first.as_slice()), (Kind::Proxy, &b"C"[..]));
    // A prefix of the header that ends is not a guard request.
    let (kind, first) = classify(&mut &GUARD_MAGIC[..4]).unwrap();
    assert_eq!((kind, first.len()), (Kind::Proxy, 4));
}

#[test]
fn proxy_traffic_and_guard_requests_reach_the_run_on_their_own_ports() {
    let port = run_listener();
    let (back, kind) = through_guest(b"GET http://example.org/ HTTP/1.1\r\n\r\n", vsock_to(port));
    assert_eq!(kind, Some(Kind::Proxy));
    assert_eq!(back, b"GET HTTP://EXAMPLE.ORG/ HTTP/1.1\r\n\r\n");
    let mut request = Vec::from(GUARD_MAGIC);
    request.extend_from_slice(b"payload");
    let (back, kind) = through_guest(&request, vsock_to(port));
    assert_eq!(kind, Some(Kind::Guard));
    assert_eq!(back, request.to_ascii_uppercase());
}

/// Attack: the guard's vsock port carries relay requests only, and the
/// proxy's port none: a guest that sends the other kind is closed before
/// anything reaches the run.
#[test]
fn each_port_closes_a_connection_of_the_other_kind() {
    let port = run_listener();
    for (vsock, send) in [
        (
            GUARD_PORT,
            b"CONNECT example.org:443 HTTP/1.1\r\n\r\n".to_vec(),
        ),
        (PROXY_PORT, [GUARD_MAGIC, b"x"].concat()),
        (CONTROL_PORT, b"GET / HTTP/1.1\r\n\r\n".to_vec()),
    ] {
        let (mut guest, host) = UnixStream::pair().unwrap();
        // Before the handler runs: macOS refuses `SO_RCVTIMEO` (EINVAL) on a
        // socket whose peer has already closed it, which the handler does
        // at once with the wrong kind of request.
        guest
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let handler = std::thread::spawn(move || host_connection(vsock, host, port));
        let _ = guest.write_all(&send);
        let mut back = Vec::new();
        let _ = guest.read_to_end(&mut back);
        handler.join().unwrap();
        assert!(back.is_empty(), "port {vsock}: {back:?}");
    }
}

/// Attack: a guest whose relay cannot be reached denies. The guest's guard
/// is the ordinary relay client; with no vsock to the host its connection
/// is closed unanswered, and the client's call fails, which `openmoat
/// guard` turns into a deny (invariant 4).
#[test]
fn a_guest_without_the_relay_gets_no_answer_and_its_guard_fails() {
    let local = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = local.local_addr().unwrap();
    std::thread::spawn(move || {
        for conn in local.incoming().flatten() {
            let unreachable = |_: u32| -> std::io::Result<UnixStream> {
                Err(std::io::ErrorKind::NotFound.into())
            };
            assert!(forward_by_kind(conn, &unreachable).is_err());
        }
    });
    let var = |name: &str| match name {
        crate::guard_relay::SOCKET_ENV => Some(addr.to_string()),
        crate::guard_relay::TOKEN_ENV => Some("0".repeat(64)),
        _ => None,
    };
    let endpoint = crate::guard_relay::configured(&var).unwrap().unwrap();
    let host = openmoat_hosts::Host::EVERY[0];
    let answer = endpoint.decide(host, "{}", (false, None), Duration::from_secs(5));
    assert!(
        answer.is_err(),
        "a guard with no relay must not get an answer"
    );
}

#[test]
fn the_init_reports_round_trip_and_anything_else_is_refused() {
    let check = LaunchCheck {
        proc_seccomp_filter: Some(true),
        ..LaunchCheck::default()
    };
    let mut wire = Vec::new();
    Control::Launch(Box::new(check.clone()))
        .write_to(&mut wire)
        .unwrap();
    Control::Exit(3).write_to(&mut wire).unwrap();
    let mut input = BufReader::new(&wire[..]);
    assert_eq!(
        Control::read_from(&mut input).unwrap(),
        Some(Control::Launch(Box::new(check)))
    );
    assert_eq!(
        Control::read_from(&mut input).unwrap(),
        Some(Control::Exit(3))
    );
    assert_eq!(Control::read_from(&mut input).unwrap(), None);
    for bad in [&b"shell /bin/sh\n"[..], b"exit three\n", b"exit 3"] {
        assert!(
            Control::read_from(&mut BufReader::new(bad)).is_err(),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
}
