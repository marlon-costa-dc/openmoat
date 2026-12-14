//! What the 2026-07-28 transport lets a server answer with, read as it
//! arrives (ADR-137): event streams in any cut, progress before the answer,
//! `Mcp-Name`'s encoded form, a refused token renewed once, and the older
//! HTTP+SSE transport behind the same gateway. The server tests bind a
//! loopback port and skip where that is refused.

use std::net::TcpStream;
use std::sync::mpsc;

use super::super::http::Chunks;
use super::super::transport::header_value;
use super::*;

#[test]
fn an_event_stream_reads_the_same_in_any_cut() {
    let stream = b"event: message\r\ndata: {\"a\":1}\r\n\r\n: ping\n\ndata: x\rdata: y\r\r";
    let whole = sse::Decoder::default().feed(stream).unwrap();
    let mut decoder = sse::Decoder::default();
    let mut bytewise = Vec::new();
    for b in stream {
        bytewise.extend(decoder.feed(std::slice::from_ref(b)).unwrap());
    }
    assert_eq!(whole, bytewise);
    assert_eq!(whole.len(), 2);
    assert_eq!(whole[0].kind, "message");
    assert_eq!(whole[1].data, "x\ny");
}

#[test]
fn chunks_decode_the_same_in_any_cut() {
    let body = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n";
    let mut out = Vec::new();
    let mut chunks = Chunks::default();
    for b in body {
        chunks.feed(std::slice::from_ref(b), &mut out).unwrap();
    }
    assert_eq!(out, b"Wikipedia");
    assert!(Chunks::default().feed(b"zz\r\n", &mut Vec::new()).is_err());
}

/// MCP 2026-07-28 "Value Encoding": a name that is not plain visible ASCII,
/// or looks like the encoded form, goes Base64.
#[test]
fn mcp_name_carries_names_outside_plain_ascii_encoded() {
    assert_eq!(header_value("get_weather"), "get_weather");
    assert_eq!(
        header_value("Hello, 世界"),
        "=?base64?SGVsbG8sIOS4lueVjA==?="
    );
    assert_eq!(header_value(" padded "), "=?base64?IHBhZGRlZCA=?=");
    assert_eq!(header_value("line1\nline2"), "=?base64?bGluZTEKbGluZTI=?=");
    assert_eq!(
        header_value("=?base64?literal?="),
        "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?="
    );
}

/// The older transport's endpoint is taken only on the pinned origin: it
/// gets the token.
#[test]
fn the_older_transports_endpoint_must_be_on_the_pinned_origin() {
    let server = endpoint("https://mcp.example.com/v1/sse").unwrap();
    let at = |r: &str| legacy::resolve(&server, r).map(|e| e.path);
    assert_eq!(at("/messages?s=1").unwrap(), "/messages?s=1");
    assert_eq!(at("messages?s=1").unwrap(), "/v1/messages?s=1");
    assert_eq!(at("https://mcp.example.com/m?s=2").unwrap(), "/m?s=2");
    for bad in [
        "https://evil.example/messages",
        "//evil.example/messages",
        "http://mcp.example.com/messages",
        "https://mcp.example.com:8443/messages",
        "file:/etc/passwd",
        "/a b",
        "",
    ] {
        assert!(at(bad).is_err(), "{bad}");
    }
}

/// The head of one request on `stream`, and its body read.
fn request(stream: &TcpStream) -> String {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut head = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
            break;
        }
        head.push_str(&line);
    }
    let length = head
        .lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    head
}

fn policy(port: u16) -> String {
    format!("version: 1\nallow:\n  - {{ id: local-mcp, net: [\"127.0.0.1:{port}\"] }}\n")
}

/// A server's progress reaches the agent before its answer, each event as
/// it arrives.
#[test]
fn progress_comes_before_the_answer() {
    let Some(listener) = bind() else { return };
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        request(&s);
        let events = "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n\
                      data: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{}}\n\n";
        write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n{events}"
        )
        .unwrap();
        // The stream stays open: the reader stops at the answer.
        std::thread::sleep(std::time::Duration::from_secs(3));
    });
    let t = transport(&format!("http://127.0.0.1:{port}/mcp"), &policy(port), None);
    let got = t
        .send(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"x"}}"#)
        .unwrap();
    assert_eq!(got.len(), 2);
    assert!(got[0].contains("notifications/progress") && got[1].contains("\"id\":3"));
}

/// A refused token is renewed once and the request sent again with the new
/// one.
#[test]
fn a_refused_token_is_renewed_once() {
    let Some(listener) = bind() else { return };
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let mut heads = Vec::new();
        for status in [401, 200] {
            let (mut s, _) = listener.accept().unwrap();
            heads.push(request(&s));
            let body = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
            write!(
                s,
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
        heads
    });
    let t = Arc::new(
        plain(
            &format!("http://127.0.0.1:{port}/mcp"),
            &policy(port),
            Some("old-1"),
        )
        .renewing_with(Box::new(|| Ok(zeroize::Zeroizing::new("new-2".to_owned())))),
    );
    let got = t
        .send(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .unwrap();
    assert_eq!(got.len(), 1);
    let heads = server.join().unwrap();
    assert!(
        heads[0].contains("Bearer old-1") && heads[1].contains("Bearer new-2"),
        "{heads:?}"
    );
}

/// A server of the older HTTP+SSE transport: the `POST` is refused, the
/// stream names the endpoint, the message is posted there, and the answer
/// comes on the stream to the gateway's listener.
#[test]
fn a_server_of_the_older_transport_is_reached_through_its_stream() {
    let Some(listener) = bind() else { return };
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut first, _) = listener.accept().unwrap();
        request(&first);
        write!(
            first,
            "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n"
        )
        .unwrap();
        drop(first);
        let (mut stream, _) = listener.accept().unwrap();
        let head = request(&stream);
        assert!(
            head.starts_with("GET /sse ") && head.contains("Bearer tok-9"),
            "{head}"
        );
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: endpoint\ndata: /messages?s=1\n\n"
        )
        .unwrap();
        let (mut messages, _) = listener.accept().unwrap();
        let head = request(&messages);
        assert!(
            head.starts_with("POST /messages?s=1 ") && head.contains("Bearer tok-9"),
            "{head}"
        );
        write!(
            messages,
            "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n"
        )
        .unwrap();
        write!(
            stream,
            "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{}}}}\n\n"
        )
        .unwrap();
        std::thread::sleep(std::time::Duration::from_secs(3));
    });
    let (tx, rx) = mpsc::channel();
    let t = Arc::new(
        plain(
            &format!("http://127.0.0.1:{port}/sse"),
            &policy(port),
            Some("tok-9"),
        )
        .listening(Box::new(move |m| {
            let _ = tx.send(m);
        })),
    );
    let direct = t
        .send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .unwrap();
    assert!(direct.is_empty(), "the answer comes on the stream");
    let answer = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
    assert!(answer.contains("\"id\":1"), "{answer}");
}
