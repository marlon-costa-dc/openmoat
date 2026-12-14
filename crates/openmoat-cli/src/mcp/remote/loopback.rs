//! The redirect a sign-in's browser comes back to (ADR-137): a listener on
//! `127.0.0.1` at a port the system picks (RFC 8252 §7.3), for one
//! authorization response, then closed.
//!
//! Only a `GET` of exactly `/callback` whose `state` is the one this sign-in
//! sent counts; anything else is answered with an error and the listener
//! goes on waiting, until the one response or the time runs out. Nothing
//! but the address `127.0.0.1` is bound, so no other machine can reach it.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};

/// The path the redirect comes back to.
const PATH: &str = "/callback";
/// The most a request's head may hold.
const MAX_REQUEST: usize = 16 * 1024;

/// A listener waiting for one authorization response.
pub struct Listener {
    socket: TcpListener,
    /// The redirect URI, exactly as the authorization and token requests send
    /// it.
    pub redirect_uri: String,
}

/// The query parameters of the one response, form-decoded.
pub type Params = Vec<(String, String)>;

impl Listener {
    /// Bind `127.0.0.1` at a port the system picks.
    pub fn bind() -> Result<Self> {
        let socket = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .context("listening on 127.0.0.1 for the sign-in's redirect")?;
        let port = socket.local_addr()?.port();
        Ok(Self {
            socket,
            redirect_uri: format!("http://127.0.0.1:{port}{PATH}"),
        })
    }

    /// Wait up to `wait` for the response carrying `state`; the listener is
    /// closed when this returns.
    pub fn wait(self, state: &str, wait: Duration) -> Result<Params> {
        self.socket
            .set_nonblocking(true)
            .context("setting up the sign-in's listener")?;
        let deadline = Instant::now() + wait;
        loop {
            match self.socket.accept() {
                Ok((stream, _)) => {
                    if let Some(params) = answer(stream, state) {
                        return Ok(params);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        bail!(
                            "no sign-in came back within {} minutes",
                            wait.as_secs() / 60
                        );
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => return Err(e).context("waiting for the sign-in's redirect"),
            }
        }
    }
}

/// Read one request and answer it; its parameters when it is the response.
fn answer(mut stream: TcpStream, state: &str) -> Option<Params> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 2048];
    while !raw.windows(4).any(|w| w == b"\r\n\r\n") && raw.len() < MAX_REQUEST {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let target = text
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("GET "))
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or("");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != PATH {
        respond(&mut stream, "404 Not Found", "Not the sign-in's address.");
        return None;
    }
    let params = decode_query(query);
    if value(&params, "state") != Some(state) {
        respond(
            &mut stream,
            "400 Bad Request",
            "This is not the sign-in OpenMoat is waiting for.",
        );
        return None;
    }
    respond(
        &mut stream,
        "200 OK",
        "OpenMoat has the answer; you can close this tab and go back to the terminal.",
    );
    Some(params)
}

fn respond(stream: &mut TcpStream, status: &str, text: &str) {
    let answer = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
    let _ = stream.write_all(answer.as_bytes());
}

/// The first value of `name` in `params`.
pub fn value<'a>(params: &'a Params, name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// `query` read as `application/x-www-form-urlencoded`: `+` is a space and
/// `%XX` a byte; nothing else is changed (RFC 9207 §2.4 compares the decoded
/// `iss` as it is).
pub fn decode_query(query: &str) -> Params {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode(name), decode(value))
        })
        .collect()
}

fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = bytes
                    .get(at + 1..at + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(byte) = hex {
                    out.push(byte);
                    at += 2;
                } else {
                    out.push(b'%');
                }
            }
            b => out.push(b),
        }
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
