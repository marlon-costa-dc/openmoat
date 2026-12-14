//! One HTTP/1.1 exchange on a connection the transport made: the request
//! OpenMoat writes, and the answer read as it arrives (ADR-127, ADR-137).
//!
//! The body is read by its framing (a length, chunks, or to the connection's
//! end), and an event stream is handed on event by event as it comes
//! ([`super::sse::Decoder`]) until the reader is told to stop: the response
//! a request waits for, or never for the older transport's stream. Any other
//! body is kept whole, up to a cap.

use std::io::{Read, Write};

use anyhow::{Context as _, Result, bail};
use openmoat_proxy::{Endpoint, Scheme};
use zeroize::Zeroizing;

use super::sse::{self, Event, Kind};

/// The most a response other than an event stream may hold.
const MAX_RESPONSE: usize = 16 * 1024 * 1024;
/// The most a response's head may hold.
const MAX_HEAD: usize = 64 * 1024;
/// The most response headers read.
const MAX_HEADERS: usize = 64;

/// An answer: its status, headers and body. The body of an event stream that
/// was handed on is empty.
pub struct Reply {
    pub status: u16,
    pub(super) headers: Vec<(String, String)>,
    pub body: Zeroizing<Vec<u8>>,
}

impl Reply {
    /// The first header called `name`, ignoring case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Whether the body is an event stream.
    pub fn is_stream(&self) -> bool {
        self.header("content-type").and_then(Kind::of) == Some(Kind::Events)
    }
}

/// What to do after an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    More,
    Stop,
}

/// Where a successful answer's events go as they arrive.
pub type OnEvent<'a> = &'a mut dyn FnMut(Event) -> Flow;

/// The request line and headers.
pub fn request_head(
    endpoint: &Endpoint,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let host = if endpoint.host.contains(':') {
        format!("[{}]", endpoint.host)
    } else {
        endpoint.host.clone()
    };
    let default = match endpoint.scheme {
        Scheme::Http => 80,
        Scheme::Https => 443,
    };
    let authority = if endpoint.port == default {
        host
    } else {
        format!("{host}:{}", endpoint.port)
    };
    let mut head = Zeroizing::new(format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: openmoat\r\nConnection: close\r\n"
    ));
    if method != "GET" {
        head.push_str("Content-Length: ");
        head.push_str(&length.to_string());
        head.push_str("\r\n");
    }
    for (name, value) in headers {
        if value.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            bail!("header `{name}` has a character a header cannot carry");
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    Ok(Zeroizing::new(head.as_bytes().to_vec()))
}

/// Write the request to `stream` and read the answer. A successful event
/// stream goes to `on_event`, when given, until it says stop or the stream
/// ends; any other body is read whole.
pub fn read_reply(
    mut stream: impl Read + Write,
    head: &[u8],
    body: &[u8],
    mut on_event: Option<OnEvent<'_>>,
) -> Result<Reply> {
    stream
        .write_all(head)
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .context("sending the request")?;
    let mut raw = Zeroizing::new(Vec::new());
    let mut chunk = [0u8; 8192];
    let (mut reply, start) = loop {
        if let Some(found) = parse_head(&raw)? {
            break found;
        }
        let n = read(&mut stream, &mut chunk)?;
        if n == 0 {
            bail!("the answer ended in its head");
        }
        raw.extend_from_slice(&chunk[..n]);
        if raw.len() > MAX_HEAD + chunk.len() {
            bail!("the answer's head is too large");
        }
    };
    let mut framing = framing(&reply)?;
    let streaming = (200..300).contains(&reply.status) && reply.is_stream() && on_event.is_some();
    let mut decoder = sse::Decoder::default();
    let mut body = Zeroizing::new(Vec::new());
    let mut take = |bytes: &[u8], body: &mut Vec<u8>| -> Result<Flow> {
        if let (true, Some(on_event)) = (streaming, on_event.as_mut()) {
            for event in decoder.feed(bytes).map_err(anyhow::Error::msg)? {
                if on_event(event) == Flow::Stop {
                    return Ok(Flow::Stop);
                }
            }
            return Ok(Flow::More);
        }
        body.extend_from_slice(bytes);
        if body.len() > MAX_RESPONSE {
            bail!(
                "the answer is larger than {} MiB",
                MAX_RESPONSE / (1024 * 1024)
            );
        }
        Ok(Flow::More)
    };
    let mut pending = raw[start..].to_vec();
    loop {
        let mut plain = Vec::new();
        framing.feed(&pending, &mut plain)?;
        if take(&plain, &mut body)? == Flow::Stop || framing.done() {
            break;
        }
        let n = read(&mut stream, &mut chunk)?;
        if n == 0 {
            if !framing.ends_at_close() && !streaming {
                bail!("the answer was cut short");
            }
            break;
        }
        pending = chunk[..n].to_vec();
    }
    reply.body = body;
    Ok(reply)
}

/// One read; a server that closes without TLS's close alert reads as the end,
/// and the framing tells a cut answer from a whole one.
fn read(stream: &mut impl Read, chunk: &mut [u8]) -> Result<usize> {
    match stream.read(chunk) {
        Ok(n) => Ok(n),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(0),
        Err(e) => Err(e).context("reading the answer"),
    }
}

/// The answer's head in `raw` and where its body starts, once it is whole.
fn parse_head(raw: &[u8]) -> Result<Option<(Reply, usize)>> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut response = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(start) = response.parse(raw)? else {
        return Ok(None);
    };
    let status = response.code.context("the answer has no status")?;
    let headers = response
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_owned(),
                String::from_utf8_lossy(h.value).trim().to_owned(),
            )
        })
        .collect();
    let reply = Reply {
        status,
        headers,
        body: Zeroizing::new(Vec::new()),
    };
    Ok(Some((reply, start)))
}

/// How the body of `reply` ends.
fn framing(reply: &Reply) -> Result<Framing> {
    if matches!(reply.status, 204 | 304) || (100..200).contains(&reply.status) {
        return Ok(Framing::Length(0));
    }
    let chunked = reply
        .header("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().ends_with("chunked"));
    if chunked {
        return Ok(Framing::Chunks(Chunks::default()));
    }
    match reply.header("content-length") {
        Some(length) => {
            let length: usize = length.parse().context("a bad Content-Length")?;
            if length > MAX_RESPONSE {
                bail!("the answer is larger than any answer OpenMoat reads");
            }
            Ok(Framing::Length(length))
        }
        None => Ok(Framing::ToClose),
    }
}

/// A body's framing, decoding as bytes arrive.
enum Framing {
    /// This many bytes are still to come.
    Length(usize),
    Chunks(Chunks),
    /// It ends when the connection does.
    ToClose,
}

impl Framing {
    fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Length(left) => {
                let n = (*left).min(input.len());
                out.extend_from_slice(&input[..n]);
                *left -= n;
                Ok(())
            }
            Self::Chunks(chunks) => chunks.feed(input, out),
            Self::ToClose => {
                out.extend_from_slice(input);
                Ok(())
            }
        }
    }

    fn done(&self) -> bool {
        match self {
            Self::Length(left) => *left == 0,
            Self::Chunks(chunks) => chunks.done,
            Self::ToClose => false,
        }
    }

    fn ends_at_close(&self) -> bool {
        matches!(self, Self::ToClose)
    }
}

/// A chunked body (RFC 9112 §7.1), decoded as it arrives. Trailers after the
/// last chunk are not read.
#[derive(Default)]
pub(super) struct Chunks {
    /// The size line read so far.
    size_line: Vec<u8>,
    /// Bytes of the current chunk still to come.
    left: usize,
    /// The CRLF after a chunk's data still to skip.
    after_data: u8,
    done: bool,
}

impl Chunks {
    pub(super) fn feed(&mut self, mut input: &[u8], out: &mut Vec<u8>) -> Result<()> {
        while !input.is_empty() && !self.done {
            if self.after_data > 0 {
                input = &input[1..];
                self.after_data -= 1;
            } else if self.left > 0 {
                let n = self.left.min(input.len());
                out.extend_from_slice(&input[..n]);
                self.left -= n;
                input = &input[n..];
                if self.left == 0 {
                    self.after_data = 2;
                }
            } else {
                let b = input[0];
                input = &input[1..];
                if b != b'\n' {
                    if self.size_line.len() > 1024 {
                        bail!("a bad chunk size");
                    }
                    self.size_line.push(b);
                    continue;
                }
                let line = std::mem::take(&mut self.size_line);
                let text = std::str::from_utf8(&line).context("a bad chunk size")?;
                let text = text.trim_end_matches('\r');
                let text = text.split(';').next().unwrap_or("").trim();
                let size = usize::from_str_radix(text, 16).context("a bad chunk size")?;
                // A size no answer OpenMoat reads can hold is refused, before
                // any arithmetic on it can overflow.
                if size > MAX_RESPONSE {
                    bail!("a chunk larger than any answer OpenMoat reads");
                }
                self.left = size;
                self.done = size == 0;
            }
        }
        Ok(())
    }
}
