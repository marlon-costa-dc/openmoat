//! The vsock bridges between the guest and the host (ADR-146 §8). The guest
//! opens every connection; the host listens on three ports:
//!
//! - [`PROXY_PORT`]: each connection is copied byte for byte to the run's
//!   proxy, unless it starts as a guard relay request, which belongs on
//! - [`GUARD_PORT`]: passed on to the run's listener only when it starts with
//!   the relay's request header; anything else is closed;
//! - [`CONTROL_PORT`]: the guest's init reports the launch check and the
//!   agent's exit code, one line each ([`Control`]).
//!
//! Inside the guest, the init serves the proxy's port on loopback and sends
//! each connection to one of the first two ports by its first bytes
//! ([`forward_by_kind`]); the agent's hook and its HTTP clients use the one
//! port, as under every other tier. Everything here works on any stream
//! socket, so the tests run over Unix socket pairs and loopback.

use std::io::{self, BufRead as _, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpStream};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use openmoat_core::boundary::LaunchCheck;

/// The proxy's vsock port.
pub const PROXY_PORT: u32 = openmoat_core::boundary::PROXY_VSOCK;
/// The guard relay's vsock port.
pub const GUARD_PORT: u32 = openmoat_core::boundary::GUARD_VSOCK;
/// The init's reports.
pub const CONTROL_PORT: u32 = openmoat_core::boundary::CONTROL_VSOCK;

/// What a guard relay request starts with (`guard_relay::wire`).
const GUARD_MAGIC: &[u8] = crate::guard_relay::REQUEST_MAGIC;

/// How long a connection may take to send the bytes that tell its kind.
const CLASSIFY_LIMIT: Duration = Duration::from_secs(10);

/// What a connection carries, by its first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A guard relay request.
    Guard,
    /// Anything else: the proxy's traffic.
    Proxy,
}

/// Read from `stream` until its first bytes tell a guard request from
/// anything else: the whole header, or the first byte that differs from it.
/// Returns the kind and the bytes read, which the caller sends on first.
pub fn classify(stream: &mut impl Read) -> io::Result<(Kind, Vec<u8>)> {
    let mut seen = Vec::with_capacity(GUARD_MAGIC.len());
    let mut byte = [0_u8; 1];
    while seen.len() < GUARD_MAGIC.len() {
        if stream.read(&mut byte)? == 0 {
            return Ok((Kind::Proxy, seen));
        }
        seen.push(byte[0]);
        if seen[seen.len() - 1] != GUARD_MAGIC[seen.len() - 1] {
            return Ok((Kind::Proxy, seen));
        }
    }
    Ok((Kind::Guard, seen))
}

/// Copy both ways between `a` and `b` until each side ends; each side's
/// end of data closes the other's sending half.
pub fn splice(a: &UnixStream, b: &TcpStream) {
    let (Ok(a_in), Ok(b_out)) = (a.try_clone(), b.try_clone()) else {
        return;
    };
    let back = std::thread::spawn(move || {
        let _ = io::copy(&mut &a_in, &mut &b_out);
        let _ = b_out.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut &*b, &mut &*a);
    let _ = a.shutdown(Shutdown::Write);
    let _ = back.join();
}

/// Host side: a guest connection on `vsock_port`, passed to the run's
/// listener on loopback `listener_port` when it is of the port's kind.
/// A connection of the other kind, or on another port, is closed.
#[cfg_attr(
    all(target_os = "linux", not(test)),
    expect(
        dead_code,
        reason = "the host's side, macOS's; Linux builds the guest's"
    )
)]
pub fn host_connection(vsock_port: u32, mut guest: UnixStream, listener_port: u16) {
    let wanted = match vsock_port {
        PROXY_PORT => Kind::Proxy,
        GUARD_PORT => Kind::Guard,
        _ => return,
    };
    let _ = guest.set_read_timeout(Some(CLASSIFY_LIMIT));
    let Ok((kind, first)) = classify(&mut guest) else {
        return;
    };
    if kind != wanted {
        let _ = guest.shutdown(Shutdown::Both);
        return;
    }
    let _ = guest.set_read_timeout(None);
    let Ok(mut run) = TcpStream::connect((Ipv4Addr::LOCALHOST, listener_port)) else {
        return;
    };
    if run.write_all(&first).is_ok() {
        splice(&guest, &run);
    }
}

/// Guest side: a connection to the loopback proxy port, sent to the host on
/// the vsock port of its kind through `connect`.
#[cfg_attr(
    all(target_os = "macos", not(test)),
    expect(
        dead_code,
        reason = "the guest's side, Linux's; macOS builds the host's"
    )
)]
pub fn forward_by_kind(
    mut local: TcpStream,
    connect: &dyn Fn(u32) -> io::Result<UnixStream>,
) -> Result<Kind> {
    local.set_read_timeout(Some(CLASSIFY_LIMIT))?;
    let (kind, first) = classify(&mut local)?;
    local.set_read_timeout(None)?;
    let port = match kind {
        Kind::Guard => GUARD_PORT,
        Kind::Proxy => PROXY_PORT,
    };
    let mut host = connect(port).with_context(|| format!("connecting to vsock port {port}"))?;
    host.write_all(&first)?;
    splice(&host, &local);
    Ok(kind)
}

/// One report of the guest's init.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    /// The check of the agent's start (ADR-089).
    Launch(Box<LaunchCheck>),
    /// The agent's exit code (128 + the signal for one a signal ended).
    Exit(i32),
}

/// The longest report line read.
#[cfg_attr(
    all(target_os = "linux", not(test)),
    expect(dead_code, reason = "the guest writes, the host reads")
)]
const MAX_LINE: u64 = 64 * 1024;

impl Control {
    /// Write the report as one line (the guest).
    #[cfg_attr(
        all(target_os = "macos", not(test)),
        expect(dead_code, reason = "the guest writes, the host reads")
    )]
    pub fn write_to(&self, out: &mut impl Write) -> Result<()> {
        let line = match self {
            Self::Launch(check) => format!("launch {}\n", serde_json::to_string(check)?),
            Self::Exit(code) => format!("exit {code}\n"),
        };
        out.write_all(line.as_bytes())?;
        out.flush()?;
        Ok(())
    }

    /// Read one report; `None` at the end of the stream (the host).
    #[cfg_attr(
        all(target_os = "linux", not(test)),
        expect(dead_code, reason = "the guest writes, the host reads")
    )]
    pub fn read_from(input: &mut impl io::BufRead) -> Result<Option<Self>> {
        let mut line = String::new();
        if Read::take(&mut *input, MAX_LINE).read_line(&mut line)? == 0 {
            return Ok(None);
        }
        let Some(line) = line.strip_suffix('\n') else {
            bail!("the guest's report is longer than {MAX_LINE} bytes or cut off");
        };
        if let Some(json) = line.strip_prefix("launch ") {
            let check: LaunchCheck =
                serde_json::from_str(json).context("reading the guest's launch check")?;
            return Ok(Some(Self::Launch(Box::new(check))));
        }
        if let Some(code) = line.strip_prefix("exit ") {
            return Ok(Some(Self::Exit(
                code.parse().context("reading the agent's exit code")?,
            )));
        }
        bail!("the guest sent a report OpenMoat does not know")
    }
}

#[cfg(test)]
mod tests;
