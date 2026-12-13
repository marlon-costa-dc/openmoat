//! Reading the hook payload from stdin.

use std::io::{self, Read as _};

use anyhow::{Context as _, Result, bail};
use openmoat_hosts::Host;

use super::{capture, entry};
use crate::guard_relay::{self, MAX_PAYLOAD_BYTES};

/// The hook payload on stdin, up to the limit for `host`: [`MAX_PAYLOAD_BYTES`]
/// for each copy of the call's arguments its payload carries
/// ([`openmoat_hosts::HostSpec::payload_copies`]), so a file is refused at the
/// same size whichever agent writes it.
pub(super) fn read_stdin(host: Host) -> Result<String> {
    if let Some(payload) = entry::kept_payload() {
        return Ok(payload);
    }
    let limit = guard_relay::payload_limit(host);
    let mut payload = String::new();
    // One byte past the limit tells a payload that is too large from one that
    // only ends there; cut off, it would fail as malformed JSON instead.
    io::stdin()
        .lock()
        .take(limit + 1)
        .read_to_string(&mut payload)
        .context("reading hook payload from stdin (must be UTF-8)")?;
    if payload.len() as u64 > limit {
        bail!(
            "this tool call's arguments are larger than {} MiB, more than OpenMoat checks in \
             one call, so it is refused unchecked; write the file in smaller parts (create \
             it, then append to it)",
            MAX_PAYLOAD_BYTES / (1024 * 1024)
        );
    }
    if payload.trim().is_empty() {
        bail!("empty hook payload on stdin");
    }
    capture::keep(host, &payload);
    Ok(payload)
}
