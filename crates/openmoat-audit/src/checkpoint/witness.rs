//! Witness cosignatures on checkpoints (ADR-142): the C2SP `tlog-witness`
//! request that asks a witness for one, and the check of what it answers.
//!
//! A witness is a service on another machine that keeps, per log, the newest
//! checkpoint it cosigned. Asked to cosign a newer one, it checks the log's
//! signature and a consistency proof from the size it holds (`proof.rs`), so
//! it cosigns only a log that grew from what it saw. Its cosignature is one
//! more signed-note line, `— <witness name> base64(key id || timestamp ||
//! signature)`: C2SP `tlog-cosignature`'s Ed25519 form, signature type 0x04,
//! whose key id is the first 4 bytes of `SHA-256(name || "\n" || 0x04 ||
//! public key)`, the timestamp 8 bytes big-endian (seconds since 1970), and
//! the signature Ed25519's over
//!
//! ```text
//! cosignature/v1
//! time <timestamp in decimal>
//! <the checkpoint's text: origin, size, root>
//! ```
//!
//! A witness key is written `<name>+<hex key id>+<base64(0x04 || public
//! key)>`, the C2SP `signed-note` verifier key form. Names are the witness's
//! own: nothing is fetched from them.

use std::fmt;

use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use super::CheckpointError;
use super::encoding::{base64, hex, unbase64, unhex};
use super::proof::MAX_PROOF;

/// The signed-note signature type of a timestamped Ed25519 cosignature.
const COSIGNATURE_TYPE: u8 = 0x04;

/// The most cosignature lines read from one answer: `signed-note` asks every
/// verifier to take at least 16 signatures on a note.
pub const MAX_COSIGNATURES: usize = 16;

/// What begins each signature line: an em dash and a space.
const SIGNATURE_START: &str = "\u{2014} ";

/// A witness's public key, as the person configured it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessKey {
    name: String,
    id: [u8; 4],
    public: [u8; 32],
}

fn key_id(name: &str, public: &[u8; 32]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update(b"\n");
    h.update([COSIGNATURE_TYPE]);
    h.update(public);
    let digest = h.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

/// The message a cosignature at `time` over `body` (a checkpoint's text,
/// ending in a newline) signs.
fn message(body: &str, time: u64) -> String {
    format!("cosignature/v1\ntime {time}\n{body}")
}

impl WitnessKey {
    /// The key `public` under `name`.
    #[must_use]
    pub fn new(name: &str, public: [u8; 32]) -> Self {
        Self {
            name: name.to_owned(),
            id: key_id(name, &public),
            public,
        }
    }

    /// Parse `<name>+<hex key id>+<base64(0x04 || key)>`. The name must be
    /// non-empty, with no space or `+` (`signed-note`).
    pub fn parse(text: &str) -> Result<Self, CheckpointError> {
        let bad = |why: &str| CheckpointError::WitnessKey(why.to_owned());
        let mut parts = text.trim().splitn(3, '+');
        let (Some(name), Some(id), Some(key)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(bad("expected <name>+<key id>+<key>"));
        };
        if name.is_empty() || name.chars().any(char::is_whitespace) {
            return Err(bad("the name is empty or has a space"));
        }
        let raw = unbase64(key).ok_or_else(|| bad("the key is not base64"))?;
        let Some((&kind, public)) = raw.split_first() else {
            return Err(bad("the key is empty"));
        };
        if kind != COSIGNATURE_TYPE {
            return Err(bad(&format!(
                "signature type 0x{kind:02x} is not a timestamped Ed25519 cosigner (0x04); \
                 ML-DSA-44 witnesses (0x06) are not supported"
            )));
        }
        let public: [u8; 32] = public
            .try_into()
            .map_err(|_| bad("an Ed25519 key is 32 bytes"))?;
        let key = Self::new(name, public);
        if unhex::<4>(id) != Some(key.id) {
            return Err(bad("the key id does not match the name and key"));
        }
        Ok(key)
    }

    /// The witness's name, as its cosignature lines carry it.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `SHA256:` and the hex SHA-256 of the public key.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        format!("SHA256:{}", hex(&Sha256::digest(self.public)))
    }

    fn verifies(&self, body: &str, time: u64, signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ED25519, self.public)
            .verify(message(body, time).as_bytes(), signature)
            .is_ok()
    }
}

impl fmt::Display for WitnessKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut key = Vec::with_capacity(33);
        key.push(COSIGNATURE_TYPE);
        key.extend_from_slice(&self.public);
        write!(f, "{}+{}+{}", self.name, hex(&self.id), base64(&key))
    }
}

/// What one configured witness's cosignature on a checkpoint shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "result")]
pub enum Cosignature {
    /// The witness cosigned this checkpoint at `time` (seconds since 1970).
    Verified {
        /// The witness's name.
        witness: String,
        /// When, as the witness states it.
        time: u64,
    },
    /// A line names the witness and its key id, and its signature does not
    /// verify: forged, or the checkpoint was changed after it was cosigned.
    Forged {
        /// The witness's name.
        witness: String,
    },
}

/// A signature line's key name and decoded blob.
type SignatureLine<'a> = (&'a str, Vec<u8>);

/// A note's checkpoint text (up to and with the newline before the blank
/// line) and its signature lines.
pub(crate) fn split_note(note: &str) -> Result<(&str, Vec<SignatureLine<'_>>), CheckpointError> {
    let bad = |why: &str| CheckpointError::Malformed(why.to_owned());
    let split = note
        .find("\n\n")
        .ok_or_else(|| bad("no blank line before the signatures"))?;
    let mut lines = Vec::new();
    for line in note[split + 2..].lines() {
        lines.push(signature_line(line)?);
    }
    Ok((&note[..=split], lines))
}

fn signature_line(line: &str) -> Result<SignatureLine<'_>, CheckpointError> {
    let bad = |why: &str| CheckpointError::Malformed(why.to_owned());
    let rest = line
        .strip_prefix(SIGNATURE_START)
        .ok_or_else(|| bad("a signature line does not start with `— `"))?;
    let (name, blob) = rest
        .rsplit_once(' ')
        .ok_or_else(|| bad("a signature line has no signature"))?;
    if name.is_empty() || name.contains(' ') {
        return Err(bad("a signature line's name is empty or has a space"));
    }
    let blob = unbase64(blob).ok_or_else(|| bad("a signature is not base64"))?;
    Ok((name, blob))
}

/// The cosignatures on `note` by the witnesses in `keys`, one per line that
/// names a configured witness and its key id; other lines (the log's own
/// signature, unknown witnesses) are not listed. The log's own signature is
/// [`super::Checkpoint::open`]'s to check.
pub fn cosignatures(note: &str, keys: &[WitnessKey]) -> Result<Vec<Cosignature>, CheckpointError> {
    let (body, lines) = split_note(note)?;
    let mut found = Vec::new();
    for (name, blob) in lines {
        let Some(key) = keys.iter().find(|k| k.name == name) else {
            continue;
        };
        let Some((id, rest)) = blob.split_at_checked(4) else {
            continue;
        };
        if id != key.id {
            continue;
        }
        let witness = key.name.clone();
        let verified = rest.split_at_checked(8).and_then(|(time, signature)| {
            let time = u64::from_be_bytes(time.try_into().ok()?);
            key.verifies(body, time, signature).then_some(time)
        });
        found.push(match verified {
            Some(time) => Cosignature::Verified { witness, time },
            None => Cosignature::Forged { witness },
        });
    }
    Ok(found)
}

/// The body of a `tlog-witness` `add-checkpoint` request: `old <size>`, the
/// consistency proof's hashes in base64 one per line, a blank line, and the
/// signed note. This is every byte the request carries besides its head.
pub fn add_checkpoint_request(
    old: u64,
    proof: &[[u8; 32]],
    note: &str,
) -> Result<String, CheckpointError> {
    if proof.len() > MAX_PROOF {
        return Err(CheckpointError::Inconsistent(
            "the consistency proof is longer than a witness takes".to_owned(),
        ));
    }
    let mut body = format!("old {old}\n");
    for hash in proof {
        body.push_str(&base64(hash));
        body.push('\n');
    }
    body.push('\n');
    body.push_str(note);
    Ok(body)
}

/// The cosignature lines of a witness's `200` answer: every non-empty line
/// must be a signature line, and there are at most [`MAX_COSIGNATURES`].
pub fn cosignature_lines(answer: &str) -> Result<Vec<String>, CheckpointError> {
    let lines: Vec<&str> = answer.lines().filter(|l| !l.is_empty()).collect();
    if lines.is_empty() || lines.len() > MAX_COSIGNATURES {
        return Err(CheckpointError::Malformed(format!(
            "a witness answers with 1 to {MAX_COSIGNATURES} signature lines, not {}",
            lines.len()
        )));
    }
    for line in &lines {
        signature_line(line)?;
    }
    Ok(lines.into_iter().map(str::to_owned).collect())
}

/// `note` with `lines` added at its end, each once.
#[must_use]
pub fn with_cosignatures(note: &str, lines: &[String]) -> String {
    let mut out = note.to_owned();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    for line in lines {
        if !note.lines().any(|l| l == line) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The cosignature line a witness holding `pair` under `name` gives `body`
/// at `time`: what a witness computes, for test witnesses.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn cosignature_line(
    pair: &ring::signature::Ed25519KeyPair,
    key: &WitnessKey,
    body: &str,
    time: u64,
) -> String {
    let signature = pair.sign(message(body, time).as_bytes());
    let mut blob = Vec::with_capacity(76);
    blob.extend_from_slice(&key.id);
    blob.extend_from_slice(&time.to_be_bytes());
    blob.extend_from_slice(signature.as_ref());
    format!("{SIGNATURE_START}{} {}", key.name, base64(&blob))
}
