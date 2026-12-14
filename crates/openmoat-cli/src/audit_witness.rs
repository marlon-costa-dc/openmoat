//! Witnesses for the audit log's checkpoints (ADR-142): the witness keys a
//! person added, kept in `~/.moat/witnesses.json`, and the C2SP
//! `tlog-witness` request that asks a witness to cosign a checkpoint.
//!
//! A witness is a service on another machine. It keeps the newest checkpoint
//! of this log it cosigned and cosigns a newer one only with a consistency
//! proof from that one, so once it cosigned `n` events, a log whose first `n`
//! events were rewritten, or cut, gets no cosignature from it again, even
//! from someone holding the signing key.
//!
//! What leaves the machine is the request's body, which
//! [`openmoat_audit::add_checkpoint_request`] builds: `old <size>`, the
//! proof's hashes (each a hash of hashes of events, never an event) and the
//! signed checkpoint (origin, tree size, root hash, signature). No event, and
//! no cell of one, is in it. Only a person's `openmoat audit checkpoint
//! --witness <url>` sends it; nothing is sent by default or from a hook.
//!
//! The keys file is written by person-only commands (`openmoat audit witness
//! add` and `remove`, AGENTS.md §7); `kernel-self`'s `~/.moat/**` denies
//! agents writing it. The keys are public: reading them gives nothing.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use openmoat_audit::{
    Checkpoint, Cosignature, Store, VerifierKey, WitnessKey, add_checkpoint_request,
    consistency_proof, cosignature_lines, cosignatures, root_of, with_cosignatures,
};
use openmoat_proxy::{Answer, Endpoint, Poster};
use serde::{Deserialize, Serialize};

use crate::home::Home;

/// The witness keys file in OpenMoat's state directory.
const FILE: &str = "witnesses.json";

/// How long each step of a request to a witness may take.
const TIMEOUT: Duration = Duration::from_secs(20);

/// One witness a person added: their name for it and its key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Witness {
    /// The person's name for it.
    pub name: String,
    /// Its verifier key, `<cosigner name>+<key id>+<key>`.
    pub key: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct File {
    witnesses: Vec<Witness>,
}

/// Where the witness keys of `home` are.
pub fn path(home: &Home) -> PathBuf {
    home.root().join(FILE)
}

/// The witnesses a person added, in the order added; none when the file is
/// missing.
pub fn list(home: &Home) -> Result<Vec<Witness>> {
    let path = path(home);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let file: File =
        serde_json::from_str(&text).with_context(|| format!("reading {}", path.display()))?;
    for w in &file.witnesses {
        WitnessKey::parse(&w.key)
            .with_context(|| format!("witness `{}` in {}", w.name, path.display()))?;
    }
    Ok(file.witnesses)
}

/// The keys of [`list`].
pub fn keys(home: &Home) -> Result<Vec<WitnessKey>> {
    list(home)?
        .iter()
        .map(|w| Ok(WitnessKey::parse(&w.key)?))
        .collect()
}

/// Add witness `name` with verifier key `key`; an error when the name or the
/// key is already there.
pub fn add(home: &Home, name: &str, key: &str) -> Result<WitnessKey> {
    if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_ascii_graphic()) {
        bail!("a witness's name is 1 to 64 visible ASCII characters, with no space");
    }
    let parsed = WitnessKey::parse(key)?;
    let mut all = list(home)?;
    if all.iter().any(|w| w.name == name) {
        bail!("there is a witness named `{name}` already; remove it first");
    }
    if all
        .iter()
        .any(|w| WitnessKey::parse(&w.key).ok().as_ref() == Some(&parsed))
    {
        bail!("that key is added already");
    }
    all.push(Witness {
        name: name.to_owned(),
        key: parsed.to_string(),
    });
    save(home, all)?;
    Ok(parsed)
}

/// Remove witness `name`; whether it was there.
pub fn remove(home: &Home, name: &str) -> Result<bool> {
    let mut all = list(home)?;
    let before = all.len();
    all.retain(|w| w.name != name);
    if all.len() == before {
        return Ok(false);
    }
    save(home, all)?;
    Ok(true)
}

fn save(home: &Home, witnesses: Vec<Witness>) -> Result<()> {
    let text = serde_json::to_string_pretty(&File { witnesses })? + "\n";
    crate::home::write_private(&path(home), text.as_bytes())
}

/// The witness's `add-checkpoint` endpoint under the submission prefix
/// `url`. A query or fragment is refused: nothing but the path is named.
pub fn endpoint(url: &str) -> Result<Endpoint> {
    if url.contains('?') {
        bail!("`{url}`: a witness's URL has no query");
    }
    let mut endpoint = Endpoint::parse(url).map_err(|e| anyhow::Error::msg(e.to_string()))?;
    endpoint.path = format!("{}/add-checkpoint", endpoint.path.trim_end_matches('/'));
    Ok(endpoint)
}

/// A checkpoint a witness cosigned.
#[derive(Debug)]
pub struct Witnessed {
    /// The note with the witness's cosignature lines added.
    pub note: String,
    /// The configured witnesses' cosignatures on it, all verified.
    pub cosigned: Vec<Cosignature>,
    /// The size the witness had cosigned before.
    pub old: u64,
    /// The body of the request that was answered: every byte sent besides
    /// the request's head.
    pub sent: String,
}

/// What sends one request body to a witness's endpoint and gives its answer:
/// [`over`] a [`Poster`], or a test witness in memory.
pub type Post<'a> = dyn FnMut(&Endpoint, &[u8]) -> Result<Answer> + 'a;

/// [`Post`] through `poster`, each step within [`TIMEOUT`].
pub fn over(poster: &Poster) -> impl FnMut(&Endpoint, &[u8]) -> Result<Answer> + '_ {
    |endpoint, body| {
        poster
            .post(endpoint, &[], body, TIMEOUT)
            .map_err(|e| anyhow::Error::msg(e.to_string()))
    }
}

/// Ask the witness at `url` to cosign `note`, which states `checkpoint` of
/// `store`'s log, signed by `log`, sending with `post`. The cosignature must
/// verify with one of `keys`, or nothing is kept.
pub fn cosign(
    store: &Store,
    log: &VerifierKey,
    checkpoint: &Checkpoint,
    note: &str,
    url: &str,
    keys: &[WitnessKey],
    post: &mut Post<'_>,
) -> Result<Witnessed> {
    if keys.is_empty() {
        bail!(
            "add the witness's public key first, from its operator: `openmoat audit witness add \
             <name> <key>`; without it no cosignature can be checked"
        );
    }
    let endpoint = endpoint(url)?;
    let leaves = store.leaves(checkpoint.size)?;
    if leaves.len() as u64 != checkpoint.size || root_of(&leaves) != checkpoint.root {
        bail!("the log changed since the checkpoint was signed; sign a new one");
    }
    // The witness says which size it holds when it is not the one sent (409):
    // start from none, then from that one.
    let mut old = 0;
    for _ in 0..2 {
        if old > checkpoint.size {
            bail!(
                "the witness has cosigned {old} events of this log, more than the {} it holds \
                 now: events were deleted after the witness saw them. Keep the log as evidence",
                checkpoint.size
            );
        }
        let proof = consistency_proof(&leaves, old)?;
        let sent = add_checkpoint_request(old, &proof, note)?;
        let answer = post(&endpoint, sent.as_bytes())
            .with_context(|| format!("asking the witness at {url}"))?;
        let body = answer
            .body
            .as_deref()
            .map(|b| String::from_utf8_lossy(b).into_owned());
        match answer.status {
            200 => return accept(note, body.as_deref().unwrap_or(""), keys, old, sent),
            409 => {
                old = body
                    .as_deref()
                    .and_then(|b| b.trim().parse().ok())
                    .context("the witness answered 409 without the size it holds")?;
            }
            status => bail!(refusal(status, old, checkpoint, log)),
        }
    }
    bail!("the witness changed the size it holds while it was asked; try again")
}

fn accept(
    note: &str,
    body: &str,
    keys: &[WitnessKey],
    old: u64,
    sent: String,
) -> Result<Witnessed> {
    let lines = cosignature_lines(body).context("reading the witness's answer")?;
    let cosigned_note = with_cosignatures(note, &lines);
    let found = cosignatures(&cosigned_note, keys)?;
    if let Some(Cosignature::Forged { witness }) = found
        .iter()
        .find(|c| matches!(c, Cosignature::Forged { .. }))
    {
        bail!(
            "the witness's answer carries a cosignature for `{witness}` that does not verify: \
             nothing was kept"
        );
    }
    if found.is_empty() {
        bail!(
            "the witness answered, but with no cosignature by a witness key you added \
             (`openmoat audit witness list`): nothing was kept"
        );
    }
    Ok(Witnessed {
        note: cosigned_note,
        cosigned: found,
        old,
        sent,
    })
}

/// What a refusal means, for `status` (C2SP `tlog-witness`).
fn refusal(status: u16, old: u64, checkpoint: &Checkpoint, log: &VerifierKey) -> String {
    match status {
        422 => format!(
            "the witness refused: this log is not consistent with the checkpoint of {old} events \
             it cosigned before. Events it saw were changed or deleted since. Keep the log as \
             evidence"
        ),
        403 => format!(
            "the witness does not accept this log's signature: give its operator the public key \
             {log}"
        ),
        404 => format!(
            "the witness does not know this log: ask its operator to add the origin {} with the \
             public key {log}",
            checkpoint.origin
        ),
        400 => "the witness refused the request as malformed (400)".to_owned(),
        other => format!("the witness answered {other}; nothing was cosigned"),
    }
}

#[cfg(test)]
mod tests;
