//! `openmoat audit witness add|remove|list`, `openmoat audit checkpoint
//! --witness`'s send, and what `openmoat audit verify` says of the
//! cosignatures on a checkpoint (ADR-142).

use std::io::Write as _;

use anyhow::{Result, bail};
use openmoat_audit::{Checkpoint, CheckpointCheck, Cosignature, SigningKey, Store, WitnessKey};
use openmoat_proxy::{Poster, Roots, SystemResolver};
use serde::Serialize;

use crate::audit_signing::Written;
use crate::audit_witness;
use crate::cli::{Format, WitnessAddArgs, WitnessListArgs, WitnessRemoveArgs};
use crate::exit::Code;
use crate::home::Home;
use crate::render::{self, Deferred};

/// What leaves the machine when a witness is asked, in the command's words.
pub const SENT: &str = "sent: the checkpoint (origin, tree size, root hash, signature) and a \
                        consistency proof of hashes; no event, command, path or reason";

fn person_only(command: &str) -> Result<()> {
    crate::terminal::refuse_agent(command)?;
    if !crate::terminal::interactive() {
        bail!("`{command}` must be run by a person in a terminal, not from a hook or script");
    }
    Ok(())
}

/// Person-only: a witness key decides what `audit verify` reports as
/// cosigned, so adding one goes through the gate (ADR-117) as re-pins do.
pub fn add(args: &WitnessAddArgs) -> Result<Code> {
    person_only("openmoat audit witness add")?;
    let home = Home::locate()?;
    let pass = crate::gate::pass(&home, "openmoat audit witness add")?;
    let key = audit_witness::add(&home, &args.name, &args.key)?;
    pass.record(
        &home,
        &format!("witness `{}` added: {}", args.name, key.fingerprint()),
        &[],
    );
    let mut out = Deferred::default();
    writeln!(
        out,
        "✔ witness `{}` added: {} ({})",
        args.name,
        key.name(),
        key.fingerprint()
    )?;
    writeln!(
        out,
        "  compare the fingerprint with the one its operator publishes; then\n  openmoat \
         audit checkpoint --witness <its URL>"
    )?;
    out.finish()?;
    Ok(Code::Ok)
}

/// Person-only, as [`add`] is.
pub fn remove(args: &WitnessRemoveArgs) -> Result<Code> {
    person_only("openmoat audit witness remove")?;
    let home = Home::locate()?;
    let pass = crate::gate::pass(&home, "openmoat audit witness remove")?;
    if !audit_witness::remove(&home, &args.name)? {
        bail!("no witness is named `{}`", args.name);
    }
    pass.record(&home, &format!("witness `{}` removed", args.name), &[]);
    let mut out = Deferred::default();
    writeln!(out, "✔ witness `{}` removed", args.name)?;
    out.finish()?;
    Ok(Code::Ok)
}

#[derive(Serialize)]
struct Listed {
    name: String,
    key: String,
    cosigner: String,
    fingerprint: String,
}

pub fn list(args: &WitnessListArgs) -> Result<Code> {
    let home = Home::locate()?;
    let listed: Vec<Listed> = audit_witness::list(&home)?
        .into_iter()
        .filter_map(|w| {
            let key = WitnessKey::parse(&w.key).ok()?;
            Some(Listed {
                cosigner: key.name().to_owned(),
                fingerprint: key.fingerprint(),
                name: w.name,
                key: w.key,
            })
        })
        .collect();
    if args.format == Format::Json {
        render::json(&listed)?;
        return Ok(Code::Ok);
    }
    let mut out = Deferred::default();
    if listed.is_empty() {
        writeln!(
            out,
            "no witness added: `openmoat audit witness add <name> <key>` (docs/USAGE.md)"
        )?;
    }
    for w in &listed {
        writeln!(out, "{}  {}  {}", w.name, w.cosigner, w.fingerprint)?;
    }
    out.finish()?;
    Ok(Code::Ok)
}

/// What `openmoat audit checkpoint --witness` reports.
#[derive(Serialize)]
pub struct Sent {
    pub url: String,
    pub old_size: u64,
    pub body_bytes: usize,
    pub cosignatures: Vec<Cosignature>,
}

/// Ask the witness at `url` to cosign `written`, and keep the cosigned note
/// in its file.
pub fn send(
    home: &Home,
    store: &Store,
    key: &SigningKey,
    written: &mut Written,
    url: &str,
) -> Result<Sent> {
    let keys = audit_witness::keys(home)?;
    let poster = Poster::new(&Roots::System, Box::new(SystemResolver))
        .map_err(|e| anyhow::Error::msg(e.to_string()))?;
    let witnessed = audit_witness::cosign(
        store,
        key.verifier(),
        &written.checkpoint,
        &written.note,
        url,
        &keys,
        &mut audit_witness::over(&poster),
    )?;
    crate::home::write_private(&written.path, witnessed.note.as_bytes())?;
    written.note = witnessed.note;
    Ok(Sent {
        url: url.to_owned(),
        old_size: witnessed.old,
        body_bytes: witnessed.sent.len(),
        cosignatures: witnessed.cosigned,
    })
}

/// The lines `openmoat audit checkpoint --witness` prints.
pub fn sent_lines(out: &mut impl std::io::Write, sent: &Sent, size: u64) -> Result<()> {
    for c in &sent.cosignatures {
        if let Cosignature::Verified { witness, time } = c {
            writeln!(
                out,
                "✔ cosigned by witness {witness} at {}: it holds {size} events of this log now, \
                 grown from the {} it had",
                when(*time),
                sent.old_size
            )?;
        }
    }
    writeln!(
        out,
        "  {SENT} (a {}-byte body to {})",
        sent.body_bytes, sent.url
    )?;
    Ok(())
}

fn when(time: u64) -> String {
    i64::try_from(time)
        .ok()
        .and_then(|s| s.checked_mul(1000))
        .map_or_else(|| time.to_string(), crate::time::timestamp)
}

/// The cosignatures on the note in `note` by the witnesses `home` has, or
/// none where there is no state directory.
pub fn of(note: &str) -> Result<Vec<Cosignature>> {
    let keys = match Home::locate() {
        Ok(home) => audit_witness::keys(&home)?,
        Err(_) => Vec::new(),
    };
    Ok(openmoat_audit::cosignatures(note, &keys)?)
}

/// Whether no cosignature is forged.
pub fn none_forged(cosigned: &[Cosignature]) -> bool {
    !cosigned
        .iter()
        .any(|c| matches!(c, Cosignature::Forged { .. }))
}

/// The lines `openmoat audit verify --checkpoint` prints for the
/// cosignatures: what a witness adds against someone holding this account.
pub fn verify_lines(
    out: &mut impl std::io::Write,
    checkpoint: &Checkpoint,
    check: CheckpointCheck,
    cosigned: &[Cosignature],
) -> Result<()> {
    let size = checkpoint.size;
    let mut verified = false;
    for c in cosigned {
        match c {
            Cosignature::Verified { witness, time } => {
                verified = true;
                writeln!(
                    out,
                    "✔ cosigned by witness {witness} at {}: it saw these {size} events, so a \
                     rewrite of them, even by someone with this account and the signing key, is \
                     refused by the witness and fails this check",
                    when(*time)
                )?;
                if !check.holds() {
                    writeln!(
                        out,
                        "✗ the events witness {witness} cosigned were changed after it saw them"
                    )?;
                }
            }
            Cosignature::Forged { witness } => writeln!(
                out,
                "✗ a cosignature names witness {witness} but does not verify: it was forged, or \
                 the checkpoint changed after it was cosigned"
            )?,
        }
    }
    if !verified {
        writeln!(
            out,
            "   not cosigned by a witness you added: someone with this account can rewrite \
             these events and sign a new checkpoint with the key on this machine; `openmoat \
             audit checkpoint --witness <url>` has one cosign it (docs/USAGE.md)"
        )?;
    }
    Ok(())
}
