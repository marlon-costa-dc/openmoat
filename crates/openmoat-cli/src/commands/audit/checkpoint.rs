//! `openmoat audit checkpoint` and `openmoat audit verify --checkpoint` (ADR-110).

use std::io::Write as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use openmoat_audit::{Checkpoint, CheckpointCheck, Cosignature, Store, VerifierKey};
use serde::Serialize;

use crate::audit_signing;
use crate::cli::{CheckpointArgs, Format};
use crate::exit::Code;
use crate::home::Home;
use crate::render::{self, Deferred};

use super::witness;

#[derive(Serialize)]
struct Signed<'a> {
    path: String,
    size: u64,
    root: String,
    public_key: String,
    fingerprint: String,
    note: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    witness: Option<&'a witness::Sent>,
}

/// Person-only, as an anchor is: a checkpoint is the person's statement of
/// what the log held, made only over a chain that verifies.
pub fn run(args: &CheckpointArgs) -> Result<Code> {
    crate::terminal::refuse_agent("openmoat audit checkpoint")?;
    if !crate::terminal::interactive() {
        bail!(
            "`openmoat audit checkpoint` must be run by a person in a terminal, not from a hook \
             or script"
        );
    }
    let home = Home::locate()?;
    let store = home.open_audit()?;
    refuse_broken(&store, "sign a checkpoint of")?;
    let mut out = Deferred::default();
    let key = if args.new_key {
        // A new key re-pins what verifiers trust: the gate asks (ADR-117).
        let pass = crate::gate::pass(&home, "openmoat audit checkpoint --new-key")?;
        let (key, kept) = audit_signing::rotate(&home)?;
        pass.record(
            &home,
            &format!(
                "audit signing key replaced by {}",
                key.verifier().fingerprint()
            ),
            &[],
        );
        if let Some(kept) = kept {
            writeln!(
                out,
                "✔ new signing key; the old one is kept as {}: checkpoints it signed still \
                 verify with its public key",
                kept.display()
            )?;
        }
        key
    } else {
        let (key, made) = audit_signing::ensure(&home)?;
        if made {
            writeln!(
                out,
                "✔ made the audit signing key {}",
                audit_signing::path(&home).display()
            )?;
        }
        key
    };
    let mut written = audit_signing::sign_now(&home, &store, &key)?;
    // Opt-in only (ADR-142): the checkpoint leaves the machine when a person
    // names a witness, never otherwise.
    let sent = args
        .witness
        .as_deref()
        .map(|url| witness::send(&home, &store, &key, &mut written, url))
        .transpose()?;
    let verifier = key.verifier();
    if args.format == Format::Json {
        return render::json(&Signed {
            path: written.path.display().to_string(),
            size: written.checkpoint.size,
            root: written.checkpoint.root_hex(),
            public_key: verifier.to_string(),
            fingerprint: verifier.fingerprint(),
            note: &written.note,
            witness: sent.as_ref(),
        })
        .map(|()| Code::Ok);
    }
    writeln!(
        out,
        "✔ signed a checkpoint of {} chained events: {}",
        written.checkpoint.size,
        written.path.display()
    )?;
    if let Some(sent) = &sent {
        witness::sent_lines(&mut out, sent, written.checkpoint.size)?;
    }
    write!(out, "\n{}\n", written.note)?;
    writeln!(out, "public key  {verifier}")?;
    writeln!(out, "            {}", verifier.fingerprint())?;
    if sent.is_none() {
        writeln!(
            out,
            "nothing was sent anywhere: keep a copy of the checkpoint and the public key off \
             this machine, or have a witness cosign it (--witness <url>); check an export later \
             with\n  openmoat audit verify <export> --checkpoint <file> --pubkey <public key>"
        )?;
    }
    out.finish()?;
    Ok(Code::Ok)
}

/// An error when `store`'s chain breaks: nothing is signed over it.
fn refuse_broken(store: &Store, what: &str) -> Result<()> {
    if let Some(broken) = store.verify_chain()?.broken {
        bail!(
            "refusing to {what} a broken log: the hash chain breaks at event {}: {}; keep the \
             file as evidence",
            broken.id,
            broken.kind.describe()
        );
    }
    Ok(())
}

/// A checkpoint whose signature verified, and the cosignatures on it by the
/// witnesses this machine has (ADR-142).
pub struct Opened {
    pub checkpoint: Checkpoint,
    pub cosigned: Vec<Cosignature>,
}

/// The checkpoint in `file`, once `pubkey` (a key, or a file holding one) is
/// shown to have signed it, with its witnesses' cosignatures checked.
pub fn open(file: &Path, pubkey: &str) -> Result<Opened> {
    let key = match VerifierKey::parse(pubkey) {
        Ok(key) => key,
        Err(direct) => {
            let text = std::fs::read_to_string(pubkey).map_err(|_| direct)?;
            VerifierKey::parse(&text).with_context(|| format!("reading {pubkey}"))?
        }
    };
    let note =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let checkpoint =
        Checkpoint::open(&note, &key).with_context(|| format!("checking {}", file.display()))?;
    let cosigned = witness::of(&note).with_context(|| format!("checking {}", file.display()))?;
    Ok(Opened {
        checkpoint,
        cosigned,
    })
}

#[derive(Serialize)]
struct Local<'a> {
    chain_broken: Option<openmoat_audit::ChainBreak>,
    checkpoint: CheckpointCheck,
    witnesses: &'a [Cosignature],
}

/// `openmoat audit verify --checkpoint` without an export: this machine's
/// log, its chain first. Exit 0 when both hold and no cosignature is
/// forged, else 64.
pub fn verify_local(file: &Path, pubkey: &str, format: Format) -> Result<Code> {
    let opened = open(file, pubkey)?;
    let home = Home::locate()?;
    let store = home.open_audit()?;
    let chain = store.verify_chain()?;
    let check = store.check_checkpoint(&opened.checkpoint)?;
    let code = if chain.broken.is_none() && check.holds() && witness::none_forged(&opened.cosigned)
    {
        Code::Ok
    } else {
        Code::Usage
    };
    if format == Format::Json {
        render::json(&Local {
            chain_broken: chain.broken,
            checkpoint: check,
            witnesses: &opened.cosigned,
        })?;
        return Ok(code);
    }
    let mut out = Deferred::default();
    if let Some(broken) = &chain.broken {
        writeln!(
            out,
            "✗ the hash chain breaks at event {}: {}",
            broken.id,
            broken.kind.describe()
        )?;
    }
    lines(&mut out, &opened, check)?;
    out.finish()?;
    Ok(code)
}

/// The lines `openmoat audit verify` prints for a checkpoint check and its
/// cosignatures.
pub fn lines(out: &mut impl std::io::Write, opened: &Opened, check: CheckpointCheck) -> Result<()> {
    let mark = if check.holds() { "✔" } else { "✗" };
    writeln!(
        out,
        "{mark} checkpoint (signature verified): {}",
        check.describe()
    )?;
    witness::verify_lines(out, &opened.checkpoint, check, &opened.cosigned)
}
