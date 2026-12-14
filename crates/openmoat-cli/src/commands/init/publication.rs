//! The declared installer supplies the accepted user configuration on stdin.
//! A preview receipt binds that candidate to the bytes already on disk.
//! Recovery takes no file names from the caller or from the undo log.

use std::fs;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use openmoat_hosts::Host;
use serde::Serialize;

use crate::cli::{Format, InitArgs};
use crate::exit::Code;
use crate::home::{Home, create_private_dir};
use crate::install::{HookLayout, HookState, HostConfig, Recorded, owned};
use crate::integrity::publication::{self, Publication, existing};
use crate::integrity::{self, Checkpoint, HookPins, Lock, sha256_hex};
use crate::mcp::{self, pins, provenance, servers};
use crate::render::Deferred;

const HOST: Host = Host::PUBLICATION_HOST;

#[derive(Serialize)]
struct Receipt {
    digest: String,
    target: PathBuf,
    changed: Vec<PathBuf>,
    mcp_changes: usize,
}

struct Candidate {
    receipt: Receipt,
    files: Vec<(PathBuf, Vec<u8>)>,
    changes: Vec<mcp::Change>,
    checkpoint: Checkpoint,
    binary_digest: String,
}

fn settings(config: &HostConfig) -> Result<PathBuf> {
    config.user_settings().context("no user settings")
}

fn destinations(home: &Home, config: &HostConfig) -> Result<Vec<PathBuf>> {
    Ok(vec![
        home.policy_path(),
        home.environment_path(),
        home.hosts_path(),
        home.grants_path(),
        home.overlay_path(),
        settings(config)?,
        config.settings_path.clone(),
        integrity::accepted::path(home),
        home.lock_path(),
    ])
}

fn exclusive_host(home: &Home, binary: &Path, old: Option<&Lock>) -> Result<()> {
    if let Some(lock) = old {
        for (_, host) in lock.owners() {
            ensure!(host == HOST, "another agent is pinned: {host}");
        }
    }
    for host in Host::ALL {
        if host != HOST {
            let other = HostConfig::for_host(home, host)?;
            ensure!(
                other.state(binary) == HookState::Missing,
                "cannot exclude an existing hook for {host}"
            );
        }
    }
    Ok(())
}

// Bind replacement of an existing parent or settings inode even if the
// bytes stayed identical. A new configuration directory may be absent.
fn settings_identity(path: &Path) -> Result<Vec<(u64, u64)>> {
    let mut identity = Vec::new();
    // Other staged surfaces may create the directory before the first install.
    if !path.try_exists()? {
        return Ok(identity);
    }
    for entry in path.ancestors().take(2) {
        if entry.try_exists()? {
            let metadata = entry.symlink_metadata()?;
            if entry == path {
                ensure!(
                    metadata.mode() & 0o7777 == 0o600,
                    "user settings require mode 0600"
                );
            }
            identity.push((metadata.dev(), metadata.ino()));
        }
    }
    Ok(identity)
}

fn plan(
    home: &Home,
    config: &HostConfig,
    binary: &Path,
    policy: &str,
    input: &str,
    accept_widening: bool,
) -> Result<Candidate> {
    let checkpoint = Checkpoint::take(home)?;
    checkpoint.verify(home, &[])?;
    let old = home
        .lock_path()
        .try_exists()?
        .then(|| Lock::load(&home.lock_path()))
        .transpose()?;
    ensure!(
        !crate::gate::enrolled(home),
        "an enrolled authenticator requires interactive review"
    );
    ensure!(
        old.is_some() || !home.policy_path().try_exists()?,
        "existing policy without a lock requires interactive review"
    );
    if let Some(lock) = &old {
        let review = crate::commands::repin_review::policy(
            home,
            Some(lock),
            Some(policy),
            "openmoat init",
            accept_widening,
            true,
            &mut Deferred::quiet(),
        )?;
        ensure!(
            !matches!(review, crate::commands::repin_review::Review::Declined),
            "policy review requires --accept-widening"
        );
    }
    super::refuse_writable_binary(home, binary, Some(policy))?;
    exclusive_host(home, binary, old.as_ref())?;
    let HookLayout::Owned(file) = config.layout else {
        bail!("expected an owned hook")
    };
    if let Some(current) = existing(&config.settings_path)? {
        ensure!(
            file.is_ours(std::str::from_utf8(&current)?),
            "refusing to replace an unrelated plugin"
        );
    }
    let target = settings(config)?;
    let mut sources = servers::sources(home, HOST, None)?;
    let source = sources
        .iter()
        .find(|s| s.user && s.path == target)
        .context("user settings differ from recorded host")?;
    let mut scan = servers::Scan {
        servers: servers::parse(source, input)?,
        scanned: vec![target.clone()],
        ..Default::default()
    };
    provenance::fill(&mut scan, &provenance::Roots::of_user());
    let pins = old.as_ref().and_then(|l| l.mcp_servers.as_ref());
    let empty = mcp::Pins::new();
    let pins = pins.unwrap_or(&empty);
    sources.retain(|s| s.path != target);
    let mut other = servers::scan(&sources);
    provenance::fill(&mut other, &provenance::Roots::of_user());
    ensure!(
        other.unreadable.is_empty() && pins::changes(pins, &other).is_empty(),
        "unreviewed server definitions outside the declared user settings"
    );
    let changes = pins::changes(pins, &scan);
    let mut recorded = Recorded::load(home)?;
    recorded.insert(config);
    let mut files = vec![
        (home.policy_path(), policy.as_bytes().to_vec()),
        (home.hosts_path(), recorded.text()?.into_bytes()),
        (target.clone(), input.as_bytes().to_vec()),
        (
            config.settings_path.clone(),
            owned::text(config, file, binary)?.into_bytes(),
        ),
        (integrity::accepted::path(home), policy.as_bytes().to_vec()),
    ];
    if !home.grants_path().try_exists()? {
        files.push((
            home.grants_path(),
            (serde_json::to_string_pretty(&crate::approvals::Grants::default())? + "\n")
                .into_bytes(),
        ));
    }
    if !home.overlay_path().try_exists()? {
        files.push((
            home.overlay_path(),
            crate::approvals::Overlay::default().text()?.into_bytes(),
        ));
    }
    let mut snapshot = super::state::search_path(home)?.context("no resolvable programs")?;
    // Only program resolution is part of the plan. The installation stamps
    // the snapshot at publication time.
    snapshot.captured_at_ms = 0;
    let environment = super::state::environment_changed(home, Some(&snapshot), true, true);
    let paths = destinations(home, config)?;
    for path in &paths {
        publication::check_ancestors(path)?;
    }
    let before = paths
        .iter()
        .map(|p| Ok(existing(p)?.map(|b| sha256_hex(&b))))
        .collect::<Result<Vec<_>>>()?;
    let binary_digest = sha256_hex(&fs::read(binary)?);
    let proposed = changes
        .iter()
        .map(|c| (&c.id, &c.accept))
        .collect::<Vec<_>>();
    let digest = sha256_hex(&serde_json::to_vec(&(
        &paths,
        settings_identity(&target)?,
        before,
        binary,
        &binary_digest,
        &files,
        &snapshot,
        proposed,
        accept_widening,
    ))?);
    if environment {
        snapshot.captured_at_ms = crate::time::now_ms();
        files.push((
            home.environment_path(),
            (serde_json::to_string_pretty(&snapshot)? + "\n").into_bytes(),
        ));
    }
    let mut replacements = Vec::new();
    for (path, bytes) in &files {
        if existing(path)?.as_ref() != Some(bytes) {
            replacements.push(path.clone());
        }
    }
    if !replacements.is_empty()
        || !changes.is_empty()
        || old.as_ref().is_none_or(|l| {
            l.binary_sha256.as_ref() != Some(&binary_digest)
                || !l.pins(&config.settings_path)
                || !l.pins(&target)
                || l.mcp_servers.is_none()
        })
    {
        replacements.push(home.lock_path());
    }
    checkpoint.verify(home, &[])?;
    Ok(Candidate {
        receipt: Receipt {
            digest,
            target,
            changed: replacements,
            mcp_changes: changes.len(),
        },
        files,
        changes,
        checkpoint,
        binary_digest,
    })
}

fn publish(
    home: &Home,
    binary: &Path,
    mut tx: Publication<'_>,
    candidate: &Candidate,
) -> Result<()> {
    candidate.checkpoint.verify(home, &[])?;
    for (path, bytes) in &candidate.files {
        create_private_dir(path.parent().context("missing parent")?)?;
        tx.write(path, bytes)?;
    }
    let written = candidate
        .files
        .iter()
        .map(|(path, _)| path.clone())
        .collect::<Vec<_>>();
    candidate.checkpoint.verify(home, &written)?;
    let target = &candidate.receipt.target;
    settings_identity(target)?;
    let mut lock = integrity::prepare(
        home,
        binary,
        HookPins::Selected(&[HOST]),
        std::slice::from_ref(target),
        &[],
    )?;
    exclusive_host(home, binary, Some(&lock))?;
    ensure!(lock.pins(target), "settings were not pinned");
    ensure!(
        lock.binary_sha256.as_ref() == Some(&candidate.binary_digest),
        "installer binary changed"
    );
    let pins = lock.mcp_servers.get_or_insert_default();
    pins::apply(pins, &candidate.changes);
    let review = mcp::review(home, &lock, &[HOST], None)?;
    ensure!(
        review.unreadable.is_empty() && review.changes.is_empty(),
        "unreviewed server definitions"
    );
    ensure!(lock.verify().is_empty(), "published files changed");
    tx.write(&home.lock_path(), lock.text()?.as_bytes())?;
    Checkpoint::take(home)?.verify(home, &[])?;
    tx.commit()
}

pub(super) fn run(home: &Home, args: &InitArgs, action: &str) -> Result<Code> {
    ensure!(
        args.hosts.as_deref() == Some(&[HOST][..])
            && !args.hooks_only
            && !args.managed.managed
            && args.mcp.no_mcp_proxy
            && !args.mcp.mcp_proxy
            && args.format == Format::Json,
        "publication needs one supported host, --no-mcp-proxy and --format json"
    );
    let preview = action == "plan";
    ensure!(
        args.dry_run == preview,
        "only a publication plan uses --dry-run"
    );
    let authorized = crate::installer::authorized();
    ensure!(
        preview || authorized,
        "publication requires the anchored installer"
    );
    let config = HostConfig::for_environment(home, HOST)?;
    let paths = destinations(home, &config)?;
    if action == "recover" {
        if home.root().try_exists()? {
            Publication::recover(home, &paths)?;
        }
        crate::render::json(&serde_json::json!({"recovered":true}))?;
        return Ok(Code::Ok);
    }
    let policy = crate::installer::declared_policy(args.policy.as_deref(), preview, authorized)?
        .context("publication requires --policy")?;
    let binary = crate::install::hook_binary()?;
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    ensure!(
        serde_json::from_str::<serde_json::Value>(&input)?.is_object(),
        "expected settings object"
    );
    let candidate = {
        let _reader = publication::read(home)?;
        plan(
            home,
            &config,
            &binary,
            &policy,
            &input,
            args.accept_widening,
        )?
    };
    if !preview {
        ensure!(
            candidate.receipt.digest == action,
            "publication plan changed"
        );
        if !candidate.receipt.changed.is_empty() {
            home.ensure()?;
            let tx = Publication::begin(home, &paths)?;
            let current = plan(
                home,
                &config,
                &binary,
                &policy,
                &input,
                args.accept_widening,
            )?;
            ensure!(
                current.receipt.digest == action,
                "publication baseline changed"
            );
            crate::audit_key::open(home)?;
            crate::audit_signing::ensure(home)?;
            if let Err(cause) = publish(home, &binary, tx, &current) {
                Publication::recover(home, &paths)
                    .with_context(|| format!("publication failed: {cause:#}"))?;
                return Err(cause);
            }
        }
    }
    crate::render::json(&candidate.receipt)?;
    Ok(Code::Ok)
}
