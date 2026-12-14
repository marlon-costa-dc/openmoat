//! `moat init`: create the state directory, default policy, audit log and host hooks.
//!
//! What a person sees: a line per agent found with what it would get and the
//! question (`ask.rs`), then the agents protected, the steps left and how to
//! undo (`summary.rs`). Each file written, the backups and the lock are shown
//! with `--verbose` (and in a dry run). With `--format json` the text is
//! replaced by one document (`json.rs`); `--hooks-only` writes and pins the
//! hooks and nothing else.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::Result;
use openmoat_core::{DEFAULT_POLICY, Policy};
use openmoat_hosts::Host;

use crate::cli::InitArgs;
use crate::exit::Code;
use crate::home::Home;
use crate::install::{HookLayout, HostConfig, Outcome, Recorded, dir_variable, env_config_dir};
use crate::installer;
use crate::integrity;
use crate::render::Deferred;
use crate::report::Style;
use crate::sandbox::{self, Plan};

mod ask;
mod hooks;
mod json;
mod managed;
pub(super) mod mcp;
mod opt_in;
mod preview;
#[cfg(target_os = "linux")]
mod publication;
mod refuse;
mod state;
mod summary;
#[cfg(test)]
mod tests;
mod unattended;

use refuse::{refuse_repin, refuse_writable_binary};

pub fn run(args: &InitArgs) -> Result<Code> {
    let dry_run = args.dry_run;
    let json = json::requested(args)?;
    let hooks_only = args.hooks_only;
    // A dry run is a list of what would be written: every line of it shows.
    let verbose = (args.verbose || dry_run) && !json;
    if args.managed.managed {
        managed::refuse_unless_person()?;
    }
    let home = Home::locate()?;
    #[cfg(target_os = "linux")]
    if let Some(action) = args.publication.as_deref() {
        return publication::run(&home, args, action);
    }
    #[cfg(target_os = "linux")]
    let _generation = integrity::publication::read(&home)?;
    let binary = crate::install::hook_binary()?;
    // The policy the declared control plane rendered (ADR-104), read and
    // linted. The re-pin review runs on it before it is written, so a
    // loosening in it still needs `--accept-widening` and a refusal leaves the
    // installed policy and its lock as they were; the sandboxes it grants are
    // the ones the binary is checked against.
    let control_plane = installer::authorized();
    let declared = installer::declared_policy(args.policy.as_deref(), dry_run, control_plane)?;
    refuse_writable_binary(&home, &binary, declared.as_deref())?;
    // A declared policy can replace the policy, never authorize unrelated
    // drift. Check the same baseline for preview and anchored publication.
    let baseline = (declared.is_some() && (dry_run || control_plane))
        .then(|| integrity::Checkpoint::take(&home))
        .transpose()?;
    // Why (operator 2026-11-24): the environment snapshot is part of what the
    // install trusts, so the control plane that renders the PATH records it in
    // this same transaction. A person at a terminal may too; every other
    // unattended run keeps the recorded snapshot (`unattended.rs`).
    let person = crate::terminal::person_for("openmoat init");
    let trusted = person || control_plane;
    let snapshot = state::search_path(&home)?;
    // In JSON the document is the output: the text is not printed.
    let mut out = if json {
        Deferred::quiet()
    } else {
        Deferred::default()
    };
    // Each file written, the backups and the lock: shown with `--verbose`.
    let mut detail = if verbose {
        Deferred::default()
    } else {
        Deferred::quiet()
    };
    let title = if dry_run {
        "what `openmoat init` would change (dry run)"
    } else {
        "protecting the agents on this machine"
    };
    writeln!(
        out,
        "{}\n",
        Style::detect().bold(&format!("OpenMoat {} · {title}", crate::VERSION))
    )?;
    if snapshot.is_none() {
        writeln!(
            out,
            "! environment      {} kept: this shell's PATH finds none of the programs \
             OpenMoat pins; run `openmoat init` from a normal shell to record a new one\n",
            home.environment_path().display()
        )?;
    }
    // Whether a lock existed before this run; `repin` below always leaves one.
    let repin = if dry_run {
        refuse::Repin::default()
    } else {
        refuse_repin(
            &home,
            declared.as_deref(),
            args.accept_widening,
            json,
            &mut out,
        )?
    };
    let lock_existed = repin.lock_existed;
    // No person over an existing lock: what the lock trusts stays (`unattended.rs`).
    // A person may run a binary the lock does not record yet: moving the hooks
    // to it is what `init` is for.
    let unattended = unattended::applies(lock_existed, person);
    let environment_changed =
        state::environment_changed(&home, snapshot.as_ref(), unattended, trusted);
    // The declared control plane installs an engine release, so moving the
    // hooks to its binary is its job; every other unattended run keeps the
    // recorded binary (ADR-104).
    if unattended && !control_plane {
        let recorded = crate::install::self_paths::recorded_binary(&home)?;
        unattended::refuse_other_binary(&recorded, &binary)?;
    }
    // Asked before anything is written, so declining everything changes nothing
    // but OpenMoat's own state directory.
    let hosts = choose_hosts(&home, args, &binary, declared.as_deref(), &mut out)?;

    if let Some(baseline) = baseline {
        baseline.verify(&home, &[])?;
    }
    if let Some(text) = declared.as_deref().filter(|_| !dry_run) {
        installer::install_declared_policy(&home, text, &mut detail)?;
    }
    let mut steps = summary::Steps {
        update: state::write(
            &home,
            dry_run,
            unattended,
            trusted,
            snapshot.as_ref(),
            &mut detail,
        )?,
        ..summary::Steps::default()
    };
    if !dry_run {
        home.ensure_approval_files()?;
        // Recorded before the files are written: every command from here on,
        // this one included, finds each agent where this shell says it is.
        record(&home, &hosts, unattended)?;
    }
    let mut files = Writers {
        out: &mut out,
        detail: &mut detail,
    };
    let mut installed = Vec::with_capacity(hosts.len());
    for host in hosts.iter().copied() {
        installed.push(install(
            &home, &binary, host, unattended, dry_run, &mut steps, &mut files,
        )?);
    }
    if !hooks_only {
        steps.changed |= sandboxes(
            &home,
            &binary,
            &hosts,
            declared.as_deref(),
            dry_run,
            &mut files,
        )?;
    }
    if args.managed.managed {
        managed::write(&home, &binary, &hosts, dry_run, files.out)?;
    }

    let mut lock = None;
    if dry_run {
        let detail = &mut *files.detail;
        writeln!(
            detail,
            "would lock             {}",
            home.lock_path().display()
        )?;
        if !hooks_only && args.mcp.mcp_proxy {
            let sandbox = args.mcp.sandbox();
            super::mcp::wrap_servers(&home, &binary, &hosts, &[], sandbox, true, detail)?;
        }
        writeln!(files.out, "dry run: nothing was written")?;
    } else {
        // The changed policy the person accepted, and no later one.
        if let Some(accepted) = &repin.policy {
            accepted.still_shown(&home)?;
        }
        let pins = integrity::HookPins::for_init(hooks_only, &hosts);
        let written = integrity::repin(&home, &binary, pins)?;
        writeln!(
            files.detail,
            "✔ lock             {} ({} files pinned)",
            home.lock_path().display(),
            written.entries.len()
        )?;
        if !hooks_only {
            let wrap = mcp::Wrap::of(args, unattended);
            mcp::servers(&home, &binary, wrap, &hosts, unattended, &mut files)?;
            hooks::record(&home, &binary, unattended, &mut files)?;
        }
        // The opt-in choices (ADR-106), last, for a person only; the lock then
        // pins what they wrote.
        if opt_in::asked(args, unattended) && opt_in::ask(&home, &binary, &hosts, files.out)? {
            integrity::repin(&home, &binary, integrity::HookPins::Adopt)?;
        }
        let backups = if hosts.is_empty() {
            0
        } else {
            backups(&home, &hosts, files.detail)?
        };
        summary::write(&home, &binary, &hosts, &steps, backups, verbose, files.out)?;
        lock = Some(written);
    }
    detail.finish()?;
    out.finish()?;
    if json {
        let run = json::Outcome {
            dry_run,
            hooks_only,
            steps: &steps,
            lock: lock.as_ref(),
            environment_changed,
        };
        json::print(&home, &binary, installed, &run)?;
    }
    Ok(Code::Ok)
}

/// What `init` prints: what every run shows, and the lines `--verbose` adds.
struct Writers<'a> {
    out: &'a mut Deferred,
    detail: &'a mut Deferred,
}

/// Install `host`'s hook, noting the steps it leaves to the person.
fn install(
    home: &Home,
    binary: &Path,
    host: Host,
    unattended: bool,
    dry_run: bool,
    steps: &mut summary::Steps,
    files: &mut Writers<'_>,
) -> Result<json::InstalledHost> {
    let prefix = if dry_run { "would" } else { "✔" };
    let config = unattended::config(home, host, unattended)?;
    let replaced = match config.layout {
        HookLayout::Owned(file) | HookLayout::Script(file) => {
            crate::install::owned::persons_file(&config, file)
        }
        HookLayout::Entries(_) | HookLayout::Plugin(_) | HookLayout::Yaml(_) => None,
    };
    let outcome = config.install(home, binary, dry_run)?;
    let verb = match outcome {
        Outcome::Installed => "installed",
        Outcome::Updated => "updated",
        Outcome::Unchanged => "unchanged",
    };
    steps.changed |= outcome != Outcome::Unchanged;
    let events: Vec<&str> = config.hooks.iter().map(|spec| spec.event).collect();
    writeln!(
        files.detail,
        "{prefix} {:<16} {} ({verb}: {} → {}{})",
        host.display_name(),
        config.settings_path.display(),
        events.join(", "),
        binary.display(),
        config.guard(binary).shell_args(host.id())
    )?;
    let backup_path = replaced
        .filter(|_| outcome != Outcome::Unchanged)
        .map(|backup| backup.display().to_string());
    if let Some(backup) = &backup_path {
        let verb = if dry_run { "would move" } else { "moved" };
        writeln!(
            files.out,
            "! {:<16} {verb} your own hook {} to {backup}: {} runs one file there, so yours does \
             not run while OpenMoat is installed; `openmoat uninstall` puts it back",
            host.display_name(),
            config.settings_path.display(),
            host.display_name()
        )?;
    }
    // The agent's own record of trusted hooks: after a change, or while it
    // does not trust the hook yet.
    let trust = crate::install::trust_note::after_install(host, outcome).or_else(|| {
        config
            .trust_warning()
            .and_then(|_| crate::install::trust_note::step(host))
    });
    if let Some(note) = trust {
        writeln!(
            files.detail,
            "{prefix} {:<16} next: {note}",
            host.display_name()
        )?;
        steps.trust.push((host.display_name(), note));
    }
    let done = json::Done {
        outcome: verb,
        changed: outcome != Outcome::Unchanged,
        backup_path,
        trust_note: trust,
    };
    Ok(json::InstalledHost::new(&config, done))
}

/// Which checks guard `init`'s re-pin of an existing lock.
#[derive(Debug, PartialEq, Eq)]
struct RepinChecks {
    /// Refuse when an agent is among the parent processes.
    agent: bool,
    /// Refuse when pinned files drifted.
    drift: bool,
}

/// The checks for an `init` that writes. A first install has no lock, so
/// nothing to re-pin, and stays open to scripts and the agent setting it up.
/// Over an existing lock an agent is always refused; without a terminal (a
/// script, CI, or a process detached from the agent that started it) drift
/// is refused too, while a person at a terminal re-pins over it as
/// documented, shown what drifted.
fn repin_checks(lock_exists: bool, interactive: bool, control_plane: bool) -> RepinChecks {
    RepinChecks {
        agent: lock_exists && !control_plane,
        drift: lock_exists && !interactive && !control_plane,
    }
}

/// The backups `init` made of `hosts`' files, and how to undo; how many.
fn backups(home: &Home, hosts: &[Host], out: &mut Deferred) -> Result<usize> {
    let recorded = Recorded::load(home)?;
    let mut backups = Vec::new();
    for host in hosts {
        for file in host_files(&HostConfig::for_host(home, *host)?) {
            let made = crate::install::backups(&file);
            backups.extend(made.into_iter().filter(|b| recorded.owns(b)));
        }
    }
    let backups: Vec<String> = backups.iter().map(|p| p.display().to_string()).collect();
    if backups.is_empty() {
        writeln!(
            out,
            "· backups          none: the agents had no files to back up"
        )?;
    } else {
        writeln!(out, "✔ backups          {}", backups.join(", "))?;
    }
    Ok(backups.len())
}

/// The hosts to set up: `--hosts` as given; else every host found, each confirmed
/// at the terminal (all of them with `--yes` or `--dry-run`, none without a
/// terminal, so a script never changes an agent's files unasked).
fn choose_hosts(
    home: &Home,
    args: &InitArgs,
    binary: &std::path::Path,
    declared: Option<&str>,
    out: &mut Deferred,
) -> Result<Vec<Host>> {
    if let Some(explicit) = &args.hosts {
        return supported(explicit.iter().copied(), out);
    }
    let mut found = Vec::new();
    for config in Host::ALL
        .into_iter()
        .filter_map(|h| HostConfig::for_init(home, h).ok())
    {
        if config.host_present() {
            found.push(config);
        } else if env_config_dir(config.host)?.is_some()
            && crate::install::location::custom(config.host)
                .is_none_or(openmoat_hosts::Locate::variables_are_the_hosts)
        {
            // The agent creates its directory on first start; say so instead of
            // leaving it out silently. The directory is not created here.
            let name = config.host.display_name();
            writeln!(
                out,
                "· {name}: {} is {}, which does not exist yet; start {name} once to create \
                 it, then run openmoat init again",
                dir_variable(config.host)?.0,
                config.dir().display()
            )?;
        }
    }
    let takes_hook = supported(found.iter().map(|c| c.host), out)?;
    found.retain(|c| takes_hook.contains(&c.host));
    let names: Vec<&str> = found.iter().map(|c| c.host.display_name()).collect();
    if found.is_empty() {
        writeln!(out, "· No agents found; pass --hosts to set one up")?;
        return Ok(Vec::new());
    }
    if args.yes || args.dry_run {
        return Ok(found.iter().map(|c| c.host).collect());
    }
    if !crate::terminal::interactive() {
        writeln!(
            out,
            "! OpenMoat found {}; none changed without a terminal: run `openmoat init` \
             in a terminal to choose, or `openmoat init --yes` to set up all of them",
            names.join(", ")
        )?;
        return Ok(Vec::new());
    }
    // The sandbox settings the policy `init` keeps or installs gives each agent.
    let plan = sandbox_plan(home, binary, declared).ok();
    let asking = ask::Asking {
        plan: plan.as_ref(),
        verbose: args.verbose,
        every_agent: args.mcp.mcp_proxy,
    };
    let chosen = ask::ask(home, &found, binary, &asking, out)?;
    if chosen.is_empty() {
        writeln!(out, "· No agent accepted; no agent's files were changed")?;
    }
    Ok(chosen)
}

/// `hosts` but those whose version on the search path does not take OpenMoat's
/// hook (OpenCode before 1.3.4), each named with why it is not set up: a hook it does not
/// load would be pinned and reported as protecting nothing.
fn supported(hosts: impl Iterator<Item = Host>, out: &mut Deferred) -> Result<Vec<Host>> {
    let mut kept = Vec::new();
    for host in hosts {
        match crate::install::host_version::unsupported(host) {
            Some(why) => writeln!(out, "· {:<16} not set up: {why}", host.display_name())?,
            None => kept.push(host),
        }
    }
    Ok(kept)
}

/// Every file `init` may change for `config`'s host: its hook file, its
/// sandbox file beside it when that is another file (Codex's `config.toml`,
/// Cursor's `sandbox.json`), and its other hook files (OpenClaw's plugin).
fn host_files(config: &HostConfig) -> Vec<PathBuf> {
    let mut files = vec![config.settings_path.clone()];
    let spec = config.host.spec();
    if let (Some(sandbox), Some(install)) = (&spec.sandbox, &spec.install)
        && sandbox.file != install.config_file
    {
        files.push(config.settings_path.with_file_name(sandbox.file));
    }
    files.extend(config.extra_files());
    files
}

/// Record where each of `hosts` keeps its configuration, so later commands
/// find it without this shell's environment (`hosts.json`, pinned by the lock);
/// `unattended`, a recorded host keeps its record.
fn record(home: &Home, hosts: &[Host], unattended: bool) -> Result<()> {
    let mut recorded = Recorded::load(home)?;
    for host in hosts {
        let config = HostConfig::for_init(home, *host)?;
        unattended::record(&mut recorded, &config, unattended);
    }
    recorded.save(home)
}

/// The sandbox plan for the `declared` policy `init --policy` writes, else the
/// policy in place, else the default one `init` would install.
fn sandbox_plan(home: &Home, binary: &std::path::Path, declared: Option<&str>) -> Result<Plan> {
    let policy = if let Some(text) = declared {
        Policy::parse(text)?
    } else if home.policy_path().exists() {
        home.load_policy()?
    } else {
        Policy::parse(DEFAULT_POLICY)?
    };
    Plan::for_binary(home, &policy, binary)
}

/// Standard tier (ADR-018): each selected host's own sandbox, configured from
/// the policy. A policy that does not lint is reported, not fatal, so `init`
/// can still repair hooks; `moat sandbox sync` writes the sandboxes later.
/// Whether a sandbox changed.
fn sandboxes(
    home: &Home,
    binary: &std::path::Path,
    hosts: &[Host],
    declared: Option<&str>,
    dry_run: bool,
    files: &mut Writers<'_>,
) -> Result<bool> {
    let prefix = if dry_run { "would" } else { "✔" };
    let selected: Vec<Host> = sandbox::install::hosts()
        .filter(|h| hosts.contains(h))
        .collect();
    if selected.is_empty() {
        return Ok(false);
    }
    let plan = match sandbox_plan(home, binary, declared) {
        Ok(plan) => plan,
        Err(e) => {
            writeln!(files.out, "✗ sandbox          not written: {e:#}")?;
            return Ok(false);
        }
    };
    let out = &mut *files.detail;
    let mut any = false;
    for host in selected {
        let changed = sandbox::install::write(home, host, &plan, dry_run)?;
        any |= changed;
        if let Some(note) = sandbox::install::unavailable(host) {
            if changed {
                writeln!(
                    out,
                    "{prefix} {:<16} {}",
                    host.display_name(),
                    sandbox::install::old_sandbox_removed(host)
                )?;
            }
            writeln!(out, "· {:<16} {note}", host.display_name())?;
            continue;
        }
        let verb = if changed { "updated" } else { "unchanged" };
        let report = sandbox::install::report(host, &plan);
        writeln!(
            out,
            "{prefix} {:<16} {} (sandbox {verb}; {} stricter, {} wider than the policy: `openmoat sandbox show`)",
            host.display_name(),
            sandbox::install::settings_path(home, host)?.display(),
            report.losses.len(),
            report.allowances.len()
        )?;
    }
    Ok(any)
}
