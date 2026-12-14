//! `moat doctor`: verify the installation and, from a terminal, accept changes.

use std::path::Path;

use anyhow::Result;
use openmoat_audit::{ChainReport, Store};
use openmoat_core::Policy;

use crate::cli::{DoctorArgs, Format};
use crate::exit::Code;
use crate::home::Home;
use crate::integrity::{self, Lock};
use crate::protection;
use crate::render::Deferred;
use crate::report::{Mark, Row};
use human::Place;
use rows::Report;

mod accept;
mod bundle;
mod foreign_hooks;
mod hook_failures;
mod hooks;
mod human;
mod json;
mod kernel;
mod mcp;
mod rows;
mod sandboxes;
mod signing;
mod state_files;
mod unattended;
mod warnings;

/// What a check is about, so accepting changes clears exactly the problems a
/// re-pin fixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Area {
    State,
    Policy,
    Lock,
    Binary,
    Environment,
    Hook,
    Sandbox,
    Audit,
    Service,
    Mcp,
    /// The foreign-hook ledger (ADR-109).
    Hooks,
}

/// The `moat doctor` line for the proxy user service (`moat proxy install`,
/// #272). A missing service is silent (opt-in); a drift-blocked or
/// crash-looping service is a problem, as is a service file that is not the
/// one `moat proxy install` wrote; a running one is a check.
fn service(report: &mut Report, home: &Home) {
    for (ok, text) in super::proxy::service_lines(home) {
        report.line(Area::Service, ok, text);
    }
    // The approvals listener's service (`openmoat approvals install`, ADR-094).
    for (ok, text) in super::approvals::service_lines(home) {
        report.line(Area::Service, ok, text);
    }
}

pub fn run(args: &DoctorArgs) -> Result<Code> {
    let home = Home::locate()?;
    #[cfg(target_os = "linux")]
    let _generation = crate::integrity::publication::read(&home)?;
    let binary = crate::install::hook_binary()?;
    let as_json = args.format == Format::Json;
    let mut report = Report::new(if as_json || args.bundle.is_some() {
        Deferred::quiet()
    } else {
        Deferred::default()
    });

    report.line(
        Area::State,
        home.exists(),
        format!("state directory  {}", home.root().display()),
    );
    let policy = policies(&mut report, &home);
    if let Some(update) = crate::upgrade::available(&home) {
        report.warn_as(
            &format!("policy update    {update}: `openmoat policy upgrade` shows them and asks"),
            Row::new(Mark::Attention, "Policy", format!("{update} to review"))
                .fix("openmoat policy upgrade"),
        );
    }
    unattended::lines(&mut report, &home, policy.as_ref());
    let lock = load_lock(&mut report, &home);
    let drift = lock
        .as_ref()
        .map(|lock| verify_lock(&mut report, &home, lock, &binary))
        .unwrap_or_default();
    environment(&mut report, &home);
    state_files::rows(&mut report, &home);
    let hook_files = hooks::hooks(&mut report, &home, &binary)?;
    if let Some(lock) = &lock {
        hooks::pins(&mut report, lock, &home, &hook_files);
        mcp::lines(&mut report, &home, lock, &binary);
        foreign_hooks::lines(&mut report, &home, lock, &binary);
    }
    if let Some(policy) = &policy {
        sandboxes::sandboxes(
            &mut report,
            &home,
            policy,
            lock.as_ref(),
            &binary,
            args.verbose,
        );
    }
    service(&mut report, &home);
    let open = warnings::tiocsti_open(&home, &binary)?;
    let tiocsti = warnings::tiocsti(open, warnings::legacy_tiocsti().as_deref());
    let hangs = warnings::hangs(&home, crate::time::now_ms());
    let undecided = Store::open_read_only(&home.audit_path())
        .ok()
        .and_then(|store| warnings::kernel_errors(&store, crate::time::now_ms()));
    let linux = cfg!(target_os = "linux");
    let state = policy
        .as_ref()
        .and_then(|policy| warnings::state_in_grant(&home, policy, linux));
    let macos = warnings::old_macos(crate::os_version::macos().as_deref());
    let network = super::run::port_only_network();
    let project = policy
        .as_ref()
        .and_then(|policy| warnings::project_open(&home, policy));
    let alias = warnings::alias_hooks(&home, &binary);
    let expiring = warnings::grant_expiry(&home, crate::time::now_ms());
    let keys = warnings::key_modes(&home);
    for warning in [
        tiocsti, hangs, undecided, state, macos, network, project, expiring,
    ]
    .into_iter()
    .flatten()
    .chain(alias)
    .chain(keys)
    {
        report.warn(&warning);
    }
    report.note(&warnings::relay_token());
    report.note(warnings::RENAMED);
    if let Some(note) = crate::os_version::wsl_note() {
        report.note(&note);
    }
    // Loaded when a session starts here, where no `ConfigChange` fires.
    for warning in crate::project_settings::warnings_here(&home) {
        let name = warning.host.display_name();
        report.warn(&format!("{name:<16} project settings {}", warning.text));
    }
    for warning in crate::project_settings::other_hooks::warnings_here(&home) {
        let name = warning.host.display_name();
        report.warn(&format!("{name:<16} other hook {}", warning.text));
    }
    // OpenMoat's hook where an administrator's hooks live (ADR-098).
    for row in crate::managed::doctor_rows(&home, &binary) {
        match row {
            crate::managed::Row::Note(text) => report.note(&text),
            crate::managed::Row::Warn(text) => report.warn(&text),
        }
    }
    // The opt-in choices of `init` (ADR-106): a decoy touched, sandboxed start.
    for row in crate::opt_in::rows(&home, crate::time::now_ms()) {
        if row.attention {
            report.warn(&row.doctor_line());
        } else {
            report.note(&row.doctor_line());
        }
    }
    // Run by the agent's own git when a session starts, before any hook.
    for warning in crate::project_settings::git_config::warnings_here() {
        report.warn(&format!("{:<16} git config {warning}", "Repository"));
    }
    let strict = policy.as_ref().is_some_and(Policy::sandbox_strict);
    protections(&mut report, &home, &binary, strict)?;
    mcp::servers(&mut report, &home, &binary);
    let boundary = protection::run_boundary(&home, &binary);
    if let Some(boundary) = &boundary {
        let text = format!("run boundary     {}", boundary.describe());
        report.line(Area::Sandbox, boundary.met, text);
    }
    // Which tier a plain `openmoat run` starts here (ADR-080); Linux only.
    let strict = boundary.as_ref().map(|b| b.by.as_str());
    match super::run::tier_row(strict) {
        Some((true, text)) => report.warn(&text),
        Some((false, text)) => report.line(Area::Sandbox, true, text),
        None => {}
    }
    kernel::rows(&mut report, args.verbose);
    if let Some(policy) = &policy {
        let hosts = crate::mcp::set_up_hosts(&home, &binary);
        let names = super::run::withheld_names(policy, &hosts);
        let line = super::run::withheld_line(&names, policy, strict);
        report.note_at(&line, Place::OpenMoat);
    }
    match home
        .open_audit()
        .and_then(|store| Ok(store.verify_chain()?))
    {
        Ok(chain) => audit_line(&mut report, &chain),
        Err(e) => report.line(Area::Audit, false, format!("audit log        {e:#}")),
    }
    // A key that is there but cannot be used: every write is refused, so say
    // why (ADR-101). A mode others may read is `key_modes`' row.
    if let Err(e) = crate::audit_key::read(&home)
        && crate::key_file::problem(&crate::audit_key::path(&home)).is_none()
    {
        report.line(Area::Audit, false, format!("audit key        {e:#}"));
    }
    // No key over a log with events is a problem even where the database's
    // own mark says nothing is keyed: whoever can write the database can move
    // that mark.
    if crate::audit_key::missing_over_events(&home) {
        report.line(
            Area::Audit,
            false,
            format!(
                "audit key        none at {}, while the audit log holds events: nothing more is \
                 recorded. Put the key back, or move the log aside and run `openmoat init`",
                crate::audit_key::path(&home).display()
            ),
        );
    }
    if let Some(last) = crate::anchor::Last::load(&home) {
        let text = format!(
            "audit anchor     last made {} (event {}) in {}",
            crate::time::timestamp(last.anchored_ms),
            last.event,
            last.to
        );
        report.note_at(&text, Place::OpenMoat);
    }
    signing::lines(&mut report, &home);
    if !as_json && args.bundle.is_none() {
        let agents = std::mem::take(&mut report.agents);
        human::sections(&mut report, &agents, args.verbose);
    }
    if args.accept {
        let intact = drift.is_empty() && lock.is_some();
        let state = accept::State {
            policy_lints: policy.is_some(),
            intact,
            accept_widening: args.accept_widening,
        };
        accept::run(&mut report, &home, &binary, &state)?;
    }
    if let Some(path) = &args.bundle {
        return bundle::write(&home, &binary, &report.rows, path, args.bundle_events);
    }
    if as_json {
        return json::finish(&report.rows, report.problems.len());
    }
    finish(report, args.verbose)
}

/// Each agent's protection level, its limit and its known gaps; the text
/// output shows the level in its `Agents` section, the rest with `--verbose`.
/// Under `sandbox.strict: true` (`strict`), an agent whose hook fails open is
/// a problem: the guard denies its calls outside `openmoat run` (ADR-149).
fn protections(report: &mut Report, home: &Home, binary: &Path, strict: bool) -> Result<()> {
    let agents = protection::report(home, binary)?;
    hook_failures::rows(report, &agents, strict);
    for agent in &agents {
        if let Some(line) = crate::install::trust_note::protection_line(agent) {
            report.note(&line);
            if let Some(limit) = agent.limit {
                // Shown under the agent's row (`report::agent_table`).
                let text = format!("{:<16} limit: {limit}", agent.name);
                report.warn_at(&text, Place::Details);
            }
            report.note(&format!("{:<16} known gaps: {}", agent.name, agent.gaps));
        }
        // The text output shows it under the agent's row
        // (`report::fails_open_rows`); `--format json` has it as a note.
        if let Some(line) = agent
            .hook_failure
            .as_ref()
            .and_then(protection::Failure::line)
        {
            report.note(&format!("{:<16} {line}", agent.name));
        }
        // Below the level the policy requires, every call is denied (ADR-064):
        // a problem, shown under the agent's row (`report::agent_table`).
        if let Some(required) = &agent.required {
            let head = format!("required: {} ({})", required.label(), required.by);
            match (&required.missing, &required.fix) {
                (Some(missing), Some(fix)) => {
                    let detail = format!("{head}, not met: {missing}; to meet it, {fix}");
                    let row = Row::new(Mark::Broken, agent.name, detail.clone());
                    let text = format!("{:<16} {detail}", agent.name);
                    report.line_as(Area::Hook, false, text, Place::Details, row);
                }
                _ => report.note(&format!("{:<16} {head}, met", agent.name)),
            }
        }
    }
    report.agents = agents;
    Ok(())
}

/// The policy line and, in a project with one, the repository policy line;
/// the policy when it lints.
fn policies(report: &mut Report, home: &Home) -> Option<Policy> {
    let policy = match home.load_policy() {
        Ok(policy) => {
            let (deny, allow, review) = policy.rule_count();
            report.line_as(
                Area::Policy,
                true,
                format!("policy           lints ({deny} deny, {allow} allow, {review} review)"),
                Place::OpenMoat,
                Row::new(
                    Mark::Ok,
                    "Policy",
                    format!("{deny} deny · {allow} allow · {review} review rules"),
                ),
            );
            Some(policy)
        }
        Err(e) => {
            report.line(Area::Policy, false, format!("policy           {e:#}"));
            None
        }
    };
    match crate::repo::summary(home) {
        Ok(Some(line)) => report.note_at(&format!("repo policy      {line}"), Place::OpenMoat),
        Ok(None) => {}
        Err(e) => report.line(
            Area::Policy,
            false,
            format!("repo policy      {e:#}; every call in this project is denied"),
        ),
    }
    policy
}

/// The lock, or the line saying why there is none.
fn load_lock(report: &mut Report, home: &Home) -> Option<Lock> {
    let lock_path = home.lock_path();
    match Lock::load(&lock_path) {
        Ok(lock) => Some(lock),
        Err(_) if !lock_path.exists() => {
            report.line(
                Area::Lock,
                false,
                "lock             missing; run `openmoat init`".to_owned(),
            );
            None
        }
        Err(e) => {
            report.line(Area::Lock, false, format!("lock             {e:#}"));
            None
        }
    }
}

/// The lock lines: what drifted, and whether the lock pins this binary;
/// returns the drift.
fn verify_lock(
    report: &mut Report,
    home: &Home,
    lock: &Lock,
    binary: &Path,
) -> Vec<integrity::Drift> {
    let drift = lock.verify();
    if drift.is_empty() {
        report.line(
            Area::Lock,
            true,
            format!(
                "lock             {} files pinned, all intact",
                lock.entries.len()
            ),
        );
    }
    for d in &drift {
        report.line(Area::Lock, false, format!("lock             {d}"));
    }
    // Only the guard runs from the lock's binary; a person's `doctor` there
    // checks it the same way (ADR-071).
    let own = integrity::binary::check(home, lock);
    match (own.deny_reason(), own.note()) {
        (Some(reason), _) => report.line(Area::Binary, false, format!("binary           {reason}")),
        (None, Some(note)) => report.warn(&format!("binary           {note}")),
        (None, None) => {}
    }
    if let Some(warning) = warnings::alias_lock(&lock.binary, binary) {
        report.warn(&warning);
    } else if lock.binary != binary.to_string_lossy() {
        report.line(
            Area::Binary,
            false,
            format!(
                "binary           lock expects {}, running {}; run `openmoat init`",
                lock.binary,
                binary.display()
            ),
        );
    }
    drift
}

/// The search-path snapshot line.
fn environment(report: &mut Report, home: &Home) {
    match crate::environment::Snapshot::load(&home.environment_path()) {
        Ok(snapshot) => report.line(
            Area::Environment,
            true,
            format!(
                "environment      {} dirs, {} programs pinned",
                snapshot.path.len(),
                snapshot.programs.len()
            ),
        ),
        Err(e) => report.line(
            Area::Environment,
            false,
            format!("environment      {e:#}; run `openmoat init`"),
        ),
    }
}

/// The closing line, the output and the exit code.
fn finish(mut report: Report, verbose: bool) -> Result<Code> {
    human::footer(&mut report, verbose);
    let healthy = report.problems.is_empty();
    report.out.finish()?;
    Ok(if healthy { Code::Ok } else { Code::Usage })
}

/// The audit log line: event count and whether the hash chain holds.
fn audit_line(report: &mut Report, chain: &ChainReport) {
    if let Some(broken) = &chain.broken {
        report.line(
            Area::Audit,
            false,
            format!(
                "audit log        hash chain broken at event {}: {}; keep the file as evidence",
                broken.id,
                broken.kind.describe()
            ),
        );
        return;
    }
    report.line(
        Area::Audit,
        true,
        format!(
            "audit log        {} events, hash chain intact",
            chain.events
        ),
    );
    // Shown without --verbose: the head is what a person records elsewhere.
    if let Some(head) = &chain.head {
        report.note_at(
            &format!(
                "audit log        head {head}; record it elsewhere (`openmoat audit anchor`), then `openmoat audit verify --against` it later"
            ),
            Place::OpenMoat,
        );
    }
    if chain.unchained > 0 {
        report.note_at(
            &format!(
                "audit log        {} events written before the hash chain existed are not covered",
                chain.unchained
            ),
            Place::OpenMoat,
        );
    }
    // Events before the audit key (ADR-101) verify by their hashes only, which
    // whoever can write the file can recompute.
    let before_key = chain
        .events
        .saturating_sub(chain.unchained)
        .saturating_sub(chain.keyed);
    if chain.keyed_after.is_some() {
        let older = if before_key > 0 {
            format!(
                "; {before_key} written before the key existed are checked by their hashes only"
            )
        } else {
            String::new()
        };
        report.note_at(
            &format!(
                "audit log        {} events carry the audit key's MAC{older}",
                chain.keyed
            ),
            Place::OpenMoat,
        );
    }
}
