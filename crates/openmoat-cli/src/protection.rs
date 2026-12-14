//! Each agent's protection level, as `moat status`, `moat doctor` and the home
//! screen report it. It is derived only from checks moat already makes: the
//! hook's state and, for the hosts OpenMoat configures a sandbox for, whether
//! that sandbox is in place and matches the policy. The level a policy
//! requires of an agent, and the guard's deny below it, are in [`required`].

use std::path::Path;

use anyhow::Result;
use openmoat_core::Policy;
use openmoat_hosts::Host;
use serde::Serialize;

use crate::home::Home;
use crate::install::{HookState, HostConfig, Recorded};
use crate::integrity::{Drift, Lock};
use crate::sandbox::{Plan, install as host_sandbox};

pub mod hook_failure;
pub mod os_sandbox;
pub mod required;

pub use hook_failure::Failure;
pub use os_sandbox::OsSandbox;
pub use required::Required;

/// How much of the policy is enforced for one agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Level {
    /// The hook is installed and current, and the generated sandbox matches the policy.
    HookAndOsSandbox,
    /// The hook is installed and current, but no OS sandbox from OpenMoat is in force.
    HookOnly,
    /// The hook is missing, stale or unreadable.
    NotProtected,
    /// The agent is on this machine, but `moat init` left it out.
    NotSetUp,
    /// The agent's configuration directory does not exist.
    NotFound,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Self::HookAndOsSandbox => "hook + OS sandbox",
            Self::HookOnly => "hook only",
            Self::NotProtected => "not protected",
            Self::NotSetUp => "not set up",
            Self::NotFound => "host not found",
        }
    }

    /// Whether the hook applies the policy to the agent's calls.
    pub fn hooked(self) -> bool {
        matches!(self, Self::HookAndOsSandbox | Self::HookOnly)
    }
}

/// One agent's protection level, why it is not higher, and what it never covers.
#[derive(Debug, Serialize)]
pub struct Protection {
    pub host: &'static str,
    pub name: &'static str,
    pub level: Level,
    /// Why the level is `hook-only` or `not-protected`.
    pub reason: Option<String>,
    /// What the hook and sandbox do not cover for this agent
    /// ([`HostSpec::gaps`](openmoat_hosts::HostSpec::gaps)).
    pub gaps: &'static str,
    /// The limit a person must not miss, printed on its own line
    /// ([`HostSpec::limit`](openmoat_hosts::HostSpec::limit)).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<&'static str>,
    /// The level the policy for the current directory requires of this
    /// agent, and whether it meets it (ADR-064); `None` when nothing is
    /// required or the agent is not on this machine.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<Required>,
    /// How an agent at `hook only`, which OpenMoat writes no sandbox for here,
    /// can get one (ADR-076).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_sandbox: Option<OsSandbox>,
    /// The protection score (ADR-108 §2) of the agent as it starts when its
    /// name is typed here, for an agent at `hook only` that OpenMoat writes no
    /// sandbox for: 0 for the hook alone, `openmoat run`'s planned score with
    /// a sandboxed-start shim this shell finds (ADR-108 §8).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<Score>,
    /// What the agent does with a call when the hook fails, for an agent
    /// whose hook is installed (ADR-079); `fails_open` names the cases in
    /// which the call runs unchecked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook_failure: Option<Failure>,
}

/// An agent's protection score, and whether sandboxed start brings it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Score {
    /// 0 to 100.
    pub points: u32,
    /// Typing the agent's name starts it in `openmoat run` (a shim).
    pub sandboxed_start: bool,
    /// The real agent passed the weekly job's confined run on this system
    /// (its spec's `weekly.confined_run_checked`, ADR-136).
    pub confined_run_checked: bool,
}

impl Score {
    /// The words the `Agents` rows add: `protection 0/100`.
    pub fn words(self) -> String {
        if self.sandboxed_start {
            format!("protection {}/100 with sandboxed start", self.points)
        } else {
            format!("protection {}/100", self.points)
        }
    }
}

impl Protection {
    /// Whether the agent meets the level the policy requires of it, or none is.
    pub fn meets_required(&self) -> bool {
        self.required.as_ref().is_none_or(|r| r.met)
    }

    /// `<level>[: <reason>]`, or `None` for an agent not set up or not found,
    /// which the hook lines already report.
    pub fn summary(&self) -> Option<String> {
        if matches!(self.level, Level::NotSetUp | Level::NotFound) {
            return None;
        }
        Some(match &self.reason {
            Some(reason) => format!("{}: {reason}", self.level.label()),
            None => self.level.label().to_owned(),
        })
    }
}

/// What every agent's level is worked out from, read once per report.
struct Inputs {
    plan: Option<Plan>,
    lock: Option<Lock>,
    recorded: Recorded,
    /// The policy for the current directory, repository policy included,
    /// whose `require:` the report shows.
    policy: Option<Policy>,
    /// What `openmoat run` can do here, found for the first agent that needs it.
    run_here: std::cell::OnceCell<os_sandbox::RunHere>,
    /// The planned score of a plain `openmoat run` here and the agents whose
    /// shim this shell finds first, found for the first agent that needs them.
    started: std::cell::OnceCell<(Option<u32>, Vec<String>)>,
}

impl Inputs {
    fn load(home: &Home) -> Self {
        Self {
            run_here: std::cell::OnceCell::new(),
            started: std::cell::OnceCell::new(),
            plan: home
                .load_policy()
                .ok()
                .and_then(|p| Plan::new(home, &p).ok()),
            lock: Lock::load(&home.lock_path()).ok(),
            recorded: Recorded::load(home).unwrap_or_default(),
            policy: policy_here(home),
        }
    }
}

/// Every requirement in force in the current directory
/// ([`required::policy_in`]), or the user policy's alone when the repository
/// policy cannot be read (`doctor` reports it; every call there is denied).
fn policy_here(home: &Home) -> Option<Policy> {
    let merged = crate::context::eval_context(home, None, None)
        .and_then(|ctx| required::policy_in(home, &ctx));
    merged.or_else(|_| home.load_policy()).ok()
}

/// The state of `require.run: full-boundary` in the current directory, or
/// `None` when no policy in force asks for it (ADR-077).
pub fn run_boundary(home: &Home, binary: &Path) -> Option<required::Boundary> {
    let policy = policy_here(home)?;
    required::Boundary::of(
        &policy,
        crate::commands::run_full_boundary_gap(home.root()),
        || {
            let cwd = std::env::current_dir().ok();
            crate::mcp::status::failed_requirement(home, binary, cwd.as_deref())
        },
    )
}

/// Every supported agent's protection, in [`Host::ALL`] order.
pub fn report(home: &Home, binary: &Path) -> Result<Vec<Protection>> {
    let inputs = Inputs::load(home);
    Host::ALL
        .into_iter()
        .map(|host| protection(home, binary, &inputs, host))
        .collect()
}

/// One agent's protection, as [`report`] has it.
pub fn of_host(home: &Home, binary: &Path, host: Host) -> Result<Protection> {
    protection(home, binary, &Inputs::load(home), host)
}

fn protection(home: &Home, binary: &Path, inputs: &Inputs, host: Host) -> Result<Protection> {
    let config = HostConfig::for_host(home, host)?;
    // A version that does not load OpenMoat's hook (OpenCode before 1.3.4).
    let unsupported = config
        .host_present()
        .then(|| crate::install::host_version::unsupported(host))
        .flatten();
    let (level, reason) = match unsupported {
        Some(why) => (Level::NotProtected, Some(why)),
        None => level(
            &config.state(binary),
            config.host_present(),
            inputs.recorded.skipped(host),
            || {
                crate::project_settings::system::switched_off(host, &config.settings_path)
                    .or_else(|| {
                        crate::project_settings::switched_off(
                            host,
                            config.dir(),
                            &config.settings_path,
                        )
                    })
                    .map(|off| format!("hook turned off by {off}"))
                    .or_else(|| crate::project_settings::replaced_here(host, &config.settings_path))
                    .or_else(|| {
                        crate::heartbeat::check(home, &config)
                            .and_then(|loaded| crate::heartbeat::not_loaded(host, &loaded))
                    })
            },
            || sandbox(home, host, inputs.plan.as_ref(), inputs.lock.as_ref()),
        ),
    };
    let required = inputs
        .policy
        .as_ref()
        .filter(|_| level != Level::NotFound)
        .and_then(|p| p.required_for(Some(host.id())))
        .map(|requirement| Required::of(host, level, &requirement));
    let os_sandbox = (level == Level::HookOnly && !writes_sandbox(host))
        .then(|| {
            let here = inputs.run_here.get_or_init(os_sandbox::RunHere::detect);
            os_sandbox::of(home, host, here)
        })
        .transpose()?;
    let score = (level == Level::HookOnly && !writes_sandbox(host)).then(|| {
        let (run, shimmed) = inputs.started.get_or_init(|| started(home));
        let sandboxed_start = shimmed.iter().any(|id| id == host.id());
        Score {
            points: run.filter(|_| sandboxed_start).unwrap_or(0),
            sandboxed_start,
            confined_run_checked: openmoat_hosts::Runner::this_system()
                .is_some_and(|r| host.spec().weekly.confined_run_checked.on(r)),
        }
    });
    // Asked only of an agent whose hook is in place: whether its version
    // reads the flag that blocks a failed hook can take a `--version` run,
    // and the flag must be on OpenMoat's entry too, as the guard asks under
    // strict mode (`hook_failure::blocks_here`).
    let hook_failure = level
        .hooked()
        .then(|| hook_failure::of(host, hook_failure::blocks_here(&config)));
    Ok(Protection {
        host: host.id(),
        name: host.display_name(),
        level,
        reason,
        gaps: host.spec().gaps,
        limit: host.spec().limit,
        required,
        os_sandbox,
        score,
        hook_failure,
    })
}

/// The planned score of a plain `openmoat run` here, and the ids of the
/// agents whose sandboxed-start shim this shell's `PATH` finds first.
fn started(home: &Home) -> (Option<u32>, Vec<String>) {
    let path = crate::environment::absolute_search_path();
    let shimmed = crate::start::report(home, &path)
        .unwrap_or_default()
        .into_iter()
        .filter(|(_, starts)| *starts == crate::start::Starts::Sandboxed)
        .map(|(shim, _)| shim.host)
        .collect::<Vec<_>>();
    let run = if shimmed.is_empty() {
        None
    } else {
        crate::commands::run_default_score()
    };
    (run, shimmed)
}

/// The row for `host`, which OpenMoat found but cannot hook (`moat status`
/// and `moat doctor`'s "found" rows), on how to reach an OS sandbox.
pub fn os_sandbox_line(home: &Home, host: Host) -> Result<String> {
    Ok(os_sandbox::of(home, host, &os_sandbox::RunHere::detect())?.line())
}

/// Whether OpenMoat puts an OS sandbox from the host's own settings around
/// `host`'s commands on this system, from its spec alone: it writes one for
/// the host, and the host can run it here.
pub(crate) fn writes_sandbox(host: Host) -> bool {
    host_sandbox::format(host).is_some() && host_sandbox::unavailable(host).is_none()
}

/// The level from the hook's state, the agent's presence, whether `moat init`
/// skipped it, and (read only when the hook is installed) why the installed
/// hook does not run (the agent's own settings turn it off, or its plugin has
/// not loaded though the agent ran, ADR-042) and its sandbox check.
fn level(
    hook: &HookState,
    present: bool,
    skipped: bool,
    not_running: impl FnOnce() -> Option<String>,
    sandbox: impl FnOnce() -> Result<(), String>,
) -> (Level, Option<String>) {
    let not_protected = |why: &str| (Level::NotProtected, Some(why.to_owned()));
    match hook {
        HookState::Installed => match not_running() {
            Some(why) => (Level::NotProtected, Some(why)),
            None => match sandbox() {
                Ok(()) => (Level::HookAndOsSandbox, None),
                Err(why) => (Level::HookOnly, Some(why)),
            },
        },
        HookState::Missing if !present => (Level::NotFound, None),
        HookState::Missing if skipped => (Level::NotSetUp, None),
        HookState::Missing => not_protected("hook missing"),
        HookState::Stale { .. } => not_protected("hook out of date"),
        HookState::Unreadable(_) => not_protected("hook file unreadable"),
        HookState::Unapproved(_) => not_protected("hook not approved by the agent"),
        HookState::FailsOpen(_) => not_protected("hook runs the call when it fails"),
        HookState::TurnedOff(_) => not_protected("hook turned off in its entry"),
    }
}

/// [`os_sandboxed`] as the guard reads it: kept in `sandboxed.json` in the
/// state directory under the digest of `policy.lock`. The lock pins the policy
/// and every host's sandbox settings, and the guard has verified them against
/// it before deciding (a drifted pin denies the call), so while the lock is the
/// same the answer is too; a changed policy or sandbox re-pins the lock, which
/// makes the next call work it out again. Working it out compiles the policy's
/// sandbox plan (tens of milliseconds), which a session that runs many scripts
/// it wrote would otherwise pay on every call. The agent cannot write the state
/// directory (`kernel-self`); a file that cannot be read or written only means
/// the answer is worked out again.
///
/// The lock alone is not the whole key: `drifted` is the drift the guard
/// decides through (`integrity/relaxed.rs`), which leaves the lock as it was.
/// One such setting, Claude Code's `permissions.blockReadsOutsideWorkingDirectories`,
/// is part of the answer, so the drifted files' bytes are in the key too.
pub fn os_sandboxed_by_lock(home: &Home, host: Host, drifted: &[Drift]) -> bool {
    if !writes_sandbox(host) {
        return false;
    }
    let Ok(lock) = std::fs::read(home.lock_path()) else {
        return os_sandboxed(home, host);
    };
    // Bytes the check did not keep cannot be keyed: work the answer out.
    let Some(drift) = home.kept().drift_digest(drifted) else {
        return os_sandboxed(home, host);
    };
    let mut digest = crate::integrity::sha256_hex(&lock);
    if !drift.is_empty() {
        digest = format!("{digest}+{drift}");
    }
    let path = home.root().join("sandboxed.json");
    let mut kept: SandboxedByLock = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .filter(|k: &SandboxedByLock| k.lock == digest)
        .unwrap_or_else(|| SandboxedByLock {
            lock: digest,
            hosts: std::collections::BTreeMap::new(),
        });
    if let Some(known) = kept.hosts.get(host.id()) {
        return *known;
    }
    let answer = os_sandboxed(home, host);
    kept.hosts.insert(host.id().to_owned(), answer);
    if let Ok(bytes) = serde_json::to_vec(&kept) {
        let _ = crate::home::write_private(&path, &bytes);
    }
    answer
}

/// `sandboxed.json`: [`os_sandboxed`] per host id, for the lock whose digest
/// it names.
#[derive(serde::Serialize, serde::Deserialize)]
struct SandboxedByLock {
    lock: String,
    hosts: std::collections::BTreeMap<String, bool>,
}

/// Whether OpenMoat's OS sandbox runs `host`'s shell commands here: the host
/// has one (its spec), it applies on this OS, and its settings are in place
/// and match the policy and the lock, as `status` reports `hook + OS sandbox`.
/// The guard reads it through [`os_sandboxed_by_lock`], only for a call that
/// runs code its session wrote (`session_code.rs`) and, while the policy
/// requires a level, for every call ([`required::in_force`]).
pub fn os_sandboxed(home: &Home, host: Host) -> bool {
    if !writes_sandbox(host) {
        return false;
    }
    let plan = home
        .load_policy()
        .ok()
        .and_then(|p| Plan::new(home, &p).ok());
    let lock = Lock::load(&home.lock_path()).ok();
    sandbox(home, host, plan.as_ref(), lock.as_ref()).is_ok()
}

/// `Ok` when OpenMoat's sandbox for `host` is in place and matches the policy;
/// otherwise which of it is missing, off or drifted.
fn sandbox(
    home: &Home,
    host: Host,
    plan: Option<&Plan>,
    lock: Option<&Lock>,
) -> Result<(), String> {
    if host_sandbox::format(host).is_none() {
        return Err(format!(
            "no OS sandbox from OpenMoat; {} puts {} in one (docs/SANDBOX.md)",
            crate::commands::sandboxing_command(),
            host.display_name()
        ));
    }
    if let Some(note) = host_sandbox::unavailable(host) {
        return Err(note.to_owned());
    }
    let plan = plan.ok_or("the policy does not load, so the sandbox cannot be checked")?;
    match host_sandbox::problems(home, host, plan, lock) {
        Ok(Some(problems)) => match problems.as_slice() {
            [] => Ok(()),
            [only] => Err(format!("sandbox: {only}")),
            [first, rest @ ..] => Err(format!("sandbox: {first} (and {} more)", rest.len())),
        },
        Ok(None) => Err("sandbox settings missing".to_owned()),
        Err(error) => Err(format!("sandbox: {error:#}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The answer kept under the lock's digest is used while the lock is the
    /// same, and worked out again once the lock changes.
    #[test]
    fn the_sandbox_answer_is_kept_by_the_lock_digest() {
        // Any host OpenMoat puts a sandbox in place for on this OS (named by its
        // spec, not by name); none on this OS means nothing to keep.
        let Some(host) = Host::ALL.into_iter().find(|h| {
            host_sandbox::format(*h).is_some() && host_sandbox::unavailable(*h).is_none()
        }) else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("state"));
        std::fs::create_dir_all(home.root()).unwrap();
        std::fs::write(home.lock_path(), b"lock one").unwrap();
        // An empty home has no sandbox settings in place.
        assert!(!os_sandboxed_by_lock(&home, host, &[]));
        let kept = home.root().join("sandboxed.json");
        let text = std::fs::read_to_string(&kept).unwrap();
        assert!(
            text.contains(&crate::integrity::sha256_hex(b"lock one")),
            "{text}"
        );
        // A kept answer is read back as it is while the lock is unchanged.
        std::fs::write(&kept, text.replace("false", "true")).unwrap();
        assert!(os_sandboxed_by_lock(&home, host, &[]));
        // A new lock makes the answer be worked out again.
        std::fs::write(home.lock_path(), b"lock two").unwrap();
        assert!(!os_sandboxed_by_lock(&home, host, &[]));
    }

    /// Drift the guard decides through leaves the lock as it was, but can
    /// change the answer (Claude Code's `blockReadsOutsideWorkingDirectories`
    /// turned off): the kept answer is not used for it.
    #[test]
    fn relaxed_drift_is_part_of_the_kept_answers_key() {
        let Some(host) = Host::ALL.into_iter().find(|h| {
            host_sandbox::format(*h).is_some() && host_sandbox::unavailable(*h).is_none()
        }) else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("state"));
        std::fs::create_dir_all(home.root()).unwrap();
        let settings = dir.path().join("settings.json");
        let on = r#"{"permissions":{"blockReadsOutsideWorkingDirectories":true}}"#;
        std::fs::write(&settings, on).unwrap();
        let lock = Lock::pin(Path::new("/x/moat"), std::slice::from_ref(&settings)).unwrap();
        lock.save(&home.lock_path()).unwrap();
        assert!(!os_sandboxed_by_lock(&home, host, &[]));
        // Say the answer kept for this lock is "sandboxed".
        let kept = home.root().join("sandboxed.json");
        let text = std::fs::read_to_string(&kept).unwrap();
        std::fs::write(&kept, text.replace("false", "true")).unwrap();
        assert!(os_sandboxed_by_lock(&home, host, &[]));

        // The setting is turned off; the lock is unchanged.
        let off = r#"{"permissions":{"blockReadsOutsideWorkingDirectories":false}}"#;
        std::fs::write(&settings, off).unwrap();
        let (drift, bytes) = lock.verify_keeping(&[], &[]);
        assert!(
            matches!(drift.as_slice(), [Drift::KeysChanged(..)]),
            "{drift:?}"
        );
        let checked = home.keeping(bytes);
        assert!(
            !os_sandboxed_by_lock(&checked, host, &drift),
            "the answer kept for the lock is not the answer for the drifted settings"
        );
        // Without the bytes the check read, nothing kept is used either.
        assert!(!os_sandboxed_by_lock(&home, host, &drift));
        // The drift's own answer is kept under its own key and read back.
        let text = std::fs::read_to_string(&kept).unwrap();
        assert!(text.contains('+'), "{text}");
    }

    #[test]
    fn hosts_without_an_openmoat_sandbox_are_never_sandboxed() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("state"));
        // decided from the spec alone, before any host file is read
        for host in Host::ALL.into_iter().filter(|h| h.spec().sandbox.is_none()) {
            assert!(!os_sandboxed(&home, host), "{}", host.id());
        }
    }

    #[test]
    fn an_installed_hook_with_a_matching_sandbox_is_hook_and_os_sandbox() {
        let got = level(&HookState::Installed, true, false, || None, || Ok(()));
        assert_eq!(got, (Level::HookAndOsSandbox, None));
    }

    #[test]
    fn an_installed_hook_without_the_sandbox_is_hook_only_and_says_why() {
        let got = level(
            &HookState::Installed,
            true,
            false,
            || None,
            || Err("sandbox: drifted".to_owned()),
        );
        assert_eq!(got, (Level::HookOnly, Some("sandbox: drifted".to_owned())));
    }

    #[test]
    fn an_installed_hook_the_agent_settings_turn_off_is_not_protected() {
        let got = level(
            &HookState::Installed,
            true,
            false,
            || Some("hook turned off by settings.json: `disableAllHooks`".to_owned()),
            || panic!("sandbox read for a hook that is off"),
        );
        assert_eq!(got.0, Level::NotProtected);
        assert_eq!(
            got.1.as_deref(),
            Some("hook turned off by settings.json: `disableAllHooks`")
        );
    }

    /// ADR-042: an agent that ran since its plugin was written, without the
    /// plugin reporting, is not protected, whatever its sandbox.
    #[test]
    fn an_installed_plugin_the_agent_did_not_load_is_not_protected() {
        let why =
            "plugin not loaded since it was written 2026-10-27 10:00 UTC, though pi has run since";
        let got = level(
            &HookState::Installed,
            true,
            false,
            || Some(why.to_owned()),
            || panic!("sandbox read for a hook that does not run"),
        );
        assert_eq!(got, (Level::NotProtected, Some(why.to_owned())));
        let fails_open = HookState::FailsOpen("lacks `fail_closed: true`".to_owned());
        let got = level(&fails_open, true, false, || None, || Ok(()));
        assert_eq!(got.0, Level::NotProtected);
    }

    #[test]
    fn a_missing_stale_or_unreadable_hook_is_not_protected() {
        let stale = HookState::Stale {
            command: "/gone/moat".to_owned(),
        };
        let unreadable = HookState::Unreadable("bad json".to_owned());
        for (hook, why) in [
            (HookState::Missing, "hook missing"),
            (stale, "hook out of date"),
            (unreadable, "hook file unreadable"),
        ] {
            let got = level(
                &hook,
                true,
                false,
                || panic!("settings read without a hook"),
                || panic!("sandbox read without a hook"),
            );
            assert_eq!(got, (Level::NotProtected, Some(why.to_owned())));
        }
    }

    #[test]
    fn an_agent_left_out_or_absent_keeps_its_own_line() {
        assert_eq!(
            level(&HookState::Missing, true, true, || None, || Ok(())),
            (Level::NotSetUp, None)
        );
        assert_eq!(
            level(&HookState::Missing, false, false, || None, || Ok(())),
            (Level::NotFound, None)
        );
    }

    #[test]
    fn summary_skips_agents_with_their_own_line() {
        let protection = |level, reason: Option<&str>| Protection {
            host: "some-host",
            name: "Some Host",
            level,
            reason: reason.map(str::to_owned),
            gaps: "",
            limit: None,
            required: None,
            os_sandbox: None,
            score: None,
            hook_failure: None,
        };
        assert_eq!(
            protection(Level::HookOnly, Some("why"))
                .summary()
                .as_deref(),
            Some("hook only: why")
        );
        assert_eq!(protection(Level::NotSetUp, None).summary(), None);
    }
}
