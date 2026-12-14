//! The guard's check of the protection level the policy requires (ADR-064):
//! a call of an agent below it is denied with `protection-required`,
//! governed or not. The level and the deny are `crate::protection::required`'s.

use openmoat_core::{Decision, Policy};
use openmoat_hosts::{HookRequest, Host};

use crate::context;
use crate::home::Home;
use crate::install::HostConfig;
use crate::integrity::Drift;
use crate::protection::{hook_failure, required};

/// What the level of one call is read from.
pub(super) struct Call<'a> {
    /// The home the lock check returned.
    pub home: &'a Home,
    pub host: Host,
    /// The settings drift the call is decided through, part of the sandbox
    /// answer's key ([`crate::protection::os_sandboxed_by_lock`]).
    pub drifted: &'a [Drift],
    /// The call came through `openmoat run`, whose sandbox holds the agent.
    pub within_run: bool,
}

/// The deny for `call` when its agent is below the level `policy` requires,
/// or, under `sandbox.strict: true`, when its hook fails open and the call
/// is not inside `openmoat run` (`hook-fails-open`, ADR-149); `None` when
/// neither applies (nothing is read then).
pub(super) fn unmet(call: &Call<'_>, policy: &Policy) -> Option<Decision> {
    required::unmet(policy, call.host, || {
        required::in_force(call.home, call.host, call.drifted, call.within_run)
    })
    .or_else(|| fails_open(call, policy))
}

/// Strict mode's refusal of an agent whose hook fails open. For an agent
/// that blocks a failed hook's call only from a version, that version is
/// asked of every copy found (kept in `host-versions.json` by program file,
/// so a copy is asked again only once it changed) and the flag is read from
/// OpenMoat's entry; anything that cannot be read is a refusal.
fn fails_open(call: &Call<'_>, policy: &Policy) -> Option<Decision> {
    if !policy.sandbox_strict() {
        return None;
    }
    hook_failure::strict_refusal(call.host, call.within_run, || {
        crate::install::host_version::keep_in(call.home);
        HostConfig::for_host(call.home, call.host)
            .is_ok_and(|config| hook_failure::blocks_here(&config))
    })
}

/// `decision` (the host's own answer for a tool OpenMoat does not govern),
/// or the deny of [`unmet`]. Such a call reads no policy otherwise, so this
/// one reads what a requirement needs of it ([`required::policy_in`]: no
/// signature check, no process). A policy that cannot be read leaves
/// `decision` as it is: whether a level is required cannot be told, and
/// every governed call of the session is denied with `kernel-error` for the
/// same reason.
pub(super) fn ungoverned(call: &Call<'_>, request: &HookRequest, decision: Decision) -> Decision {
    let cwd = request
        .cwd
        .as_deref()
        .map(std::path::PathBuf::from)
        .map_or_else(std::env::current_dir, Ok);
    let policy = cwd
        .map_err(anyhow::Error::from)
        .and_then(|cwd| context::eval_context(call.home, Some(&cwd), None))
        .and_then(|ctx| required::policy_in(call.home, &ctx));
    policy
        .ok()
        .and_then(|policy| unmet(call, &policy))
        .unwrap_or(decision)
}
