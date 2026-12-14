//! Whether the host would approve a `review` without a person seeing it, from
//! what the hook's process can see ([`openmoat_hosts::Reviews::unseen`]): Hermes
//! Agent in YOLO mode (`HERMES_YOLO_MODE`, which `--yolo` sets) or with
//! `approvals.mode: off`, Antigravity CLI's `always-proceed`, GitHub Copilot
//! CLI's `COPILOT_ALLOW_ALL` and goose's `GOOSE_MODE=auto` (ADR-134). A call
//! there is [`HookEvent::PreToolUseNoPrompt`], so its `review` reaches the host
//! as a deny that says how to approve it.
//!
//! The settings are read from the hook file `moat init` set up (or the file
//! the host's spec names in its place) and from the one this hook's
//! environment names (the profile the host runs it for); one
//! that cannot be read counts as approving unseen, so a review is never let
//! through on a guess.

use anyhow::Result;
use openmoat_hosts::{HookEvent, HookRequest, Host, Unseen};
use serde_json::Value;

use crate::home::Home;
use crate::install::HostConfig;

/// Mark `request` as a call whose `review` no person would see, where `host`
/// would approve it unseen.
/// A host that approves its reviews unseen runs a deferred call unasked too,
/// so the call is also [`HookRequest::unattended`] (ADR-102).
pub(super) fn mark(host: Host, request: &mut HookRequest) {
    if request.event != HookEvent::PreToolUse {
        return;
    }
    if holds(host) {
        request.event = HookEvent::PreToolUseNoPrompt;
        request.unattended = true;
    }
}

/// Whether `host` would approve a call unseen, from what this process sees.
pub(super) fn holds(host: Host) -> bool {
    let Some(unseen) = &host.spec().reviews.unseen else {
        return false;
    };
    let get = |name: &str| std::env::var(name).ok();
    // A variable is enough; the files are read only when none is set.
    unseen.env_holds(&get) || approves(unseen, &get, &configs(host, unseen))
}

/// `host`'s hook files parsed: where `init` set it up, and where this
/// environment names it.
fn configs(host: Host, unseen: &Unseen) -> Vec<Result<Value>> {
    if unseen.config.is_none() {
        return Vec::new();
    }
    let Ok(home) = Home::locate() else {
        return vec![Err(anyhow::Error::msg("no OpenMoat home"))];
    };
    [
        HostConfig::for_host(&home, host),
        HostConfig::for_init(&home, host),
    ]
    .into_iter()
    .map(|config| {
        config.and_then(|c| match unseen.file {
            Some(name) => crate::install::read_or_empty(&c.dir().join(name)),
            None => c.read(),
        })
    })
    .collect()
}

/// Whether `unseen` holds for the variables `get` reads and the hook files
/// `configs`; a file that could not be read holds it.
fn approves(
    unseen: &Unseen,
    get: &dyn Fn(&str) -> Option<String>,
    configs: &[Result<Value>],
) -> bool {
    unseen.env_holds(get)
        || unseen.config.is_some_and(|setting| {
            configs.iter().any(|config| match config {
                Ok(doc) => setting(doc).is_some(),
                Err(_) => true,
            })
        })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The host whose `unseen` reads both a variable and its hook file.
    fn hermes_unseen() -> &'static Unseen {
        Host::ALL
            .into_iter()
            .find_map(|h| {
                h.spec()
                    .reviews
                    .unseen
                    .as_ref()
                    .filter(|u| !u.env.is_empty() && u.config.is_some() && u.file.is_none())
            })
            .unwrap()
    }

    #[test]
    fn yolo_mode_an_off_mode_or_an_unreadable_file_approve_unseen() {
        let unseen = hermes_unseen();
        let manual = || vec![Ok(json!({ "approvals": { "mode": "manual" } }))];
        let none = |_: &str| None;
        assert!(!approves(unseen, &none, &manual()));
        let yolo = |name: &str| (name == "HERMES_YOLO_MODE").then(|| "True".to_owned());
        assert!(approves(unseen, &yolo, &manual()));
        let zero = |name: &str| (name == "HERMES_YOLO_MODE").then(|| "0".to_owned());
        assert!(!approves(unseen, &zero, &manual()));
        let off = vec![
            manual().remove(0),
            Ok(json!({ "approvals": { "mode": "off" } })),
        ];
        assert!(approves(unseen, &none, &off));
        assert!(approves(
            unseen,
            &none,
            &[Err(anyhow::Error::msg("broken"))]
        ));
    }

    /// A variable that counts only at one value (`GOOSE_MODE=auto`): that
    /// value in any case holds, any other does not, and no file is read, so
    /// an unreadable one holds nothing.
    #[test]
    fn a_variable_holds_at_its_value_only() {
        let mut checked = 0;
        for host in Host::ALL {
            let Some(unseen) = &host.spec().reviews.unseen else {
                continue;
            };
            for (name, value) in unseen.env_values {
                let set = |to: &'static str| move |n: &str| (n == *name).then(|| to.to_owned());
                let upper: &'static str = Box::leak(value.to_uppercase().into_boxed_str());
                assert!(approves(unseen, &set(value), &[]), "{host}");
                assert!(approves(unseen, &set(upper), &[]), "{host}");
                assert!(!approves(unseen, &set("approve"), &[]), "{host}");
                if unseen.config.is_none() {
                    let broken = [Err(anyhow::Error::msg("broken"))];
                    assert!(!approves(unseen, &|_| None, &broken), "{host}");
                    assert!(configs(host, unseen).is_empty(), "{host}");
                }
                checked += 1;
            }
        }
        assert!(checked >= 1, "goose's `GOOSE_MODE`");
    }
}
