//! When no one is asked (ADR-134): a policy that leaves deferred calls to an
//! agent's auto-approve modes (`unattended: defer`) is a warning, and an
//! installed agent whose own setting refuses a mode its hook is not shown
//! (Gemini CLI's `security.disableYoloMode: true`) gets a note recommending it
//! while the setting is not on.

use openmoat_core::{Policy, Unattended};
use openmoat_hosts::{Host, Refusal};
use serde_json::Value;

use super::rows::Report;
use crate::home::Home;
use crate::install::HostConfig;

/// The warning for `unattended: defer`.
pub(super) const DEFER: &str = "unattended       `defer`: in a mode in which an agent asks no \
     one, a call OpenMoat defers runs unasked; `unattended: review` holds it (POLICY.md §5.4)";

pub(super) fn lines(report: &mut Report, home: &Home, policy: Option<&Policy>) {
    if policy.is_some_and(|p| p.unattended() == Unattended::Defer) {
        report.warn(DEFER);
    }
    for host in Host::ALL {
        let Some(refusal) = &host.spec().reviews.modes.refusal else {
            continue;
        };
        let Ok(config) = HostConfig::for_host(home, host) else {
            continue;
        };
        if config.host_present()
            && let Some(line) = recommend(host, refusal, config.read().ok().as_ref())
        {
            report.note(&line);
        }
    }
}

/// The note for `host` whose hook file is `doc` (`None`: unreadable), or
/// `None` when the setting is on.
fn recommend(host: Host, refusal: &Refusal, doc: Option<&Value>) -> Option<String> {
    if doc.is_some_and(|doc| (refusal.set)(doc)) {
        return None;
    }
    Some(format!(
        "{:<16} {} in its settings refuses {} (POLICY.md §5.4)",
        host.display_name(),
        refusal.setting,
        refusal.refuses
    ))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_refusal_is_recommended_until_it_is_set() {
        let (host, refusal) = Host::ALL
            .into_iter()
            .find_map(|h| h.spec().reviews.modes.refusal.as_ref().map(|r| (h, r)))
            .unwrap();
        let line = recommend(host, refusal, Some(&json!({}))).unwrap();
        assert!(line.contains(refusal.setting), "{line}");
        assert!(recommend(host, refusal, None).is_some());
        let on = json!({ "security": { "disableYoloMode": true } });
        assert_eq!(recommend(host, refusal, Some(&on)), None);
        let off = json!({ "security": { "disableYoloMode": false } });
        assert!(recommend(host, refusal, Some(&off)).is_some());
    }
}
