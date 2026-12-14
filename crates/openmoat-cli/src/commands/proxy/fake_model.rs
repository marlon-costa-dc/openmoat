//! The weekly latest-agents job's fake model API, reached from inside
//! `openmoat run` (ADR-136). The run's proxy never connects to loopback and no
//! rule names a loopback address, so a real agent started under the run's
//! boundary cannot reach the job's fake API on `127.0.0.1`, and without a
//! model reply it makes no tool call to check. Only a build with the
//! `confined-fake-model` feature, which the weekly job alone makes, reads
//! `OPENMOAT_CONFINED_FAKE_MODEL` (`127.0.0.1:<port>`): its run proxy then
//! allows that one address and port and connects to it. A release build has
//! none of it, so an agent or a project that sets the variable opens nothing;
//! a plain `openmoat proxy` never reads it either.
//!
//! The variable is read by the `openmoat run` process, outside the sandbox,
//! from the environment the job gave it.

use std::net::SocketAddr;

use openmoat_core::rule_id::WEEKLY_FAKE_MODEL;
use openmoat_core::{Policy, RuleGroup};

/// The variable naming the fake model API's address.
#[cfg(any(feature = "confined-fake-model", test))]
const VARIABLE: &str = "OPENMOAT_CONFINED_FAKE_MODEL";

/// The fake model API's address for a run's proxy (`run`), when the build
/// has the feature and the variable names a loopback IPv4 address with a
/// port; nothing otherwise.
#[cfg(feature = "confined-fake-model")]
pub(super) fn upstream(run: bool) -> Vec<SocketAddr> {
    if !run {
        return Vec::new();
    }
    std::env::var(VARIABLE)
        .ok()
        .and_then(|text| parse(&text))
        .into_iter()
        .collect()
}

/// Without the feature, no address.
#[cfg(not(feature = "confined-fake-model"))]
pub(super) fn upstream(_run: bool) -> Vec<SocketAddr> {
    Vec::new()
}

/// `127.0.0.1:<port>` and nothing else: a loopback IPv4 address, a port that
/// is not 0.
#[cfg(any(feature = "confined-fake-model", test))]
fn parse(text: &str) -> Option<SocketAddr> {
    let addr: SocketAddr = text.trim().parse().ok()?;
    (addr.is_ipv4() && addr.ip().is_loopback() && addr.port() != 0).then_some(addr)
}

/// `policy` with one allow rule for each of `upstreams`, by address and port,
/// after every rule it has: its deny rules still come first.
pub(super) fn allowed(mut policy: Policy, upstreams: &[SocketAddr]) -> Policy {
    if upstreams.is_empty() {
        return policy;
    }
    policy.allow.push(RuleGroup {
        id: WEEKLY_FAKE_MODEL.to_owned(),
        reason: Some("the weekly job's fake model API (a confined-fake-model build)".to_owned()),
        net: upstreams.iter().map(SocketAddr::to_string).collect(),
        ..RuleGroup::default()
    });
    policy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_loopback_ipv4_address_with_a_port_is_read() {
        assert_eq!(VARIABLE, "OPENMOAT_CONFINED_FAKE_MODEL");
        assert_eq!(
            parse("127.0.0.1:4100"),
            Some("127.0.0.1:4100".parse().unwrap())
        );
        for refused in [
            "127.0.0.1:0",
            "10.0.0.1:4100",
            "203.0.113.9:443",
            "[::1]:4100",
            "localhost:4100",
            "127.0.0.1",
            "",
        ] {
            assert_eq!(parse(refused), None, "{refused}");
        }
    }

    fn ctx() -> openmoat_core::EvalContext {
        openmoat_core::EvalContext {
            home: "/home/u".to_owned(),
            project: None,
            real_home: None,
            real_project: None,
            moved_dirs: Vec::new(),
            cwd: "/home/u".to_owned(),
            case_insensitive_paths: false,
        }
    }

    /// With the default policy, the one address and port the variable names
    /// is allowed at the proxy, and no other port of loopback is.
    #[test]
    fn the_allowance_is_one_address_and_port_after_the_policys_rules() {
        use openmoat_core::{CompiledPolicy, Verdict};
        let policy = Policy::parse(openmoat_core::DEFAULT_POLICY).unwrap();
        let same = allowed(policy.clone(), &[]);
        assert_eq!(same, policy);
        let addr: SocketAddr = "127.0.0.1:4100".parse().unwrap();
        let widened = allowed(policy.clone(), &[addr]);
        let last = widened.allow.last().unwrap();
        assert_eq!(last.id, WEEKLY_FAKE_MODEL);
        assert_eq!(last.net, ["127.0.0.1:4100"]);
        assert_eq!(widened.deny, policy.deny);
        let ctx = ctx();
        let compiled = CompiledPolicy::compile(&widened, &ctx).unwrap();
        let port_policy = openmoat_proxy::port_policy(&widened);
        let ports = CompiledPolicy::compile(&port_policy, &ctx).unwrap();
        let decide = |port| openmoat_proxy::decide_host_port(&compiled, &ports, "127.0.0.1", port);
        assert_eq!(decide(4100).verdict, Verdict::Allow);
        assert_eq!(decide(4101).verdict, Verdict::Deny);
        let plain = CompiledPolicy::compile(&policy, &ctx).unwrap();
        let plain_ports_policy = openmoat_proxy::port_policy(&policy);
        let plain_ports = CompiledPolicy::compile(&plain_ports_policy, &ctx).unwrap();
        let without = openmoat_proxy::decide_host_port(&plain, &plain_ports, "127.0.0.1", 4100);
        assert_eq!(without.verdict, Verdict::Deny);
    }

    /// The feature is declared and never on by default (`dist-workspace.toml`
    /// builds the default features), so no release reads the variable.
    #[test]
    fn only_the_weekly_build_reads_the_variable() {
        let manifest = include_str!("../../../Cargo.toml");
        assert!(manifest.contains("confined-fake-model = []"));
        assert!(!manifest.contains("default = [\"confined-fake-model\""));
        if cfg!(not(feature = "confined-fake-model")) {
            assert_eq!(upstream(true), Vec::<SocketAddr>::new());
        }
    }
}
