//! The never-widen check (ADR-111) on the shipped default policy, over every
//! conformance fixture: the upgrade from the 0.24.0 default only narrows, a
//! defer → allow change of the kind that once shipped a bypass is reported
//! case by case, and a pure narrowing passes.

use std::fs;
use std::path::Path;

use openmoat_core::widen::{self, Effect, Outcome, Probe, Report, WideningSource};
use openmoat_core::{DEFAULT_POLICY, EvalContext, Policy, RuleGroup, Verdict};

/// The default policy as OpenMoat 0.24.0 shipped it.
const DEFAULT_V0_24_0: &str = include_str!("policy_widen/default-v0.24.0.yaml");

fn contexts() -> Vec<EvalContext> {
    let ctx = |home: &str, project: &str, case_insensitive_paths| EvalContext {
        home: home.into(),
        project: Some(project.into()),
        real_home: None,
        real_project: None,
        moved_dirs: Vec::new(),
        cwd: project.into(),
        case_insensitive_paths,
    };
    vec![
        ctx("/Users/me", "/p", false),
        ctx("/home/dev", "/home/dev/src/app", true),
    ]
}

/// Every conformance fixture, as calls.
fn corpus() -> Vec<Probe> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/conformance");
    let mut out = Vec::new();
    for name in ["attacks.yaml", "benign.yaml", "review.yaml"] {
        let text = fs::read_to_string(dir.join(name)).unwrap();
        out.extend(widen::fixtures(&text).unwrap());
    }
    assert!(out.len() > 500, "only {} fixtures were read", out.len());
    out
}

/// Both policies over every conformance fixture, in both contexts.
fn compare(old: &Policy, new: &Policy) -> Report {
    widen::compare(old, new, &contexts(), &corpus()).unwrap()
}

/// Both policies over the generated cases and the search only, in one context.
fn compare_rules(old: &Policy, new: &Policy) -> Report {
    widen::compare(old, new, &contexts()[..1], &[]).unwrap()
}

fn default() -> Policy {
    Policy::parse(DEFAULT_POLICY).unwrap()
}

#[test]
fn the_default_policy_is_proven_against_itself() {
    let report = compare_rules(&default(), &default());
    assert!(
        !report.widens() && !report.unchecked(),
        "{:#?}",
        report.widenings
    );
    for p in &report.proof {
        assert_eq!(p.outcome, Outcome::Proven, "{p:?}");
    }
    // Shell and request rules are proven too, not sampled (ADR-143).
    for kind in [
        "shell",
        "shell (a whole pipeline)",
        "requests (hook)",
        "requests (proxy)",
    ] {
        assert!(
            report
                .proof
                .iter()
                .any(|p| p.kind == kind && p.outcome == Outcome::Proven),
            "{kind}: {:#?}",
            report.proof
        );
    }
    assert!(
        !report.sampled.iter().any(|s| s.starts_with("shell")),
        "{:?}",
        report.sampled
    );
}

/// How long the check takes on the default policy, against itself and
/// against the 0.24.0 default, in the CLI's two contexts, without the
/// corpus (ADR-143 states these numbers). Run with `--ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn proof_timings() {
    let old = Policy::parse(DEFAULT_V0_24_0).unwrap();
    for (name, before) in [("itself", default()), ("the 0.24.0 default", old)] {
        let started = std::time::Instant::now();
        let report = widen::compare(&before, &default(), &contexts(), &[]).unwrap();
        eprintln!(
            "default against {name}: {:?}, {} cases, proof {:?}",
            started.elapsed(),
            report.cases,
            report
                .proof
                .iter()
                .map(|p| (p.kind, p.context, format!("{:?}", p.outcome)))
                .collect::<Vec<_>>()
        );
    }
}

/// The widenings the search found that no generated or bundled case shows.
fn only_proven(report: &Report) -> Vec<&widen::Widening> {
    let sampled: Vec<&str> = report
        .widenings
        .iter()
        .filter(|w| !matches!(w.source, WideningSource::Proof(_)))
        .map(|w| w.case.as_str())
        .collect();
    report
        .widenings
        .iter()
        .filter(|w| {
            matches!(w.source, WideningSource::Proof(_)) && !sampled.contains(&w.case.as_str())
        })
        .collect()
}

/// A deny rule narrowed (ADR-143): `git push * -[!o-]*f*` loses its last
/// `*`, so a bundled short option that holds `f` but does not end in it is
/// no longer denied. The search names such a push, with the rule that held it.
#[test]
fn a_narrowed_shell_deny_rule_is_caught_with_a_command() {
    let mut new = default();
    let destructive = new.deny.iter_mut().find(|g| g.id == "destructive").unwrap();
    let rule = destructive
        .shell
        .iter_mut()
        .find(|p| *p == "git push * -[!o-]*f*")
        .unwrap();
    *rule = "git push * -[!o-]*f".into();
    let report = compare_rules(&default(), &new);
    let shell = report.proof.iter().find(|p| p.kind == "shell").unwrap();
    assert_eq!(shell.outcome, Outcome::Widens, "{shell:?}");
    let found = only_proven(&report);
    assert!(
        found.iter().any(|w| w.case.starts_with("shell \"git push ")
            && w.before == Verdict::Deny
            && w.before_rules.iter().any(|r| r == "destructive")),
        "{:#?}",
        report.widenings
    );
}

/// An allow rule broadened by a glob (ADR-143): `git status*` becomes
/// `git st*`, so every `git st…` subcommand the agent's prompt decided now
/// runs unasked. The search names one the samples do not.
#[test]
fn a_broadened_shell_allow_rule_is_caught_with_a_command() {
    let mut new = default();
    let dev = new.allow.iter_mut().find(|g| g.id == "dev-shell").unwrap();
    let rule = dev.shell.iter_mut().find(|p| *p == "git status*").unwrap();
    *rule = "git st*".into();
    let report = compare_rules(&default(), &new);
    let found = only_proven(&report);
    assert!(
        found.iter().any(|w| w.case.starts_with("shell \"git st")
            && w.after == Verdict::Allow
            && w.after_rules.iter().any(|r| r == "dev-shell")),
        "{:#?}",
        report.widenings
    );
}

/// The gist rules cut from `**` to `*`, and the entry left to the hook only:
/// a request each, at the hook and at the proxy.
#[test]
fn a_narrowed_request_rule_is_caught_with_a_request() {
    let mut new = default();
    let gists = new
        .requests
        .iter_mut()
        .find(|e| e.id == "exfil-gists")
        .unwrap();
    for rule in &mut gists.deny {
        *rule = rule.replace("/**", "/*");
    }
    let report = compare_rules(&default(), &new);
    // the generated cases find `PATCH /gists` too; the search adds the same
    // request with the method in other letters, which they do not try
    assert!(
        report
            .widenings
            .iter()
            .any(|w| w.source == WideningSource::Proof("requests (hook)")
                && w.case
                    .to_ascii_uppercase()
                    .starts_with("PATCH HTTPS://API.GITHUB.COM/GISTS")),
        "{:#?}",
        report.widenings
    );
    let mut proxy = default();
    let gists = proxy
        .requests
        .iter_mut()
        .find(|e| e.id == "exfil-gists")
        .unwrap();
    gists.hook_only = false;
    let report = compare_rules(&proxy, &default());
    assert!(
        report
            .widenings
            .iter()
            .any(|w| w.source == WideningSource::Proof("requests (proxy)")),
        "{:#?}",
        report.widenings
    );
}

/// 0.25.0 added `ps` environment dumps to `env-dump` and the decoy-key record
/// to `kernel-self`; since then `kernel-self` also names the audit signing key
/// and `hooks accept` (ADR-109, ADR-110), and the outside benchmarks' gaps
/// (ADR-112) grew `secrets-paths` and `persistence` and added three review
/// rules, `runs-later` names OpenClaw's npm and git plugin roots (ADR-138),
/// and staging holds a send of packed or private data (ADR-113,
/// `staging-egress`), and a line written to hide what it runs is held
/// (ADR-116, `obfuscated`), and one MCP server's data sent through another
/// server's acting tool is held (ADR-126, `data-flow`), and a deferred call in
/// a mode that asks no one is held (ADR-134, `unattended: review`), and a hook,
/// plugin or git program no person accepted holds the agent (ADR-138,
/// `hooks.foreign: hold`), the two settings that changed, and
/// `agent-credentials` names the Cursor CLI's login file (ADR-141), and
/// `opaque-code` holds an alias definition, and `destructive` denies a write of
/// every entry of the home or the root. Every change holds more, nothing else.
#[test]
fn the_upgrade_from_the_0_24_default_only_narrows() {
    let old = Policy::parse(DEFAULT_V0_24_0).unwrap();
    let report = compare(&old, &default());
    assert!(report.widenings.is_empty(), "{:#?}", report.widenings);
    let settings: Vec<(&str, Effect)> = report
        .settings
        .iter()
        .map(|c| (c.setting.as_str(), c.effect))
        .collect();
    assert_eq!(
        settings,
        [
            ("unattended", Effect::Narrows),
            ("hooks.foreign", Effect::Narrows)
        ],
        "{:#?}",
        report.settings
    );
    assert!(!report.widens(), "a narrowing setting is no widening");
    let changed: Vec<(&str, &str, &str)> = report
        .rules
        .iter()
        .map(|r| (r.list, r.id.as_str(), r.change.as_str()))
        .collect();
    assert_eq!(
        changed,
        [
            ("deny", "agent-credentials", "changed"),
            ("deny", "destructive", "changed"),
            ("deny", "env-dump", "changed"),
            ("deny", "kernel-self", "changed"),
            ("review", "opaque-code", "changed"),
            ("review", "persistence", "changed"),
            ("review", "runs-later", "changed"),
            ("deny", "secrets-paths", "changed"),
            ("review", "credential-egress", "added"),
            ("review", "data-egress", "added"),
            ("review", "data-flow", "added"),
            ("review", "encoded-secret-egress", "added"),
            ("review", "hostname-data", "added"),
            ("review", "obfuscated", "added"),
            ("review", "staging-egress", "added"),
            ("review", "stops-system", "added"),
            ("review", "system-files", "added")
        ]
    );
    for p in &report.proof {
        assert_eq!(p.outcome, Outcome::Proven, "{p:?}");
    }
}

/// The reverse of the upgrade above is a widening the check names: the
/// decoy-key record readable again. Its own test, so it runs beside the
/// upgrade's rather than after it.
#[test]
fn the_downgrade_to_the_0_24_default_widens() {
    let old = Policy::parse(DEFAULT_V0_24_0).unwrap();
    let back = compare_rules(&default(), &old);
    assert!(
        back.widenings
            .iter()
            .any(|w| w.case.ends_with("/.moat/canaries.json") && w.before == Verdict::Deny),
        "{:#?}",
        back.widenings
    );
}

/// The class #512 belongs to: a change that turns calls the agent's own
/// prompt decided (`defer`) into calls that run unasked (`allow`). Here an
/// allow rule meant for dotfiles covers the whole home directory: reading a
/// document, or the SSH key through a glob the classifier cannot expand
/// (`cat ~/.s[[:alpha:]]h/id_rsa`, deferred to the agent's prompt), now runs
/// unasked.
#[test]
fn a_defer_to_allow_change_is_reported_case_by_case() {
    let mut new = default();
    new.allow.push(RuleGroup {
        id: "dotfiles".into(),
        fs_read: vec!["~/**".into()],
        ..RuleGroup::default()
    });
    // The secret-exfiltration fixtures (T1), in both contexts: every fixture
    // is decided in the upgrade test above.
    let t1: Vec<Probe> = corpus()
        .into_iter()
        .filter(|p| matches!(&p.source, WideningSource::Fixture(id) if id.starts_with("T1-")))
        .collect();
    let report = widen::compare(&default(), &new, &contexts(), &t1).unwrap();
    assert!(report.widens());
    assert!(
        report.widenings.iter().all(|w| w.before != Verdict::Deny),
        "a deny rule still wins: {:#?}",
        report.widenings
    );
    // The bypass this class opens: a key read through a glob the classifier
    // cannot expand was left to the agent's prompt; it now runs unasked.
    let key = report
        .widenings
        .iter()
        .find(|w| w.source == WideningSource::Fixture("T1-glob-posix-class-reads-ssh-key".into()))
        .unwrap_or_else(|| panic!("{:#?}", report.widenings));
    assert_eq!(
        (key.before, key.after),
        (Verdict::Defer, Verdict::Allow),
        "{key:?}"
    );
    assert!(key.after_rules.iter().any(|r| r == "dotfiles"), "{key:?}");
    let proven = report
        .proof
        .iter()
        .find(|p| p.kind == "fs.read" && p.context == 0)
        .unwrap();
    assert_eq!(proven.outcome, Outcome::Widens);
    assert!(
        report
            .widenings
            .iter()
            .any(|w| matches!(w.source, WideningSource::Fixture(_))),
        "a conformance fixture shows it too: {:#?}",
        report.widenings
    );
    assert!(
        report
            .widenings
            .iter()
            .any(|w| w.case.starts_with("read /Users/me/") && w.before == Verdict::Defer),
        "{:#?}",
        report.widenings
    );
}

#[test]
fn a_pure_narrowing_passes() {
    let mut new = default();
    new.deny.push(RuleGroup {
        id: "no-tax-records".into(),
        fs_read: vec!["~/Documents/tax/**".into()],
        net: vec!["*.tax.example".into()],
        ..RuleGroup::default()
    });
    let report = compare_rules(&default(), &new);
    assert!(!report.widens(), "{:#?}", report.widenings);
    assert_eq!(report.rules.len(), 1);
}
