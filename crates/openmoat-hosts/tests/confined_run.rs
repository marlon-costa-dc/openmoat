//! The evidence a host spec records for a confined run of the real agent
//! (ADR-136), checked against the spec's other facts, and the facts that
//! run's findings added (ADR-147).

use openmoat_hosts::{Host, RunFacts, RunWrite, WeeklyRuns};

/// Every host, the installable ones and those that run another's hook.
const HOSTS: [Host; Host::EVERY.len()] = Host::EVERY;

/// The evidence that turns `init`'s sandboxed-start default to yes (ADR-136)
/// is a real run of the weekly job's confined step: only for a host `openmoat
/// run` is for (no sandbox of its own, its facts known, no port it serves,
/// which the step does not drive), only on runners a record of it runs on,
/// and always naming the run that passed.
#[test]
fn confined_run_evidence_names_a_run_on_the_hosts_own_runners() {
    for host in HOSTS {
        let spec = host.spec();
        let evidence = spec.weekly.confined_run_checked;
        if evidence.runners.is_empty() {
            assert!(evidence.run.is_none(), "{host:?}: a run with no runner");
            continue;
        }
        assert!(
            evidence.run.is_some_and(|r| r.contains("/actions/runs/")),
            "{host:?}: evidence names the run that passed"
        );
        assert!(spec.sandbox.is_none(), "{host:?}: has a sandbox of its own");
        assert!(spec.run_listen.is_none(), "{host:?}: serves a port");
        assert!(matches!(spec.run, RunFacts::Known { .. }), "{host:?}");
        let WeeklyRuns::Runs(runs) = spec.weekly.runs else {
            panic!("{host:?}: evidence without a weekly record");
        };
        for runner in evidence.runners {
            assert!(
                runs.iter().any(|r| r.runners.contains(runner)
                    && r.proves.contains(&openmoat_hosts::Proves::HookFailure)),
                "{host:?}: no record that drives a model call runs on {runner:?}"
            );
        }
    }
}

/// What the first weekly run of the real agents under `openmoat run` found
/// (ADR-147): read-only directories only for a host with a command, below the
/// home and never also a `--write`; a relay prefix only for a host with a hook,
/// in the form of a variable name's start; and no command for the agents that
/// cannot start under the run.
#[test]
fn run_reads_and_relay_prefixes_are_narrow() {
    for host in HOSTS {
        let spec = host.spec();
        let writes = match spec.run {
            RunFacts::Known { writes, .. } => writes,
            RunFacts::Unknown { .. } => &[],
        };
        for read in spec.run_reads {
            assert!(matches!(spec.run, RunFacts::Known { .. }), "{host:?}");
            assert!(!writes.contains(read), "{host:?}: {read:?} is a write too");
            if let RunWrite::Home(path) = read {
                let narrow = !path.is_empty() && !path.starts_with('/') && !path.contains("..");
                assert!(narrow, "{host:?}: {path}");
            }
        }
        if let Some(prefix) = spec.relay_env_prefix {
            assert!(spec.install.is_some(), "{host:?}: no hook to read it");
            let name = prefix.chars().all(|c| c.is_ascii_uppercase() || c == '_');
            assert!(name && prefix.ends_with('_'), "{host:?}: {prefix}");
        }
    }
    assert_eq!(Host::GeminiCli.spec().relay_env_prefix, Some("GEMINI_CLI_"));
    assert!(Host::Goose.spec().run_reads.contains(&RunWrite::ConfigDir));
    let copilot = Host::CopilotCli.spec().run;
    let RunFacts::Known { writes, .. } = copilot else {
        panic!("{copilot:?}");
    };
    assert!(writes.iter().any(|w| matches!(
        w,
        RunWrite::Variable {
            variable: "COPILOT_CACHE_HOME",
            ..
        }
    )));
    for host in [Host::Cline, Host::OpenCode, Host::AntigravityCli] {
        let run = host.spec().run;
        assert!(
            matches!(run, RunFacts::Unknown { why } if why.contains("ADR-147")),
            "{host:?}"
        );
    }
}
