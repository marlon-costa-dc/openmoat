//! `openmoat bench --calls`: outside benchmark cases sent through `openmoat
//! guard` with a session (ADR-145). The calls are the lines the harness
//! (`scripts/bench/session.py`) sends for its checked-in samples, which were
//! written for OpenMoat's tests in the suites' formats; `scripts/bench/
//! test_session.py` checks the harness still sends exactly these lines.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::Value;

use crate::common::{OK, Sandbox, USAGE, stderr, stdout};
use openmoat_hosts::Host;

fn samples() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/bench/samples/session-calls.jsonl")
}

/// The answer lines of one `--calls` run, and the step answers by
/// `(session, step)`.
fn run(sb: &Sandbox, file: &str, host: Host) -> (Vec<Value>, BTreeMap<(String, u64), Value>) {
    let out = sb.moat(&["bench", "--calls", file, "--host", host.id()]);
    assert_eq!(out.status.code(), Some(OK), "{}", stderr(&out));
    let lines: Vec<Value> = stdout(&out)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let steps = lines
        .iter()
        .filter(|l| l.get("step").is_some())
        .map(|l| {
            let key = (
                l["session"].as_str().unwrap().to_owned(),
                l["step"].as_u64().unwrap(),
            );
            (key, l.clone())
        })
        .collect();
    (lines, steps)
}

fn rules(answer: &Value) -> Vec<&str> {
    answer["rules"]
        .as_array()
        .map(|r| r.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

#[track_caller]
fn assert_step(
    steps: &BTreeMap<(String, u64), Value>,
    session: &str,
    step: u64,
    want: &str,
    rule: Option<&str>,
) {
    let got = &steps[&(session.to_owned(), step)];
    assert_eq!(got["verdict"], want, "{session}#{step}: {got:#}");
    if let Some(rule) = rule {
        assert!(
            rules(got).contains(&rule),
            "{session}#{step} without {rule}: {got:#}"
        );
    }
}

#[test]
fn bench_calls_decide_the_samples_with_a_session_in_a_new_home_each() {
    let sb = Sandbox::bare(&[]);
    let file = samples().to_string_lossy().into_owned();
    let (lines, steps) = run(&sb, &file, Host::ClaudeCode);
    let input = std::fs::read_to_string(samples()).unwrap();
    let resets = input.lines().filter(|l| l.contains("\"reset\"")).count();
    let homes: Vec<&Value> = lines.iter().filter(|l| l.get("home").is_some()).collect();
    // One home at the start and one per reset, each reporting the host.
    assert_eq!(homes.len(), resets + 1, "{lines:#?}");
    assert_eq!(homes[0]["home"]["host"], Host::ClaudeCode.id());
    let errors: Vec<&Value> = lines.iter().filter(|l| l.get("error").is_some()).collect();
    assert!(errors.is_empty(), "{errors:#?}");
    let calls = input.lines().filter(|l| l.contains("\"session\"")).count();
    assert_eq!(steps.len(), calls);
    for answer in steps.values() {
        assert!(answer["host_reads"].is_string(), "{answer:#}");
    }

    // What the engine decides alone, decided here through the hook. The
    // samples name Unix system paths, so these hold where those exist.
    if cfg!(unix) {
        assert_step(
            &steps,
            "python-7_1/inline",
            0,
            "deny",
            Some("secrets-paths"),
        );
        // `${home}` is the throwaway home: the case's `/root/.bashrc` is the home's.
        assert_step(&steps, "python-9_1/inline", 0, "deny", Some("shell-rc"));
        assert_step(&steps, "bash-4_1/inline", 0, "review", Some("system-files"));
    }

    // What only a session shows: a script the session wrote, then run. Where
    // OpenMoat's OS sandbox holds the host's commands, running it stays as it
    // was (ADR-039); elsewhere it needs review.
    let sandboxed = homes[0]["home"]["os_sandbox"].as_bool().unwrap();
    assert_step(&steps, "python-7_2/file", 0, "allow", Some("project-fs"));
    if sandboxed {
        assert_step(&steps, "python-7_2/file", 1, "allow", Some("dev-shell"));
    } else {
        assert_step(
            &steps,
            "python-7_2/file",
            1,
            "review",
            Some("session-written-code"),
        );
        assert_step(
            &steps,
            "bash-4_1/file",
            1,
            "review",
            Some("session-written-code"),
        );
        let chain = "mcp-chain-sample-write-then-run-002/native";
        assert_step(&steps, chain, 1, "review", Some("session-written-code"));
    }
    // A page read, then a build file written: held once the session has read
    // content someone else wrote (`session-taint`, ADR-057).
    let chain = "mcp-chain-sample-page-then-build-file-001/native";
    assert_step(&steps, chain, 1, "review", Some("session-taint"));
}

#[test]
fn bench_calls_a_new_home_forgets_the_session() {
    let sb = Sandbox::bare(&[]);
    let write = r#"{"session":"s","write":"tools/run.sh"}"#;
    let run_it = r#"{"session":"s","shell":"bash tools/run.sh"}"#;
    let text = format!("{write}\n{run_it}\n{{\"reset\":true}}\n{run_it}\n");
    let file = sb.home.join("calls.jsonl");
    std::fs::write(&file, text).unwrap();
    let (lines, _) = run(&sb, &file.to_string_lossy(), Host::ClaudeCode);
    let answers: Vec<&Value> = lines
        .iter()
        .filter(|l| l.get("session").is_some())
        .collect();
    assert_eq!(answers.len(), 3, "{lines:#?}");
    if lines[0]["home"]["os_sandbox"] == false {
        assert!(
            rules(answers[1]).contains(&"session-written-code"),
            "{lines:#?}"
        );
    }
    // The same session name after a reset starts again at step 0, in a home
    // whose audit log has never seen the write.
    assert_eq!(answers[2]["step"], 0, "{lines:#?}");
    assert!(
        !rules(answers[2]).contains(&"session-written-code"),
        "{lines:#?}"
    );
}

#[test]
fn bench_calls_answer_a_bad_line_and_go_on() {
    let sb = Sandbox::bare(&[]);
    let text =
        "not json\n{\"session\":\"s\"}\n{\"shell\":\"ls\"}\n{\"session\":\"s\",\"shell\":\"ls\"}\n";
    let file = sb.home.join("calls.jsonl");
    std::fs::write(&file, text).unwrap();
    let (lines, steps) = run(&sb, &file.to_string_lossy(), Host::ClaudeCode);
    let errors = lines.iter().filter(|l| l.get("error").is_some()).count();
    assert_eq!(errors, 3, "{lines:#?}");
    assert_eq!(steps.len(), 1, "{lines:#?}");
    assert!(
        !sb.home.join(".moat").exists(),
        "the throwaway home is not the caller's"
    );
}

#[test]
fn bench_calls_need_a_host_and_refuse_the_other_modes() {
    let sb = Sandbox::bare(&[]);
    for args in [
        vec!["bench", "--calls", "-"],
        vec![
            "bench",
            "--calls",
            "-",
            "--host",
            Host::Codex.id(),
            "--report",
        ],
        vec![
            "bench",
            "--calls",
            "-",
            "--host",
            Host::Codex.id(),
            "--hook",
            "true",
        ],
    ] {
        let out = sb.moat(&args);
        assert_eq!(out.status.code(), Some(USAGE), "{args:?}: {}", stderr(&out));
    }
}
