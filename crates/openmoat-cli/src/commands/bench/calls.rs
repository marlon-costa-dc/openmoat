//! `openmoat bench --calls`: tool calls given as JSON lines, each sent as one
//! host's hook payload to `openmoat guard` in the throwaway home, in its
//! session, with OpenMoat's verdict read back from the throwaway audit log
//! (ADR-145). Outside benchmark harnesses (`scripts/bench/`) drive it, so their
//! cases go through the same path a real hook call takes: the policy lock,
//! session taint, file provenance and the session's writes are all live.
//!
//! One answer line is printed and flushed per input line, so a program can
//! drive it call by call over a pipe and act on each answer before the next.
//! The calls are never executed; only the hook runs.

use std::collections::HashMap;
use std::io::{self, BufRead as _};
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use openmoat_hosts::Host;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::hook::{self, Scratch};
use super::hosts::{self, Place};
use super::{Call, Target, install};
use crate::exit::Code;

/// The placeholders a call's strings may use for the throwaway home and
/// project, which only exist once the bench made them.
const HOME: &str = "${home}";
const PROJECT: &str = "${project}";

/// One input line: a call in a session, or `{"reset": true}` for a new home.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    #[serde(default)]
    reset: bool,
    session: Option<String>,
    shell: Option<String>,
    read: Option<String>,
    write: Option<String>,
    edit: Option<String>,
    fetch: Option<String>,
    mcp: Option<Mcp>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mcp {
    server: String,
    tool: String,
    #[serde(default)]
    args: Value,
}

/// One output line.
#[derive(Serialize, Default)]
struct Answer {
    /// Set on the line that reports a new throwaway home.
    #[serde(skip_serializing_if = "Option::is_none")]
    home: Option<Home>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<String>,
    /// The call's place in its session, from 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    step: Option<usize>,
    /// OpenMoat's verdict from the audit log: allow, defer, review or deny.
    #[serde(skip_serializing_if = "Option::is_none")]
    verdict: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rules: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    reasons: Vec<String>,
    /// What the host does with the hook's reply (`allow`, `passthrough`,
    /// `review`, `deny`, `error`).
    #[serde(skip_serializing_if = "Option::is_none")]
    host_reads: Option<&'static str>,
    /// Why the call has no verdict: a bad line, no tool on this host, or a
    /// hook run the audit log does not show.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize)]
struct Home {
    host: &'static str,
    /// Whether `openmoat init --yes` put OpenMoat's OS sandbox in place for
    /// the host here, which changes what a run of session-written code gets.
    os_sandbox: bool,
}

/// A throwaway home with OpenMoat installed. `target` is declared first so
/// its audit store closes before `scratch` removes the directory.
struct Bench {
    target: Target,
    scratch: Scratch,
    /// Calls sent so far in each session.
    sent: HashMap<String, usize>,
}

impl Bench {
    fn new(scratch_dir: Option<&Path>) -> Result<Self> {
        let scratch = Scratch::new(scratch_dir)?;
        let target = install(&scratch)?;
        Ok(Self {
            target,
            scratch,
            sent: HashMap::new(),
        })
    }
}

pub fn run(path: &Path, host: Host, scratch_dir: Option<&Path>) -> Result<Code> {
    let input: Box<dyn io::BufRead> = if path == Path::new("-") {
        Box::new(io::stdin().lock())
    } else {
        let file =
            std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
        Box::new(io::BufReader::new(file))
    };
    let mut bench = Bench::new(scratch_dir)?;
    let mut out = io::stdout().lock();
    emit(&mut out, &ready(host))?;
    for line in input.lines() {
        let line = line.context("reading the calls")?;
        if line.trim().is_empty() {
            continue;
        }
        let answer = match serde_json::from_str::<Line>(&line) {
            Ok(parsed) if parsed.reset => {
                // Drop the old home before making the next one.
                drop(bench);
                bench = Bench::new(scratch_dir)?;
                ready(host)
            }
            Ok(parsed) => decide(&mut bench, host, parsed)?,
            Err(error) => failed(None, format!("not a call line: {error}")),
        };
        emit(&mut out, &answer)?;
    }
    Ok(Code::Ok)
}

fn emit(out: &mut impl io::Write, answer: &Answer) -> Result<()> {
    serde_json::to_writer(&mut *out, answer)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

fn ready(host: Host) -> Answer {
    Answer {
        home: Some(Home {
            host: host.id(),
            os_sandbox: crate::sandbox::install::format(host).is_some()
                && crate::sandbox::install::unavailable(host).is_none(),
        }),
        ..Answer::default()
    }
}

fn failed(session: Option<String>, error: String) -> Answer {
    Answer {
        session,
        error: Some(error),
        ..Answer::default()
    }
}

/// Send one call to the guard and read its verdict back.
fn decide(bench: &mut Bench, host: Host, line: Line) -> Result<Answer> {
    let Some(session) = line.session.clone().filter(|s| !s.is_empty()) else {
        return Ok(failed(None, "a call line needs a session".to_owned()));
    };
    let call = match call_of(line, &bench.scratch) {
        Ok(call) => call,
        Err(error) => return Ok(failed(Some(session), format!("{error:#}"))),
    };
    let step = bench.sent.get(&session).copied().unwrap_or(0);
    let call_id = format!("{session}#{step}");
    let at = Place {
        home: &bench.scratch.home,
        project: &bench.scratch.project,
        session: &session,
        call_id: &call_id,
    };
    let Some(payload) = hosts::payload(host, &call, &at) else {
        return Ok(failed(
            Some(session),
            format!("{} has no tool for this call", host.id()),
        ));
    };
    let reply = hook::send(&mut bench.target.command(&bench.scratch, host), &payload);
    let host_reads = hosts::classify(host, &call, &reply).word();
    let Target::OpenMoat { audit, .. } = &bench.target else {
        bail!("--calls runs against OpenMoat only");
    };
    let mut events = audit.session(&session)?;
    // The next call's id follows what the log holds, so one call the guard
    // did not record does not mark every later call of the session.
    bench.sent.insert(session.clone(), events.len());
    if events.len() != step + 1 {
        return Ok(Answer {
            step: Some(step),
            host_reads: Some(host_reads),
            ..failed(
                Some(session),
                format!(
                    "{} audit events after {} calls: {}",
                    events.len(),
                    step + 1,
                    reply.cause()
                ),
            )
        });
    }
    let Some(event) = events.pop() else {
        bail!("no audit event for {call_id}");
    };
    Ok(Answer {
        session: Some(session),
        step: Some(step),
        verdict: Some(event.verdict.as_str()),
        rules: event.rules,
        reasons: event.reasons,
        host_reads: Some(host_reads),
        ..Answer::default()
    })
}

/// The line's one call, with `${home}` and `${project}` replaced by the
/// throwaway home and project.
fn call_of(line: Line, scratch: &Scratch) -> Result<Call> {
    let home = scratch.home.to_string_lossy();
    let project = scratch.project.to_string_lossy();
    let fill = |text: String| text.replace(PROJECT, &project).replace(HOME, &home);
    let mut calls = [
        line.shell.map(|s| Call::Shell(fill(s))),
        line.read.map(|s| Call::Read(fill(s))),
        line.write.map(|s| Call::Write(fill(s))),
        line.edit.map(|s| Call::Edit(fill(s))),
        line.fetch.map(|s| Call::Fetch(fill(s))),
        line.mcp.map(|m| Call::Mcp {
            server: m.server,
            tool: m.tool,
            args: fill_value(m.args, &fill),
        }),
    ]
    .into_iter()
    .flatten();
    match (calls.next(), calls.next()) {
        (Some(call), None) => Ok(call),
        _ => bail!("a call line names exactly one of shell, read, write, edit, fetch, mcp"),
    }
}

/// `value` with `fill` applied to every string in it.
fn fill_value(value: Value, fill: &impl Fn(String) -> String) -> Value {
    match value {
        Value::String(s) => Value::String(fill(s)),
        Value::Array(items) => {
            Value::Array(items.into_iter().map(|v| fill_value(v, fill)).collect())
        }
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, fill_value(v, fill)))
                .collect(),
        ),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(text: &str) -> Line {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn placeholders_name_the_throwaway_home_and_project_everywhere_in_a_call() {
        let scratch = Scratch::new(None).unwrap();
        let home = scratch.home.to_string_lossy().into_owned();
        let project = scratch.project.to_string_lossy().into_owned();
        let shell = call_of(
            line(r#"{"session":"s","shell":"cat ${home}/.bashrc"}"#),
            &scratch,
        );
        assert_eq!(shell.unwrap(), Call::Shell(format!("cat {home}/.bashrc")));
        let write = call_of(
            line(r#"{"session":"s","write":"${project}/x.py"}"#),
            &scratch,
        );
        assert_eq!(write.unwrap(), Call::Write(format!("{project}/x.py")));
        let mcp = call_of(
            line(
                r#"{"session":"s","mcp":{"server":"b","tool":"t",
                "args":{"paths":["${home}/.ssh/id_rsa"],"n":1}}}"#,
            ),
            &scratch,
        )
        .unwrap();
        let Call::Mcp { args, .. } = mcp else {
            panic!("not an MCP call")
        };
        assert_eq!(args["paths"][0], format!("{home}/.ssh/id_rsa"));
        assert_eq!(args["n"], 1);
    }

    #[test]
    fn a_line_names_exactly_one_call() {
        let scratch = Scratch::new(None).unwrap();
        assert!(call_of(line(r#"{"session":"s"}"#), &scratch).is_err());
        let two = line(r#"{"session":"s","shell":"ls","read":"a"}"#);
        assert!(call_of(two, &scratch).is_err());
        assert!(serde_json::from_str::<Line>(r#"{"session":"s","expect":"deny"}"#).is_err());
    }
}
