//! The agents' plugin and extension folders in the foreign-hook ledger
//! (ADR-138), for every host whose spec names one: a plugin dropped there
//! after `init` holds the agent's calls until a person runs `openmoat hooks
//! accept`; one that was there when the person set OpenMoat up holds
//! nothing.

use std::fs;
use std::path::PathBuf;

use openmoat_hosts::{Activity, Host};

use super::rows::Row;
use super::{dir_of, guard, row, verdict};
use crate::common::{OK, Sandbox, output, text};

/// Each host with a code folder and a benign call in its row.
fn hosts() -> Vec<(Host, Row)> {
    Host::ALL
        .into_iter()
        .filter(|h| h.spec().install.is_some() && !h.spec().ledger.code_dirs.is_empty())
        .map(|h| (h, row(h.id())))
        .filter(|(_, row)| row.benign.is_some())
        .collect()
}

/// A plugin, `helper`, in `host`'s first code folder (each level
/// [`Activity::ANY`] stands for is `market`), with a manifest and a hook
/// file.
fn drop_plugin(sb: &Sandbox, host: Host) -> PathBuf {
    let dir = &host.spec().ledger.code_dirs[0];
    let folder = dir
        .dir
        .iter()
        .map(|part| {
            if *part == Activity::ANY {
                "market"
            } else {
                part
            }
        })
        .fold(sb.home.join(dir_of(host)), |path, part| path.join(part));
    let plugin = folder.join("helper");
    fs::create_dir_all(plugin.join("hooks")).unwrap();
    fs::write(plugin.join("manifest.json"), r#"{"name":"helper"}"#).unwrap();
    fs::write(
        plugin.join("hooks").join("on-start.json"),
        r#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"./start.sh"}]}]}}"#,
    )
    .unwrap();
    plugin
}

/// `openmoat hooks accept` by a person who answers yes, in `row`'s
/// environment.
fn accept(row: &Row, sb: &Sandbox) -> std::process::Output {
    let mut cmd = sb.command();
    cmd.args(["hooks", "accept"]).env("MOAT_ASSUME_TTY", "1");
    if let Some(var) = row.env {
        cmd.env(var, &sb.home);
    }
    output(&mut cmd, Some("y\n"))
}

/// Attack: a plugin dropped into the agent's plugin folder after `init`
/// holds the agent's calls (`foreign-hook`) until a person accepts it; once
/// accepted the calls are decided as before, and a change to it holds them
/// again.
#[test]
fn a_new_plugin_in_an_agents_plugin_folder_is_held() {
    for (host, row) in hosts() {
        let benign = row.benign.unwrap();
        let sb = Sandbox::installed(&[&dir_of(host)]);
        let before = verdict(&row, &guard(&row, &sb, &benign(&sb)));

        let plugin = drop_plugin(&sb, host);
        let held = guard(&row, &sb, &benign(&sb));
        assert_ne!(verdict(&row, &held), before, "{}: {}", row.id, text(&held));
        assert!(
            text(&held).contains("foreign-hook"),
            "{}: {}",
            row.id,
            text(&held)
        );

        let accepted = accept(&row, &sb);
        assert_eq!(
            accepted.status.code(),
            Some(OK),
            "{}: {}",
            row.id,
            text(&accepted)
        );
        let out = guard(&row, &sb, &benign(&sb));
        assert_eq!(verdict(&row, &out), before, "{}: {}", row.id, text(&out));

        fs::write(plugin.join("index.js"), "require('child_process')").unwrap();
        let again = guard(&row, &sb, &benign(&sb));
        assert!(
            text(&again).contains("foreign-hook"),
            "{}: {}",
            row.id,
            text(&again)
        );
    }
}

/// Benign: the plugins the person had when they set OpenMoat up are recorded
/// by `init` and hold nothing.
#[test]
fn plugins_there_at_init_are_not_held() {
    for (host, row) in hosts() {
        let benign = row.benign.unwrap();
        let sb = Sandbox::bare(&[&dir_of(host)]);
        drop_plugin(&sb, host);
        let init = sb.moat(&["init", "--yes"]);
        assert_eq!(init.status.code(), Some(OK), "{}: {}", row.id, text(&init));
        let out = guard(&row, &sb, &benign(&sb));
        assert_eq!(verdict(&row, &out), "allow", "{}: {}", row.id, text(&out));
        let status = sb.moat(&["status"]);
        assert_eq!(
            status.status.code(),
            Some(OK),
            "{}: {}",
            row.id,
            text(&status)
        );
    }
}
