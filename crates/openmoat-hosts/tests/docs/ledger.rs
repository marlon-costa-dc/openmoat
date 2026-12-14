//! "Other hooks" in `docs/POLICY.md` §5.5 and `docs/LIMITS.md` (ADR-138):
//! the plugin and extension folders the foreign-hook ledger reads for each
//! agent, what loads from them and the agent's page that says so, from
//! [`openmoat_hosts::Ledger::code_dirs`].

use openmoat_hosts::{Activity, Host};

use crate::{check, hosts};

/// One row per folder.
pub(crate) fn table() -> Vec<String> {
    let mut lines = vec![
        "| Agent | Folder, in its configuration directory | What loads from it | Source |"
            .to_owned(),
        "|---|---|---|---|".to_owned(),
    ];
    for host in hosts() {
        let spec = host.spec();
        for dir in spec.ledger.code_dirs {
            let path = dir
                .dir
                .iter()
                .map(|part| if *part == Activity::ANY { "*" } else { part })
                .collect::<Vec<_>>()
                .join("/");
            let own = if dir.own.is_empty() {
                String::new()
            } else {
                let names: Vec<String> = dir.own.iter().map(|n| format!("`{n}`")).collect();
                format!(" (OpenMoat's own {} left out)", names.join(", "))
            };
            lines.push(format!(
                "| {} | `{path}/`{own} | {} | [docs]({}) |",
                spec.display_name, dir.what, dir.source
            ));
        }
    }
    lines
}

#[test]
fn policy_and_limits_list_the_plugin_folders_the_ledger_reads() {
    for file in ["docs/POLICY.md", "docs/LIMITS.md"] {
        check(file, &[("hosts-code-dirs", table())]);
    }
}

/// The table names every agent whose spec has a folder; one without is
/// named nowhere in it, so no row claims a folder the ledger does not read.
#[test]
fn every_agent_with_a_plugin_folder_has_a_row() {
    let rows = table().join("\n");
    for host in Host::EVERY {
        let named = rows.contains(&format!("| {} |", host.display_name()));
        assert_eq!(named, !host.spec().ledger.code_dirs.is_empty(), "{host}");
    }
}
