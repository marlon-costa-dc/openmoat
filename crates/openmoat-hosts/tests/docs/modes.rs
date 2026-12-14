//! "When no one is asked" in `docs/PROTECTION.md` and `docs/LIMITS.md`
//! (ADR-134): for each agent, what its hook is shown of the modes in which a
//! call runs with no person asked, what a call held there becomes, and what
//! the hook is not shown, from [`openmoat_hosts::Reviews`].

use openmoat_hosts::{Host, Reviews};

use crate::{check, hosts};

/// One row per agent.
pub(crate) fn table() -> Vec<String> {
    let mut lines = vec![
        "| Agent | The hook is shown | A call held there (`unattended: review`) | Not shown \
         to the hook | Source |"
            .to_owned(),
        "|---|---|---|---|---|".to_owned(),
    ];
    for host in hosts() {
        let spec = host.spec();
        let reviews = &spec.reviews;
        let sources = reviews
            .modes
            .sources
            .iter()
            .enumerate()
            .map(|(i, url)| format!("[{}]({url})", i + 1))
            .collect::<Vec<_>>()
            .join(" ");
        let not_shown = match reviews.modes.not_shown {
            "" => "nothing known".to_owned(),
            text => text.to_owned(),
        };
        lines.push(format!(
            "| {} | {} | {} | {not_shown} | {sources} |",
            spec.display_name,
            shown(reviews).unwrap_or_else(|| "nothing".to_owned()),
            held(reviews),
        ));
    }
    lines
}

/// What the hook is shown, or `None` when nothing.
fn shown(reviews: &Reviews) -> Option<String> {
    let code = |names: &[&str]| {
        names
            .iter()
            .map(|n| format!("`{n}`"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut parts = Vec::new();
    if !reviews.unattended_modes.is_empty() {
        parts.push(format!(
            "permission mode {}",
            code(reviews.unattended_modes)
        ));
    }
    if !reviews.edit_modes.is_empty() {
        let commands = if reviews.edit_mode_commands.is_empty() {
            String::new()
        } else {
            format!(" and {}", code(reviews.edit_mode_commands))
        };
        parts.push(format!(
            "{} for a file edit{commands}",
            code(reviews.edit_modes)
        ));
    }
    if let Some(payload) = reviews.modes.payload {
        parts.push(payload.to_owned());
    }
    if let Some(unseen) = &reviews.unseen {
        for name in unseen.env {
            parts.push(format!("`{name}` set"));
        }
        for (name, value) in unseen.env_values {
            parts.push(format!("`{name}={value}`"));
        }
        if unseen.config.is_some() {
            let file = unseen
                .file
                .map_or_else(|| "the hook file".to_owned(), |file| format!("`{file}`"));
            parts.push(format!("a setting in {file}"));
        }
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

/// What a `review` or a held `defer` becomes where the hook sees such a mode.
fn held(reviews: &Reviews) -> String {
    const DENY: &str = "a deny that says how to approve it";
    if shown(reviews).is_none() {
        return if reviews.on_pre_tool_use.is_some() {
            format!("none seen: a review is {DENY} in every mode, a deferred call is not held")
        } else {
            "none seen: the agent decides".to_owned()
        };
    }
    if reviews.on_pre_tool_use.is_some() {
        return DENY.to_owned();
    }
    let code = |modes: &[&str]| {
        modes
            .iter()
            .map(|m| format!("`{m}`"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let denied: Vec<&str> = reviews
        .unattended_modes
        .iter()
        .filter(|m| reviews.prompt_free_modes.contains(m))
        .copied()
        .collect();
    let asked: Vec<&str> = reviews
        .unattended_modes
        .iter()
        .chain(reviews.edit_modes)
        .filter(|m| !reviews.prompt_free_modes.contains(m))
        .copied()
        .collect();
    let mut parts = Vec::new();
    if !denied.is_empty() {
        parts.push(format!("in {}: {DENY}", code(&denied)));
    } else if reviews.unseen.is_some() || reviews.modes.payload.is_some() {
        parts.push(DENY.to_owned());
    }
    if !asked.is_empty() {
        parts.push(format!(
            "in {}: the agent's prompt to the person",
            code(&asked)
        ));
    }
    parts.join("; ")
}

#[test]
fn protection_and_limits_list_when_no_one_is_asked() {
    for file in ["docs/PROTECTION.md", "docs/LIMITS.md"] {
        check(file, &[("hosts-unattended", table())]);
    }
}

/// Every agent the docs list has a row, and one whose hook sees no such
/// mode says what it is not shown, so no row claims silence it cannot back.
#[test]
fn an_agent_that_sees_no_mode_names_what_it_misses() {
    for host in Host::EVERY {
        let reviews = &host.spec().reviews;
        if shown(reviews).is_none() {
            assert!(
                !reviews.modes.not_shown.is_empty(),
                "{host}: no mode seen and none named as not shown"
            );
        }
    }
}
