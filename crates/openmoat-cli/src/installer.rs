//! The control plane the release was built for (ADR-104).
//!
//! `openmoat init` keeps its own state person-owned: an agent that can re-pin
//! can grant itself anything, so a re-pin over an existing lock is refused to
//! any process that descends from an agent (`terminal/ancestry.rs`). A host
//! whose agents are all managed by one local control plane needs that plane to
//! own the lifecycle instead of a terminal.
//!
//! The release build embeds the control plane's launcher path and its SHA-256
//! (`OPENMOAT_INSTALLER_ANCHOR`, `"<absolute path> <sha256>"`); a build without
//! it disables the capability. A request is accepted only when this process's
//! parent is a Python 3 interpreter running the anchored file as
//! `<interpreter> <path> …` with no variable that runs other code first
//! (`installer/ancestor.rs`), and the file's bytes still hash to the anchor.
//! Every other process is refused, including one detached from an agent and
//! any descendant of the control plane: this is an identity check on the
//! caller, not the parent-process escape the threat model documents.

#[cfg(target_os = "linux")]
mod ancestor;

/// `"<absolute path> <sha256>"`; empty when the build has no control plane.
const ANCHOR: &str = match option_env!("OPENMOAT_INSTALLER_ANCHOR") {
    Some(value) => value,
    None => "",
};

/// Split an anchor into its path and digest; `None` for an empty or malformed
/// one. The path may hold spaces, so the digest is cut from the right.
fn parse_anchor(raw: &str) -> Option<(&str, &str)> {
    let (path, digest) = raw.rsplit_once(' ')?;
    if path.is_empty()
        || !path.starts_with('/')
        || digest.len() != 64
        || !digest.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some((path, digest))
}

/// The commands the declared control plane owns: installing the policy and
/// hooks, accepting its own MCP definitions and writing the sandboxes the
/// policy produces. Every other person-only command stays person-only.
const LIFECYCLE: &[&str] = &[
    "openmoat init",
    "openmoat mcp accept",
    "openmoat sandbox sync",
];

/// The policy `init --policy` declares, read and linted; nothing is written.
/// The caller must be the control plane the release was built for or a person
/// at a terminal, except for a dry run, which only validates. `init` reviews
/// the text against the pinned policy (`init/refuse.rs`) before it
/// [`install_declared_policy`]s it, so a refused re-pin leaves the policy and
/// its lock as they were. `control_plane` is [`authorized`]'s answer.
pub(crate) fn declared_policy(
    file: Option<&std::path::Path>,
    dry_run: bool,
    control_plane: bool,
) -> anyhow::Result<Option<String>> {
    use anyhow::{Context, bail};

    let Some(file) = file else {
        return Ok(None);
    };
    if !dry_run && !control_plane && !crate::terminal::interactive() {
        bail!(
            "`openmoat init --policy` must be run by the control plane this \
             release was built for, or by a person at a terminal"
        );
    }
    let bytes =
        std::fs::read(file).with_context(|| format!("reading policy {}", file.display()))?;
    let text = String::from_utf8(bytes)
        .with_context(|| format!("policy {} is not UTF-8", file.display()))?;
    openmoat_core::Policy::parse(&text)
        .with_context(|| format!("policy {} does not lint", file.display()))?;
    Ok(Some(text))
}

/// Install the [`declared_policy`] the re-pin review let through.
pub(crate) fn install_declared_policy(
    home: &crate::home::Home,
    text: &str,
    detail: &mut crate::render::Deferred,
) -> anyhow::Result<()> {
    use std::io::Write as _;

    let how = if home.install_policy(text.as_bytes())? {
        "installed"
    } else {
        "unchanged"
    };
    writeln!(
        detail,
        "✔ policy           {} ({how})",
        home.policy_path().display()
    )?;
    Ok(())
}

/// Whether the declared control plane may run `command` unattended.
pub(crate) fn authorized_for(command: &str) -> bool {
    !command.contains("--managed")
        && LIFECYCLE
            .iter()
            .any(|allowed| command == *allowed || command.starts_with(&format!("{allowed} ")))
        && authorized()
}

/// Whether this process was started by the anchored control plane; read
/// once per process, so every check of one invocation sees one answer.
pub(super) fn authorized() -> bool {
    static ANSWER: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ANSWER.get_or_init(started_by_control_plane)
}

/// [`authorized`], read from the parent process and the anchored file.
#[cfg(target_os = "linux")]
fn started_by_control_plane() -> bool {
    let Some((path, digest)) = parse_anchor(ANCHOR) else {
        return false;
    };
    let pid = std::os::unix::process::parent_id();
    let parent = (pid > 1).then(|| ancestor::Process::read(pid));
    ancestor::runs_launcher(parent.as_ref(), path)
        && std::fs::read(path).is_ok_and(|bytes| crate::integrity::sha256_hex(&bytes) == digest)
}

/// The capability is Linux-only for now; every other platform keeps the
/// person-only rule.
#[cfg(not(target_os = "linux"))]
fn started_by_control_plane() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::parse_anchor;

    const DIGEST: &str = "82213f68566ac8d1c52f9c034cfad17fe5531eb618bb820bbaef18b537358212";

    #[test]
    fn an_anchor_needs_an_absolute_path_and_a_sha256() {
        assert_eq!(
            parse_anchor(&format!("/home/me/ai-hub {DIGEST}")),
            Some(("/home/me/ai-hub", DIGEST))
        );
        assert_eq!(parse_anchor(""), None);
        assert_eq!(parse_anchor("/home/me/ai-hub"), None);
        assert_eq!(parse_anchor(&format!("ai-hub {DIGEST}")), None);
        assert_eq!(parse_anchor("/home/me/ai-hub nothex"), None);
    }
}
