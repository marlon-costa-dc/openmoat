//! `moat trust`: let a repository policy's allow rules apply (ADR-022).
//!
//! Person-only, like `moat allow`: trust widens the policy, so it needs a
//! terminal and an intact lock, and the default policy denies it to agents.
//! It shows the file it would trust (path, digest, what it allows, reviews and
//! denies next to the person's own policy) and writes the record only on an
//! explicit yes: an agent may have edited the file just before.

use std::io::Write as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use openmoat_core::{Kind, Policy, REPO_RULE_PREFIX, RuleGroup};

use crate::cli::TrustArgs;
use crate::exit::Code;
use crate::home::{self, Home};
use crate::integrity::{self, HookPins};
use crate::render::{self, Deferred};
use crate::repo::Found;
use crate::trust::Trust;
use crate::{context, project, repo};

pub fn run(args: &TrustArgs) -> Result<Code> {
    crate::terminal::refuse_agent("openmoat trust")?;
    if !crate::terminal::interactive() {
        bail!("`openmoat trust` must be run by a person in a terminal, not from a hook or script");
    }
    let home = Home::locate()?;
    integrity::refuse_drift(&home, "change trust")?;
    let start = context::absolute(args.repo.as_deref().unwrap_or(Path::new(".")))?;
    let root = project::root_of(&start, &home::user_home()?).with_context(|| {
        format!(
            "{} is not in a project: it is the home directory, one of its ancestors or a filesystem root",
            start.display()
        )
    })?;

    let path = home.trust_path();
    let mut trust = Trust::load(&path)?;
    let mut out = Deferred::default();
    let mut pass = None;
    if args.revoke {
        if !revoke(&home, &mut trust, &root)? {
            writeln!(out, "{} is not trusted; nothing to revoke", root.display())?;
            out.finish()?;
            return Ok(Code::Ok);
        }
        writeln!(
            out,
            "✔ revoked: the repository policy of {} only tightens again",
            root.display()
        )?;
    } else {
        // A file that does not parse cannot be trusted: `find` says why.
        let found = repo::find(&home, &root)?
            .with_context(|| format!("{} has no .moat/policy.yaml", root.display()))?;
        let user = home.load_policy().ok();
        show(
            &mut out,
            &found,
            user.as_ref(),
            trust.repos.get(&found.root),
        )?;
        if !super::edit::confirm(&mut out, "Trust this file? [y/N] ")? {
            writeln!(
                out,
                "nothing trusted: the repository policy still only tightens"
            )?;
            out.finish()?;
            return Ok(Code::Ok);
        }
        writeln!(
            out,
            "✔ trusted {}  sha256:{}: its {} allow rule(s) apply until the file changes",
            found.path.display(),
            found.digest,
            found.policy.allow.len()
        )?;
        if user.is_some_and(|user| user.require_signed_repo_policy) {
            writeln!(
                out,
                "  note: your policy sets `require_signed_repo_policy: true`, so they apply only while a trusted key signs the file"
            )?;
        }
        // Revoking only tightens; trusting widens, so it asks the gate.
        let details = user_widenings(&home, &found);
        pass = Some((
            crate::gate::pass(&home, "openmoat trust")?,
            format!("trusted {}  sha256:{}", found.path.display(), found.digest),
            details,
        ));
        trust.repos.insert(found.root, found.digest);
    }
    trust.save(&path)?;
    if let Some((pass, what, details)) = pass {
        pass.record(&home, &what, &details);
    }
    let lock = integrity::repin(&home, &crate::install::hook_binary()?, HookPins::Keep)?;
    writeln!(out, "✔ lock re-pinned ({} files)", lock.entries.len())?;
    out.finish()?;
    Ok(Code::Ok)
}

fn revoke(home: &Home, trust: &mut Trust, root: &Path) -> Result<bool> {
    let mut removed = false;
    for root in repo::roots(home, root)? {
        removed |= trust.repos.remove(&repo::root_key(&root)?).is_some();
    }
    Ok(removed)
}

/// What trusting `found` changes, for the person to read before answering:
/// the file and its digest, the allow rules trust adds (and which of them a
/// deny rule of the person's policy makes moot), and the review and deny rules
/// that apply trusted or not. `before` is the digest trusted until now.
fn show(
    out: &mut impl std::io::Write,
    found: &Found,
    user: Option<&Policy>,
    before: Option<&String>,
) -> Result<()> {
    render::line(out, &format!("repository policy {}", found.path.display()))?;
    writeln!(out, "  sha256:{}", found.digest)?;
    match before {
        Some(old) if *old == found.digest => writeln!(out, "  already trusted as it is")?,
        Some(old) => writeln!(out, "  replaces the trust given to sha256:{old}")?,
        None => {}
    }
    let shadowed: Vec<String> = user
        .and_then(|user| found.policy.merge(user, true).ok())
        .map(|merged| {
            openmoat_core::lint::warnings(&merged)
                .into_iter()
                .filter(|w| w.rule.starts_with(REPO_RULE_PREFIX))
                .map(|w| w.rule)
                .collect()
        })
        .unwrap_or_default();
    let p = &found.policy;
    writeln!(
        out,
        "  trusting it adds {} allow rule(s) to your policy; your deny rules still win:",
        p.allow.len()
    )?;
    for group in &p.allow {
        let id = format!("{REPO_RULE_PREFIX}{}", group.id);
        let note = if shadowed.contains(&id) {
            " (a deny rule covers some or all of it, and deny wins)"
        } else {
            ""
        };
        render::line(out, &format!("    allow {id}: {}{note}", patterns(group)))?;
    }
    if let Some(user) = user {
        widening(out, found, user)?;
    }
    writeln!(
        out,
        "  its {} review and {} deny rule(s) apply trusted or not:",
        p.review.len(),
        p.deny.len()
    )?;
    for (verdict, groups) in [("review", &p.review), ("deny", &p.deny)] {
        for group in groups {
            let id = format!("{REPO_RULE_PREFIX}{}", group.id);
            render::line(out, &format!("    {verdict} {id}: {}", patterns(group)))?;
        }
    }
    if user.is_none() {
        writeln!(
            out,
            "  (your policy could not be read, so rules it makes moot are not marked)"
        )?;
    }
    Ok(())
}

/// What trusting `found` moves toward allow (ADR-111): the person's policy
/// with the file merged untrusted against merged trusted, decided over the
/// same cases.
fn widening(out: &mut impl std::io::Write, found: &Found, user: &Policy) -> Result<()> {
    let (Ok(before), Ok(after)) = (
        found.policy.merge(user, false),
        found.policy.merge(user, true),
    ) else {
        return Ok(());
    };
    let report = crate::widen::compare(&before, &after, &[])?;
    if report.widens() {
        writeln!(out, "  trusting it widens your policy:")?;
        crate::widen::write_widenings(out, &report, false)?;
    } else {
        writeln!(out, "  trusting it moves no call toward allow")?;
    }
    Ok(())
}

/// The ledger's lines for trusting `found` (ADR-117): what [`widening`]
/// shows; none when the person's policy cannot be read.
fn user_widenings(home: &Home, found: &Found) -> Vec<String> {
    let Ok(user) = home.load_policy() else {
        return Vec::new();
    };
    let (Ok(before), Ok(after)) = (
        found.policy.merge(&user, false),
        found.policy.merge(&user, true),
    ) else {
        return Vec::new();
    };
    crate::widen::compare(&before, &after, &[])
        .map(|report| crate::widen::ledger_lines(&report))
        .unwrap_or_default()
}

/// `shell: a, b; net: c`: what one allow group lets through.
fn patterns(group: &RuleGroup) -> String {
    Kind::ALL
        .into_iter()
        .filter(|k| !group.patterns(*k).is_empty())
        .map(|k| format!("{}: {}", k.as_str(), group.patterns(k).join(", ")))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use openmoat_core::RepoPolicy;

    use super::*;

    fn found(yaml: &str) -> Found {
        Found {
            path: "/code/app/.moat/policy.yaml".into(),
            root: "/code/app".into(),
            digest: "ab12".into(),
            text: yaml.to_owned(),
            policy: RepoPolicy::parse(yaml).unwrap(),
        }
    }

    /// A repository policy nobody trusted is raise-only (ADR-022, ADR-117 §4):
    /// merged into the default policy it moves no case toward allow, whatever
    /// allow rules it carries; trusted, the same file does.
    #[test]
    fn an_untrusted_repository_policy_only_tightens() {
        let yaml = "version: 1\nallow:\n  - id: all\n    shell: ['*']\n    fs.read: ['**']\n    \
                    net: ['*']\nreview:\n  - id: rel\n    shell: ['make release']\n";
        let user = Policy::parse(openmoat_core::DEFAULT_POLICY).unwrap();
        let repo = found(yaml).policy;
        let untrusted = repo.merge(&user, false).unwrap();
        let report = crate::widen::compare(&user, &untrusted, &[]).unwrap();
        assert!(!report.widens(), "{:?}", report.widenings.first());
        let trusted = repo.merge(&user, true).unwrap();
        let report = crate::widen::compare(&untrusted, &trusted, &[]).unwrap();
        assert!(report.widens());
    }

    #[test]
    fn the_question_names_the_file_its_digest_and_every_rule() {
        let yaml = "version: 1\nallow:\n  - id: deploy\n    shell: ['make deploy']\n  \
                    - id: keys\n    fs.read: ['~/.ssh/**']\nreview:\n  - id: rel\n    \
                    shell: ['make release']\ndeny:\n  - id: no-push\n    shell: ['git push']\n";
        let user = Policy::parse(
            "version: 1\ndeny:\n  - id: keys\n    fs.read: ['~/.ssh/**']\n\
             allow:\n  - id: dev\n    shell: ['make *']\n",
        )
        .unwrap();
        let mut out = Vec::new();
        show(&mut out, &found(yaml), Some(&user), Some(&"0ld".to_owned())).unwrap();
        let shown = String::from_utf8(out).unwrap();
        for part in [
            "repository policy /code/app/.moat/policy.yaml\n",
            "  sha256:ab12\n",
            "replaces the trust given to sha256:0ld",
            "adds 2 allow rule(s) to your policy; your deny rules still win",
            "    allow repo:deploy: shell: make deploy\n",
            "    allow repo:keys: fs.read: ~/.ssh/** (a deny rule covers some or all of it",
            "its 1 review and 1 deny rule(s) apply trusted or not",
            "    review repo:rel: shell: make release\n",
            "    deny repo:no-push: shell: git push\n",
        ] {
            assert!(shown.contains(part), "{part}: {shown}");
        }

        let mut out = Vec::new();
        show(&mut out, &found(yaml), None, Some(&"ab12".to_owned())).unwrap();
        let shown = String::from_utf8(out).unwrap();
        assert!(shown.contains("already trusted as it is"), "{shown}");
        assert!(
            shown.contains("allow repo:deploy: shell: make deploy\n"),
            "{shown}"
        );
        assert!(shown.contains("could not be read"), "{shown}");
    }

    /// A right-to-left override in a rule would show it in another order than
    /// it is read: the question shows `?` in its place.
    #[test]
    fn the_question_shows_no_bidirectional_characters() {
        let yaml =
            "version: 1\nallow:\n  - id: deploy\n    shell: ['make \u{202E}yolped\u{202C} *']\n";
        let mut out = Vec::new();
        show(&mut out, &found(yaml), None, None).unwrap();
        let shown = String::from_utf8(out).unwrap();
        assert!(!shown.contains('\u{202E}'), "{shown:?}");
        assert!(
            shown.contains("allow repo:deploy: shell: make ?yolped? *"),
            "{shown}"
        );
    }

    #[test]
    fn revoke_in_a_worktree_removes_local_and_main_trust_without_parsing_policy() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("state"));
        let main = dir.path().join("main");
        let linked = dir.path().join("linked");
        let common = main.join(".git");
        let admin = common.join("worktrees/linked");
        std::fs::create_dir_all(&admin).unwrap();
        std::fs::create_dir_all(&linked).unwrap();
        std::fs::create_dir_all(common.join("objects")).unwrap();
        std::fs::create_dir_all(common.join("refs")).unwrap();
        std::fs::write(common.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(common.join("config"), "[core]\n bare = false\n").unwrap();
        std::fs::write(admin.join("commondir"), "../..\n").unwrap();
        std::fs::write(admin.join("gitdir"), linked.join(".git").to_str().unwrap()).unwrap();
        std::fs::write(
            linked.join(".git"),
            format!("gitdir: {}\n", admin.display()),
        )
        .unwrap();
        std::fs::create_dir_all(home.root()).unwrap();
        crate::environment::Snapshot::capture()
            .save(&home.environment_path())
            .unwrap();
        for policy in [None, Some("version: 1\ndeny: [\n")] {
            for root in [&main, &linked] {
                if let Some(text) = policy {
                    std::fs::create_dir_all(root.join(".moat")).unwrap();
                    std::fs::write(root.join(".moat/policy.yaml"), text).unwrap();
                }
            }
            let mut records = Trust::default();
            for root in [&main, &linked] {
                records
                    .repos
                    .insert(repo::root_key(root).unwrap(), "digest".to_owned());
            }
            assert!(revoke(&home, &mut records, &linked).unwrap());
            assert!(records.repos.is_empty());
            assert!(!revoke(&home, &mut records, &linked).unwrap());
        }
    }
}
