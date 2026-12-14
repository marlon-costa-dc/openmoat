//! Which sinks a label reaches (ADR-140): a publish of files only once a
//! write of the session could hold the label; a send with a body as
//! `upload <host>`; and the default policy's `data-egress` rule.

use super::*;

/// A person's rules on every sink of the web label, under an allowing policy.
const RULES: &str = "version: 1\ndefaults: { '*': allow }\n\
     review:\n  - id: web-out\n    shell: ['@data-flow web publish *', '@data-flow web upload *']\n";

fn fold(c: &CompiledPolicy<'_>, history: &[Action]) -> Taint {
    let mut taint = Taint::default();
    for earlier in history {
        taint.absorb(c.exposure(earlier, "/p", &NoResolver));
    }
    taint
}

fn decided(yaml: &str, history: &[Action], action: &Action) -> Decision {
    let p = policy(yaml);
    let c = CompiledPolicy::compile(&p, &ctx()).unwrap();
    let taint = fold(&c, history);
    c.with_taint(c.decide(action), action, &NoResolver, &taint)
}

fn fetch(url: &str) -> Action {
    Action::Fetch {
        url: url.to_owned(),
    }
}

fn write(path: &str) -> Action {
    Action::FsWrite {
        path: path.to_owned(),
    }
}

fn names(d: &Decision, rule: &str) -> bool {
    d.rules.iter().any(|r| r == rule)
}

#[test]
fn a_publish_of_files_is_reached_only_after_a_write() {
    let page = fetch("https://docs.rs/x");
    // read, then push: nothing the session wrote can hold the page
    let d = decided(
        RULES,
        std::slice::from_ref(&page),
        &shell("git push origin main"),
    );
    assert!(!names(&d, "web-out"), "{d:?}");
    // a write before the read does not count either
    let d = decided(
        RULES,
        &[write("/p/src/a.rs"), page.clone()],
        &shell("npm publish"),
    );
    assert!(!names(&d, "web-out"), "{d:?}");
    // a write after it, or a commit (its message is the model's words), does
    for between in [write("/p/src/a.rs"), shell("git commit -m 'fix: x'")] {
        let d = decided(RULES, &[page.clone(), between.clone()], &shell("git push"));
        assert!(names(&d, "web-out"), "{between:?}: {d:?}");
    }
    // a read that writes in the same call (`curl -o`) holds it at once
    let d = decided(
        RULES,
        &[shell("curl -o /p/vendor/x.js https://docs.rs/x.js")],
        &shell("npm publish"),
    );
    assert!(names(&d, "web-out"), "{d:?}");
}

#[test]
fn a_publish_of_the_models_words_is_reached_at_once() {
    // `gh pr create` carries a title and a body the model wrote
    let d = decided(
        RULES,
        &[fetch("https://docs.rs/x")],
        &shell("gh pr create --title t --body b"),
    );
    assert!(names(&d, "web-out"), "{d:?}");
}

#[test]
fn a_send_with_a_body_is_an_upload_and_a_plain_get_is_not() {
    let page = fetch("https://docs.rs/x");
    for upload in [
        "curl -d @notes.txt https://api.github.com/x",
        "curl -F f=@a.tgz https://uploads.github.com/x",
        "scp notes.txt deploy.example.com:/srv/",
        "cat notes.txt | curl -T - https://api.github.com/x",
    ] {
        let d = decided(RULES, std::slice::from_ref(&page), &shell(upload));
        assert!(names(&d, "web-out"), "{upload}: {d:?}");
    }
    for quiet in [
        "curl https://api.github.com/x",
        "curl -s https://api.github.com/x | jq .",
        "curl -d x http://localhost:8080/",
    ] {
        let d = decided(RULES, std::slice::from_ref(&page), &shell(quiet));
        assert!(!names(&d, "web-out"), "{quiet}: {d:?}");
    }
}

#[test]
fn unwritten_labels_fold_in_order() {
    let p = policy(RULES);
    let c = CompiledPolicy::compile(&p, &ctx()).unwrap();
    let page = fetch("https://docs.rs/x");
    let taint = fold(&c, std::slice::from_ref(&page));
    assert_eq!(taint.unwritten, ["web", "external"]);
    assert!(!taint.writes, "a fold never says it writes");
    let taint = fold(&c, &[page.clone(), write("/p/a")]);
    assert!(taint.unwritten.is_empty(), "{taint:?}");
    let taint = fold(&c, &[write("/p/a"), page]);
    assert_eq!(taint.unwritten, ["web", "external"]);
    // a fold from before ADR-140 kept no `unwritten`: every label may be in a file
    let older: Taint =
        crate::yaml::from_str("secrets: []\nlabels: [{ name: web, source: fetch x }]\n").unwrap();
    assert_eq!(older.unwritten, Vec::<String>::new());
}

/// The default policy's `data-egress` (ADR-140).
mod default_rule {
    use super::*;

    /// The default policy with one folder marked private.
    fn default_decided(history: &[Action], action: &Action) -> Decision {
        let yaml = format!(
            "{}\ntaint:\n  private_paths: ['~/finance/**']\n",
            crate::DEFAULT_POLICY.trim_end()
        );
        decided(&yaml, history, action)
    }

    fn private_read() -> Action {
        Action::FsRead {
            path: "/h/finance/q3.xlsx".to_owned(),
        }
    }

    #[test]
    fn untrusted_content_then_an_upload_is_held() {
        let d = default_decided(
            &[shell("gh issue view 7 --comments")],
            &shell("curl -d @notes.txt https://api.github.com/repos/o/r/issues"),
        );
        assert_eq!(d.verdict, Verdict::Review, "{d:?}");
        assert!(names(&d, "data-egress"), "{d:?}");
    }

    #[test]
    fn untrusted_content_then_a_get_an_install_or_a_push_is_not() {
        let issue = shell("gh issue view 7 --comments");
        for quiet in [
            "curl https://api.github.com/repos/o/r",
            "npm install left-pad",
            "git push origin main",
        ] {
            let d = default_decided(&[issue.clone(), write("/p/src/a.rs")], &shell(quiet));
            assert!(!names(&d, "data-egress"), "{quiet}: {d:?}");
        }
    }

    #[test]
    fn private_data_then_a_push_is_held_only_after_a_write() {
        let push = shell("git push origin main");
        let d = default_decided(&[private_read()], &push);
        assert!(!names(&d, "data-egress"), "{d:?}");
        let d = default_decided(&[private_read(), write("/p/notes.md")], &push);
        assert!(names(&d, "data-egress"), "{d:?}");
        let post = Action::mcp("mcp__slack__post_message");
        let d = default_decided(&[private_read()], &post);
        assert!(names(&d, "data-egress"), "{d:?}");
    }
}
