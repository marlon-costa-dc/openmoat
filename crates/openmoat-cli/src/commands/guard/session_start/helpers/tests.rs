use openmoat_core::Policy;

use super::for_session;

const GIT_MINT: &str = "  - id: gh-git\n    host: github.com\n    header: Authorization\n    \
                        helper: { git: { username: x-access-token } }\n    source:\n      mint:\n        \
                        github-app:\n          app: Iv23liExample\n          installation: 42\n          \
                        key: ~/.config/moat/app.pem\n          repositories: [openmoat]\n          \
                        permissions: { contents: write }\n";

const AWS_MINT: &str = "  - id: s3\n    host: s3.us-east-1.amazonaws.com\n    \
                        header: X-Amz-Security-Token\n    helper: aws\n    source:\n      mint:\n        \
                        aws-sts:\n          role: arn:aws:iam::123456789012:role/agent\n          \
                        region: us-east-1\n          actions: [s3:GetObject]\n          \
                        resources: ['arn:aws:s3:::bucket/*']\n";

/// A long-lived token from an environment variable, with a git helper.
const GIT_LONG_LIVED: &str = "  - id: gh-pat\n    host: git.example.com\n    header: Authorization\n    \
                              helper: { git: { username: me } }\n    source: { env: FAKE_GH }\n";

const MOAT: &str = "/opt/open moat/openmoat";

fn policy(secrets: &[&str]) -> Policy {
    Policy::parse(&format!("version: 1\nsecrets:\n{}", secrets.concat())).unwrap()
}

/// The binary the helpers run, as `for_session` asks for it.
fn moat() -> &'static dyn Fn() -> anyhow::Result<String> {
    &|| Ok(MOAT.to_owned())
}

#[test]
fn a_minted_git_secret_gets_a_reset_then_the_helper_for_its_host() {
    let (lines, notes) = for_session(&policy(&[GIT_MINT]), "s-git", moat());
    let lines = lines.unwrap();
    assert!(
        lines.contains("__openmoat_git 'credential.https://github.com.helper' ''\n"),
        "{lines}"
    );
    assert!(
        lines.contains(
            r"__openmoat_git 'credential.https://github.com.helper' '!'\''/opt/open moat/openmoat'\'' credential git '\''gh-git'\'''"
        ),
        "{lines}"
    );
    assert!(lines.ends_with("unset -f __openmoat_git; unset __openmoat_n\n"));
    assert!(!lines.contains("AWS_"), "{lines}");
    assert!(notes.join(" ").contains("`gh-git`"), "{notes:?}");
}

/// The attack: a secret the person holds for good (here an environment
/// variable) with `helper:`. Any command of the session could start the
/// helper, so the session gets none for it, and the row says why.
#[test]
fn a_long_lived_secret_gets_no_helper() {
    let (lines, notes) = for_session(&policy(&[GIT_LONG_LIVED]), "s-long", moat());
    assert_eq!(lines, None);
    assert!(notes.join(" ").contains("`gh-pat`"), "{notes:?}");
    assert!(notes.join(" ").contains("not minted"), "{notes:?}");
    // Beside a minted one: only the minted one is set up.
    let (lines, notes) = for_session(&policy(&[GIT_LONG_LIVED, GIT_MINT]), "s-both", moat());
    let lines = lines.unwrap();
    assert!(lines.contains("github.com"), "{lines}");
    assert!(!lines.contains("git.example.com"), "{lines}");
    assert!(!lines.contains("gh-pat"), "{lines}");
    assert!(notes.join(" ").contains("not minted"), "{notes:?}");
}

#[test]
fn a_policy_without_helpers_writes_nothing() {
    let none = Policy::parse("version: 1\n").unwrap();
    assert_eq!(for_session(&none, "s-none", moat()), (None, Vec::new()));
    let failing = || -> anyhow::Result<String> { anyhow::bail!("no binary") };
    let (lines, notes) = for_session(&policy(&[GIT_MINT]), "s-fail", &failing);
    assert_eq!(lines, None);
    assert!(notes[0].contains("no binary"), "{notes:?}");
}

#[test]
fn a_minted_aws_secret_gets_a_config_file_of_the_session_and_no_value() {
    let session = format!("t{}-aws", std::process::id());
    let (lines, _) = for_session(&policy(&[AWS_MINT]), &session, moat());
    let lines = lines.unwrap();
    let file = |name: &str| {
        lines
            .lines()
            .find_map(|l| l.strip_prefix(&format!("export {name}='")))
            .and_then(|rest| rest.strip_suffix('\''))
            .unwrap_or_else(|| panic!("{name}: {lines}"))
            .to_owned()
    };
    let config = std::fs::read_to_string(file("AWS_CONFIG_FILE")).unwrap();
    assert!(
        config.contains("credential_process = \"/opt/open moat/openmoat\" credential aws s3"),
        "{config}"
    );
    let credentials = file("AWS_SHARED_CREDENTIALS_FILE");
    assert_eq!(std::fs::read_to_string(&credentials).unwrap(), "");
    assert!(
        lines.contains("export AWS_PROFILE='openmoat-s3'\n"),
        "{lines}"
    );
    assert!(
        lines.contains("unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY"),
        "{lines}"
    );
    assert!(credentials.contains(&format!("moat-session-{session}-helpers")));
    let dir = std::path::Path::new(&credentials).parent().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

/// The lines run as shell code before each command: the entries come after
/// those the command's environment already has, which stay as they were.
#[cfg(unix)]
#[test]
fn the_git_lines_append_after_the_commands_own_entries_in_each_shell() {
    let (lines, _) = for_session(&policy(&[GIT_MINT]), "s-shell", moat());
    let lines = lines.unwrap();
    let script = format!("{lines}env\n");
    for shell in ["/bin/sh", "/bin/bash", "/bin/zsh"] {
        if !std::path::Path::new(shell).exists() {
            continue;
        }
        let run = |env: &[(&str, &str)]| {
            let out = std::process::Command::new(shell)
                .arg("-c")
                .arg(&script)
                .env_clear()
                .envs(env.iter().copied())
                .output()
                .unwrap();
            assert!(out.status.success(), "{shell}: {out:?}");
            String::from_utf8(out.stdout).unwrap()
        };
        let env = run(&[
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "safe.bareRepository"),
            ("GIT_CONFIG_VALUE_0", "explicit"),
        ]);
        for line in [
            "GIT_CONFIG_COUNT=3",
            "GIT_CONFIG_KEY_0=safe.bareRepository",
            "GIT_CONFIG_VALUE_0=explicit",
            "GIT_CONFIG_KEY_1=credential.https://github.com.helper",
            "GIT_CONFIG_VALUE_1=",
            "GIT_CONFIG_KEY_2=credential.https://github.com.helper",
            "GIT_CONFIG_VALUE_2=!'/opt/open moat/openmoat' credential git 'gh-git'",
        ] {
            assert!(env.lines().any(|l| l == line), "{shell}: {line} in {env}");
        }
        assert!(!env.contains("__openmoat"), "{shell}: {env}");
        let fresh = run(&[]);
        assert!(
            fresh.lines().any(|l| l == "GIT_CONFIG_COUNT=2"),
            "{shell}: {fresh}"
        );
        // A count git would refuse is left alone.
        let broken = run(&[("GIT_CONFIG_COUNT", "x")]);
        assert!(
            broken.lines().any(|l| l == "GIT_CONFIG_COUNT=x"),
            "{shell}: {broken}"
        );
        assert!(!broken.contains("GIT_CONFIG_KEY_"), "{shell}: {broken}");
    }
}
