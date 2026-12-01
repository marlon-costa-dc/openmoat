//! Only a `$` the shell expands is an environment-variable read.

use super::*;

fn reads_env(cmd: &str, name: &str) -> bool {
    parsed(cmd).contains(&AtomicAction::EnvRead {
        name: name.to_owned(),
    })
}

#[test]
fn single_quoted_dollar_is_literal() {
    assert!(!reads_env("sed -n '$p' f", "p"));
    assert!(!reads_env("awk '{print $NF}' f", "NF"));
    assert!(!reads_env("echo '$GITHUB_TOKEN'", "GITHUB_TOKEN"));
    assert!(!reads_env("X='$GITHUB_TOKEN' make", "GITHUB_TOKEN"));
    assert!(!reads_env("cat <<< '$GITHUB_TOKEN'", "GITHUB_TOKEN"));
    assert!(!reads_env("sudo awk '{print $NF}' f", "NF"));
    assert!(!reads_env("find . -exec awk '{print $NF}' {} ;", "NF"));
}

#[test]
fn unquoted_and_double_quoted_dollar_expands() {
    assert!(reads_env("echo $GITHUB_TOKEN", "GITHUB_TOKEN"));
    assert!(reads_env("echo \"$GITHUB_TOKEN\"", "GITHUB_TOKEN"));
    assert!(reads_env("echo \"'$GITHUB_TOKEN'\"", "GITHUB_TOKEN"));
    assert!(reads_env("echo '$p'$GITHUB_TOKEN", "GITHUB_TOKEN"));
    assert!(!reads_env("echo '$p'$GITHUB_TOKEN", "p"));
    assert!(reads_env("X=\"$GITHUB_TOKEN\" make", "GITHUB_TOKEN"));
    assert!(reads_env("cat <<< \"$GITHUB_TOKEN\"", "GITHUB_TOKEN"));
    assert!(reads_env("sudo printf %s $GITHUB_TOKEN", "GITHUB_TOKEN"));
}

#[test]
fn ansi_c_quoting_is_still_scanned() {
    assert!(reads_env("echo $'$GITHUB_TOKEN'", "GITHUB_TOKEN"));
}

#[test]
fn inner_shell_expands_what_the_outer_one_kept_literal() {
    assert!(reads_env("sh -c 'echo $GITHUB_TOKEN'", "GITHUB_TOKEN"));
    assert!(reads_env(
        "bash -c 'echo \"$GITHUB_TOKEN\"'",
        "GITHUB_TOKEN"
    ));
    assert!(reads_env("eval 'echo $GITHUB_TOKEN'", "GITHUB_TOKEN"));
    assert!(reads_env("sudo sh -c 'echo $GITHUB_TOKEN'", "GITHUB_TOKEN"));
    // The outer shell expands inside double quotes before `sh` sees the quotes.
    assert!(reads_env("sh -c \"echo '$GITHUB_TOKEN'\"", "GITHUB_TOKEN"));
}

#[test]
fn heredoc_delimiter_quoting_decides_expansion() {
    assert!(reads_env("cat <<EOF\n'$GITHUB_TOKEN'\nEOF", "GITHUB_TOKEN"));
    assert!(!reads_env(
        "cat <<'EOF'\n$GITHUB_TOKEN\nEOF",
        "GITHUB_TOKEN"
    ));
}

#[test]
fn escaped_dollar_is_literal() {
    assert!(!reads_env("echo \\$GITHUB_TOKEN", "GITHUB_TOKEN"));
    assert!(!reads_env("echo \"\\$GITHUB_TOKEN\"", "GITHUB_TOKEN"));
    assert!(!reads_env(
        "cat <<EOF\n\\$GITHUB_TOKEN\nEOF",
        "GITHUB_TOKEN"
    ));
    // an escaped backslash leaves the `$` unescaped
    assert!(reads_env("echo \"\\\\$GITHUB_TOKEN\"", "GITHUB_TOKEN"));
    assert!(reads_env("echo \\\\$GITHUB_TOKEN", "GITHUB_TOKEN"));
}

#[test]
fn inner_shell_expands_what_the_outer_one_escaped() {
    assert!(reads_env("sh -c \"echo \\$GITHUB_TOKEN\"", "GITHUB_TOKEN"));
    assert!(reads_env("eval \"echo \\$GITHUB_TOKEN\"", "GITHUB_TOKEN"));
    assert!(reads_env(
        "bash <<EOF\necho \\$GITHUB_TOKEN\nEOF",
        "GITHUB_TOKEN"
    ));
}

#[test]
fn literal_self_named_values_remain_available_to_native_trimming() {
    for command in [
        "x='$x'; y=${x#?}; cat \"$y\"",
        r#"x=\$x; y=${x#?}; cat "$y""#,
        "export x='$x'; y=${x#?}; cat \"$y\"",
        "readonly x='$x'; y=${x#?}; cat \"$y\"",
        "for x in '$x'; do y=${x#?}; cat \"$y\"; done",
    ] {
        let atoms = parsed(command);
        assert!(has_read(&atoms, "/p/x"), "{command}: {atoms:?}");
    }
}

#[test]
fn a_remaining_literal_self_named_path_keeps_the_conservative_outcome() {
    for command in [
        "x='$x'; cat \"$x\"",
        "x='${x}'; cat \"$x\"",
        "x='$x'; y=${x#z}; cat \"$y\"",
        "for x in '$x'; do cat \"$x\"; done",
    ] {
        assert!(
            matches!(classify(command, &ctx()), ParseOutcome::Unparseable { .. }),
            "{command}"
        );
    }
}

#[test]
fn a_remaining_self_named_dollar_does_not_expand_other_output_again() {
    let command = "x='$x:$y'; y=replacement; printf %s \"$x\" \"$y\"";
    let atoms = parsed(command);
    assert!(
        has_shell(&atoms, "printf %s $x:$y replacement"),
        "{atoms:?}"
    );
}

#[test]
fn literal_self_named_text_can_still_be_printed() {
    assert!(has_shell(&parsed("x='$x'; echo \"$x\""), "echo $x"));
}
