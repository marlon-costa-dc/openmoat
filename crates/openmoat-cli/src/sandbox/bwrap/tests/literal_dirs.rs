use openmoat_core::{EvalContext, Kind, Policy};

use super::super::{denied_literals, globs};

/// A home whose name holds a glob character: its denied paths are masked at
/// the directory itself, and a name glob below it is looked for in it.
#[test]
fn a_spliced_home_is_masked_at_its_own_paths() {
    let yaml = "version: 1\ndeny:\n  - id: keys\n    \
                fs.read: ['~/.ssh/**', '~/.cache/krb5cc_*']\n    fs.write: ['~/.zshrc']\n";
    for c in ['*', '?', '[', ']', '{', '}', ','] {
        let home = format!("/nonexistent/a{c}b");
        let ctx = EvalContext {
            home: home.clone(),
            project: Some(format!("{home}/proj")),
            real_home: None,
            real_project: None,
            moved_dirs: Vec::new(),
            cwd: format!("{home}/proj"),
            case_insensitive_paths: false,
        };
        let policy = Policy::parse(yaml).unwrap();
        let ir = openmoat_core::ir::lower(&policy, &ctx).unwrap();
        let literals = denied_literals(&ir);
        assert!(
            literals.contains(&(format!("{home}/.ssh"), Kind::FsRead, true)),
            "{c}: {literals:?}"
        );
        assert!(
            literals.contains(&(format!("{home}/.zshrc"), Kind::FsWrite, false)),
            "{c}: {literals:?}"
        );
        assert_eq!(globs::folders(&ir), [format!("{home}/.cache")], "{c}");
    }
}
