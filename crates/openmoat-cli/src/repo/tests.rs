use super::*;

fn project() -> (tempfile::TempDir, Home, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("state"));
    let root = dir.path().join("project");
    fs::create_dir_all(&root).unwrap();
    (dir, home, root)
}

#[test]
fn no_policy_directory_or_a_file_in_its_place_is_no_repo_policy() {
    let (_dir, home, root) = project();
    assert!(find(&home, &root).unwrap().is_none());
    // The empty placeholder `moat run --isolate` leaves at `.moat`.
    fs::write(root.join(home::DIR_NAME), "").unwrap();
    assert!(find(&home, &root).unwrap().is_none());
}

/// With `require_signed_repo_policy: true` a `moat trust` record is not enough:
/// an unsigned file, or one whose signature no trusted key made, only tightens.
#[test]
fn requiring_signatures_ignores_a_trust_record_without_one() {
    let (_dir, home, root) = project();
    let path = root.join(home::DIR_NAME).join("policy.yaml");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        &path,
        "version: 1\nallow:\n  - id: bundle\n    shell: ['make bundle']\n",
    )
    .unwrap();
    let found = find(&home, &root).unwrap().unwrap();
    fs::create_dir_all(home.root()).unwrap();
    let mut records = Trust::default();
    records
        .repos
        .insert(found.root.clone(), found.digest.clone());
    records.save(&home.trust_path()).unwrap();
    Lock::pin(&home.trust_path(), &[home.trust_path()])
        .unwrap()
        .save(&home.lock_path())
        .unwrap();

    let default = Policy::parse("version: 1\n").unwrap();
    assert!(
        is_trusted(&home, &default, &found).unwrap(),
        "openmoat trust"
    );
    let signed_only = Policy::parse("version: 1\nrequire_signed_repo_policy: true\n").unwrap();
    assert!(
        !is_trusted(&home, &signed_only, &found).unwrap(),
        "unsigned"
    );
    // No key is trusted, so no signature can verify.
    fs::write(signature_path(&found), "not a signature").unwrap();
    assert!(
        !is_trusted(&home, &signed_only, &found).unwrap(),
        "no trusted key"
    );
    assert!(
        is_trusted(&home, &default, &found).unwrap(),
        "unchanged by default"
    );
}

#[test]
fn a_policy_that_exists_but_is_no_file_or_malformed_is_an_error() {
    let (_dir, home, root) = project();
    let path = root.join(home::DIR_NAME).join("policy.yaml");
    fs::create_dir_all(&path).unwrap();
    let error = format!("{:#}", find(&home, &root).err().unwrap());
    assert!(error.contains("not a regular file"), "{error}");
    fs::remove_dir(&path).unwrap();
    fs::write(&path, "version: 1\ndeny: [\n").unwrap();
    let error = format!("{:#}", find(&home, &root).err().unwrap());
    assert!(error.contains("invalid repository policy"), "{error}");
}

/// A linked worktree is the same repository: with no policy of its own it
/// reads the main checkout's, so the repository's rules apply where the
/// agents work.
#[test]
fn a_linked_worktree_reads_the_main_worktrees_policy() {
    let (dir, home, main) = project();
    let worktree = dir.path().join("worktree");
    fs::create_dir_all(main.join(home::DIR_NAME)).unwrap();
    fs::write(
        main.join(home::DIR_NAME).join("policy.yaml"),
        "version: 1\ndeny:\n  - id: test-block\n    reason: test\n    shell: ['false']\n",
    )
    .unwrap();
    linked(&home, &main, &worktree);

    let found = find(&home, &worktree)
        .unwrap()
        .expect("main worktree policy");
    // `find` resolves the main root (macOS `/var` → `/private/var`, Windows
    // verbatim paths), so the expected path is the canonical one.
    let canonical_main = fs::canonicalize(&main).unwrap();
    assert_eq!(
        found.path,
        canonical_main.join(home::DIR_NAME).join("policy.yaml"),
    );
    assert_eq!(found.root, root_key(&main).unwrap());
}

fn link_worktree(root: &Path, main: &Path) {
    let gitdir = root.join("git/worktrees/wt");
    fs::create_dir_all(&gitdir).unwrap();
    fs::create_dir_all(main.join("git")).unwrap();
    fs::write(root.join(".git"), "gitdir: git/worktrees/wt\n").unwrap();
    fs::write(gitdir.join("commondir"), main.join("git").to_str().unwrap()).unwrap();
}

#[test]
fn forged_cyclic_worktree_metadata_is_rejected_before_recursion() {
    for self_cycle in [true, false] {
        let (dir, home, root) = project();
        let other = if self_cycle {
            root.clone()
        } else {
            dir.path().join("other")
        };
        link_worktree(&root, &other);
        if !self_cycle {
            link_worktree(&other, &root);
        }
        let error = find(&home, &root)
            .err()
            .expect("forged cyclic metadata must fail closed");
        assert!(error.to_string().contains("metadata"), "{error:#}");
    }
}

fn git_repository(gitdir: &Path) {
    fs::create_dir_all(gitdir.join("refs")).unwrap();
    fs::create_dir_all(gitdir.join("objects")).unwrap();
    fs::write(gitdir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(gitdir.join("config"), "[core]\n\tbare = false\n").unwrap();
}

fn linked(home: &Home, main: &Path, root: &Path) -> PathBuf {
    let common = main.join(".git");
    git_repository(&common);
    let admin = common.join("worktrees/wt");
    fs::create_dir_all(&admin).unwrap();
    fs::create_dir_all(root).unwrap();
    fs::write(root.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
    fs::write(admin.join("commondir"), "../..\n").unwrap();
    fs::write(
        admin.join("gitdir"),
        format!("{}\n", root.join(".git").display()),
    )
    .unwrap();
    fs::create_dir_all(home.root()).unwrap();
    crate::environment::Snapshot::capture()
        .save(&home.environment_path())
        .unwrap();
    admin
}

#[test]
fn relative_worktree_back_pointers_preserve_the_main_identity() {
    let (dir, home, main) = project();
    let root = dir.path().join("worktree");
    let admin = linked(&home, &main, &root);
    fs::write(root.join(".git"), "gitdir: ../project/.git/worktrees/wt\n").unwrap();
    fs::write(admin.join("gitdir"), "../../../../worktree/.git\n").unwrap();
    let found = roots(&home, &root).unwrap();
    assert_eq!(
        found,
        [
            fs::canonicalize(root).unwrap(),
            fs::canonicalize(main).unwrap()
        ]
    );
}

#[test]
fn a_gitfile_cannot_take_another_worktrees_identity() {
    let (dir, home, main) = project();
    let root = dir.path().join("worktree");
    let admin = linked(&home, &main, &root);
    let other = dir.path().join("other");
    fs::create_dir_all(&other).unwrap();
    fs::write(other.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
    let error = find(&home, &other).err().unwrap();
    assert!(error.to_string().contains("back-pointer"), "{error:#}");

    let fake = other.join("admin");
    fs::create_dir_all(&fake).unwrap();
    fs::write(other.join(".git"), "gitdir: admin\n").unwrap();
    fs::write(fake.join("gitdir"), other.join(".git").to_str().unwrap()).unwrap();
    fs::write(fake.join("commondir"), main.join(".git").to_str().unwrap()).unwrap();
    let error = find(&home, &other).err().unwrap();
    assert!(
        error.to_string().contains("outside its common repository"),
        "{error:#}"
    );
}

#[test]
fn malformed_or_oversized_worktree_metadata_is_not_absence() {
    let (dir, home, main) = project();
    let root = dir.path().join("worktree");
    let admin = linked(&home, &main, &root);
    for path in [
        root.join(".git"),
        admin.join("commondir"),
        admin.join("gitdir"),
    ] {
        let original = fs::read(&path).unwrap();
        for invalid in [String::new(), "x".repeat(1024 * 1024 + 1)] {
            fs::write(&path, invalid).unwrap();
            assert!(find(&home, &root).is_err(), "{}", path.display());
        }
        fs::write(&path, original).unwrap();
    }
    fs::remove_file(admin.join("commondir")).unwrap();
    assert!(
        find(&home, &root).is_err(),
        "a broken linked record is not standalone"
    );
}

#[test]
fn standalone_gitfiles_do_not_need_a_commondir() {
    let (dir, home, root) = project();
    // Directory names cannot distinguish --separate-git-dir from a worktree.
    let gitdir = dir.path().join("worktrees/standalone");
    git_repository(&gitdir);
    fs::write(root.join(".git"), format!("gitdir: {}\n", gitdir.display())).unwrap();
    assert!(find(&home, &root).unwrap().is_none());
}

#[test]
fn a_bare_common_directory_has_no_parent_policy() {
    let (dir, home, parent) = project();
    let root = dir.path().join("worktree");
    linked(&home, &parent, &root);
    let common = parent.join(".git");
    fs::create_dir_all(parent.join(".moat")).unwrap();
    fs::write(parent.join(".moat/policy.yaml"), "version: 1\n").unwrap();
    for config in [
        "[core]\n bare = true\n",
        "[include]\n path = bare.cfg\n",
        "[core]\n bare = false\n[extensions]\n worktreeConfig = true\n",
    ] {
        fs::write(common.join("bare.cfg"), "[core]\n bare = YES\n").unwrap();
        fs::write(common.join("config.worktree"), "[core]\n bare = 1\n").unwrap();
        fs::write(common.join("config"), config).unwrap();
        assert!(find(&home, &root).unwrap().is_none(), "{config}");
    }
    fs::write(common.join("config"), "[core]\n bare = maybe\n").unwrap();
    assert!(
        find(&home, &root).is_err(),
        "an invalid boolean is not false"
    );

    let separate = parent.join("repository.git");
    fs::rename(&common, &separate).unwrap();
    fs::write(
        root.join(".git"),
        format!("gitdir: {}\n", separate.join("worktrees/wt").display()),
    )
    .unwrap();
    assert!(
        find(&home, &root).unwrap().is_none(),
        "a separate store has no inferred parent"
    );
}

#[test]
fn no_recorded_git_cannot_silently_drop_a_worktree_policy() {
    let (dir, home, main) = project();
    let root = dir.path().join("worktree");
    linked(&home, &main, &root);
    fs::remove_file(home.environment_path()).unwrap();
    assert!(find(&home, &root).is_err());
}

#[cfg(unix)]
#[test]
fn a_symlinked_gitfile_cannot_take_another_checkouts_identity() {
    let (dir, home, main) = project();
    let root = dir.path().join("worktree");
    linked(&home, &main, &root);
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&root, &alias).unwrap();
    assert_eq!(roots(&home, &alias).unwrap(), roots(&home, &root).unwrap());
    let other = dir.path().join("other");
    fs::create_dir(&other).unwrap();
    std::os::unix::fs::symlink(root.join(".git"), other.join(".git")).unwrap();
    assert!(find(&home, &other).is_err());
}
