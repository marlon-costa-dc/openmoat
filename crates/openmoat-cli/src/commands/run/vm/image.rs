//! The image check before a boot (ADR-128 §6, ADR-146 §4): every file
//! `sandbox.vm.image` names is read and its SHA-256 compared with the pinned
//! one. A missing file or a mismatch refuses the run; nothing boots.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use openmoat_core::boundary::VmImageFile;
use openmoat_core::vm::VmSettings;

use crate::integrity::binary::sha256_file;

/// `path` as the policy writes it (absolute or `~/…`), with `~` as `home`.
pub fn resolve(path: &str, home: &Path) -> PathBuf {
    match path.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => PathBuf::from(path),
    }
}

/// Each file of `vm`'s image, resolved under `home`, with whether its digest
/// matched. A file that cannot be read did not match; its error is kept.
pub fn check(vm: &VmSettings, home: &Path) -> (Vec<VmImageFile>, Vec<String>) {
    let mut errors = Vec::new();
    let files = vm
        .files()
        .into_iter()
        .map(|(what, file)| {
            let path = resolve(&file.path, home);
            let matched = match sha256_file(&path) {
                Ok(found) if found == file.sha256 => true,
                Ok(found) => {
                    errors.push(format!(
                        "{what} {}: its SHA-256 is {found}, the policy pins {}",
                        path.display(),
                        file.sha256
                    ));
                    false
                }
                Err(error) => {
                    errors.push(format!("{what}: {error:#}"));
                    false
                }
            };
            VmImageFile {
                what: what.to_owned(),
                path: crate::context::path_string(&path),
                sha256: file.sha256.clone(),
                matched,
            }
        })
        .collect();
    (files, errors)
}

/// [`check`], refusing unless every file matched.
pub fn verified(vm: &VmSettings, home: &Path) -> Result<Vec<VmImageFile>> {
    let (files, errors) = check(vm, home);
    if !errors.is_empty() {
        bail!(
            "the VM image does not match `sandbox.vm.image` in your policy, so nothing boots: \
             {}. Pin the files you mean to boot (`shasum -a 256 <file>`), or put back the \
             ones pinned.",
            errors.join("; ")
        );
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrity::sha256_hex;

    fn settings(kernel: (&str, &str), rootfs: (&str, &str)) -> VmSettings {
        let policy = openmoat_core::Policy::parse(&format!(
            "version: 1\nsandbox:\n  vm:\n    image:\n      kernel: {{ path: '{}', sha256: '{}' }}\n      rootfs: {{ path: '{}', sha256: '{}' }}\n",
            kernel.0, kernel.1, rootfs.0, rootfs.1
        ))
        .unwrap();
        policy.sandbox.unwrap().vm.unwrap()
    }

    #[test]
    fn pinned_files_pass_and_home_paths_resolve() {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join("vmlinux"), b"kernel bytes").unwrap();
        std::fs::write(home.path().join("rootfs.ext4"), b"root bytes").unwrap();
        let vm = settings(
            ("~/vmlinux", &sha256_hex(b"kernel bytes")),
            ("~/rootfs.ext4", &sha256_hex(b"root bytes")),
        );
        let files = verified(&vm, home.path()).unwrap();
        assert_eq!(files.len(), 2);
        assert!(files.iter().all(|f| f.matched));
        assert!(files[0].path.ends_with("/vmlinux"), "{}", files[0].path);
    }

    /// Attack: one changed byte in the root image refuses the boot, and the
    /// message names the file and both digests.
    #[test]
    fn a_mismatched_image_refuses_the_boot() {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join("vmlinux"), b"kernel bytes").unwrap();
        std::fs::write(home.path().join("rootfs.ext4"), b"root bytes, changed").unwrap();
        let pinned = sha256_hex(b"root bytes");
        let vm = settings(
            ("~/vmlinux", &sha256_hex(b"kernel bytes")),
            ("~/rootfs.ext4", &pinned),
        );
        let (files, errors) = check(&vm, home.path());
        assert!(files[0].matched && !files[1].matched);
        let error = verified(&vm, home.path()).unwrap_err().to_string();
        assert!(error.contains("nothing boots"), "{error}");
        assert!(error.contains("rootfs"), "{error}");
        assert!(error.contains(&pinned), "{error}");
        assert_eq!(errors.len(), 1);
    }

    /// A file that is not there refuses too.
    #[test]
    fn a_missing_file_refuses_the_boot() {
        let home = tempfile::tempdir().unwrap();
        let zero = "0".repeat(64);
        let vm = settings(("~/none", &zero), ("~/none2", &zero));
        let error = verified(&vm, home.path()).unwrap_err().to_string();
        assert!(
            error.contains("kernel") && error.contains("rootfs"),
            "{error}"
        );
    }
}
