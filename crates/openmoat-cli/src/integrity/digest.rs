//! The digests the lock pins a file by.

use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result};
use sha2::{Digest as _, Sha256};

use super::forms::Form;

/// Every digest the file at `path` verifies against, the one to pin first.
///
/// With `unpinned` keys (its owner's
/// [`openmoat_hosts::InstallSpec::unpinned_keys`], Claude Code's `theme`)
/// and contents that parse as a JSON object, the first is the digest of its
/// canonical serialisation without them. The last is always the whole-file
/// digest, which locks written before #287 hold for settings files; it matches
/// only identical bytes, so accepting it hides nothing. A file that no longer
/// parses has only the whole-file digest and so no longer matches a canonical
/// pin.
///
/// With `form`, the pinned form of the host that owns the file (`forms.rs`),
/// the first is the digest of that form when the file takes it.
///
/// A symlink hashes its target path together with the contents, so swapping a
/// regular file for a link (or re-pointing a link) changes every digest even
/// when the bytes read through it are identical.
pub(super) fn digests(path: &Path, unpinned: &[&str], form: Option<Form>) -> Result<Vec<String>> {
    Ok(ReadOnce::from(path)?.digests(unpinned, form))
}

/// A pinned file as read once: the symlink target it names, if any, and the
/// bytes read through it. The digests are computed from these bytes, and a
/// caller that uses the file afterwards uses these same bytes, so what was
/// checked is what is used even when the file changes in between.
pub(super) struct ReadOnce {
    /// `symlink:<target>\n` for a symlink, else empty.
    link: Vec<u8>,
    /// The file's contents.
    pub contents: Vec<u8>,
    /// Whether `path` was a regular file, not a link to one.
    pub regular: bool,
}

impl ReadOnce {
    /// Read the file at `path`.
    pub fn from(path: &Path) -> Result<Self> {
        let meta =
            fs::symlink_metadata(path).with_context(|| format!("reading {}", path.display()))?;
        Self::with(path, &meta)
    }

    /// Read the file at `path`, whose `symlink_metadata` the caller just read
    /// as `meta`, so the file is not asked for it twice.
    pub fn with(path: &Path, meta: &fs::Metadata) -> Result<Self> {
        let mut link = Vec::new();
        if meta.file_type().is_symlink() {
            let target =
                fs::read_link(path).with_context(|| format!("reading link {}", path.display()))?;
            link.extend_from_slice(b"symlink:");
            link.extend_from_slice(target.to_string_lossy().as_bytes());
            link.push(b'\n');
        }
        let contents = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        Ok(Self {
            link,
            contents,
            regular: meta.file_type().is_file(),
        })
    }

    /// [`digests`] of these bytes.
    pub fn digests(&self, unpinned: &[&str], form: Option<Form>) -> Vec<String> {
        self.candidates(unpinned, form).collect()
    }

    /// Whether one of [`Self::digests`] is `expected`. Each is computed only
    /// when the ones before it differ: a settings file whose canonical form
    /// matches is not hashed whole as well.
    pub fn matches(&self, unpinned: &[&str], form: Option<Form>, expected: &str) -> bool {
        self.candidates(unpinned, form).any(|d| d == expected)
    }

    /// [`Self::digests`], in their order, each computed when it is asked for.
    fn candidates<'a>(
        &'a self,
        unpinned: &'a [&'a str],
        form: Option<Form>,
    ) -> impl Iterator<Item = String> + 'a {
        let (link, contents) = (self.link.as_slice(), self.contents.as_slice());
        // A settings file's canonical form, else the form of its host, if any.
        let canonical = move || {
            if unpinned.is_empty() {
                form.and_then(|form| pinned_form(contents, form))
            } else {
                without(contents, unpinned)
            }
        };
        std::iter::once_with(canonical)
            .flatten()
            .map(move |canonical| sha256_hex_of(&[link, &canonical]))
            .chain(std::iter::once_with(move || {
                sha256_hex_of(&[link, contents])
            }))
    }
}

/// `form` of a hook file, the form its owning host's spec pins in place of
/// its bytes ([`openmoat_hosts::InstallSpec::pinned_form`], OpenClaw's
/// `openclaw.json` without `mcp.servers`, Hermes Agent's `config.yaml`
/// without `mcp_servers` and what Hermes saves itself), read as JSON5 or YAML
/// and serialised compactly with sorted keys; `None` when the file does not
/// take it. Comments and formatting are not part of it: they change nothing
/// the host reads.
fn pinned_form(contents: &[u8], form: Form) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(contents).ok()?;
    let value = if form.yaml {
        openmoat_hosts::yaml_hooks::parse(text).ok()?
    } else {
        crate::json5::parse(text).ok()?.value
    };
    serde_json::to_vec(&(form.shape)(value)?).ok()
}

/// The JSON object in `contents` without the top-level `keys`, serialised
/// compactly with sorted keys (`serde_json` maps are ordered without
/// `preserve_order`).
fn without(contents: &[u8], keys: &[&str]) -> Option<Vec<u8>> {
    let mut value: serde_json::Value = serde_json::from_slice(contents).ok()?;
    let object = value.as_object_mut()?;
    for key in keys {
        object.remove(*key);
    }
    serde_json::to_vec(&value).ok()
}

/// Lowercase hex SHA-256, as pinned in the lock and shown by `status`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    sha256_hex_of(&[bytes])
}

/// [`sha256_hex`] of `parts` one after the other, without joining them first.
fn sha256_hex_of(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher
        .finalize()
        .iter()
        .fold(String::with_capacity(64), |mut hex, b| {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
            hex
        })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::super::{Drift, Lock};
    use super::*;

    fn pinned(contents: &str) -> (tempfile::TempDir, PathBuf, Lock) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, contents).unwrap();
        let lock = Lock::pin(Path::new("/x/moat"), std::slice::from_ref(&path)).unwrap();
        (dir, path, lock)
    }

    #[test]
    fn theme_added_or_changed_is_not_drift() {
        let (_dir, path, lock) = pinned(r#"{"hooks":{"PreToolUse":[]}}"#);
        fs::write(&path, r#"{"hooks":{"PreToolUse":[]},"theme":"light"}"#).unwrap();
        assert_eq!(lock.verify_one(&path), None);
        fs::write(
            &path,
            "{\n  \"theme\": \"dark\",\n  \"hooks\": {\"PreToolUse\": []}\n}",
        )
        .unwrap();
        assert_eq!(lock.verify_one(&path), None);
    }

    #[test]
    fn any_other_key_changed_is_drift() {
        let (_dir, path, lock) = pinned(r#"{"hooks":{"PreToolUse":[]},"theme":"light"}"#);
        fs::write(&path, r#"{"hooks":{},"theme":"light"}"#).unwrap();
        assert!(matches!(
            lock.verify_one(&path),
            Some(Drift::Modified(_) | Drift::KeysChanged(..))
        ));
        fs::write(&path, r#"{"hooks":{"PreToolUse":[]},"model":"x"}"#).unwrap();
        assert!(matches!(
            lock.verify_one(&path),
            Some(Drift::Modified(_) | Drift::KeysChanged(..))
        ));
    }

    #[test]
    fn invalid_json_is_drift() {
        let (_dir, path, lock) = pinned(r#"{"hooks":{}}"#);
        fs::write(&path, r#"{"hooks":{}"#).unwrap();
        assert!(matches!(
            lock.verify_one(&path),
            Some(Drift::Modified(_) | Drift::KeysChanged(..))
        ));
    }

    #[test]
    fn a_whole_file_pin_from_an_older_lock_still_verifies() {
        let (_dir, path, mut lock) = pinned("{ \"hooks\": {} }\n");
        let whole = digests(&path, &[], None).unwrap().swap_remove(0);
        lock.entries.values_mut().for_each(|d| d.clone_from(&whole));
        assert_eq!(lock.verify_one(&path), None);
        fs::write(&path, "{ \"hooks\": {}, \"theme\": \"light\" }\n").unwrap();
        assert!(
            lock.verify_one(&path).is_some(),
            "an old pin is whole-file until re-pinned"
        );
    }

    #[test]
    fn only_settings_files_leave_out_theme() {
        let dir = tempfile::tempdir().unwrap();
        let hooks = dir.path().join("hooks.json");
        fs::write(&hooks, "{}").unwrap();
        let lock = Lock::pin(Path::new("/x/moat"), std::slice::from_ref(&hooks)).unwrap();
        fs::write(&hooks, r#"{"theme":"light"}"#).unwrap();
        assert!(matches!(
            lock.verify_one(&hooks),
            Some(Drift::Modified(_) | Drift::KeysChanged(..))
        ));
    }
}
