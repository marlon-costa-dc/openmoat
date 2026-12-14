use super::*;

/// The Isolated tier mounts what is granted only: no mount shows the proxy
/// CA's key and certificate or the key session credentials are signed with,
/// even when they exist on the host (the temp directory this test's home is
/// in is an empty in-memory one inside).
#[test]
fn no_mount_shows_the_proxy_keys() {
    let dir = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(dir.path()).unwrap();
    tree(&home);
    let state = crate::home::Home::at(home.join(".moat"));
    let mut keys = crate::proxy_ca::files(&state);
    keys.push(crate::proxy_session::key_path(&state));
    for key in &keys {
        std::fs::create_dir_all(key.parent().unwrap()).unwrap();
        std::fs::write(key, "x").unwrap();
    }
    let out = generated(&home);
    for key in &keys {
        for mount in &out.mounts {
            if let Mount::ReadOnly(path) | Mount::ReadWrite(path) = mount {
                assert!(!key.starts_with(path), "{mount:?} shows {}", key.display());
            }
        }
    }
}
