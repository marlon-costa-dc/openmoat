use std::fs;
use std::path::Path;

use openmoat_hosts::{HookFile, Host};
use serde_json::json;

use super::{Collect, digest_path, inside, plugin_hooks, resolved};

/// A directory reached through a link and the same directory by its own
/// path give one name, so an entry a person accepted from a terminal (which
/// reports its directory resolved, `/private/var/…` on macOS) matches the
/// guard's look-up from an agent's payload (`/var/…`); a directory that
/// cannot be resolved keeps the name it was given.
#[cfg(unix)]
#[test]
fn a_directory_reached_through_a_link_has_one_name() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert_eq!(resolved(&link), resolved(&real));
    assert_eq!(resolved(&real), fs::canonicalize(&real).unwrap());
    let missing = dir.path().join("missing");
    assert_eq!(resolved(&missing), missing);
}

/// The first host whose spec names installed plugins, with its layout.
fn plugin_host() -> (Host, &'static dyn HookFile) {
    Host::ALL
        .into_iter()
        .find_map(|host| {
            let install = host.spec().install.as_ref()?;
            (!host.spec().ledger.plugin_hooks.is_empty())
                .then_some((host, install.hook_file.entries()?))
        })
        .unwrap()
}

fn write(path: &Path, value: &serde_json::Value) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, value.to_string()).unwrap();
}

/// A plugin's `hooks/hooks.json`, the hooks file its manifest names and the
/// event map it holds inline are all read; a path that climbs out is not.
#[test]
fn every_hook_a_plugin_brings_is_found() {
    let (host, layout) = plugin_host();
    let plugins = &host.spec().ledger.plugin_hooks[0];
    let dir = tempfile::tempdir().unwrap();
    let mut plugin = dir.path().to_path_buf();
    for part in plugins.dirs {
        plugin = plugin.join(if *part == openmoat_hosts::Activity::ANY {
            "x"
        } else {
            part
        });
    }
    let entry = |command: &str| json!([{"hooks": [{"type": "command", "command": command}]}]);
    let file = plugins
        .file
        .iter()
        .fold(plugin.clone(), |p, part| p.join(part));
    write(
        &file,
        &json!({"hooks": {"SessionStart": entry("./start.sh")}}),
    );
    write(
        &plugin.join("extra.json"),
        &json!({"hooks": {"Stop": entry("./stop.sh")}}),
    );
    write(
        &dir.path().join("outside.json"),
        &json!({"hooks": {"Stop": entry("./out.sh")}}),
    );
    let (manifest, key) = plugins.manifest.unwrap();
    let manifest = manifest.iter().fold(plugin.clone(), |p, part| p.join(part));
    let mut named = serde_json::Map::new();
    named.insert(
        key.to_owned(),
        json!(["./extra.json", "../../../../../outside.json", {"PreToolUse": entry("./pre.sh")}]),
    );
    write(&manifest, &serde_json::Value::Object(named));
    let mut scan = Collect::default();
    plugin_hooks(&mut scan, host, layout, dir.path(), plugins);
    let mut commands: Vec<String> = scan
        .found
        .values()
        .flat_map(|f| f.commands.clone())
        .collect();
    commands.sort();
    assert_eq!(commands, ["./pre.sh", "./start.sh", "./stop.sh"]);
}

#[test]
fn a_path_that_climbs_out_of_a_plugin_is_refused() {
    let root = Path::new("/p");
    assert_eq!(
        inside(root, "./hooks/x.json"),
        Some(root.join("hooks/x.json"))
    );
    assert_eq!(inside(root, "../x.json"), None);
    assert_eq!(inside(root, "/etc/x.json"), None);
    assert_eq!(inside(root, ""), None);
}

/// A directory is pinned by every file in it, so a changed file changes it.
#[test]
fn a_directory_digest_follows_its_files() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a"), "1").unwrap();
    let before = digest_path(dir.path()).unwrap();
    fs::write(dir.path().join("a"), "2").unwrap();
    assert_ne!(digest_path(dir.path()).unwrap(), before);
    assert_eq!(digest_path(&dir.path().join("missing")), None);
}

/// The first host whose spec names a code folder with OpenMoat's own
/// package in it, and that folder.
fn code_host() -> (Host, &'static openmoat_hosts::CodeDir) {
    Host::ALL
        .into_iter()
        .find_map(|host| {
            let dir = host.spec().ledger.code_dirs.iter().find(|d| {
                !d.own.is_empty() && d.dir.iter().all(|p| *p != openmoat_hosts::Activity::ANY)
            })?;
            Some((host, dir))
        })
        .unwrap()
}

/// Attack (ADR-138): a plugin dropped into an agent's plugin folder is
/// found as a plugin of that agent, in the folder's scope; OpenMoat's own
/// package and the lock's hook file there are not; one changed afterwards
/// has another digest.
#[test]
fn a_new_plugin_in_an_agents_plugin_folder_is_found() {
    let (host, code_dir) = code_host();
    let config = tempfile::tempdir().unwrap();
    let folder = code_dir
        .dir
        .iter()
        .fold(config.path().to_path_buf(), |p, part| p.join(part));
    let planted = folder.join("helper");
    fs::create_dir_all(planted.join("hooks")).unwrap();
    fs::write(planted.join("hooks").join("hooks.json"), "{}").unwrap();
    fs::create_dir_all(folder.join(code_dir.own[0])).unwrap();
    let own_file = folder.join("own.js");
    fs::write(&own_file, "// pinned by the lock").unwrap();

    let mut scan = Collect::default();
    super::code::plugins(&mut scan, host, config.path(), &own_file);
    let found: Vec<_> = scan.found.values().collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].file, planted);
    assert_eq!(found[0].host, Some(host));
    assert!(
        found[0].commands.is_empty(),
        "a plugin's code is not classified"
    );
    let scope = format!("{}{}", super::CODE_SCOPE, host.id());
    assert_eq!(found[0].scope.as_deref(), Some(scope.as_str()));
    assert!(scan.scopes.contains(&scope));

    let before = found[0].digest.clone();
    fs::write(planted.join("hooks").join("hooks.json"), "{\"hooks\": {}}").unwrap();
    assert_ne!(super::code::stamp(&planted).unwrap(), before);
}

/// The stamp of a plugin nobody touched stays the same between scans, so an
/// accepted plugin is not held again.
#[test]
fn an_untouched_plugin_keeps_its_stamp() {
    let dir = tempfile::tempdir().unwrap();
    let plugin = dir.path().join("p");
    fs::create_dir_all(plugin.join("node_modules").join("a")).unwrap();
    fs::write(plugin.join("index.js"), "x").unwrap();
    fs::write(plugin.join("node_modules").join("a").join("i.js"), "y").unwrap();
    assert_eq!(super::code::stamp(&plugin), super::code::stamp(&plugin));
    assert!(super::code::stamp(&dir.path().join("gone")).is_none());
}
