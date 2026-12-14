//! Compare the installed hooks with the ones recorded in the lock.

use std::path::PathBuf;

use openmoat_hosts::Host;

use super::{HostConfig, Lock, key, signing_files, state_files};
use crate::home::Home;

/// How this shell's hook files differ from the ones the lock pins.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HookPinGap {
    /// Installed here but not pinned: changes to them go unseen until `moat init`.
    pub unpinned: Vec<PathBuf>,
    /// Pinned but not this shell's: another environment's hook files, still verified.
    pub elsewhere: Vec<PathBuf>,
}

impl HookPinGap {
    pub fn new(lock: &Lock, home: &Home, installed: &[PathBuf]) -> Self {
        // A sandbox settings file pinned whole here is pinned, but is no hook file.
        let mut state = state_files(home);
        state.extend(signing_files(home));
        // The anchored installer pins user settings separately from
        // the plugin. They are not a second hook from another shell.
        if let Ok(config) = HostConfig::for_host(home, Host::PUBLICATION_HOST) {
            state.extend(config.user_settings());
        }
        state.extend(crate::sandbox::install::whole_pinned_settings(home).unwrap_or_default());
        let state: Vec<String> = state.iter().map(|p| key(p)).collect();
        let here: Vec<String> = installed.iter().map(|p| key(p)).collect();
        Self {
            unpinned: installed
                .iter()
                .filter(|p| !lock.pins(p))
                .cloned()
                .collect(),
            elsewhere: lock
                .entries
                .keys()
                .filter(|k| !state.contains(k) && !here.contains(k))
                .map(PathBuf::from)
                .collect(),
        }
    }

    /// Why a pinned hook file may not be this shell's: one of the variables
    /// that move a host's directory differs. Every host's is named.
    pub fn moved_by() -> String {
        let names: Vec<&str> = Host::ALL
            .iter()
            .filter_map(|host| host.spec().install.as_ref())
            .map(|install| install.dir_variable)
            .collect();
        format!("one of {} differs", names.join(", "))
    }
}
