//! Where a host loads hook commands and plugins besides OpenMoat's own, so the
//! CLI can keep a ledger of them in the policy lock (ADR-109).
//!
//! A plugin update or a settings edit that adds a hook runs that hook's
//! command with the person's permissions, at an event OpenMoat may never see
//! (in the `HookPry` study 77% of such installs ran and none was blocked).
//! The ledger records every such command with its digest; a new or changed
//! one holds the host's
//! calls until a person accepts it. These are the facts the CLI reads them
//! from, beside the ones other specs already give: the hook file
//! ([`super::InstallSpec`]), the project's settings, hook and plugin
//! directories ([`super::ProjectSettingsSpec`]), the other hook files
//! ([`super::OtherHooks`]) and the helper commands a settings file names
//! ([`super::SettingsReader::programs`]).

/// What the ledger reads for one host beyond the other specs.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Ledger {
    /// Files of a project's settings directory
    /// ([`super::ProjectSettingsSpec::dir`]) that hold hooks laid out as the
    /// host's hook file is ([`super::HookLayout`]): Claude Code's
    /// `settings.json` and `settings.local.json`. Empty for most hosts.
    pub project_hook_files: &'static [&'static str],
    /// Where the host keeps the plugins the person installed, each of which
    /// may bring hooks of its own.
    pub plugin_hooks: &'static [PluginHooks],
    /// Folders of the configuration directory each of whose entries is a
    /// plugin or extension the host loads code from at start (ADR-138):
    /// Gemini CLI's `extensions/`, pi's `extensions/`, Hermes Agent's
    /// `plugins/`. Each entry is pinned by what its files are, unread.
    pub code_dirs: &'static [CodeDir],
}

impl Ledger {
    /// No further place: the other specs say it all.
    pub const BASE: Self = Self {
        project_hook_files: &[],
        plugin_hooks: &[],
        code_dirs: &[],
    };
}

/// A folder of plugins or extensions whose code the host loads at start, each
/// entry (a directory, or a single file of code) one plugin (ADR-138). The
/// ledger pins each entry by its files' names, sizes and change times, so a
/// plugin added, removed or updated there waits for a person.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct CodeDir {
    /// The folder under the configuration directory, one name per level;
    /// [`super::Activity::ANY`] stands for every directory at its level
    /// (GitHub Copilot CLI's `installed-plugins/<marketplace>`).
    pub dir: &'static [&'static str],
    /// Entry names that are OpenMoat's own package, which the default
    /// policy's `kernel-self` keeps agents from writing
    /// ([`super::PluginSpec::installed`]) and an OpenMoat upgrade replaces.
    pub own: &'static [&'static str],
    /// Whether a single file there is a plugin too (pi's and OpenCode's
    /// `*.ts`, `*.js`); where only folders are, a file beside them is the
    /// host's own record (Gemini CLI's `extension-enablement.json`).
    pub files: bool,
    /// What loads from it, in a few words, for the ledger's line.
    pub what: &'static str,
    /// The host's documentation that says it loads code from there.
    pub source: &'static str,
}

impl CodeDir {
    /// Every entry of `dir`, which `source` says loads as `what`.
    #[must_use]
    pub const fn new(
        dir: &'static [&'static str],
        what: &'static str,
        source: &'static str,
    ) -> Self {
        Self {
            dir,
            own: &[],
            files: false,
            what,
            source,
        }
    }

    /// These entries but OpenMoat's own, named `own`.
    #[must_use]
    pub const fn except(self, own: &'static [&'static str]) -> Self {
        Self { own, ..self }
    }

    /// These entries, a single file of code among them a plugin too.
    #[must_use]
    pub const fn with_files(self) -> Self {
        Self {
            files: true,
            ..self
        }
    }
}

/// A folder of installed plugins, each a directory whose hooks are in
/// [`Self::file`], laid out as the host's hook file is, and in the hooks its
/// manifest names ([`Self::manifest`]).
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct PluginHooks {
    /// The plugin directories under the configuration directory, one name per
    /// level; [`super::Activity::ANY`] stands for every directory at its level
    /// (Claude Code's `plugins/cache/<marketplace>/<plugin>/<version>`).
    pub dirs: &'static [&'static str],
    /// A plugin's hook file, relative to its directory, one name per level.
    pub file: &'static [&'static str],
    /// A plugin's manifest and its key that names more hooks: a path or
    /// paths of hook files relative to the plugin's directory, or the event
    /// map itself (Claude Code's `.claude-plugin/plugin.json` `hooks`);
    /// `None` when the host reads no such key.
    pub manifest: Option<(&'static [&'static str], &'static str)>,
}

impl PluginHooks {
    /// Plugins in `dirs` whose hooks are in `file`.
    #[must_use]
    pub const fn new(dirs: &'static [&'static str], file: &'static [&'static str]) -> Self {
        Self {
            dirs,
            file,
            manifest: None,
        }
    }

    /// These plugins, with more hooks named by `key` of the manifest `file`.
    #[must_use]
    pub const fn manifest(self, file: &'static [&'static str], key: &'static str) -> Self {
        Self {
            manifest: Some((file, key)),
            ..self
        }
    }
}
