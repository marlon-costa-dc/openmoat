//! What every host adapter declares: the facts about a host as data
//! ([`HostSpec`]), and the one place a `review` or `defer` is turned into what
//! the host can act on ([`answer`], [`decided`]).

use openmoat_core::{Decision, Verdict};

use crate::bench::{Answer, Call, Exit, Place};
use crate::{HookEvent, HookRequest, Host, HostError};

mod advisory;
mod base;
mod bundle;
mod consent;
mod convention;
mod deadline;
mod docs;
mod heartbeat;
mod hook_failure;
mod hook_file;
mod hook_off;
mod hook_trust;
mod ledger;
mod linux_sandbox;
mod location;
mod mcp;
mod mcp_remote;
mod plugin;
mod protect;
mod relaxed;
mod reviews;
mod run_facts;
mod settings;
mod system_settings;
mod tool_token;
mod weekly;
mod windows_sandbox;
mod workspace;

pub use advisory::{Advisories, Advisory, Platform, Version};
pub use bundle::Bundle;
pub use consent::ConsentFile;
pub use convention::{AGENT_SKILLS, Convention, every_runs_later};
pub use deadline::{DEADLINE_MARGIN_S, MIN_DEADLINE_S, deadline_for};
pub use docs::{HostDocs, ToolRow};
pub use heartbeat::{Activity, HEARTBEAT_FLAG, Heartbeat, Liveness, Sessions, Started};
pub use hook_failure::{FailState, FailureOutcome, HookFailure, Unanswered};
pub use hook_file::HookLayout;
pub use hook_off::{
    HookOff, Managed, ManagedHooks, ManagedShape, ProjectFile, ProjectOff, SessionOverride,
};
pub use hook_trust::HookTrust;
pub use ledger::{CodeDir, Ledger, PluginHooks};
pub use linux_sandbox::{LinuxProgram, LinuxSandboxNeeds, UsernsProfileFix};
pub use location::{Locate, Located, Location, XdgDir};
pub use mcp::{
    AutoStart, BuiltinMcp, McpAutoStart, McpCallIds, McpCommandForm, McpFile, McpNames, McpReader,
    McpServer, McpSpec, McpSyntax,
};
pub(crate) use mcp::{
    McpServersJson, Prefixed, SinglePrefixed, escape, server, servers_at, spelled,
};
pub use mcp_remote::{McpRemoteForm, McpTransport, RemoteEntry};
pub use plugin::{Marketplace, Meta, Plugin, PluginFile, PluginSpec, StandAside};
pub use protect::{Helper, Paths, ProcessSpec, Protect, RunsLater};
pub use relaxed::{KeyShape, RelaxedCheck, RelaxedKey};
pub use reviews::{Modes, Refusal, Reviews, Unseen};
pub(crate) use reviews::{answer, decided};
pub use run_facts::{RunFacts, RunListen, RunWrite};
pub(crate) use settings::set;
pub use settings::{SettingsFile, SettingsReader};
pub use system_settings::{SystemFile, SystemSettingsSpec};
pub use tool_token::ToolToken;
pub use weekly::{
    Checked, ConfigFormat, ConfinedRunChecked, Proves, Runner, Weekly, WeeklyInstall,
    WeeklyPayload, WeeklyRun, WeeklyRuns,
};
pub use windows_sandbox::{WindowsSandboxLevel, WindowsSandboxMode, WindowsSandboxReader};
pub(crate) use workspace::Unchecked;
pub use workspace::WorkspaceSpec;

/// The code each host format needs beyond its [`HostSpec`]: reading a payload
/// and writing the response. One per format; a host that sends another's
/// format ([`HostSpec::speaks`]) uses that host's adapter.
pub(crate) trait HostAdapter: Sync {
    /// The facts about the host whose format this is.
    #[cfg_attr(not(test), expect(dead_code, reason = "lookups read the host list"))]
    fn spec(&self) -> &'static HostSpec;

    /// The request in `payload`, sent by `host` for the hook named `event`
    /// (`None` when the payload names none).
    fn parse(
        &self,
        host: Host,
        event: Option<&str>,
        payload: &str,
    ) -> Result<HookRequest, HostError>;

    /// The event a payload whose hook is named `event` is answered for, even
    /// when it fails [`HostAdapter::parse`].
    fn event_of(&self, _event: &str) -> HookEvent {
        HookEvent::PreToolUse
    }

    /// The response document the host expects on stdout.
    fn render(&self, event: &HookEvent, decision: &Decision) -> String;

    /// [`HostAdapter::render`] for the call `request` describes, for a format
    /// whose answer depends on the call itself.
    fn render_for(&self, request: &HookRequest, decision: &Decision) -> String {
        self.render(&request.event, decision)
    }

    /// The hook payload the host sends for `call` at `at`, or `None` when the
    /// host has no tool for it.
    fn bench_payload(&self, call: &Call, at: &Place<'_>) -> Option<String>;

    /// What the host does with the hook's reply to `call`.
    fn read_reply(&self, call: &Call, exit: &Exit<'_>) -> Answer;

    /// What the host must end up doing when OpenMoat decides `verdict` on `call`.
    fn seen(&self, _call: &Call, verdict: Verdict) -> Answer {
        verdict.into()
    }
}

/// The error for a payload whose hook this format does not handle.
pub(crate) fn wrong_event(event: Option<&str>) -> HostError {
    HostError::WrongEvent(event.unwrap_or_default().to_owned())
}

/// The facts about one host. Code covers only what a fact cannot say.
#[derive(Debug)]
#[non_exhaustive]
pub struct HostSpec {
    /// The identifier used on the command line and in the audit log.
    pub id: &'static str,
    /// The product name shown to people.
    pub display_name: &'static str,
    /// The host whose hook format this host sends, when it is another host's
    /// (`cn` sends Claude Code's).
    pub speaks: Option<Host>,
    /// A variable a host that [`Self::speaks`] another's format sets for each
    /// hook it runs, and the host it speaks does not: its presence says the
    /// call is this host's ([`Host::caller_variable`]). `None` for most hosts.
    pub speaks_variable: Option<&'static str>,
    /// What the host does with a `review` on each kind of tool hook.
    pub reviews: Reviews,
    /// What the host does when its hook is missing, crashes or times out, as
    /// `docs/THREAT_MODEL.md` §5 ("When the hook fails") says; change them together.
    pub on_hook_failure: &'static str,
    /// The same, case by case, as typed facts with their sources (ADR-079):
    /// `moat doctor` reports a host that runs the call when the hook fails, and
    /// `docs/LIMITS.md` "If the hook fails" is generated from it.
    pub hook_failure: HookFailure,
    /// What the hook and sandbox do not cover for this host, and what it does
    /// when the hook fails, as `moat status` and `moat doctor` report it.
    /// Mirrors `docs/LIMITS.md` and `docs/THREAT_MODEL.md` §5, whose per-host
    /// list of it and of [`Self::on_hook_failure`] is generated (`tests/docs/`);
    /// change `docs/LIMITS.md` with it.
    pub gaps: &'static str,
    /// Where `moat init` installs the hook; `None` for a host that runs another
    /// host's hook.
    pub install: Option<InstallSpec>,
    /// Where the host reads its MCP server definitions; `None` for a host
    /// OpenMoat reads none of.
    pub mcp: Option<McpSpec>,
    /// The OS sandbox OpenMoat configures inside the host (the Standard tier);
    /// `None` for a host it configures none for.
    pub sandbox: Option<SandboxSpec>,
    /// The settings files the host reads from a project and merges over the
    /// user settings OpenMoat pins; `None` for a host OpenMoat checks none of.
    pub project_settings: Option<ProjectSettingsSpec>,
    /// How to tell the host is present when it has no hook of its own to
    /// install, so `moat status` and `moat doctor` can name its [`Self::gaps`].
    pub detect: Option<Detect>,
    /// How the person resumes an agent session after `moat allow` granted it
    /// something, which `moat allow` adds after "a new session needs review again".
    pub resume_hint: Option<&'static str>,
    /// The host's own files the default policy's `kernel-self` and
    /// `agent-credentials` rules and the taint list protect, in their
    /// generated blocks (`tests/protect.rs`).
    pub protect: Protect,
    /// The shared folder conventions the host's own docs say it loads
    /// (`.agents/skills`), protected once for every host that names them.
    pub conventions: &'static [Convention],
    /// How to tell the host's process among a command's ancestors.
    pub process: ProcessSpec,
    /// Published security advisories of the host's releases, which `moat
    /// doctor` and `moat status` warn about for the version on the search path.
    pub advisories: Advisories,
    /// What the generated host tables of the docs say (`tests/docs/`).
    pub docs: HostDocs,
    /// Which directory of a call is the session's, the one whose project is
    /// `${project}`.
    pub session_dir: SessionDir,
    /// The directories the host's settings add to its workspace (Gemini CLI's
    /// `context.includeDirectories`): a search that names no directory reads
    /// them too ([`HookRequest::with_workspace_dirs`]); `None` for a host
    /// without such a setting.
    pub workspace: Option<WorkspaceSpec>,
    /// The MCP servers the host provides itself, whose listed tools return
    /// metadata, not content; empty for most hosts.
    pub builtin_mcp: &'static [BuiltinMcp],
    /// How many times the payload carries a call's arguments (Cline sends them
    /// as `tool_call.input` and again as `preToolUse.parameters`): the guard
    /// reads that many times its per-call limit, so a file is refused at the
    /// same size whichever host writes it.
    pub payload_copies: u64,
    /// The one limit of the host's protection a person must not miss, which
    /// `moat status` and `moat doctor` print on a line of its own beside the
    /// protection level (Cline's `--yolo`); `None` for most hosts, whose
    /// [`Self::gaps`] say it all.
    pub limit: Option<&'static str>,
    /// Other hook files the host runs for the event OpenMoat's hook answers,
    /// which `moat status` and `moat doctor` name when they are there; `None`
    /// for a host whose other hooks are its project settings' business
    /// ([`Self::project_settings`]) or that has none.
    pub other_hooks: Option<OtherHooks>,
    /// Editor extensions that ship their own copy of the host's program, off
    /// the search path (the Claude Code extension for VS Code): `moat init`
    /// asks their versions too before writing a key only newer versions know,
    /// and `moat status` and `moat doctor` report each one.
    pub bundled: &'static [Bundle],
    /// The settings an administrator deploys for the whole machine, which
    /// outrank the person's own; `None` for a host OpenMoat reads none of.
    pub system_settings: Option<SystemSettingsSpec>,
    /// What a project's files can do to OpenMoat's user hook when a session
    /// starts, the option that keeps it on for one session, and where an
    /// administrator's hooks live (ADR-098): `openmoat run` reads the first
    /// before it starts the agent, `openmoat init --managed` writes the last.
    pub hook_off: HookOff,
    /// How `openmoat run` keeps its relay token from the host's tool commands
    /// (ADR-075).
    pub tool_token: ToolToken,
    /// What `openmoat run` needs to start the host, for a host with no OS
    /// sandbox of its own (ADR-076).
    pub run: RunFacts,
    /// Directories outside the project the host must read, never write, to
    /// start under `openmoat run`: its configuration and the plugins that
    /// hold OpenMoat's hook, which the Isolated tier's mounts otherwise hide
    /// (ADR-147). `openmoat run` adds them to the session's read roots when
    /// it starts this host; deny rules still win over them.
    pub run_reads: &'static [RunWrite],
    /// A prefix of variable names the host always keeps in its hooks'
    /// environment, whatever its own redaction of that environment removes
    /// (Gemini CLI keeps `GEMINI_CLI_…`). `openmoat run` then gives the hook
    /// relay's variables under it too, and the guard reads them there when
    /// the plain names are gone (ADR-147). `None` for a host that passes its
    /// environment on.
    pub relay_env_prefix: Option<&'static str>,
    /// The one loopback port the host serves under `openmoat run`, for a host
    /// that listens (OpenClaw's Gateway); `None` for every host that only
    /// connects out (ADR-108 §7).
    pub run_listen: Option<RunListen>,
    /// The inherited environment variables the host needs under `openmoat
    /// run`'s allowlist (ADR-077, which names the source of each), beside the
    /// variable that moves its configuration directory. Names the host's own
    /// documentation states; never a cloud provider's credentials, which the
    /// allowlist exists to withhold and a person can add by name.
    pub run_env: &'static [&'static str],
    /// How CI's weekly check of the latest release runs the host, or why it
    /// does not (`scripts/ci/latest-agents/agents.json` is written from it).
    pub weekly: Weekly,
    /// The package the host's own plugin channel installs OpenMoat from, or
    /// why it has none (ADR-099); `plugins/` is generated from it.
    pub plugin: Plugin,
    /// The exit code `openmoat guard` and the guard script of the host's
    /// package ([`PluginSpec`]) give a call they block, once its deny is on
    /// stdout: 2 where the host reads exit 2 as a block (invariant 5), 0 where
    /// the host documents the deny in its output as the block and a non-zero
    /// exit as a hook error it may ignore. A deny the guard could not write
    /// still exits 2.
    pub deny_exit: i32,
    /// Where the host loads hook commands and plugins besides OpenMoat's,
    /// beyond what the other facts name, for the foreign-hook ledger
    /// (ADR-109).
    pub ledger: Ledger,
}

/// Where a host finds hook files for OpenMoat's event besides OpenMoat's own
/// ([`HostSpec::other_hooks`]): Cline runs every `PreToolUse` file in each of
/// its hook directories, and its plugins, and any of them can rewrite the
/// call's input (`overrideInput`) after OpenMoat checked it.
#[derive(Debug)]
#[non_exhaustive]
pub struct OtherHooks {
    /// A hook file's name without its extension (Cline's `PreToolUse`, run
    /// with or without one).
    pub stem: &'static str,
    /// Directories holding them, relative to the home directory.
    pub home_dirs: &'static [&'static str],
    /// Directories holding them, relative to the configuration directory
    /// (OpenMoat's own file there is left out).
    pub config_dirs: &'static [&'static str],
    /// Directories holding them, relative to the working directory and its
    /// project root.
    pub project_dirs: &'static [&'static str],
    /// Directories of the configuration directory each of whose entries is a
    /// plugin, which may answer the event too.
    pub plugin_dirs: &'static [&'static str],
    /// What one of them can do, for its warning.
    pub effect: &'static str,
}

/// Which directory of a call is the session's ([`HostSpec::session_dir`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionDir {
    /// The payload's `cwd`, or what the adapter took from the payload's
    /// session fields (Cursor's `workspace_roots`).
    Payload,
    /// The hook process's own working directory, where the host starts every
    /// hook: the payload's `cwd` is where the tool runs, which the model
    /// chooses (Codex sends a shell call's `workdir` there). The guard moves
    /// a request whose `cwd` lies outside the session's project to it
    /// ([`HookRequest::from_session_dir`]).
    HookProcess,
}

/// Where a host reads a project's own settings. They come from the repository,
/// so OpenMoat does not pin them: `moat doctor` and `moat status` warn about
/// what one sets, and a host's settings-change hook may veto loading one.
#[derive(Debug)]
#[non_exhaustive]
pub struct ProjectSettingsSpec {
    /// The directory holding them, in the working directory and in the
    /// project root.
    pub dir: &'static str,
    /// The file shared with the project.
    pub shared: &'static str,
    /// A second file the host reads from that directory: the person's own,
    /// kept out of version control (Claude Code's `settings.local.json`), or
    /// another file of the project's (Codex's `hooks.json`); `None` when the
    /// host reads none.
    pub local: Option<&'static str>,
    /// Further files the host reads from that directory as it reads those two
    /// (OpenCode's `opencode.jsonc` and `.opencode/opencode.jsonc`); empty for
    /// most hosts.
    pub more: &'static [&'static str],
    /// A directory of the project whose files the host loads as hooks or
    /// extensions (GitHub Copilot CLI's `.github/hooks`, pi's `.pi/extensions`);
    /// `None` when it has none.
    pub hook_dir: Option<HookDir>,
    /// A directory of the project holding plugins, one directory each, which
    /// the host loads beside the person's and in place of a person's plugin of
    /// the same name (goose's `.agents/plugins`); `None` when it has none.
    pub plugin_dir: Option<PluginDir>,
    /// Which keys of these files turn OpenMoat's hook off, run a program or
    /// redirect the agent; one reader per host folder.
    pub reader: &'static dyn SettingsReader,
    /// The person's own settings file in the configuration directory, read
    /// in the same format: what in it turns OpenMoat's hook off is reported
    /// by `moat status` and `moat doctor` as "not protected". For Claude Code
    /// and Gemini CLI it is the hook file itself.
    pub user_file: &'static str,
    /// Further files of the person's in the configuration directory, read as
    /// [`Self::user_file`] is (OpenCode's `opencode.jsonc`);
    /// empty for most hosts.
    pub user_more: &'static [&'static str],
}

impl ProjectSettingsSpec {
    /// The files of a project's settings directory, the shared one first.
    #[must_use]
    pub fn files(&self) -> Vec<&'static str> {
        std::iter::once(self.shared)
            .chain(self.local)
            .chain(self.more.iter().copied())
            .collect()
    }
}

/// A directory of a project whose files a host loads and runs.
#[derive(Debug)]
#[non_exhaustive]
pub struct HookDir {
    /// The directory, relative to the project.
    pub path: &'static str,
    /// Other directories of the project the host loads the same way
    /// (OpenCode's `.opencode/plugin`, beside `.opencode/plugins`).
    pub also: &'static [&'static str],
    /// The file name extensions it loads (`json`, or `js` and `ts`).
    pub extensions: &'static [&'static str],
}

impl HookDir {
    /// [`Self::path`] and then [`Self::also`].
    pub fn paths(&self) -> impl Iterator<Item = &'static str> {
        std::iter::once(self.path).chain(self.also.iter().copied())
    }
}

/// A project's directory of plugins ([`ProjectSettingsSpec::plugin_dir`]):
/// each plugin is a directory, named by its directory, whose hooks are in
/// [`Self::hook_file`]. A project plugin named [`Self::own`] replaces
/// OpenMoat's: unless its hook file is OpenMoat's byte for byte, the host runs
/// every call without OpenMoat's hook in that project.
#[derive(Debug)]
#[non_exhaustive]
pub struct PluginDir {
    /// The directory, relative to the project.
    pub path: &'static str,
    /// A plugin's hook file, relative to the plugin's directory.
    pub hook_file: &'static str,
    /// OpenMoat's plugin's directory name.
    pub own: &'static str,
}

/// Where a host keeps the configuration `moat init` writes its hook into.
#[derive(Debug)]
#[non_exhaustive]
pub struct InstallSpec {
    /// The environment variable that moves the configuration directory (for
    /// Gemini CLI, the home directory it is in:
    /// [`InstallSpec::variable_names_home`]).
    pub dir_variable: &'static str,
    /// Whether [`Self::dir_variable`] names a home directory that holds
    /// [`Self::dir_name`] rather than the configuration directory itself.
    pub dir_variable_is_home: bool,
    /// The directory's name under the home directory otherwise.
    pub dir_name: &'static str,
    /// The file in that directory the hook goes into.
    pub config_file: &'static str,
    /// The hook entries `moat init` writes into that file, one per event.
    pub hooks: &'static [HookSpec],
    /// How that file lays out the entries, as the code that edits it.
    pub hook_file: HookLayout,
    /// Keys of that file the host rewrites itself for a person's choice (a
    /// model, a theme, a sign-in method) and that change no OpenMoat decision.
    /// When the pinned file drifted in these keys only, each holding a value
    /// of its [`RelaxedKey::shape`], `moat guard` keeps deciding every call and
    /// `moat doctor` reports the drift; any other change still denies them all.
    /// Only keys that cannot run a program, change a hook, the sandbox, MCP
    /// servers, tools, the files the agent may touch or the network belong
    /// here. Applied only to a file the lock pinned as this host's hook file,
    /// never to another host's file of the same name. Empty for most hosts.
    pub relaxed_keys: &'static [RelaxedKey],
    /// How the lock compares [`Self::relaxed_keys`]; [`RelaxedCheck::Rest`]
    /// unless the host names another.
    pub relaxed_check: RelaxedCheck,
    /// Top-level keys of the hook file the lock leaves out of its digest
    /// altogether, because the host rewrites them for colours alone (Claude
    /// Code's `theme`, #287). A change to one is no drift at all. Empty for
    /// most hosts.
    pub unpinned_keys: &'static [&'static str],
    /// What the person must do in the host after `moat init` writes or changes
    /// its hook entry before the host runs it, when the host keeps a record
    /// of its own that OpenMoat cannot grant; `moat doctor` repeats it.
    pub trust_step: Option<&'static str>,
    /// An advisory inspection of the host's own trust record. Never used to
    /// decide a call or gate installation, since the host owns this format.
    pub hook_trust: Option<&'static dyn HookTrust>,
    /// How the CLI finds the directory and the file.
    pub location: Location,
    /// The form of the file, read as JSON5 (as YAML for a
    /// [`HookLayout::Yaml`] file), the lock pins in place of its bytes, when
    /// the file holds what this host's hook needs: `None` from the function
    /// for any other file, and no function for a host whose file is pinned by
    /// its bytes. OpenClaw's and Hermes Agent's leave out the MCP servers,
    /// which the MCP pins hold one by one.
    pub pinned_form: Option<fn(serde_json::Value) -> Option<serde_json::Value>>,
    /// Files besides the hook file that `moat init` writes and the lock pins
    /// with it (OpenClaw's plugin); the sandbox file is [`SandboxSpec::file`].
    pub extra_files: &'static [ExtraFile],
    /// Which of the host's versions load OpenMoat's hook, and through which of
    /// the host's hooks, told by the version its program reports: `moat init`
    /// does not set up an older one, `moat status` and `moat doctor` report it
    /// as not protected and name the hook a supported one runs OpenMoat
    /// through. `None` when every version takes the same hook.
    pub versions: Option<HookVersions>,
    /// The file in the configuration directory where the host records the
    /// person's consent to run a hook command, which `moat init` writes for
    /// OpenMoat's and the lock pins with the hook file; `None` for a host that
    /// keeps no such record, or one OpenMoat cannot write ([`Self::trust_step`]).
    pub consent: Option<&'static dyn ConsentFile>,
    /// Further directories the host reads laid out like its configuration
    /// directory (OpenCode's `OPENCODE_CONFIG_DIR`, Hermes Agent's profiles):
    /// `moat init` records the ones it finds, and every rule naming the
    /// configuration directory covers them too, as it covers a moved one.
    /// Empty for most hosts.
    pub also_dirs: &'static [AlsoDir],
    /// How the host's plugin reports that the host loaded it, for a host that
    /// runs OpenMoat through a plugin it loads ([`HookLayout::Owned`] and
    /// [`HookLayout::Plugin`]); `None` for a host that runs a hook command.
    pub heartbeat: Option<Heartbeat>,
    /// How `openmoat status` and `openmoat doctor` tell that a host running a
    /// hook command still runs OpenMoat's (ADR-104); `None` for a host that
    /// runs a plugin, which has [`Self::heartbeat`].
    pub liveness: Option<Liveness>,
}

/// Where to find a further directory a host reads laid out like its
/// configuration directory ([`InstallSpec::also_dirs`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlsoDir {
    /// The directory this environment variable names (OpenCode's
    /// `OPENCODE_CONFIG_DIR`).
    Variable(&'static str),
    /// Each directory in this folder of the configuration directory (Hermes
    /// Agent's `profiles`, each a home of its own).
    EachIn(&'static str),
    /// The directory of this name in the one the variable names, when it is
    /// set (OpenCode 1 reads `$XDG_CONFIG_HOME/opencode` also when
    /// `OPENCODE_CONFIG_DIR` moves its configuration directory).
    Below(&'static str, &'static str),
}

/// Which versions of a host load OpenMoat's hook, and through which hook
/// ([`InstallSpec::versions`]).
#[derive(Debug)]
#[non_exhaustive]
pub struct HookVersions {
    /// The host's program, looked for on the search path and run with
    /// `--version`.
    pub program: &'static str,
    /// The oldest version that loads OpenMoat's hook.
    pub oldest: Version,
    /// Why older versions do not, as `init`, `status` and `doctor` print it
    /// after the version.
    pub older: &'static str,
    /// The hook each version runs OpenMoat through, from the version given
    /// on, oldest first.
    pub hooks: &'static [(Version, &'static str)],
}

impl HookVersions {
    /// The hook `version` runs OpenMoat through; `None` below [`Self::oldest`].
    #[must_use]
    pub fn hook_of(&self, version: Version) -> Option<&'static str> {
        if version < self.oldest {
            return None;
        }
        self.hooks
            .iter()
            .rev()
            .find(|(from, _)| version >= *from)
            .map(|(_, hook)| *hook)
    }
}

impl InstallSpec {
    /// Whether [`Self::dir_variable`] names a home directory that holds
    /// [`Self::dir_name`] rather than the configuration directory itself, as
    /// Gemini CLI's `GEMINI_CLI_HOME` does.
    #[must_use]
    pub fn variable_names_home(&self) -> bool {
        self.dir_variable_is_home
    }
}

/// Seconds `moat guard` may take before it denies on its own. A host that times
/// a hook out treats it as failed, and Claude Code, Codex and the Continue CLI
/// then run the call; below every hook timeout a spec sets, so the host gets the
/// deny (the contract test checks every host). A host with a shorter limit
/// gets an earlier deadline ([`HostSpec::guard_deadline_s`], ADR-120).
///
/// The watchdog measures wall-clock time, which includes the time the guard
/// waits to be scheduled. A guard decides in 10–20 ms, but on a machine loaded
/// by parallel builds (load average near 100) a call can wait seconds for a CPU
/// and for the audit database's lock; 10 s denied such calls that were only
/// slow. 30 s leaves room for that and stays half the settings-change timeout.
pub const GUARD_BUDGET_S: u64 = 30;

/// Seconds a host waits for a tool-call hook. Long enough for a person to
/// answer a `review` prompted by the host; Claude Code and Codex default to 600.
pub(crate) const TOOL_HOOK_TIMEOUT_S: u64 = 600;
/// Seconds for the settings-change veto, which never waits for a person.
pub(crate) const CONFIG_HOOK_TIMEOUT_S: u64 = 60;
const _: () = assert!(GUARD_BUDGET_S < CONFIG_HOOK_TIMEOUT_S);
const _: () = assert!(GUARD_BUDGET_S < TOOL_HOOK_TIMEOUT_S);

/// One hook entry OpenMoat owns in a host's configuration.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct HookSpec {
    /// Host event name, e.g. `PreToolUse`.
    pub event: &'static str,
    /// Host matcher expression for that event.
    pub matcher: &'static str,
    /// Seconds the host waits for `moat guard` before treating it as failed.
    pub timeout: u64,
    /// Whether the entry asks the host to block the call when `moat guard`
    /// fails to run, crashes or times out (Claude Code `onFailure`), where the
    /// host's version knows the key: the version its spec's
    /// [`HookFailure::flag_since`] names, which the CLI asks of each copy of
    /// the host's program ([`ProcessSpec::names`] on `PATH`, and
    /// [`HostSpec::bundled`]).
    pub block_on_failure: bool,
    /// Whether the entry's command names its event (`guard --event <event>`),
    /// for a host whose payload names none: the guard then reads the payload
    /// as that event's, and never takes the event from the payload
    /// ([`crate::Host::parse_request_as`]).
    pub names_event: bool,
}

impl HookSpec {
    /// The entry for `event` and `matcher`, waited for `timeout` seconds.
    #[must_use]
    pub const fn new(
        event: &'static str,
        matcher: &'static str,
        timeout: u64,
        block_on_failure: bool,
    ) -> Self {
        Self {
            event,
            matcher,
            timeout,
            block_on_failure,
            names_event: false,
        }
    }

    /// This entry, its command naming its event ([`Self::names_event`]).
    #[must_use]
    pub const fn naming_event(self) -> Self {
        Self {
            names_event: true,
            ..self
        }
    }
}

/// The OS sandbox OpenMoat writes into a host's own settings.
#[derive(Debug)]
#[non_exhaustive]
pub struct SandboxSpec {
    /// The format of the settings, which names the backend that writes them.
    pub format: SandboxFormat,
    /// The file beside the hook file the settings go into (the hook file
    /// itself when it has the hook file's name).
    pub file: &'static str,
    /// Why the sandbox is not written on native Windows, as `init`, `sandbox`,
    /// `doctor` and `status` print it; `None` when it is written there.
    pub unavailable_on_windows: Option<&'static str>,
    /// Which of the host's own Windows sandbox modes its settings select,
    /// where they choose one of different strength (Codex, ADR-083).
    pub windows_modes: Option<&'static dyn WindowsSandboxReader>,
    /// Whether the sandbox lets a command type into the terminal (`TIOCSTI`)
    /// on Linux, so only the kernel stops it, as `moat doctor` warns.
    pub tiocsti_open_on_linux: bool,
    /// What the sandbox needs from a Linux machine to start a command, which
    /// `moat doctor` and `moat status` check; `None` when the host has no
    /// Linux sandbox.
    pub linux_needs: Option<LinuxSandboxNeeds>,
    /// How the sandbox's traffic to `openmoat proxy` carries an agent session
    /// when the policy sets `sandbox.proxy_port` (ADR-044).
    pub proxy_sessions: ProxySessions,
    /// The command-line flag that turns the host's own sandbox off, which
    /// `openmoat run` asks for: sandboxes do not nest, so the host's cannot
    /// start inside OpenMoat's. `None` when the host has none to name.
    pub own_sandbox_off: Option<&'static str>,
}

/// How a host sandbox's traffic to `openmoat proxy` carries an agent session
/// (ADR-044), as `moat guard`, `moat doctor` and `moat status` read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxySessions {
    /// A session-start hook gives each session's commands their own
    /// credential, appended as `export` lines to the file this variable of the
    /// hook's environment names (Claude Code's `CLAUDE_ENV_FILE`).
    EnvFile(&'static str),
    /// The host's own proxy hands traffic on to `openmoat proxy` with no
    /// credential, which no hook of the host can add (Codex).
    NoCredential,
    /// The sandboxed commands never reach `openmoat proxy`: the sandbox has
    /// no proxy setting (Cursor).
    NotProxied,
}

/// A host's sandbox settings format. The CLI has one backend per format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxFormat {
    /// Claude Code's `sandbox` block and permission rules, in the file that
    /// holds its hooks; `moat uninstall` removes them with the hooks.
    ClaudeSettings,
    /// OpenMoat's permissions profile in Codex's `config.toml`, which the lock
    /// pins by the part OpenMoat owns.
    CodexProfile,
    /// Cursor's `sandbox.json`, which the lock pins whole.
    CursorSandbox,
}

/// A file besides the hook file that `moat init` writes for a host and the
/// lock pins as one of its hook files ([`InstallSpec::extra_files`]). Like
/// [`SandboxFormat`] the enum is exhaustive, so a new kind fails to compile in
/// the CLI until it says where the file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtraFile {
    /// The file at this path under the host's configuration directory, one
    /// name per directory level (OpenClaw's plugin).
    InConfigDir(&'static [&'static str]),
}

/// How to tell that a host with no hook of its own to install is present on
/// this machine ([`HostSpec::detect`]): its directory, or its program on the
/// search path.
#[derive(Debug)]
#[non_exhaustive]
pub struct Detect {
    /// The environment variable that moves the host's directory.
    pub dir_variable: &'static str,
    /// The directory's name under the home directory otherwise.
    pub dir_name: &'static str,
    /// The host's program, looked for on the search path.
    pub binary: &'static str,
}
