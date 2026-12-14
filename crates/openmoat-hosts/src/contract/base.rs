//! The defaults a host spec takes for the fields it does not name, so a new
//! optional field is added once here rather than in every host's spec.

use super::{HookLayout, HostDocs, HostSpec, InstallSpec, ProcessSpec, Protect, Reviews};
use crate::wire::hook_file::nested::Nested;

impl HostSpec {
    /// The value a host spec takes for every field it does not name: `None`
    /// for each optional part. A host spec names its id, display name, reviews,
    /// hook-failure text and gaps, and ends with `..HostSpec::BASE`, so a new
    /// optional field is added here once; the registry's tests check that
    /// every host names the required ones.
    pub const BASE: HostSpec = HostSpec {
        id: "",
        display_name: "",
        speaks: None,
        speaks_variable: None,
        reviews: Reviews::BASE,
        on_hook_failure: "",
        hook_failure: super::HookFailure::BASE,
        gaps: "",
        install: None,
        mcp: None,
        sandbox: None,
        project_settings: None,
        detect: None,
        resume_hint: None,
        protect: Protect::BASE,
        conventions: &[],
        process: ProcessSpec::BASE,
        advisories: super::Advisories::BASE,
        docs: HostDocs::BASE,
        session_dir: super::SessionDir::Payload,
        workspace: None,
        builtin_mcp: &[],
        payload_copies: 1,
        limit: None,
        other_hooks: None,
        bundled: &[],
        system_settings: None,
        hook_off: super::HookOff::BASE,
        tool_token: super::ToolToken::BASE,
        run: super::RunFacts::BASE,
        run_reads: &[],
        relay_env_prefix: None,
        run_listen: None,
        run_env: &[],
        weekly: super::Weekly::BASE,
        plugin: super::Plugin::None { why: "" },
        deny_exit: 2,
        ledger: super::Ledger::BASE,
    };
}

impl InstallSpec {
    /// The value an install spec takes for every field it does not name: no
    /// relaxed keys and no trust step. An install spec names its directory,
    /// file, hooks and hook format, and ends with `..InstallSpec::BASE`; the
    /// registry's tests check that every host names them.
    pub const BASE: InstallSpec = InstallSpec {
        dir_variable: "",
        dir_name: "",
        config_file: "",
        hooks: &[],
        dir_variable_is_home: false,
        hook_file: HookLayout::Entries(&Nested),
        relaxed_keys: &[],
        relaxed_check: super::RelaxedCheck::Rest,
        unpinned_keys: &[],
        trust_step: None,
        hook_trust: None,
        location: super::Location::OneDir,
        pinned_form: None,
        extra_files: &[],
        versions: None,
        consent: None,
        also_dirs: &[],
        heartbeat: None,
        liveness: None,
    };
}
