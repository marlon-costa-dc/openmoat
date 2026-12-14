//! End-to-end tests of the `moat` binary, one test target for all of them.
//!
//! Every test runs the real binary in an isolated home (`HOME`, `USERPROFILE`
//! and the process environment cleared), never the developer's own `~`, and
//! never the network.

mod common;

mod alias;
mod allow;
mod allow_expiry;
mod allow_files;
mod anchor;
mod antigravity_cli;
mod approvals;
mod approvals_service;
mod audit;
mod bench_calls;
#[cfg(unix)]
mod binary_path;
mod blocks;
mod canary;
mod check_diff;
mod checkpoint;
mod claude_code_plugin;
mod cli;
mod cline;
mod closed_pipe;
mod codex;
mod config_change;
mod continue_cli;
mod copilot_cli;
mod crush;
mod cursor;
mod cursor_sandbox;
mod deliver;
mod differential;
mod edit;
mod escapes;
mod export;
#[cfg(unix)]
mod fail_safe;
mod gate;
mod gemini_cli;
mod goose;
mod guard;
mod heartbeat;
mod hermes;
mod home_screen;
mod hook_ledger;
mod hook_liveness;
mod hook_off;
mod hook_only;
mod hooks_only;
mod host_failures;
mod hosts;
#[cfg(unix)]
mod human_only;
mod injected;
mod injected_hosts;
#[cfg(unix)]
mod install_path;
mod installers;
mod listings;
mod lock;
mod lock_settings;
mod lockfile_install;
mod mcp;
mod mcp_gateway;
mod mcp_init_wrap;
mod mcp_remote;
mod mcp_startup;
mod mcp_status;
mod moatbench;
mod openclaw;
mod opencode;
mod opt_in;
#[cfg(unix)]
mod packs;
mod paths;
mod permission_mode;
mod pi;
mod pi_plugin;
mod policy_migrate;
mod policy_upgrade;
mod project_settings_writes;
mod protection;
mod provenance;
mod provenance_notes;
mod proxy;
mod proxy_ca;
mod proxy_helpers;
mod proxy_session;
mod proxy_tls_sessions;
mod push;
mod qwen_code;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod relay_token;
mod remote_approvals;
mod replay_report;
mod repo_policy;
mod required_level;
mod run;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod run_guard;
mod run_vm;
mod sandbox;
#[cfg(unix)]
mod sandbox_exec;
mod sandbox_sync;
mod secret;
#[cfg(unix)]
mod secret_command;
mod secret_mint;
mod serve;
mod session_code;
#[cfg(unix)]
mod snapshot;
mod staging;
mod strict_fail_open;
mod taint;
mod taint_answered;
mod team;
mod team_mode;
mod trifecta;
mod trust;
mod unattended;
mod uninstall;
mod upgrade_path;
mod windows;
mod witness;
