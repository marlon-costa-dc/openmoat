//! Another MCP server's result carried into a tool that acts (ADR-058), as
//! `evaluate` checks it: the call's sink in the audit log, then
//! [`crate::mcp::flow::checked`]. Only tightens.

use anyhow::Result;
use openmoat_audit::Store;
use openmoat_core::{Action, CompiledPolicy, Decision};
use openmoat_hosts::{HookRequest, Host};

use crate::home::Home;

/// `decision`, tightened where an earlier MCP result flows into `action`.
pub(super) fn checked(
    home: &Home,
    store: &Store,
    host: Host,
    request: &HookRequest,
    action: &Action,
    compiled: &CompiledPolicy<'_>,
    decision: Decision,
) -> Result<Decision> {
    let sink = crate::mcp::flow::Sink {
        home,
        store,
        host,
        session: &request.session_id,
        action,
        arguments: request.mcp_arguments.as_deref(),
        policy: compiled.policy(),
    };
    crate::mcp::flow::checked(&sink, decision)
}
