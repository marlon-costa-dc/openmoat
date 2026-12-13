//! Local audit log: every decision the kernel makes, append-only, redacted.
//!
//! One `SQLite` file in WAL mode. Several `moat guard` processes may write at
//! once (parallel tool calls, several agents), so each write is one short
//! `BEGIN IMMEDIATE` transaction with a busy timeout: it reads the newest event's
//! hash and appends the next event linked to it, so the hash chain never forks.

#![warn(missing_docs)]
// A library reports to its caller; only the `moat` binary prints.
#![warn(clippy::print_stdout, clippy::print_stderr)]

mod checkpoint;
pub mod delivery;
mod key;
mod query;
mod redact;
mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;

pub use checkpoint::{
    Checkpoint, CheckpointCheck, CheckpointError, Cosignature, Frontier, MAX_COSIGNATURES,
    MAX_PROOF, ORIGIN_PREFIX, SigningKey, VerifierKey, WitnessKey, add_checkpoint_request,
    check_export, consistency_proof, cosignature_lines, cosignatures, root_of, verify_consistency,
    with_cosignatures,
};
pub use key::{ChainKey, hmac_sha256};
pub use query::{LEDGER_HOST, LEDGER_SESSION, SessionSummary, Summary, is_ledger};
pub use redact::{KnownSecrets, MIN_SECRET_LEN, TOKEN_SHAPES, redact, redact_value, token_shape};
pub use store::{
    AnchorCheck, BreakKind, Cached, ChainBreak, ChainHead, ChainReport, Event, EventId,
    ExportBreak, ExportFilter, ExportFormat, ExportReport, ExportedEvent, Exposure, FileLabelKind,
    FileLabels, FileProvenance, GENESIS, HeldForReview, MAX_INJECTED_PER_SESSION,
    MAX_LABELLED_FILES, MCP_FLOW_MAX_AGE_MS, MCP_FLOW_SESSION_ROWS, MCP_TICKET_MAX_AGE_MS,
    NewEvent, NewFileLabels, NewInjected, NewProvenance, NewTicket, PhaseTimes, ProvenanceKind,
    RAN_AFTER_REVIEW_TOOL, REFUSED_REVIEW_REASON, RecordedWrite, RuleSeen, SHOWN_PREFIX,
    SessionWrite, StartedSession, Store, StoreError, Ticket, Written, verify_export,
    verify_export_keyed,
};
