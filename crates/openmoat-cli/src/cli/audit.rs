//! `moat audit` grammar.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use openmoat_hosts::Host;

use super::{Format, parse_host};

#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Write events to stdout as JSON Lines, oldest first, each with its chain hashes.
    Export(ExportArgs),
    /// Check an export's hash chain without the database and print its head hash;
    /// or, with --against, check the log against the anchors recorded earlier.
    Verify(VerifyArgs),
    /// Report over exports from several machines: per host, per rule, top reviews and
    /// denies, false-positive candidates. Every file must verify first.
    Report(TeamReportArgs),
    /// Evidence for a time window, per control of OWASP Top 10 for LLM Applications
    /// 2025, SOC 2 and ISO/IEC 27001:2022 Annex A: which rules fired, decisions by
    /// verdict, sample events (stored redacted), the audit chain, and the policy, lock
    /// and protections in force now. Evidence, not a certification.
    Evidence(EvidenceArgs),
    /// How much OpenMoat got in the way over a window, per agent and over all:
    /// calls checked, p50/p95/p99 decision time, allow/defer/review/deny counts
    /// and per 100 calls, calls held and later allowed, the guard's own failures,
    /// and what each agent does when the hook fails. Reads this machine's audit
    /// log only; nothing leaves the machine.
    Stats(StatsArgs),
    /// Record the log's current head (event, hash, time) outside the log: as a commit
    /// on `refs/moat/anchors` in a git repository you name, or as a line appended to a
    /// file. Nothing is sent anywhere; push the ref yourself. Refused unless run from an
    /// interactive terminal.
    Anchor(AnchorArgs),
    /// Sign a checkpoint of the log now: its count of chained events and the Merkle
    /// root over them, as a C2SP signed note, with the audit signing key (made when
    /// missing). Anyone with the public key `openmoat doctor` shows can check it
    /// against an export with `openmoat audit verify --checkpoint`, without the
    /// audit key. Refused unless run from an interactive terminal.
    Checkpoint(CheckpointArgs),
    /// The witnesses whose cosignatures `openmoat audit verify` checks: a witness
    /// is a service on another machine that cosigns a checkpoint only when the log
    /// grew from the one it cosigned before (C2SP tlog-witness). `add` and
    /// `remove` are refused unless run by a person from an interactive terminal.
    Witness {
        #[command(subcommand)]
        command: WitnessCommand,
    },
    /// Live delivery of the audit log to a SIEM or log collector (OTLP/HTTP logs
    /// or a signed HTTPS webhook), configured in `delivery.yaml` in the state
    /// directory: status, a test request, or a delivery now.
    Deliver {
        #[command(subcommand)]
        command: DeliverCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum DeliverCommand {
    /// Each sink: where it sends, how far behind it is, its last success and
    /// failure, and events skipped because it fell too far behind.
    Status(DeliverStatusArgs),
    /// Send one test record (not an agent's call) to each sink, or to `--sink`,
    /// and show what it answered. The log and each sink's place in it are not
    /// touched.
    Test(DeliverTestArgs),
    /// Deliver now: every sink, including one waiting after a failure or paused
    /// after an answer that trying again would not change.
    Flush(DeliverFlushArgs),
}

#[derive(Debug, Args)]
pub struct DeliverStatusArgs {
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub format: Format,
}

#[derive(Debug, Args)]
pub struct DeliverTestArgs {
    /// Only this sink.
    #[arg(long)]
    pub sink: Option<String>,

    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub format: Format,
}

#[derive(Debug, Args)]
pub struct DeliverFlushArgs {
    /// The run the guard starts after answering: only sinks that are due, no
    /// output.
    #[arg(long, hide = true)]
    pub background: bool,

    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub format: Format,
}

#[derive(Debug, Args)]
pub struct TeamReportArgs {
    /// Files `openmoat audit export` wrote; events present in several are counted once.
    #[arg(required = true)]
    pub files: Vec<PathBuf>,

    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub format: Format,
}

#[derive(Debug, Args)]
pub struct EvidenceArgs {
    /// Window start: all, today, yesterday, 12h, 7d, 2w or YYYY-MM-DD (UTC).
    #[arg(long, default_value = "all")]
    pub since: String,

    /// Window end, not included, in the same forms (`2026-11-01` ends before that
    /// day); default now.
    #[arg(long)]
    pub until: Option<String>,

    /// Only this host.
    #[arg(long, value_parser = parse_host())]
    pub host: Option<Host>,

    /// Sample events per rule group and control, 0 to 50.
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(0..=50))]
    pub samples: u8,

    /// Output format: text is Markdown.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub format: Format,
}

#[derive(Debug, Args)]
pub struct StatsArgs {
    /// Window start: all, today, yesterday, 12h, 7d, 2w or YYYY-MM-DD (UTC).
    #[arg(long, default_value = "7d")]
    pub since: String,

    /// Window end, not included, in the same forms; default now.
    #[arg(long)]
    pub until: Option<String>,

    /// Only this agent.
    #[arg(long, value_parser = parse_host())]
    pub host: Option<Host>,

    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub format: Format,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// The file `openmoat audit export` wrote. With --checkpoint and no file, this
    /// machine's audit log is checked.
    #[arg(required_unless_present_any = ["against", "checkpoint"])]
    pub file: Option<PathBuf>,

    /// A head hash recorded earlier (`openmoat audit verify` or `openmoat doctor` printed it);
    /// fail unless a verified event carries it.
    #[arg(long, conflicts_with = "against")]
    pub anchor: Option<String>,

    /// Fail when no `--anchor` is given: without one, an export whose newest
    /// events were dropped still verifies.
    #[arg(long, conflicts_with = "against")]
    pub require_anchor: bool,

    /// Check this machine's audit log against every anchor `openmoat audit anchor`
    /// recorded in this git repository or file: each must still be in the log
    /// with the same hash, or the newest events were deleted or rewritten.
    #[arg(long, value_name = "GIT_REPO_OR_FILE", conflicts_with = "file")]
    pub against: Option<PathBuf>,

    /// A checkpoint `openmoat audit checkpoint` signed: fail unless its signature
    /// verifies with --pubkey and the export (or this machine's log) still holds
    /// the events it covers, unchanged. Needs no audit key.
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with = "against",
        requires = "pubkey"
    )]
    pub checkpoint: Option<PathBuf>,

    /// The public key to check --checkpoint with, as `openmoat doctor` shows it
    /// (`openmoat.dev/audit/…+…+…`), or a file that holds it.
    #[arg(long, value_name = "KEY_OR_FILE", requires = "checkpoint")]
    pub pubkey: Option<String>,

    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub format: Format,
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub struct AnchorArgs {
    /// A local git repository: the anchor becomes a commit on `refs/moat/anchors`
    /// there. The working tree, index and branches are not touched.
    #[arg(long, value_name = "REPO")]
    pub git: Option<PathBuf>,

    /// A file you keep: the anchor is appended to it as one line.
    #[arg(long, value_name = "PATH")]
    pub file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct CheckpointArgs {
    /// Start a new signing key first, keeping the old one beside it as
    /// `audit.key.ed25519.<ms>.old`: for a key that may be known. Checkpoints the
    /// old key signed still verify with its public key.
    #[arg(long)]
    pub new_key: bool,

    /// Ask the witness at this URL (its C2SP tlog-witness submission prefix,
    /// https) to cosign the checkpoint, and keep the cosignature in the
    /// checkpoint's file. Sent: the checkpoint (origin, tree size, root hash,
    /// signature) and a consistency proof of hashes; never an event. Nothing is
    /// sent without this option.
    #[arg(long, value_name = "URL")]
    pub witness: Option<String>,

    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub format: Format,
}

#[derive(Debug, Subcommand)]
pub enum WitnessCommand {
    /// Add a witness's public key, as its operator gives it
    /// (`<name>+<key id>+<key>`, signature type 0x04).
    Add(WitnessAddArgs),
    /// Remove a witness by the name you gave it.
    Remove(WitnessRemoveArgs),
    /// The witnesses added, with their keys' fingerprints.
    List(WitnessListArgs),
}

#[derive(Debug, Args)]
pub struct WitnessAddArgs {
    /// Your name for the witness, shown by `audit verify`.
    pub name: String,
    /// Its verifier key.
    pub key: String,
}

#[derive(Debug, Args)]
pub struct WitnessRemoveArgs {
    /// The name you gave it.
    pub name: String,
}

#[derive(Debug, Args)]
pub struct WitnessListArgs {
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub format: Format,
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Window start: all, today, yesterday, 12h, 7d, 2w or YYYY-MM-DD (UTC).
    #[arg(long, default_value = "all")]
    pub since: String,

    /// Only this host.
    #[arg(long, value_parser = parse_host())]
    pub host: Option<Host>,

    /// Only this session id.
    #[arg(long)]
    pub session: Option<String>,
}
