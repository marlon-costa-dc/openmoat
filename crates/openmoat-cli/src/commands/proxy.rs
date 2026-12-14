//! `moat proxy [--listen 127.0.0.1:<port>]`: the default-deny egress proxy
//! (ADR-020, `openmoat-proxy`).
//!
//! It serves sessions only (ADR-044): every request must carry a credential
//! the agent's session-start hook issued (`proxy_session.rs`), and is decided
//! with that session's taint and connection share. `sandbox.proxy_serve_without_credential`
//! also serves requests that carry none, with no session.
//!
//! Starts only from an intact installation: the policy lock must match, so a
//! tampered policy is never compiled into a long-running proxy. The policy is
//! read once; restart the proxy after changing it. Every brokered secret
//! (`secrets:`) is read at start-up; one that cannot be read stops it. `moat run`
//! serves the same proxy, secrets included, from a thread of its own.
//!
//! `moat proxy install` / `uninstall` / `status` manage the per-user service
//! (launchd on macOS, systemd user unit on Linux; refused on Windows) that
//! keeps the proxy running without the user starting it themselves (#272).

use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Mutex;

use anyhow::{Context as _, Result, bail};
use openmoat_audit::{NewEvent, Store};
use openmoat_core::rule_id::PROXY_AUDIT;
use openmoat_core::{Action, CompiledPolicy, EvalContext, Policy, Secret};
use openmoat_hosts::{Host, ProxySessions};
use openmoat_proxy::{
    Broker, Connection, Credential, Limits, Proxy, RecordError, Recorder, Sessions, SystemResolver,
};

#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::cli::Format;
use crate::cli::{ProxyArgs, ProxyStatusArgs};
use crate::context;
use crate::exit::Code;
use crate::home::Home;
use crate::integrity;
use crate::proxy_session::Verifier;
use crate::render::Deferred;
use crate::secrets;
use crate::taint::issued::IssuedTaint;
use crate::taint::run::RunTaint;

use super::service;

mod fake_model;
mod service_lines;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use super::service::State;
pub use service_lines::service_lines;

mod ca;

pub use self::ca::init as ca_init;
pub(super) use self::ca::make as make_ca;

/// Where `moat proxy` listens when neither `--listen` nor `sandbox.proxy_port` says.
const DEFAULT_PORT: u16 = 18080;

pub fn run(args: &ProxyArgs) -> Result<Code> {
    if let Some(listen) = args.listen.filter(|a| !a.ip().is_loopback()) {
        bail!("--listen {listen} is not a loopback address; the proxy would serve other machines");
    }
    let home = installed()?;
    let policy = home.load_policy()?;
    let hosts_port = crate::sandbox::proxy_port(&policy);
    let listen = args.listen.unwrap_or_else(|| {
        SocketAddr::from((Ipv4Addr::LOCALHOST, hosts_port.unwrap_or(DEFAULT_PORT)))
    });
    // `requests:` hosts, and with `sandbox.proxy_tls_sessions` the hosts of
    // `tls: terminate` secrets, are terminated for the sessions that received
    // the CA's trust files (ADR-062, ADR-141 §4); the CA and its pins are
    // checked here.
    let (tls, tls_notes) = crate::proxy_ca::load_for_sessions(&home, &policy);
    let exit = Exit::open(
        &home,
        policy,
        context::eval_context(&home, None, None)?,
        None,
        &[],
    )?
    .with_tls(tls);
    let listener = TcpListener::bind(listen).with_context(|| format!("listening on {listen}"))?;
    let addr = listener
        .local_addr()
        .context("reading the listening address")?;
    let mut stdout = std::io::stdout().lock();
    writeln!(
        stdout,
        "moat proxy: listening on {addr} (audit session {})",
        exit.session()
    )?;
    // ADR-044: Claude Code's sessions get a credential from their
    // session-start hook; Codex's proxy cannot send one.
    let note = if exit.serves_without_credential() {
        "requests without a session credential are served too \
         (`sandbox.proxy_serve_without_credential`): any local process may use this proxy, \
         and no session taint applies to them"
    } else {
        "every request needs a session credential (Claude Code's sessions get one from \
         their session-start hook); requests without one get 407"
    };
    writeln!(std::io::stderr(), "moat proxy: note: {note}")?;
    for line in tls_notes {
        writeln!(std::io::stderr(), "{line}")?;
    }
    if let Some(port) = hosts_port.filter(|p| *p != addr.port()) {
        writeln!(
            std::io::stderr(),
            "moat proxy: note: the host sandboxes send traffic to port {port} (`sandbox.proxy_port`), not here"
        )?;
    }
    // Only what the agent may know: the id, host, header and placeholder.
    for s in exit.secrets() {
        writeln!(
            stdout,
            "moat proxy: secret `{}` goes to {} in {}; give the agent {}",
            s.id,
            s.host,
            s.header,
            s.placeholder()
        )?;
    }
    stdout.flush()?;
    drop(stdout);
    exit.serve(&listener)?;
    Ok(Code::Ok)
}

/// `moat proxy install`: write and start the per-user service.
pub fn install() -> Result<Code> {
    crate::terminal::refuse_agent("openmoat proxy install")?;
    if !crate::terminal::interactive() {
        bail!(
            "`openmoat proxy install` must be run by a person in a terminal, not from a hook \
             or script: starting a user service touches the host OS"
        );
    }
    let home = installed()?;
    let binary = crate::install::hook_binary()?;
    let manager = service::manager(&home, &service::PROXY)?;
    let path = manager.install(&binary, home.root())?;
    let mut out = Deferred::default();
    writeln!(
        out,
        "✔ {} installed and started: {}",
        service::display_name(),
        path.display()
    )?;
    writeln!(
        out,
        "  the proxy restarts on failure; a policy-lock exit does not loop-restart.",
    )?;
    writeln!(
        out,
        "  `openmoat proxy status` reports its state; `openmoat proxy uninstall` removes it.",
    )?;
    out.finish()?;
    Ok(Code::Ok)
}

/// `moat proxy uninstall`: stop and remove the per-user service.
pub fn uninstall() -> Result<Code> {
    crate::terminal::refuse_agent("openmoat proxy uninstall")?;
    if !crate::terminal::interactive() {
        bail!(
            "`openmoat proxy uninstall` must be run by a person in a terminal, not from a hook or script"
        );
    }
    let home = Home::locate()?;
    let manager = service::manager(&home, &service::PROXY)?;
    let mut out = Deferred::default();
    // Without the service the proxy's egress checks stop: the gate asks (ADR-117).
    let pass = crate::gate::pass(&home, "openmoat proxy uninstall")?;
    match manager.uninstall()? {
        Some(path) => {
            pass.record(&home, "egress proxy service removed", &[]);
            let name = service::display_name();
            writeln!(out, "✔ {name} removed: {}", path.display())?;
        }
        None => writeln!(out, "· {} was not installed", service::display_name())?,
    }
    out.finish()?;
    Ok(Code::Ok)
}

/// `moat proxy status`: report the service's state.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn status(args: &ProxyStatusArgs) -> Result<Code> {
    let home = Home::locate()?;
    let manager = service::manager(&home, &service::PROXY)?;
    let state = manager.state()?;
    let path = manager.file_path()?;
    if args.format == Format::Json {
        crate::render::json(&serde_json::json!({
            "service": service::display_name(),
            "path": path,
            "state": state,
        }))?;
        return Ok(Code::Ok);
    }
    let mut out = Deferred::default();
    writeln!(
        out,
        "{}  {}",
        service::display_name(),
        state.describe(&service::PROXY, &path)
    )?;
    out.finish()?;
    let code = match state {
        State::Running | State::NotInstalled => Code::Ok,
        _ => Code::Usage,
    };
    Ok(code)
}

/// Restart the service when it is installed and running. `moat sandbox sync`
/// calls this after re-pinning the lock so the proxy picks up the new policy
/// (which it reads once at start-up). A missing service is fine: the user has
/// not opted in to a service yet.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn restart_if_installed(home: &Home) -> Result<Option<String>> {
    let manager = service::manager(home, &service::PROXY)?;
    let state = manager.state()?;
    match state {
        State::Running | State::Stopped => {
            manager.restart()?;
            Ok(Some(format!("{} restarted", service::display_name())))
        }
        _ => Ok(None),
    }
}

/// Windows: no user service to report on (#272), so `moat proxy status`
/// refuses with the way to keep the proxy up instead of a made-up state.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn status(_args: &ProxyStatusArgs) -> Result<Code> {
    bail!(
        "no user service on {} yet (#272); run `openmoat proxy` in a terminal to keep the proxy up",
        std::env::consts::OS
    )
}

/// Windows: nothing is ever installed, so `moat sandbox sync` restarts nothing.
/// The manager is still resolved, so a missing home fails as it does elsewhere.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn restart_if_installed(home: &Home) -> Result<Option<String>> {
    service::manager(home, &service::PROXY)?;
    Ok(None)
}

/// The `moat doctor` and `moat status` line for the proxy the host sandboxes
/// send traffic to, and whether something listens there. A stopped proxy
/// leaves those commands without network rather than with direct network.
/// Found by trying to bind the port rather than connecting, so a running
/// `moat proxy` records nothing.
pub(super) fn listening_line(port: u16) -> (bool, String) {
    let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, port));
    if matches!(bound, Err(e) if e.kind() == std::io::ErrorKind::AddrInUse) {
        (true, format!("listening on 127.0.0.1:{port}"))
    } else {
        let text = format!(
            "WARNING: nothing listens on 127.0.0.1:{port}, so sandboxed commands have no \
             network; start `openmoat proxy` (keep it running as a user service)"
        );
        (false, text)
    }
}

/// What the traffic each present host sandbox sends to `openmoat proxy`
/// carries (ADR-044), for `moat doctor` and `moat status`: `(ok, label,
/// text)`, a `false` one a warning. `serve_without` is the policy's
/// `sandbox.proxy_serve_without_credential`.
pub(super) fn session_lines(
    hosts: &[Host],
    serve_without: bool,
) -> Vec<(bool, &'static str, String)> {
    let mut lines = Vec::new();
    for host in hosts {
        let Some(sandbox) = host.spec().sandbox.as_ref() else {
            continue;
        };
        let (ok, text) = match sandbox.proxy_sessions {
            ProxySessions::EnvFile(_) => (
                true,
                "proxy sessions: each session's sandboxed commands send their own credential \
                 (session-start hook), so its taint and connection share apply",
            ),
            ProxySessions::NoCredential if serve_without => (
                false,
                "proxy sessions: its proxy sends no session credential, so its traffic is \
                 served without a session and no session taint applies; `openmoat run` \
                 gives each run its own",
            ),
            ProxySessions::NoCredential => (
                false,
                "proxy sessions: its proxy sends no session credential, so `openmoat proxy` \
                 refuses what it hands on (407); `openmoat run` gives each run its own",
            ),
            ProxySessions::NotProxied => (
                true,
                "proxy sessions: none; its sandboxed commands do not reach `openmoat proxy` \
                 (its sandbox has no proxy setting)",
            ),
            _ => continue,
        };
        lines.push((ok, host.display_name(), text.to_owned()));
    }
    if serve_without {
        lines.push((
            false,
            "openmoat proxy",
            "serves requests without a session credential \
             (`sandbox.proxy_serve_without_credential`): any local process may use it, and a \
             session escapes its taint by sending none"
                .to_owned(),
        ));
    }
    lines
}

/// The installation, refused when it is missing or its policy lock shows
/// drift, so a tampered policy is never compiled into a sandbox or a proxy.
pub(super) fn installed() -> Result<Home> {
    let home = Home::locate()?;
    home.require_exists()?;
    if let Some(drift) = integrity::violation(&home)? {
        bail!("policy lock drift: {}", drift.reasons.join("; "));
    }
    Ok(home)
}

/// What one proxy serves with: the policy, the brokered secrets and the audit
/// log. It owns them, so `moat run` can serve from another thread.
pub(super) struct Exit {
    policy: Policy,
    ctx: EvalContext,
    broker: Broker,
    recorder: AuditLog,
    run: Option<RunSession>,
    /// The standalone proxy's sessions (ADR-044): the check of their issued
    /// credentials and the home their taint is read from.
    issued: Option<(Verifier, Home)>,
    /// `moat run`'s decisions for its sandboxed hooks, on the same port (ADR-028).
    local: Option<crate::guard_relay::Service>,
    /// TLS termination for secrets that say `tls: terminate` and `requests:`
    /// hosts: `moat run`'s (ADR-043), and the standalone proxy's for the
    /// sessions given the CA (ADR-062, ADR-141 §4).
    tls: Option<openmoat_proxy::Tls>,
    /// The policy's request rules (`requests:`, ADR-062).
    requests: openmoat_proxy::Requests,
}

/// Session mode (ADR-027): the one session `moat run` serves, and the
/// project's effective policy its taint is folded with, as the guard does.
struct RunSession {
    credential: Credential,
    home: Home,
    effective: Policy,
}

impl Exit {
    /// Fails when the policy does not compile, a secret's source cannot be read,
    /// or the audit log cannot be opened. With `credential`, the proxy serves
    /// that session alone and records under its id (`moat run`); without, it
    /// serves the sessions their hooks issued credentials to, and records what
    /// it serves without one under a `proxy-<ms>` session (`moat proxy`, ADR-044).
    /// `granted` are the folders `moat run`'s sandbox lets the agent write.
    pub(super) fn open(
        home: &Home,
        policy: Policy,
        ctx: EvalContext,
        credential: Option<Credential>,
        granted: &[String],
    ) -> Result<Self> {
        // Secrets, and the rules that let a `command` program run, come from
        // the person's own policy: a repository's is the agent's to write.
        let user = policy.clone();
        // `moat run` knows its project: the repository policy's deny rules
        // refuse hosts at its proxy too (its allow rules never widen it).
        let policy = if credential.is_some() {
            let policy = crate::repo::with_repo_denies(home, &ctx, policy)?;
            // The weekly job's build alone: its fake model API (ADR-136).
            fake_model::allowed(policy, &fake_model::upstream(true))
        } else {
            policy
        };
        CompiledPolicy::compile(&policy, &ctx)?;
        let writable = secrets::writable(&ctx, granted);
        let place = secrets::Place {
            home: &ctx.home,
            state: home.root(),
            writable: &writable,
        };
        let decoys = crate::canary::values(home)?;
        let (broker, refresher) = secrets::broker(&user, &place, decoys)?;
        let store = crate::audit_key::open_existing(home)?.with_secrets(refresher.known()?);
        let masks = refresher.masks();
        let session = credential.as_ref().map_or_else(
            || format!("proxy-{}", crate::time::now_ms()),
            |c| c.session().to_owned(),
        );
        let issued = match credential {
            Some(_) => None,
            None => Some((Verifier::open(home)?, home.clone())),
        };
        let run = match credential {
            Some(credential) => {
                let effective = crate::repo::effective_policy(home, &ctx)?;
                CompiledPolicy::compile(&effective, &ctx)?;
                Some(RunSession {
                    credential,
                    home: home.clone(),
                    effective,
                })
            }
            None => None,
        };
        // A repository's deny-only entries are in `policy` under `openmoat
        // run`; `requests_untrusted` is the person's alone.
        let requests = openmoat_proxy::Requests::new(&policy.requests, user.requests_untrusted())?;
        // `command` sources are renewed from here on (ADR-087).
        refresher.spawn();
        Ok(Self {
            policy,
            ctx,
            broker,
            recorder: AuditLog {
                store: Mutex::new(store),
                session,
                masks,
            },
            run,
            issued,
            local: None,
            tls: None,
            requests,
        })
    }

    /// Whether requests without a credential are served
    /// (`sandbox.proxy_serve_without_credential`); never under `moat run`.
    pub(super) fn serves_without_credential(&self) -> bool {
        self.run.is_none()
            && self
                .policy
                .sandbox
                .as_ref()
                .is_some_and(|s| s.proxy_serve_without_credential)
    }

    /// Terminate TLS with `tls` for the secrets that say `tls: terminate` and
    /// the `requests:` hosts (ADR-043, ADR-062).
    pub(super) fn with_tls(mut self, tls: Option<openmoat_proxy::Tls>) -> Self {
        self.tls = tls;
        self
    }

    /// Serve `service` on the proxy's port too.
    pub(super) fn with_guard(mut self, service: crate::guard_relay::Service) -> Self {
        self.local = Some(service);
        self
    }

    /// The audit session the proxy records under.
    pub(super) fn session(&self) -> &str {
        &self.recorder.session
    }

    /// The policy's brokered secrets: ids, hosts, headers and placeholders only;
    /// their values stay in the broker.
    pub(super) fn secrets(&self) -> &[Secret] {
        &self.policy.secrets
    }

    /// Serve `listener` until accepting fails.
    pub(super) fn serve(self, listener: &TcpListener) -> Result<()> {
        let compiled = CompiledPolicy::compile(&self.policy, &self.ctx)?;
        let limits = Limits::default();
        let fake_model = fake_model::upstream(self.run.is_some());
        let proxy = |sessions| Proxy {
            policy: &compiled,
            resolver: &SystemResolver,
            recorder: &self.recorder,
            limits: &limits,
            loopback_ok: &fake_model,
            plain_tunnel_ok: &fake_model,
            broker: &self.broker,
            allow_ech: self
                .policy
                .sandbox
                .as_ref()
                .is_some_and(|s| s.proxy_allow_ech),
            sessions,
            local: self
                .local
                .as_ref()
                .map(|s| s as &dyn openmoat_proxy::LocalService),
            tls: self.tls.as_ref(),
            requests: &self.requests,
        };
        let serve_without = self.serves_without_credential();
        let Some(run) = self.run else {
            let Some((verifier, home)) = &self.issued else {
                bail!("the proxy has neither a run nor issued sessions");
            };
            let lookup = IssuedTaint::new(home.clone());
            let mut sessions = Sessions::issued(verifier, &lookup);
            if serve_without {
                sessions = sessions.serving_without_credential();
            }
            // The person's own policy alone: a repository's has no `sandbox:`.
            if self.policy.proxy_tls_sessions() {
                sessions = sessions.terminating_secrets();
            }
            return proxy(Some(&sessions))
                .serve(listener)
                .context("accepting connections");
        };
        let effective = CompiledPolicy::compile(&run.effective, &self.ctx)?;
        let id = run.credential.session().to_owned();
        let lookup = RunTaint::new(run.home, &id, &effective, &self.ctx.cwd);
        let sessions = Sessions::new(vec![run.credential], &lookup);
        proxy(Some(&sessions))
            .serve(listener)
            .context("accepting connections")
    }
}

/// Proxy decisions in the audit log: host `proxy`, the method as the tool, and
/// a `net` action naming `connect://host:port` or `http://host:port`. Never the
/// path: it may carry secrets, and no rule looks at it yet.
struct AuditLog {
    store: Mutex<Store>,
    session: String,
    /// Masks for renewed values, taken up before the next row (ADR-087).
    masks: secrets::Masks,
}

impl Recorder for AuditLog {
    fn record(&self, c: &Connection<'_>) -> Result<(), RecordError> {
        let action = c.destination.map(|(host, port)| {
            let scheme = if c.terminated {
                "https"
            } else if c.method == Some("CONNECT") {
                "connect"
            } else {
                "http"
            };
            let host = if host.contains(':') {
                format!("[{host}]")
            } else {
                host.to_owned()
            };
            Action::Net {
                url: format!("{scheme}://{host}:{port}"),
            }
        });
        let event = NewEvent {
            host: "proxy",
            session_id: c.session.unwrap_or(&self.session),
            call_id: None,
            cwd: None,
            tool: c.method.unwrap_or("unknown"),
            action: action.as_ref(),
            decision: c.decision,
            latency_us: c.latency_us,
        };
        let mut store = self
            .store
            .lock()
            .map_err(|_| RecordError("audit writer poisoned by an earlier panic".to_owned()))?;
        let renewed = self
            .masks
            .lock()
            .map_err(|_| RecordError("secret masks poisoned by an earlier panic".to_owned()))?
            .take();
        if let Some(known) = renewed {
            store.set_secrets(known);
        }
        store
            .record(&event)
            .map(drop)
            .map_err(|e| RecordError(e.to_string()))
    }

    fn unrecorded(&self, error: &RecordError) {
        // The proxy has refused the connection; stderr is the one place left
        // to say why, since the audit log is what failed.
        eprintln!("{}", unrecorded_line(error));
    }
}

fn unrecorded_line(error: &RecordError) -> String {
    format!("moat proxy: {PROXY_AUDIT}: {error}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_record_is_reported_as_before() {
        let error = RecordError("disk full".to_owned());
        assert_eq!(
            unrecorded_line(&error),
            "moat proxy: proxy-audit: audit log unavailable: disk full"
        );
    }
}
