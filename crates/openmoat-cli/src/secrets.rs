//! Reading the values of the policy's brokered secrets for `moat proxy`
//! (ADR-020).
//!
//! A value goes straight into a zeroed-on-drop buffer and from there into the
//! proxy's [`Broker`]. Errors name the secret and where it was looked for,
//! never what was read.

mod command;
mod copy;
mod keychain;
// Its encodings serve the remote MCP sign-in too (`mcp/remote/oauth.rs`).
pub(crate) mod mint;
mod program;
mod refresh;
#[cfg(all(test, unix))]
mod stand;

use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use openmoat_audit::KnownSecrets;
use openmoat_core::{Policy, Secret, SecretSource};
use openmoat_proxy::Broker;
use zeroize::Zeroizing;

pub use mint::encode::base64;
pub use refresh::{Masks, Refresher};

/// A source whose value has a deadline and is fetched again before it: a
/// `command` program (ADR-087) or a `mint` (ADR-118).
pub trait Fetch: Send {
    /// The secret it answers for.
    fn id(&self) -> &str;
    /// How long before the value expires a new one is asked for, at most.
    fn refresh_before(&self) -> Duration;
    /// How long one fetch may take.
    fn time_limit(&self) -> Duration;
    /// A value now, with how long it may be used.
    fn fetch(&self) -> Result<command::Answer>;
}

/// Where the proxy reads secrets from and runs `command` sources (ADR-087).
pub struct Place<'a> {
    /// The person's home directory in slash form, for `~/` sources.
    pub home: &'a str,
    /// OpenMoat's state directory: the programs' private copies and homes
    /// are made there.
    pub state: &'a std::path::Path,
    /// The folders the agent's sandboxes let it write, slash-separated: a
    /// deny rule there is not proof, since an OS sandbox cannot hold a deny
    /// inside a folder it grants (Landlock).
    pub writable: &'a [String],
}

/// The folders a sandbox around the agent lets it write: the project (as
/// written and resolved) and `granted`, the run's own write roots.
pub fn writable(ctx: &openmoat_core::EvalContext, granted: &[String]) -> Vec<String> {
    let project = [&ctx.project, &ctx.real_project].into_iter().flatten();
    project
        .chain(granted)
        .map(|p| p.replace('\\', "/").trim_end_matches('/').to_owned())
        .filter(|p| !p.is_empty())
        .collect()
}

/// A broker holding the value of every secret of `policy`, and what renews
/// those from `command` sources (ADR-087), which also holds every value for
/// the audit log to mask. Any secret that cannot be read stops the proxy
/// from starting. `decoys` are the decoy keys' values (ADR-106): the broker
/// refuses a request to any host that carries one, and the log masks them.
pub fn broker(
    policy: &Policy,
    place: &Place<'_>,
    decoys: Vec<Zeroizing<String>>,
) -> Result<(Broker, Refresher)> {
    let home = place.home;
    let mut held = Vec::with_capacity(policy.secrets.len());
    let mut fixed = Vec::new();
    let mut started = Vec::new();
    for secret in &policy.secrets {
        let reading = || format!("reading secret `{}`", secret.id);
        let fetcher: Option<Box<dyn Fetch>> = match &secret.source {
            SecretSource::Command(source) => Some(Box::new(
                command::Program::prepare(&secret.id, source, policy, place)
                    .with_context(reading)?,
            )),
            SecretSource::Mint(source) => {
                Some(Box::new(mint::Minter::prepare(&secret.id, source, home)))
            }
            _ => None,
        };
        let value = match (fetcher, &secret.source) {
            (Some(fetcher), _) => {
                let answer = fetcher.fetch().with_context(reading)?;
                let until = std::time::Instant::now() + answer.lifetime;
                fixed.extend(answer.masked);
                started.push((fetcher, until, answer.value.clone()));
                answer.value
            }
            (None, other) => {
                let value = read(other, home).with_context(reading)?;
                fixed.push(value.clone());
                value
            }
        };
        held.push((secret.clone(), value));
    }
    fixed.extend(decoys.iter().cloned());
    let broker = Broker::new(held)?.with_decoys(decoys);
    let mut programs = Vec::with_capacity(started.len());
    for (program, until, value) in started {
        let rotation = broker
            .rotation(program.id())
            .context("a brokered secret went missing")?;
        // Counted from when the program answered, not from now.
        rotation.renew(
            value.clone(),
            until.saturating_duration_since(std::time::Instant::now()),
        )?;
        programs.push((program, rotation, value));
    }
    Ok((broker, Refresher::new(programs, fixed)))
}

/// The values of `secrets` that `moat guard` masks in the audit log: those with
/// a file or environment source that this process can read. A keychain read
/// would start a program on every tool call, and a `command` source runs in
/// `openmoat proxy` only; a secret that cannot be read is skipped, since the
/// proxy, which needs it, refuses to start without it.
pub fn known(secrets: &[Secret], home: &str) -> Result<KnownSecrets> {
    let values = known_values(secrets, home);
    Ok(KnownSecrets::new(values.iter().map(|v| v.as_str()))?)
}

/// [`known`], masking `more` besides: the decoy keys' values (ADR-106).
pub fn known_with(secrets: &[Secret], home: &str, more: &[String]) -> Result<KnownSecrets> {
    let values = known_values(secrets, home);
    let all = values
        .iter()
        .map(|v| v.as_str())
        .chain(more.iter().map(String::as_str));
    Ok(KnownSecrets::new(all)?)
}

/// The values [`known`] masks, for a caller that masks more besides (audit
/// delivery, ADR-081).
pub fn known_values(secrets: &[Secret], home: &str) -> Vec<Zeroizing<String>> {
    secrets
        .iter()
        .filter(|s| !matches!(s.source, SecretSource::Keychain { .. }) && !s.source.proxy_only())
        .filter_map(|s| read(&s.source, home).ok())
        .collect()
}

/// The value at `source`, without its trailing newline; also the keys and
/// tokens audit delivery sends with (ADR-081). A `command` source is refused:
/// only `openmoat proxy` runs it ([`broker`]).
pub fn read(source: &SecretSource, home: &str) -> Result<Zeroizing<String>> {
    let mut value = match source {
        SecretSource::File(path) => {
            let path = match path.strip_prefix("~/") {
                Some(rest) => format!("{home}/{rest}"),
                None => path.clone(),
            };
            Zeroizing::new(std::fs::read_to_string(&path).with_context(|| path.clone())?)
        }
        // `VarError::NotUnicode` would print the value, so it is not passed on.
        SecretSource::Env(name) => Zeroizing::new(
            std::env::var(name)
                .ok()
                .with_context(|| format!("environment variable {name} is not set or not UTF-8"))?,
        ),
        SecretSource::Keychain { service, account } => keychain::read(service, account)?,
        SecretSource::Command(source) => bail!(
            "`command` source {} is run by `openmoat proxy` only",
            source.program()
        ),
        SecretSource::Mint(source) => bail!(
            "`mint` source {} is minted by `openmoat proxy` only",
            source.provider()
        ),
    };
    let end = value.trim_end_matches(['\r', '\n']).len();
    value.truncate(end);
    Ok(value)
}

#[cfg(test)]
mod tests;
