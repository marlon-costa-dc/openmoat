//! Warnings about brokered secrets (docs/POLICY.md §2.1): a host the proxy
//! refuses, and a source the agent can read or, for a `command` source
//! (ADR-087), change.

use crate::kind::Kind;
use crate::paths;
use crate::policy::Policy;
use crate::secret::{SECRET_RULE_PREFIX, Source as SecretSource};

use super::{HOME, PROJECT, Warning, listed};

/// A secret whose host the proxy refuses is never injected, and one whose
/// source the agent may read is not kept from the agent; then
/// [`tls_sessions`].
pub(super) fn warn(policy: &Policy, out: &mut Vec<Warning>) {
    each_secret(policy, out);
    tls_sessions(policy, out);
}

fn each_secret(policy: &Policy, out: &mut Vec<Warning>) {
    for secret in &policy.secrets {
        let mut warn = |message: String| {
            out.push(Warning {
                rule: format!("{SECRET_RULE_PREFIX}{}", secret.id),
                message,
            });
        };
        if !listed(&policy.allow, &[Kind::Net, Kind::Fetch], &secret.host) {
            warn(format!(
                "no net or fetch allow rule names {}, so `openmoat proxy` refuses it and the \
                 secret is never injected",
                secret.host
            ));
        }
        if let Some(message) = exposed_source(policy, secret) {
            warn(message);
        }
        if let Some(helper) = &secret.helper
            && !matches!(secret.source, SecretSource::Mint(_))
        {
            warn(format!(
                "`helper: {}` names a value that is not minted; a helper's value reaches every \
                 command of the session, so the proxy never hands this one out (ADR-141): use \
                 `source: {{ mint: … }}`, or drop `helper:`",
                helper.tool()
            ));
        }
        if secret.plain_http && secret.is_loopback() {
            warn(format!(
                "`plain_http: true` names {}, a loopback host; `openmoat proxy` never connects to \
                 a loopback address, so the secret is never injected",
                secret.host
            ));
        } else if secret.plain_http {
            warn(format!(
                "`plain_http: true` sends the value to {} in clear text, readable by anyone \
                 on the network path",
                secret.host
            ));
        }
        if secret.terminates() && secret.is_loopback() {
            warn(format!(
                "`tls: terminate` names {}, a loopback host; `openmoat proxy` never connects to \
                 a loopback address, so the secret is never injected",
                secret.host
            ));
        }
    }
}

/// `sandbox.proxy_tls_sessions` (ADR-141 §4): what it changes, or that it
/// changes nothing without a `tls: terminate` secret. Whether a proxy CA
/// exists is a file the core cannot see: `openmoat policy lint` says that.
fn tls_sessions(policy: &Policy, out: &mut Vec<Warning>) {
    if !policy.proxy_tls_sessions() {
        return;
    }
    let mut hosts: Vec<&str> = policy
        .secrets
        .iter()
        .filter(|s| s.terminates())
        .map(|s| s.host.as_str())
        .collect();
    hosts.sort_unstable();
    hosts.dedup();
    let message = if hosts.is_empty() {
        "no secret says `tls: terminate`, so `openmoat proxy` has no host to decrypt HTTPS for \
         and the setting changes nothing"
            .to_owned()
    } else {
        format!(
            "`openmoat proxy` decrypts HTTPS to {} for the agent sessions their session-start \
             hook gives the proxy CA: their TLS clients trust that CA for those hosts",
            hosts.join(", ")
        )
    };
    out.push(Warning {
        rule: "sandbox.proxy_tls_sessions".to_owned(),
        message,
    });
}

/// Why the agent can read `secret`'s value itself, when no deny rule covers
/// its source: a `file` no `fs.read` deny names, an `env` variable no
/// `env.read` deny names; for a `command`, why the agent may change the
/// program. `None` for a covered source and for the keychain.
#[must_use]
pub fn exposed_source(policy: &Policy, secret: &crate::Secret) -> Option<String> {
    match &secret.source {
        SecretSource::File(path) => paths::expand_pattern(path, HOME, Some(PROJECT))
            .filter(|p| !listed(&policy.deny, &[Kind::FsRead], p))
            .map(|_| format!("no deny fs.read rule covers `{path}`, so the agent can read it")),
        SecretSource::Env(name) => (!listed(&policy.deny, &[Kind::EnvRead], name))
            .then(|| format!("no deny env.read rule covers `{name}`, so the agent can read it")),
        SecretSource::Keychain { .. } => None,
        SecretSource::Mint(mint) => mint
            .files()
            .into_iter()
            .find(|file| {
                paths::expand_pattern(file, HOME, Some(PROJECT))
                    .is_some_and(|p| !listed(&policy.deny, &[Kind::FsRead], &p))
            })
            .map(|file| {
                format!(
                    "no deny fs.read rule covers `{file}`, the credential the {} mint starts \
                     from, so the agent can read it",
                    mint.provider()
                )
            }),
        SecretSource::Command(command) => (!write_denied(policy, command.program())).then(|| {
            format!(
                "no deny fs.write rule covers `{}`, so `openmoat proxy` runs it only when the \
                 system keeps every user but an administrator from changing it (ADR-087)",
                command.program()
            )
        }),
    }
}

/// Whether a deny `fs.write` rule of `policy` covers `path` (absolute or under
/// `~/`): the agent cannot change the file there through a decision OpenMoat
/// makes. A command source's program must be such a file, or one only an
/// administrator can change (ADR-087).
#[must_use]
pub fn write_denied(policy: &Policy, path: &str) -> bool {
    paths::expand_pattern(path, HOME, Some(PROJECT))
        .is_some_and(|p| listed(&policy.deny, &[Kind::FsWrite], &p))
}

#[cfg(test)]
mod tests {
    use crate::policy::Policy;

    fn warn(yaml: &str) -> Vec<String> {
        super::super::warnings(&Policy::parse(yaml).unwrap())
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn decrypting_https_for_sessions_is_reported_with_its_hosts() {
        let w = warn("version: 1\nsandbox: { proxy_tls_sessions: true }\n");
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("changes nothing"), "{w:?}");
        let secret = "allow:\n  - id: n\n    net: ['api.example.com']\n\
                      deny:\n  - id: e\n    env.read: ['EX_TOKEN']\n\
                      secrets:\n  - id: ex\n    host: api.example.com\n    header: Authorization\n    \
                      source: { env: EX_TOKEN }\n    tls: terminate\n";
        let w = warn(&format!(
            "version: 1\nsandbox: {{ proxy_tls_sessions: true }}\n{secret}"
        ));
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("sandbox.proxy_tls_sessions") && w[0].contains("api.example.com"),
            "{w:?}"
        );
        let off = format!("version: 1\nsandbox: {{ proxy_tls_sessions: false }}\n{secret}");
        assert_eq!(warn(&off), Vec::<String>::new());
    }
}
