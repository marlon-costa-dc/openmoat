//! `openmoat-proxy`: the default-deny egress proxy behind `moat proxy` (ADR-020).
//!
//! It serves HTTP `CONNECT` tunnels and absolute-form plain-HTTP requests on a
//! loopback port:
//!
//! - Hosts are decided by openmoat-core's [`CompiledPolicy`](openmoat_core::CompiledPolicy)
//!   as `moat guard` decides a fetch tool's URL: only an `allow` passes. A host
//!   is reached on 443 and 80 unless a rule names `host:port` ([`port_policy`]).
//! - Cloud metadata and link-local addresses are refused whatever the policy
//!   says, by name and on every address the proxy resolves. Private and CGNAT
//!   addresses are refused unless an allow rule names the address.
//! - A tunnel's TLS `ClientHello` must name the CONNECT host (SNI). Nothing is
//!   decrypted except, with [`Tls`] set, a tunnel to the host of a secret that
//!   says `tls: terminate` (ADR-043): its one request is checked against the
//!   leak check and the secret's `allow` rules, given the value, sent over the
//!   proxy's own verified TLS, and its answer searched for every value. A
//!   host with [`Requests`] rules (`requests:`, ADR-062) is terminated the
//!   same way for a session that trusts the CA ([`Trust`]), and a request its
//!   rules refuse is refused; a session it cannot terminate is refused or
//!   relayed as the policy's `requests_untrusted` says, and after a secret read
//!   only reads without a body pass there.
//! - A request that carries a brokered secret's placeholder or value to a host
//!   other than the secret's own is refused ([`Broker`]).
//! - Every decision is recorded through a [`Recorder`]; a failed record is a
//!   refused connection.
//! - In session mode ([`Sessions`], ADR-027, ADR-044) every request must
//!   carry its session's credential: one the proxy holds ([`Credential`]) or
//!   one a [`Verify`] accepts. The session's audit id goes on each row, a
//!   session that read secret material reaches only that secret's host, and
//!   no session holds more than half the connections.
//! - A connection that starts with a [`LocalService`]'s prefix goes to that
//!   service of the proxy's own process (ADR-028), not upstream.
//! - Apart from the proxy, [`Poster`] makes live audit delivery's one `POST`
//!   (ADR-081) with the same upstream TLS and address checks.
//!
//! Plain `std::net` and one thread per connection, capped by [`Limits`]; the
//! choice is explained in `docs/ARCHITECTURE.md` §12.

#![warn(missing_docs)]
// A library reports to its caller; only the `moat` binary prints.
#![warn(clippy::print_stdout, clippy::print_stderr)]

mod audit;
mod body;
mod broker;
pub mod coalesce;
mod decide;
mod exchange;
#[doc(hidden)]
pub mod fuzzing;
mod local;
mod post;
mod request;
mod requests;
mod server;
mod session;
mod slots;
mod sni;
mod tls;
mod tunnel;
mod upstream;

pub use audit::{Connection, RecordError, Recorder};
pub use broker::{Broker, BrokerError, Carried, HandOut, Leak, Rotation};
pub use decide::{
    DEFAULT_PORTS, Forbidden, address_policy, denied as address_denied, forbidden,
    host as decide_host, host_port as decide_host_port, named as address_named,
    named_on as address_named_on, port_policy, tainted as decide_tainted,
};
pub use local::LocalService;
pub use post::{Answer, Endpoint, MAX_BODY, PostError, Poster, Scheme};
pub use request::{
    MAX_HEADERS, ProxyCredential, Request, RequestError, Target, parse as parse_request,
};
pub use requests::{RequestRuleError, Requests};
pub use server::helper::{HELPER_PREFIX, helper_request};
pub use server::{Limits, Proxy};
pub use session::{
    Admitted, AuthError, Credential, CredentialError, MIN_TOKEN_LEN, Sessions, TaintLookup, Trust,
    Verify, base64, constant_time_eq,
};
pub use sni::{Hello, HelloError, MAX_HELLO, server_name};
pub use tls::{CA_VALID_DAYS, CaFiles, Roots, Tls, TlsError, new_ca};
pub use upstream::{Refusal, Resolve, SystemResolver, connect};
