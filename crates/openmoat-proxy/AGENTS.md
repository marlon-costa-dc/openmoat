# openmoat-proxy

The default-deny egress proxy behind `openmoat proxy` and `openmoat run` (ADR-020): HTTP `CONNECT` tunnels and absolute-form plain-HTTP requests on a loopback port, hosts decided by `openmoat-core` the way `guard` decides a fetch URL, and the secret broker (`broker/`). Root rules: [AGENTS.md](../../AGENTS.md).

## Rules
- Network through `std::net` only; no async runtime, no storage. Dependencies stay `openmoat-core`, `httparse`, `thiserror`, `zeroize`, and for TLS termination `rustls` (`ring` provider only), `rcgen` and `rustls-native-certs` (ADR-043).
- Only an `allow` passes. Cloud metadata and link-local addresses are refused whatever the policy says, by name and on every resolved address; private and CGNAT addresses only when an allow rule names the address.
- A tunnel's TLS `ClientHello` must name the CONNECT host (SNI). The one exception is `plain_tunnel_ok`: the weekly job's fake model API, named by address and port, in its `confined-fake-model` build only, and empty everywhere else (ADR-136). Nothing is decrypted, except a tunnel to the host of a secret that says `tls: terminate`, in `openmoat run`, and in `openmoat proxy` for a session whose `Trust` is `All` (a session that received the trust files, with `sandbox.proxy_tls_sessions`, ADR-141 §4) (ADR-043, `tls.rs`, `exchange.rs`): one request read, checked against the leak check and the secret's `allow` rules, the value added, the upstream verified with the CONNECT host as the name, the answer searched for every value before the client gets it; and a tunnel to a `requests:` host, for a session whose `Trust` allows it (ADR-062, `requests.rs`, `server/terminate.rs`), its request checked against the host's rules first. A connection to such a host that cannot be terminated is refused unless the policy says `requests_untrusted: relay`; never terminate for a session whose trust is not known.
- A connection that cannot be recorded is refused; recording goes through the `Recorder` trait the CLI implements (`Recorder::unrecorded`), never by printing.
- A brokered secret's placeholder or value sent to any host other than its own is refused. Secret buffers are zeroised.
- An open tunnel is checked again against its session's taint at every recheck; a cached taint is reused only while `TaintLookup::version` is unchanged.
- Live audit delivery's `POST` (`post.rs`, ADR-081) is the one outbound request that is not the agent's: https verified against the system's roots or the person's CA, plain http only to loopback, link-local, metadata and non-unicast addresses refused on every resolved address, no redirect, only the answer's head read.
- Typed `thiserror` errors; every public item has a doc comment.

## Test
- `cargo test -p openmoat-proxy`: unit tests and `tests/proxy/` (`broker`, `http`, `limits`, `post`, `private`, `requests`, `sessions`, `terminate`, `tls_sessions`, `tunnel`). `src/exchange/tests` runs terminated tunnels over socket pairs, which need no port. `src/fuzzing.rs` runs the same exchange over byte buffers for the `tunnel_exchange` fuzz target (hidden from the docs, not an API); its tests run the target's checks on its seeds. The tests bind loopback sockets; a sandbox that forbids binding fails them for that reason only.
- Every widening (a new allowed address class, a relaxed SNI check) carries an attack test for the skipped case as a host, an address and a redirect.

## Do not
- Add a dependency on an async runtime, or a TLS library or provider other than those of ADR-043.
- Send a terminated request upstream before it is checked and recorded, or relay an answer byte that could start a brokered value.
- Pass a request whose decision or record failed.
