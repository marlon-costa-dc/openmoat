# ADR-137: Remote MCP servers by default: `mcp wrap` puts the gateway in their place, `mcp login` signs in with OAuth

Status: accepted, released as a preview with ADR-127 · Date: 2026-11-28 · Amends ADR-127
§2, §3 and §4 and builds its "Not built" items on signing in, the HTTP+SSE transport and
`openmoat mcp wrap` for remote entries · Builds on ADR-026, ADR-076, ADR-114, ADR-117 ·
Numbered 137 in the order of the changes open at the time of writing

## Context

ADR-127 built `openmoat mcp remote`, the gateway that stands in for a remote MCP server as
a stdio server, and `openmoat mcp login`, where a person pins the server's URL and types a
token. It helped only someone who set it up by hand:

- `openmoat mcp wrap` and `openmoat init` changed stdio entries only. A remote entry in an
  agent's configuration (`{"type": "http", "url": …}`, Gemini CLI's `httpUrl`,
  Antigravity's `serverUrl`, …) kept being reached by the agent itself: only the hook
  checked its tool calls, nothing pinned its tools, and the agent held its token.
- Signing in meant getting a token elsewhere and typing it. MCP's authorization (revision
  2026-07-28, [authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization))
  is OAuth 2.1 with PKCE, the `resource` parameter, the issuer check of RFC 9207 and
  metadata discovery in a set order
  ([authorization server discovery](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery)).
- Many agents' remote entries default to the older HTTP+SSE transport (2024-11-05):
  Gemini CLI's and Qwen Code's `url`, an entry with no transport in Cline and OpenClaw. A
  gateway that spoke only Streamable HTTP could not stand in for them.
- The gateway read an event stream whole before handing any of it on, so a server's
  progress came after its answer, and a `subscriptions/listen` stream, which 2026-07-28
  keeps open
  ([Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)),
  never arrived.

## Decision

1. **Each host's spec says how its user file writes a remote entry**
   (`McpSpec::remote`, an `McpRemoteForm`): the keys its URL is under and the transport
   each means, the key naming the transport and its values, whether that key is needed,
   the keys only a remote entry reads (headers, its own sign-in settings), and what the
   transport key says in a stdio entry. The source of each is in the spec. The map:

   | Agent | Remote entry | Stdio entry the gateway goes in | Source |
   |---|---|---|---|
   | Claude Code | `type: http` (`streamable-http`) or `sse`, `url`, `headers`, `headersHelper`, `oauth` | `type: stdio`, `command`, `args` | code.claude.com/docs/en/mcp |
   | Codex | `url` (Streamable HTTP only), `bearer_token_env_var`, `http_headers`, `env_http_headers`, `http_headers_helper`, `auth`, `oauth` | `command`, `args` (TOML) | learn.chatgpt.com/docs/extend/mcp |
   | Cursor | `url` (either transport), `headers`, `auth` | `command`, `args` | cursor.com/docs/context/mcp |
   | Gemini CLI, Qwen Code | `httpUrl` (Streamable HTTP), `url` (SSE), `headers`, `authProviderType`, `oauth` | `command`, `args` | geminicli.com/docs/tools/mcp-server, qwenlm.github.io/qwen-code-docs |
   | GitHub Copilot CLI | `type: http` or `sse`, `url`, `headers` | `type: local`, `command`, `args` | docs.github.com …/add-mcp-servers |
   | Antigravity CLI | `serverUrl` or `url` (Streamable HTTP only), `headers` | `command`, `args` | antigravity.google/docs/mcp |
   | Cline | `type: streamableHttp` or `sse` (none: SSE), `url`, `headers` | `command`, `args` | docs.cline.bot/mcp/configuring-mcp-servers |
   | Crush | `type: http` or `sse`, `url`, `headers` | `type: stdio`, `command`, `args` | github.com/charmbracelet/crush |
   | OpenClaw | `url` with `transport: streamable-http` (none: SSE), `headers`, `auth`, TLS settings, timeouts | `command`, `args` (JSON5, written as JSON) | docs.openclaw.ai/cli/mcp/transports |
   | OpenCode | `type: remote`, `url`, `headers`, `oauth` | `type: local`, one `command` list | opencode.ai/docs/mcp-servers |
   | pi | `url` (`type: http` or `streamable-http`), `headers`, `oauth` | `command`, `args` | earendil-works/pi docs/mcp.md |
   | goose | `type: streamable_http` or `sse`, `uri` | `type: stdio`, `cmd`, `args` (YAML: set by hand) | block/goose `agents/extension.rs` |
   | Hermes Agent | `url`, `headers` (`transport: sse` for the older one) | `command`, `args` (YAML: set by hand) | hermes-agent docs, features/mcp |

   Every one of these files can express a stdio entry in a remote entry's place. Two are
   YAML, which OpenMoat does not rewrite (ADR-076): `openmoat mcp wrap` names the keys to
   set and remove and the `openmoat mcp login` that pins the URL. Continue CLI has no MCP
   file OpenMoat reads. Claude Code's `ws` entries and any other transport the spec does
   not list are left as they are.

2. **`openmoat mcp wrap` and `init` put the gateway in a remote entry's place.** The
   entry becomes `<openmoat> mcp remote --server <name> --host <agent> --url <url>` in the
   form its host's reader names, the keys only a remote entry reads taken out, the rest
   kept. The same consent and diff as for a stdio server (`init`'s question with its `d`
   for diff, `mcp wrap`, `--dry-run`), the same backup of the file before its first
   change, the same record in `hosts.json` (so `openmoat uninstall` undoes it), and the
   same re-pin of exactly the definitions written (ADR-026). The URL is pinned in the
   server's record (ADR-127 §2) as `openmoat mcp login` pins it, and the entry as it was
   is kept in that record, owner-only under `~/.moat/mcp-remote/`, which `kernel-self`
   keeps every agent from reading: the dropped headers may hold a credential. `openmoat
   mcp unwrap` puts the saved entry back exactly; without one (a record forgotten), the
   smallest remote entry for the URL. A URL the gateway never reaches (`http` to a name, a
   `${VAR}` in it) is named and left; so is a server already pinned at another URL, with
   the `openmoat mcp login` that moves it. When the entry had headers, the person is told
   they are not sent on and how to give a token.

3. **A changed URL waits for a person.** The wrapped entry is pinned in the lock like any
   definition, so an edit to it denies its tool calls (`mcp-server-changed`) until
   `openmoat mcp accept`, and the gateway refuses any URL but the pinned one whatever the
   entry says (ADR-127 §2). Accepting the changed definition is the person's consent: the
   URL it names is pinned, and a token or sign-in for the old URL is dropped, since it was
   for another server.

4. **`openmoat mcp login` signs in with OAuth** (`mcp/remote/oauth.rs`) when the server's
   protected resource metadata names an authorization server; `--token` types one instead
   (and is the fallback for a server with no metadata), `--no-token` pins the URL alone.
   - The metadata is read at the server's path, then at its origin's root
     (`/.well-known/oauth-protected-resource`), as MCP orders them; its `resource` must be
     the server or a path above it on the same origin (amends ADR-127 §4, which took the
     path only).
   - The authorization server's metadata is read from MCP's list of well-known places
     (RFC 8414 with path insertion, OpenID Connect Discovery with insertion, then appended),
     and its `issuer` must be exactly the one it was looked for under, compared as strings;
     a mismatch is never used. It must offer PKCE with `S256`; an absent
     `code_challenge_methods_supported` is refused, as is a server that does not offer
     the code flow.
   - The client is the `--client-id` a person gives, or one the server registers (RFC 7591,
     `token_endpoint_auth_method: none`, `application_type: native`), whose registered
     redirect URIs, when the answer lists them, must be exactly the one sent. Client ID
     Metadata Documents, which MCP 2026-07-28 prefers, need an `https` document OpenMoat
     hosts; it hosts none, so they are not used (consequences).
   - PKCE `S256` from 32 random bytes, a 16-byte `state`, the `resource` (the server's URL
     with scheme and host in lowercase) in both the authorization and the token request,
     and the scope the metadata names (with `offline_access` when the authorization server
     offers it, for a refresh token).
   - OpenMoat prints the authorization URL and waits up to five minutes on `127.0.0.1` at a
     port the system picks (`mcp/remote/loopback.rs`): only a `GET` of exactly `/callback`
     with this sign-in's `state` counts, anything else is answered with an error and
     ignored, and the listener closes after the one answer. OpenMoat does not start a
     browser: the person opens the address.
   - The answer's `iss` is checked as MCP's table says (RFC 9207 §2.4) before the code
     goes anywhere: present, it must equal the recorded issuer, with no normalisation;
     absent, it is refused when the server's metadata says it sends one. An error answer
     from the wrong issuer is not shown.
   - The token request carries the same redirect URI and the PKCE verifier. The answer
     must be a bearer token of visible ASCII; an error is named by its `error` code alone.
   - The access token, the refresh token, the token endpoint, the client and the resource
     go in the server's record, as ADR-127 keeps a typed token.

5. **A token is renewed without a person, bound to the same server.** When the server
   answers `401`, the gateway uses the record's refresh token at the record's token
   endpoint, for the record's resource, once, and sends the request again; it never reads
   metadata again, so a server cannot move the renewal elsewhere. The record must still
   pin the URL the gateway started with, and the sign-in's resource must be that URL. The
   new tokens are kept for the next start.

6. **Every request goes through ADR-127 §3's checks.** Metadata, registration, token and
   renewal requests, like the server's own: `https`, or plain `http` to a loopback
   literal, which the egress proxy's connect reaches only when an allow rule names it with
   its port (amends ADR-127 §3 and §4, which read metadata over `https` only; the
   loopback literal is no wider than the server's own URL may be), every resolved address
   checked, private addresses only when an allow rule names them, link-local and the cloud
   metadata services never, no redirect. None carries the server's token.

7. **What 2026-07-28 lets a server answer with is read as it arrives**
   (`mcp/remote/http.rs`, `mcp/remote/sse.rs`): a body by its framing (length, chunks
   decoded as they come, or to the close), an event stream event by event to the relay,
   until the response to the request (a `subscriptions/listen` stream until it closes); a
   stream that ends before the answer is answered with OpenMoat's error. `Mcp-Name` is sent
   in the Base64 form `=?base64?…?=` when the name is not plain visible ASCII or looks
   like that form ("Value Encoding").

8. **The older HTTP+SSE transport, as MCP's backward compatibility says**
   (`mcp/remote/legacy.rs`). A `POST` answered `400`, `404` or `405` without a modern
   JSON-RPC error is followed by a `GET` of the pinned URL, whose first event must be
   `endpoint`; messages are posted there and their answers come on the stream to the
   relay. The endpoint must be on the pinned origin (it gets the token): another origin, a
   network path or another scheme is refused. The token goes on the stream's `GET` and
   every `POST`.

## Not built

- **Client ID Metadata Documents**: OpenMoat would need to host an `https` document
  naming its loopback redirect; an authorization server that offers neither them nor
  registration needs `--client-id`.
- **Step-up authorization**: a `403` with `insufficient_scope` is named; signing in again
  with more scopes is `openmoat mcp login … --scope`.
- **`Mcp-Param-*` headers** from a tool's pinned `x-mcp-header` mappings (ADR-114 §6), the
  token in the system keychain, and keeping connections open: as ADR-127 says.
- **Resuming an event stream** (`Last-Event-ID`): 2026-07-28 removed it; the older
  revisions' `GET` stream for server-started messages on Streamable HTTP is not opened.

## Alternatives considered

- **Keep the headers in the wrapped entry.** Hosts reject or misread a stdio entry with a
  remote entry's keys (Codex refuses `url` beside `command`), and the gateway would not
  send them anyway; the record, which no agent may read, keeps them for unwrap.
- **Start the browser.** A command per platform, for a URL a server's metadata gave; the
  person copies one line instead, and nothing on this machine is started by a server.
- **Renew on every start, or before expiry.** A `401` is the server's own word that the
  token no longer works; renewing then keeps requests to the token endpoint to the ones
  needed.

## Consequences

- An agent whose user file lists a remote server reaches it through the gateway once the
  person answers yes: its tools pinned, its calls decided as a stdio server's, its token
  out of the agent's reach. `openmoat status` says which remote servers the agent still
  reaches itself, with the `openmoat mcp wrap` that changes that.
- A server whose sign-in needs a browser works after one `openmoat mcp login`, and keeps
  working while its refresh token does.
- A wrapped server with headers and no `openmoat mcp login` gets `401`, and the agent gets
  OpenMoat's error naming the command.
- Tests: every host's remote form starts the gateway and comes back exactly
  (`mcp/wrap/remote/tests.rs`); the metadata, issuer, PKCE, token-answer and redaction
  checks run without a network; the whole sign-in, a renewal, a mismatched issuer, a
  mismatched redirect, progress before an answer, a renewal after `401` and the older
  transport run against local servers and skip where binding a loopback port is refused
  (`mcp/remote/oauth/tests.rs`, `mcp/remote/tests/streams.rs`); conformance fixtures deny
  an agent reading the record's refresh token or copying the store out.

## Implementation

`openmoat-hosts`: `contract/mcp_remote.rs`, each host spec's `mcp.remote`. `openmoat`:
`mcp/wrap/remote.rs`, `commands/mcp/remote_wrap.rs`, `mcp/remote/oauth.rs` with
`oauth/metadata.rs` and `oauth/token.rs`, `mcp/remote/loopback.rs`, `mcp/remote/http.rs`,
`mcp/remote/legacy.rs`, `mcp/remote/sse.rs`, `commands/mcp/login.rs`,
`commands/mcp/remote.rs`; `mcp/status.rs` and `mcp/outside.rs` tell the gateway from a
local server.
