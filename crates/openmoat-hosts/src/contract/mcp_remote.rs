//! How a host's user-level MCP file writes a remote server (one it reaches
//! over HTTP rather than starts), so `openmoat mcp wrap` can put OpenMoat's
//! gateway, `openmoat mcp remote`, in its place as a stdio server and put the
//! entry back on `openmoat mcp unwrap` (ADR-137). What is here is pure: the
//! CLI reads and rewrites the files.

use serde_json::Value;

/// The HTTP transport a remote entry asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpTransport {
    /// MCP's Streamable HTTP (2025-03-26 and later).
    StreamableHttp,
    /// The older HTTP+SSE transport (2024-11-05), deprecated since 2025-03-26.
    Sse,
    /// Whichever the server speaks: the host tries Streamable HTTP first.
    Either,
}

/// How a host's user-level MCP file lays out a remote server
/// ([`crate::McpSpec::remote`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct McpRemoteForm {
    /// The keys a remote entry gives its URL under, in the order the host
    /// reads them, each with the transport it means when [`Self::kind_key`]
    /// says nothing (an `httpUrl` beside a `url`).
    pub url_keys: &'static [(&'static str, McpTransport)],
    /// The key that names an entry's transport (`type`, or `transport`).
    pub kind_key: &'static str,
    /// The values of [`Self::kind_key`] that mark a remote entry, and the
    /// transport each means. An entry with another value (`stdio`, a
    /// websocket) is not one.
    pub kinds: &'static [(&'static str, McpTransport)],
    /// Whether a remote entry must name its kind: an entry with a URL and no
    /// kind is then not read as remote (a host that rejects one).
    pub kind_required: bool,
    /// Keys only a remote entry reads (its headers, its own sign-in
    /// settings): taken out when the entry starts the gateway instead, and
    /// put back from the saved entry on unwrap.
    pub remote_keys: &'static [&'static str],
    /// What [`Self::kind_key`] says in an entry that starts a stdio server:
    /// `None` leaves the key out.
    pub stdio_kind: Option<&'static str>,
    /// Where the host documents this, for people and the docs.
    pub source: &'static str,
}

/// One remote entry as its host reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    /// The URL the host would reach.
    pub url: String,
    /// The transport it would use.
    pub transport: McpTransport,
}

impl McpRemoteForm {
    /// `entry` read as a remote server, or `None` when it is not one in this
    /// form (a stdio server, a websocket, a URL that is not a string).
    #[must_use]
    pub fn read(&self, entry: &Value) -> Option<RemoteEntry> {
        let kind = match entry.get(self.kind_key) {
            None | Some(Value::Null) => None,
            Some(Value::String(kind)) => Some(
                self.kinds
                    .iter()
                    .find(|(name, _)| name == kind)
                    .map(|(_, transport)| *transport)?,
            ),
            Some(_) => return None,
        };
        if kind.is_none() && self.kind_required {
            return None;
        }
        let (url, by_key) = self.url_keys.iter().find_map(|(key, transport)| {
            let url = entry.get(*key)?.as_str()?;
            Some((url.to_owned(), *transport))
        })?;
        Some(RemoteEntry {
            url,
            transport: kind.unwrap_or(by_key),
        })
    }

    /// `entry` with every key only a remote entry reads taken out, the kind
    /// key included, and the kind a stdio entry carries put in: the frame the
    /// gateway's command and arguments go into.
    #[must_use]
    pub fn stdio_frame(&self, entry: &Value) -> Value {
        let mut out = entry.clone();
        if let Some(map) = out.as_object_mut() {
            for (key, _) in self.url_keys {
                map.remove(*key);
            }
            for key in self.remote_keys {
                map.remove(*key);
            }
            map.remove(self.kind_key);
            if let Some(kind) = self.stdio_kind {
                map.insert(self.kind_key.to_owned(), Value::String(kind.to_owned()));
            }
        }
        out
    }

    /// The smallest remote entry for `url` in this form, for unwrapping an
    /// entry whose original OpenMoat no longer has: the first URL key, and a
    /// kind when the host needs one.
    #[must_use]
    pub fn minimal(&self, url: &str) -> Value {
        let mut out = serde_json::Map::new();
        if let Some((key, _)) = self.url_keys.first() {
            out.insert((*key).to_owned(), Value::String(url.to_owned()));
        }
        if self.kind_required
            && let Some((kind, _)) = self.kinds.first()
        {
            out.insert(self.kind_key.to_owned(), Value::String((*kind).to_owned()));
        }
        Value::Object(out)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{McpRemoteForm, McpTransport};

    const TYPED: McpRemoteForm = McpRemoteForm {
        url_keys: &[("url", McpTransport::Either)],
        kind_key: "type",
        kinds: &[
            ("http", McpTransport::StreamableHttp),
            ("sse", McpTransport::Sse),
        ],
        kind_required: true,
        remote_keys: &["headers"],
        stdio_kind: Some("stdio"),
        source: "test",
    };

    const BY_KEY: McpRemoteForm = McpRemoteForm {
        url_keys: &[
            ("httpUrl", McpTransport::StreamableHttp),
            ("url", McpTransport::Sse),
        ],
        kind_key: "type",
        kinds: &[],
        kind_required: false,
        remote_keys: &["headers"],
        stdio_kind: None,
        source: "test",
    };

    #[test]
    fn a_remote_entry_is_read_by_its_kind_or_its_key() {
        let http = TYPED
            .read(&json!({"type": "http", "url": "https://x/mcp"}))
            .unwrap();
        assert_eq!(http.transport, McpTransport::StreamableHttp);
        assert!(TYPED.read(&json!({"url": "https://x/mcp"})).is_none());
        assert!(
            TYPED
                .read(&json!({"type": "ws", "url": "wss://x"}))
                .is_none()
        );
        assert!(
            TYPED
                .read(&json!({"type": "stdio", "command": "x"}))
                .is_none()
        );
        let sse = BY_KEY.read(&json!({"url": "https://x/sse"})).unwrap();
        assert_eq!(sse.transport, McpTransport::Sse);
        let both = BY_KEY
            .read(&json!({"httpUrl": "https://x/mcp", "url": "https://x/sse"}))
            .unwrap();
        assert_eq!(both.url, "https://x/mcp");
        assert!(
            BY_KEY
                .read(&json!({"type": "http", "url": "https://x"}))
                .is_none()
        );
    }

    #[test]
    fn the_stdio_frame_drops_what_only_a_remote_entry_reads() {
        let entry =
            json!({"type": "http", "url": "https://x", "headers": {"A": "1"}, "tools": ["*"]});
        assert_eq!(
            TYPED.stdio_frame(&entry),
            json!({"type": "stdio", "tools": ["*"]})
        );
        assert_eq!(
            BY_KEY.stdio_frame(&json!({"httpUrl": "https://x", "timeout": 5})),
            json!({"timeout": 5})
        );
        assert_eq!(
            TYPED.minimal("https://x"),
            json!({"url": "https://x", "type": "http"})
        );
        assert_eq!(BY_KEY.minimal("https://x"), json!({"httpUrl": "https://x"}));
    }
}
