//! Writing a wrap's or an unwrap's definitions into their file: JSON (and
//! JSON5 written as JSON) entry by entry, TOML key by key so the rest of the
//! file keeps its comments and layout.

use anyhow::{Context as _, Result};
use serde_json::Value;
use toml_edit::{Array, DocumentMut};

use super::Done;

pub(super) fn edit_json(text: &str, dones: &[&Done]) -> Result<String> {
    edit_value(serde_json::from_str(text).context("parsing JSON")?, dones)
}

pub(super) fn edit_value(mut root: Value, dones: &[&Done]) -> Result<String> {
    for done in dones {
        let slot = root
            .pointer_mut(&done.server.pointer)
            .with_context(|| format!("no server at {}", done.server.pointer))?;
        *slot = done.entry.clone();
    }
    Ok(serde_json::to_string_pretty(&root)? + "\n")
}

pub(super) fn edit_toml(text: &str, dones: &[&Done]) -> Result<String> {
    let mut doc: DocumentMut = text.parse().context("parsing TOML")?;
    for done in dones {
        let table = doc
            .get_mut("mcp_servers")
            .and_then(|t| t.get_mut(&done.server.name))
            .and_then(toml_edit::Item::as_table_like_mut)
            .with_context(|| format!("no [mcp_servers.{}]", done.server.name))?;
        // Only what the edit changes is written, so the rest keeps its
        // comments and layout: a remote entry's `url` and headers go when it
        // starts the gateway, and come back when it is put back.
        let (old, new) = (&done.server.entry, &done.entry);
        for (key, _) in old.as_object().into_iter().flatten() {
            if new.get(key).is_none() {
                table.remove(key);
            }
        }
        for (key, wanted) in new.as_object().into_iter().flatten() {
            if old.get(key) != Some(wanted) || table.get(key).is_none() {
                let item = toml_value(wanted)
                    .with_context(|| format!("`{key}` cannot be written as TOML"))?;
                table.insert(key, toml_edit::Item::Value(item));
            }
        }
    }
    Ok(doc.to_string())
}

/// `json` as a TOML value; `None` for a `null`, which TOML has no form of.
fn toml_value(json: &Value) -> Option<toml_edit::Value> {
    Some(match json {
        Value::Null => return None,
        Value::Bool(b) => (*b).into(),
        Value::Number(n) => match n.as_i64() {
            Some(i) => i.into(),
            None => n.as_f64()?.into(),
        },
        Value::String(s) => s.as_str().into(),
        Value::Array(items) => {
            let mut array = Array::new();
            for item in items {
                array.push(toml_value(item)?);
            }
            array.into()
        }
        Value::Object(map) => {
            let mut table = toml_edit::InlineTable::new();
            for (key, item) in map {
                table.insert(key, toml_value(item)?);
            }
            table.into()
        }
    })
}
