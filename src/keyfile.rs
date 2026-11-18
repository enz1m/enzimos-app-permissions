// SPDX-License-Identifier: MIT
//! Retain source keyfiles verbatim instead of guessing inheritance: escaped
//! lists, negation, unknown groups and conditionals stay as written. Lines
//! read as GLib reads them: leading whitespace is dropped, never a continuation,
//! and a repeated key's last value wins. Writes go through `flatpak override`.
use crate::{MAX_OUTPUT, Result, refused};
use serde_json::{Map, Value};

pub fn parse(raw: &str) -> Result<Value> {
    if raw.len() > MAX_OUTPUT || raw.contains('\0') {
        return refused("invalid policy keyfile");
    }
    let mut groups = Map::new();
    let mut current: Option<String> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(name) = trimmed.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            if name.is_empty() || groups.contains_key(name) {
                return refused("malformed policy keyfile");
            }
            if name == "DEFAULT" {
                return refused("unsupported keyfile defaults");
            }
            groups.insert(name.into(), Value::Object(Map::new()));
            current = Some(name.into());
            continue;
        }
        let (Some(group), Some((key, value))) = (&current, trimmed.split_once('=')) else {
            return refused("malformed policy keyfile");
        };
        let key = key.trim();
        let rows = groups[group.as_str()].as_object_mut().unwrap();
        if key.is_empty() {
            return refused("malformed policy keyfile");
        }
        rows.insert(key.into(), Value::String(value.trim().into()));
    }
    Ok(Value::Object(groups))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn values_unknown_groups_and_escapes_are_kept_verbatim() {
        let raw = "[Context]\nshared=network;ipc;\nfilesystems=xdg-download\\;x;!home\n\n# note\n[Unknown Group]\nKey = a = b\n";
        assert_eq!(
            parse(raw).unwrap(),
            json!({"Context": {"shared": "network;ipc;", "filesystems": "xdg-download\\;x;!home"}, "Unknown Group": {"Key": "a = b"}})
        );
        assert_eq!(parse("").unwrap(), json!({}));
    }

    #[test]
    fn indented_lines_and_repeated_keys_read_as_glib_does() {
        let raw = "  [Context]\n\tshared=network;\n  sockets = x11;\n  # note\nshared=ipc;\n";
        assert_eq!(
            parse(raw).unwrap(),
            json!({"Context": {"shared": "ipc;", "sockets": "x11;"}})
        );
    }

    #[test]
    fn malformed_duplicate_and_default_groups_refused() {
        for raw in [
            "key=value\n",
            "[A]\n[A]\n",
            "[A]\nnovalue\n",
            "[A]\n  novalue\n",
            "[DEFAULT]\nk=1\n",
            "[A]\nk=\0\n",
        ] {
            assert!(parse(raw).is_err(), "{raw:?}");
        }
    }
}
