// SPDX-License-Identifier: MIT
//! What one version of an app may do that another could not, for the desktop.
use crate::{PolicyError, Result, keyfile, refused, transactions::permission_additions};
use serde_json::{Value, json};

const MOST: usize = 256;

/// Whether access the app has reaches what a lifted denial kept from it.
fn reached(current: &Value, key: &str, item: &str) -> bool {
    let granted = current["Context"][key].as_str().unwrap_or("");
    granted
        .split(';')
        .filter(|grant| !grant.is_empty() && !grant.starts_with('!'))
        .any(|grant| match key {
            "filesystems" => true,
            "devices" => grant == item || grant == "all",
            _ => grant == item,
        })
}

/// `(category, value)` pairs that `current` gives and `previous` did not.
/// Variables and folders kept inside the app's own data reach nothing outside.
fn added(previous: &Value, current: &Value) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for change in permission_additions(previous, current) {
        let (Some(group), Some(key)) = (change["group"].as_str(), change["key"].as_str()) else {
            continue;
        };
        match group {
            "Context" if key != "persistent" => {
                let requested = change["requested"].as_str().unwrap_or("");
                for item in requested.split(';').filter(|item| !item.is_empty()) {
                    let lifted = item.strip_prefix("Removed restriction !");
                    if lifted.is_none_or(|item| reached(current, key, item)) {
                        found.push((key.to_owned(), lifted.unwrap_or(item).to_owned()));
                    }
                }
            }
            "Session Bus Policy" => found.push(("session_bus".to_owned(), key.to_owned())),
            "System Bus Policy" => found.push(("system_bus".to_owned(), key.to_owned())),
            _ => {}
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Answers `access.compare`: one list of new access for each pair of metadata.
pub fn compare(apps: &Value) -> Result<Value> {
    let Some(apps) = apps.as_array().filter(|apps| apps.len() <= MOST) else {
        return refused("invalid comparison");
    };
    let read = |text: &Value| {
        let text = text
            .as_str()
            .ok_or_else(|| PolicyError("invalid comparison".into()))?;
        keyfile::parse(text)
    };
    let found = apps
        .iter()
        .map(|app| Ok(added(&read(&app["previous"])?, &read(&app["current"])?)))
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({"schema_version": 1, "added": found}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_access_the_app_did_not_have_is_new() {
        let new = |previous: &str, current: &str| {
            let pair = json!([{"previous": previous, "current": current}]);
            compare(&pair).unwrap()["added"][0].clone()
        };
        assert_eq!(
            new(
                "[Context]\ndevices=all;\nfilesystems=home;\nshared=ipc;\n[Session Bus Policy]\norg.example.*=talk\n",
                "[Context]\ndevices=all;dri;\nfilesystems=home;xdg-music:ro;/srv;\nshared=ipc;network;\npersistent=.cache;\n\
                 [Session Bus Policy]\norg.example.*=talk\norg.example.One=talk\n\
                 [System Bus Policy]\norg.freedesktop.Avahi=talk\n[Environment]\nA=1\n",
            ),
            json!([
                ["filesystems", "/srv"],
                ["shared", "network"],
                ["system_bus", "org.freedesktop.Avahi"]
            ])
        );
        // Home access does not include what Flatpak hides from it.
        let hidden = [
            "home/.local",
            "xdg-data/flatpak/overrides:create",
            "xdg-data:ro",
            "~/.local/share/flatpak",
            "~/.var",
            "~/.var/app/org.example.Other",
            "~/x/../.var",
        ];
        assert_eq!(
            new(
                "[Context]\nfilesystems=home;\n",
                &format!(
                    "[Context]\nfilesystems=home;~/.vars;xdg-data/fonts;{};\n",
                    hidden.join(";")
                ),
            ),
            json!(hidden.map(|item| ["filesystems", item]))
        );
        // A bus rule that goes away gives something only where a pattern grants more.
        let rules = "[Session Bus Policy]\norg.a.One=see\norg.b.One=talk\norg.a.*=talk\n";
        assert_eq!(
            new(rules, "[Session Bus Policy]\norg.a.*=talk\n"),
            json!([["session_bus", "org.a.One"]])
        );
        assert_eq!(
            new(
                "[Context]\nsockets=!x11;\n",
                "[Context]\nsockets=wayland;\n"
            ),
            json!([["sockets", "wayland"]])
        );
    }
}
