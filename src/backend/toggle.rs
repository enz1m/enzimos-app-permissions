use super::*;
use glib::{KeyFile, KeyFileFlags};
use std::fs;

fn invalid<T>(_: T) -> PolicyError {
    PolicyError("cannot edit user override".into())
}

/// Flatpak's CLI can deny or grant, but cannot remove a single denial.
/// Keep displaced user entries in ignored groups in the same atomic write.
///
/// # Errors
/// Refuses a stale review, an unsupported change or an unreadable policy.
pub fn toggle(execute: Execute, subject: &Subject, token: &Value, change: &Value) -> Result<Value> {
    let _lock = policy_lock(Instant::now() + DEADLINE)?;
    let snapshot = inspect(execute, subject)?;
    if snapshot["review_token"] != *token {
        return refused("policy changed; review again");
    }
    let dir = std::env::var_os("FLATPAK_USER_DIR")
        .map_or_else(
            || glib::user_data_dir().join("flatpak"),
            std::path::PathBuf::from,
        )
        .join("overrides");
    let path = dir.join(&subject.app_id);
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(invalid(e)),
    };
    let user = &snapshot["sources"][3];
    if user["policy"] != keyfile::parse(&raw)? {
        return refused("override changed");
    }
    let file = KeyFile::new();
    file.load_from_data(
        &raw,
        KeyFileFlags::KEEP_COMMENTS | KeyFileFlags::KEEP_TRANSLATIONS,
    )
    .map_err(invalid)?;
    edit(&file, change)?;
    fs::create_dir_all(dir).map_err(invalid)?;
    for group in file.groups().iter().filter(|g| g.starts_with("X-enzim ")) {
        if file.keys(group).is_ok_and(|keys| keys.is_empty()) {
            file.remove_group(group).map_err(invalid)?;
        }
    }
    file.save_to_file(path).map_err(invalid)?;
    readback(execute, subject)
}

fn edit(file: &KeyFile, change: &Value) -> Result<()> {
    let enabled = change["allow"].as_bool().ok_or_else(|| invalid(()))?;
    let mut deny = change.clone();
    deny["allow"] = json!(false);
    change_option(&deny)?;
    let category = change["category"].as_str().ok_or_else(|| invalid(()))?;
    let value = change["value"].as_str().ok_or_else(|| invalid(()))?;
    if value.contains([';', '\\']) || (category == "filesystems" && value.contains(':')) {
        return refused("unsupported list entry");
    }
    let group = match category {
        "session_bus" => "Session Bus Policy",
        "system_bus" => "System Bus Policy",
        "environment" => "Environment",
        _ => return edit_list(file, category, value, enabled),
    };
    let key = value.split('=').next().unwrap_or_default();
    let saved = format!("X-enzim {group}");
    let previous = file.value(group, key).ok();
    let denial = if group == "Environment" {
        edit_list(file, "unset-environment", key, enabled)?;
        ""
    } else {
        "none"
    };
    if enabled {
        if previous.as_deref() != Some(denial) {
            return refused("no user denial");
        }
        file.remove_key(group, key).map_err(invalid)?;
        if let Ok(old) = file.value(&saved, key) {
            file.set_value(group, key, &old);
            file.remove_key(&saved, key).map_err(invalid)?;
        }
    } else {
        let _ = file.remove_key(&saved, key);
        if let Some(old) = previous {
            file.set_value(&saved, key, &old);
        }
        file.set_value(group, key, denial);
    }
    Ok(())
}

fn edit_list(file: &KeyFile, category: &str, name: &str, enabled: bool) -> Result<()> {
    let denial = if category == "unset-environment" {
        name.to_owned()
    } else {
        format!("!{name}")
    };
    let (active, saved) = ("Context", "X-enzim Context");
    let take = |group| {
        let list = file.value(group, category).unwrap_or_default();
        let mut keep = Vec::new();
        let mut found = None;
        let mut escaped = false;
        let entries = list.split(|c| {
            let separator = c == ';' && !escaped;
            escaped = c == '\\' && !escaped;
            separator
        });
        for item in entries.filter(|v| !v.is_empty()) {
            if item == denial
                || item == name
                || (category == "filesystems"
                    && matches!(item.split_once(':'), Some((path,"ro"|"rw"|"create")) if path==name))
            {
                found = Some(item.to_owned());
            } else {
                keep.push(item.to_owned());
            }
        }
        (keep, found)
    };
    let (mut current, old) = take(active);
    let (mut displaced, prior) = take(saved);
    if enabled && old.as_ref() != Some(&denial) {
        return refused("no user denial");
    }
    if !enabled && old.as_ref() == Some(&denial) {
        return refused("already denied");
    }
    if enabled {
        current.extend(prior);
    } else {
        current.push(denial);
        displaced.extend(old);
    }
    for (group, value) in [(active, current), (saved, displaced)] {
        if value.is_empty() {
            let _ = file.remove_key(group, category);
        } else {
            file.set_value(group, category, &format!("{};", value.join(";")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restoring_a_folder_inherits_or_restores_only_the_previous_mode() -> Result<()> {
        for entry in ["", "xdg-documents:ro;"] {
            let file = KeyFile::new();
            let original = format!("xdg-pictures;{entry}");
            file.set_value("Context", "filesystems", &original);
            let mut change =
                json!({"category":"filesystems","value":"xdg-documents","allow":false});
            edit(&file, &change)?;
            assert_eq!(
                file.value("Context", "filesystems")
                    .map_err(invalid)?
                    .as_str(),
                "xdg-pictures;!xdg-documents;"
            );
            let reloaded = KeyFile::new();
            reloaded
                .load_from_data(&file.to_data(), KeyFileFlags::NONE)
                .map_err(invalid)?;
            change["allow"] = json!(true);
            edit(&reloaded, &change)?;
            assert_eq!(
                reloaded
                    .value("Context", "filesystems")
                    .map_err(invalid)?
                    .as_str(),
                original
            );
        }
        Ok(())
    }
}
