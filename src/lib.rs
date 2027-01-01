// SPDX-License-Identifier: MIT
//! Native Flatpak policy inspection, guarded user override writes, remembered
//! portal grants and reviewed libflatpak transactions for Store and Settings.
pub mod access;
pub mod backend;
pub mod flatpak;
pub mod keyfile;
pub mod portals;
pub mod transactions;

/// Unavailable policy must never become an empty or all-denied policy. The
/// message stays internal: callers only ever see a generic refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError(pub String);

pub type Result<T> = std::result::Result<T, PolicyError>;

pub fn refused<T>(message: &str) -> Result<T> {
    Err(PolicyError(message.into()))
}

/// Fixed, bounded reason codes a refusal may disclose to the caller. They
/// never carry paths, URLs, remote-supplied text or GLib messages.
pub mod reason {
    pub const RUNTIME_UNAVAILABLE: &str = "runtime-unavailable";
    pub const DOWNLOAD_NOT_FOUND: &str = "download-not-found";
    pub const APP_NOT_FOUND: &str = "app-not-found";
    pub const REMOTE_NOT_FOUND: &str = "remote-not-found";
    pub const REPOSITORY_UNREACHABLE: &str = "repository-unreachable";
    pub const UNTRUSTED_SOURCE: &str = "untrusted-source";
    pub const NEEDS_NEWER_FLATPAK: &str = "needs-newer-flatpak";
    pub const INVALID_DATA: &str = "invalid-data";
    pub const OUT_OF_SPACE: &str = "out-of-space";
    pub const NOT_AUTHORIZED: &str = "not-authorized";
    /// The system refuses callers outside an active local desktop session.
    pub const NOT_ALLOWED_HERE: &str = "not-allowed-here";
    pub const TIMED_OUT: &str = "timed-out";
    pub const APP_NOT_RESOLVED: &str = "app-not-resolved";
    pub const INSTALLED_SOURCE_CHANGED: &str = "installed-source-changed";
    pub const NOT_INSTALLED: &str = "not-installed";
    pub const REVIEW_STALE: &str = "review-stale";
    pub const REVIEW_INCOMPLETE: &str = "review-incomplete";
    pub const ALL: [&str; 17] = [
        RUNTIME_UNAVAILABLE,
        DOWNLOAD_NOT_FOUND,
        APP_NOT_FOUND,
        REMOTE_NOT_FOUND,
        REPOSITORY_UNREACHABLE,
        UNTRUSTED_SOURCE,
        NEEDS_NEWER_FLATPAK,
        INVALID_DATA,
        OUT_OF_SPACE,
        NOT_AUTHORIZED,
        NOT_ALLOWED_HERE,
        TIMED_OUT,
        APP_NOT_RESOLVED,
        INSTALLED_SOURCE_CHANGED,
        NOT_INSTALLED,
        REVIEW_STALE,
        REVIEW_INCOMPLETE,
    ];
}

/// The public reason for a refusal, if its internal message is exactly one
/// of the fixed codes; anything else stays generic.
pub fn public_reason(error: &PolicyError) -> Option<&'static str> {
    reason::ALL.iter().copied().find(|code| *code == error.0)
}

pub const MAX_OUTPUT: usize = 1024 * 1024;

/// Flatpak's application-ID grammar, as enforced by `flatpak_is_valid_name`.
///
/// An ID is at most 255 bytes and has at least three non-empty, dot-separated
/// components. Each component starts with an ASCII letter or underscore and
/// continues with ASCII letters, digits or underscores; the last component may
/// also contain `-`, including as its first character. The first component can
/// never be the last, so an accepted ID never begins with `-` or `.`.
pub fn app_identity(value: &str) -> Result<&str> {
    fn component(part: &str, last: bool) -> bool {
        let allowed = |c: u8| c.is_ascii_alphabetic() || c == b'_' || (last && c == b'-');
        let mut bytes = part.bytes();
        bytes.next().is_some_and(allowed) && bytes.all(|c| allowed(c) || c.is_ascii_digit())
    }
    let parts = value.split('.').collect::<Vec<_>>();
    let valid = value.len() <= 255
        && parts.split_last().is_some_and(|(last, leading)| {
            leading.len() >= 2
                && leading.iter().all(|p| component(p, false))
                && component(last, true)
        });
    if !valid {
        return refused("invalid application identity");
    }
    Ok(value)
}

pub fn digest(value: &serde_json::Value) -> String {
    enzimos_platform::json::fingerprint(value).unwrap_or_default()
}

pub fn hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[cfg(test)]
mod tests {
    use super::app_identity;

    #[test]
    fn app_ids_match_flatpak_rules() {
        for id in [
            "org.mozilla.firefox",
            "io.gitlab.librewolf-community",
            "org.virt_manager.virt-manager",
            "com.qzandronum.Q-Zandronum",
            "org.DolphinEmu.dolphin-emu",
            "com.github._4lex4.ScanTailor-Advanced",
            "net._86box._86Box",
            "de._0x539.gobby",
            "org.example.-leading-dash",
            "a.b.c",
        ] {
            assert_eq!(app_identity(id).ok(), Some(id), "{id}");
        }
        let longest = format!("a{}.b.c", "a".repeat(250));
        assert_eq!(longest.len(), 255);
        assert!(app_identity(&longest).is_ok());

        let overlong = format!("a{}.b.c", "a".repeat(251));
        for id in [
            "",
            "org",
            "org.example",
            "-org.example.App",
            "--reset.example.App",
            "org.exa-mple.App",
            "org-example.Foo.App",
            ".org.example.App",
            "org.example.App.",
            "org..example.App",
            "org.example..",
            "..",
            "org.example.0App",
            "org.9example.App",
            "org.example.App/../x",
            "org.example.App name",
            "org.example.App\n",
            "org.example.App\0",
            "org.example.Äpp",
            "org.example.Ａpp",
            "org.example.App=1",
            "org.example.App\u{200b}",
            overlong.as_str(),
        ] {
            assert!(app_identity(id).is_err(), "{id:?}");
        }
    }
}
