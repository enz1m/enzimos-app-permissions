// SPDX-License-Identifier: MIT
//! Native Flatpak policy inspection, guarded user override writes, remembered
//! portal grants and reviewed libflatpak transactions for Store and Settings.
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
    pub const APP_NOT_FOUND: &str = "app-not-found";
    pub const REMOTE_NOT_FOUND: &str = "remote-not-found";
    pub const REPOSITORY_UNREACHABLE: &str = "repository-unreachable";
    pub const UNTRUSTED_SOURCE: &str = "untrusted-source";
    pub const NEEDS_NEWER_FLATPAK: &str = "needs-newer-flatpak";
    pub const INVALID_DATA: &str = "invalid-data";
    pub const OUT_OF_SPACE: &str = "out-of-space";
    pub const NOT_AUTHORIZED: &str = "not-authorized";
    pub const TIMED_OUT: &str = "timed-out";
    pub const APP_NOT_RESOLVED: &str = "app-not-resolved";
    pub const INSTALLED_SOURCE_CHANGED: &str = "installed-source-changed";
    pub const NOT_INSTALLED: &str = "not-installed";
    pub const REVIEW_STALE: &str = "review-stale";
    pub const REVIEW_INCOMPLETE: &str = "review-incomplete";
    pub const ALL: [&str; 15] = [
        RUNTIME_UNAVAILABLE,
        APP_NOT_FOUND,
        REMOTE_NOT_FOUND,
        REPOSITORY_UNREACHABLE,
        UNTRUSTED_SOURCE,
        NEEDS_NEWER_FLATPAK,
        INVALID_DATA,
        OUT_OF_SPACE,
        NOT_AUTHORIZED,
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

/// Reverse-DNS Flatpak application ID with at least three components.
pub fn app_identity(value: &str) -> Result<&str> {
    let parts = value.split('.').collect::<Vec<_>>();
    let part = |p: &str| {
        let b = p.as_bytes();
        !b.is_empty()
            && (b[0].is_ascii_alphabetic() || b[0] == b'_')
            && b[1..]
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
    };
    if value.len() > 255 || parts.len() < 3 || !parts.iter().all(|p| part(p)) {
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
