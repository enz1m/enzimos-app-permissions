// SPDX-License-Identifier: MIT
//! Resolved libflatpak transaction consent, verified again before deployment.
use crate::{
    PolicyError, Result, app_identity,
    backend::{self, change_option, override_sources},
    digest,
    flatpak::{self as ffi, Object, Ptr, cstring, object, owned, text, unavailable},
    hex64, keyfile, refused,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    ffi::{c_int, c_void},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

/// Whether access to the home folder already includes this folder. Flatpak hides
/// `~/.var/app` and its own installation from it unless they are asked for by
/// name, so those, what is in them and what holds them never count as included.
fn shown_by_home(item: &str) -> bool {
    const HIDDEN: [&[&str]; 2] = [&[".var", "app"], &[".local", "share", "flatpak"]];
    let item = [":ro", ":rw", ":create"]
        .iter()
        .find_map(|mode| item.strip_suffix(mode))
        .unwrap_or(item);
    let (base, rest) = item.split_once('/').unwrap_or((item, ""));
    let mut path = match base {
        "~" | "home" if !rest.is_empty() => Vec::new(),
        "xdg-data" => vec![".local", "share"],
        "xdg-state" => vec![".local", "state"],
        "xdg-config" => vec![".config"],
        "xdg-cache" => vec![".cache"],
        "xdg-desktop" | "xdg-documents" | "xdg-download" | "xdg-music" | "xdg-pictures"
        | "xdg-public-share" | "xdg-templates" | "xdg-videos" => vec![base],
        _ => return false,
    };
    if item.contains('/') {
        path.extend(rest.split('/'));
    }
    !path.iter().any(|part| matches!(*part, "" | "." | ".."))
        && !HIDDEN
            .iter()
            .any(|hidden| path.iter().zip(*hidden).all(|(part, name)| part == name))
}

/// Conservative declared-access delta, never an invented effective context.
/// Flatpak computes effective policy; only clearly equal or reduced known
/// declarations avoid a prompt, and anything unknown or conditional is listed.
pub fn permission_additions(previous: &Value, current: &Value) -> Vec<Value> {
    const LISTS: [&str; 6] = [
        "shared",
        "sockets",
        "devices",
        "features",
        "filesystems",
        "persistent",
    ];
    let level = |v: Option<&str>| match v {
        Some("none") => Some(0),
        Some("see") => Some(1),
        Some("talk") => Some(2),
        Some("own") => Some(3),
        _ => None,
    };
    let keys = |v: &Value| {
        v.as_object()
            .map(|o| o.keys().cloned().collect::<BTreeSet<_>>())
            .unwrap_or_default()
    };
    let mut additions = Vec::new();
    // Broad access an app already had includes these.
    let had = |key: &str, item: &str| {
        let before = previous["Context"][key].as_str().unwrap_or("");
        let has = |wanted: &str| before.split(';').any(|value| value == wanted);
        if has(&format!("!{item}")) {
            return false;
        }
        match key {
            "devices" => has("all") && matches!(item, "dri" | "kvm" | "input" | "usb"),
            "filesystems" => {
                !before.contains('!') && (has("home") || has("host")) && shown_by_home(item)
            }
            _ => false,
        }
    };
    // What the bus proxy grants for a name: its own rule or a pattern above it.
    let bus_level = |rules: &Value, name: &str, own_only: bool| {
        let own = rules.get(name).and_then(Value::as_str);
        if own.is_some() && (own_only || level(own).is_none()) {
            return level(own);
        }
        name.match_indices('.')
            .filter_map(|(at, _)| rules.get(format!("{}.*", name.get(..at)?)))
            .map(|rule| level(rule.as_str()))
            .fold(Some(level(own).unwrap_or(0)), |known, rule| {
                Some(known?.max(rule?))
            })
    };
    for group in keys(previous).union(&keys(current)) {
        if group == "Application" || group == "Runtime" {
            continue;
        }
        let (values, old) = (&current[group.as_str()], &previous[group.as_str()]);
        for key in keys(old).union(&keys(values)) {
            let value = values.get(key.as_str()).and_then(Value::as_str);
            let before = old.get(key.as_str()).and_then(Value::as_str);
            if before == value {
                continue;
            }
            // A rule that is new, changed or gone matters only if the app reaches more.
            if (group == "Session Bus Policy" || group == "System Bus Policy")
                && matches!(
                    (bus_level(values, key, false), bus_level(old, key, true)),
                    (Some(now), Some(known)) if now <= known
                )
            {
                continue;
            }
            if group == "Context" && LISTS.contains(&key.as_str()) {
                let value = value.unwrap_or("");
                // Escaped declarations stay opaque rather than split into a false identity.
                if !value.contains('\\') && !before.is_some_and(|b| b.contains('\\')) {
                    let seen = before.unwrap_or("").split(';').collect::<BTreeSet<_>>();
                    let wanted = value.split(';').collect::<Vec<_>>();
                    let mut new = wanted
                        .iter()
                        .filter(|i| !i.is_empty() && !i.starts_with('!') && !seen.contains(*i))
                        .map(std::string::ToString::to_string)
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect::<Vec<_>>();
                    if key == "filesystems" {
                        let mode = |i: &str| {
                            if i.ends_with(":ro") {
                                1
                            } else if i.ends_with(":create") {
                                3
                            } else {
                                2
                            }
                        };
                        let path = |i: &str| {
                            if [":ro", ":rw", ":create"].iter().any(|m| i.ends_with(m)) {
                                i.rsplit_once(':').unwrap().0.to_owned()
                            } else {
                                i.to_owned()
                            }
                        };
                        new.retain(|i| {
                            !seen.iter().any(|o| {
                                !o.starts_with('!') && path(i) == path(o) && mode(i) <= mode(o)
                            })
                        });
                    }
                    new.retain(|item| !had(key, item));
                    let removed = seen
                        .iter()
                        .filter(|i| i.starts_with('!') && !wanted.contains(i))
                        .map(|i| format!("Removed restriction {i}"));
                    new.extend(removed);
                    if !new.is_empty() {
                        additions.push(json!({"group": group, "key": key, "previous": before, "requested": new.join(";")}));
                    }
                    continue;
                }
            }
            let value = if group == "Context" && LISTS.contains(&key.as_str()) {
                Some(value.unwrap_or(""))
            } else {
                value
            };
            additions
                .push(json!({"group": group, "key": key, "previous": before, "requested": value}));
        }
    }
    additions
}

pub fn resolved_plan(
    mut operations: Vec<Value>,
    remote: Value,
    overrides: Vec<Value>,
    action: &str,
    installed: Option<Value>,
) -> Result<Value> {
    if action != "install" && action != "update" {
        return refused("unsupported transaction action");
    }
    if action == "update"
        && !installed
            .as_ref()
            .is_some_and(|i| i["commit"].as_str().is_some_and(hex64))
    {
        return refused("installed update baseline unavailable");
    }
    if (operations.is_empty() && action != "update") || operations.len() > 128 {
        return refused("transaction operation limit exceeded");
    }
    for op in &operations {
        if !op["commit"].as_str().is_some_and(hex64) {
            return refused("transaction commit unavailable");
        }
        if op["type"] != "install" && op["type"] != "update" {
            return refused("unsupported transaction operation");
        }
    }
    if operations
        .iter()
        .map(|o| o["ref"].to_string())
        .collect::<BTreeSet<_>>()
        .len()
        != operations.len()
    {
        return refused("duplicate resolved transaction ref");
    }
    operations.sort_by(|a, b| a["ref"].as_str().cmp(&b["ref"].as_str()));
    let mut plan = json!({"schema_version": 1, "operations": operations, "remote": remote, "override_sources": overrides,
        "limitations": ["Static permissions do not replace contextual portal consent.",
                        "Runtime conditionals and launch-time arguments can affect access."]});
    if action == "update" {
        let additions = plan["operations"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|op| {
                let empty = json!({});
                permission_additions(
                    op.get("previous_metadata").unwrap_or(&empty),
                    &op["metadata"],
                )
                .into_iter()
                .map(move |mut change| {
                    change["ref"] = op["ref"].clone();
                    change
                })
            })
            .collect::<Vec<_>>();
        plan["action"] = json!(action);
        plan["installed"] = installed.unwrap();
        plan["requires_consent"] = json!(!additions.is_empty());
        plan["permission_additions"] = json!(additions);
        plan["no_update"] = json!(plan["operations"].as_array().unwrap().is_empty());
    }
    plan["review_token"] = json!(digest(&plan));
    Ok(plan)
}

#[allow(unsafe_code, reason = "GLib/libflatpak ABI.")]
fn remote_identity(installation: Ptr, name: &str, cancellable: Ptr) -> Result<Value> {
    let c = cstring(name)?;
    let remote = object(|e| unsafe {
        ffi::flatpak_installation_get_remote_by_name(installation, c.as_ptr(), cancellable, e)
    })
    .map_err(unavailable)?;
    let r = remote.0;
    unsafe {
        Ok(
            json!({"name": name, "url": owned(ffi::flatpak_remote_get_url(r)), "collection_id": owned(ffi::flatpak_remote_get_collection_id(r)),
            "gpg_verify": ffi::flatpak_remote_get_gpg_verify(r) != 0, "disabled": ffi::flatpak_remote_get_disabled(r) != 0,
            "nodeps": ffi::flatpak_remote_get_nodeps(r) != 0, "noenumerate": ffi::flatpak_remote_get_noenumerate(r) != 0}),
        )
    }
}

#[allow(unsafe_code, reason = "GLib/libflatpak ABI.")]
fn installed_metadata(reference: Ptr, cancellable: Ptr) -> Result<Value> {
    let bytes = ffi::call(
        |e| unsafe { ffi::flatpak_installed_ref_load_metadata(reference, cancellable, e) },
        |p| p.is_null(),
    )
    .map_err(unavailable)?;
    let mut size = 0usize;
    let pointer = unsafe { ffi::g_bytes_get_data(bytes, &mut size) };
    // GLib may return NULL for empty data; a null slice pointer is never valid.
    let data = if pointer.is_null() || size == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(pointer, size) }.to_vec()
    };
    unsafe { ffi::g_bytes_unref(bytes) };
    keyfile::parse(&String::from_utf8(data).map_err(|_| PolicyError("invalid metadata".into()))?)
}

struct Context<'a> {
    installation: Ptr,
    cancellable: Ptr,
    app_id: String,
    action: String,
    review_token: Option<String>,
    options: Vec<String>,
    installed: Option<Value>,
    arch: String,
    branch: String,
    remote: Value,
    prepared: Option<Value>,
    refusal: Option<String>,
    failed_operation: Option<ffi::Failure>,
    policy_written: bool,
    progress: Option<&'a mut (dyn FnMut(Value) + 'a)>,
    operation_number: usize,
    /// Signal handlers hold these pointers; freed after the transaction is dropped.
    operations: Vec<*mut Progress>,
}

struct Progress {
    context: *mut c_void,
    operation: Object,
    number: usize,
    previous: Option<c_int>,
    /// Emitted frames; a percentage can move back, so bound them per operation.
    emitted: usize,
}

impl Context<'_> {
    #[allow(unsafe_code, reason = "GLib/libflatpak ABI.")]
    fn ready(&mut self, tx: Ptr) -> Result<bool> {
        // Confirmation reads, compares and writes user overrides as one step.
        let _lock = match self.review_token {
            Some(_) => Some(backend::policy_lock(Instant::now() + backend::DEADLINE)?),
            None => None,
        };
        let deadline = Instant::now() + backend::DEADLINE;
        let overrides =
            override_sources(&backend::run_flatpak, &self.app_id, false, deadline, false)?;
        let mut operations = Vec::new();
        let list = unsafe { ffi::flatpak_transaction_get_operations(tx) };
        let mut node = list;
        let result = (|| -> Result<()> {
            while !node.is_null() {
                let op = unsafe { (*node).data };
                node = unsafe { (*node).next };
                if self.action == "update"
                    && unsafe { ffi::flatpak_transaction_operation_get_is_skipped(op) } != 0
                {
                    continue;
                }
                let kind =
                    match unsafe { ffi::flatpak_transaction_operation_get_operation_type(op) } {
                        ffi::OPERATION_INSTALL => "install",
                        ffi::OPERATION_UPDATE => "update",
                        _ => return refused("unexpected resolved operation"),
                    };
                let metadata = unsafe { ffi::flatpak_transaction_operation_get_metadata(op) };
                if metadata.is_null() {
                    return refused("resolved metadata unavailable");
                }
                let raw = owned(
                    ffi::call(
                        |e| unsafe { ffi::g_key_file_to_data(metadata, std::ptr::null_mut(), e) },
                        |p| p.is_null(),
                    )
                    .map_err(unavailable)?,
                )
                .unwrap_or_default();
                let reference = text(unsafe { ffi::flatpak_transaction_operation_get_ref(op) })
                    .unwrap_or_default();
                let remote = text(unsafe { ffi::flatpak_transaction_operation_get_remote(op) })
                    .unwrap_or_default();
                let mut entry = json!({"type": kind, "ref": reference, "remote": remote,
                    "remote_identity": remote_identity(self.installation, &remote, self.cancellable)?,
                    "commit": text(unsafe { ffi::flatpak_transaction_operation_get_commit(op) }), "metadata": keyfile::parse(&raw)?});
                if self.action == "update" {
                    let parts = reference.split('/').collect::<Vec<_>>();
                    if parts.len() != 4 {
                        return refused("unexpected resolved ref");
                    }
                    let kind = if parts[0] == "app" {
                        ffi::REF_KIND_APP
                    } else {
                        ffi::REF_KIND_RUNTIME
                    };
                    let (name, arch, branch) =
                        (cstring(parts[1])?, cstring(parts[2])?, cstring(parts[3])?);
                    match object(|e| unsafe {
                        ffi::flatpak_installation_get_installed_ref(
                            self.installation,
                            kind,
                            name.as_ptr(),
                            arch.as_ptr(),
                            branch.as_ptr(),
                            self.cancellable,
                            e,
                        )
                    }) {
                        Ok(old) => {
                            entry["previous_commit"] =
                                json!(text(unsafe { ffi::flatpak_ref_get_commit(old.0) }));
                            entry["previous_metadata"] =
                                installed_metadata(old.0, self.cancellable)?;
                        }
                        Err(f) if f.not_installed => {
                            entry["previous_commit"] = Value::Null;
                            entry["previous_metadata"] = json!({});
                        }
                        Err(f) => return Err(unavailable(f)),
                    }
                }
                operations.push(entry);
            }
            Ok(())
        })();
        unsafe { ffi::g_list_free_full(list, ffi::g_object_unref as Ptr) };
        result?;
        let prefix = format!("app/{}/", self.app_id);
        if self.action == "install"
            && !operations
                .iter()
                .any(|o| o["ref"].as_str().is_some_and(|r| r.starts_with(&prefix)))
        {
            return refused(crate::reason::APP_NOT_RESOLVED);
        }
        if self.action == "update" {
            // The token must detect concurrent changes to the installed application.
            let (name, arch, branch) = (
                cstring(&self.app_id)?,
                cstring(&self.arch)?,
                cstring(&self.branch)?,
            );
            let current = object(|e| unsafe {
                ffi::flatpak_installation_get_installed_ref(
                    self.installation,
                    ffi::REF_KIND_APP,
                    name.as_ptr(),
                    arch.as_ptr(),
                    branch.as_ptr(),
                    self.cancellable,
                    e,
                )
            })
            .map_err(unavailable)?;
            if text(unsafe { ffi::flatpak_ref_get_commit(current.0) }).as_deref()
                != self.installed.as_ref().and_then(|i| i["commit"].as_str())
            {
                return refused(crate::reason::REVIEW_STALE);
            }
        }
        let plan = resolved_plan(
            operations,
            self.remote.clone(),
            overrides,
            &self.action,
            self.installed.clone(),
        )?;
        let token = plan["review_token"].as_str().unwrap_or_default().to_owned();
        self.prepared = Some(plan);
        let Some(reviewed) = &self.review_token else {
            return Ok(false);
        };
        if *reviewed != token {
            return refused(crate::reason::REVIEW_STALE);
        }
        if !self.options.is_empty() {
            // Restrictions are written before deployment so a launch cannot race them.
            let mut args = vec!["override".to_owned(), "--user".to_owned()];
            args.extend(self.options.iter().cloned());
            args.extend(["--".to_owned(), self.app_id.clone()]);
            backend::run_flatpak(&args, deadline)?;
            self.policy_written = true;
        }
        Ok(true)
    }
}

#[allow(unsafe_code, reason = "Native pointer or callback ABI.")]
unsafe extern "C" fn on_ready(tx: Ptr, data: Ptr) -> c_int {
    touch();
    let context = unsafe { &mut *(data as *mut Context) };
    match context.ready(tx) {
        Ok(go) => c_int::from(go),
        Err(error) => {
            context.refusal = Some(error.0);
            0
        }
    }
}

/// The transaction's own error says only that it was aborted; the cause is known here.
#[allow(unsafe_code, reason = "Native pointer or callback ABI.")]
unsafe extern "C" fn on_operation_error(
    _tx: Ptr,
    _operation: Ptr,
    error: *const ffi::GError,
    _details: c_int,
    data: Ptr,
) -> c_int {
    touch();
    let context = unsafe { &mut *(data as *mut Context) };
    context.failed_operation = Some(unsafe { ffi::Failure::from_error(error) });
    0
}

/// Monotonic milliseconds of the last transaction signal, for the stall watchdog.
static LAST_PROGRESS_MS: AtomicU64 = AtomicU64::new(0);
/// The current operation finished downloading. Deploy, triggers and prune emit
/// no progress, so a slow disk must not look like a stalled download.
static DOWNLOADED: AtomicBool = AtomicBool::new(false);
fn monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}
fn touch() {
    LAST_PROGRESS_MS.store(monotonic_ms(), Ordering::Relaxed);
}

/// Stalls count only while something is still downloading; the outer bound always holds.
fn watchdog_expired(
    idle: Duration,
    elapsed: Duration,
    stall: Duration,
    total: Duration,
    downloaded: bool,
) -> bool {
    elapsed >= total || (!downloaded && idle >= stall)
}

const FRAMES_PER_OPERATION: usize = 101;

#[allow(unsafe_code, reason = "GLib/libflatpak ABI.")]
unsafe extern "C" fn on_changed(progress: Ptr, data: Ptr) {
    touch();
    let entry = unsafe { &mut *(data as *mut Progress) };
    let context = unsafe { &mut *(entry.context as *mut Context) };
    let value = unsafe { ffi::flatpak_transaction_progress_get_progress(progress) }.clamp(0, 100);
    // Operations run in order: only the latest one can be downloading.
    if entry.number == context.operation_number {
        DOWNLOADED.store(value >= 100, Ordering::Relaxed);
    }
    let Some(prepared) = &context.prepared else {
        return;
    };
    if entry.emitted >= FRAMES_PER_OPERATION || entry.previous == Some(value) {
        return;
    }
    entry.previous = Some(value);
    entry.emitted += 1;
    let packages = prepared["operations"].as_array().map_or(0, Vec::len);
    let index = entry.number.min(packages).max(1);
    let reference = text(unsafe { ffi::flatpak_transaction_operation_get_ref(entry.operation.0) });
    if let Some(sink) = context.progress.as_mut() {
        sink(
            json!({"ref": reference, "operation_percent": value, "package": index, "packages": packages}),
        );
    }
}

#[allow(unsafe_code, reason = "GLib/libflatpak ABI.")]
unsafe extern "C" fn on_new_operation(_tx: Ptr, operation: Ptr, progress: Ptr, data: Ptr) {
    touch();
    DOWNLOADED.store(false, Ordering::Relaxed);
    let context = unsafe { &mut *(data as *mut Context) };
    context.operation_number += 1;
    let entry = Box::into_raw(Box::new(Progress {
        context: data,
        operation: Object(unsafe { ffi::g_object_ref(operation) }),
        number: context.operation_number,
        previous: None,
        emitted: 0,
    }));
    context.operations.push(entry);
    let pointer = entry as Ptr;
    unsafe {
        ffi::g_signal_connect_data(
            progress,
            c"changed".as_ptr(),
            on_changed as Ptr,
            pointer,
            std::ptr::null_mut(),
            0,
        );
        on_changed(progress, pointer);
    }
}

#[allow(unsafe_code, reason = "Native pointer or callback ABI.")]
unsafe extern "C" fn on_operation_done(
    _tx: Ptr,
    _operation: Ptr,
    _commit: Ptr,
    _result: c_int,
    _data: Ptr,
) {
    touch();
}

/// An install's requested branch and arch; absent means the remote's default
/// branch and the default arch. Updates always use the installed ref.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Target<'a> {
    pub branch: Option<&'a str>,
    pub arch: Option<&'a str>,
}

impl<'a> Target<'a> {
    /// Optional `branch`/`arch` request fields: each a plain Flatpak ref
    /// component, never a path or pattern.
    pub fn from_request(request: &'a Value) -> Result<Self> {
        let component = |key: &str| match request.get(key) {
            None => Ok(None),
            Some(Value::String(v)) if ref_component(v) => Ok(Some(v.as_str())),
            _ => refused("invalid ref component"),
        };
        Ok(Self {
            branch: component("branch")?,
            arch: component("arch")?,
        })
    }
}

fn ref_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

/// Without a review token, resolve and return the plan; with one, deploy only
/// an exactly reviewed plan after writing the reviewed restrictions.
#[allow(clippy::too_many_arguments)]
pub fn perform<'a>(
    app_id: &str,
    remote: &str,
    target: Target<'_>,
    review_token: Option<&str>,
    changes: &Value,
    progress: Option<&'a mut (dyn FnMut(Value) + 'a)>,
    action: &str,
) -> Result<Value> {
    perform_in(
        app_id,
        remote,
        target,
        review_token,
        changes,
        progress,
        action,
        false,
    )
}

/// `system`: update an app in the system-wide installation (Flatpak's system helper
/// performs it under polkit's org.freedesktop.Flatpak.app-update). Installs stay per-user.
#[allow(clippy::too_many_arguments)]
#[allow(unsafe_code, reason = "GLib/libflatpak ABI.")]
pub fn perform_in<'a>(
    app_id: &str,
    remote: &str,
    target: Target<'_>,
    review_token: Option<&str>,
    changes: &Value,
    progress: Option<&'a mut (dyn FnMut(Value) + 'a)>,
    action: &str,
    system: bool,
) -> Result<Value> {
    app_identity(app_id)?;
    if action != "install" && action != "update" {
        return refused("unsupported transaction action");
    }
    if system && action != "update" {
        return refused("system installation accepts updates only");
    }
    if action == "update" && target != Target::default() {
        return refused("updates keep the installed branch");
    }
    if [target.branch, target.arch]
        .into_iter()
        .flatten()
        .any(|c| !ref_component(c))
    {
        return refused("invalid ref component");
    }
    let remote_ok = !remote.is_empty()
        && remote.len() <= 128
        && (remote.as_bytes()[0].is_ascii_alphanumeric() || remote.as_bytes()[0] == b'_')
        && remote
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c));
    if !remote_ok {
        return refused("invalid remote identity");
    }
    let changes = match changes {
        Value::Null => vec![],
        Value::Array(c) if c.len() <= 64 => c.clone(),
        _ => return refused("invalid permission edits"),
    };
    let options = changes
        .iter()
        .map(change_option)
        .collect::<Result<Vec<_>>>()?;
    // The review token does not cover edits, so confirmation may only restrict.
    if changes.iter().any(|c| c["allow"] != false) {
        return refused("transaction consent may only add restrictions");
    }
    let cancellable = Object(unsafe { ffi::g_cancellable_new() });
    // A watchdog cancels a stuck transaction; cancellation is thread-safe in GIO.
    let (stop, stopped) = mpsc::channel::<()>();
    // During downloads, bound idle time so slow links can still finish.
    let (stall, total) = if review_token.is_none() {
        (Duration::from_secs(120), Duration::from_secs(120))
    } else {
        (Duration::from_secs(300), Duration::from_secs(6 * 3600))
    };
    touch();
    DOWNLOADED.store(false, Ordering::Relaxed);
    let started = std::time::Instant::now();
    let cancel = cancellable.0 as usize;
    let watchdog = std::thread::spawn(move || {
        loop {
            match stopped.recv_timeout(Duration::from_secs(5)) {
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let idle = Duration::from_millis(
                        monotonic_ms().saturating_sub(LAST_PROGRESS_MS.load(Ordering::Relaxed)),
                    );
                    if watchdog_expired(
                        idle,
                        started.elapsed(),
                        stall,
                        total,
                        DOWNLOADED.load(Ordering::Relaxed),
                    ) {
                        unsafe { ffi::g_cancellable_cancel(cancel as Ptr) };
                        return;
                    }
                }
                _ => return,
            }
        }
    });
    let result = deploy(
        app_id,
        remote,
        target,
        review_token,
        &options,
        progress,
        action,
        cancellable.0,
        system,
    );
    let _ = stop.send(());
    let _ = watchdog.join();
    result
}

// OSTree can wrap an HTTP error in a generic GError. Only recognize
// its final status, never a number in a URL or a local missing file.
fn transaction_reason(failure: &ffi::Failure) -> Option<&'static str> {
    failure.reason.or_else(|| {
        failure
            .detail
            .trim_end()
            .ends_with("Server returned HTTP 404")
            .then_some(crate::reason::DOWNLOAD_NOT_FOUND)
    })
}

/// A review that failed before `ready`: the GError's fixed reason, or that the
/// review is incomplete. Messages and paths never leave the worker.
fn review_failure(failure: ffi::Failure) -> PolicyError {
    PolicyError(
        transaction_reason(&failure)
            .unwrap_or(crate::reason::REVIEW_INCOMPLETE)
            .into(),
    )
}

#[allow(clippy::too_many_arguments)]
#[allow(unsafe_code, reason = "GLib/libflatpak ABI.")]
fn deploy<'a>(
    app_id: &str,
    remote: &str,
    target: Target<'_>,
    review_token: Option<&str>,
    options: &[String],
    progress: Option<&'a mut (dyn FnMut(Value) + 'a)>,
    action: &str,
    cancellable: Ptr,
    system: bool,
) -> Result<Value> {
    let installation = if system {
        object(|e| unsafe { ffi::flatpak_installation_new_system(cancellable, e) })
            .map_err(unavailable)?
    } else {
        object(|e| unsafe { ffi::flatpak_installation_new_user(cancellable, e) })
            .map_err(unavailable)?
    };
    let remote_value = remote_identity(installation.0, remote, cancellable)?;
    let tx = object(|e| unsafe {
        ffi::flatpak_transaction_new_for_installation(installation.0, cancellable, e)
    })
    .map_err(unavailable)?;
    unsafe { ffi::flatpak_transaction_set_no_interaction(tx.0, 1) };
    // Use system runtimes so apps from remotes without runtimes can reach transaction review.
    unsafe { ffi::flatpak_transaction_add_default_dependency_sources(tx.0) };
    let c_app = cstring(app_id)?;
    let c_remote = cstring(remote)?;
    let mut installed = None;
    let (arch, branch);
    if action == "update" {
        // The installed branch and origin win; a remote's new default branch
        // must not move an existing application.
        let refs = ffi::call(
            |e| unsafe {
                ffi::flatpak_installation_list_installed_refs(installation.0, cancellable, e)
            },
            |p| p.is_null(),
        )
        .map_err(unavailable)?;
        let mut candidates = Vec::new();
        unsafe {
            for i in 0..(*refs).len as usize {
                let r = *(*refs).pdata.add(i);
                if ffi::flatpak_ref_get_kind(r) == ffi::REF_KIND_APP
                    && text(ffi::flatpak_ref_get_name(r)).as_deref() == Some(app_id)
                {
                    candidates.push(Object(ffi::g_object_ref(r)));
                }
            }
            ffi::g_ptr_array_unref(refs);
        }
        let [reference] = candidates.as_slice() else {
            return refused(crate::reason::NOT_INSTALLED);
        };
        if text(unsafe { ffi::flatpak_installed_ref_get_origin(reference.0) }).as_deref()
            != Some(remote)
        {
            return refused(crate::reason::INSTALLED_SOURCE_CHANGED);
        }
        let formatted =
            owned(unsafe { ffi::flatpak_ref_format_ref(reference.0) }).unwrap_or_default();
        installed = Some(
            json!({"ref": formatted, "commit": text(unsafe { ffi::flatpak_ref_get_commit(reference.0) }), "metadata": installed_metadata(reference.0, cancellable)?}),
        );
        arch = text(unsafe { ffi::flatpak_ref_get_arch(reference.0) }).unwrap_or_default();
        branch = text(unsafe { ffi::flatpak_ref_get_branch(reference.0) }).unwrap_or_default();
        let c_ref = cstring(&formatted)?;
        ffi::call(
            |e| unsafe {
                ffi::flatpak_transaction_add_update(
                    tx.0,
                    c_ref.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    e,
                )
            },
            |ok| *ok == 0,
        )
        .map_err(unavailable)?;
    } else {
        let remote_object = object(|e| unsafe {
            ffi::flatpak_installation_get_remote_by_name(
                installation.0,
                c_remote.as_ptr(),
                cancellable,
                e,
            )
        })
        .map_err(unavailable)?;
        let default_branch =
            owned(unsafe { ffi::flatpak_remote_get_default_branch(remote_object.0) })
                .filter(|b| !b.is_empty())
                .unwrap_or_else(|| "stable".into());
        let c_branch = cstring(target.branch.unwrap_or(&default_branch))?;
        let c_arch = target.arch.map(cstring).transpose()?;
        let arch_ptr = c_arch.as_ref().map_or_else(
            || unsafe { ffi::flatpak_get_default_arch() },
            |a| a.as_ptr(),
        );
        let reference = object(|e| unsafe {
            ffi::flatpak_installation_fetch_remote_ref_sync(
                installation.0,
                c_remote.as_ptr(),
                ffi::REF_KIND_APP,
                c_app.as_ptr(),
                arch_ptr,
                c_branch.as_ptr(),
                cancellable,
                e,
            )
        })
        .map_err(unavailable)?;
        arch = text(unsafe { ffi::flatpak_ref_get_arch(reference.0) }).unwrap_or_default();
        branch = text(unsafe { ffi::flatpak_ref_get_branch(reference.0) }).unwrap_or_default();
        let (c_arch, c_br) = (cstring(&arch)?, cstring(&branch)?);
        match object(|e| unsafe {
            ffi::flatpak_installation_get_installed_ref(
                installation.0,
                ffi::REF_KIND_APP,
                c_app.as_ptr(),
                c_arch.as_ptr(),
                c_br.as_ptr(),
                cancellable,
                e,
            )
        }) {
            Ok(_) => unsafe { ffi::flatpak_transaction_set_reinstall(tx.0, 1) },
            Err(f) if f.not_installed => {}
            Err(f) => return Err(unavailable(f)),
        }
        let c_ref = cstring(
            &owned(unsafe { ffi::flatpak_ref_format_ref(reference.0) }).unwrap_or_default(),
        )?;
        ffi::call(
            |e| unsafe {
                ffi::flatpak_transaction_add_install(
                    tx.0,
                    c_remote.as_ptr(),
                    c_ref.as_ptr(),
                    std::ptr::null(),
                    e,
                )
            },
            |ok| *ok == 0,
        )
        .map_err(unavailable)?;
    }
    let mut context = Context {
        installation: installation.0,
        cancellable,
        app_id: app_id.into(),
        action: action.into(),
        review_token: review_token.map(str::to_owned),
        options: options.to_vec(),
        installed: installed.clone(),
        arch,
        branch,
        remote: remote_value,
        prepared: None,
        refusal: None,
        failed_operation: None,
        policy_written: false,
        progress,
        operation_number: 0,
        operations: vec![],
    };
    let data = &mut context as *mut Context as Ptr;
    unsafe {
        ffi::g_signal_connect_data(
            tx.0,
            c"ready".as_ptr(),
            on_ready as Ptr,
            data,
            std::ptr::null_mut(),
            0,
        );
        ffi::g_signal_connect_data(
            tx.0,
            c"new-operation".as_ptr(),
            on_new_operation as Ptr,
            data,
            std::ptr::null_mut(),
            0,
        );
        ffi::g_signal_connect_data(
            tx.0,
            c"operation-done".as_ptr(),
            on_operation_done as Ptr,
            data,
            std::ptr::null_mut(),
            0,
        );
        ffi::g_signal_connect_data(
            tx.0,
            c"operation-error".as_ptr(),
            on_operation_error as Ptr,
            data,
            std::ptr::null_mut(),
            0,
        );
    }
    let completed = ffi::call(
        |e| unsafe { ffi::flatpak_transaction_run(tx.0, cancellable, e) },
        |ok| *ok == 0,
    );
    // The transaction holds signal handlers pointing at `context`; drop it first.
    drop(tx);
    if let Some(refusal) = context.refusal.take() {
        for entry in context.operations.drain(..) {
            drop(unsafe { Box::from_raw(entry) });
        }
        return Err(PolicyError(refusal));
    }
    let (prepared, policy_written) = (context.prepared.take(), context.policy_written);
    let failed_operation = context.failed_operation.take();
    for entry in context.operations.drain(..) {
        drop(unsafe { Box::from_raw(entry) });
    }
    drop(context);
    if let Err(failure) = completed {
        if review_token.is_none() {
            // A failure before the ready callback leaves no reviewed plan.
            return match prepared {
                Some(plan) => Ok(json!({"status": "review-required", "plan": plan})),
                None => Err(review_failure(failure)),
            };
        }
        let failure = failed_operation.unwrap_or(failure);
        eprintln!(
            "enzimos-app-permissions: {action} of {app_id} failed: {}",
            failure.detail
        );
        // A restriction may remain after a failed deployment; report it, never roll back blindly.
        return Ok(json!({
            "status": "installation-failed",
            "reason": transaction_reason(&failure),
            "policy_written": policy_written,
        }));
    }
    let Some(prepared) = prepared else {
        return refused("transaction did not complete");
    };
    let prefix = format!("app/{app_id}/");
    let expected = prepared["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["ref"].as_str().is_some_and(|r| r.starts_with(&prefix)))
        .map(|o| o["commit"].clone())
        .or_else(|| installed.map(|i| i["commit"].clone()));
    Ok(deployment_readback(
        &backend::run_flatpak,
        app_id,
        system,
        prepared,
        expected,
        policy_written,
        action,
    ))
}

fn deployment_readback(
    execute: backend::Execute,
    app_id: &str,
    system: bool,
    prepared: Value,
    expected: Option<Value>,
    policy_written: bool,
    action: &str,
) -> Value {
    let subject = backend::Subject {
        app_id: app_id.into(),
        scope: if system { "system" } else { "user" }.into(),
    };
    let reference = prepared["operations"]
        .as_array()
        .and_then(|ops| {
            ops.iter().find_map(|op| {
                op["ref"]
                    .as_str()
                    .filter(|r| r.starts_with(&format!("app/{app_id}/")))
            })
        })
        .or_else(|| prepared["installed"]["ref"].as_str());
    match backend::inspect_ref(execute, &subject, reference) {
        Ok(snapshot) if Some(&snapshot["commit"]) != expected.as_ref() => {
            json!({"status": "installed-commit-mismatch", "policy_written": policy_written})
        }
        Ok(snapshot) => {
            json!({"status": if action == "update" { "updated" } else { "installed" }, "plan": prepared, "policy_written": policy_written, "snapshot": snapshot})
        }
        Err(_) => {
            json!({"status": "installed-readback-unavailable", "policy_written": policy_written})
        }
    }
}

#[cfg(test)]
mod tests;
