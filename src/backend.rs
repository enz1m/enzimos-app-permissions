// SPDX-License-Identifier: MIT
//! Use Flatpak's own context; system-wide policy is read-only and user writes
//! require a matching reviewed snapshot.
use crate::{MAX_OUTPUT, PolicyError, Result, app_identity, digest, keyfile, refused};
use serde_json::{Value, json};
use std::{
    io::Read,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
        process::CommandExt,
    },
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub const DEADLINE: Duration = Duration::from_secs(15);
const PASSED_ENV: [&str; 6] = [
    "HOME",
    "FLATPAK_USER_DIR",
    "XDG_DATA_HOME",
    "XDG_CONFIG_HOME",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
];

/// Read-backs must see the same installations as the libflatpak transaction,
/// which honours the caller's `FLATPAK_USER_DIR`.
fn child_environment(command: &mut Command, lookup: impl Fn(&str) -> Option<std::ffi::OsString>) {
    for key in PASSED_ENV {
        if let Some(value) = lookup(key) {
            command.env(key, value);
        }
    }
    command
        .env("PATH", "/usr/bin")
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8");
}

/// Run the flatpak CLI with one byte bound over both pipes and a deadline, then
/// kill its whole process group: descendants may hold the pipes open.
#[allow(unsafe_code, reason = "Linux syscall ABI (kill).")]
pub fn run_flatpak(args: &[String], deadline: Instant) -> Result<String> {
    let mut command = Command::new("/usr/bin/flatpak");
    command
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    child_environment(&mut command, |key| std::env::var_os(key));
    let mut child = command
        .spawn()
        .map_err(|_| PolicyError("Flatpak backend is unavailable".into()))?;
    let total = Arc::new(Mutex::new(0usize));
    let (done, finished) = std::sync::mpsc::channel::<(usize, std::result::Result<Vec<u8>, ()>)>();
    let reader = |index: usize,
                  mut pipe: Box<dyn Read + Send>,
                  total: Arc<Mutex<usize>>,
                  done: std::sync::mpsc::Sender<_>| {
        std::thread::spawn(move || {
            let mut data = Vec::new();
            let mut chunk = [0u8; 65536];
            let result = loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => break Ok(data),
                    Ok(n) => {
                        let mut seen = total.lock().unwrap();
                        *seen += n;
                        if *seen > MAX_OUTPUT {
                            break Err(());
                        }
                        data.extend_from_slice(&chunk[..n]);
                    }
                    Err(_) => break Err(()),
                }
            };
            let _ = done.send((index, result));
        });
    };
    reader(
        0,
        Box::new(child.stdout.take().unwrap()),
        total.clone(),
        done.clone(),
    );
    reader(1, Box::new(child.stderr.take().unwrap()), total, done);
    let group = child.id() as i32;
    // A descendant can inherit the pipes, so wait for EOF only within the deadline.
    let mut outputs: [Option<std::result::Result<Vec<u8>, ()>>; 2] = [None, None];
    while outputs.iter().any(Option::is_none) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match finished.recv_timeout(remaining) {
            Ok((index, result)) => {
                let failed = result.is_err();
                outputs[index] = Some(result);
                if failed {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None)
                if Instant::now() < deadline
                    && outputs.iter().all(|o| matches!(o, Some(Ok(_)))) =>
            {
                std::thread::sleep(Duration::from_millis(20))
            }
            _ => break None,
        }
    };
    unsafe { libc::kill(-group, libc::SIGKILL) };
    let _ = child.wait();
    let stdout = match &outputs[0] {
        Some(Ok(data)) => Some(data.clone()),
        _ => None,
    };
    let stderr_ok = matches!(outputs[1], Some(Ok(_)));
    let Some(status) = status else {
        return refused("Flatpak policy deadline exceeded");
    };
    let (Some(stdout), true) = (stdout, stderr_ok) else {
        return refused("Flatpak policy output exceeds limit");
    };
    if !status.success() {
        // Child stderr may hold paths or credentials; it never reaches logs or callers.
        return refused("Flatpak policy operation failed");
    }
    String::from_utf8(stdout).map_err(|_| PolicyError("Flatpak policy response unavailable".into()))
}

/// Held across inspect, review-token comparison and `flatpak override --user`:
/// the token alone cannot stop two workers interleaving and losing an edit.
pub struct PolicyLock(#[allow(dead_code)] std::fs::File);

pub fn policy_lock(deadline: Instant) -> Result<PolicyLock> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|d| Path::new(d).is_absolute())
        .ok_or_else(|| PolicyError("policy lock unavailable".into()))?;
    lock_in(Path::new(&dir), deadline)
}

#[allow(unsafe_code, reason = "Linux syscall ABI (flock, geteuid).")]
fn lock_in(dir: &Path, deadline: Instant) -> Result<PolicyLock> {
    let unavailable = || PolicyError("policy lock unavailable".into());
    let uid = unsafe { libc::geteuid() };
    // Only a private directory of this user; another user could otherwise hold the lock.
    let parent = std::fs::symlink_metadata(dir).map_err(|_| unavailable())?;
    if !parent.is_dir() || parent.uid() != uid || parent.mode() & 0o022 != 0 {
        return Err(unavailable());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join("enzimos-app-permissions.lock"))
        .map_err(|_| unavailable())?;
    let meta = file.metadata().map_err(|_| unavailable())?;
    if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(unavailable());
    }
    // Non-blocking polls keep a stuck holder within the caller's deadline.
    while unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        if Instant::now() >= deadline {
            return refused("policy lock deadline exceeded");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(PolicyLock(file))
}

pub type Execute<'a> = &'a dyn Fn(&[String], Instant) -> Result<String>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    pub app_id: String,
    pub scope: String,
}

impl Subject {
    pub fn from_value(value: &Value) -> Result<Self> {
        let object = value
            .as_object()
            .filter(|o| o.keys().all(|k| k == "app_id" || k == "scope"))
            .ok_or_else(|| PolicyError("invalid subject".into()))?;
        let app_id = object
            .get("app_id")
            .and_then(Value::as_str)
            .ok_or_else(|| PolicyError("invalid subject".into()))?;
        let scope = match object.get("scope") {
            None => "user",
            Some(s) => s
                .as_str()
                .ok_or_else(|| PolicyError("invalid subject".into()))?,
        };
        Subject {
            app_id: app_id.into(),
            scope: scope.into(),
        }
        .checked()
    }
    pub fn checked(self) -> Result<Self> {
        app_identity(&self.app_id)?;
        if self.scope != "user" && self.scope != "system" {
            return refused("unsupported installation scope");
        }
        Ok(self)
    }
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(std::string::ToString::to_string).collect()
}

/// Override sources: user overrides always apply; system ones only to system installs.
pub fn override_sources(
    execute: Execute,
    app_id: &str,
    system_applicable: bool,
    deadline: Instant,
    with_hash: bool,
) -> Result<Vec<Value>> {
    let mut sources = Vec::new();
    for scope in ["system", "user"] {
        for target in [None, Some(app_id)] {
            let name = target.unwrap_or("global");
            if scope == "system" && !system_applicable {
                sources.push(json!({"scope": scope, "target": name, "applicable": false, "status": "not-applicable"}));
                continue;
            }
            let mut args = strings(&["override", &format!("--{scope}"), "--show"]);
            if let Some(target) = target {
                args.extend(strings(&["--", target]));
            }
            let raw = execute(&args, deadline)?;
            let mut row = json!({"scope": scope, "target": name, "applicable": scope == "user" || system_applicable, "policy": keyfile::parse(&raw)?});
            if with_hash {
                row["raw_sha256"] = json!(enzimos_platform::json::sha256(raw.as_bytes()));
            }
            sources.push(row);
        }
    }
    Ok(sources)
}

pub fn inspect(execute: Execute, subject: &Subject) -> Result<Value> {
    inspect_ref(execute, subject, None)
}

pub(crate) fn inspect_ref(
    execute: Execute,
    subject: &Subject,
    reference: Option<&str>,
) -> Result<Value> {
    let deadline = Instant::now() + DEADLINE;
    let info = |flag: &str| {
        execute(
            &strings(&[
                "info",
                &format!("--{}", subject.scope),
                flag,
                "--",
                reference.unwrap_or(&subject.app_id),
            ]),
            deadline,
        )
    };
    let commit = info("--show-commit")?.trim().to_owned();
    if !crate::hex64(&commit) {
        return refused("unavailable installed commit");
    }
    let metadata = keyfile::parse(&info("--show-metadata")?)?;
    let computed = keyfile::parse(&info("--show-permissions")?)?;
    let sources = override_sources(
        execute,
        &subject.app_id,
        subject.scope == "system",
        deadline,
        true,
    )?;
    // The installed object must not change while its sources are read.
    if info("--show-commit")?.trim() != commit {
        return refused("application changed during policy inspection");
    }
    let mut result = json!({
        "schema_version": 1, "subject": {"app_id": subject.app_id, "scope": subject.scope}, "commit": commit,
        "metadata": metadata, "flatpak_computed_context": computed, "sources": sources,
        "writable": true, "write_scope": "user", "system_policy_writable": false, "context_kind": "flatpak-info-context",
        "limitations": ["Runtime conditionals and launch-time arguments can alter access.",
                        "Portal grants are separate from static sandbox access.",
                        "Broad static access may bypass portal-specific consent."],
        "portal_grants": {"status": "separate", "method": "portal.inspect"},
    });
    result["review_token"] = json!(digest(&result));
    Ok(result)
}

pub fn apply(
    execute: Execute,
    subject: &Subject,
    review_token: &Value,
    changes: &Value,
    reset: &Value,
) -> Result<Value> {
    let _lock = policy_lock(Instant::now() + DEADLINE)?;
    apply_reviewed(execute, subject, review_token, changes, reset)
}

fn apply_reviewed(
    execute: Execute,
    subject: &Subject,
    review_token: &Value,
    changes: &Value,
    reset: &Value,
) -> Result<Value> {
    let reset = match reset {
        Value::Bool(b) => *b,
        _ => return refused("invalid policy change"),
    };
    let changes = changes
        .as_array()
        .filter(|c| c.len() <= 64)
        .ok_or_else(|| PolicyError("invalid policy change".into()))?;
    if reset && !changes.is_empty() {
        return refused("reset cannot be combined with edits");
    }
    let mut options = changes
        .iter()
        .map(change_option)
        .collect::<Result<Vec<_>>>()?;
    let before = inspect(execute, subject)?;
    if review_token.as_str() != before["review_token"].as_str() {
        return refused("policy changed; review again");
    }
    if reset {
        options = vec!["--reset".into()];
    }
    if options.is_empty() {
        return Ok(json!({"status": "unchanged", "snapshot": before}));
    }
    let mut args = strings(&["override", "--user"]);
    args.extend(options);
    args.extend(strings(&["--", &subject.app_id]));
    execute(&args, Instant::now() + DEADLINE)?;
    // A readback failure leaves the applied policy unverified and makes rollback unsafe.
    Ok(match inspect(execute, subject) {
        Ok(after) => json!({"status": "applied", "snapshot": after, "restart_required": true}),
        Err(_) => json!({"status": "applied-readback-unavailable", "restart_required": true}),
    })
}

fn bus_name(name: &str) -> bool {
    let name = name.strip_suffix(".*").unwrap_or(name);
    let parts = name.split('.').collect::<Vec<_>>();
    name.len() <= 255
        && parts.len() >= 2
        && parts.iter().all(|p| {
            let b = p.as_bytes();
            !b.is_empty()
                && (b[0].is_ascii_alphabetic() || b[0] == b'_')
                && b[1..]
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
        })
}

/// One reviewed edit as exactly one `flatpak override` option.
pub fn change_option(change: &Value) -> Result<String> {
    let invalid = || PolicyError("invalid permission edit".into());
    let object = change
        .as_object()
        .filter(|o| {
            o.len() == 3
                && ["category", "value", "allow"]
                    .iter()
                    .all(|k| o.contains_key(*k))
        })
        .ok_or_else(invalid)?;
    let allow = object["allow"].as_bool().ok_or_else(invalid)?;
    let (Some(category), Some(value)) = (object["category"].as_str(), object["value"].as_str())
    else {
        return refused("invalid permission value");
    };
    if value.len() > 4096 || value.contains(['\0', '\n', '\r']) {
        return refused("invalid permission value");
    }
    let options: [(&str, &str, &str, &[&str]); 4] = [
        ("shared", "share", "unshare", &["network", "ipc"]),
        (
            "sockets",
            "socket",
            "nosocket",
            &[
                "x11",
                "fallback-x11",
                "wayland",
                "pulseaudio",
                "session-bus",
                "system-bus",
                "ssh-auth",
                "pcsc",
                "cups",
                "gpg-agent",
            ],
        ),
        (
            "devices",
            "device",
            "nodevice",
            &["all", "dri", "kvm", "shm", "input", "usb"],
        ),
        (
            "features",
            "allow",
            "disallow",
            &[
                "devel",
                "multiarch",
                "bluetooth",
                "canbus",
                "per-app-dev-shm",
            ],
        ),
    ];
    if let Some((_, grant, deny, allowed)) = options.iter().find(|o| o.0 == category) {
        if !allowed.contains(&value) {
            return refused("unsupported permission value");
        }
        return Ok(format!("--{}={value}", if allow { grant } else { deny }));
    }
    match category {
        "session_bus" | "system_bus" => {
            let (name, level) = value
                .split_once('=')
                .ok_or_else(|| PolicyError("unsupported bus policy".into()))?;
            if !["talk", "own"].contains(&level) || !bus_name(name) {
                return refused("unsupported bus policy");
            }
            let prefix = if category == "system_bus" {
                "system-"
            } else {
                ""
            };
            let action = if !allow {
                "no-talk-name"
            } else if level == "own" {
                "own-name"
            } else {
                "talk-name"
            };
            Ok(format!("--{prefix}{action}={name}"))
        }
        "environment" => {
            let (name, separator) = match value.split_once('=') {
                Some((n, _)) => (n, true),
                None => (value, false),
            };
            let valid = !name.is_empty()
                && (name.as_bytes()[0].is_ascii_alphabetic() || name.as_bytes()[0] == b'_')
                && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_');
            if !valid || allow != separator {
                return refused("unsupported environment edit");
            }
            Ok(if allow {
                format!("--env={value}")
            } else {
                format!("--unset-env={name}")
            })
        }
        "persistent" => {
            if !allow
                || value.starts_with('/')
                || value
                    .split('/')
                    .any(|p| p.is_empty() || p == "." || p == "..")
            {
                return refused("only explicit persistence additions are supported");
            }
            Ok(format!("--persist={value}"))
        }
        "filesystems" => {
            // The CLI parses paths; modes stay intact, with no home-versus-host guesses.
            let modes = [":ro", ":rw", ":create", ":reset"];
            if value.is_empty()
                || value.starts_with(['!', '-'])
                || (value.contains(':') && !modes.iter().any(|m| value.ends_with(m)))
            {
                return refused("unsupported filesystem value");
            }
            if value.ends_with(":reset") && allow {
                return refused("filesystem reset is a revocation");
            }
            Ok(format!(
                "--{}={value}",
                if allow { "filesystem" } else { "nofilesystem" }
            ))
        }
        _ => refused("unsupported permission category"),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;

    pub(crate) const COMMIT: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// A fake flatpak CLI whose user override is mutable state.
    pub(crate) struct Fake {
        pub user_override: RefCell<String>,
        pub calls: RefCell<Vec<Vec<String>>>,
        pub fail_readback: RefCell<bool>,
    }
    impl Fake {
        pub(crate) fn new() -> Self {
            Fake {
                user_override: RefCell::new("[Context]\nshared=network;\n".into()),
                calls: RefCell::new(vec![]),
                fail_readback: RefCell::new(false),
            }
        }
        pub(crate) fn run(&self, args: &[String], _: Instant) -> Result<String> {
            self.calls.borrow_mut().push(args.to_vec());
            let joined = args.join(" ");
            if *self.fail_readback.borrow()
                && self
                    .calls
                    .borrow()
                    .iter()
                    .any(|c| c.len() > 3 && c[0] == "override" && c[2] != "--show")
            {
                return refused("unavailable");
            }
            Ok(if joined.contains("--show-commit") {
                COMMIT.into()
            } else if joined.contains("--show-metadata") {
                "[Application]\nname=org.example.App\n[Context]\nshared=network;\n".into()
            } else if joined.contains("--show-permissions") {
                "[Context]\nshared=network;\n".into()
            } else if joined.starts_with("override --user --show -- ") {
                self.user_override.borrow().clone()
            } else if joined.starts_with("override --user --") && !joined.contains("--show") {
                *self.user_override.borrow_mut() =
                    format!("[Context]\nshared=!network;\n# {joined}\n");
                String::new()
            } else {
                String::new()
            })
        }
    }

    fn user() -> Subject {
        Subject {
            app_id: "org.example.App".into(),
            scope: "user".into(),
        }
    }

    #[test]
    fn flatpak_cli_sees_the_callers_user_installation() {
        let mut command = Command::new("/usr/bin/flatpak");
        command.env_clear();
        child_environment(&mut command, |key| match key {
            "FLATPAK_USER_DIR" => Some("/srv/user-installation".into()),
            "FLATPAK_SYSTEM_DIR" | "LD_PRELOAD" => Some("/elsewhere".into()),
            _ => None,
        });
        let envs: Vec<_> = command
            .get_envs()
            .map(|(k, v)| (k.to_owned(), v.map(ToOwned::to_owned)))
            .collect();
        assert!(envs.contains(&(
            "FLATPAK_USER_DIR".into(),
            Some("/srv/user-installation".into())
        )));
        assert!(
            !envs
                .iter()
                .any(|(k, _)| k == "FLATPAK_SYSTEM_DIR" || k == "LD_PRELOAD")
        );
    }

    #[test]
    fn inspection_reports_sources_and_binds_a_review_token() {
        let fake = Fake::new();
        let result = inspect(&|a, d| fake.run(a, d), &user()).unwrap();
        assert_eq!(result["sources"][0]["status"], "not-applicable");
        assert_eq!(
            result["sources"][3]["policy"]["Context"]["shared"],
            "network;"
        );
        assert!(crate::hex64(result["review_token"].as_str().unwrap()));
        assert_eq!(result["portal_grants"]["method"], "portal.inspect");
    }

    #[test]
    fn stale_review_never_writes_and_writes_are_read_back() {
        let fake = Fake::new();
        let run = |a: &[String], d| fake.run(a, d);
        let edit = json!([{"category": "shared", "value": "network", "allow": false}]);
        assert!(
            apply_reviewed(&run, &user(), &json!("0".repeat(64)), &edit, &json!(false)).is_err()
        );
        assert!(
            !fake
                .calls
                .borrow()
                .iter()
                .any(|c| c.join(" ").starts_with("override --user --unshare"))
        );
        let token = inspect(&run, &user()).unwrap()["review_token"].clone();
        let result = apply_reviewed(&run, &user(), &token, &edit, &json!(false)).unwrap();
        assert_eq!(result["status"], "applied");
        assert_ne!(result["snapshot"]["review_token"], token);
        assert!(
            fake.calls
                .borrow()
                .iter()
                .any(|c| c.join(" ") == "override --user --unshare=network -- org.example.App")
        );
    }

    #[test]
    fn dashed_id_is_always_an_operand_after_the_boundary() {
        let fake = Fake::new();
        let run = |a: &[String], d| fake.run(a, d);
        let subject = Subject::from_value(&json!({"app_id": "org.example.-reset"})).unwrap();
        let token = inspect(&run, &subject).unwrap()["review_token"].clone();
        let result = apply_reviewed(&run, &subject, &token, &json!([]), &json!(true)).unwrap();
        assert_eq!(result["status"], "applied");
        let calls = fake.calls.borrow();
        assert!(
            calls
                .iter()
                .any(|c| c.join(" ") == "override --user --reset -- org.example.-reset")
        );
        for call in calls.iter() {
            let boundary = call.iter().position(|a| a == "--");
            for (index, arg) in call.iter().enumerate() {
                if arg == "org.example.-reset" {
                    assert!(boundary.is_some_and(|b| b < index), "{call:?}");
                }
            }
        }
    }

    #[test]
    fn reset_is_exclusive_and_unchanged_needs_no_write() {
        let fake = Fake::new();
        let run = |a: &[String], d| fake.run(a, d);
        let token = inspect(&run, &user()).unwrap()["review_token"].clone();
        assert!(
            apply_reviewed(
                &run,
                &user(),
                &token,
                &json!([{"category": "shared", "value": "ipc", "allow": true}]),
                &json!(true)
            )
            .is_err()
        );
        assert_eq!(
            apply_reviewed(&run, &user(), &token, &json!([]), &json!(false)).unwrap()["status"],
            "unchanged"
        );
    }

    #[test]
    fn edits_map_to_exact_bounded_options() {
        let o = |c: &str, v: &str, a: bool| {
            change_option(&json!({"category": c, "value": v, "allow": a}))
        };
        assert_eq!(
            o("sockets", "wayland", false).unwrap(),
            "--nosocket=wayland"
        );
        assert_eq!(
            o("session_bus", "org.example.Service=own", true).unwrap(),
            "--own-name=org.example.Service"
        );
        assert_eq!(
            o("system_bus", "org.example.*=talk", false).unwrap(),
            "--system-no-talk-name=org.example.*"
        );
        assert_eq!(o("environment", "FOO=1", true).unwrap(), "--env=FOO=1");
        assert_eq!(o("environment", "FOO", false).unwrap(), "--unset-env=FOO");
        assert_eq!(
            o("filesystems", "~/Music:ro", true).unwrap(),
            "--filesystem=~/Music:ro"
        );
        assert_eq!(o("persistent", ".app", true).unwrap(), "--persist=.app");
        for (c, v, a) in [
            ("sockets", "everything", true),
            ("filesystems", "!home", true),
            ("filesystems", "home:reset", true),
            ("persistent", "../x", true),
            ("persistent", ".app", false),
            ("environment", "FOO", true),
            ("unknown", "x", true),
            ("filesystems", "home\nx", true),
            ("session_bus", "org=talk", true),
        ] {
            assert!(o(c, v, a).is_err(), "{c} {v}");
        }
    }

    #[test]
    fn policy_lock_is_private_exclusive_and_bounded() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let held = lock_in(dir.path(), Instant::now()).unwrap();
        let mode = std::fs::metadata(dir.path().join("enzimos-app-permissions.lock"))
            .unwrap()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(
            lock_in(dir.path(), Instant::now() + Duration::from_millis(120))
                .err()
                .unwrap()
                .0,
            "policy lock deadline exceeded"
        );
        drop(held);
        assert!(lock_in(dir.path(), Instant::now()).is_ok());
        let link = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        std::fs::set_permissions(link.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(
            dir.path().join("enzimos-app-permissions.lock"),
            link.path().join("enzimos-app-permissions.lock"),
        )
        .unwrap();
        assert!(
            lock_in(link.path(), Instant::now()).is_err(),
            "symlinked lock file"
        );
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            lock_in(dir.path(), Instant::now()).is_err(),
            "shared directory"
        );
    }

    #[test]
    fn subjects_are_validated() {
        assert!(Subject::from_value(&json!({"app_id": "org.example.App"})).is_ok());
        assert!(Subject::from_value(&json!({"app_id": "example.App", "scope": "user"})).is_err());
        assert!(
            Subject::from_value(&json!({"app_id": "org.example.App", "scope": "root"})).is_err()
        );
        assert!(Subject::from_value(&json!({"app_id": "org.example.App", "extra": 1})).is_err());
    }
}
