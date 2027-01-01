# enzimOS application permissions

Shared native inspection and guarded user override backend for Store and Settings.
Flatpak's own `info --show-permissions` context is returned beside metadata and
system/user global/app source policies. Unknown groups and escaped values remain
visible. Launch-time arguments and runtime conditions can change the effective permissions.

<p align="center">
  <a href="docs/screenshots/settings.png"><img src="docs/screenshots/settings.png" width="800" alt="Settings listing installed Flatpak apps with the access each one has and a Permissions button"></a>
  <br><sub>App permissions in Settings</sub>
</p>

User writes require a matching reviewed snapshot, validated identity and a validated
edit. System-wide policy is read-only. User overrides can restrict both user-installed
and system-installed apps for the current user. Changed or unavailable
policy blocks writes. Writes report readback failures separately and never blindly
undo an unknown state. Apps must restart to use changed static sandbox policy.

Static `inspect` names `portal.inspect` in its `portal_grants` field. Use that
method to read remembered portal grants. Broad static access can bypass them.

`enzimos-app-permissions` is one Rust binary: a single bounded JSON request on
stdin, one final JSON response on stdout. See the [protocol](docs/PROTOCOL.md) for request fields and optional progress frames. Methods include `inspect`,
`apply`, `toggle`, `portal.inspect`, `portal.change`, `install.review`/`install.confirm`
and `update.review`/`update.confirm`. Transactions use libflatpak directly; the
review runs in the transaction's `ready` callback, so a confirm deploys only an
exactly reviewed plan, after writing any reviewed restrictions.

Requires Linux, Rust 1.95 or newer, libflatpak and GLib development files.

```sh
cargo build --release --locked
cargo test --locked
cargo clippy --all-targets --locked
cargo fmt --check
printf '%s' '{"schema_version":1,"method":"inspect","subject":{"app_id":"org.example.App","scope":"user"}}' | enzimos-app-permissions
```

Tests use fakes for the flatpak CLI and the portal store. `qualification/real-flatpak.sh`
runs the binary against real libflatpak in a private user installation.
Portal APIs (`portal.inspect` and `portal.change`) are implemented
separately from static sandbox policy; they do not override broad static access.
Store and Settings consume this backend. Portal edits use the provider's
last-writer-wins API, with reviewed-state validation and result readback; the
portal does not offer a cross-client compare-and-swap. Installed portal concurrency
and system-update behavior require integration testing in a disposable system.

## Community

Questions, ideas or something to show? Join the [enzimOS forum](https://forum.enzim.dev).

## License

MIT; see [LICENSE](LICENSE).
