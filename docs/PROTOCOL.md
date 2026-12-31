# Shared permissions protocol v1

Native executable `enzimos-app-permissions` accepts exactly one bounded JSON
request on stdin and returns one final JSON response. The executable runs as
the current user. Flatpak and its system helper enforce deployment authority. Callers
must supervise it with cancellation and an overall deadline/output bound.

`schema_version: 1` is required. Responses have `ok` and `result`, or `error`.
A refusal may add `reason`, one fixed code (`runtime-unavailable`,
`app-not-found`, `remote-not-found`, `repository-unreachable`,
`untrusted-source`, `needs-newer-flatpak`, `invalid-data`, `out-of-space`,
`not-authorized`, `not-allowed-here`, `timed-out`, `app-not-resolved`, `installed-source-changed`,
`not-installed`, `review-stale`, `review-incomplete`). It is derived from the
GError domain and code or a fixed refusal, never from a message, path or URL.
`not-allowed-here` means that the system accepts the request only from the local
desktop session. The full reason of a refusal or failure goes to stderr.

| Method | Fields | Result |
| --- | --- | --- |
| `inspect` | `subject: {app_id, scope: user or system}` | commit, metadata, Flatpak computed context, four source layers, review token, limitations |
| `toggle` | subject, review_token, change | reversible per-app denial with the same readback as `apply` |
| `apply` | subject, review_token, changes, optional reset | verified new snapshot or explicit readback unavailable |
| `portal.inspect` | app_id | only that app's remembered grants, available/absent/too-large tables, review token |
| `install.review` | app_id, configured user remote name, optional branch/arch | resolved app/runtime commit and metadata plan; aborted before deployment |
| `install.confirm` | app_id, remote, optional branch/arch, review_token, changes | re-resolved exact plan, restrictions saved before deployment, installed commit readback |
| `update.review` | app_id, remote, optional installation | resolved update plan and permission changes |
| `update.confirm` | app_id, remote, optional installation, review_token, changes | re-resolved update plan, retained restrictions, and installed commit readback |
| `portal.change` | app_id, review_token, table, resource, values | modified grant and readback; values null resets only this app's grant |

For `toggle`, supply one edit using the denial form of the value. Setting
`allow` to false moves any prior per-app user entry into the corresponding
`X-enzim` group in the same override file. Setting it to true removes that
denial and restores the entry or inherits policy if there was none.

An override edit is `{category, value, allow}`. Supported categories are
`shared`, `sockets`, `devices`, `features`, `filesystems`, `session_bus`,
`system_bus`, `environment`, `persistent` (additions only). Bus values use
`well.known.Name=talk` or `=own`; deny removes talk/own access. Environment grants
use `NAME=value`, revocation uses `NAME`. Values are validated;
filesystem modes are retained. Unknown metadata/groups remain visible, read-only.
No blanket request allows arbitrary CLI options. System-wide policy cannot be written. Subject scope identifies the installed copy;
user overrides can be edited for either installation scope. System overrides apply
only to system-installed apps; source entries report applicability. Irrelevant
system layers report `status: not-applicable` rather than requiring a system bus
or inventing an empty policy.

`flatpak_computed_context` is explicitly Flatpak's `info --show-permissions`
context, not an independently synthesized complete runtime access model. Show
its runtime/conditional caveat. Source layers are evidence, not a substitute for
Flatpak's merge implementation. User review tokens are optimistic consistency
checks, not cryptographic authentication against another same-UID process.
Concurrent workers serialize inspect, token comparison and the user override
write on an exclusive lock in `$XDG_RUNTIME_DIR`; without it writes are refused.

Static and portal reads are independent: unavailable portal inspection does not
turn grants into denials or prevent inspecting static policy. Portal resource
metadata and other applications' permission mappings never leave this worker.
Only an existing app/resource grant is editable; reset invokes DeletePermission,
never Delete. Existing broad static host/device/audio/socket access can bypass
portal-specific consent. Avoid a misleading microphone switch when PulseAudio
already provides direct access.

A table listing more than 128 resources (or an oversized resource ID) reports
`status: too-large` and contributes no grants; the other tables are still read.

Portal yes/no edits are limited to recognized table semantics. Location accuracy,
document grants and unrecognized formats are read-only. Static edits take effect
when the user restarts the app.

Installation consent binds the full resolved libflatpak transaction, not a
standalone remote metadata query. Each app/runtime commit, complete metadata,
remote URL/collection/signature properties (including each dependency remote)
and source override layer contributes to the
review token. Confirmation resolves again and refuses changed plans. The token
does not cover confirmation edits, so they may only add restrictions
(`allow: false`), as for updates. User policy
restrictions are written before deployment; a failed installation may leave these
restrictions in place, which the response reports explicitly. No automatic policy
rollback can overwrite a newer user edit. The requested app must be in the plan;
unknown operation types and missing commits fail closed.

Like `flatpak install --user`, transactions use the system installations as
dependency sources, so an app from a remote that carries no runtimes resolves
against a runtime already deployed system-wide. A review that fails before the
plan resolves is a refusal with a `reason`, never a result. Install `branch` and
`arch` default to the remote's default branch (else `stable`) and the machine's
arch; the Store names them for a reinstall from a removal record. They are plain
ref components; updates refuse them and keep the installed ref.

The worker links to native libflatpak. Store starts independently and can
report a missing worker or unavailable Flatpak installation.


For `install.confirm` and `update.confirm`, optional `stream: true` emits
newline-delimited progress frames before the final response. Frames carry
`schema_version`, `event` (`install.progress` or `update.progress`), `ref`,
`package`, `packages`, and `operation_percent`. Progress is
libflatpak operation progress, not an ETA; only the final verified reply means
installation succeeded. Consumers bound the entire stream, keep cancellation
active and do not mistake a partial progress frame for success. At most 101
frames are emitted per operation. The worker cancels a confirmation after 300 s
without transaction signals while an operation is downloading; once its download
reaches 100% (deploy, triggers, prune) only the 6 h overall bound applies. With streaming
absent/false there is exactly one response.

## Reviewed updates

`update.review` / `update.confirm` accept the same explicit app_id/remote,
review_token/changes/stream fields as installation. The optional
`installation` is `user` by default or `system` to target a system-installed
app. Updates use one unambiguous installed ref, branch and origin. System
updates require Flatpak’s system-helper authorization. Install operations
accept only the user installation.
The plan binds old application/dependency commits and original metadata, resolved
new commits and source identities, and current override layers. Added declared
permissions, removed denials, mode increases and opaque/conditional changes set
`requires_consent`. Unchanged or clearly reduced known access does not. This is
a conservative declaration comparison; Flatpak still owns effective context.

Confirmation always re-resolves and checks the exact token, including for an
unchanged/no-op update. Permission edits during update may only add restrictions;
existing restrictions remain. Success requires actual installed commit readback.
Progress uses update.progress. Final status is updated; failed/partial deployment
is not a success or rollback. `installation-failed` carries the fixed `reason`
of the package that failed, or null. Plans can have no operations when already current,
and the response identifies the installed baseline, token, and `no_update`.

## New access

`access.compare` takes `apps`, up to 256 pairs `{"previous": text, "current": text}`
of declared metadata, and changes nothing. `added` in the result holds one list
of `[category, value]` for each pair, in the same order: what the current
metadata gives the app that the previous one did not. It is the comparison
behind `permission_additions`, without what stays inside the app's own data.
The desktop uses it to tell each person once what updates changed.
