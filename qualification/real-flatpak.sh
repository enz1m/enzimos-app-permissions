#!/bin/bash
# SPDX-License-Identifier: MIT
# Usage: real-flatpak.sh BINARY WORKDIR
set -euo pipefail
binary=$(realpath "$1"); work=$(realpath "$2")
[[ -d $work && -z $(ls -A "$work") ]] || { echo "WORKDIR must be an empty directory" >&2; exit 2; }
cd "$work"
user() {
    env -i HOME="$work/home" XDG_RUNTIME_DIR="$work/run" PATH=/usr/bin \
        FLATPAK_CONFIG_DIR="$work/config" FLATPAK_SYSTEM_DIR="$work/system" "$@"
}
system_fixture() {
    user env FLATPAK_USER_DIR="$work/system" FLATPAK_SYSTEM_DIR="$work/empty-system" flatpak "$@"
}
call() { printf '%s' "$1" | user "$binary"; }
field() { python3 -c "import json,sys; r=json.loads(sys.stdin.read().splitlines()[-1]); print(eval(sys.argv[1]))" "$1"; }
fail() { echo "FAIL $*" >&2; exit 1; }

mkdir -m 700 home run config
mkdir -p rt/files/bin app/files/bin app/export
printf '[Runtime]\nname=dev.enzim.TestRuntime\nruntime=dev.enzim.TestRuntime/x86_64/1\nsdk=dev.enzim.TestRuntime/x86_64/1\n' > rt/metadata
echo x > rt/files/bin/marker
printf '[Application]\nname=dev.enzim.Test\nruntime=dev.enzim.TestRuntime/x86_64/1\nsdk=dev.enzim.TestRuntime/x86_64/1\ncommand=hello\n\n[Context]\nshared=network;\n\n[Build]\nfinish-args-done=true\n' > app/metadata
printf '#!/bin/sh\necho hello\n' > app/files/bin/hello && chmod +x app/files/bin/hello
user flatpak build-export --runtime --files=files repo rt 1 >/dev/null
user flatpak build-export repo app stable >/dev/null
user flatpak remote-add --user --no-gpg-verify local "file://$work/repo"

review=$(call '{"schema_version":1,"method":"install.review","app_id":"dev.enzim.Test","remote":"local"}')
[[ $(field 'r["result"]["status"]' <<<"$review") == review-required ]] || fail install review
# Populate a separate installation as a user so the system fixture needs no privileges.
sed -i 's@/1$@/system-only@' rt/metadata
user flatpak build-export --runtime --files=files system-repo rt system-only >/dev/null
system_fixture remote-add --user --no-gpg-verify fixture "file://$work/system-repo"
system_fixture install --user --noninteractive fixture dev.enzim.TestRuntime//system-only >/dev/null
mkdir -p sysrt/files/bin sysrt/export
cp app/files/bin/hello sysrt/files/bin/
sed -e 's/^name=.*/name=dev.enzim.TestSystemRuntime/' -e 's@/1$@/system-only@' app/metadata > sysrt/metadata
user flatpak build-export repo sysrt master >/dev/null
sysreview=$(call '{"schema_version":1,"method":"install.review","app_id":"dev.enzim.TestSystemRuntime","remote":"local","branch":"master"}')
[[ $(field 'r["result"]["plan"]["operations"][0]["ref"]' <<<"$sysreview") == app/dev.enzim.TestSystemRuntime/x86_64/master ]] || fail system runtime review
sed -i 's@/system-only$@/missing@' sysrt/metadata
user flatpak build-export repo sysrt master >/dev/null
sysreview=$(call '{"schema_version":1,"method":"install.review","app_id":"dev.enzim.TestSystemRuntime","remote":"local","branch":"master"}' || true)
[[ $(field 'r.get("reason")' <<<"$sysreview") == runtime-unavailable ]] || fail missing runtime reason
token=$(field 'r["result"]["plan"]["review_token"]' <<<"$review")
stale=$(call '{"schema_version":1,"method":"install.confirm","app_id":"dev.enzim.Test","remote":"local","review_token":"'"$(printf '0%.0s' {1..64})"'","changes":[]}' || true)
[[ $(field 'r["ok"]' <<<"$stale") == False ]] && ! user flatpak info --user dev.enzim.Test >/dev/null 2>&1 || fail stale review deployed
installed=$(call '{"schema_version":1,"method":"install.confirm","stream":true,"app_id":"dev.enzim.Test","remote":"local","review_token":"'"$token"'","changes":[{"category":"shared","value":"network","allow":false}]}')
[[ $(field 'r["result"]["status"]' <<<"$installed") == installed ]] || fail install
grep -q '"event":"install.progress"' <<<"$installed" || fail install progress
user flatpak override --user --show dev.enzim.Test | grep -qx 'shared=!network;' || fail restriction written

sed -i 's/^shared=network;$/shared=network;ipc;/' app/metadata && echo v2 > app/files/bin/version
user flatpak build-export repo app stable >/dev/null
review=$(call '{"schema_version":1,"method":"update.review","app_id":"dev.enzim.Test","remote":"local"}')
[[ $(field 'r["result"]["plan"]["permission_additions"][0]["requested"]' <<<"$review") == ipc ]] || fail update consent
token=$(field 'r["result"]["plan"]["review_token"]' <<<"$review")
repo_config=home/.local/share/flatpak/repo/config
cp "$repo_config" config.saved && sed -i '/^min-free-space/d; /^\[core\]$/a min-free-space-size=9999999GB' "$repo_config"
full=$(call '{"schema_version":1,"method":"update.confirm","app_id":"dev.enzim.Test","remote":"local","review_token":"'"$token"'","changes":[]}')
[[ $(field 'r["result"]["status"], r["result"]["reason"]' <<<"$full") == *installation-failed*out-of-space* ]] || fail "full disk reason: $full"
cp config.saved "$repo_config"
updated=$(call '{"schema_version":1,"method":"update.confirm","app_id":"dev.enzim.Test","remote":"local","review_token":"'"$token"'","changes":[{"category":"shared","value":"ipc","allow":false}]}')
[[ $(field 'r["result"]["status"]' <<<"$updated") == updated ]] || fail update
inspect=$(call '{"schema_version":1,"method":"inspect","subject":{"app_id":"dev.enzim.Test","scope":"user"}}')
[[ $(field 'r["result"]["sources"][3]["policy"]["Context"]["shared"]' <<<"$inspect") == *'!ipc;'* ]] || fail update restriction
echo PASS real libflatpak review, install, update and override readback
