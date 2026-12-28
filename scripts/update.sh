#!/bin/sh
# Brings airlock's VM up to date. Stale renderers are the realistic risk, so:
#  - guest packages (MuPDF, LibreOffice, ...) are rebuilt with Alpine's
#    current security fixes, every time;
#  - the guest kernel moves to the newest 6.1 LTS release (checksums signed
#    by kernel.org, verified with GPG), Firecracker to its newest release,
#    and the Alpine base to its newest point release (published checksums);
#  - the YARA malware signatures move to YARA-Forge's newest release (its
#    published SHA-256 digest).
# The working version is kept aside; the full regression suite must pass,
# otherwise it is restored untouched. On success an installed copy
# (scripts/install.sh) is updated too.
#
# Runs from a source checkout, or from the update kit that scripts/install.sh
# puts in <prefix>/lib/airlock/kit: then only official servers are needed
# (Alpine, kernel.org, Firecracker's releases) and no tools beyond what
# airlock itself needs; the build happens in a throwaway Alpine build root.
#
#   scripts/update.sh            update
#   scripts/update.sh --check    only show what is out of date
#   scripts/update.sh --rollback go back to the version before the last update
#   scripts/update.sh --status   machine-readable check for the app (key=value),
#                                also cached in build/update-status
#   scripts/update.sh --verify   only check that every download airlock uses
#                                and would update to verifies (exit 1 if not;
#                                needs no airlock binary: the daily canary)
set -eu
cd "$(dirname "$0")/.."
MODE=update
case "${1:-}" in
    "") ;;
    --check) MODE=check ;;
    --status) MODE=status ;;
    --rollback) MODE=rollback ;;
    --verify) MODE=verify ;;
    *) echo "usage: $0 [--check|--status|--verify|--rollback]" >&2; exit 2 ;;
esac
PREV=build/previous
LOG=build/update.log
die() { echo "error: $*" >&2; exit 1; }
. scripts/verify.sh
# Pins are plain "NAME=value" lines (not e.g. "NAME=$NAME cmd").
pin() { sed -n "s/^$1=\([A-Za-z0-9.]*\)\$/\1/p" scripts/bootstrap.sh | head -1; }
setpin() { sed -i "s|^$1=[A-Za-z0-9.]*\$|$1=$2|" scripts/bootstrap.sh; }
installed() { [ -d "$HOME/.local/lib/airlock" ] && [ -x "$HOME/.local/bin/airlock" ]; }
# put SRC DEST: replace atomically (running VMs keep their copy).
put() { cp --reflink=auto --sparse=always "$1" "$2.new" && mv -f "$2.new" "$2"; }

if [ -f .airlock-kit ]; then
    # Update kit inside an install: <prefix>/lib/airlock/kit.
    KIT=1
    LIB=$(cd .. && pwd)
    AIRLOCK=$(cd ../../.. && pwd)/bin/airlock
    ROOTFS=$LIB/rootfs.ext4
    INFO=$LIB/rootfs.info
else
    KIT=0
    AIRLOCK=host/target/release/airlock
    ROOTFS=build/rootfs.ext4
    INFO=build/rootfs.info
fi
# The AppImage carries its own CLI (not in <prefix>/bin).
[ -n "${AIRLOCK_CLI:-}" ] && AIRLOCK=$AIRLOCK_CLI
[ "$MODE" = verify ] || [ -x "$AIRLOCK" ] || die "airlock binary not found at $AIRLOCK"

# Kit: the new VM goes live only now, after it passed the regression suite.
deploy() {
    put vendor/bin/firecracker "$LIB/firecracker"
    put vendor/bin/vmlinux-airlock "$LIB/vmlinux"
    put build/rootfs.ext4 "$LIB/rootfs.ext4"
    put build/rootfs.info "$LIB/rootfs.info"
}

# Kit: drop the large build leftovers (the Alpine build root stays as a cache).
tidy() {
    rm -rf build/guestroot build/guestroot.tar build/rootfs.ext4 build/kernel build/tests vendor/dl/kernel/linux-*.tar.xz
}

restore() {
    [ -f "$PREV/bootstrap.sh" ] || die "nothing to roll back to"
    cp "$PREV/bootstrap.sh" scripts/bootstrap.sh
    cp "$PREV/firecracker" "$PREV/vmlinux-airlock" vendor/bin/
    cp "$PREV/vmlinux-airlock.stamp" vendor/bin/ 2>/dev/null || rm -f vendor/bin/vmlinux-airlock.stamp
    if [ "$KIT" = 1 ]; then
        put vendor/bin/firecracker "$LIB/firecracker"
        put vendor/bin/vmlinux-airlock "$LIB/vmlinux"
        put "$PREV/rootfs.ext4" "$LIB/rootfs.ext4"
        [ ! -f "$PREV/rootfs.info" ] || put "$PREV/rootfs.info" "$LIB/rootfs.info"
        tidy
    else
        put "$PREV/rootfs.ext4" build/rootfs.ext4
        [ ! -f "$PREV/rootfs.info" ] || cp "$PREV/rootfs.info" build/rootfs.info
        if installed; then scripts/install.sh >/dev/null 2>&1; fi
    fi
}

if [ "$MODE" = rollback ]; then
    restore
    echo "rolled back to the version from before the last update"
    exit 0
fi

# Guest packages with a newer version in Alpine's index: "name old new".
outdated_packages() {
    [ -f "$INFO" ] || return 0
    branch=v$(pin ALPINE_VERSION | cut -d. -f1,2)
    for repo in main community; do
        curl -fsS -m 120 "https://dl-cdn.alpinelinux.org/alpine/$branch/$repo/x86_64/APKINDEX.tar.gz" | python3 -I -c '
import io, sys, tarfile
idx = tarfile.open(fileobj=io.BytesIO(sys.stdin.buffer.read())).extractfile("APKINDEX").read().decode()
for block in idx.split("\n\n"):
    f = dict(l.split(":", 1) for l in block.splitlines() if ":" in l)
    if "P" in f and "V" in f:
        print(f["P"], f["V"])'
    done | python3 -I -c '
import sys
latest = dict(l.split() for l in sys.stdin if len(l.split()) == 2)
for line in open(sys.argv[1]):
    p = line.strip().rsplit("-", 2)
    if len(p) == 3 and p[0] in latest and latest[p[0]] != p[1] + "-" + p[2]:
        print(p[0], p[1] + "-" + p[2], latest[p[0]])' "$INFO"
}

# --- what is the newest of everything? ----------------------------------------
[ "$MODE" = status ] || echo "==> Checking upstream versions"
KV=$(curl -fsS -m 30 https://www.kernel.org/releases.json | python3 -I -c '
import json, sys
v = [r["version"] for r in json.load(sys.stdin)["releases"] if r["version"].startswith("6.1.")]
print(v[0] if v else "")')
FCV=$(curl -fsS -m 30 https://api.github.com/repos/firecracker-microvm/firecracker/releases/latest | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["tag_name"])')
AV=$(curl -fsS -m 30 "https://dl-cdn.alpinelinux.org/alpine/v$(pin ALPINE_VERSION | cut -d. -f1,2)/releases/x86_64/latest-releases.yaml" |
    sed -n 's/^ *file: alpine-minirootfs-\(.*\)-x86_64.tar.gz$/\1/p' | head -1)
# Newest YARA-Forge rule package and its digest ("<tag> <sha256>").
YARA_LATEST=$(curl -fsS -m 30 https://api.github.com/repos/YARAHQ/yara-forge/releases/latest | python3 -I -c '
import json, sys
r = json.load(sys.stdin)
d = [a.get("digest") or "" for a in r["assets"] if a["name"] == "yara-forge-rules-core.zip"]
if d and d[0].startswith("sha256:"):
    print(r["tag_name"], d[0][7:])')
YV=${YARA_LATEST%% *}
STABLE=$(curl -fsS -m 30 https://alpinelinux.org/releases.json | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["latest_stable"].lstrip("v"))' || true)
[ -n "$KV" ] && [ -n "$FCV" ] && [ -n "$AV" ] && [ -n "$YV" ] || die "could not read upstream versions"

# --- verify: what airlock uses now and what it would update to ----------------
# Every check, every time (not only when a version changed).
same() { [ "$1" = "$(pin "$2")" ] && pin "$3"; }
VERIFIED=1
verify_kernel "$KV" "$(same "$KV" KERNEL_VERSION KERNEL_SHA256)" &&
    verify_firecracker "$FCV" "$(same "$FCV" FC_VERSION FC_SHA256)" &&
    verify_alpine "$AV" "$(same "$AV" ALPINE_VERSION ALPINE_SHA256)" &&
    verify_rules "$(pin YARA_RULES_VERSION)" "$(pin YARA_RULES_SHA256)" "$YV" "${YARA_LATEST#* }" || VERIFIED=0
if [ "$MODE" = verify ]; then
    echo "   newest: kernel $KV, Firecracker $FCV, Alpine $AV, YARA-Forge $YV"
    [ "$VERIFIED" = 1 ] || die "$VERIFY_ERR ($VERIFY_KIND)"
    echo "ok all downloads verify"
    exit 0
fi

PKGS=$(outdated_packages) || die "could not read Alpine's package index"
NPKG=$(printf '%s' "$PKGS" | grep -c . || true)
BUILT=$(sed -n 's/^built //p' "$INFO" 2>/dev/null || echo 0)
AGE=$(( ($(date +%s) - ${BUILT:-0}) / 86400 ))
# A newer airlock (AppImage) brings new viewer features: its kit differs
# from the one the installed image was built from.
KITV=$(cat .vm-version 2>/dev/null || true)
BUILT_KIT=$(sed -n 's/^kit //p' "$INFO" 2>/dev/null | head -1)
VIEWER_NEW=0
[ -z "$KITV" ] || [ "$KITV" = "$BUILT_KIT" ] || VIEWER_NEW=1

# Leftovers of a first-time setup by an older airlock (several GB): cleared
# when no update is running (an update holds this lock while it builds).
if [ "$KIT" = 1 ] && [ "$MODE" = status ] && command -v flock >/dev/null && flock -n build/.update.lock true 2>/dev/null; then
    tidy
fi

# The previous version is kept for a week after an update (rollback), then
# deleted: it is a whole second VM image (about 1.2 GB).
if [ "$KIT" = 1 ] && [ -d "$PREV" ] && [ -n "$(find "$PREV" -maxdepth 0 -mtime +7 2>/dev/null)" ]; then
    rm -rf "$PREV"
fi

# Known-malware fingerprints (MalwareBazaar): refreshed with every daily
# check, next to the VM image; a failed download keeps the current list.
if [ "$MODE" = status ] || [ "$MODE" = update ]; then
    # In the background: the full list takes minutes, and the app waits for
    # this script's answer.
    sh scripts/known-malware.sh "$(dirname "$ROOTFS")" auto </dev/null >/dev/null 2>&1 &
    sh scripts/clamav-db.sh "$(dirname "$ROOTFS")" >/dev/null 2>&1 || true
fi

if [ "$MODE" = status ]; then
    avail=0
    [ "$KV" = "$(pin KERNEL_VERSION)" ] && [ "$FCV" = "$(pin FC_VERSION)" ] && [ "$AV" = "$(pin ALPINE_VERSION)" ] && [ "$YV" = "$(pin YARA_RULES_VERSION)" ] && [ "$NPKG" = 0 ] && [ "$VIEWER_NEW" = 0 ] || avail=1
    {
        echo "checked=$(date +%s)"
        echo "available=$avail"
        echo "kernel=$(pin KERNEL_VERSION) $KV"
        echo "firecracker=$(pin FC_VERSION) $FCV"
        echo "alpine=$(pin ALPINE_VERSION) $AV"
        echo "rules=$(pin YARA_RULES_VERSION) $YV"
        echo "image_age_days=$AGE"
        echo "packages=$NPKG"
        if [ "$VERIFIED" = 1 ]; then echo "verify=ok"; else echo "verify=$VERIFY_KIND $VERIFY_ERR"; fi
        # What an update would install: an update that failed is not retried
        # automatically until this changes (or a day passed).
        echo "target=$(printf '%s\n' "$KV $FCV $AV $YV ${KITV:-}" "$PKGS" | sha256sum | cut -c1-16)"
        [ "$VIEWER_NEW" = 0 ] || echo "viewer=${BUILT_KIT:-old} $KITV"
        # The renderers first: they are what a document attacks.
        printf '%s\n' "$PKGS" | grep . | sort -k1,1 | awk '{k = ($1 ~ /^(mupdf|libreoffice|quickjs|python3|py3-oletools|musl)/) ? 0 : 1; print k, $0}' |
            sort -s -k1,1n | head -30 | cut -d' ' -f2- | sed 's/^/pkg=/'
    } | tee build/update-status.new
    mv -f build/update-status.new build/update-status
    exit 0
fi

changes=0
show() { # name current latest
    if [ "$2" = "$3" ]; then echo "   $1: $2 (newest)"; else echo "   $1: $2 -> $3"; changes=$((changes + 1)); fi
}
show "guest kernel (6.1 LTS)" "$(pin KERNEL_VERSION)" "$KV"
show "Firecracker" "$(pin FC_VERSION)" "$FCV"
show "Alpine base" "$(pin ALPINE_VERSION)" "$AV"
show "malware signatures (YARA-Forge)" "$(pin YARA_RULES_VERSION)" "$YV"
[ "$VIEWER_NEW" = 0 ] || show "airlock viewer (new features from the app)" "${BUILT_KIT:-old}" "$KITV"
if [ "$NPKG" = 0 ]; then
    echo "   guest packages: all current"
else
    echo "   guest packages: $NPKG with newer versions"
    printf '%s\n' "$PKGS" | head -8 | awk '{print "      " $1 " " $2 " -> " $3}'
fi
case "$(pin ALPINE_VERSION)" in
    "$STABLE".*|"") ;;
    *) echo "   note: Alpine $STABLE is out; moving branch is a manual step (ALPINE_VERSION in scripts/bootstrap.sh)" ;;
esac
if [ "$VERIFIED" = 1 ]; then echo "   downloads: all verify"; else echo "   downloads: NOT verified: $VERIFY_ERR"; fi
"$AIRLOCK" doctor 2>&1 | awk '/guest image (built|is)|image age/ {print; keep = /warn/; next} keep {print; keep = 0}' 
[ "$MODE" = check ] && exit 0

# --- nothing is touched unless every download verified ------------------------
if [ "$VERIFIED" != 1 ]; then
    case $VERIFY_KIND in
        changed) die "$VERIFY_ERR. Nothing was installed: a changed download is never used." ;;
        *) die "could not verify the update: $VERIFY_ERR. Nothing was changed; airlock tries again later." ;;
    esac
fi

# --- keep the working version, then build and test the new one ---------------
echo "==> Keeping the current version in $PREV"
rm -rf "$PREV" && mkdir -p "$PREV"
cp scripts/bootstrap.sh vendor/bin/firecracker vendor/bin/vmlinux-airlock "$PREV/"
cp vendor/bin/vmlinux-airlock.stamp "$PREV/" 2>/dev/null || true
cp --reflink=auto --sparse=always "$ROOTFS" "$PREV/rootfs.ext4"
cp "$INFO" "$PREV/rootfs.info" 2>/dev/null || true

[ "$KV" = "$(pin KERNEL_VERSION)" ] || { setpin KERNEL_VERSION "$KV"; setpin KERNEL_SHA256 "$KSHA"; }
[ "$FCV" = "$(pin FC_VERSION)" ] || { setpin FC_VERSION "$FCV"; setpin FC_SHA256 "$FSHA"; setpin FC_CONFIG_SHA256 "$CSHA"; }
[ "$AV" = "$(pin ALPINE_VERSION)" ] || { setpin ALPINE_VERSION "$AV"; setpin ALPINE_SHA256 "$ASHA"; }
[ "$YV" = "$(pin YARA_RULES_VERSION)" ] || { setpin YARA_RULES_VERSION "$YV"; setpin YARA_RULES_SHA256 "${YARA_LATEST#* }"; }

echo "==> Rebuilding and running the regression suite (log: $LOG)"
if [ "$KIT" = 1 ]; then
    # Test the new VM with the installed airlock (AIRLOCK_HOME: use the kit's build).
    build() { AIRLOCK="$AIRLOCK" AIRLOCK_HOME="$PWD" scripts/bootstrap.sh --vm-only --tests; }
else
    build() { scripts/bootstrap.sh --tests; }
fi
# The app's progress view reads the build as it happens (AIRLOCK_PROGRESS).
rc=0
if [ "${AIRLOCK_PROGRESS:-}" = 1 ]; then
    export AIRLOCK_PROGRESS
    rm -f build/.build-rc
    { build 2>&1 || echo $? > build/.build-rc; } | tee "$LOG"
    [ ! -f build/.build-rc ] || { rc=$(cat build/.build-rc); rm -f build/.build-rc; }
else
    build >"$LOG" 2>&1 || rc=$?
fi
if [ "$rc" != 0 ]; then
    restore
    tail -15 "$LOG" >&2
    die "the new version failed its checks; the previous version is back in place (full log: $LOG)"
fi

[ "$KIT" = 0 ] || deploy
echo "==> Updated"
if [ -f "$PREV/rootfs.info" ]; then
    # Renderers and the parts an exploit would go through.
    for p in mupdf-tools libreoffice-common quickjs python3 py3-oletools musl; do
        old=$(grep "^$p-[0-9]" "$PREV/rootfs.info" | head -1)
        new=$(grep "^$p-[0-9]" build/rootfs.info | head -1)
        [ "$old" = "$new" ] || echo "   $old -> $new"
    done
    old=$(grep '^rules ' "$PREV/rootfs.info" | cut -d' ' -f2); new=$(grep '^rules ' build/rootfs.info | cut -d' ' -f2)
    [ "$old" = "$new" ] || echo "   malware signatures: ${old:-none} -> $new"
    n=$(cat "$PREV/rootfs.info" build/rootfs.info | grep -v '^built\|^rules ' | sort | uniq -u | sed 's/-[0-9].*//' | sort -u | wc -l)
    echo "   $n guest package(s) changed in total"
fi
if [ "$KIT" = 1 ]; then
    tidy
    echo "   installed airlock updated"
else
    [ "$changes" = 0 ] || echo "   pins in scripts/bootstrap.sh changed — commit them"
    if installed; then
        scripts/install.sh >/dev/null 2>&1 && echo "   installed copy updated"
    fi
fi
echo "   undo: $0 --rollback"
