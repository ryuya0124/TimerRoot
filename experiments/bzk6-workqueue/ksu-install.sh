#!/system/bin/sh
# Invoked only by the BZK6 kernel-context UMH proof path. The bind mount is
# made in a child mount namespace and never changes a system partition.

KSUD=/data/local/tmp/ksud-s25u-kdp
MANAGER_FILE=/data/local/tmp/timer-bzk6-manager
STAGED=/data/local/tmp/.ksud-stage
LOG=/data/local/tmp/ksu-install.log
PROOF=/data/local/tmp/root-proof.txt
EXPECTED_KERNEL=6.12.69-android16-6-p342046c-abogkiS948QOPS1BZK6-4k

PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/vendor/bin:/vendor/xbin
HOME=/data/local/tmp
TMPDIR=/data/local/tmp
ANDROID_DATA=/data
ANDROID_ROOT=/system
export PATH HOME TMPDIR ANDROID_DATA ANDROID_ROOT
exec >"$LOG" 2>&1

fail() {
    echo "KSU_INSTALL_FAILED: $*"
    exit 1
}

echo "start uid=$(/system/bin/id -u) ctx=$(/system/bin/cat /proc/self/attr/current 2>/dev/null)"
[ "$(/system/bin/id -u)" = 0 ] || fail "helper is not uid 0"
[ "$(/system/bin/uname -r)" = "$EXPECTED_KERNEL" ] || fail "unexpected kernel"
[ -f "$MANAGER_FILE" ] || fail "manager selection missing"
MANAGER=$(/system/bin/cat "$MANAGER_FILE") || fail "read manager selection"
case "$MANAGER" in
    com.rifsxd.ksunext)
        WANT=fa15ff4226cf972396810f7d2d949c817b9dc459e2cf12793cc7a161c0f58c59 ;;
    me.weishu.kernelsu)
        WANT=ab76887f0e45cf68ed886897950493fad6a131693820eec55f6c58ebc355fe95 ;;
    *) fail "unsupported manager selection" ;;
esac
[ -f "$KSUD" ] || fail "ksud missing"
GOT=$(/system/bin/sha256sum "$KSUD" 2>/dev/null)
GOT=${GOT%% *}
[ "$GOT" = "$WANT" ] || fail "ksud hash mismatch"
/system/bin/chmod 0755 "$KSUD" || fail "chmod ksud"
[ -d /data/adb ] || fail "/data/adb missing"
# The pinned Samsung loader expects bootstrap to copy its exact daemon to
# this path before late-load; it then renames the copy into /data/adb/ksud.
/system/bin/rm -f "$STAGED" || fail "remove old daemon stage"
/system/bin/cp "$KSUD" "$STAGED" || fail "copy daemon stage"
/system/bin/chown 0:0 "$STAGED" || fail "chown daemon stage"
/system/bin/chmod 0700 "$STAGED" || fail "chmod daemon stage"
STAGED_HASH=$(/system/bin/sha256sum "$STAGED" 2>/dev/null)
[ "${STAGED_HASH%% *}" = "$WANT" ] || fail "daemon stage hash mismatch"
(/system/bin/cat /proc/self/status | /system/bin/grep '^Cap') || true

# Keep the original knob open so the shell can restore it even if KernelSU
# changes its SELinux domain before the nested loader exits.
ORIG=$(/system/bin/cat /proc/sys/kernel/kptr_restrict) || fail "read kptr_restrict"
case "$ORIG" in 0|1|2) ;; *) fail "invalid kptr_restrict" ;; esac
exec 4>/proc/sys/kernel/kptr_restrict || fail "open kptr_restrict"
printf '1\n' >&4 || fail "set kptr_restrict"

# The proof descriptor stays open while ksud changes kernel policy.
umask 022
exec 3>"$PROOF" || fail "open proof"
/system/bin/id >&3 || fail "record identity"
printf 'context=' >&3
/system/bin/cat /proc/self/attr/current >&3 2>/dev/null || fail "record context"
echo >&3

/system/bin/unshare -m /system/bin/sh -c '
    # Toybox unshare keeps shared mount propagation. Make the entire tree
    # slave first so the logcat bind cannot propagate to other namespaces.
    /system/bin/mount -o rslave none / || exit 10
    if /system/bin/grep -q " shared:" /proc/self/mountinfo; then
        echo "mount propagation still shared"
        exit 12
    fi
    echo "mount propagation isolated"
    /system/bin/mount --bind "$1" /system/bin/logcat || exit 11
    echo "private bind ready"
    # The loader and its daemon must not inherit the script log descriptor.
    # A command substitution also keeps its pipe open while the daemon runs.
    /system/bin/logcat late-load --allow-shell \
        --kmi android16-6.12 \
        --package-name "$2" \
        </dev/null >/dev/null 2>&1 3>&- 4>&-
    RC=$?
    echo "loader child rc=$RC"
    exit "$RC"
' ksu-loader "$KSUD" "$MANAGER"
RC=$?
echo "loader_rc=$RC"
(/system/bin/dmesg | /system/bin/tail -n 120) 2>&1 || true
printf '%s\n' "$ORIG" >&4 || echo "kptr_restrict restore failed"
exec 4>&-
echo "KSU_LATELOAD_RC=$RC" >&3
[ "$RC" -eq 0 ] || fail "ksud late-load failed"

echo ROOT_SHELL_OK >&3
echo KERNELSU_LIVE >&3
exec 3>&-
echo KSU_INSTALL_OK
