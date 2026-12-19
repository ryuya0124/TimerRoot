#!/system/bin/sh
# BZK6-only handoff after TimerRoot's kernel-context UID 0 helper. Reuse the
# bundled DFRoot-derived module and bootstrap instead of invoking ksud ourselves.
# The app remains blocked until the PTY handoff and this bootstrap are
# validated together on the exact BZK6 build.

if test "${1:-}" = --load-module; then
    test "$#" -eq 3 || exit 9
    KO=$2
    TARGET=$3
    printf 'module child: entering private mount namespace\n'
    /system/bin/mount -o rslave none / || exit 10
    if /system/bin/grep -q " shared:" /proc/self/mountinfo; then exit 11; fi
    /system/bin/mount --bind "$KO" "$TARGET" || exit 12
    printf 'module child: vendor bind ready\n'
    /system/bin/id
    /system/bin/cat /proc/self/attr/current
    exec /vendor/bin/insmod "$TARGET"
fi

PATH=/product/bin:/system/bin:/vendor/bin
export PATH
KO=/data/local/tmp/timer-dfroot-android16-6.12.ko
MANAGER=/data/local/tmp/timer-bzk6-manager
MANAGER_VARIANT=/data/local/tmp/timer-bzk6-manager-variant
DFROOT=/data/user_de/0/com.kpgc.timerroot
PREFS="$DFROOT/shared_prefs/timerroot.xml"
PROOF=/data/local/tmp/root-proof.txt
LOG=/data/local/tmp/timer-dfroot-handoff.log
EXPECTED_KERNEL=6.12.69-android16-6-p342046c-abogkiS948QOPS1BZK6-4k
EXPECTED_KO=20943ea98f3999271fe1125048b06fc8bacd8631c067995068d5736e18b9e927

exec >"$LOG" 2>&1
fail() {
    printf 'handoff failed: %s\n' "$*"
    {
        /system/bin/id
        printf 'KSU_LATELOAD_RC=1\n'
    } >"$PROOF"
    exit 1
}

test "$(/system/bin/id -u)" = 0 || fail 'UID 0 required'
test "$(/system/bin/uname -r)" = "$EXPECTED_KERNEL" || fail 'kernel mismatch'
test -f "$KO" || fail 'DFRoot module missing'
SUM=$(/system/bin/sha256sum "$KO") || fail 'module hash unavailable'
test "${SUM%% *}" = "$EXPECTED_KO" || fail 'module hash mismatch'
test -x "$DFROOT/bootstrap" || fail 'TimerRoot bootstrap missing'
test -x "$DFROOT/ksud" || fail 'TimerRoot daemon missing'
test -r "$MANAGER" || fail 'TimerRoot manager selection missing'
SELECTED=$(/system/bin/cat "$MANAGER") || fail 'cannot read TimerRoot manager'
test -r "$MANAGER_VARIANT" || fail 'TimerRoot manager variant missing'
BACKEND=$(/system/bin/cat "$MANAGER_VARIANT") || fail 'cannot read TimerRoot manager variant'
case "$BACKEND" in
    'com.rifsxd.ksunext#uapi5')
        test "$SELECTED" != me.weishu.kernelsu || fail 'Next UAPI 5 manager selection mismatch'
        EXPECTED_DAEMON=a0e33f2a6f0710781f40925f3d2fdb16f5e515523242a96c41cd8aca95224425 ;;
    com.rifsxd.ksunext)
        test "$SELECTED" != me.weishu.kernelsu || fail 'Next manager selection mismatch'
        EXPECTED_DAEMON=ba2b3e8ba56911ee1a93c695fd95695d70502ec5b8af325c146de4d10909f74e ;;
    me.weishu.kernelsu)
        test "$SELECTED" = me.weishu.kernelsu || fail 'KernelSU manager selection mismatch'
        EXPECTED_DAEMON=ab76887f0e45cf68ed886897950493fad6a131693820eec55f6c58ebc355fe95 ;;
    *) fail 'unsupported manager for this BZK6 handoff' ;;
esac
test ! -e /dev/df || fail 'DFRoot module was already triggered this boot'

TARGET=
for candidate in /vendor/lib64/libbinderdebug.so \
                 /vendor/lib64/libstagefrighthw.so \
                 /vendor/lib64/libstagefright_aidl_bufferpool2.so; do
    if test -f "$candidate"; then TARGET=$candidate; break; fi
done
test -n "$TARGET" || fail 'no DFRoot vendor target'

# DFRoot's original exploit stages these module bytes in a vendor-labeled
# page-cache target. Here the already-root kernel helper isolates a bind mount
# and invokes the same vendor insmod and module. No partition is written.
/system/bin/unshare -m /system/bin/sh "$0" --load-module "$KO" "$TARGET" &
CHILD=$!
printf 'DFRoot module launch pid=%s target=%s\n' "$CHILD" "$TARGET"

READY=0
for attempt in $(/system/bin/seq 1 1800); do
    if test -e /dev/dfm6; then READY=1; break; fi
    if test -e /dev/dfme0 || test -e /dev/dfme1 || test -e /dev/dfme2; then
        break
    fi
    # Samsung may deny new execs in this kernel-context helper after loading
    # the module. Stop polling if sleep is denied instead of spinning rapidly.
    /system/bin/sleep 0.1 2>/dev/null || break
done

if test "$READY" != 1; then
    fail 'DFRoot bootstrap did not report ksud success'
fi

# Before the Samsung-policy module loads, the UID-0 kernel-context helper
# cannot open DFRoot's private CE/DE files. Check the manager and daemon only
# after the module reports a successful bootstrap.
# The bootstrap must contain the /data/media sehash guard. The same policy
# blocks reading it before module initialization, even though test -x passes.
/system/bin/grep -aq 'security.sehash' "$DFROOT/bootstrap" || fail 'DFRoot bootstrap needs media-cache update'
DF_SELECTED=$(/system/bin/sed -n 's/.*name="su_manager">\([^<]*\)<.*/\1/p' "$PREFS" | /system/bin/head -n 1)
test -n "$DF_SELECTED" || fail 'DFRoot manager selection unavailable after module load'
test "$SELECTED" = "$DF_SELECTED" || fail 'TimerRoot and DFRoot manager selections differ'
SUM=$(/system/bin/sha256sum "$DFROOT/ksud") || fail 'DFRoot daemon hash unavailable after module load'
test "${SUM%% *}" = "$EXPECTED_DAEMON" || fail 'DFRoot daemon does not match manager'
# Samsung may deny writes by this kernel-context helper after the module
# starts. The native parent verifies the live KernelSU control API directly;
# a proof file is not required for successful handoff.
exit 0
