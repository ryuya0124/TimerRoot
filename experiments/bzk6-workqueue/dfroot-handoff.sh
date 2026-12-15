#!/system/bin/sh
# BZK6-only handoff after TimerRoot's kernel-context UID 0 helper. Reuse the
# installed DFRoot module and bootstrap instead of invoking ksud ourselves.
# This path remains blocked by the app until the worklist race is fixed.

PATH=/product/bin:/system/bin:/vendor/bin
export PATH
KO=/data/local/tmp/timer-dfroot-android16-6.12.ko
MANAGER=/data/local/tmp/timer-bzk6-manager
DFROOT=/data/user_de/0/df.root
PREFS="$DFROOT/shared_prefs/dfroot.xml"
PROOF=/data/local/tmp/root-proof.txt
LOG=/data/local/tmp/timer-dfroot-handoff.log
EXPECTED_KERNEL=6.12.69-android16-6-p342046c-abogkiS948QOPS1BZK6-4k
EXPECTED_KO=236b82afee477091542a6334ac79a635a1f46374ec447b763f6648998370ed1c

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
test -x "$DFROOT/bootstrap" || fail 'DFRoot bootstrap missing'
test -x "$DFROOT/ksud" || fail 'DFRoot daemon missing'
test -r "$PREFS" || fail 'DFRoot preferences missing'
test -r "$MANAGER" || fail 'TimerRoot manager selection missing'
SELECTED=$(/system/bin/cat "$MANAGER") || fail 'cannot read TimerRoot manager'
DF_SELECTED=$(/system/bin/sed -n 's/.*name="su_manager">\([^<]*\)<.*/\1/p' "$PREFS" | /system/bin/head -n 1)
test -n "$DF_SELECTED" || fail 'DFRoot manager selection missing'
test "$SELECTED" = "$DF_SELECTED" || fail 'TimerRoot and DFRoot manager selections differ'
case "$SELECTED" in
    com.rifsxd.ksunext)
        EXPECTED_DAEMON=fa15ff4226cf972396810f7d2d949c817b9dc459e2cf12793cc7a161c0f58c59 ;;
    me.weishu.kernelsu)
        EXPECTED_DAEMON=ab76887f0e45cf68ed886897950493fad6a131693820eec55f6c58ebc355fe95 ;;
    *) fail 'unsupported manager for this BZK6 handoff' ;;
esac
SUM=$(/system/bin/sha256sum "$DFROOT/ksud") || fail 'DFRoot daemon hash unavailable'
test "${SUM%% *}" = "$EXPECTED_DAEMON" || fail 'DFRoot daemon does not match manager'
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
/system/bin/unshare -m /system/bin/sh -c '
    /system/bin/mount -o rslave none / || exit 10
    if /system/bin/grep -q " shared:" /proc/self/mountinfo; then exit 11; fi
    /system/bin/mount --bind "$1" "$2" || exit 12
    printf %s u:r:vendor_modprobe:s0 > /proc/self/attr/exec || exit 13
    exec /vendor/bin/insmod "$2"
' dfroot-handoff "$KO" "$TARGET" &
CHILD=$!
printf 'DFRoot module launch pid=%s target=%s\n' "$CHILD" "$TARGET"

READY=0
for attempt in $(/system/bin/seq 1 300); do
    if test -e /dev/dfm6; then READY=1; break; fi
    if test -e /dev/dfme0 || test -e /dev/dfme1 || test -e /dev/dfme2; then
        break
    fi
    /system/bin/sleep 0.1
done

if test "$READY" != 1; then
    fail 'DFRoot bootstrap did not report ksud success'
fi
{
    /system/bin/id
    /system/bin/cat /proc/self/attr/current
    printf '\nKSU_LATELOAD_RC=0\nROOT_SHELL_OK\nKERNELSU_LIVE\n'
} >"$PROOF" || fail 'could not record KernelSU proof'
printf 'DFRoot bootstrap reported ksud success\n'
