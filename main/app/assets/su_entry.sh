#!/system/bin/sh
# su entry for KernelSU-family LKMs.
#
# Reference: legacy root_stage v1.6:
#   - v1.6 relies on the kernel su_compat hooks (no real su file on disk)
#   - it patches the Termux su wrapper search list to include /system_ext/bin/su
#
# This script does not install a real su binary.  /system/bin/su is resolved
# by the in-kernel sucompat hook to the authorized ksud userspace.
set -u
D=/data/local/tmp/magic
ADB=/data/adb
TS=/data/data/com.termux/files/usr/bin/su
PATH=/data/adb/ksu/bin:/system/bin:/system/xbin:/system_ext/bin
export PATH

echo "SU_ENTRY_BEGIN"
[ "$(id -u 2>/dev/null || echo 1)" = "0" ] || {
    echo "SU_ENTRY_FAIL=not_root"
    exit 1
}

# The kernel hook needs a usable ksud target.
if [ ! -x "$ADB/ksud" ]; then
    echo "SU_ENTRY_FAIL=ksud_missing"
    exit 2
fi

# No real su file: keep it that way (PMX v1.6 behavior).
if [ -e /system/bin/su ] || [ -L /system/bin/su ]; then
    echo "SU_ENTRY_REAL_SU=$(ls -l /system/bin/su 2>/dev/null | tr '\n' ' ')"
else
    echo "SU_ENTRY_REAL_SU=absent"
fi

# Patch Termux's shell wrapper so its search list also tries /system_ext/bin/su.
if [ -f "$TS" ]; then
    if grep -q '/system_ext/bin/su' "$TS" 2>/dev/null; then
        echo "SU_ENTRY_TERMUX=already_patched"
    else
        cp -p "$TS" "$TS.magicroot.bak" 2>/dev/null || true
        awk '
        /^for p in \/debug_ramdisk\/su / {
            print "for p in /system_ext/bin/su /debug_ramdisk/su /sbin/su /system/sbin/su /system/bin/su /system/xbin/su /su/bin/su /magisk/.core/bin/su";
            next;
        }
        { print }
        ' "$TS" > "$TS.magicroot.tmp" 2>/dev/null || true
        if [ -s "$TS.magicroot.tmp" ] &&
           cat "$TS.magicroot.tmp" > "$TS" 2>/dev/null; then
            rm -f "$TS.magicroot.tmp"
            echo "SU_ENTRY_TERMUX=patched"
        else
            rm -f "$TS.magicroot.tmp"
            echo "SU_ENTRY_TERMUX=patch_failed"
        fi
    fi
    echo "SU_ENTRY_TERMUX_LINE=$(grep -n 'for p in' "$TS" 2>/dev/null | head -1)"
else
    echo "SU_ENTRY_TERMUX=not_installed"
fi

# Kernel sucompat should now resolve /system/bin/su without a real file.
SU_UID=$(timeout 8 /system/bin/su -c 'id -u' 2>/dev/null | tr -d '\r\n')
case "$SU_UID" in
    0) echo "SU_ENTRY=kernel_sucompat uid=0" ; exit 0 ;;
    '') echo "SU_ENTRY=kernel_sucompat uid=unknown" ; exit 1 ;;
    *) echo "SU_ENTRY=kernel_sucompat uid=$SU_UID" ; exit 1 ;;
esac
