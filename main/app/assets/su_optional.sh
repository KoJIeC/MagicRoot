#!/system/bin/sh
# su compatibility layer.
#
# Why this is not just `su -M` + overlay:
#   1. `su -M` mounts in the global namespace; app processes are forked from
#      zygote's private mount namespace and often cannot see that mount.
#   2. HONOR/Qualcomm kernels mount /data as case-insensitive-capable f2fs.
#      overlayfs rejects such a filesystem as upperdir with EINVAL:
#        "case-insensitive capable filesystem ... not supported"
#      A tmpfs upper/work is case-sensitive and works.
#
# This script therefore enters zygote's namespace with a setns helper, mounts
# a per-namespace tmpfs, puts a `su` wrapper into its upper layer, and mounts
# that over /system/bin. /system/bin is in the app default PATH. The wrapper
# execs the native KernelSU su directly, so it does not recurse.
set -u
MODE="${1:-}"
D=/data/local/tmp/magic
ADB=/data/adb
NATIVE="$ADB/ksu/bin/su"
KSUD="$ADB/ksud"
BASE="$ADB/magicroot/su-wrapper"
WRAPPER="$BASE/bin/su"
STATE="$BASE/state"
HELPER="$D/su_overlay_helper"
PATH=/system/bin:/system/xbin:/system_ext/bin
export PATH

root_check() {
    [ "$(id -u 2>/dev/null || echo 1)" = "0" ] || {
        echo "SU_OPTIONAL_FAIL=not_root"
        exit 1
    }
}

mount_ns() {
    pid="$1"; shift
    [ -x "$HELPER" ] || return 1
    "$HELPER" "$pid" "$@"
}

all_pids() {
    {
        echo 1
        pidof zygote64 2>/dev/null || true
        pidof zygote 2>/dev/null || true
    } | awk 'NF && !seen[$1]++ { print $1 }'
}

write_wrapper() {
    mkdir -p "$BASE/bin" "$BASE/overlay" || return 1
    # Use the tiny su_forward, not the native ksud binary.  The wrapper execs
    # /system/bin/su; KernelSU's sucompat hook must see that exact path.  A real
    # native-su copy under /system/bin bypasses the hook and is rejected by
    # SELinux for some app domains.
    if [ -x "$D/su_forward" ]; then
        cp -f "$D/su_forward" "$WRAPPER" 2>/dev/null || true
    fi
    if [ ! -s "$WRAPPER" ]; then
        printf '%s\n' '#!/system/bin/sh' \
            'exec /system/bin/su "$@"' > "$WRAPPER" || return 1
    fi
    chmod 755 "$WRAPPER" "$BASE/bin" "$BASE" 2>/dev/null || true
    chown 0:0 "$WRAPPER" "$BASE/bin" "$BASE" 2>/dev/null || true
}

label_wrapper() {
    label=$(ls -Zd /system_ext/bin 2>/dev/null | awk '{print $1}')
    case "$label" in
        u:object_r:*:s0)
            chcon "$label" "$BASE" "$BASE/bin" "$WRAPPER" 2>/dev/null || true
            ;;
        *)
            echo "SU_OPTIONAL_WARN=no_system_label"
            ;;
    esac
    return 0
}

enable_one() {
    mode="$1"; target="$2"
    ok=0
    zygote_seen=0
    zygote_ok=0
    for pid in $(all_pids); do
        [ "$pid" = "1" ] || zygote_seen=1
        case "$mode" in
            bind)
                if mount_ns "$pid" bind "$WRAPPER" "$target"; then
                    ok=1
                    [ "$pid" = "1" ] || zygote_ok=1
                    echo "SU_OPTIONAL_MOUNT=bind pid=$pid target=$target"
                    echo "$pid|bind|$target|" >> "$STATE"
                fi
                ;;
            overlay)
                odir="$BASE/overlay/$pid"
                # The helper creates a tmpfs at odir, copies the wrapper into
                # odir/upper/su, then mounts the overlay over the target.
                if mount_ns "$pid" overlay-tmpfs "$odir" "$target" "$target" "$WRAPPER"; then
                    ok=1
                    [ "$pid" = "1" ] || zygote_ok=1
                    echo "SU_OPTIONAL_MOUNT=overlay pid=$pid target=$target"
                    echo "$pid|overlay|$target|$odir" >> "$STATE"
                fi
                ;;
        esac
    done
    if [ "$zygote_seen" = "1" ]; then
        [ "$zygote_ok" = "1" ]
    else
        [ "$ok" = "1" ]
    fi
}

enable() {
    root_check
    [ -x "$NATIVE" ] || {
        echo "SU_OPTIONAL_FAIL=no_native_su"
        exit 3
    }
    [ -x "$KSUD" ] || {
        echo "SU_OPTIONAL_FAIL=no_ksud"
        exit 4
    }
    [ -x "$HELPER" ] || {
        echo "SU_OPTIONAL_FAIL=no_ns_helper"
        exit 5
    }

    disable >/dev/null 2>&1 || true
    rm -rf "$BASE"
    write_wrapper || {
        echo "SU_OPTIONAL_FAIL=write_wrapper"
        exit 6
    }
    label_wrapper || true
    : > "$STATE" || true

    timeout 15 "$KSUD" feature set su_compat 1 >/dev/null 2>&1 || true
    timeout 15 "$KSUD" debug mark refresh >/dev/null 2>&1 || true

    # Keep /system/bin untouched.  Place the tiny su_forward in a secondary
    # PATH directory and let it exec the real /system/bin/su, so KernelSU's
    # sucompat hook still handles authorization.  A real native-su copy under
    # /system/bin bypasses the hook and is EACCES for some app domains.
    if enable_one overlay /system_ext/bin; then
        echo "SU_OPTIONAL_MODE=overlay-system-ext-bin-tmpfs"
        echo "SU_OPTIONAL_OK"
        echo "SU_OPTIONAL_NOTE=restart apps to enter the updated zygote mount namespace"
        return 0
    fi
    echo "SU_OPTIONAL_WARN=system_ext_bin_overlay_failed"

    # Legacy fallback. These directories are not always on PATH, but older
    # devices may use them.
    for target in /system/xbin; do
        [ -d "$target" ] && [ ! -L "$target" ] || continue
        if enable_one overlay "$target"; then
            echo "SU_OPTIONAL_MODE=overlay-$target-tmpfs"
            echo "SU_OPTIONAL_OK"
            echo "SU_OPTIONAL_NOTE=restart apps to enter the updated zygote mount namespace"
            return 0
        fi
    done

    echo "SU_OPTIONAL_FAIL=no_mountable_target"
    exit 7
}

disable() {
    root_check
    if [ -f "$STATE" ]; then
        while IFS='|' read -r pid mode target root; do
            [ -n "${pid:-}" ] && [ -n "${target:-}" ] || continue
            mount_ns "$pid" umount "$target" "${root:-}" >/dev/null 2>&1 || true
            mount_ns 1 umount "$target" "${root:-}" >/dev/null 2>&1 || true
            echo "SU_OPTIONAL_UNMOUNT=$target"
        done < "$STATE"
    else
        # Only unmount mounts that are demonstrably ours.
        for target in /system/bin /system/bin/su /system_ext/bin /system/xbin; do
            if awk -v t="$target" '$2 == t && ($1 == "magicroot-su" || index($1, "/magicroot/su-wrapper/") == 1) { found=1 } END { exit !found }' /proc/mounts 2>/dev/null; then
                mount_ns 1 umount "$target" >/dev/null 2>&1 || true
                mount_ns "$$" umount "$target" >/dev/null 2>&1 || true
                echo "SU_OPTIONAL_UNMOUNT=$target"
            fi
        done
    fi
    rm -rf "$BASE"
    if [ -x "$KSUD" ]; then
        timeout 15 "$KSUD" feature set su_compat 0 >/dev/null 2>&1 || true
    fi
    echo "SU_OPTIONAL_DISABLED"
}

case "$MODE" in
    enable)
        enable
        ;;
    disable)
        disable
        ;;
    *)
        echo "usage: $0 enable|disable"
        exit 2
        ;;
esac
