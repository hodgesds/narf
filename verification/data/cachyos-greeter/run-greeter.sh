#!/bin/bash
# SDDM greeter end-to-end over the firmware framebuffer.
#
# Boots NARF the way the P14s Gen 5 boots it (OVMF -> GRUB -> Limine -> NARF,
# `cargo narf smoke cachyos-gate`, row `ro`) on a CachyOS KDE root: systemd,
# graphical.target, SDDM's Wayland greeter under `kwin_wayland --drm`, Plasma.
# The only display is QEMU's ramfb (`-vga none -device ramfb`). OVMF drives
# it as a GOP framebuffer, and NARF has no native driver for it. That is the
# situation on the laptop, whose amdgpu publishes no KMS card, so the only
# DRM card is simpledrm over the boot framebuffer.
#
# PASS: the greeter report (greeter-report.sh, run in the guest) ends in
# `GREETER-VERDICT PASS`, and the screendump shows the greeter.
#
# Outputs, in $GREETER_REPORT (default $GREETER_WORK/report):
#   greeter.png, greeter.ppm, greeter-later.png  QMP screendumps
#   periodic/*.png                               the display every 30 s until then
#   report.txt                                   the guest report
#   serial.log                                   the boot's whole serial console
#   gate.log                                     cachyos-gate's own output
#
#   GREETER_WORK=<dir>         image and gate work tree (default target/cachyos-greeter)
#   GREETER_REPORT=<dir>       where the evidence goes
#   GREETER_SKIP_IMAGE=1       reuse the image built by a previous run
#   GREETER_GATE_ARGS="..."    extra cachyos-gate arguments (e.g. --skip-build)
#   NARF_BUILD_LOCK=<file>     run the gate (build and boot) under flock on <file>
#   GREETER_DEADLINE_SECS=<n>  how long the screendump watcher waits (default 14400)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(git -C "$HERE" rev-parse --show-toplevel)
WORK=${GREETER_WORK:-$ROOT/target/cachyos-greeter}
REPORT=${GREETER_REPORT:-$WORK/report}
IMG="$WORK/root.img"
QMP="$WORK/qmp.sock"
GATE="$WORK/gate"
# What the laptop's CachyOS KDE install has for the greeter: SDDM with
# CachyOS's settings (breeze theme, Wayland greeter under kwin_wayland --drm),
# Plasma, Mesa, and eglinfo for the report.
PACKAGES="sddm plasma-desktop cachyos-kde-settings kwin mesa mesa-utils qt6-wayland"
mkdir -p "$WORK" "$REPORT"

if [ "${GREETER_SKIP_IMAGE:-0}" != 1 ] || [ ! -f "$IMG" ]; then
  CACHYOS_ROOT_WORK="$WORK/image" CACHYOS_ROOT_IMG="$IMG" CACHYOS_ROOT_BTRFS_MIB=16384 \
    CACHYOS_ROOT_PACKAGES="$PACKAGES" CACHYOS_ROOT_HOOK="$HERE/image-hook.sh" \
    bash "$ROOT/verification/data/cachyos-root/REGEN_cachyos_root_image.sh"
fi

# The logged-in shell waits for the guest report, prints it, says the greeter
# is ready (a marker the typed command itself does not contain) and holds the
# VM while the host takes its screendumps.
GATE_CMD='for i in $(seq 1 270); do [ -s /run/narf-greeter/report.txt ] && break; sleep 1; done; cat /run/narf-greeter/report.txt; echo NARF-GREETER-$((6*7))-NOW; sleep 20'
MARKER=NARF-GREETER-42-NOW

rm -f "$QMP" "$REPORT/serial.log" "$REPORT/report.txt"
rm -rf "$REPORT/periodic" "$REPORT"/greeter*.p?m "$REPORT"/greeter*.png
python3 "$HERE/qmp-screendump.py" --qmp "$QMP" --serial-glob "$GATE/logs/*root-ro*.serial.log" \
  --marker "$MARKER" --out "$REPORT" --deadline "${GREETER_DEADLINE_SECS:-14400}" \
  > "$REPORT/screendump.log" 2>&1 &
SHOT_PID=$!
stop_shots() {
  # Signal only a still-running child job; the watcher may have completed
  # long before the gate, and a reaped process id is no longer ours.
  if jobs -pr | grep -qx "$SHOT_PID"; then
    kill "$SHOT_PID" 2> /dev/null || true
  fi
  wait "$SHOT_PID" 2> /dev/null || true
}
trap stop_shots EXIT

LOCK=()
[ -z "${NARF_BUILD_LOCK:-}" ] || LOCK=(flock "$NARF_BUILD_LOCK")
rc=0
# shellcheck disable=SC2086
(cd "$ROOT" && NARF_QEMU_EXTRA="-vga none -device ramfb -qmp unix:$QMP,server=on,wait=off" \
  NARF_GATE_CMD="$GATE_CMD" "${LOCK[@]}" cargo narf smoke cachyos-gate --real-root "$IMG" \
  --work-dir "$GATE" --cases ro ${GREETER_GATE_ARGS:-}) > "$REPORT/gate.log" 2>&1 || rc=$?
echo "run-greeter: cachyos-gate exited $rc"

# The gate has exited and its VM is gone; no later capture can succeed.
stop_shots
trap - EXIT
log=$(ls -1t "$GATE"/logs/*root-ro*.serial.log 2> /dev/null | head -n 1 || true)
[ -z "$log" ] || cp -f "$log" "$REPORT/serial.log"
# The report as the shell printed it: from its first line to the verdict.
if [ -f "$REPORT/serial.log" ]; then
  tr -d '\r' < "$REPORT/serial.log" |
    awk '/^GREETER: kwin_wayland=/ { on = 1 } on { print } /^GREETER-VERDICT/ { if (on) exit }' \
    > "$REPORT/report.txt"
fi
verdict=$(grep -a '^GREETER-VERDICT' "$REPORT/report.txt" 2> /dev/null | tail -n 1 || true)
echo "run-greeter: ${verdict:-GREETER-VERDICT missing}"
echo "run-greeter: screendump: $(ls "$REPORT"/greeter.png 2> /dev/null || echo none)"
echo "run-greeter: evidence in $REPORT"
case "$verdict" in
  "GREETER-VERDICT PASS") [ "$rc" -eq 0 ] && [ -f "$REPORT/greeter.png" ] ;;
  *) exit 1 ;;
esac
