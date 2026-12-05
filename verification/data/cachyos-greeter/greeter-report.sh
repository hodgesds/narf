#!/bin/bash
# narf-greeter-report.service: once SDDM's greeter is up, record how it got
# onto the screen. The DRM devices and their parents, the seat logind built
# from them, sddm's log, the card kwin_wayland opened and the renderer Mesa
# gives that card.
#
# The report is written to /run/narf-greeter/report.txt, which the gate's
# logged-in shell prints (run-greeter.sh's NARF_GATE_CMD). It is also written
# to the journal. Its last line is `GREETER-VERDICT PASS` or
# `GREETER-VERDICT FAIL <why>`.
set -u
OUT=/run/narf-greeter
mkdir -p "$OUT"
TMP="$OUT/report.tmp"
: > "$TMP"
say() { printf '%s\n' "$*" >> "$TMP"; }
run() {
  say ""
  say "== $* =="
  timeout 30 "$@" >> "$TMP" 2>&1
  local status=$?
  say "(exit $status)"
  return "$status"
}

# Wait for both processes and allow a settle interval before collecting
# evidence. Process liveness alone does not prove the greeter has drawn.
start=$SECONDS
kwin=
greeter=
while [ $((SECONDS - start)) -lt "${GREETER_WAIT_SECS:-600}" ]; do
  kwin=$(pgrep -x kwin_wayland | head -n 1)
  # comm is cut to 15 characters: sddm-greeter-qt6 is `sddm-greeter-qt`.
  greeter=$(pgrep -x 'sddm-greeter(-qt)?' | head -n 1)
  [ -n "$kwin" ] && [ -n "$greeter" ] && break
  sleep 2
done
waited=$((SECONDS - start))
[ -n "$kwin" ] && [ -n "$greeter" ] && sleep "${GREETER_SETTLE_SECS:-20}"

say "GREETER: kwin_wayland=${kwin:-none} sddm-greeter=${greeter:-none} after ${waited}s"
run systemctl is-active sddm.service graphical.target
run systemctl --failed --no-legend --no-pager
run ls -l /sys/class/drm /dev/dri
for dev in /sys/class/drm/*/device; do
  say ""
  say "== $dev -> $(readlink -f "$dev") =="
  cat "$dev/uevent" >> "$TMP" 2>&1
done
run udevadm info --query=property --property=TAGS,CURRENT_TAGS,ID_PATH,ID_FOR_SEAT /dev/dri/card0
run loginctl seat-status seat0 --no-pager
run loginctl show-seat seat0 -p CanGraphical -p CanTTY -p ActiveSession
say ""
say "== journalctl -b -u sddm (tail) =="
journalctl -b -u sddm.service --no-pager 2>&1 | tail -n 60 >> "$TMP"

card=
if [ -n "$kwin" ]; then
  run cat /proc/"$kwin"/cmdline
  say ""
  say "== DRM files kwin_wayland ($kwin) holds =="
  for fd in /proc/"$kwin"/fd/*; do
    target=$(readlink "$fd" 2>/dev/null) || continue
    case "$target" in
      /dev/dri/*)
        say "$fd -> $target"
        case "$target" in /dev/dri/card*) card=${card:-$target} ;; esac
        ;;
    esac
  done
  say "KWIN-CARD: ${card:-none}"
fi
# Ask the running compositor which outputs and renderer it actually uses.
# An independent GBM display can fail even while KWin's surfaceless llvmpipe
# context works; it is diagnostic evidence, not the output-acceptance gate.
say ""
say "== KWin supportInformation =="
support_status=1
enabled_outputs=0
if [ -n "$kwin" ]; then
  uid=$(awk '/^Uid:/ { print $2; exit }' /proc/"$kwin"/status)
  gid=$(awk '/^Gid:/ { print $2; exit }' /proc/"$kwin"/status)
  support=$(timeout 30 setpriv --reuid="$uid" --regid="$gid" --clear-groups \
    busctl --address="unix:path=/run/user/$uid/bus" call \
    org.kde.KWin /KWin org.kde.KWin supportInformation 2>&1)
  support_status=$?
  case "$support" in
    's "'*'"')
      support=${support#s \"}
      support=${support%\"}
      printf '%b\n' "$support" > "$OUT/kwin-support.txt"
      cat "$OUT/kwin-support.txt" >> "$TMP"
      enabled_outputs=$(grep -c '^Enabled: 1$' "$OUT/kwin-support.txt" || true)
      ;;
    *) say "$support"; support_status=1 ;;
  esac
fi
say "KWIN-ENABLED-OUTPUTS: $enabled_outputs"
run env EGL_LOG_LEVEL=debug LIBGL_DEBUG=verbose eglinfo -B -p gbm
run journalctl -b _COMM=kwin_wayland --no-pager
for log in /var/lib/sddm/.local/share/sddm/wayland-session.log; do
  say ""
  say "== $log =="
  tail -n 100 "$log" >> "$TMP" 2>&1
done
say ""
say "== journal: renderer / driver lines =="
journalctl -b --no-pager 2>&1 |
  grep -aiE 'OpenGL (vendor|renderer|version) string|llvmpipe|kms_swrast|swrast|simpledrm|MESA-LOADER|kwin|EGL|no outputs' |
  tail -n 30 >> "$TMP"
renderer=$(grep -a -m 1 -E 'OpenGL (core profile )?renderer|Device:|EGL driver name:' "$TMP" | sed 's/^[^:]*: *//')
say "MESA-RENDERER: ${renderer:-unknown}"
say ""
say "== kernel: drm lines =="
dmesg 2>/dev/null | grep -aE 'simpledrm|amdgpu: .*KMS|drm:' | tail -n 20 >> "$TMP"

why=
[ -n "$kwin" ] || why="$why no-kwin_wayland"
[ -n "$greeter" ] || why="$why no-sddm-greeter"
[ -n "$card" ] || why="$why kwin-holds-no-card"
[ "$support_status" -eq 0 ] || why="$why kwin-support-query-failed"
[ "$enabled_outputs" -gt 0 ] || why="$why kwin-no-enabled-output"
systemctl is-failed --quiet sddm.service && why="$why sddm-failed"
if [ -z "$why" ]; then
  say "GREETER-VERDICT PASS"
else
  say "GREETER-VERDICT FAIL$why"
fi
mv -f "$TMP" "$OUT/report.txt"
cat "$OUT/report.txt"
