#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: 2026 NARF contributors
# Linux userspace/DRM interface credits: see LICENSES.md#linux-kernel-credits.
# NARF's isolated desktop checks follow verification/data/cachyos-greeter/
# and verification/data/musl-demo/REGEN_amd_gl_rootfs.sh in
# https://github.com/hodgesds/narf at a236a144a.

# Run from the logged-in desktop, with its own session bus and display.
# Every Chromium invocation uses a new profile under the private output dir.
set -uo pipefail
umask 077

if (( EUID == 0 )); then
    echo 'desktop-check: run as the logged-in desktop user' >&2
    exit 2
fi
for tool in timeout busctl mktemp; do
    command -v "$tool" >/dev/null || { echo "desktop-check: missing $tool" >&2; exit 2; }
done
browser=${CHROMIUM_BIN:-/usr/lib/chromium/chromium}
[[ -x $browser ]] || { echo "desktop-check: missing $browser" >&2; exit 2; }
out=$(mktemp -d "${TMPDIR:-/tmp}/narf-desktop.XXXXXXXX") || exit 2
failures=0
printf 'desktop-check: evidence %s\n' "$out"
uname -a > "$out/kernel.txt"
cat /proc/cmdline >> "$out/kernel.txt"
printf 'case\texit\tresult\n' > "$out/results.tsv"

check() {
    local name=$1 marker=$2 rc
    shift 2
    timeout --kill-after=3s 30s "$@" > "$out/$name.out" 2> "$out/$name.err"
    rc=$?
    if (( rc == 0 )) && grep -Fq -- "$marker" "$out/$name.out"; then
        printf '%s\t%s\tPASS\n' "$name" "$rc" | tee -a "$out/results.tsv"
    else
        printf '%s\t%s\tFAIL\n' "$name" "$rc" | tee -a "$out/results.tsv"
        failures=$((failures + 1))
    fi
}

check portal 'u ' busctl --user get-property \
    org.freedesktop.portal.Desktop /org/freedesktop/portal/desktop \
    org.freedesktop.portal.OpenURI version

cat > "$out/canvas.html" <<'HTML'
<!doctype html><html><body>WAITING<script>
try {
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = 8;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#00ff00';
  ctx.fillRect(0, 0, 8, 8);
  const pixel = Array.from(ctx.getImageData(3, 3, 1, 1).data);
  if (pixel.join(',') !== '0,255,0,255') throw Error('canvas readback: ' + pixel);
  document.body.textContent = 'NARF-DESKTOP-JS-CANVAS-PASS';
} catch (error) {
  document.body.textContent = 'NARF-DESKTOP-FAIL: ' + error;
}
</script></body></html>
HTML

# --disable-gpu is a comparison case only; the first case uses the default
# graphics path. Sandboxing and credential-store settings stay enabled.
common=(--headless --lang=en-US --no-first-run --no-default-browser-check --enable-logging=stderr
    --virtual-time-budget=3000 --dump-dom)
check chromium-default '<body>NARF-DESKTOP-JS-CANVAS-PASS' \
    "$browser" "${common[@]}" --user-data-dir="$out/profile-default" "file://$out/canvas.html"
check chromium-software '<body>NARF-DESKTOP-JS-CANVAS-PASS' \
    "$browser" "${common[@]}" --disable-gpu --user-data-dir="$out/profile-software" "file://$out/canvas.html"
check chromium-newtab '<title>New Tab</title>' "$browser" "${common[@]}" --allow-chrome-scheme-url \
    --user-data-dir="$out/profile-newtab" chrome://newtab/
if grep -Fq 'Requested load of chrome://newtab/ for incorrect profile type.' "$out/chromium-newtab.err"; then
    # The installed Chromium also logs this during a successful Linux
    # new-tab load. Keep the evidence; it is not itself a failed navigation.
    printf 'chromium-newtab-profile\t0\tNOTICE\n' | tee -a "$out/results.tsv"
fi

# An optional local fixture URL exercises navigation and network-service I/O.
# It must serve the canvas fixture above, including its expected body marker.
if [[ -n ${NARF_DESKTOP_URL:-} ]]; then
    check chromium-network '<body>NARF-DESKTOP-JS-CANVAS-PASS' \
        "$browser" "${common[@]}" --user-data-dir="$out/profile-network" "$NARF_DESKTOP_URL"
fi

if [[ -n ${NARF_DESKTOP_VIDEO_PAGE:-} ]]; then
    cp -- "$NARF_DESKTOP_VIDEO_PAGE" "$out/video.html" || exit 2
    check chromium-video '<body>NARF-DESKTOP-VIDEO-PASS' \
        "$browser" "${common[@]}" --virtual-time-budget=5000 --disable-gpu \
        --disable-accelerated-video-decode --user-data-dir="$out/profile-video" "file://$out/video.html"
fi

journalctl --user -b --no-pager -u xdg-desktop-portal.service \
    -u plasma-xdg-desktop-portal-kde.service > "$out/portal-journal.txt" 2>&1 || true
printf 'desktop-check: %s failure(s); evidence %s\n' "$failures" "$out"
(( failures == 0 ))
