# Installed desktop checks

Run `bash verification/data/cachyos-desktop/desktop-check.sh` from a logged-in
CachyOS desktop, first under Linux and then under the candidate NARF kernel.
It checks the desktop portal's OpenURI version, Chromium JavaScript and canvas
readback with default graphics and software rendering, and new-tab navigation.
The optional `NARF_DESKTOP_URL` tests a local HTTP fixture serving the same
canvas page. `CHROMIUM_BIN` selects the browser executable.

To check software video fallback, generate an owned green VP9 clip as a
self-contained HTML page (requires FFmpeg with libvpx on the generating host):

```sh
python3 verification/data/cachyos-desktop/make-video-fixture.py target/narf-desktop-video.html
NARF_DESKTOP_VIDEO_PAGE="$PWD/target/narf-desktop-video.html" bash verification/data/cachyos-desktop/desktop-check.sh
```

The page can be copied to the test machine without FFmpeg. The check explicitly
disables accelerated video decoding and verifies a decoded frame's pixels.

Each run creates a private directory beneath `${TMPDIR:-/tmp}` and prints its
path. It contains a result table, browser output, portal journal and disposable
profiles. Existing browser profiles and wallet settings are untouched. Remove
that directory after collecting the evidence. The script leaves the browser's
sandbox enabled and requires a normal desktop user.

These checks establish browser and portal functionality. Headless canvas success
does not establish native GPU acceleration, correct desktop window presentation
or VCN hardware video support. Compare Linux and NARF results before treating a
warning as a kernel regression. The installed Chromium can log "incorrect
profile type" during a successful Linux new-tab load. A wallet disabled in
`kwalletrc` also exits 255 under Linux. Phoenix currently publishes no VCN media queue.

For a silent video or a browser window that cannot load pages, leave Firefox
playing the video and run this from the desktop terminal:

```sh
python3 verification/data/cachyos-desktop/collect-desktop.py --probe-browser --software-comparison
```

The collector first saves the active PipeWire sink, mute/volume, stream routing,
ALSA mixer controls and two PCM snapshots, plus portal and audio service logs.
It then opens disposable Chromium profiles with local JavaScript/canvas and
public HTTP/HTTPS tabs at `example.com`, comparing default graphics with software
rendering. Each browser run is bounded to 35 seconds; desktop service queries
are bounded too. It records page titles through Chromium's loopback debugging
endpoint and saves startup/network logs. It does not inspect an existing profile
or change audio settings. Use `--headless` for a separate headless comparison;
that cannot establish window presentation.

Evidence is private and persists under `target/desktop-repro/live-desktop-*` so
it survives a reboot. Run the same command under Linux for comparison. Browser
results marked INCOMPLETE need inspection: DNS, a redirect or the external
network can fail independently of the kernel. Sound-card detection and absence
of a playback error do not establish that an audible stream reached a speaker.

For requests that stay pending or a desktop that later freezes, capture the
existing processes while the terminal still responds:

```sh
sudo python3 verification/data/cachyos-desktop/capture-hang.py
```

This starts no browser or test workload. It saves two snapshots of Chromium and
compositor thread states, blocked syscall registers, available kernel wait sites,
epoll/eventfd/socket descriptors, network counters and the recent kernel journal.
It reads procfs and invokes read-only system diagnostic commands; it does not
open a browser profile or cache. Kernel stack and syscall access may require
root. With sudo it selects the invoking user's processes and returns ownership
of the private evidence directory to that user. `--uid` selects another desktop
user; `--pid` restricts collection to explicit process IDs. Each snapshot has a
20-second bound and each system command an 8-second bound; errors and timeouts
are recorded. The snapshots are under `target/desktop-repro/kernel-hang-*`.
They include socket addresses and syscall register values; keep them private.
NARF's procfs stack describes known wait sites, rather than a full unwound stack.

Run the focused kernel regression suite in the default release profile with
a memory bound on a systemd host:

```sh
CARGO_BUILD_JOBS=1 systemd-run --user --scope -p MemoryMax=12G -p MemorySwapMax=0 \
  cargo narf test test --arch=x86_64 --kernel-tests-only \
  --subsystem drivers/gpu/phoenix-kms,drivers/gpu/phoenix-boot,drivers/gpu/drm/fb_legacy,drivers/gpu/drm/rdna2_fb,bus/msi,bus/module-pci,drivers/wireless/ath11k
```

Run large builds sequentially on memory-constrained hosts. `CARGO_BUILD_JOBS`
limits concurrency per invocation. The subsystem filter
selects test execution; all kernel-test crates are still compiled. On the
27 GiB laptop, one Realtek debug compiler reached 17.1 GiB and exhausted host
memory even with one build job. The cgroup bounds the entire build and VM;
hitting its limit stops the check. Default debug validation needs more memory
or separate compiler settings for that unrelated test crate.

The physical laptop rerun must also exercise KWin cursors, Chromium window
presentation and navigation over Wi-Fi. Collect `journalctl -k -b` after that
run. The repaired failures were KWin's 24/32-pixel AR24 framebuffer creation,
Phoenix's self-clearing RLC safe-mode command being mistaken for a failed
write, and ath11k using CPU vector numbers as AMD-Vi MSI remapping data.
Check for the original `ADDFB2 refused InvalidDimensions`, `Phoenix readback`
at `0x2a600`, `phoenix GFX gate GfxOff(Control)`, and Wi-Fi requester
`02:00.0` `IO_PAGE_FAULT` messages. Their absence and successful desktop use
require a candidate hardware boot; VM checks cannot validate these devices.
