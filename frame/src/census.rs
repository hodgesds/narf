//! Composition census — the acceptance oracle for configurable
//! drivers (design of record: `narf-configurable-drivers-design.md`
//! §5.2 / §6, lane 1).
//!
//! Frame's boot flow composes the kernel by calling every linked
//! subsystem's `register_initcalls()`; the resulting registry
//! (`narf_init::registered_names`, per stage, in registration order)
//! is exactly the driver set a given build contains. [`capture`]
//! snapshots that set after the full boot init flow and before the
//! kernel-test harness runs any smoke, so a smoke's own registrations
//! (several suites register initcalls for their own purposes) can
//! never pollute the census or make it depend on test order.
//!
//! With `census_dump=1` on the kernel cmdline the snapshot is also
//! printed, one `census: <stage> <name>` line per initcall. That
//! dump is how the recorded baseline below was produced (pre-change
//! main, both arches), and how it is re-derived when a later lane
//! changes composition on purpose.
//!
//! The census fixture asserts the snapshot equals the recorded
//! baseline for this arch, minus the names owned by any driver the
//! build's config left out. Each facade publishes the initcall
//! names its per-driver features selected for this build
//! (`SELECTED_INITCALL_NAMES` in `drivers/net` /
//! `drivers/storage`, each entry gated on exactly the same `cfg`
//! as its registration), so the fixture is per-driver: it is exact
//! for `all`, `minimal`, every group-uniform config, and every
//! hand-written *partial* `"n"` config — a group with some keys
//! `"y"` and some `"n"` expects exactly the `"y"` set (#2929; the
//! group-granular fixture this replaces tripped such configs
//! loudly, expecting the full group set while only the `"y"`
//! drivers had registered). Frame's `drivers-net` /
//! `drivers-storage` features remain the group gates (a group with
//! no `"y"` key at all is never linked, so its whole name set
//! drops out), and `drivers-nvme` gates the standalone `nvme`
//! name — it is tracked apart from the storage group, because a
//! config can select nvme without any storage-facade driver and
//! vice versa.
//!
//! Kernel-test habitat note: the census smokes only run under
//! `kernel-test`, and that feature links `narf-verification`,
//! which depends on the net/storage/nvme facades with default
//! features — so cargo's feature unification re-enables every
//! facade driver in a kernel-test build, whatever the config
//! file said. In that habitat the selected set is always the
//! full set, and this fixture agrees with the snapshot (it
//! cannot observe a partial selection the build did not make).
//! The per-driver tables bite in builds without verification
//! (production `--config` builds, where the build's set IS the
//! file's set). A partial-config kernel-test boot that actually
//! excludes a driver needs verification's three facade deps on
//! `default-features = false` plus cfg-gating for the smokes
//! that use config-gated drivers (e.g. the e1000 smoke) — a
//! follow-up for the config programme, not this lane.
//! `configs/partial-census.toml` is the acceptance case for it.
//!
//! Config `"m"` drivers (design §5.6) are different: the census
//! knows them per driver, from the `modules_load=` kernel argument
//! (see the `MODULE_DRIVERS` table below) — the only in-kernel
//! record of the `"m"` set. A `"m"` driver contributes no built-in
//! feature, so the baseline-derived expectation subtracts its
//! built-in names, and a dedicated smoke asserts it did not
//! register built-in at all (including the group-granular case: a
//! group with only `"m"` keys registered nothing). A second smoke
//! asserts the staged module set equals the loaded module set:
//! every `modules_load=` entry loaded, no module loaded that was
//! not staged. Neither new smoke reads the recorded baseline, so
//! both evaluate independently of the baseline's known-stale state
//! (see the correction note at the table).
//! Habitat: the CI kernel-test invocation —
//! `cargo narf test --features cgroup-all,container` (cargo narf itself
//! adds `kernel-test` + `module-allow-unsigned`), per
//! `.github/workflows/ci.yml`. The baseline is defined w.r.t. that
//! feature set: registrations gated on features it enables (e.g.
//! `narf-filesystem`'s `cgroup` / `cgroup-psi`, reached via frame's
//! `cgroup-all`) ARE part of the baseline, while optional one-off
//! features the test path never enables (e.g. the net facade's
//! `qemu-static-ipv4`, enabled only by QEMU run paths) are not.
//! A capture made without the CI feature set records a different,
//! smaller composition — see the correction note at the baseline
//! table below.

use alloc::vec::Vec;
use core::fmt::Write as _;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

/// Boot-composition snapshot: registered initcall names per stage,
/// in registration (= execution) order.
static SNAPSHOT: IrqSafeSpinLock<Option<[TcbVec<&'static str>; 8]>> = IrqSafeSpinLock::new(None);

/// Snapshot the composed initcall registry. Called once, from the
/// kernel-test entry in `bare_main`, after boot init completes and
/// before the harness runs any smoke.
pub fn capture() {
    let snap: [TcbVec<&'static str>; 8] = core::array::from_fn(|i| {
        narf_init::registered_names(narf_init::Stage::ALL[i])
            .into_iter()
            .collect()
    });
    if narf_boot::args().value("census_dump").is_some() {
        for (i, names) in snap.iter().enumerate() {
            let stage = narf_init::Stage::ALL[i].name();
            for name in names {
                let _ = writeln!(narf_console::Writer, "census: {stage} {name}");
            }
        }
    }
    *SNAPSHOT.lock() = Some(snap);
}

// ── recorded baseline ─────────────────────────────────────────────
//
// Recorded from the pre-change tree (origin/main 0712258a0 plus this
// file's capture code — the only change) via
// `cargo narf test --arch <arch> --subsystem frame --kernel-tests-only`
// with `census_dump=1` on the kernel cmdline and
// `XTASK_QEMU_SERIAL_LOG` keeping the guest stream, 2026-10-26.
// x86_64: two independent boots produced byte-identical censuses.
//
// CORRECTION (2026-10-26, CI run 40372856800): the original capture
// omitted the CI kernel-test feature set (`--features
// cgroup-all,container`), so feature-gated registrations were
// missing from the table: the fs stage recorded 4 names where the
// CI-habitat build composes 6 — `narf-filesystem`'s `cgroupfs-mount`
// (`#[cfg(feature = "cgroup")]`) and `proc-pressure`
// (`#[cfg(feature = "cgroup-psi")]`) follow `procfs-mount`. Both
// registrations and their feature forwarding predate this lane and
// exist identically on pre-change main under the CI invocation;
// the composition did not drift, the capture habitat did. The fs
// entries below are corrected to the CI-habitat recording, and any
// future regeneration must pass the CI feature set (see the module
// header). Every other stage matched CI exactly as recorded.
//
// CORRECTION (2026-10-27, CI run 40423105253 on this branch's
// rebased head 7b89969d1): the baseline predates two merges that
// landed on main after the capture, so three registrations were
// missing from the table — Subsys recorded 151 where the snapshot
// composes 152, and Late recorded 63 where the snapshot composes
// 65. Each delta name is accounted for by a named, already-merged
// PR, verified against the registration sites on main: PR #1075
// (CCID devfs bridge) added `usb-ccid-devfs` at Subsys (between
// `usb-serial-devfs` and `usb-uac`, its registration order in
// `narf-drivers-usb`) and `usb-ccid-supervisor` at Late (directly
// after `usb-hid-supervisor`); PR #1040 (hwmon thresholds/pwm)
// added `hwmon-cooling` at Late (directly after
// `hwmon-sysfs-bridge`, its registration order in
// `narf-drivers-hwmon`). No other stage diverged, and no delta name
// is unaccounted for — the composition did not leak, the recorded
// baseline was stale by exactly those merges. The entries below
// are updated to the verified set; the fixture still asserts
// exact-set, exact-order equality.
//
// CORRECTION (2026-10-28, CI run 40671227858 on this branch's
// rebased head 262e83cf8): the baseline again predates merges
// that landed on main after the 2026-10-27 refresh — Subsys
// recorded 152 where the snapshot composes 154, and Late
// recorded 65 where the snapshot composes 68. Each delta name
// is accounted for by a named, already-merged PR, verified
// against the registration sites on main and the crate call
// order in frame's boot sequence: PR #1144 (WWAN CDC-MBIM)
// added `wwan-usb-mbim` at Subsys (snapshot index 81, directly
// before `ext-fs-factory`; `narf-drivers-wwan` registers it at
// drivers/wwan/src/lib.rs:182, and frame calls that crate after
// media, before the fs factories); PR #1105 (vendor laptop WMI
// surfaces) added `think-lmi` at Subsys (directly after
// `laptop-vendor-drivers` — the platform crate's last Subsys
// registration, drivers/platform/src/lib.rs:289) and
// `wmi-userspace-surfaces` at Late (directly after
// `power-service-wiring` — the platform crate's last Late
// registration, lib.rs:298); PR #1127 (SBS smart battery) added
// `acpi-sbs` at Late (directly before `power-service-wiring`,
// its registration order at lib.rs:204); PR #1137 (RTSX) added
// `rtsx-card-poll` at Late (snapshot index 5, directly before
// `usb-hid-supervisor`; the storage facade registers it at
// drivers/storage/src/lib.rs:111, and frame calls the facade
// after usbpd, before usb) — it is also added to
// STORAGE_GROUP_NAMES below, since the facade owns it. No
// other stage diverged, and no delta name is unaccounted for.
// The entries below are updated to the verified set; the
// fixture still asserts exact-set, exact-order equality.
//
// CORRECTION (2026-10-28, rebase onto origin/main 58642a0ed):
// the baseline again predates merges that landed on main after
// the 2026-10-28 refresh — Subsys recorded 154 where the snapshot
// composes 155, and Device recorded 20 where the snapshot
// composes 21. Each delta name is accounted for by a named,
// already-merged PR, verified against the registration sites on
// main and the crate call order in frame's boot sequence: PR
// #1191 (serial suspend/resume replay, #763; commit 3b46a243a)
// added `usb-serial-pm` at Subsys (directly after
// `usb-serial-devfs`, its registration order in
// `drivers/usb/src/lib.rs`, where it sits between
// `usb-serial-devfs` and `usb-ccid-devfs`); PR #1195 (wifi
// remaining-features; commit b117a2fb2) added `ath11k-ahb` at
// Device (snapshot index 0, directly before `amd-fch-gpio`:
// the wireless crate's `register_initcalls` is called by frame
// unconditionally before the gpio crate's, and no crate called
// earlier registers a Device name, so the wireless Device entry
// opens the stage). The delta was verified three ways: a
// full-tree multiset diff of `narf_init::register` sites between
// the old base and the new tip (exactly these two additions, no
// removals or renames), a register-line diff over every
// registration-site file that changed in the merge range (only
// the same two added lines), and a bare_main call-order diff
// (identical). No other stage diverged, and no delta name is
// unaccounted for. The entries below are updated to the
// verified set; the fixture still asserts exact-set,
// exact-order equality. CI on the rebased head is the judge:
// if the census smoke fails there, this correction is wrong,
// not the snapshot.
//
// CORRECTION (2026-10-31, CI run 41212939162 on this branch's head
// 0395a1333): the baseline again predates merges that landed on main
// after the 2026-10-28 refresh — Subsys recorded 155 where the snapshot
// composes 157, Device recorded 21 where the snapshot composes 22, and
// Late recorded 68 where the snapshot composes 70. Each delta name is
// accounted for by a named, already-merged PR, verified against the
// registration sites on main and the crate call order in frame's boot
// sequence. Correcting the working hypothesis: none of the deltas comes
// from the #1247/#1240/#1234/#1232/#1220 merges — those five add zero
// initcall names, proven by the register-call diff over every file
// changed in the range. All five deltas are October 29 merges that
// landed after the last refresh and before the wave's rebase, which did
// not refresh the baseline: PR #1226 (CDC ECM, commit 253157b5d) added
// `usb-cdc-ecm` at Subsys (directly after `usb-cdc-ncm`, its
// registration order in `drivers/usb/src/lib.rs`); PR #1224 (thermal PM,
// commit 5f6f2b131) added `platform-thermal-pm` at Subsys (directly
// after `acpi-fan`, `drivers/platform/src/lib.rs`); PR #1221 (watchdog,
// commit 6d2885182) added `watchdog/itco` at Device (x86_64-only;
// frame calls the watchdog crate between hwmon and serial, so it slots
// directly before `amd-fch-spi`); PR #1187 (hwmon power providers,
// commit 32e24dd6f) added `hwmon-power-providers` at Late (directly
// after `hwmon-cooling`, `drivers/hwmon/src/lib.rs`); PR #1235 (Intel GT
// bring-up, commit 9f3cb2d06) added `intel-gpu-gt` at Late (directly
// after `intel-gpu-dp-bridge`, `drivers/gpu/src/lib.rs`). The delta was
// verified three ways: a full-tree multiset diff of
// `narf_init::register` sites between the refresh base (58642a0ed) and
// the current tip (exactly four single-line additions, no removals or
// renames), a register-line diff over every registration-site file that
// changed in the merge range (exactly these five additions, the fifth
// being the multi-line watchdog registration), and a bare_main
// call-order diff (identical except the added watchdog crate call). The
// branch itself adds no names (the site diff between its base 09349c2e
// and its head is empty). No other stage diverged, and no delta name is
// unaccounted for. The entries below are updated to the verified set;
// the fixture still asserts exact-set, exact-order equality.
//
// CORRECTION (2026-11-03, rebase onto origin/main c3e2bc171): the
// baseline again predates merges that landed on main after the
// 2026-10-31 refresh — Subsys recorded 157 where the snapshot
// composes 160, and Late recorded 70 where the snapshot composes
// 73. Each delta name is accounted for by a named, already-merged
// PR, verified against the registration sites on main and the
// crate call order in frame's boot sequence: PR #1238 (#920,
// commit 1350fc662) added `usb-fp-devfs` at Subsys (directly after
// `usb-ccid-devfs`, its registration order in
// `drivers/usb/src/lib.rs`); PR #1189 (CDC-ACM bundle, merge
// c3e2bc171) added `usb-cdc-acm-devfs` at Subsys (directly after
// `usb-fp-devfs`); PR #1239 (#922, commit 97e566fba) added
// `usb-fp-lifecycle` at Subsys (directly after `usb-msc`);
// PR #1278 (Ethernet Realtek stream, commits 37c71b536/783c6e38f)
// added `rtl8125-phy-firmware` and `rtl8126-phy-firmware` at Late
// (directly after `rtl8127-phy-firmware`, in
// `register_late_firmware_initcalls` order in
// `drivers/net/src/lib.rs` — both are net-group-owned, so they
// join `NET_GROUP_NAMES` below); PR #1344 (#1214, commit
// 82c36d0e8) added `amdgpu-dp-bridge` at Late (directly after
// `amdgpu-usbc`, its registration order in
// `drivers/gpu/src/lib.rs`, under the `amdgpu` feature that the
// default/all build enables). The delta was verified three ways:
// a full-tree multiset diff of all three registration shapes
// (`narf_init::register`, multi-line `register`, and
// `register_with_budget`) between the refresh base (09349c2e)
// and the current tip (exactly these six additions, no removals
// or renames), a per-file ordered register-call diff over every
// registration-site file (only `drivers/usb`, `drivers/net`, and
// `drivers/gpu` changed, each by pure insertion), and a bare_main
// call-order diff (identical). No other stage diverged, and no
// delta name is unaccounted for. The entries below are updated to
// the verified set; the fixture still asserts exact-set,
// exact-order equality. CI on the rebased head is the judge: if
// the census smoke fails there, this correction is wrong, not
// the snapshot.
//
// CORRECTION (2026-11-03, rebase onto origin/main 5d98bfef0): the
// baseline again predates merges that landed on main after the
// c3e2bc171 refresh — Subsys recorded 160 where the snapshot
// composes 163, and no other stage diverged. Each delta name is
// accounted for by a named, already-merged PR, verified against
// the registration sites on main and the crate call order in
// frame's boot sequence: PR #1351 (codex/finish-wifi-drivers,
// commits 1fb8f44aa/517496312) added `rtw88-8821cu-usb-ids` and
// `rtw88-8822bu-usb-ids` at Subsys (directly after `rtw88`, in
// `usb_driver::register` order, called unconditionally from
// `rtw88::register`); PR #1352 (codex/intel-software-next,
// commit 2548f1152) added `fb-intel-lnl-reset-exclusion` at
// Subsys (directly before `fb-amdgpu-handoff-register`, its
// registration order in `fb/src/lib.rs`, under the `intel`
// feature that the default/all build enables). The delta was
// verified three ways: a full-tree multiset diff of all three
// registration shapes (`narf_init::register`, multi-line
// `register`, and `register_with_budget`) between the refresh
// base (629f4f1b) and the current tip (exactly these three
// additions, no removals or renames), a per-file ordered
// register-call diff over every registration-site file (only
// `drivers/wireless` and `fb` changed, each by pure insertion),
// and a bare_main call-order diff (identical). No other stage
// diverged, and no delta name is unaccounted for. The entries
// below are updated to the verified set; the fixture still
// asserts exact-set, exact-order equality. CI on the rebased
// head is the judge: if the census smoke fails there, this
// correction is wrong, not the snapshot.
//
// CORRECTION (2026-11-04, CI run 41797368770 on #1045's rebased head
// 5eb6e634c): the 2026-11-03 refresh placed `rtw88-8821cu-usb-ids`
// and `rtw88-8822bu-usb-ids` directly after `rtw88`, in
// `usb_driver::register` order — but that is registration-site order,
// not snapshot order. Those names are registered during EXECUTION of
// the `rtw88` initcall (drivers/wireless/src/lib.rs registers `rtw88`
// as an initcall whose body calls `rtw88::register()`), and
// `narf_init::register` appends while `run_stage` runs from a
// snapshot, so execution-time registrations land at the TAIL of the
// stage vec, in parent-execution order, and are only visible to
// `capture()` after boot init. The snapshot's first divergence was
// subsys[46] (expected `rtw88-8821cu-usb-ids`, got `rtw89`). The two
// names move to the tail directly after `rtl8xxxu-usb-ids` — the
// other execution-time append whose parent (`rtl8xxxu`) executes
// before `rtw88` — and before the later execution appends (the
// `ipmi`/`itco_wdt` second registrations, `pl011`, and the
// Device-stage `psmouse`). Rule for future refreshes: a name
// registered from an initcall body goes at the tail in parent order,
// never at its registration-site position. No set change: still 163
// Subsys, 268 total.
//
// CORRECTION (2026-11-27, fresh PR onto origin/main 87cdc8955):
// the 2026-11-04 table predates two net-facade additions, so two
// registrations were missing — `aqc1xx` (#1644) directly after
// `cxgb4` and `mlx4` (#2469) directly after `realtek`, both in the
// facade's own `register_initcalls` order
// (`drivers/net/src/lib.rs:163-194` at the tip), and both added to
// `NET_GROUP_NAMES` below. Subsys is now 165, total 270 by this
// table's own count — but the table is KNOWN STALE beyond those two
// names: other registrations merged after 2026-11-04 (btusb/btintel
// bring-up, pwm-lpss, bluetooth-bringup, Nvidia GSP firmware pass,
// and whatever the 2026-11-19→25 module-combined merges registered)
// are NOT in it, so the fixture is expected to fail on the tip
// until the baseline is re-derived from a CI-habitat `census_dump=1`
// capture (two agreeing x86_64 boots, per the header procedure).
// Do NOT hand-patch further entries to chase CI — re-capture from
// the tip tree and replace the table in one follow-up amend.
//
// CORRECTION (2026-12-07, CI run 47738296784 on #2537's merged head
// 2c5e1639): the 2026-11-04 table (plus the 2026-11-27 aqc1xx/mlx4
// additions) predates a month of merges, so the fixture failed on
// the tip for baseline reasons — subsys 165→176, device 22→35,
// late 73→90, fs 6→7, postcore 1→2, early renamed in place. The
// table below is RE-DERIVED from the CI habitat in the one
// follow-up amend the 2026-11-27 note called for (two agreeing
// x86_64 boots on the same head: run 47738296784 kernel-test
// x86_64 — nine agreeing boots in that log — and kernel-test
// (gpu) x86_64 — one agreeing boot, byte-identical executed
// composition), not hand-patched entry by entry. The CI invocation
// does not pass `census_dump=1`, so the snapshot was reconstructed
// from the boots' executed-initcall output plus the seven Subsys
// execution-time tail appends (`rtl8xxxu-usb-ids`,
// `rtw88-8821cu-usb-ids`, `rtw88-8822bu-usb-ids`, `ipmi` and
// `itco_wdt` second registrations, `pl011`, `psmouse`), each
// verified still registered at the tip with the execution-time
// mechanism (registered from an initcall body, so each lands at the
// tail in parent-execution order and never executes). Verified
// three ways: the reconstructed snapshot reproduces the failing
// run's `census-mismatch` lines exactly (counts and first
// divergence per stage); the surviving names keep their relative
// order (the Late firmware-scan reorder is captured directly from
// the executed order); and the delta is NOT a #2537 composition
// change — #2537's own diff (71e78e66...2c5e1639) adds zero
// initcall registrations (`drivers/net/src/lib.rs` only narrows
// two cfg gates with the inactive `*-module-only` features; every
// other register-mentioning change is a comment, a doc, or the
// `capture()` call itself). Per-stage delta: early renames
// `luks-keyfile-provider` → `luks-credential-provider`; postcore
// gains `cpu-idle` first; subsys gains thirteen executed names
// (`usbfs-devfs`, `usb-uvc-suspend`, `usb-uvc-pm`, `usb-ax88179`
// ×2, `usb-lan95xx` ×2, `usb-rndis`, `usb-btusb`, `pwm-fan-dt`,
// `hwmon-spd5118`, `lps0`, `pwm-lpss`) and loses two
// (`acpi-backlight`, retired by #949 in favour of the
// `backlight/*` names; `nvidia-gpu-pci`); fs gains
// `firmware-scan-initramfs`, moved from Late; device gains
// fourteen (`amd-pmc`, `amd-pmf`, `thinkpad-led`,
// `backlight/acpi-video`, `backlight/intel`, `backlight/leds`,
// `backlight/kbd`, `backlight/brightness-keys`,
// `backlight/sysfs`, `leds/class`, `leds/sysfs`,
// `goodix-berlin-i2c`, `smbus-rmi-probe`, `spd5118`) and loses
// `gpu-backlight` (same #949 backlight rework); late gains
// nineteen (`nvme-aer-supervisor`, `sdhci-idle-monitor`,
// `sdhci-card-poll`, `usb-sysfs-root-hubs`, `rfkill-userspace`,
// `leds/worker`, `amdgpu-power-providers`, `simpledrm`,
// `smbus-rmi-attn`, `bluetooth-h5-boot`, `hibernate-resume`,
// `hibernate-e2e`, `power-battery-ac-resume`,
// `acpi-battery-notify`, `cpu-frequency-telemetry`,
// `amdgpu-phoenix-display`, `nvidia-gsp-firmware`,
// `ext4-rootrw-interop`, `sysfs-pci-driver-bindings`) and loses
// two (`usb-ccid-supervisor`, `firmware-scan-initramfs` — moved
// to fs), with `measured-boot` now ahead of the firmware-scan
// group. Total is now 313. The aarch64 baseline is still `None`
// (see below); this re-derivation covers x86_64 only.
//
// CORRECTION (2026-12-08, rebase onto origin/main 7fec687a,
// merge #3159): the 2026-12-07 table predates the sysfs/debugfs
// work, so five Late registrations were missing. Each delta name
// is accounted for by a named, already-merged PR, verified against
// the registration sites on main and the crate call order in
// frame's boot sequence: PR #3159 (sysfs/debugfs gaps) added
// `drm-debugfs` at Late (directly after `drm-devfs-bridge`, its
// registration order in `drivers/gpu/src/lib.rs`, unconditional)
// and, in `power/src/lib.rs`'s `register_initcalls`,
// `acpi-sysfs-tables` (directly after `acpi-battery-enum`),
// `power-runtime-sysfs`, `pcie-aspm-param`, and
// `powercap-intel-rapl` (in that order, directly after
// `power-sysfs-bridge` and before `cpu-frequency-telemetry`; the
// last is `#[cfg(target_arch = "x86_64")]`, like its neighbours).
// Verified two ways: a full-tree multiset diff of
// `narf_init::register` names between the refresh base (2c5e1639)
// and the current tip (exactly these five additions, no removals
// or renames — a second pass over every added `Stage::` line in
// the range agrees), and a per-file ordered register-call diff
// (only `drivers/gpu` and `power` changed, each by pure
// insertion). No other stage diverged, and no delta name is
// unaccounted for. Late is now 95, total 318. CI on the reworked
// head is the judge: if the census smoke fails there, this
// correction is wrong, not the snapshot.
//
// CORRECTION (2026-12-08, merge #3173, tip a84b23b1): the
// 2026-12-08 #3159 table predates the sysfs/debugfs feature merge
// (#3173, 91 commits), so the fixture failed on the tip for baseline
// reasons — subsys 176→181, device 35→39, late 95→100, fs 7→9,
// early 2→3, arch 0→1. The table below is RE-DERIVED from the CI
// habitat: the branch run's kernel-test x86_64 log (run 48203769727,
// job 147969346740 — nine agreeing boots, byte-identical executed
// composition)
// plus the seven Subsys execution-time tail appends (unchanged;
// the branch touches no tail registration site). The re-derivation
// was cross-checked a second way before landing: the branch diff's
// registration changes (18 `narf_init::register` lines) predict the
// snapshot exactly — same per-stage counts and the same first
// divergence per stage — so the table is derived from the boots and
// confirmed by the diff, not hand-patched entry by entry. Per-stage
// delta, all from #3173: early gains `dynamic-debug` (last; the
// filesystem crate's register runs after initramfs); arch gains
// `mce` (first Arch registration ever, x86_64-only); subsys gains
// `i2c-dev` (before `i801-smbus`), `rtc-cmos` (before
// `acpi-battery`), `acpi-wmi` (before `wmi-vendors`) and `devfreq`
// (before `lps0`, first in power's run), and renames `think-lmi` →
// `firmware-attributes` in place; fs gains `dynamic-debug-control`
// and `debugfs-wakeup-sources` (first two of the filesystem run,
// before `devfs-mount`); device gains `amd64-edac`, `igen6-edac`,
// `intel-pmc-core` (before `amd-pmc`) and `intel-scu-ipc` (after
// `thinkpad-led`); late gains `suspend-stats-debugfs` (before
// `hibernate-resume`, first in power's run), `typec-usb-role-class`
// (before `usbpd-ucsi-acpi`, first in usbpd's run), `mce-late`
// (before `acpi-sbs`, first in platform's run) and `intel-pmc-mux`
// (after `power-service-wiring`). Total is now 336.
// CORRECTION (2026-12-09, tip 62bfa6c7, merges #3182, #3183, #3184):
// the 2026-12-08 table predates four registrations that landed on
// main after a84b23b, so the fixture would fail on the tip for
// baseline reasons -- subsys 181->184, fs 9->10. Subsys gains
// `drm-dp-aux-dev` (before `aspeed-pci`), `acpi-scan` (before
// `smbus`) and `samsung-galaxybook` (before `acpi-thermal`,
// x86_64-only); fs gains `debugfs-blk-mq` (after
// `debugfs-wakeup-sources`). Each is inserted at its
// registration-order position (bare_main call order plus
// in-function order); the aarch64-only `rtc-pl031` is NOT added.
// Total is now 340.
// The aarch64 baseline is still `None` (see below); this
// re-derivation covers x86_64 only.
// DELTA (2026-12-13, #3573 Pi thermal/watchdog/RNG lane): three
// Subsys registrations added, all unconditional DT-match
// registrations that touch no hardware at registration time:
// `hwmon-bcm-thermal` (directly after `hwmon-spd5118`, its
// registration order in `drivers/hwmon/src/lib.rs`),
// `watchdog-bcm2835` and `rng200-bcm2711` (frame calls the
// watchdog and crypto crates directly after hwmon, so they slot
// before `serial-8250`). Subsys is now 179. Derived from the
// registration sites and frame's crate call order, not a fresh
// capture; CI's census smoke is the judge.
// REBASE UNION (2026-12-13): the two notes above were recorded
// against different bases (this branch: subsys 184, total 340;
// the tip: subsys 179 = 176 + the three #3573 names). The table
// below is their hunk-union -- every name from both sides, the
// #3573 trio at its recorded position -- so subsys is
// 184 + 3 = 187 and the total is 343. That arithmetic is not a
// fresh capture: registrations that landed on main after
// 2026-12-09 without a census-table update are not accounted
// for here and may require a re-derivation. CI's census smoke
// on the rebased head is the judge.
//
// RE-DERIVATION (2026-12-14, rebase onto origin/main 67555648):
// the 343 table above was judged by CI on this branch's previous
// head (run 49139169351, kernel-test x86_64 job 151170919137):
// only core (1 recorded, 3 composed, first divergence
// `loadavg-sampler`) and late (100 recorded, 101 composed,
// `freq-invariance` at index 72) mismatched, so the composed
// snapshot at that base was exactly the table plus
// `loadavg-sampler`/`ntp-second-timer` (core, filesystem's
// register runs before smbios's `dmi-scan`) and
// `freq-invariance` (late, after `cpufreq-init`). From that
// base to 67555648 the register-site diff is exactly fourteen
// additions and no removals, renames, or call-order changes
// (the one new bare_main call, `narf_clk`, registers nothing):
// subsys gains `genet` (after `enic`), `ath12k` (after
// `ath11k`), `bcm2835-gpio-dt` (after `ath9k`, gpio is called
// between wireless and i2c), `lpss-i2c-pci` (after `i2c-dev`),
// `bcm2835-i2c-dt` (after `i801-smbus`), `intel_adl_admission`
// (after `proc_thermal`, x86_64-only), and `bcm2835-spi-dt` /
// `bcm2835-aux-spi-dt` (after `intel-spi-flash`); device gains
// `bcm2835-gpio` (after `amd-fch-gpio`), `bcm2835-i2c` (after
// `lpss-i2c`), `bcm2835-spi` / `bcm2835-aux-spi` (after
// `cadence-spi`), and `brcmstb-pcie` (before `pci-probe-all`).
// The aarch64-only `firmware-fb` (then `pi-firmware-fb`) is NOT added. Cross-check:
// main run 49295142881's kernel-test (gpu) x86_64 boot at
// 3165bfba executed early 3 / core 3 / postcore 2 / arch 1 /
// subsys 184 / fs 10 / device 43 / late 101, exactly this
// table's executed counts at that head (snapshot minus the
// seven Subsys tail appends); the five registrations between
// 3165bfba and 67555648 (`lpss-i2c-pci`, `intel_adl_admission`,
// `bcm2835-aux-spi-dt`, `bcm2835-aux-spi`, `ath12k`) account
// for the rest. Total is now 359: early 3, core 3, postcore 2,
// arch 1, subsys 195, fs 10, device 44, late 101. The
// DELTA (#3944 input/platform lane): Subsys gains `acpi-input`
// (directly after `acpi-buttons`, its registration order in
// `drivers/platform/src/lib.rs`, x86_64-only like its neighbours).
// Subsys is now 196, total 360. CI's census smoke is the judge.
// `intel-npu` entry keeps main's `intel-npu-no-builtin` cfg
// gate (semantic union). CI's census smoke on the rebased
// head is the judge.
// DELTA (2026-12-16, platform sensors lane, #3755 remainder 4):
// Subsys gains `hwmon-lm75` and `hwmon-ina226` (directly after
// `hwmon-spd5118`, their registration order in
// `drivers/hwmon/src/lib.rs`); each registers a Stage::Device
// bind job, so device gains `lm75` and `ina226` after `spd5118`.
// Subsys is now 198, device 46, total 364. Derived from the
// registration sites, not a fresh capture; CI's census smoke
// is the judge.
// DELTA (2026-12-17, #4329 ina219 lane): Subsys gains
// `hwmon-ina219` (after `hwmon-ina226`, its registration order
// in `drivers/hwmon/src/lib.rs`) and the `hwmon-sht3x` entry
// the #4198 lane omitted; device gains `ina219` and `sht3x`
// after `ina226`. Subsys is now 200, device 48. Derived from
// the registration sites; CI's census smoke is the judge.
// CORRECTION (2026-12-22, tip e0597255): the table predates twenty
// registrations and one removal that landed on main since the last
// entry. Read from CI run 51111889142's x86_64 `init:` lines; the six
// Subsys names that other initcalls register print no such line and make
// up the rest of the 208 its `census-mismatch` line counts. core gains
// `psi-averages`; postcore `syscore-ops`; subsys `smbus-opregion`,
// `dwc2`, `dwc3`, `acpi-pcc`, `hwmon-vendor-laptop`, `amd-ccp`,
// `leds/fw-dt`, `serial-bcm2835-aux-uart` and `goodix-berlin-dt`, and
// loses the second `ipmi` (now `ipmi-si` in device); device
// `gpiochip-devfs`, `acpi-gpio-opregion`, `spidev-devfs`,
// `goodix-gt9xx`, `pcieport` and `ipmi-si`; late `acpi-gpio-events`,
// `goodix-berlin-dt-late` and `bluetooth-h4-boot`. Total is now 387.
// DELTA (2026-12-22, PVSCSI): Subsys gains `pvscsi` (after `mpt3sas`,
// its registration order in `drivers/storage/src/lib.rs`), Late gains
// `pvscsi-monitor` (before `rtsx-card-poll`). Derived from the
// registration sites.
// DELTA (2026-12-22, ata_piix): Subsys gains `ata_piix` (after `ahci`),
// Late gains `scsi-media-monitor` (after `pvscsi-monitor`).
// DELTA (2026-12-22, e100): Subsys gains `e100` (before `e1000`).
// DELTA (2026-12-22, /dev/watchdog): Subsys gains `watchdog-i6300esb`
// (after `watchdog-bcm2835`), Device drops `watchdog-bridge`.
// DELTA (2026-12-22, pvpanic): Subsys gains `pvpanic` (after `tpm`),
// Device gains `pvpanic-acpi` (before `intel-pmc-core`).
// DELTA (2026-12-24, sleep states): PostCore gains `sleep-state-gates`
// (after `cpu-idle`), Late gains `pm-trace` (after
// `suspend-stats-debugfs`).
// DELTA (2026-12-24, sleep order): `usb-bus-pm` moves from Subsys to
// PostCore (before `cpu-idle`).
// DELTA (2026-12-24, vmgenid): Device gains `vmgenid` (after `pvpanic-acpi`).
// DELTA (2026-12-25, five merges at once): Subsys gains
// `usb-hid-touchpad-pm` (after `usb-serial-pm`), `fingerprint-bus-bind`
// (after `wwan-usb-mbim`) and `acpi-gpes` (after `acpi-input`), Device gains
// `pstore` (after `psmouse-extensions`), Late gains `perf-pmus` (before
// `measured-boot`). Derived from the registration sites.
// DELTA (2026-12-24, AC'97 and AudioPCI): Subsys gains `snd-intel8x0` and
// `snd-ens137x` (after `hda-pci`, their order in `audio/src/lib.rs`).
// DELTA (2026-12-24, Fusion MPT): Subsys gains `mptfusion` (after `mpt3sas`),
// Late gains `mptfusion-monitor` (before `pvscsi-monitor`).
// DELTA (2026-12-24, NBD): Subsys gains `nbd` (after `mptfusion`).
// DELTA (2026-12-24, ENA): Subsys gains `ena` (after `e1000`).
// DELTA (2026-12-24, ASIX): Subsys gains `usb-asix`, twice, each after
// `usb-lan95xx` in `drivers/usb/src/lib.rs`.
// DELTA (2026-12-25, hid-apple): Subsys gains `hid-apple-params` (before
// `goodix-berlin-dt`, their order in `drivers/input/src/lib.rs`).
// DELTA (2026-12-30, main CI 52852392234): Subsys gains
// `hwmon-gs201-thermal` (after `hwmon-bcm-thermal`, its registration
// order in `drivers/hwmon/src/lib.rs`, merged in #5695) and Late gains
// `virtio-iommu-event-pump` (before `virtio-mem-config-pump`, its
// registration order in `drivers/virtio/src/lib.rs`). Both register
// unconditionally; the run's census-mismatch lines (subsys 222 -> 223
// at the watchdog divergence, late 108 -> 109 at the mem-pump
// divergence) are exactly these two insertions and nothing else.
//
// DELTA (2026-12-29, sleep of the Bay Trail devices): Subsys gains `pmc-atom`
// (after `lps0`), and `serial-lpss` moves behind `devfreq`, as `narf-power` finds
// those ports. Device gains `sdhci-acpi`, Late `sdhci-acpi-sdio` and
// `clk-disable-unused`. `pci-serial-pm`, `usbnet-pm` and `pci-bus-pm` came before.
//
// The recording is reality, not an ideal: `itco_wdt`,
// `usb-r8152`, `usb-ax88179`, `usb-lan95xx` and `usb-asix` each register twice at
// Subsys (pre-existing duplicate registrations; the census exists to
// surface exactly this kind of drift — fixing them is not this lane's
// scope).
//
// aarch64: NOT YET RECORDED. The capture run was interrupted twice
// by VM replacements; rather than ship an unverified table, the
// aarch64 baseline is `None` and the fixture Skips there with the
// reason. The recorded aarch64 table lands in a follow-up as soon as
// the capture completes — the regeneration procedure is the header
// comment at the top of this file.
//
// DELTA (2027-01-02, #5808): Device gains `max77759-i2c` (before
// `intel-scu-ipc`, its registration position in the platform
// crate); device 62 -> 63. Main run 53245721080 census-mismatch
// at device[22] is exactly this insertion.
//
// DELTA (2027-01-02, #5811/#5812): Device gains `st21nfc-i2c`
// (after `max77759-i2c`, its registration position in the
// platform crate) and `cs40l26a-i2c` (after
// `goodix-berlin-i2c`, its registration position in the input
// crate); device 63 -> 65. Both registrations merged without a
// baseline update, the same drift #5817 recorded for #5808.

#[cfg(target_arch = "x86_64")]
const BASELINE_X86_64: [&[&str]; 8] = [
    &[
        "initramfs-stage",
        "luks-credential-provider",
        "dynamic-debug",
    ], // early: 3
    &[
        "loadavg-sampler",
        "psi-averages",
        "ntp-second-timer",
        "dmi-scan",
    ], // core: 4
    &[
        "usb-bus-pm",
        "cpu-idle",
        "sleep-state-gates",
        "syscore-ops",
        "thermal-registry",
    ], // postcore: 5
    &["mce"], // arch: 1
    &[
        "modules-abi",
        "modules-initramfs-autoload",
        "bpf-kfunc-registry",
        "bpf-percpu-stack",
        "input-event-ring",
        "nvme",
        "virtio-blk-pci",
        "virtio-net-pci",
        "virtio-rng-pci",
        "virtio-balloon-pci",
        "virtio-input-pci",
        "virtio-gpu-pci",
        "virtio-i2c-pci",
        "virtio-gpio-pci",
        "virtio-crypto-pci",
        "virtio-mem-pci",
        "virtio-pmem-pci",
        "virtio-video-pci",
        "virtio-snd-pci",
        "virtio-iommu-pci",
        "virtio-scsi-pci",
        "virtio-9p-pci",
        "virtio-fs-pci",
        "virtio-vsock-pci",
        "virtio-console-pci",
        "cxgb4",
        "aqc1xx",
        "e100",
        "e1000",
        "ena",
        "i40e",
        "realtek",
        "mlx4",
        "mlx5",
        "ixgbe",
        "igb",
        "igc",
        "rtl8139",
        "atheros",
        "tg3",
        "vmxnet3",
        "forcedeth",
        "bnxt",
        "enic",
        "genet",
        "iwlwifi",
        "mt76",
        "cyw43439",
        "rtl8xxxu",
        "rtlwifi",
        "rtw88",
        "rtw89",
        "brcmfmac",
        "ath11k",
        "ath12k",
        "ath10k",
        "ath9k",
        "bcm2835-gpio-dt",
        "i2c-dev",
        "lpss-i2c-pci",
        "smbus-opregion",
        "i801-smbus",
        "bcm2835-i2c-dt",
        "exynos-hsi2c-dt",
        "piix4-smbus",
        "ahci",
        "ata_piix",
        "megaraid",
        "smartpqi",
        "mpt3sas",
        "mptfusion",
        "nbd",
        "pvscsi",
        "sdhci",
        "rtsx",
        "usbfs-devfs",
        "usb-serial-devfs",
        "usb-serial-pm",
        "usb-hid-touchpad-pm",
        "usbnet-pm",
        "usb-ccid-devfs",
        "usb-fp-devfs",
        "usb-cdc-acm-devfs",
        "usb-uac",
        "usb-uvc",
        "usb-uvc-suspend",
        "usb-uvc-pm",
        "usb-r8152",
        "usb-ax88179",
        "usb-lan95xx",
        "usb-asix",
        "usb-cdc-ncm",
        "usb-cdc-ecm",
        "usb-rndis",
        "usb-msc",
        "usb-fp-lifecycle",
        "usb-xpad",
        "usbcore-params",
        "xhci",
        "ehci",
        "ohci",
        "uhci",
        "dwc2",
        "dwc3",
        "usb-hid-vendor-quirks",
        "usb-r8152",
        "usb-ax88179",
        "usb-lan95xx",
        "usb-asix",
        #[cfg(not(feature = "btusb-no-builtin"))]
        "usb-btusb",
        "video-devfs",
        "intel-ipu3-pci",
        "intel-ipu6-pci",
        "amd-mp2-isp-pci",
        "video-imx219",
        "media-cec-gpio",
        "media-rtl2832",
        "media-tc358743",
        "wwan-usb-mbim",
        "fingerprint-bus-bind",
        "ext-fs-factory",
        "ext4-fs-features",
        "fat-fs-factory",
        "squashfs-factory",
        "btrfs-factory",
        "alienware-wmi",
        "surface-acpi",
        "system76-acpi",
        "acpi-scan",
        "smbus",
        "tpm",
        "pvpanic",
        "acpi-ec",
        "rtc-cmos",
        "acpi-battery",
        "acpi-ac-adapter",
        "samsung-galaxybook",
        "acpi-thermal",
        "acpi-fan",
        "pwm-fan-dt",
        "platform-thermal-pm",
        "acpi-lid",
        "acpi-buttons",
        #[cfg(not(feature = "acpi-input-module-only"))]
        "acpi-input",
        "acpi-gpes",
        "acpi-ec-hotkeys",
        "intel-hid",
        "amd-asf",
        "acpi-pcc",
        "ipmi",
        "itco_wdt",
        "mei-me",
        "intel_vsec",
        "proc_thermal",
        "intel_adl_admission",
        "amd-aoac",
        "acpi-wmi",
        "wmi-vendors",
        "laptop-vendor-drivers",
        "firmware-attributes",
        "hwmon-k10temp",
        "hwmon-nct6775",
        "hwmon-it87",
        "hwmon-coretemp",
        "hwmon-applesmc",
        "hwmon-dell-smm",
        "hwmon-jc42",
        "hwmon-spd5118",
        "hwmon-lm75",
        "hwmon-ina226",
        "hwmon-ina219",
        "hwmon-sht3x",
        "hwmon-vendor-laptop",
        "hwmon-bcm-thermal",
        "hwmon-gs201-thermal",
        "watchdog-bcm2835",
        "watchdog-i6300esb",
        "watchdog-gs201",
        "rng200-bcm2711",
        "amd-ccp",
        "leds/fw-dt",
        "serial-8250",
        "serial-pci",
        "serial-acpi",
        #[cfg(not(feature = "bcm2835-aux-uart-no-builtin"))]
        "serial-bcm2835-aux-uart",
        "serial-pl011",
        "serial-exynos-uart-dt",
        "intel-spi-flash",
        "bcm2835-spi-dt",
        "exynos-spi-dt",
        "bcm2835-aux-spi-dt",
        "bochs-display",
        "amdgpu-pci",
        "drm-dp-aux-dev",
        "aspeed-pci",
        "intel-gpu-pci",
        "qxl-gpu-pci",
        "vmware-svga-pci",
        "nvidia-pci",
        "hid-apple-params",
        "goodix-berlin-dt",
        "fb-intel-lnl-reset-exclusion",
        "fb-amdgpu-handoff-register",
        "fb-syscall-vtable",
        "fb-exit-observer",
        "hda-pci",
        "snd-intel8x0",
        "snd-ens137x",
        "acp6-pci",
        "acp63-sdw-pci",
        #[cfg(not(feature = "btintel-pcie-no-builtin"))]
        "btintel-pcie",
        "devfreq",
        "pci-serial-pm",
        "serial-lpss",
        "lps0",
        "pmc-atom",
        "s3-resume-hook",
        "cpu-pstate",
        #[cfg(not(feature = "intel-npu-no-builtin"))]
        "intel-npu",
        "pwm-lpss",
        "shmem-syscall-vtable",
        "shmem-exit-observer",
        "firmware-init",
        "fw_cfg-probe",
        "csprng-seed",
        "rtl8xxxu-usb-ids",
        "rtw88-8821cu-usb-ids",
        "rtw88-8822bu-usb-ids",
        "itco_wdt",
        "pl011",
        "psmouse",
    ], // subsys: 230
    &[
        "modules-sysfs",
        "dynamic-debug-control",
        "debugfs-wakeup-sources",
        "debugfs-blk-mq",
        "devfs-mount",
        "devshm-mount",
        "procfs-mount",
        "cgroupfs-mount",
        "proc-pressure",
        "firmware-scan-initramfs",
    ], // fs: 10
    &[
        "ath11k-ahb",
        "amd-fch-gpio",
        "bcm2835-gpio",
        "intel-pch-gpio",
        "gpiochip-devfs",
        "acpi-gpio-opregion",
        "amd-fch-i2c",
        "lpss-i2c",
        "bcm2835-i2c",
        "exynos-hsi2c",
        "sdhci-acpi",
        "intel-vmd",
        "usb4-nhi",
        "fingerprint",
        "amd64-edac",
        "igen6-edac",
        "pvpanic-acpi",
        "vmgenid",
        "intel-pmc-core",
        "amd-pmc",
        "amd-pmf",
        #[cfg(not(feature = "thinkpad-led-module-only"))]
        "thinkpad-led",
        "max77759-i2c",
        "st21nfc-i2c",
        "intel-scu-ipc",
        "watchdog/itco",
        "backlight/acpi-video",
        "backlight/intel",
        "backlight/leds",
        "backlight/kbd",
        "backlight/brightness-keys",
        "backlight/sysfs",
        "leds/class",
        "leds/sysfs",
        "serial-exynos-uart",
        "amd-fch-spi",
        "intel-lpss-spi",
        "cadence-spi",
        "bcm2835-spi",
        "exynos-spi",
        "bcm2835-aux-spi",
        "spidev-devfs",
        "pl022-spi",
        "i2c-hid-probe",
        "i2c-hid-bind",
        "hid-multitouch",
        "goodix-berlin-i2c",
        "cs40l26a-i2c",
        "smbus-rmi-probe",
        "goodix-gt9xx",
        "i8042-kbd",
        "i8042-mouse",
        "psmouse-extensions",
        "pstore",
        "brcmstb-pcie",
        "gs201-pcie",
        "pcieport",
        "pci-probe-all",
        "ipmi-si",
        "jc42",
        "spd5118",
        "lm75",
        "ina226",
        "ina219",
        "sht3x",
    ], // device: 65
    &[
        "bpf-leds/worker",
        "nvme-aer-supervisor",
        "virtio-input-pump",
        "virtio-iommu-event-pump",
        "virtio-mem-config-pump",
        "sdhci-acpi-sdio",
        "acpi-gpio-events",
        "typec-usb-role-class",
        "usbpd-ucsi-acpi",
        "usbpd-tcpc-probe",
        "mptfusion-monitor",
        "pvscsi-monitor",
        "scsi-media-monitor",
        "rtsx-card-poll",
        "sdhci-idle-monitor",
        "sdhci-card-poll",
        "usb-sysfs-root-hubs",
        "usb-hid-supervisor",
        "usb4-native-cm",
        "fat-bootlog",
        "btrfs-crash-check",
        "mce-late",
        "acpi-sbs",
        "power-service-wiring",
        "intel-pmc-mux",
        "rfkill-userspace",
        "wmi-userspace-surfaces",
        "hwmon-sysfs-bridge",
        "hwmon-cooling",
        "hwmon-power-providers",
        "leds/worker",
        "intel-gpu-dp-bridge",
        "intel-gpu-gt",
        "amdgpu-usbc",
        "amdgpu-dp-bridge",
        "amdgpu-power-providers",
        "virtio-gpu-drm-card",
        "bochs-drm-card",
        "simpledrm",
        "drm-devfs-bridge",
        "drm-debugfs",
        "drm-sysfs-bridge",
        "goodix-berlin-dt-late",
        "smbus-rmi-attn",
        "fb-scanout-picker",
        "fb-external-scanout",
        "drm-fb-hook",
        "fb-drain-task",
        "fb-status-refresh",
        "fb-cursor-pump",
        "fb-client-demo",
        "fb-devfs",
        "native-audio-devices",
        "audio-playback-picker",
        "bluetooth-h5-boot",
        "bluetooth-h4-boot",
        "bluetooth-stage0",
        "bluetooth-pump",
        "bluetooth-devfs",
        "bluetooth-sysfs",
        "bluetooth-mgmt",
        "pci-bus-pm",
        "suspend-stats-debugfs",
        "pm-trace",
        "clk-disable-unused",
        "hibernate-resume",
        "hibernate-e2e",
        "power-monitor",
        "power-battery-ac-resume",
        "acpi-battery-enum",
        "acpi-sysfs-tables",
        "acpi-thermal-enum",
        "power-button-orderly-poweroff",
        "power-service",
        "acpi-ac-enum",
        "acpi-battery-notify",
        "power-sysfs-bridge",
        "power-runtime-sysfs",
        "reboot-sysfs",
        "pcie-aspm-param",
        "powercap-intel-rapl",
        "cpu-frequency-telemetry",
        "cpufreq-init",
        "freq-invariance",
        "initramfs-mount-at-boot",
        "perf-pmus",
        "measured-boot",
        "fb-console-install",
        "fb-wc-remap",
        "root-mount-auto",
        "root-mount-settled",
        "firmware-scan-rootfs",
        "amdgpu-phoenix-display",
        #[cfg(not(feature = "btintel-pcie-no-builtin"))]
        "btintel-pcie-firmware",
        "bluetooth-bringup",
        "rtl8127-phy-firmware",
        "rtl8125-phy-firmware",
        "rtl8126-phy-firmware",
        "nvidia-gsp-firmware",
        "btrfs-rootrw-interop",
        "ext4-rootrw-interop",
        "efi-system-partition-mount",
        "mnt-mount-ext2",
        "btrfs-disk-smoke",
        "btrfs-write-smoke",
        "sysfs-input-class",
        "sysfs-tty-class",
        "sysfs-block-class",
        "sysfs-pci-driver-bindings",
        "mnt-dev-bind",
        "virtio-gpu-splash",
        "mt76-firmware",
        "amdgpu-discrete-firmware",
    ], // late: 110
];

/// The recorded baseline for the running arch, if one has been
/// recorded yet (see above).
#[cfg(target_arch = "x86_64")]
const BASELINE: Option<&[&[&str]; 8]> = Some(&BASELINE_X86_64);
#[cfg(target_arch = "aarch64")]
const BASELINE: Option<&[&[&str]; 8]> = None;

// ── group-owned names ─────────────────────────────────────────────

/// Names the net facade registers when frame's `drivers-net` group
/// is selected: the nineteen per-driver Subsys registrations from
/// `narf_drivers_net::register_initcalls` (in the facade's own
/// order) plus the Late Realtek PHY-firmware patches from
/// `register_late_firmware_initcalls` (rtl8127, then rtl8125, then
/// rtl8126, in that function's order). Must follow the facade; if a
/// driver is added there, add its name here *and* to the facade's
/// `SELECTED_INITCALL_NAMES` *and* regenerate the baseline in the
/// same change — the fixture failing is the reminder.
/// (`qemu-static-ipv4` is absent on purpose: only QEMU run paths
/// enable that facade feature, never the test path.)
const NET_GROUP_NAMES: &[&str] = &[
    "cxgb4",
    "aqc1xx",
    "e100",
    "e1000",
    "ena",
    "i40e",
    "realtek",
    "mlx4",
    "mlx5",
    "ixgbe",
    "igb",
    "igc",
    "rtl8139",
    "atheros",
    "tg3",
    "vmxnet3",
    "forcedeth",
    "bnxt",
    "enic",
    "genet",
    "rtl8127-phy-firmware",
    "rtl8125-phy-firmware",
    "rtl8126-phy-firmware",
];

/// Names the storage facade registers when frame's
/// `drivers-storage` group is selected: ten Subsys registrations,
/// the Late Fusion-MPT, PVSCSI, SCSI media, RTSX card-detect and two
/// SDHCI monitors, and the Device-stage VMD registration, from
/// `narf_drivers_storage::register_initcalls`. Same maintenance
/// rule as `NET_GROUP_NAMES`. (The two SDHCI Late names were
/// missing from this table before #2929 even though the baseline
/// records them — a `minimal` build, storage gate off, tripped the
/// fixture on exactly those two names: expected but never
/// registered. The per-driver `SELECTED_INITCALL_NAMES` table in
/// the facade is the second source for the same set; the two
/// tables must agree.)
const STORAGE_GROUP_NAMES: &[&str] = &[
    "ahci",
    "ata_piix",
    "megaraid",
    "smartpqi",
    "mpt3sas",
    "mptfusion",
    "nbd",
    "pvscsi",
    "sdhci",
    "sdhci-acpi",
    "rtsx",
    "mptfusion-monitor",
    "pvscsi-monitor",
    "scsi-media-monitor",
    "rtsx-card-poll",
    "sdhci-idle-monitor",
    "sdhci-card-poll",
    "intel-vmd",
];

// ── config `"m"` drivers: the census's view of the module set ─────
//
// The census cannot see the TOML file, the translator's
// `ResolvedConfig.modules`, or the host-side composition plan — it
// runs in the booted kernel. The one in-kernel record of the `"m"`
// set is the `modules_load=` kernel argument: the build wiring
// (`composition::boot_arguments`, from `plan.modules()`) emits
// exactly the autoloaded `.ko` guest paths, and the config path
// joins the `"m"` manifests into that plan, so for a
// `--config`-only invocation `modules_load=` IS the config's `"m"`
// set, as guest paths (`lib/modules/<stem>.ko`, stem =
// `composition::module_guest_path`). The two smokes below key off
// it, never off the config file.
//
// Why not `cfg!` per driver? Frame has no per-driver feature
// names: the translator emits `narf-drivers-net/<key>` as
// *dependency* features of frame, and `cfg!(feature =
// "narf-drivers-net/<key>")` is false even when that feature is
// enabled (verified with a scratch crate on the pinned toolchain:
// Cargo sets the `feature` cfg only for the crate's own named
// features). A cfg check could not tell `"m"` from `"n"` anyway —
// both leave the feature off — and a raw `--features` flag could
// spoof it on. `modules_load=` cannot be spoofed that way: it is
// computed from the plan, and the raw-`--features` conflict the
// tripwire must catch (a driver both `"m"` in the config and
// linked built-in via `--features`) shows up as the driver being
// in `modules_load=` AND in the snapshot — which the exclusion
// smoke fails loudly.
//
// What this cannot see (named explicitly): the host-side equality
// `plan.modules() == config.modules` itself. The plan is a
// host-side struct; the census sees only its `modules_load=`
// projection. The join itself is host-tested (the
// `config_module_crates` / `build_module_args` tests in
// `build/cargo-narf/src/dev.rs`, lane M2), and `composition::load`
// turns every joined manifest into a plan component — its only
// silent-drop hazard, a duplicate `(package, mode)`, is a loud
// bail, not a skip. What the census DOES close is the guest side:
// staged-for-autoload == actually-loaded, exactly. A host defect
// that staged the wrong set would still have to survive both the
// host tests and this guest check to reach a boot unnoticed.
// The initramfs file listing is deliberately NOT the observation
// point: kernel-test boots always stage loader fixtures at the
// same guest paths (`lib/modules/narf_drivers_net_e1000.ko`,
// `lib/modules/narf_drivers_net_igc.ko`, `lib/modules/narf_test_module.ko`,
// `lib/modules/test-fixtures/*.ko.lz4` — see `run_boot` in
// `build/cargo-narf/src/dev.rs`), so initramfs contents cannot
// distinguish a config `"m"` `.ko` from a loader fixture, while
// `modules_load=` lists only the autoloaded plan modules.
//
// Boundary — explicit `--module-crate` modules: they ride the same
// `modules_load=` path, so the smokes treat them as staged
// modules, not config drivers. The module-set smoke is exact for
// them by count (a user module that failed to load trips the count
// check) but cannot map an unknown stem to a manifest name, so it
// excuses one unknown loaded name per unknown `modules_load`
// entry. The exclusion smoke ignores unknown stems entirely. A
// `--module-crate` entry for one of the twenty-two drivers below in a
// build where that driver is ALSO built in (no `*-module-only`
// hatch) trips the exclusion smoke: built-in + `.ko` for the same
// driver is only sound with the hatch, which suppresses the
// built-in registration and keeps the census green.

/// One config `"m"` driver as the census can observe it.
struct ModuleDriver {
    /// Config group (`"net"` / `"storage"` / `"platform"` /
    /// `"serial"` / `"bluetooth"`), for the group-granular assertion.
    group: &'static str,
    /// Guest `.ko` stem: the cargo package with `-` → `_`
    /// (`composition::module_guest_path`), e.g.
    /// `narf_drivers_net_e1000` for
    /// `lib/modules/narf_drivers_net_e1000.ko`.
    stem: &'static str,
    /// `Module::name()`: the crate's `narf_driver! { name: ... }`
    /// manifest name — equal to the config key for the net/storage/
    /// bluetooth rows; the bcm2835 leaf rows use the hyphenated form.
    module_name: &'static str,
    /// Built-in initcall names the driver registers when linked
    /// (`narf_init::registered_names`), from the facade register
    /// sites. `realtek` owns the three Late PHY-firmware names
    /// too: they are `#[cfg(feature = "realtek")]` in the
    /// facade's `register_late_firmware_initcalls`, so they
    /// follow the driver, not the group.
    builtin_names: &'static [&'static str],
}

/// Twenty-two census rows for valid `"m"` keys (net, storage,
/// platform, serial, bluetooth; accel, the lane-H platform keys,
/// the storage `ahci`/`rtsx`/`sdhci` keys and the wireless keys
/// have no row yet)
/// (translator authority:
/// `configs::MODULE_CRATES` in `build/cargo-narf/src/dev/configs.rs`),
/// as the census observes them. Stems grounded in
/// `composition::module_guest_path` (package with `-` → `_` plus
/// `.ko`); module names grounded in each crate's `narf_driver!`
/// name (`atheros`, `e1000`, `forcedeth`, `i40e`, `igb`, `igc`,
/// `ixgbe`, `mlx4`, `mlx5`, `aqc1xx`, `realtek`, `rtl8139`, `tg3`, `vmxnet3`,
/// `nvme`, `genet`, `bcm2835-aux-clk`, `bcm2835-pwm`,
/// `bcm2835-i2s`, `bcm2835-aux-uart`, `btintel_pcie`, `btusb`);
/// built-in names grounded in the facade register sites and the
/// `*_GROUP_NAMES` tables above. A key gains a row here when
/// it gains a row in `MODULE_CRATES` — never ahead of it; the
/// accel, lane-H platform, storage `ahci`/`rtsx`/`sdhci` and
/// wireless rows are the known lag (22 rows of 36 valid `"m"`
/// keys).
const MODULE_DRIVERS: &[ModuleDriver] = &[
    ModuleDriver {
        group: "net",
        stem: "narf_drivers_net_aqc1xx",
        module_name: "aqc1xx",
        builtin_names: &["aqc1xx"],
    },
    ModuleDriver {
        group: "net",
        stem: "narf_drivers_net_atheros",
        module_name: "atheros",
        builtin_names: &["atheros"],
    },
    ModuleDriver {
        group: "net",
        stem: "narf_drivers_net_e1000",
        module_name: "e1000",
        builtin_names: &["e1000"],
    },
    ModuleDriver {
        group: "net",
        stem: "narf_drivers_net_forcedeth",
        module_name: "forcedeth",
        builtin_names: &["forcedeth"],
    },
    ModuleDriver {
        group: "net",
        stem: "narf_drivers_net_i40e",
        module_name: "i40e",
        builtin_names: &["i40e"],
    },
    ModuleDriver {
        group: "net",
        stem: "narf_drivers_net_igb",
        module_name: "igb",
        builtin_names: &["igb"],
    },
    ModuleDriver {
        group: "net",
        stem: "narf_drivers_net_igc",
        module_name: "igc",
        builtin_names: &["igc"],
    },
    ModuleDriver {
        group: "net",
        stem: "narf_drivers_net_ixgbe",
        module_name: "ixgbe",
        builtin_names: &["ixgbe"],
    },
    ModuleDriver {
        group: "net",
        stem: "narf_drivers_net_mlx4",
        module_name: "mlx4",
        builtin_names: &["mlx4"],
    },
    ModuleDriver {
        group: "net",
        stem: "narf_drivers_net_mlx5",
        module_name: "mlx5",
        builtin_names: &["mlx5"],
    },
    ModuleDriver {
        group: "net",
        stem: "narf_drivers_net_realtek",
        module_name: "realtek",
        builtin_names: &[
            "realtek",
            "rtl8127-phy-firmware",
            "rtl8125-phy-firmware",
            "rtl8126-phy-firmware",
        ],
    },
    ModuleDriver {
        group: "net",
        stem: "narf_drivers_net_rtl8139",
        module_name: "rtl8139",
        builtin_names: &["rtl8139"],
    },
    ModuleDriver {
        group: "net",
        stem: "narf_drivers_net_tg3",
        module_name: "tg3",
        builtin_names: &["tg3"],
    },
    ModuleDriver {
        group: "net",
        stem: "narf_drivers_net_vmxnet3",
        module_name: "vmxnet3",
        builtin_names: &["vmxnet3"],
    },
    ModuleDriver {
        group: "net",
        stem: "narf_drivers_net_genet",
        module_name: "genet",
        builtin_names: &["genet"],
    },
    ModuleDriver {
        group: "storage",
        stem: "narf_drivers_nvme",
        module_name: "nvme",
        builtin_names: &["nvme"],
    },
    // bcm2835 leaves (tracker #3944, Lane 8): the platform
    // leaves register DT matches directly inside the facade's
    // register_initcalls, with no initcall names of their own, so
    // the exclusion check is vacuous for them (empty names) —
    // suppression is by the *-module-only facade features. The
    // mini-UART does own an initcall name.
    ModuleDriver {
        group: "platform",
        stem: "narf_drivers_platform_bcm2835_aux_clk",
        module_name: "bcm2835-aux-clk",
        builtin_names: &[],
    },
    ModuleDriver {
        group: "platform",
        stem: "narf_drivers_platform_bcm2835_pwm",
        module_name: "bcm2835-pwm",
        builtin_names: &[],
    },
    ModuleDriver {
        group: "platform",
        stem: "narf_drivers_platform_bcm2835_i2s",
        module_name: "bcm2835-i2s",
        builtin_names: &[],
    },
    ModuleDriver {
        group: "serial",
        stem: "narf_drivers_serial_bcm2835_aux_uart",
        module_name: "bcm2835-aux-uart",
        builtin_names: &["serial-bcm2835-aux-uart"],
    },
    ModuleDriver {
        group: "bluetooth",
        stem: "narf_drivers_bluetooth_btintel_pcie",
        module_name: "btintel_pcie",
        builtin_names: &["btintel-pcie", "btintel-pcie-firmware"],
    },
    ModuleDriver {
        group: "bluetooth",
        stem: "narf_drivers_bluetooth_btusb",
        module_name: "btusb",
        builtin_names: &["usb-btusb"],
    },
];

/// Strip the `lib/modules/` prefix and the `.ko` / `.ko.lz4`
/// suffix from a `modules_load=` entry, leaving the guest stem
/// (`narf_drivers_net_e1000`). Unknown shapes pass through
/// unchanged, so they simply match no table row.
fn guest_module_stem(path: &str) -> &str {
    let path = path.strip_prefix("lib/modules/").unwrap_or(path);
    path.strip_suffix(".ko.lz4")
        .or_else(|| path.strip_suffix(".ko"))
        .unwrap_or(path)
}

/// The `MODULE_DRIVERS` row for a guest stem, if the stem is a
/// config `"m"` driver.
fn module_driver_for_stem(stem: &str) -> Option<&'static ModuleDriver> {
    MODULE_DRIVERS.iter().find(|driver| driver.stem == stem)
}

/// The `MODULE_DRIVERS` row for a loaded-module name, if the name
/// is a config `"m"` driver.
fn module_driver_for_name(name: &str) -> Option<&'static ModuleDriver> {
    MODULE_DRIVERS
        .iter()
        .find(|driver| driver.module_name == name)
}

/// The config `"m"` drivers named by a `modules_load=` value: the
/// table rows for the entries that are config drivers, plus the
/// count of entries that are not (user-supplied `--module-crate`
/// modules: staged and autoloaded the same way, but not config
/// drivers, so the census cannot map them to a built-in name).
fn modules_load_drivers(value: &str) -> (Vec<&'static ModuleDriver>, usize) {
    let mut drivers = Vec::new();
    let mut unknown = 0usize;
    for entry in value.split(',').filter(|entry| !entry.is_empty()) {
        match module_driver_for_stem(guest_module_stem(entry)) {
            Some(driver) => drivers.push(driver),
            None => unknown += 1,
        }
    }
    (drivers, unknown)
}

/// Every built-in initcall name the given `"m"` drivers would
/// register if they were linked built-in.
fn builtin_names_for_drivers(drivers: &[&'static ModuleDriver]) -> Vec<&'static str> {
    let mut names = Vec::new();
    for driver in drivers {
        names.extend_from_slice(driver.builtin_names);
    }
    names
}

/// Compare a staged module set against the loaded set.
/// `expected_names` are the module names for the known
/// `modules_load=` stems; `unknown_expected` counts the
/// `modules_load=` entries with no table row (user-supplied
/// `--module-crate` modules); `actual_names` are the
/// `Module::name()` values of every loaded module. Returns
/// `(missing, extra)`: staged names that did not load, and loaded
/// names no staged entry accounts for. A known driver name that
/// was not staged is always extra; an unknown loaded name is
/// excused, one per unknown staged entry, because a user module's
/// stem maps to no manifest name the census knows.
fn diff_module_sets<'a>(
    expected_names: &[&'a str],
    unknown_expected: usize,
    actual_names: &[&'a str],
) -> (Vec<&'a str>, Vec<&'a str>) {
    let missing: Vec<&'a str> = expected_names
        .iter()
        .copied()
        .filter(|name| !actual_names.contains(name))
        .collect();
    let mut extra: Vec<&'a str> = Vec::new();
    let mut excused = 0usize;
    for name in actual_names.iter().copied() {
        if expected_names.contains(&name) {
            continue;
        }
        if module_driver_for_name(name).is_some() {
            extra.push(name);
        } else if excused < unknown_expected {
            excused += 1;
        } else {
            extra.push(name);
        }
    }
    (missing, extra)
}

// ── the fixture ───────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// Composition census: the boot-composed initcall set must equal
/// the recorded baseline for this arch, minus the names owned by
/// any driver group this build's config left out. Exact, ordered,
/// per stage — registration order is execution order, so a
/// reordering is a composition change too. On mismatch the first
/// divergence per stage is printed (`census-mismatch:` lines)
/// before failing.
fn smoke_composition_census_matches_baseline() -> TestResult {
    let Some(baseline) = BASELINE else {
        return TestResult::Skip("no recorded composition baseline for this arch yet");
    };
    let Some(snap) = SNAPSHOT.lock().clone() else {
        return TestResult::Fail(
            "census snapshot missing — capture() did not run before the harness",
        );
    };
    // Per-driver selection (#2929): each facade publishes the
    // initcall names its per-driver features selected for this
    // build (`SELECTED_INITCALL_NAMES`, each entry gated on exactly
    // the same `cfg` as its registration), so a hand-written
    // partial config — gate on, some keys `"n"` — expects exactly
    // the `"y"` set. With the gate off the facade is not linked
    // and the selected set is empty, so the whole group drops out
    // exactly as the old group-granular filter did.
    #[cfg(feature = "drivers-net")]
    let net_selected: &[&str] = narf_drivers_net::SELECTED_INITCALL_NAMES;
    #[cfg(not(feature = "drivers-net"))]
    let net_selected: &[&str] = &[];
    #[cfg(feature = "drivers-storage")]
    let storage_selected: &[&str] = narf_drivers_storage::SELECTED_INITCALL_NAMES;
    #[cfg(not(feature = "drivers-storage"))]
    let storage_selected: &[&str] = &[];
    let nvme_on = cfg!(feature = "drivers-nvme");
    // Config `"m"` drivers (design §5.6): the `modules_load=`
    // argument lists the staged `.ko` guest paths — the only
    // in-kernel record of the `"m"` set (see `MODULE_DRIVERS`
    // above). Those drivers did not register built-in, so the
    // baseline-derived expectation subtracts their built-in names
    // too; without this a correct `"m"` build would fail here for
    // `"m"` reasons. A raw-`--features` conflict still fails: the
    // snapshot then HAS a name the expectation excludes (and the
    // exclusion smoke below names the driver and the cause).
    let (module_drivers, _) = match narf_boot::args().value("modules_load") {
        Some(value) => modules_load_drivers(value),
        None => (Vec::new(), 0),
    };
    let module_builtin_names = builtin_names_for_drivers(&module_drivers);
    let mut mismatch = false;
    for (i, stage) in narf_init::Stage::ALL.iter().enumerate() {
        let expected: Vec<&str> = baseline[i]
            .iter()
            .copied()
            .filter(|n| !NET_GROUP_NAMES.contains(n) || net_selected.contains(n))
            .filter(|n| !STORAGE_GROUP_NAMES.contains(n) || storage_selected.contains(n))
            .filter(|n| nvme_on || *n != "nvme")
            .filter(|n| !module_builtin_names.contains(n))
            .collect();
        if snap[i].iter().ne(expected.iter()) {
            mismatch = true;
            let _ = writeln!(
                narf_console::Writer,
                "census-mismatch: stage {} — baseline-derived expectation has {} initcalls, snapshot has {}",
                stage.name(),
                expected.len(),
                snap[i].len()
            );
            for (j, (want, got)) in expected.iter().zip(snap[i].iter()).enumerate() {
                if want != got {
                    let _ = writeln!(
                        narf_console::Writer,
                        "census-mismatch: {}[{j}]: expected {want}, snapshot has {got}",
                        stage.name()
                    );
                    break;
                }
            }
        }
    }
    if mismatch {
        return TestResult::Fail(
            "composition census differs from the recorded baseline (see census-mismatch lines)",
        );
    }
    TestResult::Pass
}
kernel_test_in!("frame/census", smoke_composition_census_matches_baseline);

/// Config `"m"` exclusion (design §5.6): every driver the config
/// staged as a `.ko` — i.e. every known driver in `modules_load=`
/// — must NOT have registered built-in. This is the tripwire for
/// the two silent-failure modes: a `"m"` driver linked built-in
/// by a raw `--features narf-drivers-net/<drv>` alongside
/// `--config` (no dev.rs conflict handling exists; the union rule
/// lets `--features` add the driver back), and a group with only
/// `"m"` keys whose gate was re-added the same way. It does not
/// read the recorded baseline, so it evaluates independently of
/// the baseline's known-stale state, on both arches. With no
/// `modules_load=` (the `all` / `minimal` configs, and every CI
/// kernel-test boot today) it passes vacuously.
fn smoke_config_module_drivers_not_built_in() -> TestResult {
    let Some(snap) = SNAPSHOT.lock().clone() else {
        return TestResult::Fail(
            "census snapshot missing — capture() did not run before the harness",
        );
    };
    let Some(modules_load) = narf_boot::args().value("modules_load") else {
        return TestResult::Pass;
    };
    let (drivers, _) = modules_load_drivers(modules_load);
    if drivers.is_empty() {
        return TestResult::Pass;
    }
    let mut offending = false;
    for driver in &drivers {
        for name in driver.builtin_names {
            if snap.iter().any(|stage| stage.contains(name)) {
                offending = true;
                let _ = writeln!(
                    narf_console::Writer,
                    "census-module-exclusion: {} is \"m\" in the config (staged as lib/modules/{}.ko) but registered built-in as {name} — the driver was linked into the image anyway, e.g. by a raw --features flag alongside --config",
                    driver.module_name, driver.stem,
                );
            }
        }
    }
    // Group-granular: a group with only `"m"` keys contributes no
    // gate at all, so the facade is not linked and the group must
    // have registered nothing — not just the `"m"` drivers' own
    // names, but the group's whole name set.
    if !cfg!(feature = "drivers-net") && drivers.iter().any(|driver| driver.group == "net") {
        for name in NET_GROUP_NAMES {
            if snap.iter().any(|stage| stage.contains(name)) {
                offending = true;
                let _ = writeln!(
                    narf_console::Writer,
                    "census-module-exclusion: net group is all-\"m\" (gate off) but {name} registered built-in",
                );
            }
        }
    }
    if !cfg!(feature = "drivers-storage") && drivers.iter().any(|driver| driver.group == "storage")
    {
        for name in STORAGE_GROUP_NAMES {
            if snap.iter().any(|stage| stage.contains(name)) {
                offending = true;
                let _ = writeln!(
                    narf_console::Writer,
                    "census-module-exclusion: storage group is all-\"m\" (gate off) but {name} registered built-in",
                );
            }
        }
        if snap.iter().any(|stage| stage.contains(&"nvme")) {
            offending = true;
            let _ = writeln!(
                narf_console::Writer,
                "census-module-exclusion: storage group is all-\"m\" (gate off) but nvme registered built-in",
            );
        }
    }
    if offending {
        return TestResult::Fail(
            "a config \"m\" driver registered built-in (see census-module-exclusion lines)",
        );
    }
    TestResult::Pass
}
kernel_test_in!("frame/census", smoke_config_module_drivers_not_built_in);

/// Staged-module-set equality (design §5.6): the `.ko` set staged
/// for autoload must equal exactly the set that loaded — no
/// missing module (staged but not loaded), no extra module
/// (loaded but not staged). Observation point: `modules_load=`
/// (the plan's autoload set, i.e. the config's `"m"` set for a
/// `--config`-only invocation — see `MODULE_DRIVERS` above)
/// against the loaded-module registry
/// (`narf_modules::registry::snapshot()`, names are the crates'
/// `narf_driver!` manifest names). `capture()` runs before the
/// harness, so no smoke has loaded a module yet: at this point
/// the registry holds exactly the autoloaded set, and a missing
/// entry means its `.ko` failed to load (or was never staged).
/// Exact for the config `"m"` set; count-based for user-supplied
/// `--module-crate` modules (see `diff_module_sets`). Does not
/// read the recorded baseline, so it evaluates independently of
/// the baseline's known-stale state, on both arches. With no
/// `modules_load=` it asserts the registry is empty.
fn smoke_staged_module_set_equals_loaded() -> TestResult {
    let (drivers, unknown) = match narf_boot::args().value("modules_load") {
        Some(value) => modules_load_drivers(value),
        None => (Vec::new(), 0),
    };
    let expected: Vec<&str> = drivers.iter().map(|driver| driver.module_name).collect();
    let loaded = narf_modules::registry::snapshot();
    let actual: Vec<&str> = loaded.iter().map(|module| module.name()).collect();
    let (missing, extra) = diff_module_sets(&expected, unknown, &actual);
    let count_mismatch = actual.len() != expected.len() + unknown;
    if missing.is_empty() && extra.is_empty() && !count_mismatch {
        return TestResult::Pass;
    }
    for name in &missing {
        let _ = writeln!(
            narf_console::Writer,
            "census-module-set: missing — staged for autoload but not loaded: {name}",
        );
    }
    for name in &extra {
        let _ = writeln!(
            narf_console::Writer,
            "census-module-set: extra — loaded but not staged for autoload: {name}",
        );
    }
    if count_mismatch {
        let _ = writeln!(
            narf_console::Writer,
            "census-module-set: count — modules_load lists {} entries, {} modules loaded",
            expected.len() + unknown,
            actual.len(),
        );
    }
    TestResult::Fail(
        "staged module set differs from the loaded module set (see census-module-set lines)",
    )
}
kernel_test_in!("frame/census", smoke_staged_module_set_equals_loaded);
