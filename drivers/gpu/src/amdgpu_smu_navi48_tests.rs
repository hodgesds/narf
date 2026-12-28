// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
#[path = "amdgpu_smu_navi48_profile_tests.rs"]
mod profile_tests;
use alloc::vec;
use core::{
    future::Future,
    task::{Context, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};
/// What cold boot allows, and the model PMFW then runs, for the fixture's
/// all-features board: every feature but the media owner's MM_DPM/DS_VCN.
const BOOT: u64 = !crate::amdgpu_navi48_media_power::FEATURES;
/// A running mask with only GFX DPM, protections, BACO and PMFW's own idle
/// states (no display DPM, deep sleep, GFX_ULV, GFXOFF or link DPM), for
/// fixtures that model an owner before its display transition.
const BASELINE: u64 = REQUIRED
    | (1 << 0)
    | (1 << 17)
    | FEATURE_BACO
    | (1 << 25)
    | (1 << 26)
    | (1 << 27)
    | (1 << 29)
    | (1 << 37)
    | (1 << 38)
    | (1 << 41)
    | (0x3f << 46)
    | (0xf << 55);
fn put(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn board() -> Vec<u8> {
    let mut b = vec![0; COMBO_BYTES];
    b[..2].copy_from_slice(&(COMBO_BYTES as u16).to_le_bytes());
    b[2] = 23;
    for (f, v) in [
        (6, 1344u16),
        (8, 4468),
        (10, 1372),
        (12, 3552),
        (14, 5284),
        (16, 528),
        (18, 4924),
        (20, 360),
    ] {
        b[f..f + 2].copy_from_slice(&v.to_le_bytes());
    }
    put(&mut b, DRIVER_BYTES + 4, u32::MAX);
    put(&mut b, DRIVER_BYTES + 8, u32::MAX);
    b
}
#[derive(Debug)]
struct Fake {
    regs: [u32; 0x9b],
    memory: Vec<u8>,
    board: Vec<u8>,
    commands: Vec<(u32, u32)>,
    stall: Option<u32>,
    reject: Option<u32>,
    /// Refuse only this message with this argument.
    reject_arg: Option<(u32, u32)>,
    interface: u32,
    enabled: u64,
    allowed: u64,
    reported: Option<u64>,
    revoke: Option<(u32, Cap<BusDeviceCap, Write>)>,
    dirty: bool,
    violation: bool,
    address: u64,
    policy: u32,
    uploaded: Vec<u8>,
    metrics: Vec<u8>,
    dpm_count: u32,
    activity: [[u8; 140]; 8],
    /// The monotonic clock the metrics cache reads.
    now_ns: u64,
}
impl Io for Fake {
    fn now_ns(&self) -> u64 {
        self.now_ns
    }
    fn wait_poll_limit(&self) -> Option<u32> {
        // The model answers every message synchronously in write(): the
        // response is final before the wait's first read. A wait still
        // unanswered after sixteen polls is a designed non-response
        // (stall) whose outcome is the timeout — reached by count
        // instead of burning the wall-clock deadline under the spin
        // executor (#879).
        Some(16)
    }
    fn read(&mut self, reg: u32) -> u32 {
        self.regs[reg as usize]
    }
    fn write(&mut self, reg: u32, value: u32) {
        self.regs[reg as usize] = value;
        if reg != MESSAGE {
            return;
        }
        let p = self.regs[ARGUMENT as usize];
        self.commands.push((value, p));
        if self.stall == Some(value) {
            return;
        }
        if self.reject == Some(value) || self.reject_arg == Some((value, p)) {
            self.regs[RESPONSE as usize] = 0xfd;
            return;
        }
        self.regs[RESPONSE as usize] = 1;
        self.regs[ARGUMENT as usize] = match value {
            3 => self.interface,
            2 => 0x684c00,
            0xe => {
                self.address = (p as u64) << 32;
                0
            }
            0xf => {
                self.address |= p as u64;
                0
            }
            0x12 => {
                self.violation |= !matches!(p, 1 | 5) && p & 0xffff != 7
                    || self.dirty
                    || self.address != 0x8_00003000;
                if p & 0xffff == 7 {
                    self.memory[..140].copy_from_slice(&self.activity[(p >> 16) as usize]);
                } else if p == 5 {
                    // Stale staging must have been cleared before PMFW writes.
                    self.violation |= self.memory[..METRICS_BYTES].iter().any(|&b| b != 0);
                    self.memory[..METRICS_BYTES].copy_from_slice(&self.metrics);
                } else {
                    self.memory[..COMBO_BYTES].copy_from_slice(&self.board);
                }
                0
            }
            0x13 => {
                self.violation |= (p != 0 && p != ((6 << 16) | 7)) || self.dirty;
                if p & 0xffff == 7 {
                    self.activity[6].copy_from_slice(&self.memory[..140]);
                } else {
                    self.uploaded = self.memory[..POWER_BYTES].to_vec();
                }
                0
            }
            5 => {
                self.allowed = (self.allowed & 0xffff_ffff) | (u64::from(p) << 32);
                0
            }
            4 => {
                self.allowed = (self.allowed & !0xffff_ffff) | u64::from(p);
                0
            }
            0xc => self.reported.unwrap_or(self.enabled) as u32,
            0xd => (self.reported.unwrap_or(self.enabled) >> 32) as u32,
            // PPCLK_GFXCLK, or PPCLK_UCLK in the high half.
            0x1d if p >> 16 == 2 => 96,
            0x1e if p >> 16 == 2 => 1258,
            0x1d => 500,
            0x1e => 3100,
            0x1f if p & 0xffff == 0xff => self.dpm_count,
            0x1f if p >> 16 == 2 => 1258,
            // SOCCLK, FCLK, DCLK_0 and VCLK_0: a distinct first level and
            // the same top level at every later index.
            0x1f if matches!(p >> 16, 1 | 3 | 4 | 5) => {
                let (first, top) = match p >> 16 {
                    1 => (400, 1200),
                    3 => (600, 2000),
                    4 => (300, 1100),
                    _ => (350, 1300),
                };
                if p & 0xffff == 0 {
                    first
                } else {
                    top
                }
            }
            0x1f => 3100,
            0x4d | 0x36 | 0x24 | 0x19 | 0x1a | 0x20 | 0x28..=0x2d | 0x32 | 0x3b | 0x15..=0x17 => 0,
            6 => {
                self.enabled = self.allowed;
                0
            }
            8 => {
                self.enabled |= p as u64;
                0
            }
            9 => {
                self.enabled |= (p as u64) << 32;
                0
            }
            0xa => {
                self.enabled &= !u64::from(p);
                0
            }
            0xb => {
                self.enabled &= !(u64::from(p) << 32);
                0
            }
            0x33 => {
                self.violation |= p != 0; // AC power source
                304
            }
            _ => panic!("unknown SMU14 message"),
        };
        if let Some((message, cap)) = self.revoke {
            if message == value {
                cap.revoke();
            }
        }
    }
    fn check_policy(&mut self) -> Result<(), Error> {
        if self.policy == 0 {
            Ok(())
        } else {
            Err(Error::PowerPolicy(self.policy))
        }
    }
    fn write_buffer(&mut self, offset: usize, b: &[u8]) {
        self.memory[offset..offset + b.len()].copy_from_slice(b);
        self.dirty = true;
    }
    fn read_buffer(&mut self, offset: usize, b: &mut [u8]) {
        b.copy_from_slice(&self.memory[offset..offset + b.len()]);
    }
    fn flush(&mut self) -> Result<(), Error> {
        self.dirty = false;
        Ok(())
    }
}
fn fixture() -> (Pool, Engine<Fake>) {
    let mapping = MmioRegion {
        phys: narf_memory::PhysAddr::new(0x90003000),
        virt: 0x3000,
        len: 1 << 20,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    // SAFETY: Fake implements every VRAM access; bookkeeping only.
    let pool = unsafe { Pool::from_owned_range(mapping, 0x8_00003000) }.unwrap();
    let memory = pool.reserve(TRANSFER_BYTES as u64).unwrap();
    (
        pool,
        Engine {
            io: Fake {
                regs: [0; 0x9b],
                memory: vec![0; TRANSFER_BYTES],
                board: board(),
                commands: Vec::new(),
                stall: None,
                reject: None,
                reject_arg: None,
                interface: DRIVER_INTERFACE,
                enabled: 0,
                allowed: 0,
                reported: None,
                revoke: None,
                dirty: false,
                violation: false,
                address: 0,
                policy: 0,
                uploaded: Vec::new(),
                metrics: vec![0; METRICS_BYTES],
                dpm_count: 0x8000_0002,
                activity: [[0x5a; 140]; 8],
                now_ns: 0,
            },
            authority: Cap::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)"),
            memory,
            state: State::Prepared,
            versions: None,
            board: vec![0; COMBO_BYTES],
            features: 0,
            power: None,
            limits: None,
            protection: 0,
            level: ForcedLevel::Auto,
            profile: PowerProfile::BootupDefault,
            coefficients: None,
            custom_coefficients: None,
            baco: BacoState::Exit,
            boot_enabled: 0,
            metrics: None,
            pstates: None,
            pcie: pcie::PcieCaps {
                gen: 4,
                width: 6,
                dynamic: true,
            },
        },
    )
}
fn run<T>(f: impl Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(f)
}
fn pstate_engine() -> (Pool, Engine<Fake>) {
    let (pool, mut e) = fixture();
    e.io.board[3948..3950].copy_from_slice(&2400u16.to_le_bytes());
    e.io.board[3950..3952].copy_from_slice(&2800u16.to_le_bytes());
    run(e.verify()).unwrap();
    run(e.read_board()).unwrap();
    run(e.upload_board()).unwrap();
    run(e.configure_power()).unwrap();
    run(e.enable_display_power()).unwrap();
    (pool, e)
}
fn rdna4_pstates_use_board_base_game_and_live_dpm_tables() -> TestResult {
    let (_pool, mut e) = pstate_engine();
    let before = e.io.commands.len();
    let p = run(e.read_pstates(None, None)).unwrap();
    assert_eq!(
        (p.gfx_standard, p.memory_standard, p.gfx_peak, p.memory_peak),
        (2400, 1258, 2800, 1258)
    );
    assert_eq!(
        &e.io.commands[before..],
        &[
            (0xc, 0),
            (0xd, 0),
            (0x1f, 0xff),
            (0x1f, 1),
            (0x1f, 0x200ff),
            (0x1f, 0x20001)
        ]
    );
    e.board[3948..3950].copy_from_slice(&0u16.to_le_bytes());
    e.board[3950..3952].copy_from_slice(&3200u16.to_le_bytes());
    // The pstate table is filled once (Linux `smu->pstate_table`,
    // populated by `smu_v14_0_2_populate_umd_state_clk` and served from
    // the cache by `smu_read_sensor`): a second read on the same engine
    // serves the same table even if the board image changes, and sends no
    // further mailbox messages. Each scenario below therefore uses a fresh
    // engine, like the Navi22 sibling test.
    let commands = e.io.commands.len();
    let p = run(e.read_pstates(None, None)).unwrap();
    assert_eq!(
        (p.gfx_standard, p.memory_standard, p.gfx_peak, p.memory_peak),
        (2400, 1258, 2800, 1258)
    );
    assert_eq!(e.io.commands.len(), commands);
    // No board base clock: the standard clock falls back to the live DPM
    // max, and a game clock above that max is clamped to it.
    let (_pool, mut e) = pstate_engine();
    e.board[3948..3950].copy_from_slice(&0u16.to_le_bytes());
    e.board[3950..3952].copy_from_slice(&3200u16.to_le_bytes());
    let p = run(e.read_pstates(None, None)).unwrap();
    assert_eq!((p.gfx_standard, p.gfx_peak), (3100, 3100));
    // UCLK DPM off: the boot memory clock is the fallback, and no
    // GetDpmFreqByIndex is sent for UCLK.
    let (_pool, mut e) = pstate_engine();
    e.io.enabled &= !FEATURE_DPM_UCLK;
    let before = e.io.commands.len();
    let p = run(e.read_pstates(None, Some(900))).unwrap();
    assert_eq!((p.memory_standard, p.memory_peak), (900, 900));
    assert!(!e.io.commands[before..]
        .iter()
        .any(|&(msg, arg)| msg == 0x1f && arg >> 16 == 2));
    // A fallback-derived table is not cached fill-once: once UCLK DPM
    // runs, the next read re-derives the live table (Linux fills
    // `pstate_table` from the live DPM tables at late-init).
    e.io.enabled |= FEATURE_DPM_UCLK;
    let p = run(e.read_pstates(None, Some(900))).unwrap();
    assert_eq!((p.memory_standard, p.memory_peak), (1258, 1258));
    // A `pp_dpm_*` soft-range pin does not invalidate the live table:
    // Linux's pin store never repopulates `pstate_table`, so the next
    // read serves the cache and sends no further pstate messages.
    run(e.set_soft_range(2, 1000, 1000)).unwrap();
    let commands = e.io.commands.len();
    let p = run(e.read_pstates(None, None)).unwrap();
    assert_eq!(
        (p.gfx_standard, p.memory_standard, p.gfx_peak, p.memory_peak),
        (2400, 1258, 2800, 1258)
    );
    assert_eq!(e.io.commands.len(), commands);
    // GFXCLK DPM off: the boot gfx clock is the fallback, likewise
    // uncached — DPM on, the live table replaces it.
    let (_pool, mut e) = pstate_engine();
    e.io.enabled &= !(1 << 1);
    let p = run(e.read_pstates(Some(700), Some(900))).unwrap();
    assert_eq!((p.gfx_standard, p.gfx_peak), (700, 700));
    e.io.enabled |= 1 << 1;
    let p = run(e.read_pstates(Some(700), Some(900))).unwrap();
    assert_eq!((p.gfx_standard, p.gfx_peak), (2400, 2800));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48",
    rdna4_pstates_use_board_base_game_and_live_dpm_tables
);

/// `smu_v14_0_2_set_default_dpm_table` caps the GFXCLK table's top level at
/// GameClockAc, and `high` (`smu_v14_0_set_performance_level`) pins that
/// level: 2800 MHz on a board whose PMFW maximum is 3100, never above.
fn smu14_high_pins_the_game_clock_capped_gfx_max() -> TestResult {
    let (_pool, mut e) = pstate_engine();
    let Some(power) = e.power else {
        return TestResult::Fail("no power status");
    };
    if power.gfx_max_mhz != 2800 {
        return TestResult::Fail("GFX max not capped at GameClockAc");
    }
    e.io.commands.clear();
    run(e.set_performance_level(ForcedLevel::High)).unwrap();
    let gfx: Vec<_> =
        e.io.commands
            .iter()
            .copied()
            .filter(|&(msg, arg)| matches!(msg, 0x19 | 0x1a) && arg >> 16 == 0)
            .collect();
    if gfx != [(0x1a, 2801), (0x19, 2800)] {
        return TestResult::Fail("high pins above the reported maximum");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48",
    smu14_high_pins_the_game_clock_capped_gfx_max
);

fn rdna4_pstate_errors_and_cancellation_keep_native_mailbox_ownership() -> TestResult {
    let (_pool, mut e) = pstate_engine();
    for count in [0, 0x8000_0000, 0x100, u32::MAX] {
        e.io.dpm_count = count;
        assert_eq!(run(e.read_pstates(None, None)), Err(Error::Invalid));
        assert_eq!(e.state, State::DisplayPowerReady);
    }
    e.io.dpm_count = 2;
    e.io.reject = Some(0x1f);
    assert_eq!(run(e.read_pstates(None, None)), Err(Error::Rejected(0xfd)));
    assert_eq!(e.state, State::DisplayPowerReady);
    e.io.reject = None;
    e.io.stall = Some(0x1f);
    {
        let mut future = alloc::boxed::Box::pin(e.read_pstates(None, None));
        assert!(future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }
    assert_eq!(e.state, State::Runtime);
    let before = e.io.commands.len();
    assert_eq!(run(e.read_pstates(None, None)), Err(Error::Busy));
    assert_eq!(e.io.commands.len(), before);
    let (_pool, mut e) = pstate_engine();
    e.io.revoke = Some((0x1f, e.authority));
    assert_eq!(run(e.read_pstates(None, None)), Err(Error::Revoked));
    assert_eq!(e.state, State::Failed);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48",
    rdna4_pstate_errors_and_cancellation_keep_native_mailbox_ownership
);

/// The `pp_dpm_*` level list is the count query plus one
/// `GetDpmFreqByIndex` per level, lowest first.
fn rdna4_dpm_levels_walk_the_full_table() -> TestResult {
    let (_pool, mut e) = pstate_engine();
    e.io.dpm_count = 3;
    let before = e.io.commands.len();
    let (levels, fine_grained) = run(e.dpm_levels(0)).unwrap();
    // GFXCLK's top level is the fixture board's GameClockAc (2800).
    assert_eq!(levels, alloc::vec![3100, 3100, 2800]);
    assert!(!fine_grained);
    assert_eq!(
        e.io.commands[before..],
        [(0x1f, 0xff), (0x1f, 0), (0x1f, 1), (0x1f, 2),]
    );
    assert_eq!(e.state, State::DisplayPowerReady);
    // A bad count fails before any level is published.
    e.io.dpm_count = 0;
    assert_eq!(run(e.dpm_levels(0)), Err(Error::Invalid));
    assert_eq!(e.state, State::DisplayPowerReady);
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/navi48", rdna4_dpm_levels_walk_the_full_table);

/// `pp_dpm_*` enumeration: the 0xff count read, then one read per level,
/// with the fine-grained flag from bit 31 of the count response. The
/// fake's default count is `0x8000_0002` (fine-grained, two levels);
/// a bare `2` is the same table discrete. A malformed count is
/// `Invalid` with the owner reusable, like the pstate path above.
fn rdna4_dpm_levels_enumerate_and_flag_fine_grained() -> TestResult {
    let (_pool, mut e) = pstate_engine();
    let before = e.io.commands.len();
    let (levels, fine_grained) = run(e.dpm_levels(PPCLK_GFXCLK)).unwrap();
    assert_eq!(levels, vec![3100, 2800]);
    assert!(fine_grained);
    assert_eq!(
        &e.io.commands[before..],
        &[(0x1f, 0xff), (0x1f, 0), (0x1f, 1)]
    );
    let before = e.io.commands.len();
    let (levels, fine_grained) = run(e.dpm_levels(PPCLK_UCLK)).unwrap();
    assert_eq!(levels, vec![1258, 1258]);
    assert!(fine_grained);
    assert_eq!(
        &e.io.commands[before..],
        &[(0x1f, 0x200ff), (0x1f, 0x20000), (0x1f, 0x20001)]
    );
    e.io.dpm_count = 2;
    let (levels, fine_grained) = run(e.dpm_levels(PPCLK_GFXCLK)).unwrap();
    assert_eq!(levels, vec![3100, 2800]);
    assert!(!fine_grained);
    for count in [0, 0x8000_0000, 0x100, u32::MAX] {
        e.io.dpm_count = count;
        assert_eq!(run(e.dpm_levels(PPCLK_GFXCLK)), Err(Error::Invalid));
        assert_eq!(e.state, State::DisplayPowerReady);
    }
    e.io.dpm_count = 2;
    assert!(run(e.dpm_levels(PPCLK_GFXCLK)).is_ok());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48",
    rdna4_dpm_levels_enumerate_and_flag_fine_grained
);

/// smu_v14_0_2_set_default_dpm_table: the GFXCLK table's top level is
/// lowered to a nonzero, lower GameClockAc (combo 3950); a higher or zero
/// GameClockAc and every other clock leave PMFW's levels alone.
fn rdna4_pp_dpm_sclk_top_level_is_capped_at_game_clock() -> TestResult {
    for (game, top) in [(2970u16, 2970), (3200, 3100), (0, 3100)] {
        let (_pool, mut e) = pstate_engine();
        e.board[GAME_CLOCK_AC..GAME_CLOCK_AC + 2].copy_from_slice(&game.to_le_bytes());
        e.io.dpm_count = 3;
        let (levels, _) = run(e.dpm_levels(PPCLK_GFXCLK)).unwrap();
        assert_eq!(levels, vec![3100, 3100, top]);
        let (levels, _) = run(e.dpm_levels(PPCLK_UCLK)).unwrap();
        assert_eq!(levels, vec![1258, 1258, 1258]);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48",
    rdna4_pp_dpm_sclk_top_level_is_capped_at_game_clock
);

/// A `pp_dpm_*` pin is SoftMax then SoftMin on that domain, with
/// SMU14's `+1` rounding on the maximum that `set_performance_level` applies;
/// an empty or inverted range is refused before any message is sent.
fn rdna4_set_soft_range_pins_one_domain_max_before_min() -> TestResult {
    let (_pool, mut e) = pstate_engine();
    let before = e.io.commands.len();
    assert_eq!(run(e.set_soft_range(2, 1000, 1000)), Ok(()));
    assert_eq!(
        e.io.commands[before..],
        [(0x1a, (2 << 16) | 1001), (0x19, (2 << 16) | 1000),]
    );
    assert_eq!(e.state, State::DisplayPowerReady);
    let before = e.io.commands.len();
    assert_eq!(run(e.set_soft_range(2, 0, 1000)), Err(Error::Invalid));
    assert_eq!(run(e.set_soft_range(2, 1200, 1000)), Err(Error::Invalid));
    assert_eq!(e.io.commands.len(), before);
    assert_eq!(e.state, State::DisplayPowerReady);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48",
    rdna4_set_soft_range_pins_one_domain_max_before_min
);
fn smu14_board_roundtrip_and_protection_policy() -> TestResult {
    let (pool, mut e) = fixture();
    if run(e.verify())
        != Ok(Versions {
            firmware: 0x684c00,
            interface: 0x2e,
        })
        || run(e.read_board()).is_err()
        || run(e.upload_board()).is_err()
    {
        return TestResult::Fail("SMU14 handshake/board transfer failed");
    }
    let p = run(e.configure_power()).unwrap();
    if e.io.violation
        || e.io.uploaded != e.io.board[DRIVER_BYTES..]
        || e.state != State::PowerReady
        || p.allowed != BOOT
        || p.enabled != BOOT
        || p.gfx_min_mhz != 500
        || p.gfx_max_mhz != 3100
        || p.uclk_mhz != Some((96, 1258))
        || e.io.commands
            != [
                (3, 0),
                (2, 0),
                (0xe, 8),
                (0xf, 0x3000),
                (0x12, 1),
                (0xe, 8),
                (0xf, 0x3000),
                (0x13, 0),
                (0x36, 0),
                (5, (BOOT >> 32) as u32),
                (4, BOOT as u32),
                (6, 0),
                (0xc, 0),
                (0xd, 0),
                (0x1d, 0),
                (0x1e, 0),
                // UCLK DPM now runs at cold boot, so its range is read here.
                (0x1d, 2 << 16),
                (0x1e, 2 << 16),
                // Linux-AUTO soft ranges, max before min: GFXCLK, SOCCLK, UCLK.
                (0x1a, 0xffff),
                (0x19, 0),
                (0x1a, 0x1_ffff),
                (0x19, 0x1_0000),
                (0x1a, 0x2_ffff),
                (0x19, 0x2_0000),
            ]
        || run(e.configure_power()) != Err(Error::Busy)
    {
        return TestResult::Fail("SMU14 table address/order or boot policy");
    }
    drop(e);
    if pool.available() != 1 << 20 {
        return TestResult::Fail("completed SMU transfer memory leaked");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu14",
    smu14_board_roundtrip_and_protection_policy
);

/// smu_v14_0_2_init_allowed_features allows every feature at SMU hw_init, so
/// PMFW's FW_DSTATE (17) and ATHUB_MMHUB_PG (47) idle states run from cold
/// boot whenever the board's FeaturesToRun has them, and never otherwise.
fn smu14_boot_runs_pmfw_idle_power_states_the_board_supports() -> TestResult {
    let bits: u64 = (1 << 17) | (1 << 47);
    for supported in [true, false] {
        let (_pool, mut e) = fixture();
        if !supported {
            let at = DRIVER_BYTES + 4;
            let features = u64::from(u32::from_le_bytes(
                e.io.board[at..at + 4].try_into().unwrap(),
            )) | u64::from(u32::from_le_bytes(
                e.io.board[at + 4..at + 8].try_into().unwrap(),
            )) << 32;
            let features = features & !bits;
            e.io.board[at..at + 4].copy_from_slice(&(features as u32).to_le_bytes());
            e.io.board[at + 4..at + 8].copy_from_slice(&((features >> 32) as u32).to_le_bytes());
        }
        run(e.verify()).unwrap();
        run(e.read_board()).unwrap();
        run(e.upload_board()).unwrap();
        let p = run(e.configure_power()).unwrap();
        let want = if supported { bits } else { 0 };
        if p.allowed & bits != want || p.enabled & bits != want {
            return TestResult::Fail("PMFW idle power states do not follow the board");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu14",
    smu14_boot_runs_pmfw_idle_power_states_the_board_supports
);

/// `amdgpu_device_get_pcie_info` + `smu_smc_hw_setup`: the platform link
/// caps come from the first bridge outside the dGPU's own (ATI) switches
/// when the link may switch dynamically, from the narrowest negotiated link
/// of the chain otherwise, and from the default masks on a root bus.
fn smu14_pcie_caps_follow_linux_partner_rules() -> TestResult {
    use pcie::{platform_caps, Link, PcieCaps};
    // LNKCAP: max speed in bits 3:0, max width in bits 9:4. LNKCAP2: the
    // supported-speeds vector in bits 7:1. LNKSTA: speed 3:0, width 9:4.
    let link = |vendor, speed: u32, width: u32, lnksta: u16| Link {
        vendor,
        lnkcap: speed | width << 4,
        lnkcap2: ((1 << (speed + 1)) - 1) & 0xfe,
        lnksta,
    };
    let gpu = link(0x1002, 5, 16, 5 | 16 << 4);
    let usp = link(0x1002, 5, 16, 5 | 16 << 4);
    let dsp = link(0x1002, 5, 16, 5 | 16 << 4);
    let caps = |gen, width, dynamic| PcieCaps {
        gen,
        width,
        dynamic,
    };
    // A Gen4 x16 root port above the dGPU's internal switches.
    let root = link(0x1022, 4, 16, 3 | 8 << 4);
    if platform_caps(&[gpu, usp, dsp, root], true) != caps(3, 6, true) {
        return TestResult::Fail("partner caps skip the dGPU's own switches");
    }
    // Gen5 x8 partner; the pre-3.0 LNKCAP-only form of a Gen2 x4 one.
    if platform_caps(&[gpu, link(0x8086, 5, 8, 0)], true) != caps(4, 4, true)
        || platform_caps(
            &[
                gpu,
                Link {
                    lnkcap2: 0,
                    ..link(0x1022, 2, 4, 0)
                },
            ],
            true,
        ) != caps(1, 3, true)
    {
        return TestResult::Fail("partner speed and width ladder");
    }
    // Only the dGPU's own switches, or a root bus: the default masks.
    if platform_caps(&[gpu, usp, dsp], true) != caps(1, 6, true)
        || platform_caps(&[gpu], false) != caps(1, 6, false)
    {
        return TestResult::Fail("unknown partner or root bus defaults");
    }
    // 2.5 GT/s and 64 GT/s fall to GEN1 alone; a zero LNKCAP is an unknown
    // width; x32 is width 7.
    if platform_caps(&[gpu, link(0x1022, 1, 32, 0)], true) != caps(0, 7, true)
        || platform_caps(&[gpu, link(0x1022, 6, 16, 0)], true) != caps(0, 6, true)
        || platform_caps(
            &[
                gpu,
                Link {
                    lnkcap: 0,
                    lnkcap2: 0,
                    ..root
                },
            ],
            true,
        ) != caps(1, 6, true)
    {
        return TestResult::Fail("speed/width outside the ladder");
    }
    // No dynamic switching: the narrowest negotiated link of the whole
    // chain (the root port's Gen3 x8 here), the dGPU's switches included.
    if platform_caps(&[gpu, usp, dsp, root], false) != caps(2, 4, false) {
        return TestResult::Fail("current bandwidth without dynamic switching");
    }
    // A later link of equal bandwidth wins (Gen2 x8 and Gen1 x16 both
    // carry 32000 Mb/s); a link reporting no bandwidth wins, as an unknown
    // speed and a width outside the ladder.
    let x8_gen2 = link(0x1022, 2, 8, 2 | 8 << 4);
    let x16_gen1 = link(0x1022, 1, 16, 1 | 16 << 4);
    if platform_caps(&[gpu, x8_gen2, x16_gen1], false) != caps(0, 6, false)
        || platform_caps(&[gpu, x16_gen1, x8_gen2], false) != caps(1, 4, false)
        || platform_caps(&[gpu, link(0x1022, 4, 16, 0)], false) != caps(1, 0, false)
    {
        return TestResult::Fail("pcie_bandwidth_available tie and zero rules");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu14",
    smu14_pcie_caps_follow_linux_partner_rules
);

/// `smu_v14_0_2_update_pcie_parameters` from `smu_smc_hw_setup`: after the
/// allowed mask and before EnableAllSmuFeatures, one OverridePcieParameters
/// per board link level the platform cannot carry (all levels, forced to
/// one setting, without dynamic switching). All-zero levels are skipped
/// and the remaining ones renumbered.
fn smu14_boot_overrides_pcie_levels_before_enabling_features() -> TestResult {
    // SkuTable_t's PcieGenSpeed / PcieLaneCount / LclkFreq, at
    // PPTable_t offsets 1136 / 1139 / 1142 after the 1344-byte header.
    let table = |e: &mut Engine<Fake>| {
        for (level, (gen, lanes, lclk)) in [(1u8, 6u8, 300u16), (0, 0, 0), (4, 6, 1000)]
            .into_iter()
            .enumerate()
        {
            e.io.board[2480 + level] = gen;
            e.io.board[2483 + level] = lanes;
            e.io.board[2486 + 2 * level..2488 + 2 * level].copy_from_slice(&lclk.to_le_bytes());
        }
    };
    let boot = |gen, width, dynamic, board: bool| {
        let (pool, mut e) = fixture();
        e.pcie = pcie::PcieCaps {
            gen,
            width,
            dynamic,
        };
        if board {
            table(&mut e);
        }
        run(e.verify()).unwrap();
        run(e.read_board()).unwrap();
        run(e.upload_board()).unwrap();
        e.io.commands.clear();
        let result = run(e.configure_power());
        (pool, e, result)
    };
    let overrides = |e: &Engine<Fake>| -> Option<Vec<u32>> {
        let start = e.io.commands.iter().position(|&(m, _)| m == 4)?;
        let end = e.io.commands.iter().position(|&(m, _)| m == 6)?;
        Some(
            e.io.commands[start + 1..end]
                .iter()
                .map(|&(m, arg)| if m == 0x20 { arg } else { u32::MAX })
                .collect(),
        )
    };
    // (slot gen, slot width, dynamic link switching), expected 0x20 args.
    type Case = ((u8, u8, bool), &'static [u32]);
    let cases: [Case; 5] = [
        // Fits the slot: nothing to override.
        ((4, 6, true), &[]),
        // Gen4 x8 slot: level 0 narrowed, level 1 (board level 2) slowed.
        ((3, 4, true), &[1 << 8 | 4, 1 << 16 | 3 << 8 | 4]),
        // No dynamic switching: every level forced to the top level.
        ((4, 6, false), &[4 << 8 | 6, 1 << 16 | 4 << 8 | 6]),
        // ... capped by the slot where it is lower.
        ((2, 7, false), &[2 << 8 | 6, 1 << 16 | 2 << 8 | 6]),
        ((0, 0, false), &[0, 1 << 16]),
    ];
    for ((gen, width, dynamic), want) in cases {
        let (_pool, e, result) = boot(gen, width, dynamic, true);
        if result.is_err() || overrides(&e).as_deref() != Some(want) {
            return TestResult::Fail("OverridePcieParameters levels or order");
        }
    }
    // A board without a link table sends nothing.
    let (_pool, e, result) = boot(0, 0, false, false);
    if result.is_err() || overrides(&e).as_deref() != Some(&[] as &[u32]) {
        return TestResult::Fail("override without a board link table");
    }
    // A refusal fails hw_init before any feature is enabled.
    let (_pool, mut e) = fixture();
    e.pcie = pcie::PcieCaps {
        gen: 1,
        width: 6,
        dynamic: false,
    };
    table(&mut e);
    e.io.reject = Some(0x20);
    run(e.verify()).unwrap();
    run(e.read_board()).unwrap();
    run(e.upload_board()).unwrap();
    if run(e.configure_power()) != Err(Error::Rejected(0xfd))
        || e.state != State::Failed
        || e.io.commands.iter().any(|&(m, _)| m == 6)
    {
        return TestResult::Fail("refused link override must fail hw_init");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu14",
    smu14_boot_overrides_pcie_levels_before_enabling_features
);
fn smu14_rejects_malformed_board_and_tolerates_foreign_interface() -> TestResult {
    let valid = board();
    for end in 0..valid.len() {
        if board_features(&valid[..end]).is_ok() {
            return TestResult::Fail("truncated SMU14 combo accepted");
        }
    }
    for f in [0, 2, 6, 8, 10, 12, 14, 16, 18, 20, DRIVER_BYTES] {
        let mut b = valid.clone();
        b[f] ^= 1;
        if board_features(&b).is_ok() {
            return TestResult::Fail("invalid combo format or relative subtable offset");
        }
    }
    // smu_cmn_check_fw_version logs an interface mismatch and continues;
    // only an absent device (all-ones) stops the handshake.
    let (_, mut e) = fixture();
    e.io.interface = 0x2f;
    if run(e.verify())
        != Ok(Versions {
            firmware: 0x684c00,
            interface: 0x2f,
        })
        || e.io.commands != [(3, 0), (2, 0)]
        || run(e.read_board()).is_err()
    {
        return TestResult::Fail("PMFW interface mismatch was fatal");
    }
    let (_, mut e) = fixture();
    e.io.interface = u32::MAX;
    if run(e.verify()) != Err(Error::DeviceGone)
        || e.io.commands != [(3, 0)]
        || run(e.read_board()) != Err(Error::Busy)
    {
        return TestResult::Fail("all-ones interface accepted or used after failure");
    }
    let (_, mut e) = fixture();
    run(e.verify()).unwrap();
    e.io.policy = 2;
    if run(e.read_board()) != Err(Error::PowerPolicy(2)) || e.io.commands.len() != 2 {
        return TestResult::Fail("SCPM policy ignored before board transfer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu14",
    smu14_rejects_malformed_board_and_tolerates_foreign_interface
);
fn smu14_cancelled_dma_and_revocation_do_not_recycle_or_retry() -> TestResult {
    for message in [0xe, 0xf, 0x12, 0x13] {
        let (pool, mut e) = fixture();
        run(e.verify()).unwrap();
        if message == 0x13 {
            run(e.read_board()).unwrap();
        }
        e.io.stall = Some(message);
        {
            let f = async {
                if message == 0x13 {
                    e.upload_board().await
                } else {
                    e.read_board().await
                }
            };
            let mut f = core::pin::pin!(f);
            for _ in 0..8 {
                if f.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_ready()
                {
                    return TestResult::Fail("stalled SMU DMA completed");
                }
            }
        }
        if run(e.read_board()) != Err(Error::Busy) || run(e.upload_board()) != Err(Error::Busy) {
            return TestResult::Fail("cancelled SMU transaction replayed");
        }
        drop(e);
        if pool.available() != (1 << 20) - TRANSFER_BYTES as u64 {
            return TestResult::Fail("SMU-owned DMA buffer recycled");
        }
    }
    let (pool, mut e) = fixture();
    run(e.verify()).unwrap();
    let authority = e.authority;
    {
        let mut f = core::pin::pin!(e.read_board());
        if f.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
        {
            return TestResult::Fail("board staging failed to yield");
        }
        authority.revoke();
        if run(f) != Err(Error::Revoked) {
            return TestResult::Fail("revoked SMU staging continued");
        }
    }
    if e.io.commands.len() != 2 {
        return TestResult::Fail("revoked SMU staging published address");
    }
    drop(e);
    if pool.available() != 1 << 20 {
        return TestResult::Fail("unpublished SMU staging leaked");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu14",
    smu14_cancelled_dma_and_revocation_do_not_recycle_or_retry
);

/// A PCI function outside every ECAM segment, with no bridge registered
/// above it: its config reads are all ones (no PCIe capability), so the
/// constructor derives Linux's root-bus default link caps.
fn no_pci() -> narf_bus::BusDevice {
    let addr = narf_bus::PcieAddr::new(0, 0xc4, 0, 0);
    narf_bus::BusDevice {
        addr: narf_bus::BusAddr::Pcie(addr),
        kind: narf_bus::BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
        id: narf_bus::DeviceId {
            vendor: 0x1002,
            device: 0x7550,
            class: 0x030000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
    }
}
fn smu14_constructor_resolves_bank_one_and_validates_pool() -> TestResult {
    let (pool, e) = fixture();
    drop(e);
    let mut g = crate::amdgpu_navi48_firmware::tests::gpu();
    let mut regs = vec![0; 0x80000 / 4];
    g.regs.virt = regs.as_mut_ptr() as u64;
    g.regs.len = 0x80000;
    g.fb_bar = MmioRegion {
        phys: narf_memory::PhysAddr::new(0x90000000),
        virt: 0,
        len: 256 << 20,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    g.vram.visible_size = 256 << 20;
    g.vram.size = 16 << 30;
    g.ip_blocks[0].num_bases = 2;
    g.ip_blocks[1].base_addrs[0] = 0x20000; // Unused bank is outside BAR5.
    g.ip_blocks[1].base_addrs[1] = 0x11000;
    let ip = |id, v: (u8, u8, u8), bank, base| {
        let mut bases = [0; crate::amdgpu_discovery::MAX_BASE_ADDRS];
        bases[bank] = base;
        crate::amdgpu_discovery::IpBlock {
            hw_id: id,
            instance: 0,
            major: v.0,
            minor: v.1,
            revision: v.2,
            sub_revision: 0,
            variant: 0,
            base_addrs: bases,
            num_bases: 3,
        }
    };
    g.ip_blocks.extend([
        ip(ip::HW_ID_MP0, (14, 0, 3), 0, 0x10000),
        ip(ip::HW_ID_NBIF, (7, 7, 0), 2, 0xd20),
        ip(ip::HW_ID_HDP, (6, 1, 0), 0, 0),
    ]);
    regs[0x1614] = 0x800;
    regs[0x1615] = 0xbff;
    regs[0x15a7] = 0x100;
    let before = regs.clone();
    let pci = no_pci();
    // SAFETY: constructor reads only modeled GMC registers; no run calls occur.
    let smu = unsafe {
        Smu::after_upload(
            &g,
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
            &pool,
            &pci,
        )
    }
    .unwrap();
    if smu.engine.io.base != 0x44000 || smu.state() != State::Prepared || regs != before {
        return TestResult::Fail("SMU14 used MP1 bank zero or wrote hardware at construction");
    }
    // amdgpu_device_get_pcie_info on a root-bus function: Gen1|Gen2, x1-x16.
    if (smu.engine.pcie.gen, smu.engine.pcie.width) != (1, 6) {
        return TestResult::Fail("SMU14 platform link caps without a PCIe chain");
    }
    drop(smu);
    // smu_v14_0_2_ppt serves MP1 14.0.2 (Navi44) and 14.0.3 (Navi48) alike.
    for profile in crate::amdgpu_rdna4::tests::Profile::ALL {
        profile.apply(&mut g);
        // SAFETY: as above; construction only.
        let smu = unsafe {
            Smu::after_upload(
                &g,
                Cap::bootstrap_with(&crate::creator::creator())
                    .expect("creator-gated mint (#1538)"),
                &pool,
                &pci,
            )
        };
        if !smu.is_ok_and(|s| s.engine.io.base == 0x44000 && s.state() == State::Prepared) {
            return TestResult::Fail("SMU14 constructor refused an RDNA4 profile");
        }
    }
    crate::amdgpu_rdna4::tests::Profile::Navi48.apply(&mut g);
    let cap = Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    cap.revoke();
    if !matches!(
        // SAFETY: revoked constructor cannot access MMIO.
        unsafe { Smu::after_upload(&g, cap, &pool, &pci) },
        Err(Error::Revoked)
    ) {
        return TestResult::Fail("SMU14 constructor ignored current PCI authority");
    }
    g.fb_bar.phys = narf_memory::PhysAddr::new(0xa0000000);
    if !matches!(
        // SAFETY: wrong mapping must be rejected before any buffer use.
        unsafe {
            Smu::after_upload(
                &g,
                Cap::bootstrap_with(&crate::creator::creator())
                    .expect("creator-gated mint (#1538)"),
                &pool,
                &pci,
            )
        },
        Err(Error::Invalid)
    ) {
        return TestResult::Fail("SMU14 accepted another GPU's pool");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu14",
    smu14_constructor_resolves_bank_one_and_validates_pool
);

fn smu14_timeout_and_rejection_prevent_later_power_commands() -> TestResult {
    let (pool, mut e) = fixture();
    run(e.verify()).unwrap();
    e.io.stall = Some(0x12);
    if run(e.read_board()) != Err(Error::Timeout)
        || e.state != State::Failed
        || run(e.upload_board()) != Err(Error::Busy)
    {
        return TestResult::Fail("SMU DMA timeout published board readiness");
    }
    drop(e);
    if pool.available() != (1 << 20) - TRANSFER_BYTES as u64 {
        return TestResult::Fail("timed out SMU DMA buffer recycled");
    }
    let (_, mut e) = fixture();
    run(e.verify()).unwrap();
    run(e.read_board()).unwrap();
    run(e.upload_board()).unwrap();
    e.io.reject = Some(0x36);
    if run(e.configure_power()) != Err(Error::Rejected(0xfd))
        || e.power.is_some()
        || e.io.commands.iter().any(|(m, _)| matches!(m, 4..=6))
        || run(e.configure_power()) != Err(Error::Busy)
    {
        return TestResult::Fail("failed BTC enabled features or allowed retry");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu14",
    smu14_timeout_and_rejection_prevent_later_power_commands
);

fn display_engine() -> (Pool, Engine<Fake>) {
    let (pool, mut e) = fixture();
    e.state = State::PowerReady;
    e.features = BASELINE | DISPLAY;
    // Startup already enabled the baseline. Allowed-mask writes alone must
    // never manufacture running features in this display-only fixture.
    e.io.allowed = BASELINE;
    e.io.enabled = BASELINE;
    e.power = Some(PowerStatus {
        allowed: BASELINE,
        enabled: BASELINE,
        gfx_min_mhz: 500,
        gfx_max_mhz: 3100,
        uclk_mhz: None,
    });
    (pool, e)
}
fn smu14_display_policy_enables_only_required_clocks_and_preserves_protection() -> TestResult {
    let (_, mut e) = display_engine();
    let old = e.power.unwrap();
    let power = run(e.enable_display_power()).unwrap();
    assert_eq!(power.allowed, old.allowed | 0xb8);
    assert_eq!(power.enabled, power.allowed);
    assert_eq!(power.enabled & 0xb8, 0xb8);
    assert_eq!(
        power.enabled & ((1 << 6) | (0xff << 8) | (1 << 18) | (1 << 40)),
        0
    );
    assert_eq!((power.gfx_min_mhz, power.gfx_max_mhz), (500, 3100));
    // UCLK DPM now runs, so its range replaces the boot clock.
    assert_eq!(power.uclk_mhz, Some((96, 1258)));
    assert_eq!(
        e.io.commands,
        [
            (5, (power.allowed >> 32) as u32),
            (4, power.allowed as u32),
            (8, DISPLAY as u32),
            (12, 0),
            (13, 0),
            (0x1d, 2 << 16),
            (0x1e, 2 << 16),
        ]
    );
    assert_eq!(e.state, State::DisplayPowerReady);
    assert_eq!(e.power, Some(power));
    assert_eq!(run(e.enable_display_power()), Ok(power));
    assert_eq!(e.io.commands.len(), 7);
    e.authority.revoke();
    assert_eq!(run(e.enable_display_power()), Err(Error::Revoked));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_display_policy_enables_only_required_clocks_and_preserves_protection
);

/// The display transition after a cold boot that already enabled display
/// DPM: the same allowed mask is re-sent, the UCLK range is re-read, and
/// the display path keeps its later authority over clock floors.
fn smu14_display_power_after_cold_boot_keeps_authority() -> TestResult {
    let (_, mut e) = fixture();
    run(e.verify()).unwrap();
    run(e.read_board()).unwrap();
    run(e.upload_board()).unwrap();
    let power = run(e.configure_power()).unwrap();
    if power.allowed != BOOT || power.uclk_mhz != Some((96, 1258)) {
        return TestResult::Fail("cold boot did not enable UCLK DPM");
    }
    e.io.commands.clear();
    let displayed = run(e.enable_display_power()).unwrap();
    if displayed.allowed != power.allowed
        || displayed.uclk_mhz != Some((96, 1258))
        || e.io.commands
            != [
                (5, (power.allowed >> 32) as u32),
                (4, power.allowed as u32),
                (8, DISPLAY as u32),
                (12, 0),
                (13, 0),
                (0x1d, 2 << 16),
                (0x1e, 2 << 16),
            ]
        || e.state != State::DisplayPowerReady
    {
        return TestResult::Fail("display transition after cold-boot DPM");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_display_power_after_cold_boot_keeps_authority
);

/// DEV_INFO clocks follow amdgpu_dpm_get_sclk/mclk: the GFXCLK DPM range,
/// and the UCLK one once it runs, the boot UCLK before.
fn smu14_dev_info_clocks_follow_dpm_state() -> TestResult {
    let mut power = PowerStatus {
        allowed: BASELINE,
        enabled: BASELINE,
        gfx_min_mhz: 500,
        gfx_max_mhz: 3100,
        uclk_mhz: None,
    };
    if dev_info_clocks(&power, Some(1258)) != [500_000, 3_100_000, 1_258_000, 1_258_000]
        || dev_info_clocks(&power, None) != [500_000, 3_100_000, 0, 0]
    {
        return TestResult::Fail("boot UCLK while UCLK DPM is off");
    }
    power.uclk_mhz = Some((96, 1258));
    if dev_info_clocks(&power, Some(1000)) != [500_000, 3_100_000, 96_000, 1_258_000] {
        return TestResult::Fail("UCLK DPM range");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_dev_info_clocks_follow_dpm_state
);

fn smu14_display_power_rejects_missing_or_unprotected_features() -> TestResult {
    for case in 0..5 {
        let (_, mut e) = display_engine();
        let old = e.power;
        match case {
            0 => e.features &= !(1 << 7),
            1 => e.io.policy = 1,
            2 => e.io.reported = Some((BASELINE | DISPLAY) & !(1 << 36)),
            3 => e.io.reported = Some(BASELINE),
            _ => e.io.reported = Some(BASELINE | DISPLAY | (1 << 18)),
        }
        assert!(run(e.enable_display_power()).is_err());
        assert_eq!(e.power, old);
        if case < 2 {
            assert!(e.io.commands.is_empty());
        }
        if case != 0 {
            assert_eq!(run(e.enable_display_power()), Err(Error::Busy));
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_display_power_rejects_missing_or_unprotected_features
);

fn smu14_display_power_partial_failures_cancellation_and_revocation_are_terminal() -> TestResult {
    for (i, message) in [5, 4, 8, 12, 13].into_iter().enumerate() {
        for case in 0..3 {
            let (_, mut e) = display_engine();
            let old = e.power;
            match case {
                0 => e.io.reject = Some(message),
                1 => e.io.stall = Some(message),
                _ => e.io.revoke = Some((message, e.authority)),
            }
            if case == 1 {
                let mut f = core::pin::pin!(e.enable_display_power());
                assert!(f
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending());
            } else {
                assert_eq!(
                    run(e.enable_display_power()),
                    Err(if case == 0 {
                        Error::Rejected(0xfd)
                    } else {
                        Error::Revoked
                    })
                );
            }
            assert_eq!(
                e.state,
                if case == 1 {
                    State::EnablingDisplayPower
                } else {
                    State::Failed
                }
            );
            assert_eq!(e.power, old);
            assert_eq!(e.io.commands.len(), i + 1);
            assert_eq!(run(e.enable_display_power()), Err(Error::Busy));
            assert_eq!(e.io.commands.len(), i + 1);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_display_power_partial_failures_cancellation_and_revocation_are_terminal
);

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn metrics(gfx_activity: u16, uclk_activity: u16) -> Vec<u8> {
    let mut m = vec![0; METRICS_BYTES];
    for (i, mhz) in [2400u32, 1200, 1258, 2000, 0, 0, 0, 0, 0, 1500, 0]
        .into_iter()
        .enumerate()
    {
        put(&mut m, i * 4, mhz); // CurrClock[PPCLK_e]
    }
    for (at, v) in [
        (46, 2450u16), // gfx pre-DS
        (48, 120),     // gfx post-DS
        (50, 1900),    // fclk pre-DS
        (52, 400),     // fclk post-DS
        (54, 1250),    // mem pre-DS
        (56, 96),      // mem post-DS
        (108, 1050),   // AvgVoltage[VDD_GFX]
        (110, 950),    // AvgVoltage[VDD_SOC], distinct from GFX
        (124, gfx_activity),
        (126, uclk_activity),
        (136, 287), // AverageSocketPower
        (138, 301), // AverageTotalBoardPower
        (140, 61),  // edge
        (142, 77),  // hotspot
        (148, 70),  // mem
        (150, 58),  // VR GFX
        (152, 55),  // VR SOC
        (170, 1620),
    ] {
        put16(&mut m, at, v);
    }
    put(&mut m, 104, 0x1234);
    m[166] = 4; // PCIe gen
    m[167] = 16;
    m[168] = 50; // fan percent
    m[172 + 1] = 10; // hotspot throttling
    m[172 + 14] = 3; // PPT0 throttling
    m
}
fn limits_board() -> Vec<u8> {
    let mut b = board();
    put16(&mut b, 43, 118); // software_shutdown_temp
    put16(&mut b, 4924, 304); // SocketPowerLimitAc[PPT0]
    put16(&mut b, 3976, 340); // MsgLimits.Power[PPT0][AC]
    put16(&mut b, 4124, (-10i16) as u16); // OverDriveLimitsBasicMin.Ppt
    put16(&mut b, 4188, 1 << 3); // OverDriveLimitsBasicMax: PPT overdrive
    for (i, c) in [(0, 100u16), (1, 110), (4, 108)] {
        put16(&mut b, 4944 + 2 * i, c); // TemperatureLimit
    }
    put16(&mut b, 5046, 3300); // FanMaximumRpm
    put16(&mut b, 5126, (-10i16) as u16); // FanAbnormalTempLimitOffset
    b
}
fn powered() -> (Pool, Engine<Fake>) {
    let (pool, mut e) = fixture();
    e.io.board = limits_board();
    run(e.verify()).unwrap();
    run(e.read_board()).unwrap();
    run(e.upload_board()).unwrap();
    run(e.configure_power()).unwrap();
    e.io.commands.clear();
    (pool, e)
}
fn smu14_media_dpm_and_deep_sleep_follow_board_masks_and_restore_static_policy() -> TestResult {
    use crate::amdgpu_navi48_media_power::FEATURES;
    for bits in [0, 1 << 20, 1 << 44, FEATURES] {
        let (_pool, mut e) = powered();
        e.features = (e.features & !FEATURES) | bits;
        let previous = e.power.unwrap();
        let power = run(e.configure_media_power(true)).unwrap();
        assert_eq!(power.enabled & FEATURES, bits);
        assert_eq!(power.enabled & previous.enabled, previous.enabled);
        assert_eq!(power.allowed, previous.allowed | bits);
        assert!(e.io.commands.contains(&(8, bits as u32)));
        assert!(e.io.commands.contains(&(9, (bits >> 32) as u32)));
        run(e.set_vcn_power(false)).unwrap();
        run(e.set_jpeg_power(true)).unwrap();
        let restored = run(e.configure_media_power(false)).unwrap();
        assert_eq!(restored, previous);
        assert!(e.io.commands.contains(&(0xa, bits as u32)));
        assert!(e.io.commands.contains(&(0xb, (bits >> 32) as u32)));
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-dpg",
    smu14_media_dpm_and_deep_sleep_follow_board_masks_and_restore_static_policy
);

fn smu14_media_policy_checks_protections_and_quarantines_cancelled_mailboxes() -> TestResult {
    use crate::amdgpu_navi48_media_power::FEATURES;
    let (_pool, mut e) = powered();
    e.features |= FEATURES;
    e.io.reported = Some(e.io.enabled & !(1 << 28));
    assert!(matches!(
        run(e.configure_media_power(true)),
        Err(Error::Features(_))
    ));
    assert!(!e
        .io
        .commands
        .iter()
        .any(|&(cmd, _)| matches!(cmd, 4 | 5 | 8 | 9)));
    for message in [9, 0xb] {
        let (_pool, mut e) = powered();
        e.features |= FEATURES;
        if message == 0xb {
            run(e.configure_media_power(true)).unwrap();
        }
        e.io.stall = Some(message);
        {
            let mut future = core::pin::pin!(e.configure_media_power(message != 0xb));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(future.as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(e.state, State::Runtime);
        let count = e.io.commands.len();
        assert_eq!(run(e.configure_media_power(false)), Err(Error::Busy));
        assert_eq!(run(e.set_vcn_power(true)), Err(Error::Busy));
        assert_eq!(e.io.commands.len(), count);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-dpg",
    smu14_media_policy_checks_protections_and_quarantines_cancelled_mailboxes
);
/// GFXOFF runs from hw_init; starting the controller only checks that it
/// (and every protection) still runs and sends DisallowGfxOff, to match the
/// controller's starting request count. Nothing is enabled or allowed here.
fn smu14_gfxoff_runs_from_hw_init_and_starts_disallowed() -> TestResult {
    let (_pool, mut e) = powered();
    let old = e.power.unwrap();
    assert_ne!(old.enabled & (1 << 18), 0);
    e.features &= !(1 << 18);
    assert_eq!(run(e.configure_gfxoff()), Ok(false));
    assert!(e.io.commands.is_empty());
    e.features |= 1 << 18;
    assert_eq!(run(e.configure_gfxoff()), Ok(true));
    assert_eq!(e.io.commands, [(0xc, 0), (0xd, 0), (0x29, 0)]);
    assert_eq!(e.power, Some(old));
    e.io.commands.clear();
    run(e.gfx_off_control(true)).unwrap();
    run(e.gfx_off_control(false)).unwrap();
    assert_eq!(
        e.io.commands,
        [(0xc, 0), (0xd, 0), (0x28, 0), (0xc, 0), (0xd, 0), (0x29, 0)]
    );
    e.io.commands.clear();
    e.io.reported = Some(e.io.enabled & !(1 << 23));
    assert!(matches!(
        run(e.gfx_off_control(true)),
        Err(Error::Features(_))
    ));
    assert_eq!(e.io.commands, [(0xc, 0), (0xd, 0)]);
    assert_eq!(e.state, State::Failed);
    // A board feature PMFW did not start (or stopped) is not GFXOFF.
    let (_pool, mut e) = powered();
    e.io.reported = Some(e.io.enabled & !(1 << 18));
    assert!(matches!(run(e.configure_gfxoff()), Err(Error::Features(_))));
    assert!(!e.io.commands.iter().any(|&(m, _)| m == 0x29));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-idle",
    smu14_gfxoff_runs_from_hw_init_and_starts_disallowed
);
fn smu14_gfxoff_rejection_and_cancellation_never_replay_transport() -> TestResult {
    let (_pool, mut e) = powered();
    run(e.configure_gfxoff()).unwrap();
    e.io.reject = Some(0x28);
    assert_eq!(run(e.gfx_off_control(true)), Err(Error::Rejected(0xfd)));
    assert_eq!(e.state, State::PowerReady);
    e.io.reject = None;
    e.io.stall = Some(0x28);
    {
        let mut future = core::pin::pin!(e.gfx_off_control(true));
        assert!(future
            .as_mut()
            .poll(&mut core::task::Context::from_waker(
                core::task::Waker::noop()
            ))
            .is_pending());
    }
    let commands = e.io.commands.len();
    assert_eq!(e.state, State::Runtime);
    assert_eq!(run(e.gfx_off_control(false)), Err(Error::Busy));
    assert_eq!(e.io.commands.len(), commands);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-idle",
    smu14_gfxoff_rejection_and_cancellation_never_replay_transport
);
/// After the display power transition, with boot's protection recorded.
fn displayed() -> (Pool, Engine<Fake>) {
    let (pool, mut e) = display_engine();
    e.protection = BASELINE & PROTECTION;
    run(e.enable_display_power()).unwrap();
    e.io.commands.clear();
    (pool, e)
}
fn smu14_telemetry_decodes_metrics_limits_and_protection() -> TestResult {
    let (pool, mut e) = powered();
    let limits = e.limits.unwrap();
    assert_eq!(
        limits,
        Limits {
            edge_crit_milli: 100_000,
            edge_emergency_milli: 105_000,
            hotspot_crit_milli: 110_000,
            hotspot_emergency_milli: 115_000,
            mem_crit_milli: 108_000,
            mem_emergency_milli: 113_000,
            software_shutdown_c: 118,
            software_shutdown_offset_c: -10,
            fan_max_rpm: Some(3300),
            ppt_default_w: 304,
            // min(304, 340) * (100 - 10) / 100 and max(304, 340).
            ppt_min_w: 273,
            ppt_max_w: 340,
        }
    );
    e.io.metrics = metrics(40, 30);
    // A metrics read is the table transfer alone: no feature mask and no
    // power-limit query ride along.
    let m = run(e.read_metrics()).unwrap();
    assert_eq!(e.io.commands, [(0xe, 8), (0xf, 0x3000), (0x12, 5)]);
    assert!(!e.io.violation);
    assert_eq!(e.state, State::PowerReady);
    assert_eq!(m.counter, 0x1234);
    // `smu_late_init` reads PMFW's limit once (`smu->current_power_limit`).
    e.io.commands.clear();
    assert_eq!(run(e.read_ppt_limit()), Ok(304));
    assert_eq!(e.io.commands, [(0x33, 0)]);
    assert_eq!(e.state, State::PowerReady);
    assert_eq!(
        (m.edge_milli, m.hotspot_milli, m.mem_milli),
        (61_000, 77_000, 70_000)
    );
    assert_eq!((m.vr_gfx_milli, m.vr_soc_milli), (58_000, 55_000));
    assert_eq!((m.fan_rpm, m.fan_pwm, m.vddgfx_mv), (1620, 127, 1050));
    assert_eq!((m.socket_power_w, m.board_power_w), (287, 301));
    assert_eq!(m.vddsoc_mv, Some(950));
    // Busy: Linux reports pre-deep-sleep averages.
    assert_eq!((m.gfx_mhz, m.fclk_mhz, m.mem_mhz), (2450, 1900, 1250));
    assert_eq!(
        (m.uclk_mhz, m.fclk_current_mhz, m.socclk_mhz, m.dcfclk_mhz),
        (1258, 2000, 1200, 1500)
    );
    assert_eq!(m.throttlers, (1 << 1) | (1 << 14));
    assert_eq!((m.pcie_rate, m.pcie_width), (4, 16));
    // Unknown SOC voltage must not alias GFX or become a bogus 65 V value.
    // Each of these readers arrives after the previous table's window.
    let later = |e: &mut Engine<Fake>| {
        e.io.now_ns += METRICS_CACHE_NS + 1;
        run(e.read_metrics()).unwrap()
    };
    put16(&mut e.io.metrics, 110, u16::MAX);
    let missing = later(&mut e);
    assert_eq!(missing.vddsoc_mv, None);
    assert_eq!(missing.vddgfx_mv, 1050);
    put16(&mut e.io.metrics, 110, 0);
    assert_eq!(later(&mut e).vddsoc_mv, Some(0));
    // Idle (at the busy threshold) selects post-deep-sleep averages, and a
    // negative-overflow UCLK activity reads as zero (smu_safe_u16_nn).
    e.io.metrics = metrics(5, 0xfff0);
    e.io.metrics[168] = 100;
    let m = later(&mut e);
    assert_eq!((m.gfx_mhz, m.fclk_mhz, m.mem_mhz), (120, 400, 96));
    assert_eq!((m.mem_activity, m.fan_pwm), (0, 255));
    assert!(!limits.software_shutdown(&m));
    let mut hot = m;
    hot.hotspot_milli = 118_000;
    assert!(limits.software_shutdown(&hot));
    // Protection is the running autonomous set recorded at boot.
    assert!(e.protected(BASELINE));
    assert!(!e.protected(BASELINE & !(1 << 28)));
    assert!(!e.protected(BASELINE & !(1 << 29)));
    drop(e);
    if pool.available() != 1 << 20 {
        return TestResult::Fail("completed metrics transfer leaked its buffer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_telemetry_decodes_metrics_limits_and_protection
);

fn smu14_missing_board_limits_and_fanless_boards() -> TestResult {
    let mut b = limits_board();
    assert!(Limits::from_board(&b, 0).unwrap().fan_max_rpm.is_none());
    put16(&mut b, 4944 + 8, 0); // no memory temperature limit
    assert!(Limits::from_board(&b, u64::MAX).is_none());
    assert!(Limits::from_board(&b[..4000], u64::MAX).is_none());
    // Absent limits never block the board stage.
    let (_, mut e) = fixture();
    run(e.verify()).unwrap();
    run(e.read_board()).unwrap();
    assert_eq!((e.limits, e.state), (None, State::BoardReady));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_missing_board_limits_and_fanless_boards
);

/// Nothing asks PMFW for sensors until a reader does; a read then fetches a
/// fresh metrics table, and readers inside `smu_cmn_get_metrics_table`'s
/// 1 ms window share it.
fn smu14_metrics_are_read_on_demand_through_the_cache() -> TestResult {
    let (_, mut e) = powered();
    e.io.metrics = metrics(40, 30);
    if !e.io.commands.is_empty() {
        return TestResult::Fail("sensor traffic without a reader");
    }
    e.io.now_ns = 31_000_000_000;
    let first = run(e.read_metrics()).unwrap();
    assert_eq!(first.hotspot_milli, 77_000);
    assert_eq!(e.io.commands, [(0xe, 8), (0xf, 0x3000), (0x12, 5)]);
    // PMFW's table moves on; readers inside the window get the cached one
    // and neither the mailbox nor the transfer buffer is touched.
    e.io.metrics = metrics(5, 0);
    e.io.memory[..METRICS_BYTES].fill(0xab);
    for age in [0, 1, METRICS_CACHE_NS / 2, METRICS_CACHE_NS] {
        e.io.now_ns = 31_000_000_000 + age;
        if run(e.read_metrics()) != Ok(first) {
            return TestResult::Fail("read inside the cache window");
        }
    }
    if e.io.commands.len() != 3 || e.io.memory[..METRICS_BYTES].iter().any(|b| *b != 0xab) {
        return TestResult::Fail("cached read reached PMFW or the buffer");
    }
    assert_eq!(e.state, State::PowerReady);
    // The first reader past the window fetches a fresh table, once.
    e.io.now_ns = 31_000_000_000 + METRICS_CACHE_NS + 1;
    let fresh = run(e.read_metrics()).unwrap();
    if fresh == first || run(e.read_metrics()) != Ok(fresh) {
        return TestResult::Fail("stale table served");
    }
    assert_eq!(e.io.commands[3..], [(0xe, 8), (0xf, 0x3000), (0x12, 5)]);
    // A cached table is not an answer from an owner that cannot be asked.
    e.state = State::Failed;
    assert_eq!(run(e.read_metrics()), Err(Error::Busy));
    assert_eq!(e.io.commands.len(), 6);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_metrics_are_read_on_demand_through_the_cache
);

fn smu14_sensor_rejection_is_recoverable_but_timeout_is_terminal() -> TestResult {
    let (_, mut e) = fixture();
    assert_eq!(run(e.read_metrics()), Err(Error::Busy));
    assert_eq!(run(e.read_ppt_limit()), Err(Error::Invalid));
    assert!(e.io.commands.is_empty());
    let (_, mut e) = powered();
    e.io.reject = Some(0x12);
    assert_eq!(run(e.read_metrics()), Err(Error::Rejected(0xfd)));
    assert_eq!(e.state, State::PowerReady);
    e.io.reject = None;
    assert!(run(e.read_metrics()).is_ok());
    let (_, mut e) = powered();
    e.io.reject = Some(0x33);
    assert_eq!(run(e.read_ppt_limit()), Err(Error::Rejected(0xfd)));
    assert_eq!(e.state, State::PowerReady);
    e.io.reject = None;
    assert_eq!(run(e.read_ppt_limit()), Ok(304));
    let (pool, mut e) = powered();
    e.io.stall = Some(0x12);
    assert_eq!(run(e.read_metrics()), Err(Error::Timeout));
    assert_eq!(e.state, State::Failed);
    let n = e.io.commands.len();
    assert_eq!(run(e.read_metrics()), Err(Error::Busy));
    assert_eq!(run(e.read_ppt_limit()), Err(Error::Busy));
    assert_eq!(
        run(e.set_performance_level(ForcedLevel::High)),
        Err(Error::Busy)
    );
    assert_eq!(e.io.commands.len(), n);
    drop(e);
    if pool.available() != (1 << 20) - TRANSFER_BYTES as u64 {
        return TestResult::Fail("timed out metrics DMA buffer recycled");
    }
    let (_, mut e) = powered();
    e.io.stall = Some(0x12);
    {
        let mut f = core::pin::pin!(e.read_metrics());
        assert!(f
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }
    assert_eq!(e.state, State::Runtime);
    assert_eq!(run(e.read_metrics()), Err(Error::Busy));
    let (_, mut e) = powered();
    e.io.revoke = Some((0x33, e.authority));
    assert_eq!(run(e.read_ppt_limit()), Err(Error::Revoked));
    assert_eq!(e.state, State::Failed);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_sensor_rejection_is_recoverable_but_timeout_is_terminal
);

/// `GetDpmFreqByIndex` count, then each level, of one clock's table.
fn walk(clock: u32) -> [(u32, u32); 3] {
    [
        (0x1f, clock << 16 | 0xff),
        (0x1f, clock << 16),
        (0x1f, clock << 16 | 1),
    ]
}
/// `SetSoftMaxByFreq` then `SetSoftMinByFreq` on one clock.
fn soft(clock: u32, max: u32, min: u32) -> [(u32, u32); 2] {
    [(0x1a, clock << 16 | max), (0x19, clock << 16 | min)]
}
/// `smu_v14_0_set_performance_level`: after one running-mask read, every
/// clock whose DPM runs moves, in Linux's order GFXCLK, UCLK, SOCCLK,
/// (VCLK, DCLK under MM_DPM), FCLK, SoftMax (+1) then SoftMin. `low` and
/// `high` walk each clock's DPM table, as a `pp_dpm_*` read does, for its
/// first or top level; `auto` sends PMFW's automatic bounds with no table
/// read. An unchanged level sends nothing; a level the owner does not
/// implement is refused before the mailbox.
fn smu14_levels_move_every_running_clock() -> TestResult {
    let (_, mut e) = powered();
    let sequence = |pins: &[(u32, u32, u32)], walked: bool| {
        let mut want = vec![(0xc, 0), (0xd, 0)];
        for &(clock, max, min) in pins {
            if walked {
                want.extend(walk(clock));
            }
            want.extend(soft(clock, max, min));
        }
        want
    };
    for (level, pins, walked) in [
        (
            ForcedLevel::Low,
            [
                (0, 3101, 3100),
                (2, 1259, 1258),
                (1, 401, 400),
                (3, 601, 600),
            ],
            true,
        ),
        (
            ForcedLevel::High,
            [
                (0, 3101, 3100),
                (2, 1259, 1258),
                (1, 1201, 1200),
                (3, 2001, 2000),
            ],
            true,
        ),
        (
            ForcedLevel::Auto,
            [
                (0, 0xffff, 0),
                (2, 0xffff, 0),
                (1, 0xffff, 0),
                (3, 0xffff, 0),
            ],
            false,
        ),
    ] {
        e.io.commands.clear();
        run(e.set_performance_level(level)).unwrap();
        assert_eq!(e.io.commands, sequence(&pins, walked));
        assert_eq!((e.level, e.state), (level, State::PowerReady));
    }
    e.io.commands.clear();
    run(e.set_performance_level(ForcedLevel::Auto)).unwrap();
    assert!(e.io.commands.is_empty());
    for level in [ForcedLevel::ProfilePeak, ForcedLevel::PerfDeterminism] {
        assert_eq!(run(e.set_performance_level(level)), Err(Error::Unsupported));
    }
    assert!(e.io.commands.is_empty());
    // A rejected bound stops the walk; the level and the owner stay.
    e.io.reject = Some(0x19);
    assert_eq!(
        run(e.set_performance_level(ForcedLevel::High)),
        Err(Error::Rejected(0xfd))
    );
    assert_eq!((e.level, e.state), (ForcedLevel::Auto, State::PowerReady));
    let (_, mut e) = displayed();
    run(e.set_performance_level(ForcedLevel::Low)).unwrap();
    assert_eq!(e.state, State::DisplayPowerReady);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_levels_move_every_running_clock
);

/// A clock whose DPM does not run is skipped (`smu_cmn_clk_dpm_is_enabled`
/// in `smu_v14_0_set_soft_freq_limited_range`); once the media owner has
/// MM_DPM running, VCLK and DCLK move after SOCCLK and before FCLK. A
/// malformed table fails the level with the owner reusable and the level
/// unchanged.
fn smu14_levels_skip_stopped_clocks() -> TestResult {
    let (_, mut e) = powered();
    e.io.enabled &= !(FEATURE_DPM_UCLK | FEATURE_DPM_FCLK);
    run(e.set_performance_level(ForcedLevel::High)).unwrap();
    let mut want = vec![(0xc, 0), (0xd, 0)];
    want.extend(walk(0));
    want.extend(soft(0, 3101, 3100));
    want.extend(walk(1));
    want.extend(soft(1, 1201, 1200));
    assert_eq!(e.io.commands, want);
    e.io.enabled |= FEATURE_DPM_UCLK | FEATURE_DPM_FCLK | FEATURE_MM_DPM;
    e.io.commands.clear();
    run(e.set_performance_level(ForcedLevel::Low)).unwrap();
    let mut want = vec![(0xc, 0), (0xd, 0)];
    for (clock, max, min) in [
        (0, 3101, 3100),
        (2, 1259, 1258),
        (1, 401, 400),
        (5, 351, 350),
        (4, 301, 300),
        (3, 601, 600),
    ] {
        want.extend(walk(clock));
        want.extend(soft(clock, max, min));
    }
    assert_eq!(e.io.commands, want);
    e.io.dpm_count = 0;
    assert_eq!(
        run(e.set_performance_level(ForcedLevel::High)),
        Err(Error::Invalid)
    );
    assert_eq!((e.level, e.state), (ForcedLevel::Low, State::PowerReady));
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/smu-navi48", smu14_levels_skip_stopped_clocks);

/// `manual` (`smu_v14_0_set_performance_level` returns at once for it)
/// sends nothing and keeps the bounds the previous level left; a pin under
/// it is one soft range and leaves the level; leaving it moves every
/// running clock again.
fn smu14_manual_sends_nothing_and_keeps_bounds() -> TestResult {
    let (_, mut e) = powered();
    run(e.set_performance_level(ForcedLevel::High)).unwrap();
    e.io.commands.clear();
    run(e.set_performance_level(ForcedLevel::Manual)).unwrap();
    assert!(e.io.commands.is_empty());
    assert_eq!((e.level, e.state), (ForcedLevel::Manual, State::PowerReady));
    run(e.set_soft_range(2, 1258, 1258)).unwrap();
    assert_eq!(e.io.commands, soft(2, 1259, 1258));
    assert_eq!(e.level, ForcedLevel::Manual);
    e.io.commands.clear();
    run(e.set_performance_level(ForcedLevel::Auto)).unwrap();
    let mut want = vec![(0xc, 0), (0xd, 0)];
    for clock in [0, 2, 1, 3] {
        want.extend(soft(clock, 0xffff, 0));
    }
    assert_eq!(e.io.commands, want);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_manual_sends_nothing_and_keeps_bounds
);

fn smu14_ppt_limit_is_one_set_ppt_limit_with_ppt_running() -> TestResult {
    let (_, mut e) = powered();
    assert_ne!(e.power.unwrap().enabled & 1 << 23, 0);
    e.io.commands.clear();
    run(e.set_ppt_limit(300)).unwrap();
    assert_eq!(e.io.commands, [(0x32, 300)]);
    assert_eq!(e.state, State::PowerReady);
    e.io.commands.clear();
    for bad in [0, 0x1_0000] {
        assert_eq!(run(e.set_ppt_limit(bad)), Err(Error::Invalid));
    }
    assert!(e.io.commands.is_empty());
    e.io.reject = Some(0x32);
    assert_eq!(run(e.set_ppt_limit(290)), Err(Error::Rejected(0xfd)));
    assert_eq!(e.state, State::PowerReady);
    // Without the PPT feature (THROTTLERS) PMFW cannot take a new limit.
    let (_, mut e) = powered();
    if let Some(p) = e.power.as_mut() {
        p.enabled &= !(1 << 23);
    }
    e.io.commands.clear();
    assert_eq!(run(e.set_ppt_limit(300)), Err(Error::Unsupported));
    assert!(e.io.commands.is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_ppt_limit_is_one_set_ppt_limit_with_ppt_running
);

fn smu14_vcn_power_requires_current_static_policy_and_protection() -> TestResult {
    let (_, mut e) = powered();
    for (enabled, command) in [(true, 0x2a), (false, 0x2b)] {
        e.io.commands.clear();
        // Cold boot runs every board feature but the media owner's (see
        // `configure_power`'s Linux init mask).
        assert_eq!(run(e.set_vcn_power(enabled)).unwrap().enabled, BOOT);
        assert_eq!(e.io.commands, [(0xc, 0), (0xd, 0), (command, 0)]);
        assert_eq!(e.state, State::PowerReady);
    }
    for running in [
        BASELINE | 1 << 20,
        BASELINE | 1 << 44,
        BASELINE & !(1 << 28),
    ] {
        let (_, mut e) = powered();
        e.io.reported = Some(running);
        assert_eq!(run(e.set_vcn_power(true)), Err(Error::Features(running)));
        assert_eq!(e.io.commands, [(0xc, 0), (0xd, 0)]);
        assert_eq!(e.state, State::Failed);
    }
    let (_, mut e) = powered();
    e.io.reject = Some(0x2a);
    assert_eq!(run(e.set_vcn_power(true)), Err(Error::Rejected(0xfd)));
    assert_eq!(e.state, State::PowerReady);
    let (_, mut e) = powered();
    e.io.stall = Some(0x2a);
    {
        let mut future = core::pin::pin!(e.set_vcn_power(true));
        assert!(future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }
    assert_eq!(e.state, State::Runtime);
    assert_eq!(run(e.set_vcn_power(false)), Err(Error::Busy));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_vcn_power_requires_current_static_policy_and_protection
);

fn smu14_jpeg_power_requires_current_static_policy_and_protection() -> TestResult {
    let (_, mut e) = powered();
    for (enabled, command) in [(true, 0x2c), (false, 0x2d)] {
        e.io.commands.clear();
        // As above: cold boot leaves every non-media board feature running.
        assert_eq!(run(e.set_jpeg_power(enabled)).unwrap().enabled, BOOT);
        assert_eq!(e.io.commands, [(0xc, 0), (0xd, 0), (command, 0)]);
        assert_eq!(e.state, State::PowerReady);
    }
    for running in [
        BASELINE | 1 << 20,
        BASELINE | 1 << 44,
        BASELINE & !(1 << 28),
    ] {
        let (_, mut e) = powered();
        e.io.reported = Some(running);
        assert_eq!(run(e.set_jpeg_power(true)), Err(Error::Features(running)));
        assert_eq!(e.io.commands, [(0xc, 0), (0xd, 0)]);
        assert_eq!(e.state, State::Failed);
    }
    let (_, mut e) = powered();
    e.io.reject = Some(0x2c);
    assert_eq!(run(e.set_jpeg_power(true)), Err(Error::Rejected(0xfd)));
    assert_eq!(e.state, State::PowerReady);
    let (_, mut e) = powered();
    e.io.stall = Some(0x2c);
    {
        let mut future = core::pin::pin!(e.set_jpeg_power(true));
        assert!(future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }
    assert_eq!(e.state, State::Runtime);
    assert_eq!(run(e.set_jpeg_power(false)), Err(Error::Busy));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_jpeg_power_requires_current_static_policy_and_protection
);

/// smu_v14_0_2_init_allowed_features + EnableAllSmuFeatures: cold boot
/// allows and starts every board-selected feature at hw_init, headless,
/// before any display or engine owner: every deep sleep (DS_GFXCLK..DS_UCLK
/// including DS_DCFCLK), GFX_ULV, GFXOFF, GFX power optimizer, link DPM,
/// memory-voltage scaling, the MPCLK deep sleeps, SmartShift, GFX DCS,
/// SOC CG and DF C-states. Only the media owner's MM_DPM/DS_VCN wait, and
/// a feature the board does not select is neither allowed nor started.
fn smu14_cold_boot_enables_deep_sleep_and_board_features_at_hw_init() -> TestResult {
    let restricted: u64 = (1 << 2)
        | (1 << 6)
        | (1 << 8)
        | (1 << 9)
        | (0x7f << 10)
        | (1 << 18)
        | (1 << 21)
        | (1 << 22)
        | (1 << 24)
        | (1 << 30)
        | (1 << 39)
        | (1 << 40);
    let (_pool, e) = powered();
    let power = e.power.unwrap();
    if power.enabled & restricted != restricted
        || power.allowed & restricted != restricted
        || power.enabled & crate::amdgpu_navi48_media_power::FEATURES != 0
        || e.state != State::PowerReady
    {
        return TestResult::Fail("hw_init left a board feature off");
    }
    // A board without DS_UCLK, GFX_ULV and DF_CSTATE: never allowed.
    let missing: u64 = (1 << 15) | (1 << 16) | (1 << 40);
    let (_pool, mut e) = fixture();
    let features = !missing;
    put(&mut e.io.board, DRIVER_BYTES + 4, features as u32);
    put(&mut e.io.board, DRIVER_BYTES + 8, (features >> 32) as u32);
    run(e.verify()).unwrap();
    run(e.read_board()).unwrap();
    run(e.upload_board()).unwrap();
    let power = run(e.configure_power()).unwrap();
    let allowed = features & BOOT;
    if power.allowed != allowed
        || power.enabled != allowed
        || !e.io.commands.contains(&(5, (allowed >> 32) as u32))
        || !e.io.commands.contains(&(4, allowed as u32))
    {
        return TestResult::Fail("a feature the board does not select was allowed");
    }
    // PMFW starting anything outside that mask is refused.
    let (_pool, mut e) = fixture();
    e.io.reported = Some(u64::MAX);
    run(e.verify()).unwrap();
    run(e.read_board()).unwrap();
    run(e.upload_board()).unwrap();
    if !matches!(run(e.configure_power()), Err(Error::Features(_))) || e.state != State::Failed {
        return TestResult::Fail("media features running at hw_init were accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu14",
    smu14_cold_boot_enables_deep_sleep_and_board_features_at_hw_init
);

/// A configured owner whose board table carries `caps` as platform_caps.
fn baco_powered(caps: u32) -> (Pool, Engine<Fake>) {
    let (pool, mut e) = fixture();
    e.io.board = limits_board();
    put(&mut e.io.board, PLATFORM_CAPS, caps);
    run(e.verify()).unwrap();
    run(e.read_board()).unwrap();
    run(e.upload_board()).unwrap();
    run(e.configure_power()).unwrap();
    e.io.commands.clear();
    (pool, e)
}
/// smu_v14_0_get_bamaco_support, smu_v14_0_baco_set_state and
/// smu_v14_0_2_baco_enter/exit: EnterBaco(BACO_SEQ_BAMACO or BACO) and
/// ExitBaco without audio, ArmD3(BAMACO by MACO circuitry) / ArmD3(ULPS)
/// with it; repeated requests for the current state send nothing.
fn smu14_baco_messages_follow_smu_v14_0_2() -> TestResult {
    for (caps, want) in [
        (0, 0),
        (PLATFORM_CAP_MACO, 0),
        (PLATFORM_CAP_BACO, BACO_SUPPORT),
        (
            PLATFORM_CAP_BACO | PLATFORM_CAP_MACO,
            BACO_SUPPORT | MACO_SUPPORT,
        ),
    ] {
        let (_, e) = baco_powered(caps);
        if e.bamaco_support() != want {
            return TestResult::Fail("BACO/MACO support from platform_caps");
        }
    }
    // A board-supported BACO feature PMFW stopped running: no BACO.
    let (_, mut e) = baco_powered(PLATFORM_CAP_BACO);
    if e.boot_enabled & FEATURE_BACO == 0 || BOOT & FEATURE_BACO == 0 {
        return TestResult::Fail("FEATURE_BACO not allowed at boot");
    }
    e.power.as_mut().unwrap().enabled &= !FEATURE_BACO;
    if e.bamaco_support() != 0 {
        return TestResult::Fail("BACO claimed with the feature disabled");
    }
    for (caps, bamaco, armd3, enter, exit, clear) in [
        // EnterBaco carries the runtime mode's sequence.
        (
            PLATFORM_CAP_BACO | PLATFORM_CAP_MACO,
            true,
            false,
            (0x15, 2),
            (0x16, 0),
            true,
        ),
        (
            PLATFORM_CAP_BACO | PLATFORM_CAP_MACO,
            false,
            false,
            (0x15, 0),
            (0x16, 0),
            true,
        ),
        // ArmD3 follows maco_support whatever the mode.
        (
            PLATFORM_CAP_BACO | PLATFORM_CAP_MACO,
            false,
            true,
            (0x17, 2),
            (0x17, 3),
            false,
        ),
        (PLATFORM_CAP_BACO, true, true, (0x17, 0), (0x17, 3), false),
    ] {
        let (_, mut e) = baco_powered(caps);
        if run(e.baco_enter(bamaco, armd3)).is_err()
            || e.state != State::Baco
            || e.baco != BacoState::Enter
            || e.bamaco_support() & BACO_SUPPORT == 0
        {
            return TestResult::Fail("BACO entry");
        }
        // Telemetry/DPM are refused while the chip is off.
        if run(e.set_performance_level(ForcedLevel::High)) != Err(Error::Busy) {
            return TestResult::Fail("runtime command accepted in BACO");
        }
        if run(e.baco_exit(armd3)) != Ok(clear)
            || e.state != State::BacoExited
            || e.baco != BacoState::Exit
            || e.io.commands != [enter, exit]
        {
            return TestResult::Fail("BACO message sequence");
        }
        // The exited owner is retired; a repeated exit sends nothing.
        if !armd3 && (run(e.baco_exit(false)) != Ok(true) || e.io.commands.len() != 2) {
            return TestResult::Fail("repeated ExitBaco sent a message");
        }
        if run(e.baco_enter(bamaco, armd3)) != Err(Error::Busy) {
            return TestResult::Fail("retired owner re-entered BACO");
        }
    }
    // Entry needs configured power.
    let (_, mut e) = fixture();
    run(e.verify()).unwrap();
    if run(e.baco_enter(false, false)) != Err(Error::Busy) || e.io.commands.len() != 2 {
        return TestResult::Fail("BACO entry before power configuration");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_baco_messages_follow_smu_v14_0_2
);

/// A clean PMFW rejection of EnterBaco/ArmD3 leaves the owner powered and
/// reusable; a stalled exit (cancelled) is terminal and never replayed.
fn smu14_baco_rejection_and_cancellation() -> TestResult {
    for (armd3, message) in [(false, 0x15), (true, 0x17)] {
        let (_, mut e) = baco_powered(PLATFORM_CAP_BACO);
        e.io.reject = Some(message);
        if run(e.baco_enter(false, armd3)) != Err(Error::Rejected(0xfd))
            || e.state != State::PowerReady
            || e.baco != BacoState::Exit
        {
            return TestResult::Fail("rejected BACO entry must leave the owner powered");
        }
        e.io.reject = None;
        if run(e.baco_enter(false, armd3)).is_err() || e.state != State::Baco {
            return TestResult::Fail("BACO entry after a rejection");
        }
        if armd3 {
            // ArmD3(ULPS) follows a 10 ms sleep; the stall case is ExitBaco.
            continue;
        }
        e.io.stall = Some(0x16);
        {
            let f = e.baco_exit(armd3);
            let mut f = core::pin::pin!(f);
            for _ in 0..8 {
                if f.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_ready()
                {
                    return TestResult::Fail("stalled BACO exit completed");
                }
            }
        }
        if e.state != State::BacoTransition || run(e.baco_exit(armd3)) != Err(Error::Busy) {
            return TestResult::Fail("cancelled BACO exit replayed");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi48",
    smu14_baco_rejection_and_cancellation
);

fn smu14_thermal_host_interrupt_allow_is_owned_and_cancellation_safe() -> TestResult {
    let (_, mut e) = powered();
    e.io.commands.clear();
    run(e.allow_ih_interrupt()).unwrap();
    assert_eq!(e.io.commands, [(0x4d, 0)]);
    assert_eq!(e.state, State::PowerReady);
    e.io.reject = Some(0x4d);
    assert_eq!(run(e.allow_ih_interrupt()), Err(Error::Rejected(0xfd)));
    assert_eq!(e.state, State::PowerReady);
    let (_, mut e) = powered();
    e.io.stall = Some(0x4d);
    {
        let mut pending = core::pin::pin!(e.allow_ih_interrupt());
        assert!(pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }
    assert_eq!(e.state, State::Runtime);
    let sent = e.io.commands.len();
    assert_eq!(run(e.allow_ih_interrupt()), Err(Error::Busy));
    assert_eq!(e.io.commands.len(), sent);
    let (_, mut e) = powered();
    e.io.revoke = Some((0x4d, e.authority));
    assert_eq!(run(e.allow_ih_interrupt()), Err(Error::Revoked));
    assert_eq!(e.state, State::Failed);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-power",
    smu14_thermal_host_interrupt_allow_is_owned_and_cancellation_safe
);

/// smu_v14_0_2_set_df_cstate: one SetExternalClientDfCstateAllow with the
/// `pp_df_cstate` value. A refusal leaves the owner reusable, a cancelled
/// message closes it, and an owner without configured power sends nothing.
fn smu14_df_cstate_control_is_one_message() -> TestResult {
    let (_, mut e) = fixture();
    assert_eq!(run(e.set_df_cstate(false)), Err(Error::Busy));
    assert!(e.io.commands.is_empty());
    let (_, mut e) = powered();
    run(e.set_df_cstate(false)).unwrap();
    run(e.set_df_cstate(true)).unwrap();
    assert_eq!(e.io.commands, [(0x3b, 0), (0x3b, 1)]);
    assert_eq!(e.state, State::PowerReady);
    e.io.reject = Some(0x3b);
    assert_eq!(run(e.set_df_cstate(false)), Err(Error::Rejected(0xfd)));
    assert_eq!(e.state, State::PowerReady);
    e.io.reject = None;
    e.io.stall = Some(0x3b);
    {
        let mut future = core::pin::pin!(e.set_df_cstate(false));
        assert!(future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }
    assert_eq!(e.state, State::Runtime);
    let count = e.io.commands.len();
    assert_eq!(run(e.set_df_cstate(false)), Err(Error::Busy));
    assert_eq!(e.io.commands.len(), count);
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/smu14", smu14_df_cstate_control_is_one_message);
