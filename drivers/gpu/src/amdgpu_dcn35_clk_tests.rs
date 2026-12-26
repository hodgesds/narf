// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::{vec, vec::Vec};
use core::future::Future;
use narf_kernel_test::{kernel_test_in, TestResult};

fn table_words() -> [u32; TABLE_WORDS] {
    let mut words = [0; TABLE_WORDS];
    for (i, clock) in [400, 600, 900].into_iter().enumerate() {
        words[i] = clock;
        words[8 + i] = clock + 200;
        words[16 + i] = clock + 200;
        words[24 + i] = clock;
    }
    // Independent FCLK: maximum is deliberately beyond the old four slots.
    words[56..64].copy_from_slice(&[400, 600, 800, 1000, 1200, 1600, 2000, 2400]);
    // UClk, MemClk, Voltage, WckRatio; UClk must not become FClk.
    words[80..88].copy_from_slice(&[800, 800, 3000, 2, 1600, 1600, 4000, 1]);
    words[96] = u32::from_le_bytes([3, 3, 3, 1]);
    words[97] = u32::from_le_bytes([1, 2, 8, 0]);
    words[98] = 0xdead_be00; // spare and C structure padding: not GFX clocks
    words[99] = 200;
    words[100] = 2900;
    words
}
struct Fake {
    regs: Vec<u32>,
    table: [u32; TABLE_WORDS],
    writes: Vec<(u64, u32)>,
    reject: Option<u32>,
    stuck: bool,
    gone: bool,
    fill: bool,
    zeroed: bool,
    dprefclk: u32,
}
impl Fake {
    fn new() -> Self {
        let mut regs = vec![0; RESPONSE as usize + 1];
        regs[RESPONSE as usize] = STATUS_OK;
        Self {
            regs,
            table: [0xdead_beef; TABLE_WORDS],
            writes: Vec::new(),
            reject: None,
            stuck: false,
            gone: false,
            fill: true,
            zeroed: false,
            dprefclk: 600,
        }
    }
    fn messages(&self) -> Vec<(u32, u32)> {
        let mut param = 0;
        let mut messages = Vec::new();
        for &(reg, value) in &self.writes {
            if reg == PARAM {
                param = value;
            }
            if reg == MSG {
                messages.push((value, param));
            }
        }
        messages
    }
}
impl Registers for Fake {
    fn read(&mut self, reg: u64) -> u32 {
        if self.gone {
            u32::MAX
        } else {
            self.regs[reg as usize]
        }
    }
    fn write(&mut self, reg: u64, value: u32) {
        self.regs[reg as usize] = value;
        self.writes.push((reg, value));
        if reg != MSG || self.stuck {
            return;
        }
        self.regs[RESPONSE as usize] = if self.reject == Some(value) {
            0xfe
        } else {
            STATUS_OK
        };
        if value == MSG_GET_DPREFCLK {
            self.regs[PARAM as usize] = self.dprefclk;
        }
        if value == MSG_TRANSFER_TABLE_SMU2DRAM {
            self.zeroed = self.table.iter().all(|word| *word == 0);
            if self.fill {
                self.table = table_words();
            }
        }
    }
    fn wait_poll_limit(&self) -> Option<u32> {
        Some(8)
    }
}
impl Io for Fake {
    fn read_table(&mut self, offset: u64) -> u32 {
        self.table[(offset / 4) as usize]
    }
    fn write_table(&mut self, offset: u64, value: u32) {
        self.table[(offset / 4) as usize] = value;
    }
}
#[derive(Default)]
struct Sink {
    fail_dto: bool,
    dto: Vec<u32>,
    notified: Vec<Clocks>,
}
impl Consumers for Sink {
    fn dpp_dto(&mut self, clock: u32) -> Result<(), Error> {
        self.dto.push(clock);
        if self.fail_dto {
            Err(Error::Invalid)
        } else {
            Ok(())
        }
    }
    async fn notify(&mut self, clocks: Clocks) -> Result<(), Error> {
        self.notified.push(clocks);
        Ok(())
    }
}
fn fixture() -> (Pool, Engine<Fake>) {
    let map = MmioRegion {
        phys: narf_memory::PhysAddr::new(0),
        virt: 0,
        len: 8192,
        kind: narf_bus::BarKind::Mmio32 { prefetchable: true },
    };
    // SAFETY: Fake performs every access; only reservation bookkeeping uses map.
    let pool = unsafe { Pool::from_owned_range(map, 0x3_0000_1000) }.unwrap();
    let table = pool.reserve(TABLE_SIZE).unwrap();
    (
        pool,
        Engine {
            io: Fake::new(),
            authority: Cap::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)"),
            table,
            clocks: Clocks::default(),
            levels: None,
            dprefclk_khz: 0,
        },
    )
}
fn run<T>(future: impl Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(future)
}
fn request(clock: u32) -> Clocks {
    Clocks {
        dispclk_khz: clock,
        dppclk_khz: clock,
        dcfclk_khz: 400_000,
        deep_sleep_dcfclk_khz: 300_000,
        dtbclk_enabled: false,
    }
}

fn dcn35_clk_constructor_uses_mp1_segment_zero_and_exact_bounds() -> TestResult {
    let (pool, _engine) = fixture();
    let mut gpu = crate::amdgpu_navi22_boot::tests::gpu();
    gpu.chip = crate::amdgpu::__test_chip_info_for_pci_id(
        crate::amdgpu::AMD_VENDOR,
        crate::amdgpu::STRIX_POINT,
    )
    .unwrap();
    let mut mp1 = gpu.ip_blocks[0];
    mp1.hw_id = discovery::HW_ID_MP1;
    (mp1.major, mp1.minor, mp1.revision) = (14, 0, 0);
    mp1.num_bases = 2;
    mp1.base_addrs[0] = 0x16000;
    mp1.base_addrs[1] = 0x1c000;
    let mut dcn = mp1;
    dcn.hw_id = discovery::HW_ID_DCN;
    (dcn.major, dcn.minor, dcn.revision) = (3, 5, 0);
    dcn.num_bases = 3;
    dcn.base_addrs[..3].copy_from_slice(&[0, 0xc0, 0x34c0]);
    gpu.ip_blocks = vec![mp1, dcn];
    gpu.regs.len = 0x58a70; // C2PMSG91 at byte0x58a6c, including its last byte
                            // SAFETY: constructors only capture and bound the inert register maps.
    unsafe {
        assert!(ClockManager::new(
            &gpu,
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
            &pool
        )
        .is_ok());
        assert!(DisplayPower::new(
            &gpu,
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)")
        )
        .is_ok());
        gpu.regs.len -= 1;
        assert!(matches!(
            ClockManager::new(
                &gpu,
                Cap::bootstrap_with(&crate::creator::creator())
                    .expect("creator-gated mint (#1538)"),
                &pool
            ),
            Err(Error::Unsupported)
        ));
        gpu.regs.len += 1;
        gpu.ip_blocks[0].base_addrs.swap(0, 1);
        assert!(matches!(
            ClockManager::new(
                &gpu,
                Cap::bootstrap_with(&crate::creator::creator())
                    .expect("creator-gated mint (#1538)"),
                &pool
            ),
            Err(Error::Unsupported)
        ));
        gpu.ip_blocks[0].base_addrs.swap(0, 1);
        gpu.ip_blocks[0].revision = 1;
        assert!(matches!(
            ClockManager::new(
                &gpu,
                Cap::bootstrap_with(&crate::creator::creator())
                    .expect("creator-gated mint (#1538)"),
                &pool
            ),
            Err(Error::Unsupported)
        ));
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn35-clk",
    dcn35_clk_constructor_uses_mp1_segment_zero_and_exact_bounds
);

fn dcn35_clk_table_uses_independent_fclk_and_aligned_gfx_range() -> TestResult {
    let l = parse(&table_words()).unwrap();
    assert_eq!(l.max_fclk_khz(), 2_400_000);
    assert_eq!(l.max_dispclk_khz(), 1_100_000);
    assert_eq!(l.memclk, [800, 1600, 0, 0]);
    assert_eq!(l.max_dram_speed_mts(), 6400);
    assert_eq!((l.min_gfxclk, l.max_gfxclk), (200, 2900));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn35-clk",
    dcn35_clk_table_uses_independent_fclk_and_aligned_gfx_range
);

fn dcn35_clk_table_rejects_bad_counts_clocks_and_wck() -> TestResult {
    for (word, value) in [
        (96, 0),
        (96, 0x0303_0309),
        (97, 0x0009_0201),
        (97, 0x0008_0501),
        (97, 0x0000_0201),
        (63, 0),
        (81, 0),
        (83, 3),
        (99, 3000),
    ] {
        let mut words = table_words();
        words[word] = value;
        assert_eq!(parse(&words), Err(Error::Invalid));
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn35-clk",
    dcn35_clk_table_rejects_bad_counts_clocks_and_wck
);

fn dcn35_clk_start_transfers_full_table_and_queries_dprefclk() -> TestResult {
    let (_pool, mut e) = fixture();
    let levels = run(e.start()).unwrap();
    assert_eq!(e.dprefclk_khz, 600_000);
    assert_eq!(e.levels, Some(levels));
    assert!(e.io.zeroed);
    assert!(!e.table.reusable_for_test());
    assert_eq!(
        e.io.messages(),
        [
            (MSG_TEST, 0),
            (MSG_GET_VERSION, 0),
            (MSG_GET_DPREFCLK, 0),
            (MSG_SET_DRAM_ADDR_HIGH, 3),
            (MSG_SET_DRAM_ADDR_LOW, 0x1000),
            (MSG_TRANSFER_TABLE_SMU2DRAM, 4)
        ]
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn35-clk",
    dcn35_clk_start_transfers_full_table_and_queries_dprefclk
);

fn dcn35_clk_bad_firmware_response_never_enables_clock_updates() -> TestResult {
    let (_pool, mut e) = fixture();
    run(e.start()).unwrap();
    e.io.fill = false;
    assert_eq!(run(e.start()), Err(Error::Invalid));
    assert_eq!(e.levels, None);
    assert_eq!(
        run(e.apply(request(600_000), false, &mut Sink::default())),
        Err(Error::Invalid)
    );
    let (_pool, mut e) = fixture();
    e.io.dprefclk = 0;
    assert_eq!(run(e.start()), Err(Error::Invalid));
    assert_eq!(e.levels, None);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn35-clk",
    dcn35_clk_bad_firmware_response_never_enables_clock_updates
);

fn dcn35_clk_mailbox_rejects_timeout_and_removed_device() -> TestResult {
    let (_pool, mut e) = fixture();
    e.io.reject = Some(MSG_SET_DISPCLK);
    assert_eq!(
        run(e.send(MSG_SET_DISPCLK, 600)),
        Err(Error::Rejected(0xfe))
    );
    assert_eq!(
        e.io.writes,
        [
            (RESPONSE, STATUS_BUSY),
            (PARAM, 600),
            (MSG, MSG_SET_DISPCLK),
            (RESPONSE, STATUS_OK)
        ]
    );
    e.io.stuck = true;
    assert_eq!(run(e.send(MSG_SET_DPPCLK, 600)), Err(Error::Timeout));
    e.io.gone = true;
    assert_eq!(run(e.send(MSG_SET_DPPCLK, 600)), Err(Error::DeviceGone));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn35-clk",
    dcn35_clk_mailbox_rejects_timeout_and_removed_device
);

fn dcn35_clk_mission_mode_disallows_zstates_and_idle_gating() -> TestResult {
    let (_pool, mut e) = fixture();
    run(e.mission_mode()).unwrap();
    assert_eq!(e.io.messages(), [(0x15, 0), (0x12, 0)]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn35-clk",
    dcn35_clk_mission_mode_disallows_zstates_and_idle_gating
);

fn dcn35_clk_lowering_requires_dto_success_before_global_drop() -> TestResult {
    let (_pool, mut e) = fixture();
    run(e.start()).unwrap();
    run(e.apply(request(600_000), false, &mut Sink::default())).unwrap();
    e.io.writes.clear();
    let mut sink = Sink {
        fail_dto: true,
        ..Sink::default()
    };
    assert_eq!(
        run(e.apply(request(300_000), true, &mut sink)),
        Err(Error::Invalid)
    );
    assert_eq!(e.clocks.dppclk_khz, 600_000);
    assert!(!e.io.messages().iter().any(|m| m.0 == MSG_SET_DPPCLK));
    assert_eq!(sink.dto, [300_000]);
    assert!(sink.notified.is_empty());
    e.io.writes.clear();
    e.io.reject = Some(MSG_SET_DPPCLK);
    assert_eq!(
        run(e.apply(request(300_000), true, &mut Sink::default())),
        Err(Error::Rejected(0xfe))
    );
    assert_eq!(e.clocks.dppclk_khz, 600_000);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn35-clk",
    dcn35_clk_lowering_requires_dto_success_before_global_drop
);

fn dcn35_clk_raise_only_floor_and_tmds_scope() -> TestResult {
    let (_pool, mut e) = fixture();
    run(e.start()).unwrap();
    let mut sink = Sink::default();
    run(e.apply(request(600_001), false, &mut sink)).unwrap();
    assert!(e.io.messages().contains(&(MSG_SET_DISPCLK, 601)));
    assert!(e.io.messages().contains(&(MSG_SET_DPPCLK, 601)));
    e.io.writes.clear();
    run(e.apply(request(50_000), false, &mut sink)).unwrap();
    assert!(e.io.messages().is_empty());
    assert_eq!(e.clocks.dppclk_khz, 600_001);
    run(e.apply(request(50_000), true, &mut sink)).unwrap();
    assert!(e.io.messages().contains(&(MSG_SET_DISPCLK, 100)));
    assert_eq!(e.clocks.dppclk_khz, 100_000);
    e.io.writes.clear();
    let mut dtb = request(600_000);
    dtb.dtbclk_enabled = true;
    assert_eq!(run(e.apply(dtb, false, &mut sink)), Err(Error::Unsupported));
    assert!(e.io.messages().is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn35-clk",
    dcn35_clk_raise_only_floor_and_tmds_scope
);

struct PowerFake {
    regs: Vec<u32>,
    writes: Vec<(u64, u32)>,
    stuck: bool,
}
impl PowerFake {
    fn gated() -> Self {
        let mut regs = vec![0; GLOBAL_TIMER as usize + 1];
        for config in [IO_POWER_CONFIG, PLANE_POWER_CONFIG] {
            regs[config as usize] = POWER_GATE | 0x8000;
            regs[config as usize + 1] = 0x8000_0000;
        }
        Self {
            regs,
            writes: Vec::new(),
            stuck: false,
        }
    }
}
impl Registers for PowerFake {
    fn read(&mut self, reg: u64) -> u32 {
        self.regs[reg as usize]
    }
    fn write(&mut self, reg: u64, value: u32) {
        self.writes.push((reg, value));
        self.regs[reg as usize] = value;
        if !self.stuck
            && [IO_POWER_CONFIG, PLANE_POWER_CONFIG].contains(&reg)
            && value & POWER_GATE == 0
        {
            self.regs[reg as usize + 1] = 0;
        }
    }
    fn wait_poll_limit(&self) -> Option<u32> {
        Some(8)
    }
}
fn dcn35_power_wakes_both_global_domains_before_timer() -> TestResult {
    let mut p = Power {
        io: PowerFake::gated(),
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
    };
    assert_eq!(run(p.enable()), Ok(24_000));
    assert_eq!(
        p.io.writes,
        [
            (IP_REQUEST, 1),
            (IO_POWER_CONFIG, 0x8000),
            (IP_REQUEST, 1),
            (PLANE_POWER_CONFIG, 0x8000),
            (GLOBAL_TIMER, 0x1001)
        ]
    );
    p.io.writes.clear();
    assert_eq!(run(p.enable()), Ok(24_000));
    assert!(p.io.writes.is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn35-clk",
    dcn35_power_wakes_both_global_domains_before_timer
);

fn dcn35_power_timeout_and_removal_stop_before_domain_consumers() -> TestResult {
    let mut p = Power {
        io: PowerFake::gated(),
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
    };
    p.io.stuck = true;
    assert_eq!(run(p.enable()), Err(Error::Timeout));
    assert_eq!(p.io.writes, [(IP_REQUEST, 1), (IO_POWER_CONFIG, 0x8000)]);
    p.io.writes.clear();
    p.io.regs[IO_POWER_CONFIG as usize + 1] = u32::MAX;
    assert_eq!(run(p.enable()), Err(Error::DeviceGone));
    assert!(p.io.writes.is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn35-clk",
    dcn35_power_timeout_and_removal_stop_before_domain_consumers
);

fn dcn35_power_preserves_live_timer_and_rejects_12mhz() -> TestResult {
    let mut p = Power {
        io: PowerFake::gated(),
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
    };
    run(p.enable()).unwrap();
    p.io.writes.clear();
    p.io.regs[GLOBAL_TIMER as usize] = TIMER_ENABLE | 2;
    assert_eq!(run(p.enable()), Err(Error::Unsupported));
    assert!(p.io.writes.is_empty());
    p.io.regs[GLOBAL_TIMER as usize] = TIMER_ENABLE | 1 | 0x10000;
    assert_eq!(run(p.enable()), Ok(24_000));
    assert!(p.io.writes.is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn35-clk",
    dcn35_power_preserves_live_timer_and_rejects_12mhz
);
