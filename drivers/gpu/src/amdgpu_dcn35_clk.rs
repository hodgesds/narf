// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Strix Point's MP1 14.0 display mailbox and DPM table.
//!
//! This is the `dcn35_smu.c` / `dcn35_clk_mgr.c` protocol, not the GFX
//! PPSMC mailbox. Its register offsets match DCN314, but its MP1 segment and
//! 404-byte `DpmClocks_t_dcn35` layout do not. DCN3.5.1 has another table and
//! is deliberately excluded. The native path here is TMDS: DTB/DP2 clock
//! switching needs a separate DTO consumer and is rejected.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_dcn_clk::{Clocks, Consumers, Error, Levels},
    amdgpu_dcn_profile::Profile,
    amdgpu_discovery as discovery,
    amdgpu_vram::{Pool, Reservation},
};
use core::sync::atomic::{fence, Ordering};
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};

// mp_14_0_0_offset.h; dcn35_smu.c's MP1_BASE__INST0_SEG0.
const MP1_BASE: u64 = 0x0001_6000;
const MSG: u64 = 0x283;
const PARAM: u64 = 0x293;
const RESPONSE: u64 = 0x29b;
const MSG_TEST: u32 = 0x01;
const MSG_GET_VERSION: u32 = 0x02;
const MSG_SET_DISPCLK: u32 = 0x04;
const MSG_SET_DPPCLK: u32 = 0x06;
const MSG_SET_HARD_MIN_DCFCLK: u32 = 0x07;
const MSG_SET_MIN_DEEP_SLEEP_DCFCLK: u32 = 0x08;
const MSG_SET_DRAM_ADDR_HIGH: u32 = 0x0e;
const MSG_SET_DRAM_ADDR_LOW: u32 = 0x0f;
const MSG_TRANSFER_TABLE_SMU2DRAM: u32 = 0x10;
const MSG_SET_IDLE_OPTIMIZATIONS: u32 = 0x12;
const MSG_GET_DPREFCLK: u32 = 0x13;
// DCN_ZSTATE_SUPPORT_DISALLOW uses AllowZstatesEntry with zero, not 0x16.
const MSG_ALLOW_ZSTATES: u32 = 0x15;
const STATUS_BUSY: u32 = 0;
const STATUS_OK: u32 = 1;
const TABLE_DPMCLOCKS: u32 = 4;
const TABLE_SIZE: u64 = 404;
const TABLE_WORDS: usize = (TABLE_SIZE / 4) as usize;
const CLOCK_LEVELS: usize = 8;
const MEM_PSTATES: usize = 4;
const MIN_CLOCK_KHZ: u32 = 100_000;

trait Registers: Send {
    fn read(&mut self, reg: u64) -> u32;
    fn write(&mut self, reg: u64, value: u32);
    #[cfg(feature = "kernel-test")]
    fn wait_poll_limit(&self) -> Option<u32> {
        None
    }
}
trait Io: Registers {
    fn read_table(&mut self, offset: u64) -> u32;
    fn write_table(&mut self, offset: u64, value: u32);
}
#[derive(Debug)]
struct Mmio {
    regs: MmioRegion,
    mp1: u64,
    table: MmioRegion,
}
impl Registers for Mmio {
    fn read(&mut self, reg: u64) -> u32 {
        // SAFETY: new bounds the MP1 window through RESPONSE.
        unsafe { self.regs.read32(self.mp1 + reg * 4) }
    }
    fn write(&mut self, reg: u64, value: u32) {
        // SAFETY: same bounded bank and exclusive display mailbox owner.
        unsafe { self.regs.write32(self.mp1 + reg * 4, value) };
    }
}
impl Io for Mmio {
    fn read_table(&mut self, offset: u64) -> u32 {
        fence(Ordering::SeqCst);
        // SAFETY: all offsets are below the owned TABLE_SIZE reservation.
        unsafe { self.table.read32(offset) }
    }
    fn write_table(&mut self, offset: u64, value: u32) {
        // SAFETY: same owned and bounded reservation.
        unsafe { self.table.write32(offset, value) };
        fence(Ordering::SeqCst);
    }
}

// dcn35_pg_cntl.c and dcn35_hubbub.c. All offsets use DCN segment2;
// domain numbering is sparse and cannot be translated by domain * 2.
const IO_POWER_CONFIG: u64 = 0x0092; // DOMAIN22: DCCG, DIO, DCIO
const PLANE_POWER_CONFIG: u64 = 0x0096; // DOMAIN24: MPC, OPP, OPTC, DWB
const IP_REQUEST: u64 = 0x00a0;
const GLOBAL_TIMER: u64 = 0x052e;
const POWER_GATE: u32 = 0x100;
const POWER_STATUS: u32 = 0xc000_0000;
const TIMER_ENABLE: u32 = 0x1000;
const TIMER_REFDIV: u32 = 0x000f;
pub const DCHUB_REFCLK_KHZ: u32 = 24_000;

#[derive(Debug)]
struct DcnMmio {
    regs: MmioRegion,
    base: u64,
}
impl Registers for DcnMmio {
    fn read(&mut self, reg: u64) -> u32 {
        // SAFETY: DisplayPower::new bounds segment2 through GLOBAL_TIMER.
        unsafe { self.regs.read32(self.base + reg * 4) }
    }
    fn write(&mut self, reg: u64, value: u32) {
        // SAFETY: same bounded and permanently mapped register bank.
        unsafe { self.regs.write32(self.base + reg * 4, value) };
    }
}
#[derive(Debug)]
struct Power<I: Registers> {
    io: I,
    authority: Cap<BusDeviceCap, Write>,
}
impl<I: Registers> Power<I> {
    fn read(&mut self, reg: u64) -> Result<u32, Error> {
        let io = &mut self.io;
        let value = self
            .authority
            .invoke(Op(|| io.read(reg)))
            .map_err(|_| Error::Revoked)?;
        if value == u32::MAX {
            Err(Error::DeviceGone)
        } else {
            Ok(value)
        }
    }
    fn update(&mut self, reg: u64, mask: u32, bits: u32) -> Result<(), Error> {
        let value = self.read(reg)?;
        let io = &mut self.io;
        self.authority
            .invoke(Op(|| io.write(reg, (value & !mask) | (bits & mask))))
            .map_err(|_| Error::Revoked)
    }
    async fn domain_on(&mut self, config: u64) -> Result<(), Error> {
        // A live domain needs no write; never disturb an inherited scanout.
        if self.read(config + 1)? & POWER_STATUS == 0 {
            return Ok(());
        }
        self.update(IP_REQUEST, 1, 1)?;
        self.update(config, POWER_GATE, 0)?;
        // Linux waits 1us * 1000. Use a timed async deadline; the caller is
        // an executor task and no capability invocation spans the await.
        let deadline = narf_time::Deadline::after_ms(1);
        #[cfg(feature = "kernel-test")]
        let mut polls = self.io.wait_poll_limit();
        loop {
            if self.read(config + 1)? & POWER_STATUS == 0 {
                return Ok(());
            }
            #[cfg(feature = "kernel-test")]
            if let Some(left) = &mut polls {
                if *left == 0 {
                    return Err(Error::Timeout);
                }
                *left -= 1;
                narf_scheduler::yield_now().await;
                continue;
            }
            if deadline.expired() {
                return Err(Error::Timeout);
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_us(10).as_instant()).await;
        }
    }
    async fn enable(&mut self) -> Result<u32, Error> {
        self.domain_on(IO_POWER_CONFIG).await?;
        self.domain_on(PLANE_POWER_CONFIG).await?;
        let timer = self.read(GLOBAL_TIMER)?;
        if timer & TIMER_ENABLE == 0 {
            // hubbub35_get_dchub_ref_freq initializes a stopped timer to /1.
            self.update(GLOBAL_TIMER, TIMER_REFDIV | TIMER_ENABLE, 1 | TIMER_ENABLE)?;
        } else if timer & TIMER_REFDIV == 2 {
            // Linux asserts that the 12MHz /2 result is outside20..50MHz.
            // Changing a live timer would invalidate inherited DLG/TTU state.
            return Err(Error::Unsupported);
        }
        Ok(DCHUB_REFCLK_KHZ)
    }
}

/// Wake Strix's shared display domains before touching DIO, DCCG or OTG.
/// DDC still uses the VBIOS crystal frequency; the returned 24MHz reference
/// belongs to the DCHUB/DLG/TTU global timer, a different clock domain.
#[derive(Debug)]
pub struct DisplayPower(Power<DcnMmio>);
impl DisplayPower {
    /// Capture authority and bounds without performing any register I/O.
    ///
    /// # Safety
    /// The caller holds this GPU's authority and permanent register mapping,
    /// and serializes shared display power/timer changes for this lifetime.
    pub unsafe fn new(gpu: &AmdGpu, authority: Cap<BusDeviceCap, Write>) -> Result<Self, Error> {
        let profile = Profile::resolve(gpu)?;
        if profile != Profile::Dcn35 {
            return Err(Error::Unsupported);
        }
        let base = profile.bank(gpu, 2, GLOBAL_TIMER as u32)?;
        Ok(Self(Power {
            io: DcnMmio {
                regs: gpu.regs,
                base,
            },
            authority,
        }))
    }
    pub async fn enable(&mut self) -> Result<u32, Error> {
        self.0.enable().await
    }
}
struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}
fn valid_clock(mhz: u32) -> bool {
    // dcn35_clk_mgr.c: is_valid_clock_value.
    mhz > 1 && mhz < 100_000
}
fn should_set(safe_to_lower: bool, new: u32, current: u32) -> bool {
    new > current || (safe_to_lower && new < current)
}

/// Decode the ABI explicitly, including the alignment before MinGfxClk.
/// FCLK is independent of memory p-states on Strix. The shared inventory only
/// consumes its maximum, so repeat that maximum in each memory entry rather
/// than incorrectly reading UClk as FClk (the DCN314 layout).
fn parse(words: &[u32; TABLE_WORDS]) -> Result<Levels, Error> {
    let array = |start: usize| {
        let mut out = [0; CLOCK_LEVELS];
        out.copy_from_slice(&words[start..start + CLOCK_LEVELS]);
        out
    };
    let counts = words[96].to_le_bytes();
    let counts2 = words[97].to_le_bytes();
    let mem_count = counts2[1];
    let fclk_count = counts2[2];
    if mem_count == 0
        || mem_count as usize > MEM_PSTATES
        || fclk_count == 0
        || fclk_count as usize > CLOCK_LEVELS
    {
        return Err(Error::Invalid);
    }
    let fclk = &words[56..56 + fclk_count as usize];
    if !fclk.iter().copied().all(valid_clock) {
        return Err(Error::Invalid);
    }
    let max_fclk = fclk.iter().copied().max().ok_or(Error::Invalid)?;
    let mut levels = Levels {
        dcfclk: array(0),
        dispclk: array(8),
        dppclk: array(16),
        socclk: array(24),
        fclk: [max_fclk; MEM_PSTATES],
        memclk: [0; MEM_PSTATES],
        wck_ratio: [0; MEM_PSTATES],
        dcfclk_levels: counts[0],
        display_levels: counts[1],
        socclk_levels: counts[2],
        df_pstates: mem_count,
        // Byte392 is spare[1], bytes393..395 are C alignment padding.
        min_gfxclk: words[99],
        max_gfxclk: words[100],
    };
    for (count, values) in [
        (levels.dcfclk_levels, &levels.dcfclk),
        (levels.display_levels, &levels.dispclk),
        (levels.display_levels, &levels.dppclk),
        (levels.socclk_levels, &levels.socclk),
    ] {
        if count == 0
            || count as usize > CLOCK_LEVELS
            || !values[..count as usize].iter().copied().all(valid_clock)
        {
            return Err(Error::Invalid);
        }
    }
    for index in 0..mem_count as usize {
        let base = 80 + index * 4;
        levels.memclk[index] = words[base + 1];
        levels.wck_ratio[index] = words[base + 3] as u8;
        if !valid_clock(words[base])
            || !valid_clock(levels.memclk[index])
            || levels.wck_ratio[index] > 2
        {
            return Err(Error::Invalid);
        }
    }
    if !valid_clock(levels.min_gfxclk)
        || !valid_clock(levels.max_gfxclk)
        || levels.min_gfxclk > levels.max_gfxclk
    {
        return Err(Error::Invalid);
    }
    Ok(levels)
}

#[derive(Debug)]
struct Engine<I: Io> {
    io: I,
    authority: Cap<BusDeviceCap, Write>,
    table: Reservation,
    clocks: Clocks,
    levels: Option<Levels>,
    dprefclk_khz: u32,
}
impl<I: Io> Engine<I> {
    fn access<T>(&mut self, f: impl FnOnce(&mut I) -> T) -> Result<T, Error> {
        let io = &mut self.io;
        self.authority
            .invoke(Op(|| f(io)))
            .map_err(|_| Error::Revoked)
    }
    async fn settled(&mut self) -> Result<u32, Error> {
        let deadline = narf_time::Deadline::after_ms(2000);
        #[cfg(feature = "kernel-test")]
        let mut polls = self.io.wait_poll_limit();
        loop {
            let status = self.access(|io| io.read(RESPONSE))?;
            if status == u32::MAX {
                return Err(Error::DeviceGone);
            }
            if status != STATUS_BUSY {
                return Ok(status);
            }
            #[cfg(feature = "kernel-test")]
            if let Some(left) = &mut polls {
                if *left == 0 {
                    return Err(Error::Timeout);
                }
                *left -= 1;
                narf_scheduler::yield_now().await;
                continue;
            }
            if deadline.expired() {
                return Err(Error::Timeout);
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
        }
    }
    async fn send(&mut self, message: u32, param: u32) -> Result<u32, Error> {
        self.settled().await?;
        self.access(|io| {
            io.write(RESPONSE, STATUS_BUSY);
            io.write(PARAM, param);
            io.write(MSG, message);
        })?;
        let result = self.settled().await?;
        if result != STATUS_OK {
            self.access(|io| io.write(RESPONSE, STATUS_OK))?;
            return Err(Error::Rejected(result));
        }
        self.access(|io| io.read(PARAM))
    }
    async fn read_levels(&mut self) -> Result<Levels, Error> {
        let address = self.table.address();
        // Once published, Drop quarantines the range even on mailbox timeout.
        self.table.publish();
        self.access(|io| {
            for offset in (0..TABLE_SIZE).step_by(4) {
                io.write_table(offset, 0);
            }
        })?;
        self.send(MSG_SET_DRAM_ADDR_HIGH, (address >> 32) as u32)
            .await?;
        self.send(MSG_SET_DRAM_ADDR_LOW, address as u32).await?;
        self.send(MSG_TRANSFER_TABLE_SMU2DRAM, TABLE_DPMCLOCKS)
            .await?;
        let words = self.access(|io| {
            let mut words = [0; TABLE_WORDS];
            for (index, word) in words.iter_mut().enumerate() {
                *word = io.read_table(index as u64 * 4);
            }
            words
        })?;
        parse(&words)
    }
    async fn start(&mut self) -> Result<Levels, Error> {
        // A failed revalidation must not leave stale admission limits usable.
        self.levels = None;
        self.dprefclk_khz = 0;
        self.send(MSG_TEST, 0).await?;
        self.send(MSG_GET_VERSION, 0).await?;
        let dprefclk = self.send(MSG_GET_DPREFCLK, 0).await?;
        if !valid_clock(dprefclk) {
            return Err(Error::Invalid);
        }
        self.dprefclk_khz = dprefclk * 1000;
        let levels = self.read_levels().await?;
        self.levels = Some(levels);
        Ok(levels)
    }
    async fn mission_mode(&mut self) -> Result<(), Error> {
        // Until the display has a coordinated Z-state owner, prohibit Z8/9/10
        // and keep DF requests/PHY references awake for the whole live stream.
        self.send(MSG_ALLOW_ZSTATES, 0).await?;
        self.send(MSG_SET_IDLE_OPTIMIZATIONS, 0).await?;
        Ok(())
    }
    async fn apply(
        &mut self,
        mut target: Clocks,
        safe_to_lower: bool,
        consumers: &mut impl Consumers,
    ) -> Result<Clocks, Error> {
        let levels = self.levels.ok_or(Error::Invalid)?;
        if target.dtbclk_enabled {
            return Err(Error::Unsupported);
        }
        target.dppclk_khz = target.dppclk_khz.max(MIN_CLOCK_KHZ);
        if target.dispclk_khz.max(MIN_CLOCK_KHZ) > levels.max_dispclk_khz()
            || target.dppclk_khz > levels.max_dppclk_khz()
            || target.dcfclk_khz > levels.max_dcfclk_khz()
            || target.deep_sleep_dcfclk_khz > target.dcfclk_khz
        {
            return Err(Error::Invalid);
        }
        if should_set(safe_to_lower, target.dcfclk_khz, self.clocks.dcfclk_khz) {
            self.send(MSG_SET_HARD_MIN_DCFCLK, target.dcfclk_khz.div_ceil(1000))
                .await?;
            self.clocks.dcfclk_khz = target.dcfclk_khz;
        }
        if should_set(
            safe_to_lower,
            target.deep_sleep_dcfclk_khz,
            self.clocks.deep_sleep_dcfclk_khz,
        ) {
            self.send(
                MSG_SET_MIN_DEEP_SLEEP_DCFCLK,
                target.deep_sleep_dcfclk_khz.div_ceil(1000),
            )
            .await?;
            self.clocks.deep_sleep_dcfclk_khz = target.deep_sleep_dcfclk_khz;
        }
        let update_disp = target.dispclk_khz > 0
            && should_set(safe_to_lower, target.dispclk_khz, self.clocks.dispclk_khz);
        let update_dpp = should_set(safe_to_lower, target.dppclk_khz, self.clocks.dppclk_khz);
        if update_disp {
            self.send(
                MSG_SET_DISPCLK,
                target.dispclk_khz.max(MIN_CLOCK_KHZ).div_ceil(1000),
            )
            .await?;
            self.clocks.dispclk_khz = target.dispclk_khz;
        }
        let dpp = if update_dpp {
            target.dppclk_khz
        } else {
            self.clocks.dppclk_khz
        };
        if update_dpp && dpp < self.clocks.dppclk_khz {
            // Increasing the per-pipe divider precedes lowering global DPPCLK.
            consumers.dpp_dto(dpp)?;
            self.send(MSG_SET_DPPCLK, dpp.div_ceil(1000)).await?;
            self.clocks.dppclk_khz = dpp;
        } else {
            if update_dpp || update_disp {
                self.send(MSG_SET_DPPCLK, dpp.div_ceil(1000)).await?;
                self.clocks.dppclk_khz = dpp;
            }
            consumers.dpp_dto(dpp)?;
        }
        consumers.notify(self.clocks).await?;
        Ok(self.clocks)
    }
}

/// Exclusive owner of Strix's display mailbox and its firmware table buffer.
#[derive(Debug)]
pub struct ClockManager(Engine<Mmio>);
impl ClockManager {
    /// # Safety
    /// The caller owns the MP1 display mailbox exclusively for this object's
    /// lifetime, holds this device's authority and permanent MMIO/pool maps,
    /// and does not reclaim the published table until firmware is stopped.
    pub unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, Error> {
        if Profile::resolve(gpu) != Ok(Profile::Dcn35) {
            return Err(Error::Unsupported);
        }
        let mp1 = crate::amdgpu_psp_ring::bank(
            gpu,
            discovery::HW_ID_MP1,
            &[(14, 0, 0)],
            0,
            RESPONSE as u32,
        )
        .map_err(|_| Error::Unsupported)?;
        if mp1 != MP1_BASE * 4 {
            return Err(Error::Unsupported);
        }
        let table = pool.reserve(TABLE_SIZE).map_err(|_| Error::Allocation)?;
        Ok(Self(Engine {
            io: Mmio {
                regs: gpu.regs,
                mp1,
                table: table.mapping(),
            },
            authority,
            table,
            clocks: Clocks::default(),
            levels: None,
            dprefclk_khz: 0,
        }))
    }
    pub async fn start(&mut self) -> Result<Levels, Error> {
        self.0.start().await
    }
    pub fn levels(&self) -> Option<Levels> {
        self.0.levels
    }
    pub fn dprefclk_khz(&self) -> u32 {
        self.0.dprefclk_khz
    }
    /// Strix uses the hubbub UCLK/FCLK watermarks, not Raphael's unsupported
    /// hard-min DCFCLK request, to gate memory/fabric changes.
    pub fn set_pstate_support(&mut self, _: bool) {}
    pub async fn update(
        &mut self,
        requested: Clocks,
        safe_to_lower: bool,
        consumers: &mut impl Consumers,
    ) -> Result<Clocks, Error> {
        self.0.apply(requested, safe_to_lower, consumers).await
    }
    pub async fn enter_mission_mode(&mut self) -> Result<(), Error> {
        self.0.mission_mode().await
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dcn35_clk_tests.rs"]
mod tests;
