// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Navi22 DAL display clocks. Protocol and offsets: Linux dcn30_clk_mgr_smu_msg.c,
//! dalsmc.h, dcn30_clk_mgr.h and dcn20_clk_mgr.c. This is neither the Phoenix
//! VBIOSSMC mailbox nor the GFX PPSMC mailbox. No firmware table DMA is needed.
use crate::{
    amdgpu::AmdGpu, amdgpu_dcn_clk::Error, amdgpu_dcn_dccg::Dccg, amdgpu_dcn_profile::Profile,
};
use core::future::Future;
use narf_bus::BusDeviceCap;
use narf_capabilities::{Cap, CapError, CapOp, Write};

// linux: n/a (mmDAL_MSG_REG 0x1628A, local in dcn30_clk_mgr_smu_msg.c, minus MP1 seg0 0x16000)
const MESSAGE: u32 = 0x28a;
// linux: n/a (mmDAL_ARG_REG 0x16273, local in dcn30_clk_mgr_smu_msg.c, minus MP1 seg0 0x16000)
const ARGUMENT: u32 = 0x273;
// linux: n/a (mmDAL_RESP_REG 0x16274, local in dcn30_clk_mgr_smu_msg.c, minus MP1 seg0 0x16000)
const RESPONSE: u32 = 0x274;
// CLK_REG_LIST_DCN3 selects CLK02, not CLK00 or Navi10's CLK3 bank.
// linux: n/a (mmCLK02_CLK0_CLK_PLL_REQ 0x17010, absolute, local in dcn30_clk_mgr.h)
const PLL: u32 = 0x17010;
const GET_VERSION: u32 = 2; // linux: DALSMC_MSG_GetSmuVersion
const GET_INTERFACE: u32 = 3; // linux: DALSMC_MSG_GetDriverIfVersion
const GET_HEADER: u32 = 4; // linux: DALSMC_MSG_GetMsgHeaderVersion
const HARD_MIN: u32 = 9; // linux: DALSMC_MSG_SetHardMinByFreq
const DPM_BY_INDEX: u32 = 0xb; // linux: DALSMC_MSG_GetDpmFreqByIndex
const DEEP_SLEEP_MIN: u32 = 0xd; // linux: DALSMC_MSG_SetMinDeepSleepDcefclk
const DISPLAYS: u32 = 0xe; // linux: DALSMC_MSG_NumOfDisplays
/// `DALSMC_MSG_BacoAudioD3PME`.
const BACO_AUDIO_D3_PME: u32 = 0x11; // linux: DALSMC_MSG_BacoAudioD3PME
                                     // linux: n/a (NARF table bound; Linux clk_table holds MAX_NUM_DPM_LVL = 8)
const LEVELS: usize = 16;

/// PPCLK ids in the DAL interface (MHz). PIXCLK supplies the global DPP clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Clock {
    Soc = 1,     // linux: PPCLK_SOCCLK@dc
    Memory = 2,  // linux: PPCLK_UCLK@dc
    Fabric = 3,  // linux: PPCLK_FCLK@dc
    Dcf = 8,     // linux: PPCLK_DCEFCLK@dc
    Display = 9, // linux: PPCLK_DISPCLK@dc
    Pixel = 10,  // linux: PPCLK_PIXCLK@dc
    Phy = 11,    // linux: PPCLK_PHYCLK@dc
}
const CLOCKS: [Clock; 7] = [
    Clock::Soc,
    Clock::Memory,
    Clock::Fabric,
    Clock::Dcf,
    Clock::Display,
    Clock::Pixel,
    Clock::Phy,
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range {
    mhz: [u16; LEVELS],
    count: u8,
    pub fine_grained: bool,
}
impl Range {
    pub fn mhz(&self) -> &[u16] {
        &self.mhz[..usize::from(self.count)]
    }
    pub fn max_khz(&self) -> u32 {
        u32::from(*self.mhz().last().unwrap_or(&0)) * 1000
    }
    pub fn min_khz(&self) -> u32 {
        u32::from(*self.mhz().first().unwrap_or(&0)) * 1000
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Levels {
    ranges: [Range; 7],
    pub firmware: u32,
    pub interface: u32,
    pub vco_khz: u32,
}
impl Levels {
    pub fn range(&self, clock: Clock) -> &Range {
        &self.ranges[CLOCKS.iter().position(|c| *c == clock).unwrap()]
    }
    /// Highest representable DISP/DPP clocks within the board limits. The
    /// divider is rounded toward a lower frequency here, never above the SKU.
    pub fn ceiling(&self, clock: Clock) -> Result<u32, Error> {
        if !matches!(clock, Clock::Display | Clock::Pixel) {
            return Err(Error::Invalid);
        }
        let max = self.range(clock).max_khz();
        (8..=127) // linux-lit: 8=DENTIST_BASE_DID_1; 127=DENTIST_MAX_DID
            .map(|did| frequency(self.vco_khz, did))
            .find(|&khz| khz <= max)
            .filter(|&khz| khz >= self.range(clock).min_khz())
            .ok_or(Error::Invalid)
    }
    /// The DENTIST plan for a modeset's DISPCLK and DPPCLK.
    pub fn plan(&self, display_khz: u32, pixel_khz: u32) -> Result<Plan, Error> {
        let (display_did, display_khz) = self.quantize(Clock::Display, display_khz)?;
        let (pixel_did, pixel_khz) = self.quantize(Clock::Pixel, pixel_khz)?;
        Ok(Plan {
            display_khz,
            pixel_khz,
            display_did,
            pixel_did,
            vco_khz: self.vco_khz,
        })
    }
    fn quantize(&self, clock: Clock, khz: u32) -> Result<(u8, u32), Error> {
        if khz == 0 {
            return Err(Error::Invalid);
        }
        let range = self.range(clock);
        let requested = khz.max(range.min_khz());
        (8..=127) // linux-lit: 8=DENTIST_BASE_DID_1; 127=DENTIST_MAX_DID
            .rev()
            .map(|did| (did, frequency(self.vco_khz, did)))
            .find(|&(_, value)| value >= requested && value <= range.max_khz())
            .ok_or(Error::Invalid)
    }
}
/// An immutable, board-bounded DENTIST plan. Frequencies are those the divider
/// actually provides; use them in DML, rather than the unrounded request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub display_khz: u32,
    pub pixel_khz: u32,
    display_did: u8,
    pixel_did: u8,
    vco_khz: u32,
}
fn divider(did: u8) -> u32 {
    match did {
        8..=63 => u32::from(did), // linux-lit: 8=DENTIST_BASE_DID_1; 63=DENTIST_BASE_DID_2 - 1
        // linux-lit: 64=DENTIST_BASE_DID_2; 95=DENTIST_BASE_DID_3 - 1
        // linux-lit: 2=DENTIST_DIVIDER_RANGE_2_STEP
        64..=95 => 64 + 2 * u32::from(did - 64),
        // linux-lit: 96=DENTIST_BASE_DID_3; 125=DENTIST_BASE_DID_4 - 1
        // linux-lit: 128=DENTIST_DIVIDER_RANGE_3_START; 4=DENTIST_DIVIDER_RANGE_3_STEP
        96..=125 => 128 + 4 * u32::from(did - 96),
        126 => 248, // linux-lit: 126=DENTIST_BASE_DID_4; 248=DENTIST_DIVIDER_RANGE_4_START
        // linux-lit: 127=DENTIST_MAX_DID
        // linux-lit: 512=DENTIST_DIVIDER_RANGE_4_START + DENTIST_DIVIDER_RANGE_4_STEP
        127 => 512,
        _ => 0,
    }
}
fn frequency(vco: u32, did: u8) -> u32 {
    // linux-lit: 4=DENTIST_DIVIDER_RANGE_SCALE_FACTOR
    (u64::from(vco) * 4 / u64::from(divider(did))) as u32
}
/// `dcn3_clk_mgr_construct`'s DENTIST VCO. `dcn30_get_vco_frequency_from_reg`
/// reads CLK0_CLK_PLL_REQ through `CLK_COMMON_MASK_SH_LIST_DCN20_BASE`,
/// which defines no FbMult fields: both masks are zero, the result is 0,
/// and Linux always uses its 3.65 GHz default. The dividers Linux programs
/// (DID 0x1a for 561.538 MHz, 0x18 for 608.333 MHz) match only that VCO,
/// although the register's integer part reads 49 (4.9 GHz) on Navi22;
/// dividers computed from 4.9 GHz left DISPCLK at 417 MHz on hardware.
/// The register is still read: all ones means the device is gone.
fn vco(pll: u32) -> Result<u32, Error> {
    if pll == u32::MAX {
        return Err(Error::DeviceGone);
    }
    Ok(DENTIST_VCO_KHZ)
}
// linux: n/a (dcn3_clk_mgr_construct: dentist_vco_freq_khz = 3650000 fallback)
const DENTIST_VCO_KHZ: u32 = 3_650_000;
/// What `dcn3_update_clocks` reads of a context's `bw.dcn.clk` besides
/// DISPCLK and DPPCLK, as `dcn20_calculate_dlg_params` fills it from the
/// DML plan; also the clock owner's `clk_mgr_base->clks` cache of the same.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DcClocks {
    /// The DCEFCLK hard minimum (`DCFCLK`, at least `min_dcfclk`).
    pub dcfclk_khz: u32,
    /// `SetMinDeepSleepDcefclk` (`DCFCLKDeepSleep`).
    pub dcfclk_deep_sleep_khz: u32,
    /// The UCLK hard minimum while p-state switching is supported
    /// (`DRAMSpeed * 1000 / 16` of the chosen state).
    pub dramclk_khz: u32,
    /// `DRAMClockChangeSupport != dm_dram_clock_change_unsupported`.
    pub p_state_change_support: bool,
}
/// `should_set_clock`: raise at once, lower only when it is safe.
fn should_set_clock(safe_to_lower: bool, calc: u32, cur: u32) -> bool {
    (safe_to_lower && calc < cur) || calc > cur
}
/// `should_update_pstate_support`: losing support applies before the
/// update (`!safe_to_lower`), gaining it only after (`safe_to_lower`).
fn should_update_pstate_support(safe_to_lower: bool, calc: bool, cur: bool) -> bool {
    cur != calc && calc == safe_to_lower
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Dormant,
    InFlight,
    Ready,
    Configured,
    Failed,
}
trait Io: Send {
    fn read(&mut self, reg: u32) -> u32;
    fn write(&mut self, reg: u32, value: u32);
    fn idle(&mut self) -> Result<(), Error>;
    /// Read-driven register models can use a bounded number of cooperative
    /// polls instead of a wall-clock deadline. Real MMIO always uses time.
    #[cfg(feature = "kernel-test")]
    fn wait_poll_limit(&self) -> Option<u32> {
        None
    }
}
#[derive(Debug)]
struct Mmio {
    regs: crate::amdgpu_reg_window::Window,
    mp1: u64,
    dcn: u64,
    pipes: u8,
}
impl Io for Mmio {
    fn read(&mut self, reg: u32) -> u32 {
        let offset = if reg == PLL {
            u64::from(reg) * 4
        } else {
            self.mp1 + u64::from(reg) * 4
        };
        // SAFETY: constructor bounds the PLL and exact MP1 aperture.
        unsafe { self.regs.read32(offset) }
    }
    fn write(&mut self, reg: u32, value: u32) {
        // SAFETY: only the three owned DAL mailbox registers are written.
        unsafe { self.regs.write32(self.mp1 + u64::from(reg) * 4, value) };
    }
    fn idle(&mut self) -> Result<(), Error> {
        for i in 0..u64::from(self.pipes) {
            // linux: n/a (six OTG/DIG instances)
            for (reg, mask) in [
                // linux-lit: 0x1b41=mmOTG0_OTG_CONTROL
                // linux-lit: 0x80=mmOTG1_OTG_CONTROL - mmOTG0_OTG_CONTROL
                // linux-lit: 1=OTG0_OTG_CONTROL__OTG_MASTER_EN_MASK
                (0x1b41 + i * 0x80, 1),
                // linux-lit: 0x1b86=mmOTG0_OTG_CLOCK_CONTROL
                // linux-lit: 0x80=mmOTG1_OTG_CONTROL - mmOTG0_OTG_CONTROL
                // linux-lit: 16=OTG0_OTG_CLOCK_CONTROL__OTG_BUSY__SHIFT
                (0x1b86 + i * 0x80, 1 << 16),
                // linux-lit: 0x210c=mmDP0_DP_VID_STREAM_CNTL
                // linux-lit: 0x100=mmDP1_DP_VID_STREAM_CNTL - mmDP0_DP_VID_STREAM_CNTL
                // linux-lit: 1=DP0_DP_VID_STREAM_CNTL__DP_VID_STREAM_ENABLE_MASK
                // linux-lit: 16=DP0_DP_VID_STREAM_CNTL__DP_VID_STREAM_STATUS__SHIFT
                (0x210c + i * 0x100, 1 | 1 << 16),
            ] {
                // SAFETY: all six OTGs and DIGs are bounded in the constructor.
                let value = unsafe { self.regs.read32(self.dcn + reg * 4) };
                if value == u32::MAX {
                    return Err(Error::DeviceGone);
                }
                if value & mask != 0 {
                    return Err(Error::Busy);
                }
            }
        }
        Ok(())
    }
}
struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}
trait Dentist: Send {
    fn program(&mut self, disp: u8, dpp: u8) -> impl Future<Output = Result<(), Error>> + Send;
}
impl Dentist for Dccg {
    async fn program(&mut self, disp: u8, dpp: u8) -> Result<(), Error> {
        self.navi22_dentist(disp, dpp).await
    }
}
#[derive(Debug)]
struct Engine<I: Io> {
    io: I,
    authority: Cap<BusDeviceCap, Write>,
    state: State,
    levels: Option<Levels>,
    applied: Option<Plan>,
    /// Shared PHYCLK must cover every active or verified DP link. This
    /// owner conservatively retains its peak until GPU restart.
    phy_floor_mhz: u16,
    /// `clk_mgr_base->clks`: what was last sent (`dcn3_init_clocks` zeroes
    /// it with p-state support set).
    clks: DcClocks,
    /// `clks.prev_p_state_change_support`.
    prev_p_state: bool,
    /// The last context's clocks and stream count, which a change of
    /// `memory_dpm` re-applies.
    requested: Option<(DcClocks, u8)>,
    // Only the advisory zero-stream message can be recovered. Every
    // command still waits for its reply before touching the mailbox.
    late_display_off: bool,
    /// The memory DPM opt-in (`amdgpu_navi22_power_policy`'s `MemoryDpm`):
    /// until granted, DC's p-state support is withheld from PMFW and UCLK
    /// stays at its top level, the state `dcn3_update_clocks` sets without
    /// p-state support.
    memory_dpm: bool,
}
impl<I: Io> Engine<I> {
    fn access<T>(&mut self, f: impl FnOnce(&mut I) -> T) -> Result<T, Error> {
        let io = &mut self.io;
        self.authority
            .invoke(Op(|| f(io)))
            .map_err(|_| Error::Revoked)
    }
    async fn settled(&mut self) -> Result<u32, Error> {
        // linux: n/a (dcn30_smu_wait_for_response: 10 us x 200000)
        let deadline = narf_time::Deadline::after_ms(2000);
        #[cfg(feature = "kernel-test")]
        let mut polls = self.io.wait_poll_limit();
        loop {
            let value = self.access(|io| io.read(RESPONSE))?;
            if value == u32::MAX {
                return Err(Error::DeviceGone);
            }
            if value != 0 {
                return Ok(value);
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
            // linux: n/a (10 us poll, dcn30_smu_send_msg_with_param)
            narf_time::SleepUntil::new(narf_time::Deadline::after_us(10).as_instant()).await;
        }
    }
    async fn command(&mut self, msg: u32, arg: u32) -> Result<u32, Error> {
        let previous = self.settled().await?;
        if core::mem::take(&mut self.late_display_off) {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi22 DAL late NumOfDisplays(0) reply {previous:#x}"
            );
        }
        self.access(|io| {
            io.write(RESPONSE, 0);
            io.write(ARGUMENT, arg);
            io.write(MESSAGE, msg);
        })?;
        let response = match self.settled().await {
            Err(Error::Timeout) if msg == DISPLAYS && arg == 0 => {
                self.late_display_off = true;
                return Err(Error::Timeout);
            }
            other => other?,
        };
        // linux-lit: 1=DALSMC_Result_OK
        if response != 1 {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi22 DAL message {msg:#x} argument {arg:#x} rejected {response:#x}"
            );
            return Err(Error::Rejected(response));
        }
        let result = self.access(|io| io.read(ARGUMENT))?;
        if result == u32::MAX {
            return Err(Error::DeviceGone);
        }
        Ok(result)
    }
    fn begin_runtime(&mut self) -> Result<State, Error> {
        if !matches!(self.state, State::Ready | State::Configured) {
            return Err(Error::Busy);
        }
        let resume = self.state;
        self.state = State::InFlight;
        Ok(resume)
    }
    async fn runtime_command(&mut self, msg: u32, arg: u32) -> Result<u32, Error> {
        let resume = self.begin_runtime()?;
        let result = self.command(msg, arg).await;
        self.state = match result {
            // A completed refusal leaves no unknown transaction in flight.
            Ok(_) | Err(Error::Rejected(_)) => resume,
            Err(_) => State::Failed,
        };
        result
    }
    async fn start(
        &mut self,
        power: impl Future<Output = Result<(), Error>>,
    ) -> Result<Levels, Error> {
        if self.state != State::Dormant {
            return Err(Error::Busy);
        }
        self.access(|io| io.idle())??;
        self.state = State::InFlight;
        let result = async {
            power.await?;
            self.start_inner().await
        }
        .await;
        self.state = if result.is_ok() {
            State::Ready
        } else {
            State::Failed
        };
        if let Ok(levels) = result {
            self.levels = Some(levels);
        }
        result
    }
    /// A DAL query whose rejection Linux ignores (dcn30_smu_send_msg_with_param
    /// leaves the response 0): a rejected message reads as 0, while timeouts,
    /// device loss and revocation still fail.
    async fn query_lenient(&mut self, msg: u32, arg: u32) -> Result<u32, Error> {
        match self.command(msg, arg).await {
            Err(Error::Rejected(_)) => Ok(0),
            other => other,
        }
    }
    /// The void notifications in dcn3_update_clocks do not make a refused
    /// display-count or deep-sleep hint a modeset failure. Transport errors
    /// still fail; voltage/bandwidth floors continue to use strict `floor`.
    async fn notify(&mut self, msg: u32, arg: u32) -> Result<(), Error> {
        self.query_lenient(msg, arg).await.map(|_| ())
    }
    /// `dcn3_init_clocks`: only the SMU version query decides `smu_present`;
    /// the driver-interface and message-header checks are logged ("do we
    /// fail if these fail? ... do we not care to check?"), and
    /// `dcn3_init_single_clock` records whatever levels PMFW reports (a
    /// failed query is 0 levels). Unusable ranges are refused later, by the
    /// clock plan, rather than here.
    async fn start_inner(&mut self) -> Result<Levels, Error> {
        let vco_khz = vco(self.access(|io| io.read(PLL))?)?;
        let firmware = self.command(GET_VERSION, 0).await?;
        // Driver-table versions differ between Navy and Sienna. We record
        // this diagnostic but use only the version-1 scalar DAL protocol.
        let interface = self.query_lenient(GET_INTERFACE, 0).await?;
        let header = self.query_lenient(GET_HEADER, 0).await?;
        if header != 1 {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi22 DAL msg header version {header} (driver 1), if {interface:#x}"
            );
        }
        let mut ranges = [Range::default(); 7];
        for (range, clock) in ranges.iter_mut().zip(CLOCKS) {
            let features = self
                .query_lenient(DPM_BY_INDEX, (clock as u32) << 16 | 0xff)
                .await?;
            // linux: n/a (1 << 31 fine-grained flag, literal in dcn30_clk_mgr.c:dcn3_init_single_clock)
            range.fine_grained = features & 1 << 31 != 0;
            // clk_table holds at most LEVELS entries; never index past it.
            range.count = if range.fine_grained {
                2 // linux: n/a (num_levels = 2, literal in dcn30_clk_mgr.c:dcn3_init_single_clock)
            } else {
                (features as u8).min(LEVELS as u8)
            };
            for index in 0..usize::from(range.count) {
                let value = self
                    .query_lenient(DPM_BY_INDEX, (clock as u32) << 16 | index as u32)
                    .await?
                    // linux: n/a (& 0xFFFF, literal in dcn30_clk_mgr.c:dcn3_init_single_clock)
                    & 0xffff;
                range.mhz[index] = value as u16;
            }
        }
        Ok(Levels {
            ranges,
            firmware,
            interface,
            vco_khz,
        })
    }
    fn floor_mhz(&self, clock: Clock, khz: u32) -> Result<u32, Error> {
        let levels = self.levels.ok_or(Error::Invalid)?;
        let range = levels.range(clock);
        let min = range.min_khz() / 1000;
        let max = range.max_khz() / 1000;
        if khz == 0 || min == 0 || min > max {
            return Err(Error::Invalid);
        }
        // dcn30_notify_link_rate_change starts at the board's minimum PHYCLK.
        // Clamp lower requests, but never send a floor above the board range.
        let mhz = khz.div_ceil(1000).max(min);
        if mhz > max {
            return Err(Error::Invalid);
        }
        Ok(mhz)
    }
    async fn floor(&mut self, clock: Clock, khz: u32) -> Result<(), Error> {
        let mhz = self.floor_mhz(clock, khz)?;
        let applied = self.command(HARD_MIN, (clock as u32) << 16 | mhz).await?;
        if applied < mhz
            || applied > self.levels.ok_or(Error::Invalid)?.range(clock).max_khz() / 1000
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    async fn runtime_floor(&mut self, clock: Clock, khz: u32) -> Result<(), Error> {
        let mut mhz = self.floor_mhz(clock, khz)?;
        if clock == Clock::Phy {
            // dcn30_notify_link_rate_change takes the maximum across links.
            // We do not release individual link floors on unplug yet.
            mhz = mhz.max(u32::from(self.phy_floor_mhz));
        }
        let resume = self.begin_runtime()?;
        let result = self.floor(clock, mhz * 1000).await;
        if result.is_ok() && clock == Clock::Phy {
            self.phy_floor_mhz = mhz as u16;
        }
        self.state = if result.is_ok() {
            resume
        } else {
            State::Failed
        };
        result
    }
    /// `dcn3_update_clocks` up to DPPCLK: the stream count, the DCEFCLK hard
    /// minimum, the deep-sleep DCEFCLK, then the UCLK hard minimum by p-state
    /// support. Each clock rises at once and falls only when `safe_to_lower`
    /// (`should_set_clock`); losing p-state support pins UCLK at its top level
    /// before an update, gaining it releases UCLK to `dramclk` only after.
    /// DC sets no SOCCLK or FCLK floor. Runs inside an owner transition.
    async fn update_dc(
        &mut self,
        new: DcClocks,
        displays: u8,
        safe_to_lower: bool,
    ) -> Result<(), Error> {
        let levels = self.levels.ok_or(Error::Invalid)?;
        self.requested = Some((new, displays));
        if (displays == 0) == safe_to_lower {
            self.notify(DISPLAYS, u32::from(displays)).await?;
        }
        if should_set_clock(safe_to_lower, new.dcfclk_khz, self.clks.dcfclk_khz) {
            self.clks.dcfclk_khz = new.dcfclk_khz;
            self.floor(Clock::Dcf, new.dcfclk_khz).await?;
        }
        if should_set_clock(
            safe_to_lower,
            new.dcfclk_deep_sleep_khz,
            self.clks.dcfclk_deep_sleep_khz,
        ) {
            self.clks.dcfclk_deep_sleep_khz = new.dcfclk_deep_sleep_khz;
            self.notify(DEEP_SLEEP_MIN, new.dcfclk_deep_sleep_khz.div_ceil(1000))
                .await?;
        }
        self.prev_p_state = self.clks.p_state_change_support;
        let p_state = new.p_state_change_support && self.memory_dpm;
        if should_update_pstate_support(safe_to_lower, p_state, self.clks.p_state_change_support) {
            self.clks.p_state_change_support = p_state;
            // "to disable P-State switching, set UCLK min = max"
            if !p_state {
                self.floor(Clock::Memory, levels.range(Clock::Memory).max_khz())
                    .await?;
            }
        }
        // The cache follows even while p-state support pins UCLK.
        let mut update_uclk = false;
        if should_set_clock(safe_to_lower, new.dramclk_khz, self.clks.dramclk_khz) {
            self.clks.dramclk_khz = new.dramclk_khz;
            update_uclk = true;
        }
        if self.clks.p_state_change_support && (update_uclk || !self.prev_p_state) {
            self.floor(Clock::Memory, self.clks.dramclk_khz).await?;
        }
        Ok(())
    }
    /// The UCLK hard minimum now in force, MHz.
    fn uclk_floor_mhz(&self) -> Result<u32, Error> {
        let levels = self.levels.ok_or(Error::Invalid)?;
        let khz = if self.clks.p_state_change_support {
            self.clks.dramclk_khz
        } else {
            levels.range(Clock::Memory).max_khz()
        };
        self.floor_mhz(Clock::Memory, khz)
    }
    /// A runtime `dcn3_update_clocks` for the running context's update.
    async fn update_clocks(
        &mut self,
        new: DcClocks,
        displays: u8,
        safe_to_lower: bool,
    ) -> Result<(), Error> {
        if self.state != State::Configured {
            return Err(Error::Busy);
        }
        if displays > 6 {
            return Err(Error::Invalid);
        }
        let resume = self.begin_runtime()?;
        let result = self.update_dc(new, displays, safe_to_lower).await;
        // A dark display's count notification precedes every change to
        // clocks. Its late reply need not permanently poison the owner.
        // A failed floor or a cancelled transition remains terminal.
        let late_off = displays == 0
            && safe_to_lower
            && self.late_display_off
            && matches!(result, Err(Error::Timeout));
        self.state = if result.is_ok() || late_off {
            resume
        } else {
            State::Failed
        };
        result
    }
    /// `dc_commit_state_no_check` for a context with no stream (a CRTC
    /// turned off, `amdgpu_dm_commit_zero_streams` before a reset):
    /// `prepare_bandwidth` then `optimize_bandwidth`, each a
    /// `dcn3_update_clocks` with `display_count` 0. The zero-stream context
    /// is a copy of the old one and DML computes nothing for it, so its
    /// clocks are the running context's; the only message is the
    /// `safe_to_lower` pass's NumOfDisplays(0) ("pplib is notified if
    /// disp_num changed"). Nothing runs before the first modeset.
    async fn display_off(&mut self) -> Result<(), Error> {
        match self.state {
            State::Dormant | State::Ready => return Ok(()),
            State::Configured => {}
            State::InFlight | State::Failed => return Err(Error::Busy),
        }
        let (clocks, _) = self.requested.ok_or(Error::Invalid)?;
        self.update_clocks(clocks, 0, false).await?;
        self.update_clocks(clocks, 0, true).await
    }
    /// Grant or withdraw memory DPM, then re-apply the running context's
    /// clocks: granting releases UCLK to its `dramclk` the way an update
    /// gaining p-state support does after it latched (`safe_to_lower`; the
    /// programmed p-state watermarks already allow the switch), withdrawing
    /// pins it before anything else changes. Returns the UCLK floor in MHz.
    async fn memory_dpm(&mut self, granted: bool) -> Result<u32, Error> {
        if self.state != State::Configured {
            return Err(Error::Busy);
        }
        let (clocks, displays) = self.requested.ok_or(Error::Invalid)?;
        self.memory_dpm = granted;
        self.update_clocks(clocks, displays, granted).await?;
        self.uclk_floor_mhz()
    }
    async fn prepare(
        &mut self,
        plan: Plan,
        clocks: DcClocks,
        dentist: &mut impl Dentist,
    ) -> Result<(), Error> {
        self.prepare_displays(plan, clocks, dentist, 1).await
    }
    async fn prepare_displays(
        &mut self,
        plan: Plan,
        clocks: DcClocks,
        dentist: &mut impl Dentist,
        displays: u8,
    ) -> Result<(), Error> {
        if !matches!(self.state, State::Ready | State::Configured) {
            return Err(Error::Busy);
        }
        // DCN30 has at most six streams. Count streams, not ODM slices or PHYs.
        if !(1..=6).contains(&displays) {
            return Err(Error::Invalid);
        }
        let levels = self.levels.ok_or(Error::Invalid)?;
        // Revalidate public frequency fields, provenance and both divider ids.
        if levels.plan(plan.display_khz, plan.pixel_khz)? != plan {
            return Err(Error::Invalid);
        }
        self.access(|io| io.idle())??;
        self.state = State::InFlight;
        let result = async {
            // dcn3_update_clocks with every OTG idle: prepare_bandwidth's
            // pass raises, optimize_bandwidth's lowers; nothing fetches in
            // between. Only display-owned floors: DCN30 admission uses
            // DCFCLK as its fabric clock, and Linux sets no SOC/FCLK floor
            // nor sends the unused DF C-state message.
            self.update_dc(clocks, displays, false).await?;
            self.update_dc(clocks, displays, true).await?;
            self.floor(Clock::Pixel, plan.pixel_khz).await?;
            self.floor(Clock::Display, plan.display_khz).await?;
            // Check again after firmware waits, and before touching DENTIST.
            self.access(|io| io.idle())??;
            dentist.program(plan.display_did, plan.pixel_did).await?;
            Ok(())
        }
        .await;
        self.state = if result.is_ok() {
            State::Configured
        } else {
            State::Failed
        };
        if result.is_ok() {
            self.applied = Some(plan);
        }
        result
    }
}

/// Exclusive DAL mailbox owner. Retains incomplete operations after future
/// cancellation. A late zero-stream reply is drained on the next
/// command. Failed clock changes and cancellation require a GPU restart.
#[derive(Debug)]
pub struct ClockManager {
    engine: Engine<Mmio>,
    dccg: Dccg,
}
impl ClockManager {
    /// # Safety
    /// Caller exclusively owns this Navi22 GPU, its DAL mailbox, DCCG and
    /// reset controls, with permanent mappings and matching PCI authority.
    /// The SMU passed to `start` must own this same physical GPU, with its board
    /// power policy running. No other owner may enable a stream concurrently.
    pub unsafe fn new(gpu: &AmdGpu, authority: Cap<BusDeviceCap, Write>) -> Result<Self, Error> {
        let profile = Profile::resolve(gpu)?;
        if !profile.is_dcn30() {
            return Err(Error::Unsupported);
        }
        let asic = crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did)
            .ok_or(Error::Unsupported)?;
        let mp1 = crate::amdgpu_psp_ring::bank(
            gpu,
            crate::amdgpu_discovery::HW_ID_MP1,
            &[asic.psp_version],
            0,
            RESPONSE,
        )
        .map_err(|_| Error::Unsupported)?;
        if gpu.regs.len < u64::from(PLL + 1) * 4 {
            return Err(Error::Invalid);
        }
        // linux-lit: 0x260c=mmDP5_DP_VID_STREAM_CNTL
        let dcn = profile.bank(gpu, 2, 0x260c)?;
        // SAFETY: DCCG is retained here; no second divider owner is exposed.
        let dccg = unsafe { Dccg::new(gpu, authority)? };
        Ok(Self {
            engine: Engine {
                io: Mmio {
                    regs: crate::amdgpu_reg_window::Window::new(gpu.regs),
                    mp1,
                    dcn,
                    pipes: profile.pipes(),
                },
                authority,
                state: State::Dormant,
                levels: None,
                applied: None,
                phy_floor_mhz: 0,
                clks: DcClocks {
                    p_state_change_support: true,
                    ..DcClocks::default()
                },
                prev_p_state: true,
                requested: None,
                late_display_off: false,
                memory_dpm: false,
            },
            dccg,
        })
    }
    pub fn state(&self) -> State {
        self.engine.state
    }
    pub fn levels(&self) -> Option<Levels> {
        self.engine.levels
    }
    pub fn applied(&self) -> Option<Plan> {
        self.engine.applied
    }
    pub async fn start(
        &mut self,
        smu: &mut crate::amdgpu_smu_navi22::Smu,
    ) -> Result<Levels, Error> {
        // SAFETY: start_with checks every OTG and stream before polling it;
        // exclusive GPU ownership prevents new users.
        self.start_with(unsafe { display_power(smu) }).await
    }
    /// [`ClockManager::start`] with the SMU display-power step supplied by the
    /// caller (the retained SMU owner, or a model of it).
    pub async fn start_with(
        &mut self,
        power: impl Future<Output = Result<(), Error>>,
    ) -> Result<Levels, Error> {
        self.engine.start(power).await
    }
    /// Configure a single-display mode with all six OTGs and DIG streams idle:
    /// the context's DC clocks, then the DENTIST `plan`. The SMU display/memory
    /// DPM policy must have been enabled by the retained Navi22 SMU owner.
    /// Floors remain pinned on failure; no rollback guesses.
    pub async fn prepare(&mut self, plan: Plan, clocks: DcClocks) -> Result<(), Error> {
        self.engine.prepare(plan, clocks, &mut self.dccg).await?;
        self.dccg.set_reference_dppclk(plan.pixel_khz);
        Ok(())
    }
    /// Joint modeset: report the admitted streams rather than one display.
    pub(crate) async fn prepare_displays(
        &mut self,
        plan: Plan,
        clocks: DcClocks,
        displays: u8,
    ) -> Result<(), Error> {
        self.engine
            .prepare_displays(plan, clocks, &mut self.dccg, displays)
            .await?;
        self.dccg.set_reference_dppclk(plan.pixel_khz);
        Ok(())
    }
    /// `dcn3_update_clocks` for an update of the running `displays`-stream
    /// context: `prepare_bandwidth` (`safe_to_lower` false) before it is
    /// programmed, `optimize_bandwidth` (true) once it latched. DISPCLK and
    /// DPPCLK are modeset-only here (the plane planner admits no update that
    /// needs more).
    pub(crate) async fn update_clocks(
        &mut self,
        clocks: DcClocks,
        displays: u8,
        safe_to_lower: bool,
    ) -> Result<(), Error> {
        self.engine
            .update_clocks(clocks, displays, safe_to_lower)
            .await
    }
    /// `dcn3_update_clocks` for the zero-stream context a full teardown
    /// leaves (see `Engine::display_off`): PMFW learns that no display is
    /// active. A no-op before the first modeset.
    pub(crate) async fn display_off(&mut self) -> Result<(), Error> {
        self.engine.display_off().await
    }
    /// `clk_mgr_base->clks`: what the owner last sent.
    pub fn dc_clocks(&self) -> DcClocks {
        self.engine.clks
    }
    /// `dcn30_notify_link_rate_change`: the PHYCLK hard minimum for a DP link
    /// at `khz` (link rate code x 27 MHz).
    pub async fn phy_floor(&mut self, khz: u32) -> Result<(), Error> {
        if self.engine.state != State::Configured {
            return Err(Error::Busy);
        }
        self.engine.runtime_floor(Clock::Phy, khz).await
    }
    /// `dcn30_notify_link_rate_change` for a link verified before any mode
    /// is configured (detection's destructive link verification): the
    /// PHYCLK hard minimum once the owner started.
    pub async fn link_rate_floor(&mut self, khz: u32) -> Result<(), Error> {
        if !matches!(self.engine.state, State::Ready | State::Configured) {
            return Err(Error::Busy);
        }
        self.engine.runtime_floor(Clock::Phy, khz).await
    }
    pub fn pipe_clock(&mut self, pipe: u8, khz: u32) -> Result<(), Error> {
        if self.engine.state != State::Configured {
            return Err(Error::Busy);
        }
        self.dccg.update_dpp_dto(pipe, khz)
    }
}
/// Opt-in power saving (amdgpu_navi22_power_policy): the memory DPM grant.
/// With it, `dcn3_update_clocks` sets the UCLK hard minimum to DML's
/// `dramclk` while the context supports p-state switching and to the top
/// level while it does not; without it UCLK stays at the top level. DC sets
/// no FCLK hard minimum, so neither does this.
impl ClockManager {
    /// Grant or withdraw memory DPM on the configured context, re-applying
    /// its clocks; the UCLK hard minimum now in force, MHz.
    pub async fn memory_dpm(&mut self, granted: bool) -> Result<u32, Error> {
        self.engine.memory_dpm(granted).await
    }
    /// Carry a grant made on an earlier owner into this one before its
    /// first modeset (a relit or re-planned display).
    pub(crate) fn grant_memory_dpm(&mut self, granted: bool) {
        self.engine.memory_dpm = granted;
    }
    pub fn memory_dpm_granted(&self) -> bool {
        self.engine.memory_dpm
    }
}
/// `dcn3_notify_wm_ranges`' three DAL messages, and nothing else.
impl crate::amdgpu_dcn30_watermarks::DalMailbox for ClockManager {
    async fn dal(&mut self, message: u32, argument: u32) -> Result<u32, Error> {
        use crate::amdgpu_dcn30_watermarks as wm;
        if !matches!(
            message,
            wm::SET_DAL_DRAM_ADDR_HIGH | wm::SET_DAL_DRAM_ADDR_LOW | wm::TRANSFER_TABLE_DRAM2SMU
        ) {
            return Err(Error::Invalid);
        }
        if !matches!(self.engine.state, State::Ready | State::Configured) {
            return Err(Error::Busy);
        }
        self.engine.runtime_command(message, argument).await
    }
}
/// `dcn3_enable_pme_wa`: wake the Azalia from D3 before its endpoint is
/// touched. Linux ignores the result (`dcn30_smu_send_msg_with_param`'s
/// response is not checked there); so does this.
impl crate::amdgpu_dcn30_audio::AzaliaWake for ClockManager {
    async fn wake_azalia(&mut self) {
        let _ = self.engine.runtime_command(BACO_AUDIO_D3_PME, 0).await;
    }
}

/// `smu_v11_0` display power through the retained SMU owner, with its errors
/// in this module's terms.
///
/// # Safety
/// As `Smu::enable_display_power`: poll it only as the future handed to
/// [`ClockManager::start_with`], which checks every OTG and stream idle first.
pub(crate) async unsafe fn display_power(
    smu: &mut crate::amdgpu_smu_navi22::Smu,
) -> Result<(), Error> {
    // SAFETY: forwarded contract.
    unsafe { smu.enable_display_power().await }.map_err(|error| match error {
        crate::amdgpu_smu_navi22::Error::Revoked => Error::Revoked,
        crate::amdgpu_smu_navi22::Error::Busy => Error::Busy,
        crate::amdgpu_smu_navi22::Error::Timeout => Error::Timeout,
        crate::amdgpu_smu_navi22::Error::DeviceGone => Error::DeviceGone,
        crate::amdgpu_smu_navi22::Error::Rejected(status) => Error::Rejected(status),
        _ => Error::Unsupported,
    })
}
#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dcn30_clk_tests.rs"]
mod tests;
