// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Renoir-family DCN2.1 clock and fixed-DET adapters.
//!
//! Sources: Linux `rn_clk_mgr{,_vbios_smu}.c`, `smu12_driver_if.h`,
//! `dcn20_fpu.c::dcn21_update_bw_bounding_box` and `dcn21_hubbub.c`.
//! DCN2.1 has no configurable return buffer. Its DPM clock table is exported
//! through PPSMU, not the display mailbox. Capture that table before the
//! telemetry owner starts, using its retained DMA buffer, so DriverDramAddr
//! has only one owner. Display-clock requests use the independent VBIOSSMC
//! mailbox and bounded, yielding waits.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_dcn_clk::{Clocks, Consumers, Error, Levels},
    amdgpu_dcn_hubbub::{Mode, Plan, Watermarks},
    amdgpu_dcn_profile::Profile,
    amdgpu_smu::{send_msg, PpsmcMsg, SmuError, SmuMmio, SmuVersion},
    amdgpu_smu_apu_telemetry::MetricsBuffer,
    amdgpu_vram::Pool,
};
use core::sync::atomic::{fence, Ordering};
use narf_bus::BusDeviceCap;
use narf_capabilities::{Cap, CapError, CapOp, Write};

const TABLE_BYTES: usize = 328;
const DISPLAY_MSG: u64 = 0x283;
const DISPLAY_ARG: u64 = 0x293;
const DISPLAY_RESPONSE: u64 = 0x29b;
const DET_KBYTES: u32 = 164;
static LEVELS: narf_lib::sync::SharedRegistryLock<Option<Levels>> =
    narf_lib::sync::SharedRegistryLock::new(None);

fn smu_error(error: SmuError) -> Error {
    match error {
        SmuError::HandshakeTimeout | SmuError::ResponseTimeout => Error::Timeout,
        SmuError::Rejected(code) => Error::Rejected(code),
        SmuError::NoMp1Base => Error::Unsupported,
    }
}
fn clock_valid(mhz: u32) -> bool {
    (1..=10_000).contains(&mhz)
}
fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
/// `DpmClocks_t`: six arrays of {Freq, Vol}, followed by enabled counts.
/// Frequencies are MHz, voltages are millivolts with two fractional bits.
fn decode_levels(bytes: &[u8]) -> Result<Levels, Error> {
    if bytes.len() < TABLE_BYTES {
        return Err(Error::Invalid);
    }
    let counts = &bytes[320..326];
    if counts[0] == 0
        || counts[0] > 8
        || counts[1] == 0
        || counts[1] > 8
        || counts[2] == 0
        || counts[2] > 4
        || counts[3] != counts[2]
    {
        return Err(Error::Invalid);
    }
    let mut levels = Levels::default();
    // Linux chooses DISP/DPP ceilings from the closest lower DCFCLK in the
    // DCN2.1 SoC bounding box. Its DCFCLK comparison casts each bounding-box
    // value to integer MHz first. Fractional DISP/DPP ceilings round down to
    // fit the generic Levels ABI without overstating available clocks.
    let ceilings = [
        (400, 600, 400),
        (464, 654, 626),
        (514, 757, 685),
        (576, 847, 757),
        (626, 900, 847),
        (685, 1028, 960),
        (757, 1107, 1028),
        (847, 1395, 1285),
    ];
    for i in 0..usize::from(counts[2]) {
        let fclk = word(bytes, 128 + i * 8);
        let voltage = word(bytes, 132 + i * 8);
        let memclk = word(bytes, 160 + i * 8);
        if !clock_valid(fclk) || !clock_valid(memclk) || voltage == 0 {
            return Err(Error::Invalid);
        }
        let matching = |base: usize, count: u8| {
            (0..usize::from(count))
                .find_map(|j| {
                    let freq = word(bytes, base + j * 8);
                    (word(bytes, base + j * 8 + 4) == voltage && clock_valid(freq)).then_some(freq)
                })
                .ok_or(Error::Invalid)
        };
        let dcfclk = matching(0, counts[0])?;
        let socclk = matching(64, counts[1])?;
        let (_, dispclk, dppclk) = ceilings
            .iter()
            .rev()
            .find(|row| row.0 <= dcfclk)
            .ok_or(Error::Unsupported)?;
        levels.dcfclk[i] = dcfclk;
        levels.socclk[i] = socclk;
        levels.dispclk[i] = *dispclk;
        levels.dppclk[i] = *dppclk;
        levels.fclk[i] = fclk;
        levels.memclk[i] = memclk;
    }
    levels.dcfclk_levels = counts[2];
    levels.socclk_levels = counts[2];
    levels.display_levels = counts[2];
    levels.df_pstates = counts[2];
    Ok(levels)
}
/// Run once while the caller exclusively owns PPSMU, before starting the
/// telemetry monitor. `buffer` must remain reserved for firmware's lifetime;
/// this function does not allocate, replace, or release its transfer address.
pub(crate) fn capture_levels(
    mmio: &mut impl SmuMmio,
    mp1_base: u32,
    buffer: &mut impl MetricsBuffer,
) -> Result<(), Error> {
    if buffer.len() < TABLE_BYTES || buffer.dma_addr() & 0xfff != 0 {
        return Err(Error::Invalid);
    }
    *LEVELS.lock() = None;
    buffer.as_mut_slice()[..TABLE_BYTES].fill(0);
    fence(Ordering::Release);
    for (message, arg) in [
        (
            PpsmcMsg::SetDriverDramAddrHigh,
            (buffer.dma_addr() >> 32) as u32,
        ),
        (PpsmcMsg::SetDriverDramAddrLow, buffer.dma_addr() as u32),
        (PpsmcMsg::TransferTableSmu2Dram, 4),
    ] {
        send_msg(mmio, mp1_base, SmuVersion::V12, message, arg).map_err(smu_error)?;
    }
    buffer.sync_after_transfer();
    fence(Ordering::Acquire);
    *LEVELS.lock() = Some(decode_levels(buffer.as_slice())?);
    Ok(())
}

struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}
#[derive(Debug)]
struct Bank {
    regs: crate::amdgpu_reg_window::Window,
    base: u64,
    authority: Cap<BusDeviceCap, Write>,
}
impl Bank {
    fn read(&self, reg: u64) -> Result<u32, Error> {
        let value = self
            .authority
            .invoke(Op(|| {
                // SAFETY: constructors bound the selected bank and retain its mapping.
                unsafe { self.regs.read32(self.base + reg * 4) }
            }))
            .map_err(|_| Error::Revoked)?;
        if value == u32::MAX {
            Err(Error::DeviceGone)
        } else {
            Ok(value)
        }
    }
    fn write(&self, reg: u64, value: u32) -> Result<(), Error> {
        self.authority
            .invoke(Op(|| {
                // SAFETY: exclusive hardware ownership and constructor bounds.
                unsafe { self.regs.write32(self.base + reg * 4, value) }
            }))
            .map_err(|_| Error::Revoked)
    }
    fn update(&self, reg: u64, mask: u32, value: u32) -> Result<(), Error> {
        let old = self.read(reg)?;
        self.write(reg, (old & !mask) | (value & mask))
    }
}
/// The DCN2.1 display mailbox. No PPSMU transfers occur after capture.
#[derive(Debug)]
pub(crate) struct ClockManager {
    bank: Bank,
    levels: Option<Levels>,
    clocks: Clocks,
}
impl ClockManager {
    /// # Safety
    /// Caller owns C2PMSG67/83/91 exclusively and retains the PCI mapping.
    pub(crate) unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        _pool: &Pool,
    ) -> Result<Self, Error> {
        if Profile::resolve(gpu)? != Profile::Dcn21 {
            return Err(Error::Unsupported);
        }
        let base = crate::amdgpu_psp_ring::bank(
            gpu,
            crate::amdgpu_discovery::HW_ID_MP1,
            &[(12, 0, 0), (12, 0, 1)],
            0,
            DISPLAY_RESPONSE as u32,
        )
        .map_err(|_| Error::Unsupported)?;
        Ok(Self {
            bank: Bank {
                regs: crate::amdgpu_reg_window::Window::new(gpu.regs),
                base,
                authority,
            },
            levels: None,
            clocks: Clocks::default(),
        })
    }
    async fn response(&self) -> Result<u32, Error> {
        let deadline = narf_time::Deadline::after_ms(2000);
        loop {
            let response = self.bank.read(DISPLAY_RESPONSE)?;
            if response != 0 {
                return Ok(response);
            }
            if deadline.expired() {
                return Err(Error::Timeout);
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
        }
    }
    async fn send(&self, message: u32, argument: u32) -> Result<u32, Error> {
        self.response().await?;
        self.bank.write(DISPLAY_RESPONSE, 0)?;
        self.bank.write(DISPLAY_ARG, argument)?;
        fence(Ordering::Release);
        self.bank.write(DISPLAY_MSG, message)?;
        let response = self.response().await?;
        if response != 1 {
            return Err(Error::Rejected(response));
        }
        self.bank.read(DISPLAY_ARG)
    }
    pub(crate) async fn start(&mut self) -> Result<Levels, Error> {
        self.send(1, 0).await?;
        let version = self.send(2, 0).await?;
        // rn_vbios_smu_set_hard_min_dcfclk is unavailable before 55.12.0.
        if version < 0x37_0c_00 {
            return Err(Error::Unsupported);
        }
        let levels = (*LEVELS.lock()).ok_or(Error::Unsupported)?;
        self.levels = Some(levels);
        Ok(levels)
    }
    pub(crate) fn levels(&self) -> Option<Levels> {
        self.levels
    }
    pub(crate) fn dprefclk_khz(&self) -> u32 {
        600_000
    }
    pub(crate) fn set_pstate_support(&mut self, _supported: bool) {}
    pub(crate) async fn enter_mission_mode(&mut self) -> Result<(), Error> {
        self.send(0x0c, 1).await.map(|_| ())
    }
    async fn frequency(&self, message: u32, requested: u32) -> Result<u32, Error> {
        let requested_mhz = requested.div_ceil(1000);
        let mhz = self.send(message, requested_mhz).await?;
        if !clock_valid(mhz) || mhz < requested_mhz {
            return Err(Error::Invalid);
        }
        Ok(mhz * 1000)
    }
    pub(crate) async fn update(
        &mut self,
        mut requested: Clocks,
        safe_to_lower: bool,
        consumers: &mut impl Consumers,
    ) -> Result<Clocks, Error> {
        let levels = self.levels.ok_or(Error::Busy)?;
        if requested.dtbclk_enabled
            || requested.dispclk_khz == 0
            || requested.dppclk_khz == 0
            || requested.dispclk_khz > levels.max_dispclk_khz()
            || requested.dppclk_khz > levels.max_dppclk_khz()
            || requested.dcfclk_khz > levels.max_dcfclk_khz()
            || requested.deep_sleep_dcfclk_khz > requested.dcfclk_khz
        {
            return Err(Error::Invalid);
        }
        requested.dispclk_khz = requested.dispclk_khz.max(100_000);
        requested.dppclk_khz = requested.dppclk_khz.max(100_000);
        self.enter_mission_mode().await?;
        let should = |new: u32, old: u32| new > old || (safe_to_lower && new != old);
        if should(requested.dcfclk_khz, self.clocks.dcfclk_khz) {
            self.clocks.dcfclk_khz = self.frequency(8, requested.dcfclk_khz).await?;
        }
        if should(
            requested.deep_sleep_dcfclk_khz,
            self.clocks.deep_sleep_dcfclk_khz,
        ) {
            self.clocks.deep_sleep_dcfclk_khz =
                self.frequency(9, requested.deep_sleep_dcfclk_khz).await?;
        }
        let disp = should(requested.dispclk_khz, self.clocks.dispclk_khz);
        let dpp = should(requested.dppclk_khz, self.clocks.dppclk_khz);
        if disp {
            self.clocks.dispclk_khz = self.frequency(4, requested.dispclk_khz).await?;
        }
        if dpp && requested.dppclk_khz < self.clocks.dppclk_khz {
            consumers.dpp_dto(requested.dppclk_khz)?;
        }
        if disp || dpp {
            let target = if dpp {
                requested.dppclk_khz
            } else {
                self.clocks.dppclk_khz
            };
            self.clocks.dppclk_khz = self.frequency(7, target).await?;
        }
        consumers.dpp_dto(self.clocks.dppclk_khz)?;
        // Renoir uses DMCU's PSR wait-loop, not DMCUB's DCN3 clock message.
        // This HDMI path has no PSR; there is no firmware notification here.
        Ok(self.clocks)
    }
}

/// Fixed 164 KiB DET per pipe and generation-correct arbiter addresses.
#[derive(Debug)]
pub(crate) struct Hubbub(Bank);
impl Hubbub {
    /// # Safety
    /// Caller owns the global arbiter and retains the PCI mapping.
    pub(crate) unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
    ) -> Result<Self, Error> {
        let profile = Profile::resolve(gpu)?;
        if profile != Profile::Dcn21 {
            return Err(Error::Unsupported);
        }
        let base = profile.bank(gpu, 2, 0x1cc1)?;
        Ok(Self(Bank {
            regs: crate::amdgpu_reg_window::Window::new(gpu.regs),
            base,
            authority,
        }))
    }
    pub(crate) fn others_live(&mut self, pipe: u8) -> Result<bool, Error> {
        if pipe >= 4 {
            return Err(Error::Invalid);
        }
        for other in 0..4 {
            if other != pipe && self.0.read(0x1b41 + u64::from(other) * 0x80)? & 1 != 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(crate) fn plan(
        &mut self,
        pipe: u8,
        width: u32,
        pixel_khz: u32,
        max_dispclk_khz: u32,
    ) -> Result<Plan, Error> {
        if pipe >= 4 || width == 0 || pixel_khz == 0 || max_dispclk_khz == 0 {
            return Err(Error::Invalid);
        }
        // Until multi-plane DCN21 validation exists the model cannot account
        // for bandwidth already consumed by firmware's other scanouts.
        if self.others_live(pipe)? {
            return Err(Error::Busy);
        }
        Ok(Plan {
            det_kbytes: DET_KBYTES,
            compbuf_kbytes: 0,
            prepare_compbuf_kbytes: 0,
            unbounded: false,
        })
    }
    pub(crate) fn program_det_size(&mut self, pipe: u8, kbytes: u32) -> Result<(), Error> {
        if pipe < 4 && (kbytes == 0 || kbytes == DET_KBYTES) {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
    pub(crate) async fn wait_for_det_apply(&mut self, pipe: u8) -> Result<(), Error> {
        if pipe < 4 {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
    pub(crate) async fn program_compbuf_size(
        &mut self,
        kbytes: u32,
        _safe_to_increase: bool,
    ) -> Result<(), Error> {
        if kbytes == 0 {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
    pub(crate) fn program_watermarks(
        &mut self,
        wm: &Watermarks,
        refclk_mhz: u32,
        mode: Mode,
    ) -> Result<(), Error> {
        if refclk_mhz == 0
            || refclk_mhz > 1000
            || wm.frac_urg_bw_nom > 0x3ff
            || wm.frac_urg_bw_flip > 0x3ff
        {
            return Err(Error::Invalid);
        }
        let mut fields = [(0u64, 0u32, 0u32); 5];
        for (slot, (reg, ns, mask)) in fields.iter_mut().zip([
            (0x509, wm.urgent_ns, 0x3fff),
            (0x50a, wm.urgent_latency_ns, 0x3fff),
            (0x50b, wm.sr_enter_plus_exit_ns, 0xffff),
            (0x50c, wm.sr_exit_ns, 0xffff),
            (0x50d, wm.pstate_change_ns, 0xffff),
        ]) {
            let cycles = (u64::from(ns) * u64::from(refclk_mhz)).div_ceil(1000);
            if cycles > u64::from(mask) {
                return Err(Error::Invalid);
            }
            let value = cycles as u32;
            // DCN21 duplicates each pixel watermark into the VM-row field;
            // REFCYC_PER_TRIP is the lone low-half-only register.
            *slot = if reg == 0x50a {
                (reg, value, mask)
            } else {
                (reg, value | value << 16, mask | mask << 16)
            };
        }
        for set in 0..4 {
            for (reg, value, mask) in fields
                .into_iter()
                .map(|(reg, value, mask)| (reg + set * 5, value, mask))
                .chain([
                    (0x53f + set * 2, wm.frac_urg_bw_nom, 0x3ff),
                    (0x540 + set * 2, wm.frac_urg_bw_flip, 0x3ff),
                ])
            {
                let value = match mode {
                    Mode::Exact => value,
                    Mode::Raise => {
                        let old = self.0.read(reg)? & mask;
                        (value & 0xffff).max(old & 0xffff) | (value >> 16).max(old >> 16) << 16
                    }
                };
                self.0.update(reg, mask, value)?;
            }
        }
        // hubbub21_program_watermarks: disable request throttling until the
        // hardware's requested maximum outstanding budget and QoS threshold.
        self.0.write(0x506, refclk_mhz * 60)?;
        self.0
            .update(0x505, 0xff9f_f000, (0x1ff << 12) | (0xa << 23))?;
        self.0.update(0x547, 0xf000_0000, 0xf000_0000)?;
        if mode == Mode::Exact {
            self.0.update(0x508, 3, 0)?;
        }
        Ok(())
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::vec;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn dpm_fixture() -> [u8; TABLE_BYTES] {
        let mut bytes = [0; TABLE_BYTES];
        bytes[320..324].copy_from_slice(&[2, 2, 2, 2]);
        for (offset, freq, voltage) in [
            (0, 400u32, 3000u32),
            (8, 847, 4000),
            (64, 400, 3000),
            (72, 953, 4000),
            (128, 1600, 4000),
            (136, 400, 3000),
            (160, 1600, 4000),
            (168, 800, 3000),
        ] {
            bytes[offset..offset + 4].copy_from_slice(&freq.to_le_bytes());
            bytes[offset + 4..offset + 8].copy_from_slice(&voltage.to_le_bytes());
        }
        bytes
    }
    fn dcn21_dpm_voltage_matching_and_fractional_ceiling() -> TestResult {
        let mut bytes = dpm_fixture();
        let levels = match decode_levels(&bytes) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("valid SMU12 table rejected"),
        };
        if levels.dcfclk[..2] != [847, 400]
            || levels.socclk[..2] != [953, 400]
            || levels.max_dispclk_khz() != 1_395_000
            || levels.max_dppclk_khz() != 1_285_000
            || levels.max_dram_speed_mts() != 3200
        {
            return TestResult::Fail("DPM voltage matching/integer-MHz bounding-box comparison");
        }
        bytes[8..12].copy_from_slice(&846u32.to_le_bytes());
        if decode_levels(&bytes).unwrap().max_dispclk_khz() != 1_107_000 {
            return TestResult::Fail("DCN21 ceiling did not round fractional DISPCLK down");
        }
        bytes[132..136].copy_from_slice(&3999u32.to_le_bytes());
        if decode_levels(&bytes).is_ok() || decode_levels(&bytes[..327]).is_ok() {
            return TestResult::Fail("unknown voltage or short table admitted");
        }
        let mut bytes = dpm_fixture();
        bytes[323] = 1;
        if decode_levels(&bytes).is_ok() {
            return TestResult::Fail("unpaired fabric/memory levels admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/dcn21-hdmi",
        dcn21_dpm_voltage_matching_and_fractional_ceiling
    );

    fn dcn21_fixed_det_and_watermark_banks() -> TestResult {
        // An owned RAM register map exercises real address/field programming.
        let mut words = vec![0u32; 0x2000];
        let bank = Bank {
            regs: crate::amdgpu_reg_window::Window::new(narf_bus::MmioRegion {
                phys: narf_memory::PhysAddr::new(0),
                virt: words.as_mut_ptr() as u64,
                len: (words.len() * 4) as u64,
                kind: narf_bus::BarKind::Mmio32 {
                    prefetchable: false,
                },
            }),
            base: 0,
            authority: Cap::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)"),
        };
        let mut hub = Hubbub(bank);
        let plan = match hub.plan(0, 1920, 148_500, 600_000) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("idle fixed DET plan"),
        };
        if plan.det_kbytes != 164 || plan.compbuf_kbytes != 0 || plan.unbounded {
            return TestResult::Fail("DCN21 fabricated configurable return buffer");
        }
        words[0x1bc1] = 1;
        if hub.plan(0, 1920, 148_500, 600_000) != Err(Error::Busy) {
            return TestResult::Fail("unmodelled firmware scanout bandwidth admitted");
        }
        words[0x1bc1] = 0;
        words[0x509] = 900; // only pixel half exceeds new value
        words[0x50b] = 2000 << 16; // only VM half exceeds new value
        words[0x4ba] = 0xa5a5; // nonexistent DCN31 COMPBUF untouched
        let wm = Watermarks {
            urgent_ns: 4001,
            urgent_latency_ns: 4000,
            sr_enter_plus_exit_ns: 17_000,
            sr_exit_ns: 13_900,
            pstate_change_ns: 28_000,
            frac_urg_bw_nom: 500,
            ..Watermarks::default()
        };
        if hub.program_watermarks(&wm, 48, Mode::Raise).is_err() {
            return TestResult::Fail("DCN21 watermarks rejected");
        }
        if words[0x509] != 900 | (193 << 16)
            || words[0x50b] != 816 | (2000 << 16)
            || words[0x50e] != 193 | (193 << 16)
            || words[0x53f] != 500
            || words[0x545] != 500
            || words[0x506] != 2880
            || words[0x4ba] != 0xa5a5
        {
            return TestResult::Fail("DCN21 watermark bank/rounding/monotonicity");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/dcn21-hdmi",
        dcn21_fixed_det_and_watermark_banks
    );
}

#[cfg(feature = "kernel-test")]
mod mailbox_bank_tests {
    use crate::amdgpu::{self, AMD_VENDOR};
    use crate::amdgpu_discovery as d;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn dcn21_ppsmu_uses_segment_zero_on_renoir_and_cezanne() -> TestResult {
        for (device, revision) in [(amdgpu::RENOIR, 0), (amdgpu::CEZANNE, 1)] {
            let mut gpu = crate::amdgpu_navi22_boot::tests::gpu();
            gpu.chip = amdgpu::__test_chip_info_for_pci_id(AMD_VENDOR, device).unwrap();
            let mut ip = gpu.ip_blocks[0];
            ip.hw_id = d::HW_ID_MP1;
            ip.instance = 0;
            ip.major = 12;
            ip.minor = 0;
            ip.revision = revision;
            ip.base_addrs[0] = 0x16000;
            ip.base_addrs[1] = 0x17000;
            ip.num_bases = 2;
            gpu.ip_blocks.clear();
            gpu.ip_blocks.push(ip);
            if gpu.mp1_mailbox_base() != Some(0x16000) {
                return TestResult::Fail("SMU12 PPSMU addressed wrong discovery segment");
            }
            gpu.ip_blocks[0].num_bases = 1;
            if gpu.mp1_mailbox_base() != Some(0x16000) {
                return TestResult::Fail("SMU12 incorrectly requires segment1");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/dcn21-hdmi",
        dcn21_ppsmu_uses_segment_zero_on_renoir_and_cezanne
    );
}
