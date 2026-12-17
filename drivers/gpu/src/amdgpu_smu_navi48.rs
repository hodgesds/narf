// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Navi48 SMU14 cold boot: version handshake, firmware-owned board table and
//! bounded GFX DPM/protection policy. Linux smu_v14_0{,_2_ppt}.c,
//! smu14_driver_if_v14_0.h and smu_v14_0_2_pptable.h define this wire format.
use crate::amdgpu_dpm_level::ForcedLevel;
pub use crate::amdgpu_smu_navi48_telemetry::{Limits, Metrics};
use crate::{
    amdgpu::AmdGpu,
    amdgpu_discovery as ip,
    amdgpu_smu_navi48_telemetry::{METRICS_BYTES, METRICS_TABLE},
    amdgpu_vram::{Pool, Reservation},
};
use alloc::vec::Vec;
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};
use narf_lib::mutex::{Mutex, MutexGuard};
pub use profile::{ActivityCoefficients, CustomCoefficients, PowerProfile, ProfileCoefficients};

const MESSAGE: u32 = 0x82;
const ARGUMENT: u32 = 0x92;
const RESPONSE: u32 = 0x9a;
pub const DRIVER_INTERFACE: u32 = 0x2e;
const TRANSFER_BYTES: usize = 0x4000;
/// `smu_cmn_get_metrics_table`: a metrics transfer is reused until it is more
/// than this old (`time_after(jiffies, metrics_time + msecs_to_jiffies(1))`).
const METRICS_CACHE_NS: u64 = 1_000_000;
const COMBO_BYTES: usize = 5812;
const DRIVER_BYTES: usize = 1344;
const POWER_BYTES: usize = 4468;
/// `SkuTable.DriverReportedClocks.GameClockAc` in the combo table
/// (`DriverReportedClocks_t` is the 28 bytes before MsgLimits at 3976).
const GAME_CLOCK_AC: usize = 3950;
const REQUIRED: u64 = (1 << 1) | (1 << 23) | (1 << 28) | (1 << 36);
const DISPLAY: u64 = (1 << 3) | (1 << 4) | (1 << 5) | (1 << 7);
// smu_v14_0_2_init_allowed_features allows every feature at SMU hw_init
// (smu_feature_list_set_all) and EnableAllSmuFeatures starts whatever the
// board's FeaturesToRun selects: GFX/memory/fabric/link DPM, every deep
// sleep, GFX_ULV, GFXOFF, memory-voltage scaling, DF C-states, PMFW's own
// idle states and all protections, before any display or engine owner
// exists. The driver cooperation some of them need is PCIe link levels
// (`update_pcie_parameters`, before EnableAll), the GFXOFF request count
// (`gfxoff`), the workload's deep-sleep walk (`profile`) and DF C-states
// disallowed before a reset or suspend (`set_df_cstate`). Only MM_DPM and
// DS_VCN wait for the retained media owner's proved DPG transition.
const MEDIA: u64 = crate::amdgpu_navi48_media_power::FEATURES;
// Autonomous protection PMFW must keep running once boot enabled it:
// THROTTLERS (PPT/TDC/thermal), GTHR, ACDC, VR0HOT, FW_CTF, FAN_CONTROL and
// FAN_ABNORMAL. Linux never disables these at runtime; neither does narf.
const PROTECTION: u64 =
    (1 << 23) | (1 << 25) | (1 << 26) | (1 << 27) | (1 << 28) | (1 << 29) | (1 << 57);
/// `PPCLK_GFXCLK` / `PPCLK_UCLK` — GPU shader / memory clock ids for
/// `GetDpmFreqByIndex`, shared with the platform `pp_dpm_*` readers.
pub(crate) const PPCLK_GFXCLK: u32 = 0;
/// `PPCLK_e`, smu14_driver_if_v14_0.h: the shared numbering (GFXCLK 0,
/// SOCCLK 1, UCLK 2, FCLK 3) — the same table `amdgpu_navi31_dpm` cites for
/// SMU13, and Navi48's own PPCLK_UCLK below.
const PPCLK_SOCCLK: u32 = 1;
pub(crate) const PPCLK_UCLK: u32 = 2;
const PPCLK_FCLK: u32 = 3; // linux: PPCLK_FCLK
const PPCLK_DCLK_0: u32 = 4; // linux: PPCLK_DCLK_0
const PPCLK_VCLK_0: u32 = 5; // linux: PPCLK_VCLK_0
const FEATURE_DPM_GFXCLK: u64 = 1 << 1; // linux: FEATURE_DPM_GFXCLK_BIT
const FEATURE_DPM_UCLK: u64 = 1 << 3;
const FEATURE_DPM_FCLK: u64 = 1 << 4; // linux: FEATURE_DPM_FCLK_BIT
/// smu14_driver_if_v14_0.h: `FEATURE_DPM_SOCCLK_BIT` 5.
const FEATURE_DPM_SOCCLK: u64 = 1 << 5;
/// `FEATURE_MM_DPM_BIT` 20: VCLK and DCLK DPM
/// (`smu_v14_0_2_feature_mask_map` maps both to it).
const FEATURE_MM_DPM: u64 = 1 << 20;
/// The clocks `smu_v14_0_set_performance_level`
/// (drivers/gpu/drm/amd/pm/swsmu/smu14/smu_v14_0.c:1183) moves, in its
/// order (GFXCLK, UCLK, SOCCLK, VCLK, DCLK, FCLK), each with the DPM
/// feature `smu_cmn_clk_dpm_is_enabled` checks for it. SMU 14.0.2 maps no
/// VCLK1/DCLK1 (`smu_v14_0_2_clk_map`), so its one VCN instance is the
/// whole per-instance walk.
const LEVEL_CLOCKS: [(u32, u64); 6] = [
    (PPCLK_GFXCLK, FEATURE_DPM_GFXCLK),
    (PPCLK_UCLK, FEATURE_DPM_UCLK),
    (PPCLK_SOCCLK, FEATURE_DPM_SOCCLK),
    (PPCLK_VCLK_0, FEATURE_MM_DPM),
    (PPCLK_DCLK_0, FEATURE_MM_DPM),
    (PPCLK_FCLK, FEATURE_DPM_FCLK),
];
const MSG_ENTER_BACO: u32 = 0x15;
const MSG_EXIT_BACO: u32 = 0x16;
const MSG_ARM_D3: u32 = 0x17;
/// smu_v14_0_2_ppsmc.h `PPSMC_MSG_SetExternalClientDfCstateAllow`.
const MSG_DF_CSTATE: u32 = 0x3b;
// smu14_driver_if_v14_0.h FEATURE_BACO_BIT.
const FEATURE_BACO: u64 = 1 << 19;
// offsetof(struct smu_14_0_2_powerplay_table, platform_caps) and
// SMU_14_0_2_PP_PLATFORM_CAP_BACO / _MACO (smu_v14_0_2_pptable.h).
const PLATFORM_CAPS: usize = 32;
const PLATFORM_CAP_BACO: u32 = 0x8;
const PLATFORM_CAP_MACO: u32 = 0x10;
/// amdgpu_smu.h `BACO_SUPPORT` / `MACO_SUPPORT`, as
/// `amdgpu_device_supports_baco` returns them.
pub const BACO_SUPPORT: u8 = 1;
pub const MACO_SUPPORT: u8 = 2;
/// amdgpu_smu.h `enum smu_baco_seq`, the EnterBaco / ArmD3 argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BacoSeq {
    Baco = 0,
    Msr = 1,
    Bamaco = 2,
    Ulps = 3,
}
/// `enum smu_baco_state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BacoState {
    Exit,
    Enter,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    Allocation,
    Revoked,
    Busy,
    DeviceGone,
    Timeout,
    Rejected(u32),
    InterfaceMismatch(u32),
    PowerPolicy(u32),
    Features(u64),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Prepared,
    Querying,
    Ready,
    ReadingBoard,
    BoardReady,
    UploadingBoard,
    BoardApplied,
    ConfiguringPower,
    PowerReady,
    EnablingDisplayPower,
    DisplayPowerReady,
    /// A runtime telemetry/DPM command is in flight; cancellation leaves it.
    Runtime,
    /// PMFW accepted EnterBaco or ArmD3(BACO/BAMACO): only the matching
    /// exit may follow.
    Baco,
    /// A BACO entry or exit message is in flight; cancellation leaves it.
    BacoTransition,
    /// BACO was exited: this owner retired; the next bring-up makes a new one.
    BacoExited,
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Versions {
    pub firmware: u32,
    pub interface: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerStatus {
    pub allowed: u64,
    pub enabled: u64,
    pub gfx_min_mhz: u16,
    pub gfx_max_mhz: u16,
    /// The UCLK DPM range, read once UCLK DPM runs (at cold boot when the
    /// board supports it); until then memory runs at its boot clock.
    pub uclk_mhz: Option<(u16, u16)>,
}
fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn board_features(b: &[u8]) -> Result<u64, Error> {
    // sizeof/offsetof checked against the Linux C headers, not Rust layout.
    // All offsets are absolute within the combo, including CustomSkuTable.
    if b.len() != COMBO_BYTES
        || u16_at(b, 0) as usize != COMBO_BYTES
        || b[2..4] != [23, 0]
        || b[5] > 2
        || b[DRIVER_BYTES] != 0
    {
        return Err(Error::Unsupported);
    }
    for (field, value) in [
        (6, 1344),
        (8, 4468),
        (10, 1372),
        (12, 3552),
        (14, 5284),
        (16, 528),
        (18, 4924),
        (20, 360),
    ] {
        if u16_at(b, field) != value {
            return Err(Error::Invalid);
        }
    }
    let features =
        u32_at(b, DRIVER_BYTES + 4) as u64 | ((u32_at(b, DRIVER_BYTES + 8) as u64) << 32);
    if features & REQUIRED != REQUIRED {
        return Err(Error::Features(features));
    }
    Ok(features)
}
trait Io {
    fn read(&mut self, reg: u32) -> u32;
    fn write(&mut self, reg: u32, value: u32);
    /// Read-driven register models can use a bounded number of cooperative
    /// polls instead of a wall-clock deadline. Real MMIO always uses time.
    #[cfg(feature = "kernel-test")]
    fn wait_poll_limit(&self) -> Option<u32> {
        None
    }
    fn check_policy(&mut self) -> Result<(), Error>;
    fn write_buffer(&mut self, offset: usize, bytes: &[u8]);
    fn read_buffer(&mut self, offset: usize, bytes: &mut [u8]);
    fn flush(&mut self) -> Result<(), Error>;
    /// Monotonic nanoseconds: the `jiffies` the metrics cache is aged by.
    fn now_ns(&self) -> u64;
}
struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}
#[derive(Debug)]
struct Mmio {
    regs: MmioRegion,
    base: u64,
    nbio: u64,
    vram: MmioRegion,
    vram_size: u64,
    buffer: MmioRegion,
}
impl Io for Mmio {
    fn now_ns(&self) -> u64 {
        narf_time::monotonic_ns()
    }
    fn read(&mut self, reg: u32) -> u32 {
        // SAFETY: constructor bounds MP1 bank one through RESPONSE.
        unsafe { self.regs.read32(self.base + reg as u64 * 4) }
    }
    fn write(&mut self, reg: u32, value: u32) {
        // SAFETY: same bounded bank, exclusive mailbox owner with live authority.
        unsafe { self.regs.write32(self.base + reg as u64 * 4, value) };
    }
    fn check_policy(&mut self) -> Result<(), Error> {
        let base = self.vram_size.checked_sub(1 << 20).ok_or(Error::Invalid)?;
        // SAFETY: exclusive index latch and permanent mappings; in Cap::invoke.
        let mut reader =
            unsafe { crate::amdgpu_vram_access::MmioReader::new(&self.vram, &self.regs) };
        let scpm = crate::amdgpu_gddr6::runtime_entry::<4>(
            |offset, out| {
                crate::amdgpu_vram_access::read(
                    &mut reader,
                    self.vram_size,
                    base + offset as u64,
                    out,
                )
                .map_err(|_| crate::amdgpu_gddr6::Error::Invalid)
            },
            6,
        )
        .map_err(|_| Error::Invalid)?
        .map_or(0, u32::from_le_bytes);
        if scpm != 0 {
            return Err(Error::PowerPolicy(scpm));
        }
        Ok(())
    }
    fn write_buffer(&mut self, offset: usize, bytes: &[u8]) {
        for (i, word) in bytes.chunks_exact(4).enumerate() {
            // SAFETY: internal chunk ranges fit the retained 16 KiB reservation.
            unsafe {
                self.buffer.write32(
                    (offset + i * 4) as u64,
                    u32::from_le_bytes(word.try_into().unwrap()),
                )
            };
        }
    }
    fn read_buffer(&mut self, offset: usize, bytes: &mut [u8]) {
        for (i, word) in bytes.chunks_exact_mut(4).enumerate() {
            // SAFETY: completed transfer and bounded retained reservation.
            word.copy_from_slice(
                &unsafe { self.buffer.read32((offset + i * 4) as u64) }.to_le_bytes(),
            );
        }
    }
    fn flush(&mut self) -> Result<(), Error> {
        // SAFETY: exact NBIO bank and remap hole bounded at construction.
        unsafe {
            if self.regs.read32(self.nbio + 0x12d * 4) != 0x7f000 {
                return Err(Error::Invalid);
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            self.regs.write32(0x7f000, 0);
            self.regs.read32(self.nbio + 0xc3 * 4);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}
#[derive(Debug)]
struct Engine<I: Io> {
    io: I,
    authority: Cap<BusDeviceCap, Write>,
    memory: Reservation,
    state: State,
    versions: Option<Versions>,
    board: Vec<u8>,
    features: u64,
    power: Option<PowerStatus>,
    limits: Option<Limits>,
    /// PROTECTION bits running when boot power configuration completed.
    protection: u64,
    /// `smu_dpm_context.dpm_level`: the last level applied.
    level: ForcedLevel,
    profile: PowerProfile,
    coefficients: Option<ProfileCoefficients>,
    custom_coefficients: Option<[ActivityCoefficients; 2]>,
    /// `smu_baco->state`.
    baco: BacoState,
    /// The features running after boot configuration (Linux's SUPPORTED
    /// feature list, smu_smc_hw_setup).
    boot_enabled: u64,
    /// `smu_table->metrics_table` and `metrics_time`: the last
    /// TABLE_SMU_METRICS transfer and when it completed.
    metrics: Option<(u64, [u8; METRICS_BYTES])>,
    /// `smu->pstate_table`: Linux fills it once
    /// (`smu_v14_0_2_populate_umd_state_clk`) and serves every later
    /// `AMDGPU_INFO_SENSOR_*_PSTATE_*` read from it.
    pstates: Option<crate::amdgpu_info_stats::Pstates>,
    /// The platform link caps `update_pcie_parameters` applies, read at
    /// probe as `amdgpu_device_get_pcie_info` does.
    pcie: pcie::PcieCaps,
}
impl<I: Io> Engine<I> {
    fn access<T>(&mut self, f: impl FnOnce(&mut I) -> T) -> Result<T, Error> {
        let io = &mut self.io;
        self.authority
            .invoke(Op(|| f(io)))
            .map_err(|_| Error::Revoked)
    }
    async fn command(&mut self, message: u32, parameter: u32) -> Result<u32, Error> {
        self.access(|io| {
            if io.read(RESPONSE) == u32::MAX {
                return Err(Error::DeviceGone);
            }
            // First cold-boot query may start with response=0. All subsequent
            // commands follow an acknowledged reply; cancellation prevents reuse.
            io.write(RESPONSE, 0);
            io.write(ARGUMENT, parameter);
            io.write(MESSAGE, message);
            Ok(())
        })??;
        let deadline = narf_time::Deadline::after_ms(1000);
        // Linux polls every microsecond; this sleeps between reads with the
        // platform owner held, so it starts short (`MailboxPoll`).
        let mut poll = crate::amdgpu_smu::MailboxPoll::new();
        #[cfg(feature = "kernel-test")]
        let mut polls = self.io.wait_poll_limit();
        loop {
            match self.access(|io| io.read(RESPONSE))? {
                u32::MAX => return Err(Error::DeviceGone),
                1 => return self.access(|io| io.read(ARGUMENT)),
                0 => {}
                value => return Err(Error::Rejected(value)),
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
            poll.sleep().await;
        }
    }
    async fn verify(&mut self) -> Result<Versions, Error> {
        if self.state != State::Prepared {
            return Err(Error::Busy);
        }
        self.state = State::Querying;
        let result = async {
            let interface = self.command(3, 0).await?;
            if interface == u32::MAX {
                return Err(Error::DeviceGone);
            }
            let firmware = self.command(2, 0).await?;
            if firmware == 0 || firmware == u32::MAX {
                return Err(Error::Invalid);
            }
            // smu_cmn_check_fw_version (smu_v14_0_2 .check_fw_version) only
            // logs an interface mismatch; PMFW updates move it independently.
            if interface != DRIVER_INTERFACE {
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: navi48 smu driver if version = {DRIVER_INTERFACE:#010x}, smu fw if version = {interface:#010x}, smu fw version = {firmware:#010x}"
                );
            }
            Ok(Versions {
                firmware,
                interface,
            })
        }
        .await;
        self.state = if result.is_ok() {
            State::Ready
        } else {
            State::Failed
        };
        if let Ok(v) = result {
            self.versions = Some(v);
        }
        result
    }
    async fn transfer(&mut self, message: u32, table: u32) -> Result<(), Error> {
        let address = self.memory.address();
        self.memory.publish();
        self.command(0xe, (address >> 32) as u32).await?;
        self.command(0xf, address as u32).await?;
        self.command(message, table).await?;
        // SAFETY: transfer acknowledgement retires the only DMA using this
        // reservation. We still own it; next transfer publishes it again.
        unsafe { self.memory.stopped() };
        Ok(())
    }
    async fn read_board(&mut self) -> Result<(), Error> {
        if self.state != State::Ready {
            return Err(Error::Busy);
        }
        self.state = State::ReadingBoard;
        let result = async {
            self.access(|io| io.check_policy())??;
            for offset in (0..TRANSFER_BYTES).step_by(4096) {
                self.access(|io| io.write_buffer(offset, &[0; 4096]))?;
                narf_scheduler::yield_now().await;
            }
            self.access(|io| io.flush())??;
            self.transfer(0x12, 1).await?; // TABLE_COMBO_PPTABLE, SMU -> VRAM.
            let io = &mut self.io;
            for (i, bytes) in self.board.chunks_mut(4096).enumerate() {
                self.authority
                    .invoke(Op(|| io.read_buffer(i * 4096, bytes)))
                    .map_err(|_| Error::Revoked)?;
                narf_scheduler::yield_now().await;
            }
            self.features = board_features(&self.board)?;
            // Telemetry limits are optional diagnostics; boot does not need them.
            self.limits = Limits::from_board(&self.board, self.features);
            Ok(())
        }
        .await;
        self.state = if result.is_ok() {
            State::BoardReady
        } else {
            State::Failed
        };
        result
    }
    async fn upload_board(&mut self) -> Result<(), Error> {
        if self.state != State::BoardReady {
            return Err(Error::Busy);
        }
        self.state = State::UploadingBoard;
        let result = async {
            self.access(|io| io.check_policy())??;
            let io = &mut self.io;
            for (i, bytes) in self.board[DRIVER_BYTES..DRIVER_BYTES + POWER_BYTES]
                .chunks(4096)
                .enumerate()
            {
                self.authority
                    .invoke(Op(|| io.write_buffer(i * 4096, bytes)))
                    .map_err(|_| Error::Revoked)?;
                narf_scheduler::yield_now().await;
            }
            self.access(|io| io.flush())??;
            self.transfer(0x13, 0).await // TABLE_PPTABLE, VRAM -> SMU.
        }
        .await;
        self.state = if result.is_ok() {
            State::BoardApplied
        } else {
            State::Failed
        };
        result
    }
    async fn configure_power(&mut self) -> Result<PowerStatus, Error> {
        if self.state != State::BoardApplied {
            return Err(Error::Busy);
        }
        self.state = State::ConfiguringPower;
        let result = async {
            // Linux's init mask (`smu_smc_hw_setup` after
            // `smu_v14_0_2_init_allowed_features`): every board feature, so
            // deep sleep, GFX_ULV, GFXOFF and display DPM run from hw_init,
            // headless or not. The display transition re-sends this same
            // mask and keeps its later authority over clock floors.
            let allowed = self.features & !MEDIA;
            self.command(0x36, 0).await?; // DC BTC on the firmware's board table.
            self.command(5, (allowed >> 32) as u32).await?;
            self.command(4, allowed as u32).await?;
            // smu_smc_hw_setup: link levels within the slot's caps before
            // PMFW starts link DPM.
            self.update_pcie_parameters().await?;
            self.command(6, 0).await?;
            let low = self.command(0xc, 0).await? as u64;
            let enabled = low | ((self.command(0xd, 0).await? as u64) << 32);
            if enabled & REQUIRED != REQUIRED || enabled & !allowed != 0 {
                return Err(Error::Features(enabled));
            }
            {
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: navi48 smu features enabled={enabled:#018x} allowed={allowed:#018x}"
                );
            }
            let min = self.command(0x1d, 0).await?;
            let max = self.command(0x1e, 0).await?;
            if min == 0 || min > max || max > u16::MAX as u32 {
                return Err(Error::Invalid);
            }
            // smu_v14_0_2_set_default_dpm_table: the table's top level is
            // capped at SkuTable.DriverReportedClocks.GameClockAc (combo
            // 3950, as the pstates below read it).
            let max = crate::amdgpu_dpm_level::reported_gfx_max_mhz(
                max,
                u16_at(&self.board, GAME_CLOCK_AC),
            )
            .max(min);
            // smu_v14_0_get_dpm_ultimate_freq: GetMin/MaxDpmFreq of PPCLK_UCLK
            // now that its DPM runs at cold boot (was display-only).
            let uclk = if enabled & FEATURE_DPM_UCLK != 0 {
                let min = self.command(0x1d, PPCLK_UCLK << 16).await?;
                let max = self.command(0x1e, PPCLK_UCLK << 16).await?;
                if min == 0 || min > max || max > u32::from(u16::MAX) {
                    return Err(Error::Invalid);
                }
                Some((min as u16, max as u16))
            } else {
                None
            };
            // Linux-AUTO soft ranges (`smu_v14_0_set_soft_freq_limited_range`,
            // as `smu_late_init` replays them at probe): soft-max 0xffff
            // then soft-min 0, so PMFW runs the full DPM-table range from
            // cold boot instead of its power-on defaults. Only clocks whose
            // DPM feature actually runs get a range, as Linux skips disabled
            // clocks. The display owner re-programs floors later; this only
            // sets the boot-time automatic range.
            for (clk, runs) in [
                (PPCLK_GFXCLK, true),
                (PPCLK_SOCCLK, enabled & FEATURE_DPM_SOCCLK != 0),
                (PPCLK_UCLK, enabled & FEATURE_DPM_UCLK != 0),
            ] {
                if runs {
                    self.command(0x1a, clk << 16 | 0xffff).await?;
                    self.command(0x19, clk << 16).await?;
                }
            }
            Ok(PowerStatus {
                allowed,
                enabled,
                gfx_min_mhz: min as u16,
                gfx_max_mhz: max as u16,
                uclk_mhz: uclk,
            })
        }
        .await;
        self.state = if result.is_ok() {
            State::PowerReady
        } else {
            State::Failed
        };
        if let Ok(p) = result {
            self.power = Some(p);
            self.protection = p.enabled & PROTECTION;
            self.boot_enabled = p.enabled;
        }
        result
    }
    async fn enable_display_power(&mut self) -> Result<PowerStatus, Error> {
        if self.state == State::DisplayPowerReady {
            self.access(|_| ())?;
            return self.power.ok_or(Error::Invalid);
        }
        if self.state != State::PowerReady {
            return Err(Error::Busy);
        }
        let previous = self.power.ok_or(Error::Invalid)?;
        if self.features & DISPLAY != DISPLAY {
            return Err(Error::Features(self.features));
        }
        self.state = State::EnablingDisplayPower;
        let result = async {
            self.access(|io| io.check_policy())??;
            let allowed = previous.allowed | DISPLAY;
            self.command(5, (allowed >> 32) as u32).await?;
            self.command(4, allowed as u32).await?;
            // Preserve intentionally disabled sleep features (COMPUTE).
            // EnableAll would re-enable every previously admitted sleep bit.
            self.command(8, DISPLAY as u32).await?;
            let low = u64::from(self.command(0xc, 0).await?);
            let enabled = low | (u64::from(self.command(0xd, 0).await?) << 32);
            if enabled & (REQUIRED | DISPLAY) != REQUIRED | DISPLAY || enabled & !allowed != 0 {
                return Err(Error::Features(enabled));
            }
            // smu_v14_0_get_dpm_ultimate_freq: GetMin/MaxDpmFreq of PPCLK_UCLK
            // now that its DPM runs.
            let uclk = if enabled & FEATURE_DPM_UCLK != 0 {
                let min = self.command(0x1d, PPCLK_UCLK << 16).await?;
                let max = self.command(0x1e, PPCLK_UCLK << 16).await?;
                if min == 0 || min > max || max > u32::from(u16::MAX) {
                    return Err(Error::Invalid);
                }
                Some((min as u16, max as u16))
            } else {
                None
            };
            Ok(PowerStatus {
                allowed,
                enabled,
                uclk_mhz: uclk,
                ..previous
            })
        }
        .await;
        self.state = if result.is_ok() {
            State::DisplayPowerReady
        } else {
            State::Failed
        };
        if let Ok(power) = result {
            self.power = Some(power);
        }
        result
    }
    /// Runtime commands start from a powered state and leave `Runtime` set
    /// while in flight, so cancellation forbids reuse.
    async fn pstate_max(&mut self, clock: u32, fallback: Option<u32>) -> Result<u32, Error> {
        if let Some(mhz) = fallback {
            return crate::amdgpu_info_stats::dpm_mhz(mhz).ok_or(Error::Invalid);
        }
        let raw = self.command(0x1f, clock << 16 | 0xff).await?; // GetDpmFreqByIndex
        let last = crate::amdgpu_info_stats::last_dpm_index(raw).ok_or(Error::Invalid)?;
        let raw = self.command(0x1f, clock << 16 | last).await?;
        crate::amdgpu_info_stats::dpm_mhz(raw).ok_or(Error::Invalid)
    }
    /// Linux `smu_v14_0_get_dpm_ultimate_freq`'s enumeration, via
    /// `PPSMC_MSG_GetDpmFreqByIndex`: index 0xff returns the count, then
    /// each index returns that level in MHz. Also returns whether the
    /// clock is fine-grained, for the `pp_dpm_*` renderer: bit 31 of the
    /// count response is set for a fine-grained clock (Linux
    /// `dcn30_smu_get_dpm_freq_by_index`: bit 31 set means fine-grained,
    /// only min and max; the count itself is the low byte). The DPM level
    /// table behind a `pp_dpm_*` file, and the one its level pins resolve
    /// against: GFXCLK's top level is capped at the board's
    /// `SkuTable.DriverReportedClocks.GameClockAc` as
    /// `smu_v14_0_2_set_default_dpm_table` caps `gfx_table`, so
    /// `pp_dpm_sclk` shows (and pins) the same maximum as `high`.
    async fn dpm_levels(&mut self, clock: u32) -> Result<(Vec<u32>, bool), Error> {
        let resume = self.begin_runtime()?;
        let result = self.walk_dpm_table(clock).await;
        if result == Err(Error::Invalid) {
            // A malformed read-only table is unknown metadata. The
            // acknowledged mailbox remains reusable.
            self.state = resume;
            result
        } else {
            self.end_runtime(resume, &result);
            result
        }
    }
    /// [`Self::dpm_levels`]' walk, inside a runtime command the caller
    /// already started.
    async fn walk_dpm_table(&mut self, clock: u32) -> Result<(Vec<u32>, bool), Error> {
        let raw = self.command(0x1f, clock << 16 | 0xff).await?; // GetDpmFreqByIndex
        let fine_grained = raw & 0x8000_0000 != 0;
        let count = crate::amdgpu_info_stats::last_dpm_index(raw).ok_or(Error::Invalid)?;
        let mut levels = Vec::with_capacity(count as usize + 1);
        for index in 0..=count {
            let raw = self.command(0x1f, clock << 16 | index).await?;
            levels.push(crate::amdgpu_info_stats::dpm_mhz(raw).ok_or(Error::Invalid)?);
        }
        if clock == PPCLK_GFXCLK {
            if let Some(top) = levels.last_mut() {
                *top = crate::amdgpu_dpm_level::reported_gfx_max_mhz(
                    *top,
                    u16_at(&self.board, GAME_CLOCK_AC),
                );
            }
        }
        Ok((levels, fine_grained))
    }
    async fn read_pstates(
        &mut self,
        boot_gfx: Option<u32>,
        boot_memory: Option<u32>,
    ) -> Result<crate::amdgpu_info_stats::Pstates, Error> {
        if let Some(pstates) = self.pstates {
            return Ok(pstates);
        }
        let resume = self.begin_runtime()?;
        let result = async {
            let low = u64::from(self.command(0xc, 0).await?);
            let enabled = low | u64::from(self.command(0xd, 0).await?) << 32;
            let gfx_fallback = if enabled & (1 << 1) == 0 {
                Some(boot_gfx.ok_or(Error::Invalid)?)
            } else {
                None
            };
            let memory_fallback = if enabled & FEATURE_DPM_UCLK == 0 {
                Some(boot_memory.ok_or(Error::Invalid)?)
            } else {
                None
            };
            let live = gfx_fallback.is_none() && memory_fallback.is_none();
            let gfx_max = self.pstate_max(PPCLK_GFXCLK, gfx_fallback).await?;
            let memory_peak = self.pstate_max(PPCLK_UCLK, memory_fallback).await?;
            // smu_v14_0_2_populate_umd_state_clk. DriverReportedClocks_t is
            // 28 bytes immediately before MsgLimits (combo offset 3976).
            let base = u32::from(u16_at(&self.board, 3948)); // BaseClockAc
            let game = u32::from(u16_at(&self.board, GAME_CLOCK_AC));
            Ok((
                crate::amdgpu_info_stats::Pstates {
                    gfx_standard: if base != 0 && base < gfx_max {
                        base
                    } else {
                        gfx_max
                    },
                    memory_standard: memory_peak,
                    gfx_peak: if game != 0 && game < gfx_max {
                        game
                    } else {
                        gfx_max
                    },
                    memory_peak,
                },
                live,
            ))
        }
        .await;
        if result == Err(Error::Invalid) {
            self.state = resume;
        } else {
            self.end_runtime(resume, &result);
        }
        // Linux fills `pstate_table` once at late-init, after DPM setup,
        // from the live DPM tables. A table derived here from boot-clock
        // fallbacks (a DPM feature still off) is not that table: serve it
        // for this read but do not cache it fill-once, or the sensor
        // would report boot clocks forever after DPM comes up. A
        // soft-range pin does not invalidate a live table either —
        // Linux's `pp_dpm_*` store never repopulates `pstate_table`,
        // and the pin changes neither the board base/game clocks nor
        // the DPM level frequencies the table is derived from.
        self.pstates = match result {
            Ok((pstates, true)) => Some(pstates),
            _ => None,
        };
        result.map(|(pstates, _)| pstates)
    }
    fn begin_runtime(&mut self) -> Result<State, Error> {
        let resume = self.state;
        if !matches!(resume, State::PowerReady | State::DisplayPowerReady) {
            return Err(Error::Busy);
        }
        self.state = State::Runtime;
        Ok(resume)
    }
    /// A clean PMFW rejection leaves the mailbox idle and the owner reusable,
    /// as in Linux; timeout, revocation and device loss are terminal.
    fn end_runtime<T>(&mut self, resume: State, result: &Result<T, Error>) {
        self.state = match result {
            Ok(_) | Err(Error::Rejected(_)) => resume,
            Err(_) => State::Failed,
        };
    }
    fn protected(&self, enabled: u64) -> bool {
        self.power.is_some() && enabled & self.protection == self.protection
    }
    /// The board table's `platform_caps` (read with the combo table).
    fn platform_caps(&self) -> u32 {
        if self.board.len() < PLATFORM_CAPS + 4 || self.features == 0 {
            return 0;
        }
        u32_at(&self.board, PLATFORM_CAPS)
    }
    /// smu_v14_0_get_bamaco_support (smu_v14_0_2_check_powerplay_table
    /// sets `platform_support` / `maco_support` from the platform caps).
    /// "Supported" features are those running after boot configuration
    /// (smu_feature_list SUPPORTED); "enabled" is the last observed mask.
    fn bamaco_support(&self) -> u8 {
        let caps = self.platform_caps();
        if caps & PLATFORM_CAP_BACO == 0 {
            return 0;
        }
        let support = if caps & PLATFORM_CAP_MACO != 0 {
            MACO_SUPPORT
        } else {
            0
        };
        if self.baco == BacoState::Enter {
            return support | BACO_SUPPORT;
        }
        let Some(power) = self.power else {
            return 0;
        };
        if self.boot_enabled & FEATURE_BACO != 0 && power.enabled & FEATURE_BACO == 0 {
            return 0;
        }
        support | BACO_SUPPORT
    }
    /// One BACO message from a powered owner (entry) or a BACO owner
    /// (exit). A clean rejection restores the previous state; anything else
    /// is terminal, and cancellation leaves `BacoTransition`.
    async fn baco_message(
        &mut self,
        message: u32,
        parameter: u32,
        enter: bool,
    ) -> Result<(), Error> {
        let resume = self.state;
        let allowed = if enter {
            matches!(resume, State::PowerReady | State::DisplayPowerReady)
        } else {
            resume == State::Baco
        };
        if !allowed {
            return Err(Error::Busy);
        }
        self.state = State::BacoTransition;
        let result = self.command(message, parameter).await.map(|_| ());
        self.state = match (&result, enter) {
            (Ok(()), true) => State::Baco,
            (Ok(()), false) => State::BacoExited,
            (Err(Error::Rejected(_)), _) => resume,
            (Err(_), _) => State::Failed,
        };
        result
    }
    /// smu_v14_0_baco_set_state: EnterBaco(BAMACO or BACO sequence) or
    /// ExitBaco, nothing when already in that state.
    async fn baco_set_state(&mut self, state: BacoState, bamaco: bool) -> Result<(), Error> {
        if self.baco == state {
            self.access(|_| ())?;
            return Ok(());
        }
        match state {
            BacoState::Enter => {
                let seq = if bamaco {
                    BacoSeq::Bamaco
                } else {
                    BacoSeq::Baco
                };
                self.baco_message(MSG_ENTER_BACO, seq as u32, true).await?
            }
            BacoState::Exit => self.baco_message(MSG_EXIT_BACO, 0, false).await?,
        }
        self.baco = state;
        Ok(())
    }
    /// smu_v14_0_2_baco_enter (see `Smu::baco_enter`).
    async fn baco_enter(&mut self, bamaco: bool, armd3: bool) -> Result<(), Error> {
        if armd3 {
            // smu_baco->maco_support, not the runtime mode, picks the sequence.
            let seq = if self.platform_caps() & PLATFORM_CAP_MACO != 0 {
                BacoSeq::Bamaco
            } else {
                BacoSeq::Baco
            };
            return self.baco_arm_d3(seq).await;
        }
        self.baco_set_state(BacoState::Enter, bamaco).await?;
        // smu_v14_0_baco_enter: msleep(10).
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(10).as_instant()).await;
        Ok(())
    }
    /// smu_v14_0_2_baco_exit (see `Smu::baco_exit`).
    async fn baco_exit(&mut self, armd3: bool) -> Result<bool, Error> {
        if armd3 {
            // "Wait for PMFW handling for the Dstate change".
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(10).as_instant()).await;
            self.baco_arm_d3(BacoSeq::Ulps).await?;
            return Ok(false);
        }
        self.baco_set_state(BacoState::Exit, false).await?;
        Ok(true)
    }
    /// smu_v14_0_baco_set_armd3_sequence: ArmD3(seq); BACO/BAMACO arm the
    /// entry PMFW performs on the next D3 transition, anything else exits.
    async fn baco_arm_d3(&mut self, seq: BacoSeq) -> Result<(), Error> {
        let enter = matches!(seq, BacoSeq::Baco | BacoSeq::Bamaco);
        self.baco_message(MSG_ARM_D3, seq as u32, enter).await?;
        self.baco = if enter {
            BacoState::Enter
        } else {
            BacoState::Exit
        };
        Ok(())
    }
    async fn running(&mut self) -> Result<u64, Error> {
        let low = u64::from(self.command(0xc, 0).await?);
        Ok(low | (u64::from(self.command(0xd, 0).await?) << 32))
    }
    /// Linux `smu_cmn_get_metrics_table` (TABLE_SMU_METRICS, SMU -> VRAM),
    /// unless the last transfer is within the cache window. Every hwmon,
    /// sysfs, `AMDGPU_INFO_SENSOR` and debugfs read comes through here
    /// (`smu_v14_0_2_get_smu_metrics_data`), so a burst of attribute reads
    /// costs one table transfer and an idle system none.
    async fn read_metrics(&mut self) -> Result<Metrics, Error> {
        // A cached table is admitted like a transfer: a failed, busy or
        // powered-down owner answers with its error, not with old data.
        let resume = self.begin_runtime()?;
        if let Some((at, bytes)) = &self.metrics {
            if self.io.now_ns().saturating_sub(*at) <= METRICS_CACHE_NS {
                self.state = resume;
                return Ok(Metrics::decode(bytes));
            }
        }
        let result = async {
            // Zeroed staging: an acknowledged but unwritten table reads as
            // zeros, never as the stale board table that shared this buffer.
            self.access(|io| io.write_buffer(0, &[0; METRICS_BYTES]))?;
            self.access(|io| io.flush())??;
            self.transfer(0x12, METRICS_TABLE).await?;
            let mut bytes = [0; METRICS_BYTES];
            self.access(|io| io.read_buffer(0, &mut bytes))?;
            Ok(bytes)
        }
        .await;
        self.end_runtime(resume, &result);
        let bytes = result?;
        self.metrics = Some((self.io.now_ns(), bytes));
        Ok(Metrics::decode(&bytes))
    }
    /// Linux `smu_v14_0_get_current_power_limit` (AC source), which
    /// `smu_late_init` reads once into `smu->current_power_limit`; hwmon
    /// `power1_cap` then reads that copy, not PMFW.
    async fn read_ppt_limit(&mut self) -> Result<u32, Error> {
        let power = self.power.ok_or(Error::Invalid)?;
        if power.enabled & (1 << 23) == 0 {
            return Err(Error::Unsupported);
        }
        let resume = self.begin_runtime()?;
        let result = self.command(0x33, 0).await;
        self.end_runtime(resume, &result);
        result
    }
    /// `smu_v14_0_2_set_df_cstate`: PPSMC_MSG_SetExternalClientDfCstateAllow
    /// (0x3b) with `DF_CSTATE_DISALLOW` (0) or `DF_CSTATE_ALLOW` (1), sent
    /// whatever FEATURE_DF_CSTATE's state, as Linux does. A refusal leaves the
    /// owner reusable.
    async fn set_df_cstate(&mut self, allow: bool) -> Result<(), Error> {
        let resume = self.begin_runtime()?;
        let result = self
            .command(MSG_DF_CSTATE, u32::from(allow))
            .await
            .map(drop);
        self.end_runtime(resume, &result);
        result
    }
    /// Linux smu_v14_0_set_ppt_limit: PPT0 SetPptLimit in watts, which needs
    /// the PPT feature (FEATURE_THROTTLERS_BIT on SMU14.0.2) running.
    async fn set_ppt_limit(&mut self, watts: u32) -> Result<(), Error> {
        let power = self.power.ok_or(Error::Invalid)?;
        if power.enabled & (1 << 23) == 0 {
            return Err(Error::Unsupported);
        }
        if watts == 0 || watts > 0xffff {
            return Err(Error::Invalid);
        }
        let resume = self.begin_runtime()?;
        let result = self.command(0x32, watts).await.map(|_| ());
        self.end_runtime(resume, &result);
        result
    }
    /// Linux smu_v14_0_set_vcn_enable, dGPU instance 0. Static media keeps
    /// MM_DPM/DS_VCN disabled until the explicit DPG policy transition; every
    /// autonomous protection must remain running.
    async fn set_vcn_power(&mut self, enabled: bool) -> Result<PowerStatus, Error> {
        self.set_media_power(enabled, false).await
    }
    async fn set_jpeg_power(&mut self, enabled: bool) -> Result<PowerStatus, Error> {
        self.set_media_power(enabled, true).await
    }
    async fn set_media_power(&mut self, enabled: bool, jpeg: bool) -> Result<PowerStatus, Error> {
        let power = self.power.ok_or(Error::Invalid)?;
        let resume = self.begin_runtime()?;
        let result = async {
            let running = self.running().await?;
            if !self.protected(running)
                || running & crate::amdgpu_navi48_media_power::FEATURES & !power.allowed != 0
            {
                return Err(Error::Features(running));
            }
            let command = match (jpeg, enabled) {
                (false, true) => 0x2a,
                (false, false) => 0x2b,
                (true, true) => 0x2c,
                (true, false) => 0x2d,
            };
            self.command(command, 0).await?;
            self.access(|_| ())?;
            Ok(PowerStatus {
                enabled: running,
                ..power
            })
        }
        .await;
        self.end_runtime(resume, &result);
        if let Ok(power) = result {
            self.power = Some(power);
        }
        result
    }
    /// smu_v14_0_enable_thermal_alert, after a retained IH/THM owner
    /// armed its source registers. Cancellation keeps Runtime quarantined.
    async fn allow_ih_interrupt(&mut self) -> Result<(), Error> {
        let resume = self.begin_runtime()?;
        let result = self.command(0x4d, 0).await.map(|_| ());
        self.end_runtime(resume, &result);
        result
    }
    /// `power_dpm_force_performance_level`: `smu_v14_0_set_performance_level`
    /// (drivers/gpu/drm/amd/pm/swsmu/smu14/smu_v14_0.c:1183) for `auto`,
    /// `low`, `high` and `manual`, over `smu_v14_0_set_soft_freq_limited_range`
    /// (smu_v14_0.c:1099). For each of [`LEVEL_CLOCKS`] whose DPM runs (one
    /// running-mask read stands for Linux's per-clock
    /// `smu_cmn_clk_dpm_is_enabled`), SoftMax then SoftMin from
    /// [`crate::amdgpu_dpm_level::soft_limit_range`]: `high` the DPM table's
    /// top level and `low` its first, from the same `GetDpmFreqByIndex`
    /// walk a `pp_dpm_*` read takes (GFXCLK's top capped at GameClockAc, as
    /// `smu_v14_0_2_set_default_dpm_table` caps `gfx_table`); `auto` PMFW's
    /// automatic bounds, with no table read. An unchanged level sends
    /// nothing (`amdgpu_dpm_force_performance_level`, amdgpu_dpm.c:1103).
    /// The first refused message stops the walk and the recorded level stays,
    /// as Linux returns before updating `dpm_level`. A malformed table is
    /// unknown metadata: the acknowledged mailbox stays reusable, as for
    /// [`Self::dpm_levels`]. Media DPM (MM_DPM) starts only once the media
    /// owner proves its DPG transition, so VCLK and DCLK follow a level
    /// applied while it runs. `manual` sends nothing and every clock keeps
    /// the bounds it has; it admits `pp_dpm_*` pins. SMU14.0.2 has no
    /// automatic GFX workload hint to freeze.
    async fn set_performance_level(&mut self, level: ForcedLevel) -> Result<(), Error> {
        crate::amdgpu_dpm_level::soft_limit_level(level).map_err(|_| Error::Unsupported)?;
        if self.power.is_none() {
            return Err(Error::Invalid);
        }
        if level == self.level {
            return Ok(());
        }
        let resume = self.begin_runtime()?;
        let result = async {
            if level == ForcedLevel::Manual {
                return Ok(());
            }
            let running = self.running().await?;
            for (clock, feature) in LEVEL_CLOCKS {
                if running & feature == 0 {
                    continue;
                }
                let bounds = if level == ForcedLevel::Auto {
                    None
                } else {
                    let (levels, _) = self.walk_dpm_table(clock).await?;
                    levels.first().copied().zip(levels.last().copied())
                };
                let Some((soft_max, soft_min)) =
                    crate::amdgpu_dpm_level::soft_limit_range(level, bounds)
                else {
                    continue;
                };
                self.command(0x1a, clock << 16 | soft_max).await?;
                self.command(0x19, clock << 16 | soft_min).await?;
            }
            Ok(())
        }
        .await;
        if result.is_ok() {
            self.level = level;
        }
        if result == Err(Error::Invalid) {
            self.state = resume;
        } else {
            self.end_runtime(resume, &result);
        }
        result
    }
    /// SetSoftMaxByFreq then SetSoftMinByFreq on one `PPCLK_e` domain,
    /// with the same `SMU_V14_SOFT_FREQ_ROUND` on the maximum that
    /// `set_performance_level` applies (soft max is the bound plus one,
    /// capped). A `pp_dpm_*` pin passes the frequencies of its lowest and
    /// highest selected levels. Like a level, a soft range never lowers the
    /// display's DAL hard minimums. The recorded level is untouched: a pin
    /// is per-domain, not a level change.
    async fn set_soft_range(
        &mut self,
        clock: u32,
        min_mhz: u32,
        max_mhz: u32,
    ) -> Result<(), Error> {
        // Refuse an empty or inverted range before any message is sent and
        // before entering the runtime state: a bad caller argument is not a
        // PMFW failure, and must not wedge the owner into Failed (as
        // `set_ppt_limit` validates its watts before `begin_runtime`).
        if min_mhz == 0 || min_mhz > max_mhz || max_mhz > u32::from(u16::MAX) {
            return Err(Error::Invalid);
        }
        let resume = self.begin_runtime()?;
        let result = async {
            let soft_max = (max_mhz + 1).min(0xffff);
            self.command(0x1a, clock << 16 | soft_max).await?;
            self.command(0x19, clock << 16 | min_mhz).await?;
            Ok(())
        }
        .await;
        self.end_runtime(resume, &result);
        result
    }
}
#[derive(Debug)]
pub struct Smu {
    engine: Engine<Mmio>,
    /// The VBIOS boot UCLK (firmware_info), in MHz.
    boot_uclk_mhz: Option<u32>,
    boot_gfx_mhz: Option<u32>,
}

/// The SMU14 mailbox, serialized by this lock alone.
///
/// Linux holds `smu->message_lock` across a mailbox transaction and the
/// metrics-table cache behind its own lock; the platform owner
/// (display/submit/modeset) is never involved. A sensor read takes only
/// this lock, so it can delay another SMU user for one transaction but
/// never submission or presentation. The SMU is installed here when a
/// boot completes (`ColdBoot::run`) and taken out again at recovery or
/// teardown, so an empty slot means "no live SMU", never a stale one.
static SMU: Mutex<Option<Smu>> = Mutex::new(None);

/// Acquire the SMU14 mailbox for one transaction. Never held across a
/// platform-owner acquisition: sensor reads take only this lock, and
/// boot/power/media paths take it under the platform owner, in that
/// order, so the two orders can never invert.
pub(crate) async fn lock() -> MutexGuard<'static, Option<Smu>> {
    SMU.lock().await
}

/// Install the SMU of a completed boot. Called once per boot, from
/// `ColdBoot::run`, after the boot stages filled it.
pub(crate) async fn install(smu: Smu) {
    *SMU.lock().await = Some(smu);
}

/// Take the installed SMU out, dropping it: recovery and teardown.
/// A sensor read in flight finishes first; a later one finds no SMU.
pub(crate) async fn take() -> Option<Smu> {
    SMU.lock().await.take()
}

/// `AMDGPU_INFO_DEV_INFO`'s clocks under DPM (amdgpu_dpm_get_sclk/mclk,
/// in kHz): the GFXCLK DPM range, and the UCLK DPM range or, while UCLK
/// DPM is off, the boot UCLK for both ends (0 when the VBIOS gives none).
pub(crate) fn dev_info_clocks(power: &PowerStatus, boot_uclk_mhz: Option<u32>) -> [u32; 4] {
    let (memory_min, memory_max) = power
        .uclk_mhz
        .map(|(min, max)| (u32::from(min), u32::from(max)))
        .or(boot_uclk_mhz.map(|m| (m, m)))
        .unwrap_or((0, 0));
    [
        u32::from(power.gfx_min_mhz) * 1000,
        u32::from(power.gfx_max_mhz) * 1000,
        memory_min.saturating_mul(1000),
        memory_max.saturating_mul(1000),
    ]
}
impl Smu {
    /// # Safety
    /// Every display pipe/stream is retired and all kernel engines are idle.
    /// The exclusive DCN owner must install clock floors before enabling a
    /// stream. Keep deep sleep, voltage scaling, link DPM and GFXOFF disabled.
    /// Failure/cancellation retains this owner and forbids replay.
    pub(crate) async unsafe fn enable_display_power(&mut self) -> Result<PowerStatus, Error> {
        let power = self.engine.enable_display_power().await?;
        self.publish(&power);
        Ok(power)
    }
    /// Tell `AMDGPU_INFO` the clocks `power` runs at.
    fn publish(&self, power: &PowerStatus) {
        crate::amdgpu_info::publish_navi48_clocks(dev_info_clocks(power, self.boot_uclk_mhz));
    }
    /// # Safety
    /// Caller owns this physical Navi48's MP1/index/HDP/reset/PM controls and
    /// trained, exclusively free VRAM pool. PSP has loaded SMU14 with no command
    /// outstanding. Keep PSP/TMR and mappings alive, exclude all legacy SMU
    /// helpers, and retain this owner after any failure or cancelled operation.
    pub unsafe fn after_upload(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        pci: &narf_bus::BusDevice,
    ) -> Result<Self, Error> {
        let layout = crate::amdgpu_psp_ring::navi48_layout(gpu).map_err(|_| Error::Unsupported)?;
        let base = crate::amdgpu_psp_ring::bank(
            gpu,
            ip::HW_ID_MP1,
            crate::amdgpu_rdna4::MP_VERSIONS,
            1,
            RESPONSE,
        )
        .map_err(|_| Error::Unsupported)?;
        layout.validate_pool(gpu, &authority, pool).map_err(|e| {
            if e == crate::amdgpu_psp_ring::Error::Revoked {
                Error::Revoked
            } else {
                Error::Invalid
            }
        })?;
        let mut board = Vec::new();
        board
            .try_reserve_exact(COMBO_BYTES)
            .map_err(|_| Error::Allocation)?;
        board.resize(COMBO_BYTES, 0);
        let memory = pool
            .reserve(TRANSFER_BYTES as u64)
            .map_err(|_| Error::Allocation)?;
        let buffer = memory.mapping();
        let pcie = pcie::platform_caps(
            &pcie::read_chain(pci, &authority),
            pcie::dynamic_switching_supported(),
        );
        Ok(Self {
            engine: Engine {
                io: Mmio {
                    regs: gpu.regs,
                    base,
                    nbio: layout.nbio,
                    vram: gpu.fb_bar,
                    vram_size: gpu.vram.size,
                    buffer,
                },
                authority,
                memory,
                state: State::Prepared,
                versions: None,
                board,
                features: 0,
                power: None,
                limits: None,
                protection: 0,
                level: ForcedLevel::Auto,
                profile: PowerProfile::BootupDefault,
                metrics: None,
                pstates: None,
                coefficients: None,
                custom_coefficients: None,
                baco: BacoState::Exit,
                boot_enabled: 0,
                pcie,
            },
            // smu_v14_0_get_vbios_bootup_values: 10 kHz, used in MHz.
            boot_uclk_mhz: gpu
                .vbios
                .as_ref()
                .and_then(|v| crate::amdgpu_info::boot_mclk_10khz(v.bytes()))
                .map(|clock| clock / 100),
            boot_gfx_mhz: gpu
                .vbios
                .as_ref()
                .and_then(|v| crate::amdgpu_info::boot_sclk_10khz(v.bytes()))
                .map(|clock| clock / 100),
        })
    }
    pub fn state(&self) -> State {
        self.engine.state
    }
    pub fn versions(&self) -> Option<Versions> {
        self.engine.versions
    }
    pub fn power_status(&self) -> Option<PowerStatus> {
        self.engine.power
    }
    pub(crate) async fn read_pstates(
        &mut self,
    ) -> Result<crate::amdgpu_info_stats::Pstates, Error> {
        self.engine
            .read_pstates(self.boot_gfx_mhz, self.boot_uclk_mhz)
            .await
    }
    /// The DPM level table for `clock`, with whether the clock is
    /// fine-grained. The table behind a `pp_dpm_*` file.
    pub(crate) async fn dpm_levels(&mut self, clock: u32) -> Result<(Vec<u32>, bool), Error> {
        self.engine.dpm_levels(clock).await
    }
    pub async fn verify(&mut self) -> Result<Versions, Error> {
        self.engine.verify().await
    }
    pub async fn read_board(&mut self) -> Result<(), Error> {
        self.engine.read_board().await
    }
    pub async fn upload_board(&mut self) -> Result<(), Error> {
        self.engine.upload_board().await
    }
    pub async fn configure_power(&mut self) -> Result<PowerStatus, Error> {
        let power = self.engine.configure_power().await?;
        self.publish(&power);
        Ok(power)
    }
    /// Board thermal/fan/power limits, when the firmware table provides them.
    pub fn limits(&self) -> Option<Limits> {
        self.engine.limits
    }
    /// The level last applied (`smu_dpm_context.dpm_level`).
    pub fn performance_level(&self) -> ForcedLevel {
        self.engine.level
    }
    /// The PMFW metrics table, on demand: nothing calls this on a timer.
    /// At most one table transfer per cache window; requires configured
    /// power.
    pub async fn read_metrics(&mut self) -> Result<Metrics, Error> {
        self.engine.read_metrics().await
    }
    /// PMFW's AC PPT0 limit in watts, read once per owner.
    pub async fn read_ppt_limit(&mut self) -> Result<u32, Error> {
        self.engine.read_ppt_limit().await
    }
    /// Permit SMU-to-host interrupts only after the retained thermal/IH
    /// owner is ready to acknowledge them.
    pub(crate) async fn allow_ih_interrupt(&mut self) -> Result<(), Error> {
        self.engine.allow_ih_interrupt().await
    }
    /// Apply a `power_dpm_force_performance_level` level; see
    /// [`Engine::set_performance_level`]. Display hard minimums and every
    /// protection are untouched; a clean rejection leaves the owner usable.
    pub async fn set_performance_level(&mut self, level: ForcedLevel) -> Result<(), Error> {
        self.engine.set_performance_level(level).await
    }
    /// Pin one `PPCLK_e` domain's soft min/max; see
    /// [`Engine::set_soft_range`].
    pub async fn set_soft_range(
        &mut self,
        clock: u32,
        min_mhz: u32,
        max_mhz: u32,
    ) -> Result<(), Error> {
        self.engine.set_soft_range(clock, min_mhz, max_mhz).await
    }
    /// Set the AC PPT0 socket power limit (watts). The caller validates it
    /// against `Limits::{ppt_min_w, ppt_max_w}`; every protection keeps
    /// running and a clean PMFW rejection leaves the owner usable.
    pub async fn set_ppt_limit(&mut self, watts: u32) -> Result<(), Error> {
        self.engine.set_ppt_limit(watts).await
    }
    /// `amdgpu_dpm_set_df_cstate`: allow or disallow DF C-states. PMFW wants
    /// them disallowed before a GPU reset or suspend
    /// (`amdgpu_device_ip_suspend_phase1`); only that function's failure
    /// unwind allows them again.
    pub(crate) async fn set_df_cstate(&mut self, allow: bool) -> Result<(), Error> {
        self.engine.set_df_cstate(allow).await
    }
    /// SMU14 dGPU PowerUpVcn/PowerDownVcn for instance 0, with a fresh
    /// protection/static-clock policy check. No display or GFX clocks move.
    /// # Safety
    /// Own VCN and its power lifecycle exclusively. Before power-down, its
    /// retained owner has proved VCPU/LMI retirement and excluded submissions.
    pub async unsafe fn set_vcn_power(&mut self, enabled: bool) -> Result<PowerStatus, Error> {
        self.engine.set_vcn_power(enabled).await
    }
    /// SMU14 PowerUpJpeg/PowerDownJpeg with a fresh static-media policy check.
    /// # Safety
    /// Own JPEG's power lifecycle exclusively. Before power-down, its retained
    /// owner has proved JRBC/JMI retirement and excluded every submission.
    pub async unsafe fn set_jpeg_power(&mut self, enabled: bool) -> Result<PowerStatus, Error> {
        self.engine.set_jpeg_power(enabled).await
    }
    /// `amdgpu_device_supports_baco` (smu_v14_0_get_bamaco_support):
    /// `BACO_SUPPORT` and/or `MACO_SUPPORT`, 0 without board BACO circuitry.
    pub fn bamaco_support(&self) -> u8 {
        self.engine.bamaco_support()
    }
    pub fn baco_state(&self) -> BacoState {
        self.engine.baco
    }
    /// smu_v14_0_2_baco_enter. For runtime PM with the audio function
    /// enabled (`armd3`), arm PMFW with ArmD3 (BAMACO when the board has
    /// MACO circuitry, else BACO); PMFW enters on the next D3 of both
    /// functions. Otherwise EnterBaco with the runtime mode's sequence
    /// (`bamaco`), then the 10 ms of smu_v14_0_baco_enter.
    ///
    /// # Safety
    /// Every engine, display, IH and CPU accessor of this GPU is quiesced,
    /// client VRAM is evicted and PCI state was saved; until the matching
    /// [`Self::baco_exit`] only the PCI layer touches the function.
    pub async unsafe fn baco_enter(&mut self, bamaco: bool, armd3: bool) -> Result<(), Error> {
        self.engine.baco_enter(bamaco, armd3).await
    }
    /// smu_v14_0_2_baco_exit: after the PCI layer restored D0, wait 10 ms
    /// for PMFW's D-state handling and ArmD3(ULPS) (`armd3`), else
    /// ExitBaco. Returns whether the caller must clear BIOS_SCRATCH_6/7
    /// for the coming ASIC re-init (the ExitBaco path).
    ///
    /// # Safety
    /// As [`Self::baco_enter`]; the PCI function is back in D0.
    pub async unsafe fn baco_exit(&mut self, armd3: bool) -> Result<bool, Error> {
        self.engine.baco_exit(armd3).await
    }
}

#[path = "amdgpu_smu_navi48_gfxoff.rs"]
mod gfxoff;
#[path = "amdgpu_smu_navi48_media.rs"]
mod media;
#[path = "amdgpu_smu_navi48_pcie.rs"]
mod pcie;
#[path = "amdgpu_smu_navi48_profile.rs"]
mod profile;
#[cfg(feature = "kernel-test")]
#[path = "amdgpu_smu_navi48_tests.rs"]
mod tests;
