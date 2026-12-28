// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! APU SMU telemetry owner (Renoir/Phoenix, SMU 12/13) — #1698, the #1186
//! remainder.
//!
//! Sensors are read on demand, as in Linux: nothing here runs on a timer.
//! A reader (the APU hwmon node, `amdgpu_apu_platform`) asks this owner
//! for the metrics table; the owner answers from the table it last
//! fetched while that is within `smu_cmn_get_metrics_table`'s 1 ms cache
//! window and otherwise transfers a fresh one. An idle machine sends the
//! SMU no telemetry message. The owner is:
//!
//!   - a DMA-coherent transfer buffer, owned by this owner and published
//!     to the SMU with `PPSMC_MSG_SetDriverDramAddrHigh`/`Low`
//!     (High then Low, as Linux `smu_v13_0_set_driver_table_location`
//!     and the discrete `upload` path do it);
//!   - a transfer + decode step (`PPSMC_MSG_TransferTableSmu2Dram` with
//!     `TABLE_SMU_METRICS`, then `parse_metrics` / `parse_metrics_v12`),
//!     run when a reader asks outside the cache window
//!     ([`ApuTelemetryOwner::metrics`]);
//!   - the last reading a reader fetched, exposed through [`snapshot()`]
//!     for diagnostics and for the `gpu_temp_mc` provider, which reads
//!     it without causing a transfer.
//!
//! Grounded in the Linux amdgpu driver (yocto mirror of mainline, fetched
//! 2026-11-06; the NARF in-tree v13 decode was re-checked against the
//! fetched header and matches field for field):
//!
//!   - `smu_v13_0_4_ppt.c::smu_v13_0_4_get_smu_metrics_data` →
//!     `smu_cmn_get_metrics_table` → `smu_cmn_update_table`: the metrics
//!     table is transferred with `TransferTableSmu2Dram`, argument
//!     `((0 & 0xFFFF) << 16) | (table_id & 0xffff)`, where `table_id` is
//!     the ASIC-side id from the generation's table map. The v13.0.4
//!     table map (`TAB_MAP_VALID(SMU_METRICS)`) resolves to
//!     `TABLE_SMU_METRICS` in `smu13_driver_if_v13_0_4.h` ("Table
//!     types"); the Renoir map resolves to `TABLE_SMU_METRICS` in
//!     `smu12_driver_if.h`. Both are **7**. The v13.0.4 and Renoir
//!     `SmuMetrics_t` layouts in those same headers are the source of
//!     `parse_metrics` / `parse_metrics_v12`.
//!   - `smu_v13_0_4_init_smc_tables`: the metrics table is a
//!     `sizeof(SmuMetrics_t)`, `PAGE_SIZE` allocation. The buffer here
//!     is one page ([`APU_METRICS_BUFFER_BYTES`]); the struct occupies
//!     the first 160 (v13) / 148 (v12) bytes of it.
//!   - `smu_cmn_get_metrics_table` refreshes when the cached table is
//!     more than 1 ms old ([`METRICS_CACHE_NS`]) and no more often.
//!
//! What this module deliberately does NOT do:
//!
//!   - It does not wire into `AmdGpu::initialize` or any APU platform
//!     task: the attach lives in `amdgpu_apu_platform::attach`, which
//!     allocates the owner ([`ApuTelemetryOwner::with_coherent_buffer`]),
//!     calls [`ApuTelemetryOwner::publish_dram_addr`] once and retains
//!     the owner and the owned mailbox for readers.
//!   - It does not register the `gpu_temp_mc` provider. That half lives
//!     in `amdgpu_smu_temp`, whose APU arm reads `snapshot()`'s
//!     [`ApuSnapshot::edge_milli`], consulted after the discrete owners.
//!
//! # Lifetime
//!
//! The SMU retains `DriverDramAddr` after acknowledgement, so the
//! buffer must stay alive as long as the SMU is live: dropping the
//! owner frees its frames while the SMU may still DMA into them. Keep
//! the owner retained for the device lifetime (a `'static` slot at the
//! attach site).

use crate::amdgpu_dma::alloc_coherent;
use narf_driver_runtime::{DmaBuffer, DomainId};
use narf_io::DmaDirection;
use narf_lib::sync::SharedRegistryLock;

use crate::amdgpu_dpm_level::apu_tables::{self, Clocks, DpmClocks, DpmMsg, Generation};
use crate::amdgpu_smu::{
    parse_metrics, parse_metrics_v12, send_msg, PpsmcMsg, SmuError, SmuMetrics, SmuMetricsV12,
    SmuMmio, SmuVersion,
};

#[path = "amdgpu_smu_apu_telemetry_layouts.rs"]
pub mod layouts;
pub use layouts::{ApuTable, MetricsLayout};

/// `TABLE_SMU_METRICS` — the `TransferTableSmu2Dram` argument for the
/// metrics table on both APU generations: 7 in `smu12_driver_if.h` and
/// 7 in `smu13_driver_if_v13_0_4.h` ("Table types", "Called by Driver").
/// (For comparison the discrete SMU11/SMU14 value is 5 — the table
/// numbering is per-generation firmware interface, not the driver's
/// generic `SMU_TABLE_*` enum; do not "unify" them.)
pub const APU_METRICS_TABLE: u32 = 7;

/// Transfer-buffer size in bytes: one page, as Linux allocates the SMU
/// tables (`SMU_TABLE_INIT(..., PAGE_SIZE, ...)`). The metrics struct
/// occupies the first 160 (v13) / 148 (v12) bytes.
pub const APU_METRICS_BUFFER_BYTES: usize = 4096;

/// How long a fetched metrics table answers readers before the next one
/// is transferred: `smu_cmn_get_metrics_table` refreshes when
/// `time_after(jiffies, metrics_time + msecs_to_jiffies(1))`.
pub const METRICS_CACHE_NS: u64 = 1_000_000; // linux-lit: 1=msecs_to_jiffies(1)

/// The DMA transfer buffer the SMU writes the metrics table into.
///
/// Production buffers are [`DmaBuffer`]s (DMA-coherent system RAM whose
/// physical address the SMU's DMA engine dereferences — on APUs the
/// "VRAM" Linux allocates the table from is itself carved system RAM,
/// so the physical address is the address the SMU wants). Tests use a
/// plain-array fake behind the same trait, so the handshake + decode
/// are exercised end-to-end without real silicon.
pub trait MetricsBuffer {
    /// Device-side address to program with `SetDriverDramAddr{High,Low}`.
    fn dma_addr(&self) -> u64;
    /// CPU view of the staged table bytes.
    fn as_slice(&self) -> &[u8];
    /// Mutable CPU view, for zeroing the staging area before a transfer.
    fn as_mut_slice(&mut self) -> &mut [u8];
    /// Cache maintenance before the CPU reads what the device wrote
    /// (Linux `dma_sync_single_for_cpu`, `FROM_DEVICE`). Takes `&mut`
    /// so a test fake can land its staged DMA write at exactly this
    /// point in the sequence; the production implementation only
    /// performs cache maintenance.
    fn sync_after_transfer(&mut self);
    /// Buffer length in bytes.
    fn len(&self) -> usize;
    /// Whether the buffer holds no bytes.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl MetricsBuffer for DmaBuffer {
    fn dma_addr(&self) -> u64 {
        self.dma_addr().raw()
    }
    fn as_slice(&self) -> &[u8] {
        self.as_slice()
    }
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
    fn sync_after_transfer(&mut self) {
        self.sync_for_cpu(0, self.len(), DmaDirection::FromDevice);
    }
    fn len(&self) -> usize {
        self.len()
    }
}

/// One decoded APU metrics sample. The two generations decode to
/// different structs (different layouts, and watts vs milliwatts on
/// the power fields), so the version travels with the sample.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ApuMetrics {
    /// Renoir (SMU 12.0), decoded by `parse_metrics_v12`.
    V12(SmuMetricsV12),
    /// Phoenix / HawkPoint1 (SMU 13.0.4), decoded by `parse_metrics`.
    V13(SmuMetrics),
    /// Rembrandt (13.0.1/13.0.3), Raphael (13.0.5) or Strix Point
    /// (14.0.0), decoded by [`layouts`].
    Table(MetricsLayout, ApuTable),
}

impl ApuMetrics {
    /// Which `SmuMetrics_t` produced this sample.
    pub fn layout(&self) -> MetricsLayout {
        match self {
            ApuMetrics::V12(_) => MetricsLayout::V12,
            ApuMetrics::V13(_) => MetricsLayout::V13_0_4,
            ApuMetrics::Table(layout, _) => *layout,
        }
    }

    /// Edge temperature in milli-Celsius, the unit the OS thermal
    /// surface wants. Both generations report `GfxTemperature` in
    /// centi-Celsius, so this is centi-Celsius times ten either way.
    pub fn edge_temperature_milli_c(&self) -> i32 {
        match self {
            ApuMetrics::V12(m) => m.edge_temperature_milli_c(),
            ApuMetrics::V13(m) => m.edge_temperature_milli_c(),
            ApuMetrics::Table(_, m) => m.edge_temperature_milli_c(),
        }
    }

    /// Hotspot temperature in milli-Celsius (`SocTemperature`).
    pub fn hotspot_temperature_milli_c(&self) -> i32 {
        match self {
            ApuMetrics::V12(m) => m.hotspot_temperature_milli_c(),
            ApuMetrics::V13(m) => m.hotspot_temperature_milli_c(),
            ApuMetrics::Table(_, m) => m.hotspot_temperature_milli_c(),
        }
    }

    /// GPU busy percentage, as Linux's `amdgpu_get_gpu_busy_percent`
    /// reports it from the same `AverageGfxActivity` field.
    pub fn gfx_activity_percent(&self) -> u16 {
        match self {
            ApuMetrics::V12(m) => m.gfx_activity_percent(),
            ApuMetrics::V13(m) => m.gfx_activity_percent(),
            ApuMetrics::Table(_, m) => m.gfx_activity_percent,
        }
    }
    /// `METRICS_VOLTAGE_VDDGFX`, `METRICS_VOLTAGE_VDDSOC` and
    /// `METRICS_AVERAGE_GFXCLK` (`ClockFrequency[CLOCK_GFXCLK]` on Renoir,
    /// `GfxclkFrequency` elsewhere), for hwmon's `in0`, `in1` and `freq1`.
    pub fn vddgfx_vddsoc_sclk(&self) -> (u16, u16, u16) {
        match self {
            ApuMetrics::V12(m) => (m.vddgfx_mv, m.vddsoc_mv, m.gfxclk_mhz),
            ApuMetrics::V13(m) => (m.vddgfx_mv, m.vddsoc_mv, m.gfxclk_mhz),
            ApuMetrics::Table(_, m) => (m.vddgfx_mv, m.vddsoc_mv, m.gfxclk_mhz),
        }
    }
}

/// Decode a transferred table of `layout`. `pmfw_version` is the
/// `smc_fw_version` 14.0.0's decode depends on; the other layouts ignore it.
pub fn decode(layout: MetricsLayout, table: &[u8], pmfw_version: u32) -> Option<ApuMetrics> {
    match layout {
        MetricsLayout::V12 => return parse_metrics_v12(table).map(ApuMetrics::V12),
        MetricsLayout::V13_0_4 => return parse_metrics(table).map(ApuMetrics::V13),
        MetricsLayout::YellowCarp => layouts::parse_yellow_carp(table),
        MetricsLayout::V13_0_5 => layouts::parse_v13_0_5(table),
        MetricsLayout::V14_0_0 => layouts::parse_v14_0_0(table, pmfw_version),
    }
    .map(|t| ApuMetrics::Table(layout, t))
}

/// The PMFW mailbox of a native graphics coordinator, which owns it
/// exclusively (Raphael, Strix Point and native Phoenix): the telemetry
/// owner sends its table messages through that owner, as every Linux
/// message goes through one `smu_context` under `message_lock`.
pub(crate) trait TableMailbox {
    /// The DRAM address this PMFW lifetime holds, if any:
    /// `smu_set_driver_table_location` runs once per `smu_hw_init`, and a
    /// rebuilt coordinator is a new PMFW lifetime.
    fn driver_table(&self) -> Option<u64>;
    /// `smu_v13_0_set_driver_table_location` /
    /// `smu_v14_0_set_driver_table_location`: `SetDriverDramAddrHigh` then
    /// `SetDriverDramAddrLow`.
    async fn set_driver_table(&mut self, addr: u64) -> Result<(), ApuError>;
    /// `smu_cmn_update_table(SMU_TABLE_SMU_METRICS, smu2drv)`:
    /// `TransferTableSmu2Dram` with `TABLE_SMU_METRICS`.
    async fn transfer_metrics(&mut self) -> Result<(), ApuError>;
    /// `smc_fw_version` once the PMFW answered.
    fn pmfw_version(&self) -> Option<u32>;
    /// `smu_cmn_update_table(SMU_TABLE_DPMCLOCKS, smu2drv)`:
    /// `TransferTableSmu2Dram` with `TABLE_DPMCLOCKS`.
    async fn transfer_dpm_clocks(&mut self) -> Result<(), ApuError>;
    /// One perf-level message (`smu_cmn_send_smc_msg_with_param`): the
    /// response argument.
    async fn dpm(&mut self, msg: DpmMsg, arg: u32) -> Result<u32, ApuError>;
}

/// APU telemetry owner failures.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ApuError {
    /// Mailbox-level failure from the SMU.
    Smu(SmuError),
    /// `refresh` called before `publish_dram_addr`: the SMU has no
    /// address to DMA the table to.
    NotPublished,
    /// Transfer acknowledged but the staged table did not decode (the
    /// buffer is shorter than the generation's struct, or the SMU
    /// wrote a truncated table).
    DecodeFailed,
    /// The transfer buffer is smaller than the metrics struct.
    BufferTooSmall,
    /// The coordinator that owns the PMFW mailbox is absent, not started,
    /// revoked or hung. A rebuilt coordinator may answer the next read.
    Unavailable,
    /// DMA-coherent allocation failed.
    Allocation,
}

impl From<SmuError> for ApuError {
    fn from(e: SmuError) -> Self {
        ApuError::Smu(e)
    }
}

impl ApuError {
    /// Terminal for the owner: only errors no later read can fix.
    /// `NotPublished` is a caller-ordering fault (refresh before the
    /// attach published the buffer) and `NoMp1Base` a configuration
    /// fault (no MP1 window was discovered); retrying either changes
    /// nothing. Every other failure retries on the next read, exactly
    /// like a clean rejection: the APU owner has no recovery or
    /// rebuild path (unlike the discrete owners, whose timeout stays
    /// terminal per owner and a fresh owner arrives on recovery), so
    /// a single `ResponseTimeout` or `DecodeFailed` must not brick
    /// APU sensors for the life of the boot. A wedged SMU fails each
    /// retry the same bounded way a healthy read costs, and the last
    /// good reading stands in the meantime.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            ApuError::NotPublished | ApuError::Smu(SmuError::NoMp1Base)
        )
    }
}

/// A native graphics coordinator's PMFW mailbox, borrowed under the
/// graphics owner for one telemetry read.
pub(crate) enum Coordinator<'a> {
    Phoenix(&'a mut crate::amdgpu_smu_phoenix::Smu),
    Raphael(&'a mut crate::amdgpu_smu_raphael::Smu),
    Strix(&'a mut crate::amdgpu_smu_strix::Smu),
}

/// `smu_cmn` status of a coordinator's refusal: a timeout or a firmware
/// status is the mailbox's answer; anything else (not started, revoked,
/// hung, gone) means no usable coordinator this read.
fn status(timeout: bool, rejected: Option<u32>) -> ApuError {
    use crate::amdgpu_smu::SmuError;
    match (timeout, rejected) {
        (true, _) => ApuError::Smu(SmuError::ResponseTimeout),
        (false, Some(code)) => ApuError::Smu(SmuError::Rejected(code)),
        (false, None) => ApuError::Unavailable,
    }
}
fn phoenix_error(e: crate::amdgpu_smu_phoenix::Error) -> ApuError {
    use crate::amdgpu_smu_phoenix::Error as E;
    match e {
        E::Timeout => status(true, None),
        E::Rejected(code) => status(false, Some(code)),
        _ => status(false, None),
    }
}
fn raphael_error(e: crate::amdgpu_smu_raphael::Error) -> ApuError {
    use crate::amdgpu_smu_raphael::Error as E;
    match e {
        E::Timeout => status(true, None),
        E::Rejected(code) => status(false, Some(code)),
        _ => status(false, None),
    }
}
fn strix_error(e: crate::amdgpu_smu_strix::Error) -> ApuError {
    use crate::amdgpu_smu_strix::Error as E;
    match e {
        E::Timeout => status(true, None),
        E::Rejected(code) => status(false, Some(code)),
        _ => status(false, None),
    }
}

impl TableMailbox for Coordinator<'_> {
    fn driver_table(&self) -> Option<u64> {
        match self {
            Coordinator::Phoenix(smu) => smu.driver_table(),
            Coordinator::Raphael(smu) => smu.driver_table(),
            Coordinator::Strix(smu) => smu.driver_table(),
        }
    }
    async fn set_driver_table(&mut self, addr: u64) -> Result<(), ApuError> {
        match self {
            Coordinator::Phoenix(smu) => smu.set_driver_table(addr).await.map_err(phoenix_error),
            Coordinator::Raphael(smu) => smu.set_driver_table(addr).await.map_err(raphael_error),
            Coordinator::Strix(smu) => smu.set_driver_table(addr).await.map_err(strix_error),
        }
    }
    async fn transfer_metrics(&mut self) -> Result<(), ApuError> {
        match self {
            Coordinator::Phoenix(smu) => smu.transfer_metrics().await.map_err(phoenix_error),
            Coordinator::Raphael(smu) => smu.transfer_metrics().await.map_err(raphael_error),
            Coordinator::Strix(smu) => smu.transfer_metrics().await.map_err(strix_error),
        }
    }
    fn pmfw_version(&self) -> Option<u32> {
        match self {
            Coordinator::Phoenix(smu) => smu.versions().map(|v| v.smu),
            Coordinator::Raphael(smu) => smu.versions().map(|v| v.smu),
            Coordinator::Strix(smu) => smu.versions().map(|v| v.smu),
        }
    }
    async fn transfer_dpm_clocks(&mut self) -> Result<(), ApuError> {
        match self {
            Coordinator::Phoenix(smu) => smu.transfer_dpm_clocks().await.map_err(phoenix_error),
            Coordinator::Raphael(smu) => smu.transfer_dpm_clocks().await.map_err(raphael_error),
            Coordinator::Strix(smu) => smu.transfer_dpm_clocks().await.map_err(strix_error),
        }
    }
    async fn dpm(&mut self, msg: DpmMsg, arg: u32) -> Result<u32, ApuError> {
        match self {
            Coordinator::Phoenix(smu) => smu.dpm_message(msg, arg).await.map_err(phoenix_error),
            Coordinator::Raphael(smu) => smu.dpm_message(msg, arg).await.map_err(raphael_error),
            Coordinator::Strix(smu) => smu.dpm_message(msg, arg).await.map_err(strix_error),
        }
    }
}

/// The APU SMU telemetry owner: a retained DMA transfer buffer, the
/// mailbox it is published through, and the last decoded sample.
///
/// The mailbox (`M: SmuMmio`) is supplied per call — the same shape as
/// `amdgpu_smu::bring_up` / `send_msg` — because the register window
/// is borrowed by the APU bring-up path and has no `'static` handle
/// on main. The buffer (`B: MetricsBuffer`) is owned: the SMU retains
/// `DriverDramAddr` after acknowledgement, so the owner must be kept
/// alive for the device lifetime (see the module docs).
#[derive(Debug)]
pub struct ApuTelemetryOwner<B: MetricsBuffer> {
    /// The message table of the register route; `None` when the
    /// coordinator's own mailbox carries the messages ([`TableMailbox`]).
    version: Option<SmuVersion>,
    layout: MetricsLayout,
    mp1_base: u32,
    buffer: B,
    published: bool,
    last: Option<ApuMetrics>,
    /// When `last` was transferred (monotonic ns): the cache's
    /// `metrics_time`. `None` until the first transfer succeeds.
    fetched_at: Option<u64>,
    samples: u64,
    error: Option<ApuError>,
    /// The current clocks of the table `last` came from.
    clocks: Option<Clocks>,
    /// `smu->smu_table.clocks_table`: transferred once per PMFW lifetime
    /// through this owner's buffer (`set_default_dpm_table`).
    dpm: Option<DpmClocks>,
}

impl<B: MetricsBuffer> ApuTelemetryOwner<B> {
    /// Build an owner around a caller-supplied transfer buffer. The
    /// buffer must hold at least the larger metrics struct (160 bytes);
    /// production buffers are one page.
    pub fn new(version: SmuVersion, mp1_base: u32, buffer: B) -> Result<Self, ApuError> {
        let layout = match version {
            SmuVersion::V12 => MetricsLayout::V12,
            SmuVersion::V13 => MetricsLayout::V13_0_4,
        };
        Self::build(Some(version), layout, mp1_base, buffer)
    }
    /// An owner whose register route sends `version`'s message ids and
    /// decodes `layout`: Rembrandt's yellow-carp PMFW uses the 13.0.4 ids
    /// for every table message (`smu_v13_0_1_ppsmc.h`).
    pub fn with_layout(
        version: SmuVersion,
        layout: MetricsLayout,
        mp1_base: u32,
        buffer: B,
    ) -> Result<Self, ApuError> {
        Self::build(Some(version), layout, mp1_base, buffer)
    }
    /// An owner whose messages go through a coordinator's mailbox
    /// ([`Self::metrics_with`]).
    pub fn for_coordinator(layout: MetricsLayout, buffer: B) -> Result<Self, ApuError> {
        Self::build(None, layout, 0, buffer)
    }
    fn build(
        version: Option<SmuVersion>,
        layout: MetricsLayout,
        mp1_base: u32,
        buffer: B,
    ) -> Result<Self, ApuError> {
        // At least the largest layout this generation pairs with, and
        // never less than the 13.0.4 table the original owner required.
        if buffer.len()
            < layout
                .bytes()
                .max(crate::amdgpu_smu::SMU_METRICS_V13_0_4_BYTES)
        {
            return Err(ApuError::BufferTooSmall);
        }
        Ok(Self {
            version,
            layout,
            mp1_base,
            buffer,
            published: false,
            last: None,
            fetched_at: None,
            samples: 0,
            error: None,
            clocks: None,
            dpm: None,
        })
    }

    /// Capture DCN2.1's clock table through this buffer's sole PPSMU owner,
    /// before publishing telemetry. The buffer is retained on transfer failure.
    pub(crate) fn capture_display_levels(
        &mut self,
        mmio: &mut impl SmuMmio,
    ) -> Result<(), crate::amdgpu_dcn_clk::Error> {
        if self.version != Some(SmuVersion::V12) || self.published {
            return Err(crate::amdgpu_dcn_clk::Error::Unsupported);
        }
        crate::amdgpu_dcn21_hdmi::capture_levels(mmio, self.mp1_base, &mut self.buffer)
    }

    /// Message table of the register route; `None` for a coordinator's.
    pub fn version(&self) -> Option<SmuVersion> {
        self.version
    }
    /// The `SmuMetrics_t` this owner decodes.
    pub fn layout(&self) -> MetricsLayout {
        self.layout
    }

    /// MP1 mailbox base the owner sends through.
    pub fn mp1_base(&self) -> u32 {
        self.mp1_base
    }

    /// Whether `publish_dram_addr` has succeeded (the SMU knows where
    /// to DMA the table).
    pub fn is_published(&self) -> bool {
        self.published
    }

    /// Device-side address programmed into the SMU.
    pub fn dma_addr(&self) -> u64 {
        self.buffer.dma_addr()
    }

    /// Last successfully decoded sample, retained across a rejected
    /// refresh; `None` before the first success.
    pub fn last(&self) -> Option<ApuMetrics> {
        self.last
    }

    /// Successful table transfers so far.
    pub fn samples(&self) -> u64 {
        self.samples
    }

    /// Error of the latest refresh, cleared by the next success.
    pub fn error(&self) -> Option<ApuError> {
        self.error
    }

    /// The current clocks (`*_get_smu_metrics_data`) of the last decoded
    /// metrics table.
    pub fn clocks(&self) -> Option<Clocks> {
        self.clocks
    }

    /// The clocks table on the register route: `smu_cmn_update_table
    /// (SMU_TABLE_DPMCLOCKS)` through this owner's published buffer, once;
    /// the BIOS-resident PMFW of this route has one lifetime. A failure is
    /// this call's error and leaves the metrics state alone.
    pub fn dpm_clocks<M: SmuMmio>(&mut self, mmio: &mut M) -> Result<DpmClocks, ApuError> {
        if let Some(table) = self.dpm {
            return Ok(table);
        }
        let version = self.registers()?;
        if !self.published {
            return Err(ApuError::NotPublished);
        }
        self.buffer.as_mut_slice().fill(0);
        send_msg(
            mmio,
            self.mp1_base,
            version,
            PpsmcMsg::TransferTableSmu2Dram,
            apu_tables::TABLE_DPMCLOCKS,
        )?;
        self.decode_dpm_clocks()
    }

    /// [`Self::dpm_clocks`] through a coordinator's mailbox: the buffer is
    /// published if this PMFW lifetime does not hold it, and a new lifetime
    /// transfers the table again, as `smu_hw_init` does.
    pub(crate) async fn dpm_clocks_with(
        &mut self,
        mailbox: &mut impl TableMailbox,
    ) -> Result<DpmClocks, ApuError> {
        self.publish_with(mailbox).await?;
        if let Some(table) = self.dpm {
            return Ok(table);
        }
        self.buffer.as_mut_slice().fill(0);
        mailbox.transfer_dpm_clocks().await?;
        self.decode_dpm_clocks()
    }

    fn decode_dpm_clocks(&mut self) -> Result<DpmClocks, ApuError> {
        self.buffer.sync_after_transfer();
        let generation = Generation::for_layout(self.layout);
        let table =
            apu_tables::parse(generation, self.buffer.as_slice()).ok_or(ApuError::DecodeFailed)?;
        self.dpm = Some(table);
        Ok(table)
    }

    /// `smu_set_driver_table_location` for a coordinator that does not
    /// hold this buffer: a new PMFW lifetime, whose clocks table is
    /// fetched again.
    async fn publish_with(&mut self, mailbox: &mut impl TableMailbox) -> Result<(), ApuError> {
        let addr = self.buffer.dma_addr();
        if mailbox.driver_table() != Some(addr) {
            mailbox.set_driver_table(addr).await?;
            self.dpm = None;
        }
        self.published = true;
        Ok(())
    }

    /// Publish the transfer buffer to the SMU: `SetDriverDramAddrHigh`
    /// then `SetDriverDramAddrLow` with the buffer's DMA address
    /// (Linux `smu_v13_0_set_driver_table_location`; same High-then-Low
    /// order as the discrete owner's `upload`). Must succeed before
    /// the first `refresh`; re-publishing after a device reset is the
    /// caller's job. A failure here leaves `published` false.
    pub fn publish_dram_addr<M: SmuMmio>(&mut self, mmio: &mut M) -> Result<(), ApuError> {
        let addr = self.buffer.dma_addr();
        let version = self.registers()?;
        send_msg(
            mmio,
            self.mp1_base,
            version,
            PpsmcMsg::SetDriverDramAddrHigh,
            (addr >> 32) as u32,
        )?;
        send_msg(
            mmio,
            self.mp1_base,
            version,
            PpsmcMsg::SetDriverDramAddrLow,
            addr as u32,
        )?;
        self.published = true;
        Ok(())
    }

    /// The metrics table for one reader at `now_ns` (monotonic): Linux
    /// `smu_cmn_get_metrics_table` without `bypass_cache`. Inside the
    /// cache window the last transferred table answers and the mailbox
    /// is not touched; outside it one [`refresh`](Self::refresh) runs.
    /// Only a terminal failure is kept: later reads return it without
    /// mailbox traffic (see [`ApuError::is_terminal`]). Any other
    /// failure is that read's error and the next read retries the
    /// transfer; the last good reading stands until one succeeds.
    pub fn metrics<M: SmuMmio>(
        &mut self,
        mmio: &mut M,
        now_ns: u64,
    ) -> Result<ApuMetrics, ApuError> {
        if let Some(error) = self.error.filter(ApuError::is_terminal) {
            return Err(error);
        }
        if let (Some(at), Some(metrics)) = (self.fetched_at, self.last) {
            if now_ns.saturating_sub(at) <= METRICS_CACHE_NS {
                return Ok(metrics);
            }
        }
        let metrics = self.refresh(mmio)?;
        self.fetched_at = Some(now_ns);
        Ok(metrics)
    }

    /// One metrics transfer: Linux `smu_cmn_update_table` for the APU
    /// generations. The staging area is zeroed first (an acknowledged
    /// but unwritten table reads as zeros, never as stale data — as in
    /// the discrete owners), then `TransferTableSmu2Dram` asks the SMU
    /// to DMA `TABLE_SMU_METRICS` into it, and the staged bytes are
    /// decoded for this generation.
    ///
    /// A clean rejection returns the error and leaves the last reading
    /// standing; so does any other non-terminal failure — the next
    /// read retries the transfer (see [`ApuError::is_terminal`]).
    pub fn refresh<M: SmuMmio>(&mut self, mmio: &mut M) -> Result<ApuMetrics, ApuError> {
        let version = self.registers()?;
        if !self.published {
            return Err(ApuError::NotPublished);
        }
        // Zeroed staging: an acknowledged but unwritten table reads as
        // zeros, never as the previous sample.
        self.buffer.as_mut_slice().fill(0);
        send_msg(
            mmio,
            self.mp1_base,
            version,
            PpsmcMsg::TransferTableSmu2Dram,
            APU_METRICS_TABLE,
        )
        .map_err(|e| self.record_err(e.into()))?;
        self.decode_staged(0)
    }

    /// [`Self::metrics`] through a coordinator's mailbox: the same 1 ms
    /// cache, then the driver-table address is (re)published if this PMFW
    /// lifetime does not hold it yet, and one table transfer runs.
    pub(crate) async fn metrics_with(
        &mut self,
        mailbox: &mut impl TableMailbox,
        now_ns: u64,
    ) -> Result<ApuMetrics, ApuError> {
        if let Some(error) = self.error.filter(ApuError::is_terminal) {
            return Err(error);
        }
        if let (Some(at), Some(metrics)) = (self.fetched_at, self.last) {
            if now_ns.saturating_sub(at) <= METRICS_CACHE_NS {
                return Ok(metrics);
            }
        }
        if let Err(error) = self.publish_with(mailbox).await {
            return Err(self.record_err(error));
        }
        self.buffer.as_mut_slice().fill(0);
        if let Err(error) = mailbox.transfer_metrics().await {
            return Err(self.record_err(error));
        }
        let metrics = self.decode_staged(mailbox.pmfw_version().unwrap_or(0))?;
        self.fetched_at = Some(now_ns);
        Ok(metrics)
    }

    fn registers(&self) -> Result<SmuVersion, ApuError> {
        // A coordinator-routed owner has no register mailbox of its own.
        self.version.ok_or(ApuError::Unavailable)
    }

    /// Decode what the PMFW staged for this owner's layout.
    fn decode_staged(&mut self, pmfw_version: u32) -> Result<ApuMetrics, ApuError> {
        self.buffer.sync_after_transfer();
        let decoded = decode(self.layout, self.buffer.as_slice(), pmfw_version);
        match decoded {
            Some(metrics) => {
                let generation = Generation::for_layout(self.layout);
                self.clocks = apu_tables::current_clocks(generation, self.buffer.as_slice());
                self.last = Some(metrics);
                self.samples += 1;
                self.error = None;
                Ok(metrics)
            }
            None => Err(self.record_err(ApuError::DecodeFailed)),
        }
    }

    fn record_err(&mut self, e: ApuError) -> ApuError {
        self.error = Some(e);
        e
    }
}

impl ApuTelemetryOwner<DmaBuffer> {
    /// Build an owner with its own DMA-coherent transfer buffer
    /// (`alloc_coherent`, one page, `DomainId::DRIVER_2` — the same
    /// allocation the GFX rings use). This is the production
    /// constructor; tests use [`ApuTelemetryOwner::new`] with a fake
    /// buffer.
    pub fn with_coherent_buffer(version: SmuVersion, mp1_base: u32) -> Result<Self, ApuError> {
        Self::new(version, mp1_base, coherent()?)
    }
    /// [`Self::with_layout`] on a DMA-coherent page.
    pub fn coherent_with_layout(
        version: SmuVersion,
        layout: MetricsLayout,
        mp1_base: u32,
    ) -> Result<Self, ApuError> {
        Self::with_layout(version, layout, mp1_base, coherent()?)
    }
    /// [`Self::for_coordinator`] on a DMA-coherent page.
    pub fn coherent_for_coordinator(layout: MetricsLayout) -> Result<Self, ApuError> {
        Self::for_coordinator(layout, coherent()?)
    }
}

fn coherent() -> Result<DmaBuffer, ApuError> {
    alloc_coherent(APU_METRICS_BUFFER_BYTES, DomainId::DRIVER_2).map_err(|_| ApuError::Allocation)
}

/// What readers last fetched, published to diagnostics and to the power
/// service's `gpu_temp_mc` provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApuSnapshot {
    /// The metrics of the last read a reader asked for and when it was
    /// answered (monotonic ns). Never refreshed on its own; retained
    /// across a failed read.
    pub metrics: Option<(u64, ApuMetrics)>,
    /// Error of the latest read, cleared by the next success.
    pub error: Option<ApuError>,
    /// Reads that reached the owner.
    pub reads: u64,
}

impl ApuSnapshot {
    /// Edge temperature in milli-degrees Celsius of the last read, if a
    /// reader fetched one no more than `max_age_ns` before `now_ns`.
    /// `None` otherwise: the field stays unknown rather than reporting
    /// a stale or fabricated value (the hwmon class rule). This is what
    /// the `gpu_temp_mc` arm reads (`amdgpu_smu_temp::gpu_temp_mc_from`,
    /// after the discrete owners).
    pub(crate) fn edge_milli(&self, now_ns: u64, max_age_ns: u64) -> Option<i32> {
        let (at, metrics) = self.metrics?;
        now_ns
            .checked_sub(at)
            .is_some_and(|age| age <= max_age_ns)
            .then(|| metrics.edge_temperature_milli_c())
    }
}

static SNAPSHOT: SharedRegistryLock<Option<ApuSnapshot>> = SharedRegistryLock::new(None);

/// What APU sensor readers last fetched. `None` before the first read.
pub fn snapshot() -> Option<ApuSnapshot> {
    *SNAPSHOT.lock()
}

/// Fold one read into the published state: a success replaces the
/// reading and clears the error; a failure keeps the last reading and
/// records the error. A failed read proves nothing new about the last
/// good reading.
fn update(
    previous: Option<ApuSnapshot>,
    read: Result<ApuMetrics, ApuError>,
    now_ns: u64,
) -> ApuSnapshot {
    let (metrics, error) = match read {
        Ok(m) => (Some((now_ns, m)), None),
        Err(e) => (previous.and_then(|p| p.metrics), Some(e)),
    };
    ApuSnapshot {
        metrics,
        error,
        reads: previous.map_or(0, |p| p.reads) + 1,
    }
}

/// One reader's metrics read at `now_ns`, through the owner's cache,
/// folded into the published snapshot. The caller serializes owner and
/// mailbox (the platform's retained slot).
pub(crate) fn read<M: SmuMmio, B: MetricsBuffer>(
    owner: &mut ApuTelemetryOwner<B>,
    mmio: &mut M,
    now_ns: u64,
) -> Result<ApuMetrics, ApuError> {
    let read = owner.metrics(mmio, now_ns);
    record(read, now_ns)
}

/// [`read`] through a coordinator's mailbox; `None` when no coordinator
/// holds one now.
pub(crate) async fn read_with<B: MetricsBuffer>(
    owner: &mut ApuTelemetryOwner<B>,
    mailbox: Option<&mut impl TableMailbox>,
    now_ns: u64,
) -> Result<ApuMetrics, ApuError> {
    let read = match mailbox {
        Some(mailbox) => owner.metrics_with(mailbox, now_ns).await,
        None => Err(ApuError::Unavailable),
    };
    record(read, now_ns)
}

fn record(read: Result<ApuMetrics, ApuError>, now_ns: u64) -> Result<ApuMetrics, ApuError> {
    let mut published = SNAPSHOT.lock();
    *published = Some(update(*published, read, now_ns));
    read
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_smu_apu_telemetry_tests.rs"]
mod tests;
