// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Phoenix SMU 13.0.4 mailbox, following smu_v13_0_4_init_msg_ctl:
//! C2PMSG_66 is the message register, C2PMSG_82 the argument/result and
//! C2PMSG_90 the response, all in MP1 BASE_IDX 1 (the generic `amdgpu_smu`
//! offsets name the same registers, on BASE_IDX 0).
//! BIOS-resident PMFW needs version discovery and EnableGfxImu before GC
//! autoload completion is checked; no firmware upload or FIRMWARE_FLAGS
//! liveness test is needed for MP1 13.0.4/13.0.11.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_discovery as discovery,
    amdgpu_psp_ring::bank,
    amdgpu_smu::{SmuError, SmuMmio},
    amdgpu_smu_v13 as v13,
    amdgpu_vcn_apu_power::PowerGate,
};
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};

// smu_v13_0_4_ppt.c: BASE_IDX 1, DWORD offsets 0x282/0x292/0x29a.
const MP1_C2PMSG_MSG_REL: u32 = 0x282 * 4;
const MP1_C2PMSG_ARG_REL: u32 = 0x292 * 4;
const MP1_C2PMSG_RESP_REL: u32 = 0x29a * 4;
const ENABLE_GFX_IMU: u32 = 0x16; // PPSMC_MSG_EnableGfxImu
const ENABLE_IMU_GFXOFF: u32 = 1; // ENABLE_IMU_ARG_GFXOFF_ENABLE
const DRIVER_IF_VERSION: u32 = 8; // SMU13_0_4_DRIVER_IF_VERSION
const MODE2_RESET: u32 = 2; // MODE2_RESET

// Kept: the test suite scripts this as the success response; production
// matches only failure codes in `Engine::decode`.
#[allow(dead_code)]
const RESP_OK: u32 = 1; // linux: PPSMC_Result_OK
const RESP_FAILED: u32 = 0xff; // linux: PPSMC_Result_Failed
const RESP_UNKNOWN: u32 = 0xfe; // linux: PPSMC_Result_UnknownCmd
const RESP_PREREQ: u32 = 0xfd; // linux: PPSMC_Result_CmdRejectedPrereq
const RESP_BUSY: u32 = 0xfc; // linux: PPSMC_Result_CmdRejectedBusy

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not Phoenix, or its discovery does not match the audited layout.
    Unsupported,
    Revoked,
    /// A register read back all ones.
    DeviceGone,
    /// No response within the mailbox poll budget (`-ETIME`).
    Timeout,
    /// The firmware refused the message, with its status.
    Rejected(u32),
    /// An unrecognised response (`-EREMOTEIO`): Linux marks the firmware hung
    /// (`SMU_FW_HANG`) and sends nothing further; so does this.
    Hung,
    /// `start` has not completed.
    NotStarted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Versions {
    /// `GetPmfwVersion`: program, major, minor and debug bytes.
    pub smu: u32,
    /// `GetDriverIfVersion`.
    pub driver_if: u32,
}
impl Versions {
    /// Matches the Linux Phoenix schema. As in smu_v13_0_check_fw_version,
    /// a mismatch is reported but does not reject backward-compatible PMFW.
    pub fn driver_if_matches(&self) -> bool {
        self.driver_if == DRIVER_IF_VERSION
    }
}

#[derive(Debug)]
struct Mmio(MmioRegion);
impl SmuMmio for Mmio {
    fn read(&mut self, at: u32) -> u32 {
        // SAFETY: the constructor bounds the MP1 bank through BAR5 and the
        // caller invokes this under live PCI authority.
        unsafe { self.0.read32(u64::from(at)) }
    }
    fn write(&mut self, at: u32, value: u32) {
        // SAFETY: as read.
        unsafe { self.0.write32(u64::from(at), value) };
    }
}
struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}

#[derive(Debug)]
struct Engine<I: SmuMmio> {
    io: I,
    authority: Cap<BusDeviceCap, Write>,
    mp1_base: u32,
    hung: bool,
    versions: Option<Versions>,
    /// The metrics buffer address PMFW holds (`smu_set_driver_table_location`).
    driver_table: Option<u64>,
    /// `smu_power_gate`.
    gate: PowerGate,
}
impl<I: SmuMmio> Engine<I> {
    fn access<T>(&mut self, f: impl FnOnce(&mut I) -> T) -> Result<T, Error> {
        let io = &mut self.io;
        self.authority
            .invoke(Op(|| f(io)))
            .map_err(|_| Error::Revoked)
    }
    /// `smu_msg_v1_decode_response` for a completed message.
    fn decode(&mut self, error: SmuError) -> Error {
        match error {
            SmuError::HandshakeTimeout | SmuError::ResponseTimeout => Error::Timeout,
            SmuError::NoMp1Base => Error::Unsupported,
            SmuError::Rejected(code) => match code {
                RESP_FAILED | RESP_UNKNOWN | RESP_PREREQ | RESP_BUSY => Error::Rejected(code),
                _ => {
                    self.hung = true;
                    Error::Hung
                }
            },
        }
    }
    async fn wait_response(&mut self) -> Result<u32, Error> {
        let deadline = narf_time::Deadline::after_ms(2000);
        let base = self.mp1_base;
        loop {
            let response = self.access(|io| io.read(base + MP1_C2PMSG_RESP_REL))?;
            if response == u32::MAX {
                return Err(Error::DeviceGone);
            }
            if response != 0 {
                return Ok(response);
            }
            if deadline.expired() {
                return Err(Error::Timeout);
            }
            narf_scheduler::yield_now().await;
        }
    }
    /// Real deadline and current capability on every poll. Mark the mailbox
    /// spent before the command write, so cancellation cannot alias a reply.
    async fn send(&mut self, message: u32, argument: u32) -> Result<u32, Error> {
        if self.hung {
            return Err(Error::Hung);
        }
        self.wait_response().await?;
        let base = self.mp1_base;
        self.hung = true;
        self.access(|io| {
            io.write(base + MP1_C2PMSG_RESP_REL, 0);
            io.write(base + MP1_C2PMSG_ARG_REL, argument);
            io.write(base + MP1_C2PMSG_MSG_REL, message);
        })?;
        let response = self.wait_response().await?;
        self.hung = false;
        if response != RESP_OK {
            return Err(self.decode(SmuError::Rejected(response)));
        }
        self.access(|io| io.read(base + MP1_C2PMSG_ARG_REL))
    }
    async fn send_void(&mut self, message: u32, argument: u32) -> Result<(), Error> {
        self.send(message, argument).await.map(|_| ())
    }
    async fn start(&mut self) -> Result<Versions, Error> {
        // smu_cmn_get_smc_version: interface first, PMFW version second.
        // Linux does not issue TestMessage or require a sentinel echo here.
        let driver_if = self.send(v13::V13_MSG_GET_DRIVER_IF, 0).await?;
        let smu = self.send(v13::V13_MSG_GET_PMFW_VERSION, 0).await?;
        if driver_if != DRIVER_IF_VERSION {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: SMU driver IF {driver_if}, expected {DRIVER_IF_VERSION}; PMFW={smu:#x}"
            );
        }
        let versions = Versions { smu, driver_if };
        self.versions = Some(versions);
        Ok(versions)
    }
    async fn started(&mut self, message: u32) -> Result<(), Error> {
        self.started_with(message, 0).await
    }
    async fn started_with(&mut self, message: u32, argument: u32) -> Result<(), Error> {
        if self.versions.is_none() {
            return Err(Error::NotStarted);
        }
        self.send_void(message, argument).await
    }
    /// `smu_v13_0_set_driver_table_location`: the metrics buffer's DRAM address, high half then
    /// low. Held for this PMFW lifetime once both halves were accepted.
    async fn set_driver_table(&mut self, addr: u64) -> Result<(), Error> {
        self.driver_table = None;
        self.started_with(v13::V13_MSG_SET_DRAM_ADDR_HI, (addr >> 32) as u32)
            .await?;
        self.started_with(v13::V13_MSG_SET_DRAM_ADDR_LO, addr as u32)
            .await?;
        self.driver_table = Some(addr);
        Ok(())
    }
    async fn resume(&mut self) -> Result<(), Error> {
        self.start().await?;
        match self.driver_table {
            Some(addr) => self.set_driver_table(addr).await,
            None => Ok(()),
        }
    }
    /// One message of the perf-level owner (`smu_cmn_send_smc_msg_with_param`
    /// in this PMFW lifetime): the response argument.
    async fn dpm(&mut self, message: u32, argument: u32) -> Result<u32, Error> {
        if self.versions.is_none() {
            return Err(Error::NotStarted);
        }
        self.send(message, argument).await
    }
    async fn transfer_metrics(&mut self) -> Result<(), Error> {
        self.started_with(
            v13::V13_MSG_XFER_SMU2DRAM,
            crate::amdgpu_smu_apu_telemetry::APU_METRICS_TABLE,
        )
        .await
    }
    async fn dpm_set_vcn_enable(&mut self, enable: bool) -> Result<(), Error> {
        if !self.gate.vcn_sends(0, enable) {
            return Ok(());
        }
        let message = if enable {
            v13::V13_MSG_POWER_UP_VCN
        } else {
            v13::V13_MSG_POWER_DOWN_VCN
        };
        // smu_v13_0_set_vcn_enable: argument `inst << 16`, instance 0.
        self.started_with(message, 0).await?;
        self.gate.vcn_done(0, enable);
        Ok(())
    }
    async fn dpm_set_jpeg_enable(&mut self, enable: bool) -> Result<(), Error> {
        if !self.gate.jpeg_sends(enable) {
            return Ok(());
        }
        let message = if enable {
            v13::V13_MSG_POWER_UP_JPEG
        } else {
            v13::V13_MSG_POWER_DOWN_JPEG
        };
        self.started_with(message, 0).await?;
        self.gate.jpeg_done(enable);
        Ok(())
    }
}

/// Phoenix's SMU graphics mailbox. Holding it grants the C2PMSG_66/82/90
/// messages only, not the display's VBIOSSMC messages, and no table.
#[derive(Debug)]
pub struct Smu(Engine<Mmio>);
impl Smu {
    /// # Safety
    /// Caller exclusively owns the SMU graphics mailbox (`MP1_C2PMSG_66/82/90`,
    /// window 1 on 13.0.4, window 0 on 13.0.11) for this object's lifetime
    /// and holds matching PCI authority and a permanent register mapping.
    pub unsafe fn new(gpu: &AmdGpu, authority: Cap<BusDeviceCap, Write>) -> Result<Self, Error> {
        let mp1_base = resolve(gpu)?;
        Ok(Self(Engine {
            io: Mmio(gpu.regs),
            authority,
            mp1_base,
            hung: false,
            versions: None,
            driver_table: None,
            // Phoenix's VCN/JPEG 4.0.2 have no engine owner: `is_vcn_enabled`
            // is false, so `smu_hw_init` powers neither up.
            gate: PowerGate::new(false),
        }))
    }
    /// Prove PMFW runs and read its versions. Until this succeeds no other
    /// message is sent.
    pub async fn start(&mut self) -> Result<Versions, Error> {
        self.0.start().await
    }
    pub fn versions(&self) -> Option<Versions> {
        self.0.versions
    }
    /// `smu_resume` after an s0ix sleep: PMFW answers with its versions
    /// (`smu_start_smc_engine`), then gets the driver table it had
    /// (`smu_set_driver_table_location`).
    pub(crate) async fn resume(&mut self) -> Result<(), Error> {
        self.0.resume().await
    }
    /// smu_set_gfx_imu_enable -> smu_v13_0_set_gfx_power_up_by_imu.
    /// Cold PSP boot only; Linux skips this on reset and s0ix resume.
    pub(crate) async fn enable_gfx_imu(&mut self) -> Result<(), Error> {
        self.0.started_with(ENABLE_GFX_IMU, ENABLE_IMU_GFXOFF).await
    }
    /// `smu_v13_0_4_gfx_off_control` on MP1 13.0.4.
    pub async fn set_gfxoff(&mut self, allow: bool) -> Result<(), Error> {
        let message = if allow {
            v13::V13_MSG_ALLOW_GFX_OFF
        } else {
            v13::V13_MSG_DISALLOW_GFX_OFF
        };
        self.0.started(message).await
    }
    /// `smu_v13_0_set_driver_table_location`: the metrics buffer's DRAM
    /// address, high half then low. Held for this PMFW lifetime once both
    /// halves were accepted.
    pub async fn set_driver_table(&mut self, addr: u64) -> Result<(), Error> {
        self.0.set_driver_table(addr).await
    }
    /// The driver-table address this PMFW lifetime holds.
    pub fn driver_table(&self) -> Option<u64> {
        self.0.driver_table
    }
    /// `smu_cmn_update_table(SMU_TABLE_SMU_METRICS)`, PMFW to DRAM:
    /// `TransferTableSmu2Dram(TABLE_SMU_METRICS)`.
    pub async fn transfer_metrics(&mut self) -> Result<(), Error> {
        self.0.transfer_metrics().await
    }
    /// `smu_cmn_update_table(SMU_TABLE_DPMCLOCKS)`, PMFW to DRAM
    /// (`smu_v13_0_set_default_dpm_tables`): `TransferTableSmu2Dram(TABLE_DPMCLOCKS)`.
    pub async fn transfer_dpm_clocks(&mut self) -> Result<(), Error> {
        let table = crate::amdgpu_dpm_level::apu_tables::TABLE_DPMCLOCKS;
        self.0
            .dpm(v13::V13_MSG_XFER_SMU2DRAM, table)
            .await
            .map(|_| ())
    }
    /// One perf-level message by its 13.0.4 id; `Unsupported` where
    /// `smu_v13_0_4_message_map` has none.
    pub async fn dpm_message(
        &mut self,
        msg: crate::amdgpu_dpm_level::apu_tables::DpmMsg,
        argument: u32,
    ) -> Result<u32, Error> {
        use crate::amdgpu_dpm_level::apu_tables::Generation;
        let id = Generation::Phoenix.message(msg).ok_or(Error::Unsupported)?;
        self.0.dpm(id, argument).await
    }
    /// `smu_dpm_set_vcn_enable` for VCN instance 0
    /// (`smu_v13_0_set_vcn_enable`, argument `inst << 16`): sent only when it
    /// changes the PMFW state, and never for a block without an engine owner
    /// (`is_vcn_enabled`).
    pub async fn dpm_set_vcn_enable(&mut self, enable: bool) -> Result<(), Error> {
        self.0.dpm_set_vcn_enable(enable).await
    }
    /// `smu_dpm_set_jpeg_enable` (`smu_v13_0_set_jpeg_enable`).
    pub async fn dpm_set_jpeg_enable(&mut self, enable: bool) -> Result<(), Error> {
        self.0.dpm_set_jpeg_enable(enable).await
    }
    /// `smu_power_gate` of this PMFW lifetime.
    pub fn power_gate(&self) -> PowerGate {
        self.0.gate
    }
    /// `smu_v13_0_4_mode2_reset`: GfxDeviceDriverReset(MODE2_RESET). PMFW
    /// resets the graphics, SDMA and multimedia engines; nothing they ran
    /// survives.
    ///
    /// # Safety
    /// Every owner of those engines is quiesced and will be rebuilt, as
    /// `amdgpu_raphael_reset::mode2` requires.
    pub async unsafe fn mode2_reset(&mut self) -> Result<(), Error> {
        self.0
            .started_with(v13::V13_MSG_GFX_DEVICE_DRIVER_RESET, MODE2_RESET)
            .await
    }
}

/// The MP1 mailbox base, after proving the GPU is Phoenix (not Strix, which
/// shares `Family::Phoenix` but is RDNA3.5 with its own SMU) with MP1
/// 13.0.4 or 13.0.11 — the two MP1 versions Linux's `soc21.c` covers with
/// the 13.0.4 driver. `last` is `C2PMSG_90`, the highest mailbox dword.
/// `smu_v13_0_4_set_ppt_funcs` uses `smu_v13_0_4_init_msg_ctl` (MP1
/// window 1, `mp_13_0_4_offset.h`) on 13.0.4 only; 13.0.11 takes the
/// generic `smu_v13_0_init_msg_ctl`, whose C2PMSG_66/82/90 are in window 0.
fn resolve(gpu: &AmdGpu) -> Result<u32, Error> {
    if !matches!(
        (gpu.chip.vid, gpu.chip.did),
        (crate::amdgpu::AMD_VENDOR, crate::amdgpu::PHOENIX_HAWKPOINT1)
            | (crate::amdgpu::AMD_VENDOR, crate::amdgpu::PHOENIX1)
            | (crate::amdgpu::AMD_VENDOR, crate::amdgpu::PHOENIX2)
    ) {
        return Err(Error::Unsupported);
    }
    let base = bank(gpu, discovery::HW_ID_MP1, &[(13, 0, 4)], 1, 0x29a)
        .or_else(|_| bank(gpu, discovery::HW_ID_MP1, &[(13, 0, 11)], 0, 0x29a))
        .map_err(|_| Error::Unsupported)?;
    u32::try_from(base).map_err(|_| Error::Unsupported)
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_smu_phoenix_tests.rs"]
mod tests;
