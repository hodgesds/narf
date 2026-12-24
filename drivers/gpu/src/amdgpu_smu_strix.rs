// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Strix Point SMU 14.0.0 graphics mailbox: the `smu_v14_0_0_ppsmc.h`
//! messages a GFX bring-up needs, sent over the `C2PMSG_66` (message) /
//! `82` (argument) / `90` (response) MMIO mailbox through the shared
//! `amdgpu_smu` `smu_msg_v1` protocol.
//!
//! PMFW is BIOS-resident on an APU: nothing is loaded, and `start` only
//! proves it runs and reads its versions. The mailbox lives in MP1 window
//! **0** (`smu_v14_0_0_init_msg_ctl`, `mmMP1_SMN_C2PMSG_66_BASE_IDX 0`).
//! This is not Phoenix's 13.0.4 message space (`amdgpu_smu_phoenix`,
//! where VCN/JPEG power are generic 0x06/0x07 and 0x21/0x22) and not the
//! 13.0.0 Navi31 message space (`amdgpu_smu_v13_0`, where e.g.
//! AllowGfxOff is 0x28/0x29). MP1 14.0.0 uses the v14_0_0 table
//! (`amdgpu_smu_v14`) and reports driver-IF **0x7**
//! (`SMU14_DRIVER_IF_VERSION_SMU_V14_0_0`, `smu_v14_0_0_ppt.c:68`).
//!
//! Correction to merged #2486 (which this lane fixes): #2486 gated on MP1
//! 14.0.1 / driver-IF 0x6, but 14.0.1 is **Strix Halo**, not Strix Point.
//! The APU ASIC info table (`Documentation/gpu/amdgpu/apu-asic-info-table.csv`,
//! Linux 7.4-rc2) lists Strix Point (Ryzen AI 300 series) at MP1 14.0.0
//! and Strix Halo at MP1 14.0.1; `smu_v14_0_0_set_ppt_funcs` assigns 0x7
//! to 14.0.0/14.0.4/14.0.5 and 0x6 to 14.0.1. A 14.0.1 gate would fail
//! `Unsupported` on real Strix Point, and a 0x6-only `start` would fail
//! `DriverIfMismatch(0x7)` on its PMFW. The PSP firmware names follow the
//! same correction (`psp_14_0_0_toc/ta.bin`, from MP0 14.0.0).
//!
//! `FIRMWARE_FLAGS` check: Linux checks it for v14
//! (`smu_v14_0_check_fw_status` reads `smnMP1_FIRMWARE_FLAGS_14_0_0`
//! 0x3010028 on the APU path and requires the INTERRUPTS_ENABLED bit,
//! called before `GetDriverIfVersion` in `amdgpu_smu.c`), unlike 13.0.4
//! where it skips the check. This engine does the check first in `start`:
//! the flags address is `MP1_Public (0x03b0_0000) | 0x0301_0028` =
//! `0x03b1_0028`, read through the NBIO 7.11 `PCIE_INDEX2`/`DATA2` pair
//! (BASE_IDX 0) via the shared `amdgpu_smn::read` — the `SmuMmio::read_smn`
//! path, which the engine's `Mmio` implements and the test `Fake` scripts.
//! A clear bit fails `start` with `FirmwareNotReady` before any message
//! is sent. The check is a single read, as in Linux: PMFW is
//! BIOS-resident and long up by the time the ColdBoot runs, so no poll.
//! A vanished device reads back all ones (bit set) and passes this check
//! spuriously, but the mailbox liveness check in the next send reports
//! `DeviceGone` immediately after.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_discovery as discovery,
    amdgpu_psp_ring::bank,
    amdgpu_smn::NBIO_VERSIONS_711,
    amdgpu_smu::{
        send_message_get, send_message_void, SmuError, SmuMmio, MP1_C2PMSG_RESP_REL,
        SMU_14_0_0_DRIVER_IF_VERSION,
    },
    amdgpu_smu_v14 as v14,
};
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};

const MODE2_RESET: u32 = 2; // linux: MODE2_RESET
/// `amdgpu_smu::bring_up`'s sentinel, echoed back by `TestMessage`.
const TEST_SENTINEL: u32 = 0xDEAD_BEEF;
/// `smnMP1_FIRMWARE_FLAGS_14_0_0` (`smu_v14_0.h:37`) reached through
/// `MP1_Public` (`0x03b0_0000`, the Navi22 precedent's base):
/// `0x03b0_0000 | 0x0301_0028`.
const MP1_FIRMWARE_FLAGS: u32 = 0x03b1_0028;
/// `MP1_CRU1_MP1_FIRMWARE_FLAGS__INTERRUPTS_ENABLED` (`mp_14_0_0_sh_mask.h`):
/// bit 0.
const FIRMWARE_FLAGS_INTERRUPTS_ENABLED: u32 = 1 << 0;

#[allow(
    dead_code,
    reason = "read only by the kernel-test suite; production matches the failure variants"
)]
const RESP_OK: u32 = 1; // linux: PPSMC_Result_OK
const RESP_FAILED: u32 = 0xff; // linux: PPSMC_Result_Failed
const RESP_UNKNOWN: u32 = 0xfe; // linux: PPSMC_Result_UnknownCmd
const RESP_PREREQ: u32 = 0xfd; // linux: PPSMC_Result_CmdRejectedPrereq
const RESP_BUSY: u32 = 0xfc; // linux: PPSMC_Result_CmdRejectedBusy

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not Strix, or its discovery does not match the audited layout.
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
    /// `TestMessage` did not echo the sentinel.
    EchoMismatch {
        sent: u32,
        got: u32,
    },
    /// `GetDriverIfVersion` returned a schema version outside
    /// `SMU_14_0_0_DRIVER_IF_VERSION`, with the reported value.
    DriverIfMismatch(u32),
    /// PMFW has not raised `MP1_FIRMWARE_FLAGS.INTERRUPTS_ENABLED`
    /// (`-EIO`, `smu_v14_0_check_fw_status`): the firmware is not ready
    /// to take messages.
    FirmwareNotReady,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Versions {
    /// `GetPmfwVersion`: program, major, minor and debug bytes.
    pub smu: u32,
    /// `GetDriverIfVersion`.
    pub driver_if: u32,
}
impl Versions {
    /// True when the firmware reports the driver-IF schema NARF was
    /// compiled against (0x07). Anything else fails `start` outright;
    /// there is no known newer value to accept the way Phoenix accepts 8.
    pub fn driver_if_matches(&self) -> bool {
        self.driver_if == SMU_14_0_0_DRIVER_IF_VERSION
    }
}

#[derive(Debug)]
struct Mmio {
    regs: MmioRegion,
    /// NBIO 7.11 bank (BASE_IDX 0) for the `PCIE_INDEX2`/`DATA2` pair.
    nbio: u64,
}
impl SmuMmio for Mmio {
    fn read(&mut self, at: u32) -> u32 {
        // SAFETY: the constructor bounds the MP1 bank through BAR5 and the
        // caller invokes this under live PCI authority.
        unsafe { self.regs.read32(u64::from(at)) }
    }
    fn write(&mut self, at: u32, value: u32) {
        // SAFETY: as read.
        unsafe { self.regs.write32(u64::from(at), value) };
    }
    fn read_smn(&mut self, address: u32) -> u32 {
        // SAFETY: `resolve` bounds the NBIO bank through BAR5 to reach
        // `PCIE_DATA2`, and the caller invokes this under live PCI
        // authority; the SMN latch serializes the index/data steps.
        unsafe { crate::amdgpu_smn::read(&self.regs, self.nbio, address) }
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
}
impl<I: SmuMmio> Engine<I> {
    fn access<T>(&mut self, f: impl FnOnce(&mut I) -> T) -> Result<T, Error> {
        let io = &mut self.io;
        self.authority
            .invoke(Op(|| f(io)))
            .map_err(|_| Error::Revoked)
    }
    /// A vanished device reads back all ones; the shared mailbox poll would
    /// mistake that for a response, so liveness is checked before every
    /// send, mirroring Raphael's poll-site check.
    fn check_alive(&mut self) -> Result<(), Error> {
        let mp1_base = self.mp1_base;
        let resp = self.access(|io| io.read(mp1_base + MP1_C2PMSG_RESP_REL))?;
        if resp == u32::MAX {
            return Err(Error::DeviceGone);
        }
        Ok(())
    }
    /// `smu_v14_0_check_fw_status`: a single read of
    /// `MP1_FIRMWARE_FLAGS`, requiring INTERRUPTS_ENABLED. Called before
    /// any message, as Linux calls it before `GetDriverIfVersion`.
    fn check_fw_status(&mut self) -> Result<(), Error> {
        let flags = self.access(|io| io.read_smn(MP1_FIRMWARE_FLAGS))?;
        if flags & FIRMWARE_FLAGS_INTERRUPTS_ENABLED == 0 {
            return Err(Error::FirmwareNotReady);
        }
        Ok(())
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
    /// One message through the shared mailbox, with the liveness check and
    /// response decoding on top. The mailbox I/O itself is a bounded sync
    /// spin (`SMU_POLL_BUDGET`); this stays `async` so call sites match
    /// Raphael's and the coordinator's.
    async fn send(&mut self, message: u32, argument: u32) -> Result<u32, Error> {
        if self.hung {
            return Err(Error::Hung);
        }
        self.check_alive()?;
        let base = self.mp1_base;
        let result = self.access(|io| send_message_get(io, base, message, argument))?;
        result.map_err(|e| self.decode(e))
    }
    async fn send_void(&mut self, message: u32, argument: u32) -> Result<(), Error> {
        if self.hung {
            return Err(Error::Hung);
        }
        self.check_alive()?;
        let base = self.mp1_base;
        let result = self.access(|io| send_message_void(io, base, message, argument))?;
        result.map_err(|e| self.decode(e))
    }
    async fn start(&mut self) -> Result<Versions, Error> {
        // `smu_v14_0_check_fw_status` first, then `amdgpu_smu::bring_up`'s
        // three steps: TestMessage echo, GetPmfwVersion, GetDriverIfVersion.
        self.check_fw_status()?;
        let echoed = self.send(v14::V14_MSG_TEST, TEST_SENTINEL).await?;
        if echoed != TEST_SENTINEL {
            return Err(Error::EchoMismatch {
                sent: TEST_SENTINEL,
                got: echoed,
            });
        }
        let smu = self.send(v14::V14_MSG_GET_PMFW_VERSION, 0).await?;
        let driver_if = self.send(v14::V14_MSG_GET_DRIVER_IF, 0).await?;
        if driver_if != SMU_14_0_0_DRIVER_IF_VERSION {
            return Err(Error::DriverIfMismatch(driver_if));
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
    /// `smu_v14_0_set_driver_table_location`: the metrics buffer's DRAM address, high half then
    /// low. Held for this PMFW lifetime once both halves were accepted.
    async fn set_driver_table(&mut self, addr: u64) -> Result<(), Error> {
        self.driver_table = None;
        self.started_with(v14::V14_MSG_SET_DRAM_ADDR_HI, (addr >> 32) as u32)
            .await?;
        self.started_with(v14::V14_MSG_SET_DRAM_ADDR_LO, addr as u32)
            .await?;
        self.driver_table = Some(addr);
        Ok(())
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
            v14::V14_MSG_XFER_SMU2DRAM,
            crate::amdgpu_smu_apu_telemetry::APU_METRICS_TABLE,
        )
        .await
    }
}

/// Strix Point's SMU graphics mailbox. Holding it grants the C2PMSG_66/82/90
/// messages only, not the display's VBIOSSMC messages, and no table.
#[derive(Debug)]
pub struct Smu(Engine<Mmio>);
impl Smu {
    /// # Safety
    /// Caller exclusively owns the SMU graphics mailbox (`MP1_C2PMSG_66/82/90`,
    /// window 0) for this object's lifetime and holds matching PCI authority
    /// and a permanent register mapping.
    pub unsafe fn new(gpu: &AmdGpu, authority: Cap<BusDeviceCap, Write>) -> Result<Self, Error> {
        let (mp1_base, nbio) = resolve(gpu)?;
        Ok(Self(Engine {
            io: Mmio {
                regs: gpu.regs,
                nbio,
            },
            authority,
            mp1_base,
            hung: false,
            versions: None,
            driver_table: None,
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
    /// `smu_v14_0_0_gfx_off_control` on MP1 14.0.0.
    pub async fn set_gfxoff(&mut self, allow: bool) -> Result<(), Error> {
        let message = if allow {
            v14::V14_MSG_ALLOW_GFX_OFF
        } else {
            v14::V14_MSG_DISALLOW_GFX_OFF
        };
        self.0.started(message).await
    }
    /// `smu_v14_0_0_dpm_set_vcn_enable` for one VCN instance: VCN is
    /// power gated by default. There is no generic VCN message on v14;
    /// instance 0 is 0x07/0x06, instance 1 is 0x05/0x04.
    pub async fn set_vcn_power(&mut self, instance: u8, up: bool) -> Result<(), Error> {
        match v14::vcn_power_msg(instance, up) {
            Some(message) => self.0.started(message).await,
            None => Err(Error::Unsupported),
        }
    }
    /// `smu_v14_0_0_dpm_set_jpeg_enable` for one JPEG instance: JPEG is
    /// power gated by default. Instance 0 is 0x22/0x21, instance 1 is
    /// 0x27/0x26.
    pub async fn set_jpeg_power(&mut self, instance: u8, up: bool) -> Result<(), Error> {
        match v14::jpeg_power_msg(instance, up) {
            Some(message) => self.0.started(message).await,
            None => Err(Error::Unsupported),
        }
    }
    /// `smu_v14_0_set_driver_table_location`: the metrics buffer's DRAM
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
    /// (`smu_v14_0_set_default_dpm_tables`): `TransferTableSmu2Dram(TABLE_DPMCLOCKS)`.
    pub async fn transfer_dpm_clocks(&mut self) -> Result<(), Error> {
        let table = crate::amdgpu_dpm_level::apu_tables::TABLE_DPMCLOCKS;
        self.0
            .dpm(v14::V14_MSG_XFER_SMU2DRAM, table)
            .await
            .map(|_| ())
    }
    /// One perf-level message by its 14.0.0 id; `Unsupported` where
    /// `smu_v14_0_0_message_map` has none.
    pub async fn dpm_message(
        &mut self,
        msg: crate::amdgpu_dpm_level::apu_tables::DpmMsg,
        argument: u32,
    ) -> Result<u32, Error> {
        use crate::amdgpu_dpm_level::apu_tables::Generation;
        let id = Generation::Strix.message(msg).ok_or(Error::Unsupported)?;
        self.0.dpm(id, argument).await
    }
    /// `smu_v14_0_0_mode2_reset`: GfxDeviceDriverReset(MODE2_RESET). PMFW
    /// resets the graphics, SDMA and multimedia engines; nothing they ran
    /// survives. Strix Point resets with MODE2 (`soc21.c` maps MP1 14.0.0
    /// — and 14.0.1/14.0.4/14.0.5 — to `AMD_RESET_METHOD_MODE2`).
    ///
    /// # Safety
    /// Every owner of those engines is quiesced and will be rebuilt, as
    /// `amdgpu_raphael_reset::mode2` requires.
    pub async unsafe fn mode2_reset(&mut self) -> Result<(), Error> {
        self.0
            .started_with(v14::V14_MSG_GFX_DEVICE_DRIVER_RESET, MODE2_RESET)
            .await
    }
}

/// The MP1 window-0 base and the NBIO 7.11 bank for the firmware-flags
/// SMN read, after proving the GPU is Strix Point (1002:150E) with MP1
/// 14.0.0 — the one MP1 version Linux's `soc21.c` covers with the v14_0_0
/// driver for Strix Point. `last` is `C2PMSG_90`, the highest mailbox
/// dword; the NBIO bank is bounded by `PCIE_DATA2` (0x0f), the highest
/// dword the SMN read touches.
fn resolve(gpu: &AmdGpu) -> Result<(u32, u64), Error> {
    if !matches!(
        (gpu.chip.vid, gpu.chip.did),
        (crate::amdgpu::AMD_VENDOR, crate::amdgpu::STRIX_POINT)
    ) {
        return Err(Error::Unsupported);
    }
    // smu_v14_0_0_ppt.c defines C2PMSG_66/82/90 on BASE_IDX0. Segment1
    // is a different MP1 window; using it addresses no GFX mailbox.
    let mp1 =
        bank(gpu, discovery::HW_ID_MP1, &[(14, 0, 0)], 0, 0x29a).map_err(|_| Error::Unsupported)?;
    let nbio = bank(gpu, discovery::HW_ID_NBIF, NBIO_VERSIONS_711, 0, 0x0f)
        .map_err(|_| Error::Unsupported)?;
    let mp1_base = u32::try_from(mp1).map_err(|_| Error::Unsupported)?;
    Ok((mp1_base, nbio))
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_smu_strix_tests.rs"]
mod tests;
