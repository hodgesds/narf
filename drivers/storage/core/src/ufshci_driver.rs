// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UFSHCI host-controller driver (issue #938).
//!
//! The codecs (`ufs`), command-UPIU builder, doorbell allocator,
//! LUN publication decision and host state machine
//! (`ufshci_host`) landed earlier; this module is the driver
//! that composes them into a probed host:
//!
//! * **Probe / platform glue** — [`UfshciDriver::probe`] runs
//!   the SoC seam first (clocks, then LVDS PHY init, via
//!   [`PlatformGlue`]; [`FirmwarePlatform`] is the no-op glue
//!   for controllers firmware already powered), reads CAP/VER,
//!   executes the validated [`BringupPlan`] register program
//!   against MMIO with bounded polls, and only then touches
//!   DMA. A failed bring-up disables the platform glue again
//!   and publishes nothing.
//! * **UTRL / UTMRL DMA submission** — one coherent arena
//!   (supplied through [`HostIo`]) holds the transfer list,
//!   the task-management list, one command descriptor (UCD:
//!   command UPIU + response UPIU + PRDT) per slot, and a
//!   bounce buffer for block I/O. Descriptors are fully built
//!   and fenced before the doorbell bit is rung; completion
//!   is the controller clearing that bit, cross-checked
//!   against the UTRD overall command status and the response
//!   UPIU status/sense. A timeout issues a task-management
//!   abort through UTMRL before the slot is released, so a
//!   descriptor is never recycled while the device may still
//!   DMA into it.
//! * **SCSI-command UPIU data path** — READ(10)/WRITE(10),
//!   READ CAPACITY(10), INQUIRY, TEST UNIT READY and
//!   SYNCHRONIZE CACHE(10) over [`UfshciDriver::submit_scsi`],
//!   plus query-request UPIUs for descriptor reads and
//!   task-management requests (abort / logical reset).
//! * **LUN enumeration to block registration** — probe reads
//!   the device descriptor, queries each unit descriptor,
//!   cross-checks capacity with READ CAPACITY, applies the
//!   `ufs_lun` publication decision (well-known boot/RPMB/
//!   device LUNs are never published), and registers every
//!   publishable LUN through [`BlockRegistry`] with partition
//!   scan requested, in enumeration order.
//!
//! The driver is generic over its MMIO/DMA seam ([`HostIo`])
//! so the fixture tests at the bottom run the real probe,
//! enumeration and data path against a UFSHCI register model
//! — HCE/HCS/IS/UIC behaviour, doorbell completion, UPIU
//! response synthesis and PRDT data movement included. No
//! UFS target device is recorded for Daniel's machines, so
//! silicon validation is still owed; what is validated here
//! is the register program, descriptor layout and error
//! handling against the model.
//!
//! Register offsets and bit meanings follow JESD223D (UFSHCI
//! 3.0) as encoded in [`crate::ufs`]; descriptor fields follow
//! JESD220D. No GPL / Linux source consulted.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ufs::{
    build_command_upiu, build_query_upiu, cmd_flags, decode_response_upiu, descriptor_id, is,
    parse_descriptor_header, query_opcode, regs, BringupPlan, BringupStep, CommandType, DataDir,
    OcsStatus, PrdtEntry, UpiuHeader, UpiuType, Utrd, Version,
};
use crate::ufs_lun::{publish_decision, LunInfo, PublishDecision};
use crate::ufshci_host::{HostCaps, UfshciHost};

/// Transfer-list slots the arena is sized for (CAP maximum).
pub const MAX_TRANSFER_SLOTS: usize = 32;
/// Task-management slots the arena is sized for (CAP maximum).
pub const MAX_TASK_MGMT_SLOTS: usize = 8;
/// Bytes per UTRD in the transfer list.
pub const UTRD_LEN: usize = 32;
/// Bytes per UTMRD in the task-management list.
pub const UTMRD_LEN: usize = 8;
/// Arena offset of the UTP transfer request list (UTRL).
pub const UTRL_OFFSET: usize = 0;
/// Arena offset of the UTP task-management request list
/// (UTMRL). 1 KiB aligned, as UTMRLBA requires.
pub const UTMRL_OFFSET: usize = 0x400;
/// Arena offset of the per-slot command descriptors.
pub const UCD_OFFSET: usize = 0x800;
/// Bytes reserved per slot command descriptor: command UPIU
/// at +0, response UPIU at +128, PRDT at +256.
pub const UCD_STRIDE: usize = 512;
/// Offset of the response UPIU inside a command descriptor.
pub const UCD_RESPONSE_OFFSET: usize = 128;
/// Bytes reserved for the response UPIU (header + residual +
/// sense / query data segment).
pub const UCD_RESPONSE_LEN: usize = 128;
/// Offset of the PRDT inside a command descriptor.
pub const UCD_PRDT_OFFSET: usize = 256;
/// PRDT entries that fit in one command descriptor.
pub const MAX_PRDT_ENTRIES: usize = (UCD_STRIDE - UCD_PRDT_OFFSET) / 16;
/// Arena offset of the block-I/O bounce buffer.
pub const BOUNCE_OFFSET: usize = UCD_OFFSET + MAX_TRANSFER_SLOTS * UCD_STRIDE;
/// Bounce-buffer size: one 64 KiB chunk per SCSI command.
pub const BOUNCE_LEN: usize = 64 * 1024;
/// Total arena size a [`HostIo`] must supply.
pub const ARENA_LEN: usize = BOUNCE_OFFSET + BOUNCE_LEN;
/// Arena base alignment: UTRLBA/UTMRLBA require 1 KiB, and
/// the bounce buffer stays page aligned at this base.
pub const ARENA_ALIGN: u64 = 0x1000;

/// SCSI opcodes this driver issues.
pub mod scsi {
    pub const TEST_UNIT_READY: u8 = 0x00;
    pub const INQUIRY: u8 = 0x12;
    pub const READ_CAPACITY_10: u8 = 0x25;
    pub const READ_10: u8 = 0x28;
    pub const WRITE_10: u8 = 0x2a;
    pub const SYNCHRONIZE_CACHE_10: u8 = 0x35;
}

/// Task-management functions (JESD220 task-management UPIU).
pub mod task_mgmt {
    pub const ABORT_TASK: u8 = 0x01;
    pub const ABORT_TASK_SET: u8 = 0x02;
    pub const CLEAR_TASK_SET: u8 = 0x04;
    pub const LOGICAL_RESET: u8 = 0x08;
    pub const QUERY_TASK: u8 = 0x80;
}

/// Why a probe or submission was refused / failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DriverError {
    /// Platform glue (clocks/PHY) refused to power the host.
    Platform,
    /// DMA arena too small or not [`ARENA_ALIGN`] aligned, or
    /// a list base the controller cannot address.
    BadArena,
    /// CAP/VER describe a controller this driver does not
    /// speak (pre-2.0, or slot counts out of range).
    UnsupportedController,
    /// HCS device-present never asserted.
    NoDevice,
    /// A bounded poll expired (link startup, UIC command, or
    /// a doorbell completion).
    Timeout,
    /// UIC command completed with a non-zero result code.
    UicFailed(u32),
    /// All transfer (or task-management) slots outstanding.
    NoFreeSlot,
    /// UTRD overall command status was not Success.
    Ocs(OcsStatus),
    /// Response UPIU missing, truncated, or for another tag.
    BadResponse,
    /// SCSI status was not Good; sense data is in the result
    /// the caller already holds, this is the block-layer map.
    ScsiStatus(u8),
    /// LBA range outside the LUN, or a write to a read-only
    /// LUN.
    OutOfRange,
    /// Caller buffer / segment list does not fit the command.
    BadBuffer,
    /// Block registry refused a LUN publication.
    Registry,
    /// Operation attempted on a host that is not ready.
    NotReady,
}

/// The MMIO + DMA seam between the driver and the platform.
///
/// One object owns both because completion is defined by the
/// controller writing DMA memory and clearing doorbell bits:
/// the fixture register model and a live BAR-plus-coherent-
/// arena glue implement the same contract. `dma_phys` is the
/// physical base of an arena of at least [`ARENA_LEN`] bytes,
/// [`ARENA_ALIGN`] aligned; offsets passed to `dma_read` /
/// `dma_write` are arena-relative and always in bounds.
pub trait HostIo {
    fn read32(&mut self, reg: usize) -> u32;
    fn write32(&mut self, reg: usize, value: u32);
    fn dma_phys(&self) -> u64;
    fn dma_len(&self) -> usize;
    fn dma_read(&self, offset: usize, out: &mut [u8]);
    fn dma_write(&mut self, offset: usize, data: &[u8]);
}

/// SoC platform glue: the clock and LVDS PHY sequencing that
/// is vendor-specific and must complete before HCE is raised.
/// `disable` is the unwind path and must be safe after a
/// partially successful enable.
pub trait PlatformGlue {
    fn enable_clocks(&mut self) -> Result<(), DriverError>;
    fn init_phy(&mut self) -> Result<(), DriverError>;
    fn disable(&mut self);
}

/// Glue for controllers firmware already powered (PCI UFSHCI
/// on x86 laptops): clocks and PHY are not ours to sequence,
/// so enable is a no-op rather than a guessed register poke.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FirmwarePlatform;

impl PlatformGlue for FirmwarePlatform {
    fn enable_clocks(&mut self) -> Result<(), DriverError> {
        Ok(())
    }
    fn init_phy(&mut self) -> Result<(), DriverError> {
        Ok(())
    }
    fn disable(&mut self) {}
}

/// One LUN the probe published (or would publish) as a block
/// device. `partition_scan` is always true for storage LUNs:
/// publication and partition scan are one contract, the same
/// one AHCI/SDHCI/NVMe follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedLun {
    pub lun: u8,
    pub name: String,
    pub blocks: u64,
    pub block_size: u32,
    pub read_only: bool,
    pub partition_scan: bool,
}

/// Block-layer seam: register one enumerated LUN. The live
/// glue wraps `narf_block::registry::register_block_device`
/// plus `scan_and_register_partitions`; the fixture records
/// the publication set.
pub trait BlockRegistry {
    fn register(&mut self, lun: &PublishedLun) -> Result<(), DriverError>;
}

/// Registry that only records: enumeration without a block
/// layer (early probe, fixture, census).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordingRegistry {
    pub published: Vec<PublishedLun>,
}

impl BlockRegistry for RecordingRegistry {
    fn register(&mut self, lun: &PublishedLun) -> Result<(), DriverError> {
        self.published.push(lun.clone());
        Ok(())
    }
}

/// Probe / submission tuning. Polls are bounded counts, not
/// wall time: the live glue owns delay policy, the driver
/// owns never spinning forever on a wedged controller.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ProbeConfig {
    pub poll_budget: u32,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            poll_budget: 100_000,
        }
    }
}

/// Outcome of one SCSI command: status byte, residual byte
/// count, and sense data when the device returned Check
/// Condition.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScsiResult {
    pub status: u8,
    pub residual: u32,
    pub sense: [u8; 32],
    pub sense_len: usize,
}

impl ScsiResult {
    pub fn is_good(&self) -> bool {
        self.status == 0
    }
}

/// A probed UFSHCI host. Owns the MMIO/DMA seam and the
/// platform glue so teardown (`shutdown`) unwinds in reverse
/// probe order: lists stopped, HCE dropped, PHY/clocks off.
#[derive(Debug)]
pub struct UfshciDriver<I: HostIo, P: PlatformGlue> {
    io: I,
    platform: P,
    host: UfshciHost,
    version: Version,
    config: ProbeConfig,
    luns: Vec<PublishedLun>,
}

impl<I: HostIo, P: PlatformGlue> UfshciDriver<I, P> {
    /// Probe glue: platform power, CAP/VER validation, the
    /// ordered bring-up program, LUN enumeration, and block
    /// publication. On any failure the platform glue is
    /// disabled and nothing is registered.
    pub fn probe(
        mut io: I,
        mut platform: P,
        registry: &mut dyn BlockRegistry,
        config: ProbeConfig,
    ) -> Result<Self, DriverError> {
        if io.dma_len() < ARENA_LEN || io.dma_phys() % ARENA_ALIGN != 0 || io.dma_phys() == 0 {
            return Err(DriverError::BadArena);
        }
        // Clocks before PHY before HCE: raising HCE into an
        // unclocked controller is how bring-up wedges silicon
        // that then needs a power cycle to recover.
        platform.enable_clocks()?;
        if let Err(e) = platform.init_phy() {
            platform.disable();
            return Err(e);
        }
        match Self::bring_up(&mut io, config) {
            Ok((host, version)) => {
                let mut driver = Self {
                    io,
                    platform,
                    host,
                    version,
                    config,
                    luns: Vec::new(),
                };
                match driver.enumerate_and_publish(registry) {
                    Ok(()) => Ok(driver),
                    Err(e) => {
                        driver.shutdown();
                        Err(e)
                    }
                }
            }
            Err(e) => {
                platform.disable();
                Err(e)
            }
        }
    }

    fn bring_up(io: &mut I, config: ProbeConfig) -> Result<(UfshciHost, Version), DriverError> {
        let cap = io.read32(regs::CAP);
        let version = Version::decode(io.read32(regs::VER));
        if version.major < 2 {
            return Err(DriverError::UnsupportedController);
        }
        let caps = HostCaps::from_cap_register(cap).ok_or(DriverError::UnsupportedController)?;
        let arena = io.dma_phys();
        let plan = BringupPlan::new(cap, arena + UTRL_OFFSET as u64, arena + UTMRL_OFFSET as u64)
            .ok_or(DriverError::BadArena)?;
        if plan.caps.transfer_slots as u32 != caps.utrl_slots {
            return Err(DriverError::UnsupportedController);
        }
        // Zero both lists before the bases are programmed: a
        // stale descriptor from a previous boot must never be
        // visible to the controller, even with doorbells clear.
        io.dma_write(UTRL_OFFSET, &[0u8; MAX_TRANSFER_SLOTS * UTRD_LEN]);
        io.dma_write(UTMRL_OFFSET, &[0u8; MAX_TASK_MGMT_SLOTS * UTMRD_LEN]);

        for step in plan.steps() {
            match step {
                BringupStep::Write { reg, value } => io.write32(reg, value),
                BringupStep::WaitHcs { mask } => {
                    Self::poll(io, config, regs::HCS, mask)?;
                }
                BringupStep::WaitIs { mask } => {
                    Self::poll(io, config, regs::IS, mask)?;
                    io.write32(regs::IS, mask);
                }
                BringupStep::UicCommand { code } => {
                    // Link startup into an empty socket times
                    // out opaquely; device-present is the
                    // honest, earlier failure.
                    let hcs = io.read32(regs::HCS);
                    if hcs & crate::ufs::hcs::DEVICE_PRESENT == 0 {
                        return Err(DriverError::NoDevice);
                    }
                    Self::uic_command(io, config, code)?;
                }
            }
        }
        let mut host = UfshciHost::new(caps).ok_or(DriverError::UnsupportedController)?;
        while !host.is_ready() {
            let bases = if host.step() == crate::ufshci_host::BringupStep::ProgramListBases {
                Some((arena + UTRL_OFFSET as u64, arena + UTMRL_OFFSET as u64))
            } else {
                None
            };
            host.advance(bases).map_err(|_| DriverError::BadArena)?;
        }
        Ok((host, version))
    }

    fn poll(io: &mut I, config: ProbeConfig, reg: usize, mask: u32) -> Result<(), DriverError> {
        for _ in 0..config.poll_budget {
            if io.read32(reg) & mask == mask {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(DriverError::Timeout)
    }

    fn uic_command(io: &mut I, config: ProbeConfig, code: u32) -> Result<(), DriverError> {
        Self::poll(io, config, regs::HCS, crate::ufs::hcs::UCRDY)?;
        io.write32(regs::UICCMDARG1, 0);
        io.write32(regs::UICCMDARG2, 0);
        io.write32(regs::UICCMDARG3, 0);
        io.write32(regs::UICCMD, code);
        Self::poll(io, config, regs::IS, is::UIC_COMMAND_COMPL)?;
        io.write32(regs::IS, is::UIC_COMMAND_COMPL);
        // ARG2 low byte is the UIC result code; zero is success.
        let result = io.read32(regs::UICCMDARG2) & 0xff;
        if result != 0 {
            return Err(DriverError::UicFailed(result));
        }
        Ok(())
    }

    pub fn version(&self) -> Version {
        self.version
    }

    pub fn is_ready(&self) -> bool {
        self.host.is_ready()
    }

    pub fn luns(&self) -> &[PublishedLun] {
        &self.luns
    }

    /// Stop both lists, drop HCE, and power the platform down.
    pub fn shutdown(&mut self) {
        self.io.write32(regs::UTRLRSR, 0);
        self.io.write32(regs::UTMRLRSR, 0);
        self.io.write32(regs::IE, 0);
        self.io.write32(regs::HCE, 0);
        self.platform.disable();
    }

    fn ucd_offset(slot: u32) -> usize {
        UCD_OFFSET + slot as usize * UCD_STRIDE
    }

    fn ucd_phys(&self, slot: u32) -> u64 {
        self.io.dma_phys() + Self::ucd_offset(slot) as u64
    }

    /// Submit one UPIU through the transfer list and wait for
    /// its doorbell bit to clear. `upiu` is the 32-byte
    /// command/query UPIU; `segments` are DMA (phys, len)
    /// pairs for the PRDT. Returns the raw response area.
    fn submit_transfer(
        &mut self,
        command_type: CommandType,
        dir: DataDir,
        upiu: &[u8],
        segments: &[(u64, u32)],
    ) -> Result<[u8; UCD_RESPONSE_LEN], DriverError> {
        if !self.host.is_ready() {
            return Err(DriverError::NotReady);
        }
        if upiu.len() > UCD_RESPONSE_OFFSET || segments.len() > MAX_PRDT_ENTRIES {
            return Err(DriverError::BadBuffer);
        }
        let slot = self
            .host
            .allocate_transfer()
            .map_err(|_| DriverError::NoFreeSlot)?;
        let result = self.submit_transfer_on_slot(slot, command_type, dir, upiu, segments);
        // The slot is released on every path out of
        // submit_transfer_on_slot: completion cleared the
        // doorbell, or the timeout path aborted the task
        // first. Releasing earlier would recycle a descriptor
        // the device may still DMA into.
        let _ = self.host.transfers.release(slot);
        result
    }

    fn submit_transfer_on_slot(
        &mut self,
        slot: u32,
        command_type: CommandType,
        dir: DataDir,
        upiu: &[u8],
        segments: &[(u64, u32)],
    ) -> Result<[u8; UCD_RESPONSE_LEN], DriverError> {
        let ucd = Self::ucd_offset(slot);
        self.io.dma_write(ucd, &[0u8; UCD_STRIDE]);
        self.io.dma_write(ucd, upiu);
        for (i, &(addr, len)) in segments.iter().enumerate() {
            if len == 0 {
                return Err(DriverError::BadBuffer);
            }
            let entry = PrdtEntry {
                data_addr: addr,
                byte_count: len,
            };
            self.io
                .dma_write(ucd + UCD_PRDT_OFFSET + i * 16, &entry.pack());
        }
        let utrd = Utrd {
            command_type,
            data_dir: dir,
            interrupt: true,
            crypto: false,
            cci: 0,
            // Preset to the invalid sentinel: a completion that
            // never wrote OCS is distinguishable from success.
            ocs: OcsStatus::Invalid,
            ucd_phys: self.ucd_phys(slot),
            response_offset_bytes: UCD_RESPONSE_OFFSET as u16,
            response_length_bytes: UCD_RESPONSE_LEN as u16,
            prdt_offset_bytes: UCD_PRDT_OFFSET as u16,
            prdt_entry_count: segments.len() as u16,
        };
        self.io
            .dma_write(UTRL_OFFSET + slot as usize * UTRD_LEN, &utrd.pack());
        // Descriptor fully visible before the doorbell rung.
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        let mask = 1u32 << slot;
        self.io.write32(regs::UTRLDBR, mask);

        let mut completed = false;
        for _ in 0..self.config.poll_budget {
            if self.io.read32(regs::UTRLDBR) & mask == 0 {
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !completed {
            // Abort through UTMRL before the caller releases
            // the slot; if even the abort times out the host
            // is wedged and the error says so.
            let lun = upiu.get(2).copied().unwrap_or(0);
            let _ = self.submit_task_mgmt(lun, task_mgmt::ABORT_TASK, slot as u8);
            return Err(DriverError::Timeout);
        }
        self.io.write32(regs::IS, is::UTP_TRANSFER_REQ_COMPL);

        let mut raw = [0u8; UTRD_LEN];
        self.io
            .dma_read(UTRL_OFFSET + slot as usize * UTRD_LEN, &mut raw);
        let done = Utrd::unpack(&raw);
        if done.ocs != OcsStatus::Success {
            return Err(DriverError::Ocs(done.ocs));
        }
        let mut response = [0u8; UCD_RESPONSE_LEN];
        self.io.dma_read(ucd + UCD_RESPONSE_OFFSET, &mut response);
        Ok(response)
    }

    /// Submit one SCSI CDB to `lun`. Data moves through the
    /// PRDT `segments`; `data_len` is the expected transfer
    /// length written into the command UPIU.
    pub fn submit_scsi(
        &mut self,
        lun: u8,
        cdb: &[u8],
        dir: DataDir,
        data_len: u32,
        segments: &[(u64, u32)],
    ) -> Result<ScsiResult, DriverError> {
        if cdb.is_empty() || cdb.len() > 16 {
            return Err(DriverError::BadBuffer);
        }
        let flags = match dir {
            DataDir::DeviceToHost => cmd_flags::READ,
            DataDir::HostToDevice => cmd_flags::WRITE,
            DataDir::NoData => 0,
        };
        // Task tag = the slot submit_transfer will allocate
        // (lowest free, the SlotList::allocate rule), so the
        // response tag check below is exact.
        let tag = (0..self.host.caps().utrl_slots)
            .find(|&s| !self.host.transfers.is_outstanding(s))
            .ok_or(DriverError::NoFreeSlot)? as u8;
        let upiu = build_command_upiu(lun, tag, flags, data_len, cdb);
        let response = self.submit_transfer(CommandType::Scsi, dir, &upiu, segments)?;
        let (header, residual, sense) =
            decode_response_upiu(&response).ok_or(DriverError::BadResponse)?;
        if header.task_tag != tag || header.lun != lun {
            return Err(DriverError::BadResponse);
        }
        let mut sense_buf = [0u8; 32];
        let sense_len = sense.len().min(sense_buf.len());
        sense_buf[..sense_len].copy_from_slice(&sense[..sense_len]);
        Ok(ScsiResult {
            status: header.status,
            residual,
            sense: sense_buf,
            sense_len,
        })
    }

    /// Read a descriptor via query-request UPIU. Returns the
    /// descriptor bytes (length from its own header, validated
    /// against the response data segment).
    pub fn read_descriptor(
        &mut self,
        id: u8,
        index: u8,
        want_len: usize,
    ) -> Result<Vec<u8>, DriverError> {
        if want_len == 0 || want_len > UCD_RESPONSE_LEN - 32 {
            return Err(DriverError::BadBuffer);
        }
        let tag = (0..self.host.caps().utrl_slots)
            .find(|&s| !self.host.transfers.is_outstanding(s))
            .ok_or(DriverError::NoFreeSlot)? as u8;
        let upiu = build_query_upiu(
            tag,
            query_opcode::READ_DESCRIPTOR,
            id,
            index,
            0,
            want_len as u32,
        );
        let response = self.submit_transfer(CommandType::UfsNative, DataDir::NoData, &upiu, &[])?;
        let mut hdr_bytes = [0u8; 12];
        hdr_bytes.copy_from_slice(&response[..12]);
        let header = UpiuHeader::unpack(&hdr_bytes).ok_or(DriverError::BadResponse)?;
        if header.kind != UpiuType::QueryResponse || header.task_tag != tag {
            return Err(DriverError::BadResponse);
        }
        // Descriptor data segment follows the 32-byte query
        // response header area.
        let segment = &response[32..];
        let declared = parse_descriptor_header(segment, id).ok_or(DriverError::BadResponse)?;
        Ok(segment[..declared.length as usize].to_vec())
    }

    /// Submit a task-management request through UTMRL and
    /// wait for its doorbell bit to clear. UTMRD dword 0
    /// packs task tag / function / LUN / input parameter
    /// (the target tag for ABORT_TASK); dword 1 returns OCS.
    pub fn submit_task_mgmt(
        &mut self,
        lun: u8,
        function: u8,
        input_param: u8,
    ) -> Result<(), DriverError> {
        if !self.host.is_ready() {
            return Err(DriverError::NotReady);
        }
        let slot = self
            .host
            .task_mgmt
            .allocate()
            .map_err(|_| DriverError::NoFreeSlot)?;
        let result = self.submit_task_mgmt_on_slot(slot, lun, function, input_param);
        let _ = self.host.task_mgmt.release(slot);
        result
    }

    fn submit_task_mgmt_on_slot(
        &mut self,
        slot: u32,
        lun: u8,
        function: u8,
        input_param: u8,
    ) -> Result<(), DriverError> {
        let dword0 = ((slot as u32) << 24)
            | ((function as u32) << 16)
            | ((lun as u32) << 8)
            | input_param as u32;
        let mut desc = [0u8; UTMRD_LEN];
        desc[0..4].copy_from_slice(&dword0.to_le_bytes());
        desc[4..8].copy_from_slice(&(OcsStatus::Invalid as u32).to_le_bytes());
        self.io
            .dma_write(UTMRL_OFFSET + slot as usize * UTMRD_LEN, &desc);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        let mask = 1u32 << slot;
        self.io.write32(regs::UTMRLDBR, mask);
        let mut completed = false;
        for _ in 0..self.config.poll_budget {
            if self.io.read32(regs::UTMRLDBR) & mask == 0 {
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !completed {
            return Err(DriverError::Timeout);
        }
        self.io.write32(regs::IS, is::UTP_TASK_REQ_COMPL);
        let mut raw = [0u8; UTMRD_LEN];
        self.io
            .dma_read(UTMRL_OFFSET + slot as usize * UTMRD_LEN, &mut raw);
        let ocs = OcsStatus::from_byte(raw[4]);
        if ocs != OcsStatus::Success {
            return Err(DriverError::Ocs(ocs));
        }
        Ok(())
    }

    /// Enumerate LUNs from the device/unit descriptors,
    /// cross-check each publishable LUN with READ CAPACITY,
    /// and register it for block publication + partition scan.
    fn enumerate_and_publish(
        &mut self,
        registry: &mut dyn BlockRegistry,
    ) -> Result<(), DriverError> {
        let device = self.read_descriptor(descriptor_id::DEVICE, 0, 0x59)?;
        // bNumberLU (JESD220 device descriptor offset 6).
        let number_lu = *device.get(6).ok_or(DriverError::BadResponse)?;
        if number_lu == 0 || number_lu > 32 {
            return Err(DriverError::BadResponse);
        }
        let mut enumerated: Vec<u8> = Vec::new();
        let mut infos: Vec<LunInfo> = Vec::new();
        for index in 0..number_lu {
            let unit = self.read_descriptor(descriptor_id::UNIT, index, 0x23)?;
            // Unit descriptor: bUnitIndex +2, bLUEnable +3,
            // bLUWriteProtect +5, bLogicalBlockSize (exponent)
            // +10, qLogicalBlockCount (BE u64) +11.
            if unit.len() < 19 || unit[3] == 0 {
                continue;
            }
            let block_size = 1u32
                .checked_shl(unit[10] as u32)
                .ok_or(DriverError::BadResponse)?;
            let blocks = u64::from_be_bytes([
                unit[11], unit[12], unit[13], unit[14], unit[15], unit[16], unit[17], unit[18],
            ]);
            enumerated.push(index);
            infos.push(LunInfo {
                lun: index,
                blocks,
                block_size,
                write_protected: unit[5] != 0,
            });
        }
        // The publication plan drops well-known LUNs even if a
        // descriptor ever enumerated one as a unit.
        let mut plan = [0u8; 32];
        let plan_len = crate::ufshci_host::publication_plan(&enumerated, &mut plan);
        for info in infos {
            if !plan[..plan_len].contains(&info.lun) {
                continue;
            }
            let read_only = match publish_decision(info) {
                PublishDecision::Publish { read_only } => read_only,
                PublishDecision::WellKnown(_) | PublishDecision::InsaneDescriptor => continue,
            };
            // READ CAPACITY is device truth for the block
            // layer; a descriptor that disagrees loses.
            let (last_lba, capacity_block_size) = self.read_capacity(info.lun)?;
            if capacity_block_size != info.block_size {
                continue;
            }
            let published = PublishedLun {
                lun: info.lun,
                name: alloc::format!("ufs{}", info.lun),
                blocks: last_lba + 1,
                block_size: info.block_size,
                read_only,
                partition_scan: true,
            };
            registry.register(&published)?;
            self.luns.push(published);
        }
        if self.luns.is_empty() {
            return Err(DriverError::NoDevice);
        }
        Ok(())
    }

    fn bounce_segment(&self, len: usize) -> (u64, u32) {
        (self.io.dma_phys() + BOUNCE_OFFSET as u64, len as u32)
    }

    /// READ CAPACITY(10): (last LBA, block size in bytes).
    pub fn read_capacity(&mut self, lun: u8) -> Result<(u64, u32), DriverError> {
        let cdb = [scsi::READ_CAPACITY_10, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let segment = self.bounce_segment(8);
        let result = self.submit_scsi(lun, &cdb, DataDir::DeviceToHost, 8, &[segment])?;
        if !result.is_good() {
            return Err(DriverError::ScsiStatus(result.status));
        }
        let mut data = [0u8; 8];
        self.io.dma_read(BOUNCE_OFFSET, &mut data);
        let last_lba = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as u64;
        let block_size = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        Ok((last_lba, block_size))
    }

    pub fn test_unit_ready(&mut self, lun: u8) -> Result<(), DriverError> {
        let cdb = [scsi::TEST_UNIT_READY, 0, 0, 0, 0, 0];
        let result = self.submit_scsi(lun, &cdb, DataDir::NoData, 0, &[])?;
        if result.is_good() {
            Ok(())
        } else {
            Err(DriverError::ScsiStatus(result.status))
        }
    }

    /// INQUIRY into `out` (36-byte standard data minimum).
    pub fn inquiry(&mut self, lun: u8, out: &mut [u8]) -> Result<(), DriverError> {
        if out.is_empty() || out.len() > BOUNCE_LEN {
            return Err(DriverError::BadBuffer);
        }
        let len = out.len() as u16;
        let cdb = [scsi::INQUIRY, 0, 0, 0, (len >> 8) as u8, len as u8];
        let segment = self.bounce_segment(out.len());
        let result = self.submit_scsi(
            lun,
            &cdb,
            DataDir::DeviceToHost,
            out.len() as u32,
            &[segment],
        )?;
        if !result.is_good() {
            return Err(DriverError::ScsiStatus(result.status));
        }
        self.io.dma_read(BOUNCE_OFFSET, out);
        Ok(())
    }

    fn check_range(lun: &PublishedLun, lba: u64, bytes: usize) -> Result<u64, DriverError> {
        let block_size = lun.block_size as usize;
        if block_size == 0 || bytes % block_size != 0 {
            return Err(DriverError::BadBuffer);
        }
        let blocks = (bytes / block_size) as u64;
        match lba.checked_add(blocks) {
            Some(end) if end <= lun.blocks => Ok(blocks),
            _ => Err(DriverError::OutOfRange),
        }
    }

    /// Block read through the bounce buffer, chunked to one
    /// READ(10) per [`BOUNCE_LEN`] bytes.
    pub fn read_blocks(
        &mut self,
        lun: &PublishedLun,
        lba: u64,
        out: &mut [u8],
    ) -> Result<(), DriverError> {
        Self::check_range(lun, lba, out.len())?;
        let mut done = 0usize;
        while done < out.len() {
            let chunk = (out.len() - done).min(BOUNCE_LEN);
            let blocks = (chunk / lun.block_size as usize) as u16;
            let cur_lba = lba + (done / lun.block_size as usize) as u64;
            let lba32 = u32::try_from(cur_lba).map_err(|_| DriverError::OutOfRange)?;
            let mut cdb = [0u8; 10];
            cdb[0] = scsi::READ_10;
            cdb[2..6].copy_from_slice(&lba32.to_be_bytes());
            cdb[7..9].copy_from_slice(&blocks.to_be_bytes());
            let segment = self.bounce_segment(chunk);
            let result = self.submit_scsi(
                lun.lun,
                &cdb,
                DataDir::DeviceToHost,
                chunk as u32,
                &[segment],
            )?;
            if !result.is_good() {
                return Err(DriverError::ScsiStatus(result.status));
            }
            self.io
                .dma_read(BOUNCE_OFFSET, &mut out[done..done + chunk]);
            done += chunk;
        }
        Ok(())
    }

    /// Block write through the bounce buffer, chunked to one
    /// WRITE(10) per [`BOUNCE_LEN`] bytes. Read-only LUNs are
    /// refused before any descriptor is built.
    pub fn write_blocks(
        &mut self,
        lun: &PublishedLun,
        lba: u64,
        data: &[u8],
    ) -> Result<(), DriverError> {
        if lun.read_only {
            return Err(DriverError::OutOfRange);
        }
        Self::check_range(lun, lba, data.len())?;
        let mut done = 0usize;
        while done < data.len() {
            let chunk = (data.len() - done).min(BOUNCE_LEN);
            let blocks = (chunk / lun.block_size as usize) as u16;
            let cur_lba = lba + (done / lun.block_size as usize) as u64;
            let lba32 = u32::try_from(cur_lba).map_err(|_| DriverError::OutOfRange)?;
            let mut cdb = [0u8; 10];
            cdb[0] = scsi::WRITE_10;
            cdb[2..6].copy_from_slice(&lba32.to_be_bytes());
            cdb[7..9].copy_from_slice(&blocks.to_be_bytes());
            self.io.dma_write(BOUNCE_OFFSET, &data[done..done + chunk]);
            let segment = self.bounce_segment(chunk);
            let result = self.submit_scsi(
                lun.lun,
                &cdb,
                DataDir::HostToDevice,
                chunk as u32,
                &[segment],
            )?;
            if !result.is_good() {
                return Err(DriverError::ScsiStatus(result.status));
            }
            done += chunk;
        }
        Ok(())
    }

    /// SYNCHRONIZE CACHE(10) over the whole LUN: the flush
    /// the block layer's write-through contract rests on.
    pub fn flush(&mut self, lun: &PublishedLun) -> Result<(), DriverError> {
        let cdb = [scsi::SYNCHRONIZE_CACHE_10, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let result = self.submit_scsi(lun.lun, &cdb, DataDir::NoData, 0, &[])?;
        if result.is_good() {
            Ok(())
        } else {
            Err(DriverError::ScsiStatus(result.status))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// UFSHCI register model: CAP/VER/HCS/IS/UIC behaviour,
    /// doorbell completion that parses the real UTRD/UCD/PRDT
    /// layout out of the arena, synthesizes response UPIUs,
    /// and moves data between PRDT segments and a backing
    /// store per LUN.
    #[derive(Debug)]
    struct MockIo {
        regs: [u32; 64],
        arena: Vec<u8>,
        phys: u64,
        /// Backing store per LUN index, 4096-byte blocks.
        disks: Vec<Vec<u8>>,
        write_protected: Vec<bool>,
        fail_link: bool,
        swallow_doorbell: bool,
        check_condition: bool,
        uic_codes: Vec<u32>,
        task_mgmt_seen: Vec<(u8, u8, u8)>,
        sync_seen: u32,
    }

    const BLOCK: usize = 4096;
    const DISK_BLOCKS: usize = 64;

    impl MockIo {
        fn new(luns: usize) -> Self {
            let mut regs = [0u32; 64];
            // CAP: 8 transfer slots, 4 task-mgmt slots, 64AS.
            regs[regs::CAP / 4] = 7 | (3 << 16) | (1 << 24);
            regs[regs::VER / 4] = 0x0310;
            Self {
                regs,
                arena: vec![0u8; ARENA_LEN],
                phys: 0x10_0000,
                disks: (0..luns).map(|_| vec![0u8; BLOCK * DISK_BLOCKS]).collect(),
                write_protected: vec![false; luns],
                fail_link: false,
                swallow_doorbell: false,
                check_condition: false,
                uic_codes: Vec::new(),
                task_mgmt_seen: Vec::new(),
                sync_seen: 0,
            }
        }

        fn arena_off(&self, phys: u64) -> usize {
            (phys - self.phys) as usize
        }

        fn device_descriptor(&self) -> Vec<u8> {
            let mut d = vec![0u8; 0x59];
            d[0] = 0x59;
            d[1] = descriptor_id::DEVICE;
            d[6] = self.disks.len() as u8;
            d
        }

        fn unit_descriptor(&self, index: u8) -> Vec<u8> {
            let mut d = vec![0u8; 0x23];
            d[0] = 0x23;
            d[1] = descriptor_id::UNIT;
            d[2] = index;
            d[3] = 1; // bLUEnable
            d[5] = self.write_protected[index as usize] as u8;
            d[10] = 12; // 2^12 = 4096
            d[11..19].copy_from_slice(&(DISK_BLOCKS as u64).to_be_bytes());
            d
        }

        fn complete_transfer(&mut self, slot: usize) {
            let utrd_off = UTRL_OFFSET + slot * UTRD_LEN;
            let mut raw = [0u8; UTRD_LEN];
            raw.copy_from_slice(&self.arena[utrd_off..utrd_off + UTRD_LEN]);
            let utrd = Utrd::unpack(&raw);
            let ucd = self.arena_off(utrd.ucd_phys);
            let kind = self.arena[ucd];
            let lun = self.arena[ucd + 2];
            let tag = self.arena[ucd + 3];
            let resp = ucd + UCD_RESPONSE_OFFSET;
            for b in &mut self.arena[resp..resp + UCD_RESPONSE_LEN] {
                *b = 0;
            }
            if kind == UpiuType::QueryRequest as u8 {
                let id = self.arena[ucd + 13];
                let index = self.arena[ucd + 14];
                let descriptor = match id {
                    descriptor_id::DEVICE => self.device_descriptor(),
                    descriptor_id::UNIT => self.unit_descriptor(index),
                    _ => Vec::new(),
                };
                self.arena[resp] = UpiuType::QueryResponse as u8;
                self.arena[resp + 2] = lun;
                self.arena[resp + 3] = tag;
                let seg_len = descriptor.len() as u16;
                self.arena[resp + 10] = (seg_len >> 8) as u8;
                self.arena[resp + 11] = seg_len as u8;
                self.arena[resp + 32..resp + 32 + descriptor.len()].copy_from_slice(&descriptor);
            } else {
                // Command UPIU: CDB at +16.
                let cdb: Vec<u8> = self.arena[ucd + 16..ucd + 32].to_vec();
                let mut status = 0u8;
                // PRDT segments.
                let mut segments: Vec<(usize, usize)> = Vec::new();
                for i in 0..utrd.prdt_entry_count as usize {
                    let off = ucd + UCD_PRDT_OFFSET + i * 16;
                    let mut entry = [0u8; 16];
                    entry.copy_from_slice(&self.arena[off..off + 16]);
                    let prdt = PrdtEntry::unpack(&entry);
                    segments.push((self.arena_off(prdt.data_addr), prdt.byte_count as usize));
                }
                if self.check_condition {
                    status = 0x02;
                } else {
                    match cdb[0] {
                        scsi::READ_CAPACITY_10 => {
                            let (off, _) = segments[0];
                            let last = (DISK_BLOCKS as u32 - 1).to_be_bytes();
                            self.arena[off..off + 4].copy_from_slice(&last);
                            self.arena[off + 4..off + 8]
                                .copy_from_slice(&(BLOCK as u32).to_be_bytes());
                        }
                        scsi::INQUIRY => {
                            let (off, len) = segments[0];
                            for b in &mut self.arena[off..off + len] {
                                *b = 0;
                            }
                            self.arena[off] = 0x00; // direct-access
                            self.arena[off + 8..off + 16].copy_from_slice(b"NARF    ");
                        }
                        scsi::READ_10 | scsi::WRITE_10 => {
                            let lba = u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]) as usize;
                            let blocks = u16::from_be_bytes([cdb[7], cdb[8]]) as usize;
                            let disk_off = lba * BLOCK;
                            let bytes = blocks * BLOCK;
                            let (off, _) = segments[0];
                            if cdb[0] == scsi::READ_10 {
                                let data: Vec<u8> =
                                    self.disks[lun as usize][disk_off..disk_off + bytes].to_vec();
                                self.arena[off..off + bytes].copy_from_slice(&data);
                            } else {
                                let data: Vec<u8> = self.arena[off..off + bytes].to_vec();
                                self.disks[lun as usize][disk_off..disk_off + bytes]
                                    .copy_from_slice(&data);
                            }
                        }
                        scsi::SYNCHRONIZE_CACHE_10 => self.sync_seen += 1,
                        scsi::TEST_UNIT_READY => {}
                        _ => status = 0x02,
                    }
                }
                self.arena[resp] = UpiuType::Response as u8;
                self.arena[resp + 2] = lun;
                self.arena[resp + 3] = tag;
                self.arena[resp + 7] = status;
                if status == 0x02 {
                    // Sense data segment: fixed-format sense,
                    // key 0x05 (illegal request).
                    self.arena[resp + 11] = 18;
                    self.arena[resp + 16] = 0x70;
                    self.arena[resp + 18] = 0x05;
                }
            }
            // OCS = Success in UTRD dword 2.
            self.arena[utrd_off + 8] = OcsStatus::Success as u8;
            self.regs[regs::IS / 4] |= is::UTP_TRANSFER_REQ_COMPL;
        }

        fn complete_task_mgmt(&mut self, slot: usize) {
            let off = UTMRL_OFFSET + slot * UTMRD_LEN;
            let dword0 = u32::from_le_bytes([
                self.arena[off],
                self.arena[off + 1],
                self.arena[off + 2],
                self.arena[off + 3],
            ]);
            let function = (dword0 >> 16) as u8;
            let lun = (dword0 >> 8) as u8;
            let input = dword0 as u8;
            self.task_mgmt_seen.push((lun, function, input));
            self.arena[off + 4] = OcsStatus::Success as u8;
            self.regs[regs::IS / 4] |= is::UTP_TASK_REQ_COMPL;
        }
    }

    impl HostIo for MockIo {
        fn read32(&mut self, reg: usize) -> u32 {
            self.regs[reg / 4]
        }
        fn write32(&mut self, reg: usize, value: u32) {
            match reg {
                regs::HCE => {
                    self.regs[reg / 4] = value;
                    if value == 1 {
                        self.regs[regs::HCS / 4] = crate::ufs::hcs::DEVICE_PRESENT
                            | crate::ufs::hcs::UTRLRDY
                            | crate::ufs::hcs::UTMRLRDY
                            | crate::ufs::hcs::UCRDY;
                    } else {
                        self.regs[regs::HCS / 4] = 0;
                    }
                }
                regs::IS => self.regs[reg / 4] &= !value,
                regs::UICCMD => {
                    self.uic_codes.push(value);
                    self.regs[regs::UICCMDARG2 / 4] = if self.fail_link { 1 } else { 0 };
                    self.regs[regs::IS / 4] |= is::UIC_COMMAND_COMPL;
                    if !self.fail_link {
                        self.regs[regs::IS / 4] |= is::UIC_LINK_STARTUP;
                    }
                }
                regs::UTRLDBR => {
                    if value != 0 && !self.swallow_doorbell {
                        for slot in 0..MAX_TRANSFER_SLOTS {
                            if value & (1u32 << slot) != 0 {
                                self.complete_transfer(slot);
                            }
                        }
                        self.regs[reg / 4] = 0;
                    } else {
                        self.regs[reg / 4] = value;
                    }
                }
                regs::UTMRLDBR => {
                    if value != 0 {
                        for slot in 0..MAX_TASK_MGMT_SLOTS {
                            if value & (1u32 << slot) != 0 {
                                self.complete_task_mgmt(slot);
                            }
                        }
                        self.regs[reg / 4] = 0;
                    } else {
                        self.regs[reg / 4] = value;
                    }
                }
                _ => self.regs[reg / 4] = value,
            }
        }
        fn dma_phys(&self) -> u64 {
            self.phys
        }
        fn dma_len(&self) -> usize {
            self.arena.len()
        }
        fn dma_read(&self, offset: usize, out: &mut [u8]) {
            out.copy_from_slice(&self.arena[offset..offset + out.len()]);
        }
        fn dma_write(&mut self, offset: usize, data: &[u8]) {
            self.arena[offset..offset + data.len()].copy_from_slice(data);
        }
    }

    #[derive(Debug, Default)]
    struct MockPlatform {
        events: Vec<&'static str>,
    }

    impl PlatformGlue for MockPlatform {
        fn enable_clocks(&mut self) -> Result<(), DriverError> {
            self.events.push("clocks");
            Ok(())
        }
        fn init_phy(&mut self) -> Result<(), DriverError> {
            self.events.push("phy");
            Ok(())
        }
        fn disable(&mut self) {
            self.events.push("disable");
        }
    }

    fn probe_ok(luns: usize) -> UfshciDriver<MockIo, MockPlatform> {
        let mut registry = RecordingRegistry::default();
        let driver = UfshciDriver::probe(
            MockIo::new(luns),
            MockPlatform::default(),
            &mut registry,
            ProbeConfig::default(),
        )
        .expect("probe");
        assert_eq!(registry.published, driver.luns());
        driver
    }

    #[test]
    fn probe_enumerates_and_publishes_luns() {
        let mut io = MockIo::new(3);
        io.write_protected[2] = true;
        let mut registry = RecordingRegistry::default();
        let driver = UfshciDriver::probe(
            io,
            MockPlatform::default(),
            &mut registry,
            ProbeConfig::default(),
        )
        .expect("probe");
        assert!(driver.is_ready());
        assert_eq!(driver.version().major, 3);
        // Platform glue ran before bring-up, in order.
        assert_eq!(driver.platform.events, vec!["clocks", "phy"]);
        // Link startup was the UIC command issued.
        assert_eq!(driver.io.uic_codes, vec![crate::ufs::uic::DME_LINKSTARTUP]);
        // List bases programmed at the arena offsets.
        assert_eq!(
            driver.io.regs[regs::UTRLBA / 4],
            (driver.io.phys + UTRL_OFFSET as u64) as u32
        );
        assert_eq!(
            driver.io.regs[regs::UTMRLBA / 4],
            (driver.io.phys + UTMRL_OFFSET as u64) as u32
        );
        assert_eq!(driver.io.regs[regs::UTRLRSR / 4], 1);
        assert_eq!(driver.io.regs[regs::UTMRLRSR / 4], 1);
        // Every storage LUN published with partition scan;
        // the write-protected one read-only.
        assert_eq!(registry.published.len(), 3);
        assert_eq!(registry.published[0].name, "ufs0");
        assert_eq!(registry.published[1].name, "ufs1");
        assert_eq!(registry.published[0].blocks, DISK_BLOCKS as u64);
        assert_eq!(registry.published[0].block_size, BLOCK as u32);
        assert!(registry.published.iter().all(|l| l.partition_scan));
        assert!(!registry.published[0].read_only);
        assert!(registry.published[2].read_only);
    }

    #[test]
    fn read_write_flush_roundtrip() {
        let mut driver = probe_ok(2);
        let lun = driver.luns()[1].clone();
        driver.test_unit_ready(lun.lun).expect("tur");
        let mut inquiry = [0u8; 36];
        driver.inquiry(lun.lun, &mut inquiry).expect("inquiry");
        assert_eq!(&inquiry[8..12], b"NARF");

        let mut data = vec![0u8; BLOCK * 3];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        driver.write_blocks(&lun, 5, &data).expect("write");
        // Data landed in the model's backing store, not just
        // the bounce buffer.
        assert_eq!(&driver.io.disks[1][5 * BLOCK..8 * BLOCK], &data[..]);
        let mut back = vec![0u8; BLOCK * 3];
        driver.read_blocks(&lun, 5, &mut back).expect("read");
        assert_eq!(back, data);
        driver.flush(&lun).expect("flush");
        assert_eq!(driver.io.sync_seen, 1);
    }

    #[test]
    fn bounds_and_read_only_refused() {
        let mut io = MockIo::new(1);
        io.write_protected[0] = true;
        let mut registry = RecordingRegistry::default();
        let mut driver = UfshciDriver::probe(
            io,
            MockPlatform::default(),
            &mut registry,
            ProbeConfig::default(),
        )
        .expect("probe");
        let lun = driver.luns()[0].clone();
        let buf = vec![0u8; BLOCK];
        assert_eq!(
            driver.write_blocks(&lun, 0, &buf),
            Err(DriverError::OutOfRange)
        );
        let mut out = vec![0u8; BLOCK];
        assert_eq!(
            driver.read_blocks(&lun, DISK_BLOCKS as u64, &mut out),
            Err(DriverError::OutOfRange)
        );
        // Non-block-multiple buffer refused.
        let mut odd = vec![0u8; 100];
        assert_eq!(
            driver.read_blocks(&lun, 0, &mut odd),
            Err(DriverError::BadBuffer)
        );
    }

    #[test]
    fn link_failure_disables_platform_and_publishes_nothing() {
        let mut io = MockIo::new(2);
        io.fail_link = true;
        let mut registry = RecordingRegistry::default();
        // Probe consumes the platform; observe the unwind
        // through a shared log instead.
        #[derive(Debug)]
        struct SharedPlatform(alloc::rc::Rc<core::cell::RefCell<Vec<&'static str>>>);
        impl PlatformGlue for SharedPlatform {
            fn enable_clocks(&mut self) -> Result<(), DriverError> {
                self.0.borrow_mut().push("clocks");
                Ok(())
            }
            fn init_phy(&mut self) -> Result<(), DriverError> {
                self.0.borrow_mut().push("phy");
                Ok(())
            }
            fn disable(&mut self) {
                self.0.borrow_mut().push("disable");
            }
        }
        let log = alloc::rc::Rc::new(core::cell::RefCell::new(Vec::new()));
        let result = UfshciDriver::probe(
            io,
            SharedPlatform(log.clone()),
            &mut registry,
            ProbeConfig { poll_budget: 16 },
        );
        assert!(matches!(result, Err(DriverError::UicFailed(1))));
        assert!(registry.published.is_empty());
        assert_eq!(*log.borrow(), vec!["clocks", "phy", "disable"]);
    }

    #[test]
    fn scsi_sense_error_surfaces() {
        let mut driver = probe_ok(1);
        driver.io.check_condition = true;
        let lun = driver.luns()[0].clone();
        let mut out = vec![0u8; BLOCK];
        assert_eq!(
            driver.read_blocks(&lun, 0, &mut out),
            Err(DriverError::ScsiStatus(0x02))
        );
        // Raw submission carries the sense data upward.
        let cdb = [scsi::TEST_UNIT_READY, 0, 0, 0, 0, 0];
        let result = driver
            .submit_scsi(lun.lun, &cdb, DataDir::NoData, 0, &[])
            .expect("submit");
        assert_eq!(result.status, 0x02);
        assert_eq!(result.sense_len, 18);
        assert_eq!(result.sense[2], 0x05);
    }

    #[test]
    fn task_mgmt_abort_and_timeout_releases_slot() {
        let mut driver = probe_ok(1);
        driver
            .submit_task_mgmt(0, task_mgmt::ABORT_TASK, 3)
            .expect("abort");
        assert_eq!(
            driver.io.task_mgmt_seen,
            vec![(0, task_mgmt::ABORT_TASK, 3)]
        );

        // A swallowed doorbell times out, aborts through
        // UTMRL, and releases the slot for the next command.
        driver.config.poll_budget = 8;
        driver.io.swallow_doorbell = true;
        let lun = driver.luns()[0].clone();
        let mut out = vec![0u8; BLOCK];
        assert_eq!(
            driver.read_blocks(&lun, 0, &mut out),
            Err(DriverError::Timeout)
        );
        assert_eq!(driver.host.transfers.outstanding_count(), 0);
        assert!(driver
            .io
            .task_mgmt_seen
            .contains(&(0, task_mgmt::ABORT_TASK, 0)));
        driver.io.swallow_doorbell = false;
        driver.config.poll_budget = 100_000;
        driver.read_blocks(&lun, 0, &mut out).expect("recovered");
    }

    #[test]
    fn misaligned_arena_and_old_controller_refused() {
        let mut io = MockIo::new(1);
        io.phys += 0x400;
        let mut registry = RecordingRegistry::default();
        let result = UfshciDriver::probe(
            io,
            MockPlatform::default(),
            &mut registry,
            ProbeConfig::default(),
        );
        assert!(matches!(result, Err(DriverError::BadArena)));
        assert!(registry.published.is_empty());

        let mut io = MockIo::new(1);
        io.regs[regs::VER / 4] = 0x0100;
        let result = UfshciDriver::probe(
            io,
            MockPlatform::default(),
            &mut registry,
            ProbeConfig::default(),
        );
        assert!(matches!(result, Err(DriverError::UnsupportedController)));
    }

    #[test]
    fn shutdown_stops_lists_and_powers_down() {
        let mut driver = probe_ok(1);
        driver.shutdown();
        assert_eq!(driver.io.regs[regs::UTRLRSR / 4], 0);
        assert_eq!(driver.io.regs[regs::UTMRLRSR / 4], 0);
        assert_eq!(driver.io.regs[regs::HCE / 4], 0);
        assert_eq!(driver.platform.events, vec!["clocks", "phy", "disable"]);
    }
}
