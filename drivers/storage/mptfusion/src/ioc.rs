// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 1999-2008 LSI Corporation
// Linux sources for this file:
// - drivers/message/fusion/mptbase.c (MakeIocReady, KickStart,
//   mpt_diag_reset, mpt_downloadboot, SendIocReset, GetIocFacts,
//   GetPortFacts, SendIocInit, SendPortEnable, mpt_handshake_req_reply_wait,
//   mpt_send_handshake_request) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptbase.c
// Modified 2026-12-24: rewritten in Rust for NARF; waits go through a trait so
// that tests need not sit them out, and sizes in a firmware image are checked.
// Linux kernel credits: see LICENSES.md.

//! The I/O controller below its message queues: the doorbell, resets, loading
//! firmware, and the handshakes that bring it up. The caller sees to it that
//! only one of these goes on at a time.

use alloc::boxed::Box;
use core::fmt::Write as _;

use narf_io::DmaBuffer;
use narf_lib::sync::IrqSafeSpinLock;

use crate::mpi::{self, db, diag, func, int, reg, Facts, Fields, FwImage, Init, PortFacts};
use crate::mpi::{Reply, Request, SgeFormat};

/// The adapter's registers, its bus configuration, and the time that passes
/// at it. The PCI function in production, a device model in the tests.
pub trait Regs: Send + Sync {
    fn read32(&self, off: u64) -> u32;
    fn write32(&self, off: u64, val: u32);
    /// The registers through the port BAR, for loading firmware: all ones and
    /// no effect without one.
    fn port_read32(&self, off: u64) -> u32;
    fn port_write32(&self, off: u64, val: u32);
    /// Whether the function answers to its ports.
    fn decode_ports(&self, on: bool);
    /// Whether the function may access memory.
    fn bus_master(&self, on: bool);
    /// Keep the bus configuration, which a power loss takes.
    fn save(&self);
    fn restore(&self);
    /// Wait until `done`, at most `ms`. Process context, no spinlock held.
    fn wait(&self, ms: u64, done: &mut dyn FnMut() -> bool) -> bool {
        narf_scheduler::responsive_spin_until(done, narf_time::Deadline::after_ms(ms))
    }
}

/// One supported chip.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Model {
    pub device: u16,
    pub name: &'static str,
    /// Serial attached SCSI, not parallel.
    pub sas: bool,
}

pub const DEV_53C1030: u16 = 0x0030;
pub const DEV_53C1035: u16 = 0x0040;
pub const DEV_SAS1064: u16 = 0x0050;
pub const DEV_SAS1064E: u16 = 0x0056;
pub const DEV_SAS1068: u16 = 0x0054;
pub const DEV_SAS1068E: u16 = 0x0058;
pub const DEV_SAS1068_820XELP: u16 = 0x0059;
pub const DEV_SAS1078: u16 = 0x0062;

const fn model(device: u16, name: &'static str, sas: bool) -> Model {
    Model { device, name, sas }
}

pub const MODELS: [Model; 8] = [
    model(DEV_53C1030, "LSI53C1030", false),
    model(DEV_53C1035, "LSI53C1035", false),
    model(DEV_SAS1064, "LSISAS1064", true),
    model(DEV_SAS1068, "LSISAS1068", true),
    model(DEV_SAS1064E, "LSISAS1064E", true),
    model(DEV_SAS1068E, "LSISAS1068E", true),
    model(DEV_SAS1068_820XELP, "LSISAS1068 820XELP", true),
    model(DEV_SAS1078, "LSISAS1078", true),
];

impl Model {
    /// Its port decoding has to stay off but for loading firmware
    /// (`errata_flag_1064`).
    pub fn ports_off(&self) -> bool {
        matches!(self.device, DEV_SAS1064 | DEV_SAS1068)
    }
    /// After a power loss its doorbell says ready before the firmware is.
    pub fn stale_doorbell(&self) -> bool {
        matches!(self.device, DEV_SAS1064E | DEV_SAS1068E)
    }
    pub fn is_1078(&self) -> bool {
        self.device == DEV_SAS1078
    }
}

/// Why the controller could not be brought up.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IocError {
    /// It no longer answers on the bus.
    Gone,
    /// Another PCI device runs it.
    Peer,
    /// It did not take part in a handshake.
    Handshake,
    /// It did not become ready, or operational.
    NotReady,
    /// The diagnostic reset failed.
    Diagnostic,
    /// Its firmware could not be loaded, or read for that.
    Firmware,
    /// It describes itself in a way the driver cannot work with.
    Facts,
    NoMemory,
}

/// One I/O controller.
pub struct Ioc {
    pub regs: Box<dyn Regs>,
    pub model: Model,
    pub fmt: SgeFormat,
    facts: IrqSafeSpinLock<Facts>,
    port: IrqSafeSpinLock<PortFacts>,
    /// Set once there are frames for it to use.
    init: IrqSafeSpinLock<Option<Init>>,
}

impl core::fmt::Debug for Ioc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ioc")
            .field("model", &self.model)
            .field("facts", &self.facts())
            .finish_non_exhaustive()
    }
}

impl Ioc {
    pub fn new(regs: Box<dyn Regs>, model: Model, wide: bool) -> Self {
        Self {
            regs,
            model,
            fmt: SgeFormat {
                wide,
                errata_36g: model.is_1078(),
            },
            facts: IrqSafeSpinLock::new(Facts::default()),
            port: IrqSafeSpinLock::new(PortFacts::default()),
            init: IrqSafeSpinLock::new(None),
        }
    }

    pub fn facts(&self) -> Facts {
        *self.facts.lock()
    }
    pub fn port(&self) -> PortFacts {
        *self.port.lock()
    }
    /// What the event stream said about itself.
    pub fn set_events_on(&self, on: bool) {
        self.facts.lock().events_on = on;
    }
    pub fn set_init(&self, init: Init) {
        *self.init.lock() = Some(init);
    }

    fn sleep(&self, ms: u64) {
        self.regs.wait(ms, &mut || false);
    }

    pub fn doorbell(&self) -> u32 {
        self.regs.read32(reg::DOORBELL)
    }

    /// Its state: one of `db::{RESET, READY, OPERATIONAL, FAULT}`.
    pub fn state(&self) -> u32 {
        self.doorbell() & db::STATE
    }

    fn wait_state(&self, ms: u64, want: &[u32]) -> bool {
        self.regs.wait(ms, &mut || want.contains(&self.state()))
    }

    /// Mask all interrupts and drop what is pending of the doorbell's.
    pub fn quiet(&self) {
        self.regs.write32(reg::INT_MASK, int::MASK_ALL);
        self.regs.write32(reg::INT_STATUS, 0);
    }

    // ── the doorbell ──────────────────────────────────────────────

    fn wait_ack(&self) -> Result<(), IocError> {
        let taken = || self.regs.read32(reg::INT_STATUS) & int::IOP_DOORBELL == 0;
        if self.regs.wait(5_000, &mut { taken }) {
            Ok(())
        } else {
            Err(IocError::Handshake)
        }
    }

    fn wait_int(&self, ms: u64) -> Result<(), IocError> {
        let rang = || self.regs.read32(reg::INT_STATUS) & int::DOORBELL != 0;
        if self.regs.wait(ms, &mut { rang }) {
            Ok(())
        } else {
            Err(IocError::Handshake)
        }
    }

    /// Pass `r` through the doorbell.
    fn push(&self, r: &Request) -> Result<(), IocError> {
        let b = r.as_bytes();
        self.regs.write32(reg::INT_STATUS, 0);
        self.regs.write32(
            reg::DOORBELL,
            u32::from(func::HANDSHAKE) << db::FUNCTION_SHIFT
                | ((b.len() / 4) as u32) << db::DWORDS_SHIFT,
        );
        self.wait_int(5_000)?;
        if self.doorbell() & db::ACTIVE == 0 {
            return Err(IocError::Handshake);
        }
        self.regs.write32(reg::INT_STATUS, 0);
        self.wait_ack()?;
        for off in (0..b.len()).step_by(4) {
            self.regs.write32(reg::DOORBELL, b.word(off));
            self.wait_ack()?;
        }
        Ok(())
    }

    /// Exchange a request and its reply over the doorbell, giving the IOC
    /// `ms` to come up with the answer.
    pub fn handshake(&self, r: &Request, ms: u64) -> Result<Reply, IocError> {
        self.push(r)?;
        let mut reply = Reply::EMPTY;
        let half = |i: usize, reply: &mut Reply| {
            let v = (self.doorbell() & db::DATA) as u16;
            if let Some(to) = reply.0.get_mut(i * 2..i * 2 + 2) {
                to.copy_from_slice(&v.to_le_bytes());
            }
            self.regs.write32(reg::INT_STATUS, 0);
        };
        self.wait_int(ms)?;
        half(0, &mut reply);
        self.wait_int(5_000)?;
        half(1, &mut reply);
        for i in 2..usize::from(reply.msg_length()) * 2 {
            self.wait_int(5_000)?;
            half(i, &mut reply);
        }
        self.wait_int(5_000)?;
        self.regs.write32(reg::INT_STATUS, 0);
        Ok(reply)
    }

    /// Send a request whose answer comes through the reply queue.
    pub fn send_by_doorbell(&self, r: &Request) -> Result<(), IocError> {
        self.push(r)?;
        let done = self.wait_int(10_000);
        self.regs.write32(reg::INT_STATUS, 0);
        done
    }

    /// Reset the message unit or the I/O unit, and wait until it is ready.
    pub fn send_reset(&self, function: u8) -> Result<(), IocError> {
        self.regs
            .write32(reg::DOORBELL, u32::from(function) << db::FUNCTION_SHIFT);
        self.wait_ack()?;
        if !self.wait_state(15_000, &[db::READY]) {
            return Err(IocError::NotReady);
        }
        self.set_events_on(false);
        Ok(())
    }

    // ── resets ────────────────────────────────────────────────────

    fn write_keys(&self) {
        self.regs.write32(reg::WRITE_SEQUENCE, 0xFF);
        for key in diag::KEYS {
            self.regs.write32(reg::WRITE_SEQUENCE, key);
        }
    }

    fn diagnostic(&self) -> u32 {
        self.regs.read32(reg::DIAGNOSTIC)
    }

    /// Make the diagnostic register writable. Returns what it holds.
    fn unlock_diagnostic(&self) -> Option<u32> {
        let open = |v: u32| v & diag::WRITE_ENABLED != 0;
        for _ in 0..20 {
            if open(self.diagnostic()) {
                break;
            }
            self.write_keys();
            self.regs.wait(100, &mut || open(self.diagnostic()));
        }
        Some(self.diagnostic()).filter(|v| open(*v))
    }

    /// Reset the whole chip by its diagnostic register. True if that was
    /// done; without `force`, once after power-on is enough.
    fn diag_reset(&self, force: bool, fw: Option<&DmaBuffer>) -> Result<bool, IocError> {
        self.regs.write32(reg::INT_STATUS, 0);
        if self.model.is_1078() {
            if !force {
                return Ok(false);
            }
            self.regs.write32(reg::RESET_1078, 0x07);
            self.sleep(1);
            return if self.wait_state(60_000, &[db::READY]) {
                self.set_events_on(false);
                Ok(true)
            } else {
                Err(IocError::NotReady)
            };
        }
        let hard = force || self.diagnostic() & diag::RESET_HISTORY == 0;
        if hard {
            let v = self.unlock_diagnostic().ok_or(IocError::Diagnostic)?;
            self.regs.write32(reg::DIAGNOSTIC, v | diag::DISABLE_ARM);
            self.sleep(1);
            // This locks the register again.
            self.regs.write32(reg::DIAGNOSTIC, v | diag::RESET_ADAPTER);
            match fw {
                Some(fw) => {
                    self.regs
                        .wait(30_000, &mut || self.diagnostic() & diag::RESET_ADAPTER == 0);
                    if let Err(e) = self.download_boot(fw) {
                        // It may come up all the same; the caller looks.
                        let _ = writeln!(
                            narf_console::Writer,
                            "  mptfusion: the firmware was not taken: {e:?}"
                        );
                    }
                }
                // Whether that worked shows when the caller looks.
                None => {
                    self.wait_state(60_000, &[db::READY]);
                }
            }
        }
        if let Some(v) = self.unlock_diagnostic() {
            self.regs.write32(reg::DIAGNOSTIC, v & !diag::RESET_HISTORY);
            // Flushes the write.
            let _ = self.diagnostic();
        }
        self.regs.write32(reg::WRITE_SEQUENCE, u32::MAX);
        if self.diagnostic() & (diag::FLASH_BAD_SIG | diag::RESET_ADAPTER | diag::DISABLE_ARM) != 0
        {
            return Err(IocError::Diagnostic);
        }
        self.set_events_on(false);
        Ok(hard)
    }

    /// Write one part of a firmware image into the controller's memory.
    fn load_image(&self, b: &[u8], addr: u32) {
        self.regs.port_write32(reg::DIAG_RW_ADDRESS, addr);
        for off in (0..b.len()).step_by(4) {
            self.regs.port_write32(reg::DIAG_RW_DATA, b.word(off));
        }
    }

    /// Start a controller without flash from the firmware read out of it
    /// earlier.
    fn download_boot(&self, fw: &DmaBuffer) -> Result<(), IocError> {
        // SAFETY: the buffer was filled when the firmware was read and is
        // only read since; `len` bytes of it are mapped.
        let image = unsafe { core::slice::from_raw_parts(fw.cpu_ptr::<u8>(), fw.len()) };
        self.write_keys();
        self.regs
            .write32(reg::DIAGNOSTIC, diag::PREVENT_IOC_BOOT | diag::DISABLE_ARM);
        self.sleep(1);
        let v = self.diagnostic();
        self.regs.write32(reg::DIAGNOSTIC, v | diag::RESET_ADAPTER);
        let mut out = || self.diagnostic() & diag::RESET_ADAPTER == 0;
        if !self.regs.wait(3_000, &mut out) {
            return Err(IocError::Diagnostic);
        }
        self.write_keys();
        self.regs
            .write32(reg::DIAGNOSTIC, diag::RW_ENABLE | diag::DISABLE_ARM);
        // The firmware goes through the ports. The machine's own may have left
        // them off, and some models are better off that way.
        self.regs.decode_ports(true);
        let loaded = self.load_all(image);
        if self.model.sas {
            let v = self.diagnostic();
            self.regs
                .write32(reg::DIAGNOSTIC, v | diag::CLEAR_FLASH_BAD_SIG);
            self.sleep(1);
        } else {
            // The 1030 and 1035 have that bit elsewhere. The address moves on
            // with every access.
            const FLASH_STATUS: u32 = 0x3F00_0000;
            self.regs.port_write32(reg::DIAG_RW_ADDRESS, FLASH_STATUS);
            let v = self.regs.port_read32(reg::DIAG_RW_DATA);
            self.regs.port_write32(reg::DIAG_RW_ADDRESS, FLASH_STATUS);
            self.regs.port_write32(reg::DIAG_RW_DATA, v | 0x4000_0000);
        }
        if self.model.ports_off() {
            self.regs.decode_ports(false);
        }
        loaded?;
        let v = self.diagnostic();
        self.regs.write32(
            reg::DIAGNOSTIC,
            v & !(diag::PREVENT_IOC_BOOT | diag::DISABLE_ARM | diag::RW_ENABLE),
        );
        self.regs.write32(reg::WRITE_SEQUENCE, 0xFF);
        if self.model.sas {
            self.read_facts()?;
        }
        if !self
            .regs
            .wait(20_000, &mut || self.state() & db::READY != 0)
        {
            return Err(IocError::Firmware);
        }
        if self.model.sas {
            return Ok(());
        }
        self.start()
    }

    fn load_all(&self, image: &[u8]) -> Result<(), IocError> {
        let part = |at: usize, len: u32| {
            let end = at.checked_add(len.next_multiple_of(4) as usize)?;
            image.get(at..end)
        };
        let main = FwImage::main(image);
        let b = part(0, main.len).ok_or(IocError::Firmware)?;
        self.load_image(b, main.load_addr);
        let (mut at, mut next) = (0, main.next as usize);
        while next != 0 {
            // They lie one after the other; anything else would not end.
            if next <= at {
                return Err(IocError::Firmware);
            }
            at = next;
            let ext = FwImage::extended(image.get(at..).ok_or(IocError::Firmware)?);
            let b = part(at, ext.len).ok_or(IocError::Firmware)?;
            self.load_image(b, ext.load_addr);
            next = ext.next as usize;
        }
        let (register, value) = FwImage::reset_vector(image);
        self.regs.port_write32(reg::DIAG_RW_ADDRESS, register);
        self.regs.port_write32(reg::DIAG_RW_DATA, value);
        Ok(())
    }

    /// Reset by whatever means it takes. True if the whole chip was.
    pub fn kick_start(&self, force: bool, fw: Option<&DmaBuffer>) -> Result<bool, IocError> {
        if !self.model.sas {
            // Clears some ways in which the bus hangs.
            let _ = self.send_reset(func::MESSAGE_UNIT_RESET);
            self.sleep(1_000);
        }
        let hard = self.diag_reset(force, fw)?;
        if self.wait_state(20_000, &[db::READY, db::OPERATIONAL]) {
            Ok(hard)
        } else {
            Err(IocError::NotReady)
        }
    }

    /// Bring the controller into the ready state, by a reset of the whole
    /// chip if `force`. True if the chip was reset, and with it the other
    /// function of a dual one.
    pub fn make_ready(&self, force: bool, fw: Option<&DmaBuffer>) -> Result<bool, IocError> {
        let raw = self.doorbell();
        if raw == u32::MAX {
            return Err(IocError::Gone);
        }
        // Left in the middle of a handshake?
        let stuck = raw & db::ACTIVE != 0;
        let state = raw & db::STATE;
        if !stuck && state == db::READY {
            return Ok(false);
        }
        if state == db::OPERATIONAL {
            if (raw & db::WHO_INIT) >> db::WHO_INIT_SHIFT == mpi::WHO_INIT_PCI_PEER {
                return Err(IocError::Peer);
            }
            if !stuck && !force && self.send_reset(func::MESSAGE_UNIT_RESET).is_ok() {
                return Ok(false);
            }
        }
        let faulty = stuck || matches!(state, db::FAULT | db::OPERATIONAL);
        let hard = self.kick_start(faulty || force, fw)?;
        for _ in 0..5_000 {
            match self.state() {
                db::READY => return Ok(hard),
                // As the BIOS or an earlier driver leaves it.
                db::OPERATIONAL => self.send_reset(func::MESSAGE_UNIT_RESET)?,
                db::RESET => self.send_reset(func::IO_UNIT_RESET)?,
                _ => {}
            }
            self.sleep(1);
        }
        Err(IocError::NotReady)
    }

    // ── bring-up ──────────────────────────────────────────────────

    /// Ask the controller about itself.
    pub fn read_facts(&self) -> Result<Facts, IocError> {
        if self.state() == db::RESET {
            return Err(IocError::NotReady);
        }
        let r = self.handshake(&Request::new(func::IOC_FACTS, 12), 5_000)?;
        let f = Facts::parse(&r).ok_or(IocError::Facts)?;
        *self.facts.lock() = f;
        Ok(f)
    }

    /// Up to five times, as a controller that just came out of reset may not
    /// answer right away.
    pub fn retry_facts(&self) -> Result<Facts, IocError> {
        let mut r = self.read_facts();
        for _ in 1..5 {
            if r.is_ok() {
                break;
            }
            self.sleep(100);
            r = self.read_facts();
        }
        r
    }

    pub fn read_port(&self) -> Result<PortFacts, IocError> {
        let r = self.handshake(&mpi::port_request(func::PORT_FACTS, 0), 5_000)?;
        let p = PortFacts::parse(&r);
        *self.port.lock() = p;
        Ok(p)
    }

    /// Tell it about the host, enable its port and wait until it operates
    /// (`SendIocInit`). The reply queue has to be primed.
    pub fn start(&self) -> Result<(), IocError> {
        let mut init = (*self.init.lock()).ok_or(IocError::NoMemory)?;
        let facts = self.facts();
        init.msg_version = facts.msg_version;
        if facts.host_pages_persistent {
            init.host_pages = facts.host_pages;
        }
        self.handshake(&mpi::ioc_init(&init), 10_000)?;
        // RAID firmware and SAS look for devices meanwhile.
        let ms = if facts.is_raid() || self.model.sas {
            300_000
        } else {
            30_000
        };
        self.handshake(&mpi::port_request(func::PORT_ENABLE, 0), ms)?;
        if self.wait_state(60_000, &[db::OPERATIONAL]) {
            Ok(())
        } else {
            Err(IocError::NotReady)
        }
    }

    /// Copy the firmware into `to`, for the next [`Self::kick_start`].
    pub fn upload_firmware(&self, to: &DmaBuffer) -> Result<(), IocError> {
        let len = self.facts().fw_image;
        let r = mpi::fw_upload(self.fmt, len, to.dma_addr().raw());
        let reply = self.handshake(&r, 65_000)?;
        if reply.ok() && reply.0.word(20) == len {
            Ok(())
        } else {
            Err(IocError::Firmware)
        }
    }

    /// Have it report events, unless it does.
    pub fn enable_events(&self) -> Result<(), IocError> {
        if self.facts().events_on {
            return Ok(());
        }
        self.handshake(&mpi::event_notification(true), 30_000)
            .map(drop)
    }
}
