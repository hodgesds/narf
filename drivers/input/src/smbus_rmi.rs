// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RMI4-over-SMBus transport driver.
//!
//! Wraps the [`crate::rmi4_core::Rmi4Transport`] register protocol
//! around the Synaptics SMBus wire format, so a Synaptics touchpad
//! attached to the platform SMBus controller (ICH/PCH, or any
//! adapter behind the [`SmbusIo`] trait) can be probed, PDT-walked,
//! and read through the same F$01 / F$11 / F$12 / F$30 decoders the
//! HID transport uses.
//!
//! Reference (read post-relicense, GPL-2.0-or-later):
//! `drivers/input/rmi4/rmi_smbus.c` — the Synaptics-origin file
//! (Benjamin Tissoires, 2016) that upstream Linux still ships.
//! The constants and framing below cite it directly:
//!
//! - `SMB_PROTOCOL_VERSION_ADDRESS 0xFD` — probe reads a byte
//!   here; the protocol version is the value + 1
//!   (`rmi_smb_get_version`).
//! - `SMB_MAX_COUNT 32` — SMBus block transfers cap at 32 bytes.
//! - v2/v3 ("smb2"): an 8-entry mapping table of 4-byte entries
//!   `{rmiaddr:u16 LE, readcount:u8, flags:u8 (WE=0x01)}`,
//!   programmed with a block write to command code `0x80+i`;
//!   reads/writes then go through `i2c_smbus_read_block_data` /
//!   `i2c_smbus_write_block_data` with the table index as the
//!   command code (`rmi_smb_v2_get_command_code`,
//!   `smb_v2_block_read`, `smb_v2_block_write`). Chunks are
//!   ≤32 bytes and `rmiaddr` advances by the chunk size. The
//!   two versions share this framing — Linux
//!   `rmi_smb_enable_smbus_mode` accepts version 2 or 3 and
//!   `rmi_smbus.c` contains no v1/page-select framing at all,
//!   so a v1 device is declined at probe. A read programs
//!   `flags` 0; only a write sets `WE`
//!   (`rmi_smb_get_command_code`:
//!   `new_map.flags = !isread ? RMI_SMB2_MAP_FLAGS_WE : 0`).
//!
//! NARF mapping notes (where the ICH host differs from Linux's
//! `i2c_client` adapter):
//!
//! - v2 reads use the existing `read_block_data` host op
//!   (SMBus Block Read, count-led — exactly what
//!   `smb_v2_block_read` wraps). v2 writes need the new
//!   [`Smbus::write_block_data`] host op (SMBus Block Write).
//!   v2 write chunks carry data bytes only, capped at the
//!   32-byte SMBus block limit: Linux `rmi_smb_write_block`
//!   (`rmi_smbus.c`) reaches `i2c_smbus_write_block_data(client,
//!   commandcode, len, buf)` with the command code as the SMBus
//!   command only and no echoed leading byte (issue #2785). The
//!   mapping-table program write is the same shape: payload is
//!   the 4-byte entry, command code `0x80+i` on the wire only.
//!
//! Binding: there is no ACPI enumeration for SMBus touchpads —
//! Linux learns the address from psmouse platform data filled
//! by the PS/2 companion driver. NARF has no such companion, so
//! the probe tries the de-facto Synaptics address `0x2C` (the
//! address Linux logs as `rmi4_smbus 6-002c` on ThinkPads) once
//! the SMBus controller is up, and accepts any manufacturer:
//! Linux `rmi_f01_probe` logs an unknown manufacturer and
//! proceeds, and so does NARF (the bind line below reports the
//! manufacturer ID). A stray version read at `0xFD` on an
//! unrelated device at `0x2C` is a benign SMBus read, and
//! version negotiation itself writes nothing; only a device
//! that answers the version read goes on to see mapping-table
//! block writes during the PDT walk, which a non-RMI4 device
//! ignores or NAKs.
//!
//! The ATTN-driven report pump lives in [`crate::smbus_rmi_attn`]:
//! it routes the attention GPIO/IRQ from the touchpad's ACPI
//! `GpioInt` (falling back to a coordinated status poll through
//! the shared controller when no IRQ is routable) and services
//! each attention by reading the F$01 interrupt status and
//! pumping F$12/F$11 + F$30 through this transport.

extern crate alloc;

use core::fmt::Write as _;

use narf_drivers_platform::smbus::{Smbus, SmbusError};

use crate::rmi4_core::{probe_device, Rmi4DeviceProbe, Rmi4Transport, TransportError};

/// De-facto Synaptics SMBus touchpad address (7-bit). See the
/// module docs for why the probe uses a fixed address.
pub const SMBUS_RMI_DEFAULT_ADDR: u8 = 0x2C;

/// Command byte that reports the SMBus protocol version
/// (`rmi_smbus.c:40`). The version is the returned byte + 1.
pub const SMB_PROTOCOL_VERSION_ADDRESS: u8 = 0xFD;

/// SMBus block-transfer cap, in bytes (`rmi_smbus.c:46`).
pub const SMB_MAX_COUNT: usize = 32;

/// v2 mapping-table size, in entries (`rmi_smbus.c:48`).
pub const RMI_SMB2_MAP_SIZE: usize = 8;

/// v2 mapping-table write command codes start here: entry `i`
/// is programmed with a block write to `0x80 + i`
/// (`rmi_smbus.c:763`).
pub const RMI_SMB2_MAP_CMD_BASE: u8 = 0x80;

/// v2 mapping-entry flag: the entry may be used for writes
/// (`rmi_smbus.c:50`).
pub const RMI_SMB2_MAP_FLAGS_WE: u8 = 0x01;

/// RMI4-over-SMBus protocol version, negotiated by the probe.
/// v2 and v3 share the mapping-table framing; Linux accepts
/// exactly those two (`rmi_smb_enable_smbus_mode`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SmbusRmiVersion {
    /// v2 ("smb2"): mapping-table + SMBus block transfers.
    V2,
    /// v3 ("smb3"): same mapping-table framing as v2.
    V3,
}

/// Minimal SMBus host surface the transport needs. Implemented
/// for the real ICH host ([`Smbus`]) and for fixtures; the
/// transport never touches PIO directly.
pub trait SmbusIo: core::fmt::Debug {
    fn read_byte_data(&self, addr: u8, cmd: u8) -> Result<u8, SmbusError>;
    fn write_byte_data(&self, addr: u8, cmd: u8, value: u8) -> Result<(), SmbusError>;
    fn read_word_data(&self, addr: u8, cmd: u8) -> Result<u16, SmbusError>;
    fn write_word_data(&self, addr: u8, cmd: u8, value: u16) -> Result<(), SmbusError>;
    fn read_block_data(&self, addr: u8, cmd: u8, buf: &mut [u8]) -> Result<usize, SmbusError>;
    /// I2C Block Read: read exactly `buf.len()` host-counted
    /// bytes at `cmd` (no Count byte from the slave), the
    /// plain-I2C form. Retained on the host surface for
    /// fixtures and future transports; the v2/v3 mapping-table
    /// path does not use it. Returns the number of bytes read
    /// (always `buf.len()` on success); 0-length and
    /// over-32-byte buffers are framing errors.
    fn read_i2c_block_data(&self, addr: u8, cmd: u8, buf: &mut [u8]) -> Result<usize, SmbusError>;
    fn write_block_data(&self, addr: u8, cmd: u8, data: &[u8]) -> Result<(), SmbusError>;
}

impl SmbusIo for Smbus {
    fn read_byte_data(&self, addr: u8, cmd: u8) -> Result<u8, SmbusError> {
        Smbus::read_byte_data(self, addr, cmd)
    }
    fn write_byte_data(&self, addr: u8, cmd: u8, value: u8) -> Result<(), SmbusError> {
        Smbus::write_byte_data(self, addr, cmd, value)
    }
    fn read_word_data(&self, addr: u8, cmd: u8) -> Result<u16, SmbusError> {
        Smbus::read_word_data(self, addr, cmd)
    }
    fn write_word_data(&self, addr: u8, cmd: u8, value: u16) -> Result<(), SmbusError> {
        Smbus::write_word_data(self, addr, cmd, value)
    }
    fn read_block_data(&self, addr: u8, cmd: u8, buf: &mut [u8]) -> Result<usize, SmbusError> {
        Smbus::read_block_data(self, addr, cmd, buf)
    }
    fn read_i2c_block_data(&self, addr: u8, cmd: u8, buf: &mut [u8]) -> Result<usize, SmbusError> {
        Smbus::read_i2c_block_data(self, addr, cmd, buf)
    }
    fn write_block_data(&self, addr: u8, cmd: u8, data: &[u8]) -> Result<(), SmbusError> {
        Smbus::write_block_data(self, addr, cmd, data)
    }
}

impl<H: SmbusIo> SmbusIo for &H {
    fn read_byte_data(&self, addr: u8, cmd: u8) -> Result<u8, SmbusError> {
        (*self).read_byte_data(addr, cmd)
    }
    fn write_byte_data(&self, addr: u8, cmd: u8, value: u8) -> Result<(), SmbusError> {
        (*self).write_byte_data(addr, cmd, value)
    }
    fn read_word_data(&self, addr: u8, cmd: u8) -> Result<u16, SmbusError> {
        (*self).read_word_data(addr, cmd)
    }
    fn write_word_data(&self, addr: u8, cmd: u8, value: u16) -> Result<(), SmbusError> {
        (*self).write_word_data(addr, cmd, value)
    }
    fn read_block_data(&self, addr: u8, cmd: u8, buf: &mut [u8]) -> Result<usize, SmbusError> {
        (*self).read_block_data(addr, cmd, buf)
    }
    fn read_i2c_block_data(&self, addr: u8, cmd: u8, buf: &mut [u8]) -> Result<usize, SmbusError> {
        (*self).read_i2c_block_data(addr, cmd, buf)
    }
    fn write_block_data(&self, addr: u8, cmd: u8, data: &[u8]) -> Result<(), SmbusError> {
        (*self).write_block_data(addr, cmd, data)
    }
}

fn map_smbus_error(e: SmbusError) -> TransportError {
    match e {
        SmbusError::Timeout | SmbusError::Busy => TransportError::Timeout,
        SmbusError::BarMissing => TransportError::NotReady,
        SmbusError::DeviceError
        | SmbusError::BusError
        | SmbusError::Failed
        | SmbusError::PecError => TransportError::Protocol,
    }
}

/// One v2 mapping-table entry — `{rmiaddr:u16 LE, readcount:u8,
/// flags:u8}` (`rmi_smbus.c:58-76`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct MappingEntry {
    rmiaddr: u16,
    readcount: u8,
    flags: u8,
}

/// RMI4-over-SMBus transport. Generic over [`SmbusIo`] so
/// fixtures can drive it without PIO.
#[derive(Debug)]
pub struct SmbusRmiTransport<H: SmbusIo> {
    io: H,
    addr: u8,
    version: Option<SmbusRmiVersion>,
    map: [MappingEntry; RMI_SMB2_MAP_SIZE],
    /// Next mapping slot to allocate (round-robin, as the
    /// reference driver's `table_index`).
    map_next: usize,
}

/// Device-side session state the ATTN pump carries between
/// service passes.
///
/// The pump cannot hold a [`SmbusRmiTransport`] across awaits:
/// the transport borrows the shared controller out of
/// [`narf_drivers_platform::smbus::with_controller`], which
/// holds the controller spinlock for the closure only. So each
/// pass rebuilds a transport from this state
/// ([`SmbusRmiTransport::from_state`]) and writes it back
/// ([`SmbusRmiTransport::into_state`]) — the negotiated
/// version and the v2 mapping table survive across passes, so
/// the device-side mapping table is not re-programmed on every
/// touch frame.
#[derive(Clone, Debug, Default)]
pub struct SmbusRmiSessionState {
    version: Option<SmbusRmiVersion>,
    map: [MappingEntry; RMI_SMB2_MAP_SIZE],
    map_next: usize,
}

impl<H: SmbusIo> SmbusRmiTransport<H> {
    pub fn new(io: H, addr: u8) -> Self {
        Self {
            io,
            addr,
            version: None,
            map: [MappingEntry::default(); RMI_SMB2_MAP_SIZE],
            map_next: 0,
        }
    }

    /// Rebuild a transport from pump-carried session state —
    /// same negotiated version / mapping table as the
    /// transport the state came from, so no re-negotiation or
    /// mapping-table re-programming happens on the next pass.
    pub fn from_state(io: H, addr: u8, state: SmbusRmiSessionState) -> Self {
        Self {
            io,
            addr,
            version: state.version,
            map: state.map,
            map_next: state.map_next,
        }
    }

    /// Hand the session state back to the pump after a pass.
    pub fn into_state(self) -> SmbusRmiSessionState {
        SmbusRmiSessionState {
            version: self.version,
            map: self.map,
            map_next: self.map_next,
        }
    }

    /// Negotiated protocol version (`None` before [`Self::probe_version`]).
    pub fn version(&self) -> Option<SmbusRmiVersion> {
        self.version
    }

    /// Negotiate the protocol version: read a byte at
    /// `SMB_PROTOCOL_VERSION_ADDRESS`; the version is the value
    /// + 1 (`rmi_smb_get_version`). Linux
    ///   `rmi_smb_enable_smbus_mode` accepts only versions 2 and
    ///   3 — version 1 has no framing in `rmi_smbus.c` at all —
    ///   so byte 0 (v1) and anything else decline the device.
    ///   v2 and v3 share the mapping-table framing below.
    pub fn probe_version(&mut self) -> Result<SmbusRmiVersion, TransportError> {
        let v = self
            .io
            .read_byte_data(self.addr, SMB_PROTOCOL_VERSION_ADDRESS)
            .map_err(map_smbus_error)?;
        let version = match v.wrapping_add(1) {
            2 => SmbusRmiVersion::V2,
            3 => SmbusRmiVersion::V3,
            _ => return Err(TransportError::Protocol),
        };
        self.version = Some(version);
        Ok(version)
    }

    fn require_version(&self) -> Result<SmbusRmiVersion, TransportError> {
        self.version.ok_or(TransportError::NotReady)
    }

    // ── v2/v3 (mapping table + SMBus block transfers) ────────

    /// Resolve (or allocate) the command code for a transfer,
    /// mirroring `rmi_smb_v2_get_command_code`: reuse an entry
    /// matching `(rmiaddr, readcount)` for reads or
    /// `(rmiaddr, WE)` for writes; otherwise allocate the next
    /// round-robin slot and program the device's mapping table
    /// with a block write to `0x80 + i`. Reads program `flags`
    /// 0; only writes set `WE` (Linux:
    /// `new_map.flags = !isread ? RMI_SMB2_MAP_FLAGS_WE : 0`).
    fn v2_command_code(
        &mut self,
        rmiaddr: u16,
        bytecount: u8,
        is_read: bool,
    ) -> Result<u8, TransportError> {
        for (i, e) in self.map.iter().enumerate() {
            if e.rmiaddr == rmiaddr {
                if is_read {
                    if e.readcount == bytecount {
                        return Ok(i as u8);
                    }
                } else if e.flags & RMI_SMB2_MAP_FLAGS_WE != 0 {
                    return Ok(i as u8);
                }
            }
        }
        let i = self.map_next;
        self.map_next = (i + 1) % RMI_SMB2_MAP_SIZE;
        let flags = if is_read { 0 } else { RMI_SMB2_MAP_FLAGS_WE };
        let entry = MappingEntry {
            rmiaddr,
            readcount: bytecount,
            flags,
        };
        // Program the device-side table: block write to
        // 0x80+i with data [rmiaddr_lo, rmiaddr_hi, readcount,
        // flags] — payload only, no echoed command code
        // (issue #2785; Linux `i2c_smbus_write_block_data`).
        let cmd = RMI_SMB2_MAP_CMD_BASE + i as u8;
        let tx = [
            (rmiaddr & 0xFF) as u8,
            (rmiaddr >> 8) as u8,
            bytecount,
            flags,
        ];
        self.io
            .write_block_data(self.addr, cmd, &tx)
            .map_err(map_smbus_error)?;
        self.map[i] = entry;
        Ok(i as u8)
    }

    fn v2_read_block(&mut self, addr: u16, dst: &mut [u8]) -> Result<(), TransportError> {
        let mut off = 0usize;
        let mut cur = addr;
        while off < dst.len() {
            let chunk_len = (dst.len() - off).min(SMB_MAX_COUNT);
            let cmd = self.v2_command_code(cur, chunk_len as u8, true)?;
            let mut buf = [0u8; SMB_MAX_COUNT];
            let n = self
                .io
                .read_block_data(self.addr, cmd, &mut buf)
                .map_err(map_smbus_error)?;
            if n != chunk_len {
                return Err(TransportError::Short);
            }
            dst[off..off + chunk_len].copy_from_slice(&buf[..chunk_len]);
            off += chunk_len;
            cur = cur.wrapping_add(chunk_len as u16);
        }
        Ok(())
    }

    fn v2_write_block(&mut self, addr: u16, src: &[u8]) -> Result<(), TransportError> {
        let mut off = 0usize;
        let mut cur = addr;
        while off < src.len() {
            // Data bytes only, capped at the 32-byte SMBus
            // block limit — no echoed command code (issue
            // #2785, see the module docs).
            let chunk_len = (src.len() - off).min(SMB_MAX_COUNT);
            let cmd = self.v2_command_code(cur, chunk_len as u8, false)?;
            self.io
                .write_block_data(self.addr, cmd, &src[off..off + chunk_len])
                .map_err(map_smbus_error)?;
            off += chunk_len;
            cur = cur.wrapping_add(chunk_len as u16);
        }
        Ok(())
    }
}

impl<H: SmbusIo> Rmi4Transport for SmbusRmiTransport<H> {
    fn read_block(&mut self, addr: u16, dst: &mut [u8]) -> Result<(), TransportError> {
        match self.require_version()? {
            SmbusRmiVersion::V2 | SmbusRmiVersion::V3 => self.v2_read_block(addr, dst),
        }
    }

    fn write_block(&mut self, addr: u16, src: &[u8]) -> Result<(), TransportError> {
        match self.require_version()? {
            SmbusRmiVersion::V2 | SmbusRmiVersion::V3 => self.v2_write_block(addr, src),
        }
    }

    fn reset_transport(&mut self) {
        // Linux `rmi_smb_clear_state` (`rmi_smbus.c:223`): the
        // device flushed its mapping table on reset, so the
        // host-side copy is stale — drop it (slots are
        // re-programmed lazily by the next transfer). The
        // negotiated version survives: it is a device property,
        // re-read only by a fresh probe.
        self.map = [MappingEntry::default(); RMI_SMB2_MAP_SIZE];
        self.map_next = 0;
    }
}

/// Probe one SMBus address as an RMI4 touchpad: negotiate the
/// protocol version, scan the whole PDT (issue #2777), and read
/// the F$01 product info. Returns the negotiated version plus the probe
/// on success, or `None` when nothing answers or the version
/// is unrecognised — the caller declines the address in both
/// cases. Any manufacturer is accepted (Linux `rmi_f01_probe`
/// logs unknown manufacturers and proceeds).
pub fn probe_at<H: SmbusIo>(io: H, addr: u8) -> Option<(SmbusRmiVersion, Rmi4DeviceProbe)> {
    probe_at_with_state(io, addr).map(|(version, probe, _)| (version, probe))
}

/// [`probe_at`] plus the post-probe session state, so the ATTN
/// pump can rebuild the transport without re-negotiating the
/// version or re-programming the v2 mapping table. The state
/// captures the transport exactly as the probe left it (v2/v3
/// mapping slots programmed by the PDT scan and query reads).
pub fn probe_at_with_state<H: SmbusIo>(
    io: H,
    addr: u8,
) -> Option<(SmbusRmiVersion, Rmi4DeviceProbe, SmbusRmiSessionState)> {
    let mut transport = SmbusRmiTransport::new(io, addr);
    let version = transport.probe_version().ok()?;
    let probe = probe_device(&mut transport).ok()?;
    let state = transport.into_state();
    Some((version, probe, state))
}

/// Probe the default Synaptics address (`0x2C`) on the platform
/// SMBus controller, if one is up. Logs the binding; returns the
/// probe on success. Runs inside `with_controller`, so the
/// transport never outlives the controller borrow.
pub fn probe_smbus_rmi() -> Option<Rmi4DeviceProbe> {
    probe_smbus_rmi_with_state().map(|(probe, _)| probe)
}

/// [`probe_smbus_rmi`] plus the post-probe session state, for
/// the ATTN pump ([`crate::smbus_rmi_attn`]): the pump needs the
/// probe and the transport state together, and re-probing here
/// is the only way to get both — the Stage::Device probe above
/// keeps only the probe.
pub fn probe_smbus_rmi_with_state() -> Option<(Rmi4DeviceProbe, SmbusRmiSessionState)> {
    narf_drivers_platform::smbus::with_controller(|c| {
        let (version, probe, state) = probe_at_with_state(c, SMBUS_RMI_DEFAULT_ADDR)?;
        let _ = writeln!(
            narf_console::Writer,
            "  smbus-rmi: bound addr={:#04x} version={:?} manufacturer={} f11={} f12={} f30={} max={}x{} slots={}",
            SMBUS_RMI_DEFAULT_ADDR,
            version,
            probe.product.manufacturer_id,
            probe.f11.is_some(),
            probe.f12.is_some(),
            probe.f30.is_some(),
            probe.sensor_axis_maxima().0,
            probe.sensor_axis_maxima().1,
            probe.sensor_slots(),
        );
        Some((probe, state))
    })
    .flatten()
}

/// Stage::Device initcall: probe the SMBus RMI4 transport once
/// the SMBus controller is up (the platform `smbus` probe runs
/// at Stage::Subsys, so the controller is registered by now when
/// present). `NotPresent` when there is no controller or no
/// RMI4 touchpad answers at the default address.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Device, "smbus-rmi-probe", || {
        match probe_smbus_rmi() {
            Some(_) => InitResult::Ok,
            None => InitResult::NotPresent,
        }
    });
}
