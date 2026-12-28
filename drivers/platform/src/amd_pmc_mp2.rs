// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The trace buffer of the boot before, which the MP2 (a small processor for
//! sensors) keeps: Linux v7.4 `drivers/platform/x86/amd/pmc/mp2_stb.c`.
//!
//! The log of a machine that hung in a suspend-to-idle is read here after the
//! reset. On a machine with the PCI function 1022:172c,
//! `/sys/kernel/debug/amd_pmc/stb_read_previous_boot` (0644) asks the MP2 for it
//! on the first read, and gives the same copy from then on.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};

use narf_bus::MmioRegion;
use narf_filesystem::FsError;
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::mutex::Mutex;
use narf_time::Deadline;

use super::log;

const DEVICE_MP2_STB: u16 = 0x172c; // linux: PCI_DEVICE_ID_AMD_MP2_STB
const MMIO_BAR: u8 = 2; // linux: MP2_MMIO_BAR

/// `VALID_MSG`: the command that asks for the log, and the mark of a log.
const VALID_MSG: u32 = 0xa;
const VALID_RESPONSE: u32 = 2; // linux: VALID_RESPONSE

pub(super) const C2P_MSG0: u32 = 0x10500; // linux: AMD_C2P_MSG0
pub(super) const C2P_MSG1: u32 = 0x10504; // linux: AMD_C2P_MSG1
pub(super) const P2C_MSG0: u32 = 0x10680; // linux: AMD_P2C_MSG0
pub(super) const P2C_MSG1: u32 = 0x10684; // linux: AMD_P2C_MSG1

const RESP_SLEEP_US: u64 = 500; // linux: MP2_RESP_SLEEP_US
pub(super) const RESP_TIMEOUT_MS: u64 = 1600; // linux: MP2_RESP_TIMEOUT_US

// `struct mp2_cmd_base`: the command is in bits 3:0.
const CMD_INTR_DISABLE: u32 = 1 << 4; // linux: intr_disable
const CMD_IS_DMA_USED: u32 = 1 << 5; // linux: is_dma_used

/// The registers of the MP2, and the memory that it writes the log to.
pub(super) trait Port: Send {
    fn read(&mut self, reg: u32) -> u32;
    fn write(&mut self, reg: u32, value: u32);
    /// `dmam_alloc_coherent`: `len` bytes for the MP2, and their address there.
    /// They stay for good, since the MP2 may still write after a timeout.
    fn region(&mut self, len: usize) -> Option<u64>;
    fn copy(&mut self, out: &mut [u8]);
}

/// `struct amd_mp2_dev`.
pub(super) struct Mp2<P> {
    pub(super) port: P,
    timeout_ms: u64,
    /// The memory for the log: its address for the MP2, and its length.
    region: Option<(u64, usize)>,
    /// `stbdata`, once `is_stb_data`.
    log: Option<Vec<u8>>,
}

impl<P: Port> Mp2<P> {
    pub(super) const fn new(port: P, timeout_ms: u64) -> Self {
        Self {
            port,
            timeout_ms,
            region: None,
            log: None,
        }
    }

    /// `amd_mp2_stb_debugfs_open`: the log, asked for once.
    pub(super) async fn read(&mut self) -> Result<Vec<u8>, FsError> {
        if self.log.is_none() {
            self.log = Some(self.fetch().await?);
        }
        let log = self.log.as_deref().unwrap_or_default();
        let mut out = Vec::new();
        out.try_reserve_exact(log.len())
            .map_err(|_| FsError::OutOfMemory)?;
        out.extend_from_slice(log);
        Ok(out)
    }

    /// `amd_mp2_process_cmd`.
    async fn fetch(&mut self) -> Result<Vec<u8>, FsError> {
        // struct mp2_stb_data_valid.
        let valid = self.port.read(P2C_MSG1);
        if valid & 0xffff != VALID_MSG {
            return Err(FsError::BadChecksum); // -EBADMSG
        }
        // MP2_STB_DATA_LEN_2KB and _16KB. Linux gives -EMSGSIZE for another one,
        // which no `FsError` stands for.
        let len = match valid >> 16 {
            1 => 2 << 10,
            4 => 16 << 10,
            _ => return Err(FsError::InvalidData),
        };
        let address = match self.region {
            Some((address, room)) if room >= len => address,
            // The MP2 still has the smaller one.
            Some(_) => return Err(FsError::InvalidData),
            None => {
                let address = self.port.region(len).ok_or(FsError::OutOfMemory)?;
                self.region = Some((address, len));
                address
            }
        };
        // amd_mp2_stb_send_cmd.
        self.port.write(C2P_MSG1, address as u32);
        self.port.write(C2P_MSG1 + 4, (address >> 32) as u32);
        self.port
            .write(C2P_MSG0, VALID_MSG | CMD_INTR_DISABLE | CMD_IS_DMA_USED);
        if !self.answered(VALID_MSG).await {
            log(format_args!("Failed to start STB dump"));
            return Err(FsError::OperationNotSupported);
        }
        let mut out = Vec::new();
        out.try_reserve_exact(len)
            .map_err(|_| FsError::OutOfMemory)?;
        out.resize(len, 0);
        self.port.copy(&mut out);
        Ok(out)
    }

    /// `amd_mp2_wait_response`.
    async fn answered(&mut self, command: u32) -> bool {
        // struct mp2_cmd_response: the command, the status and a response of 0.
        let want = command | VALID_RESPONSE << 4;
        let limit = Deadline::after_ms(self.timeout_ms);
        loop {
            let late = limit.expired();
            if self.port.read(P2C_MSG0) & 0xfff == want {
                return true;
            }
            if late {
                return false;
            }
            narf_time::sleep_us(RESP_SLEEP_US).await;
        }
    }
}

/// The MP2 of this machine.
pub(super) struct Pci {
    bar: MmioRegion,
    dma: DmaDevice,
    buffer: Option<DmaBuffer>,
}

impl Port for Pci {
    fn read(&mut self, reg: u32) -> u32 {
        // SAFETY: `probe` checked that the window holds the registers above.
        unsafe { self.bar.read32(u64::from(reg)) }
    }
    fn write(&mut self, reg: u32, value: u32) {
        // The MP2 reads its region only after this write.
        fence(Ordering::SeqCst);
        // SAFETY: as for `read`.
        unsafe { self.bar.write32(u64::from(reg), value) }
    }
    fn region(&mut self, len: usize) -> Option<u64> {
        let buffer = self.dma.alloc_coherent(len, DomainId::HOST).ok()?;
        Some(self.buffer.insert(buffer).dma_addr().raw())
    }
    fn copy(&mut self, out: &mut [u8]) {
        let Some(buffer) = &self.buffer else {
            return;
        };
        fence(Ordering::SeqCst);
        let bytes = buffer.cpu_ptr::<u8>();
        for (i, slot) in out.iter_mut().enumerate() {
            // SAFETY: `fetch` asks for no more than the length of the buffer.
            *slot = unsafe { bytes.add(i).read_volatile() };
        }
    }
}

static MP2: Mutex<Option<Mp2<Pci>>> = Mutex::new(None);

/// `amd_mp2_stb_init`. True if there is such an MP2.
pub(super) fn probe() -> bool {
    let Some(device) = narf_bus::devices()
        .into_iter()
        .find(|d| d.id.vendor == 0x1022 && d.id.device == DEVICE_MP2_STB)
    else {
        return false;
    };
    let port = open(&device);
    let found = port.is_some();
    if !found {
        log(format_args!("the MP2 for the trace buffer does not start"));
    }
    if let Some(mut mp2) = MP2.try_lock() {
        *mp2 = port.map(|port| Mp2::new(port, RESP_TIMEOUT_MS));
    }
    found
}

/// `pcim_enable_device`, the BAR, `pci_set_master` and a DMA mask of 64 bits.
fn open(device: &narf_bus::BusDevice) -> Option<Pci> {
    use narf_bus::pci::{self, cmd};
    let authority = narf_bus::bootstrap_registry_authority();
    let (_, cap) = narf_bus::claim_device_cap(&authority, device.addr).ok()?;
    pci::prepare_memory_probe(&cap, device).ok()?;
    let dma = narf_bus::dma::configure_masked(device, u64::MAX).ok()?;
    pci::set_command(&cap, device, cmd::MEM_SPACE | cmd::BUS_MASTER).ok()?;
    // SAFETY: no other driver takes this function, and it decodes its memory now.
    let bar = unsafe { narf_bus::map_bar_control(device, MMIO_BAR) }.ok();
    let Some(bar) = bar.filter(|bar| bar.contains(u64::from(P2C_MSG1), 4)) else {
        let _ = pci::clear_command(&cap, device, cmd::BUS_MASTER);
        return None;
    };
    Some(Pci {
        bar,
        dma,
        buffer: None,
    })
}

/// `stb_read_previous_boot`.
pub(super) fn read() -> narf_filesystem::FsFuture<'static, Vec<u8>> {
    Box::pin(async {
        match MP2.lock().await.as_mut() {
            Some(mp2) => mp2.read().await,
            None => Err(FsError::NoDevice),
        }
    })
}
