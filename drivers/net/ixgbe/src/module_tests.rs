// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/ixgbe/. See LICENSES.md.

//! Host tests for the compiled module datapath (`cargo test -p
//! narf-drivers-net-ixgbe --no-default-features --features module`).
//!
//! A small model of one 82599 function stands behind every KSYMTAB symbol
//! `module_probe.rs` and `module_hw.rs` import: a register file with the
//! side effects the bring-up waits on (self-clearing CTRL.RST, EERD DONE,
//! queue-enable latch, SWFLSH, SECRX ready), byte-addressed DMA buffers at
//! bus addresses unrelated to host pointers, a TX engine that walks
//! TDH..TDT and writes DD back, and the netif calls. Register offsets and
//! descriptor layouts are checked against Linux `ixgbe_type.h`, not
//! against the driver's own encoders.

use super::*;
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};
use std::vec::Vec;

// ── Linux ixgbe_type.h values the assertions use ───────────────────

const IXGBE_RDBAL0: u64 = 0x01000;
const IXGBE_RDBAH0: u64 = 0x01004;
const IXGBE_RDLEN0: u64 = 0x01008;
const IXGBE_RDH0: u64 = 0x01010;
const IXGBE_SRRCTL0: u64 = 0x01014;
const IXGBE_RDT0: u64 = 0x01018;
const IXGBE_RXDCTL0: u64 = 0x01028;
const IXGBE_TDBAL0: u64 = 0x06000;
const IXGBE_TDBAH0: u64 = 0x06004;
const IXGBE_TDLEN0: u64 = 0x06008;
const IXGBE_TDH0: u64 = 0x06010;
const IXGBE_TDT0: u64 = 0x06018;
const IXGBE_TXDCTL0: u64 = 0x06028;
const IXGBE_MAXFRS: u64 = 0x04268;
const IXGBE_DMATXCTL: u64 = 0x04A80;
const IXGBE_FCTRL: u64 = 0x05080;
const IXGBE_RXCTRL: u64 = 0x03000;
const IXGBE_CTRL_EXT: u64 = 0x00018;
const IXGBE_IVAR0: u64 = 0x00900;
const IXGBE_EIAC: u64 = 0x00810;
const IXGBE_EIMS_EX0: u64 = 0x00AA0;
const IXGBE_EITR0: u64 = 0x00820;
const IXGBE_GPIE: u64 = 0x00898;
const IXGBE_LINKS: u64 = 0x042A4;
const IXGBE_RAL0: u64 = 0x0A200;
const IXGBE_RAH0: u64 = 0x0A204;
const IXGBE_CTRL: u64 = 0x00000;
const IXGBE_EERD: u64 = 0x10010;
const IXGBE_FWSM: u64 = 0x10148;
const IXGBE_AUTOC2: u64 = 0x042A8;
const IXGBE_MSCA: u64 = 0x0425C;
const IXGBE_MSRWD: u64 = 0x04260;
const IXGBE_SECRXSTAT: u64 = 0x08D04;
const IXGBE_WUC: u64 = 0x05800;
const IXGBE_WUFC: u64 = 0x05808;

const IXGBE_CTRL_LNK_RST: u32 = 0x0000_0008;
const IXGBE_CTRL_RST: u32 = 0x0400_0000;
const IXGBE_DMATXCTL_TE: u32 = 0x1;
const IXGBE_CTRL_GIO_DIS: u32 = 0x0000_0004;
const IXGBE_CTRL_EXT_DRV_LOAD: u32 = 0x1000_0000;
const IXGBE_TXDCTL_ENABLE: u32 = 0x0200_0000;
const IXGBE_TXDCTL_SWFLSH: u32 = 0x0400_0000;
const IXGBE_RXDCTL_ENABLE: u32 = 0x0200_0000;
const IXGBE_RXDCTL_SWFLSH: u32 = 0x0400_0000;
const IXGBE_RXDCTL_VME: u32 = 0x4000_0000;
const IXGBE_RXCTRL_RXEN: u32 = 0x0000_0001;
const IXGBE_SRRCTL_DESCTYPE_ADV_ONEBUF: u32 = 0x0200_0000;
const IXGBE_FCTRL_BAM: u32 = 0x0000_0400;
const IXGBE_FCTRL_UPE: u32 = 0x0000_0200;
const IXGBE_FCTRL_MPE: u32 = 0x0000_0100;
const IXGBE_GPIE_MSIX_MODE: u32 = 0x0000_0010;
const IXGBE_GPIE_EIAME: u32 = 0x4000_0000;
const IXGBE_LINKS_UP: u32 = 0x4000_0000;
const IXGBE_LINKS_SPEED_10G: u32 = 0x3000_0000;
const IXGBE_WUC_PME_EN: u32 = 0x0000_0002;
const IXGBE_WUFC_MAG: u32 = 0x0000_0002;
const IXGBE_EERD_DONE: u32 = 0x0000_0002;
const IXGBE_FWSM_FW_MODE_PT: u32 = 0x0000_0004;
const IXGBE_AUTOC2_LINK_DISABLE_ON_D3_MASK: u32 = 0x5000_0000;
const IXGBE_AUTOC2_LINK_DISABLE_MASK: u32 = 0x7000_0000;
const IXGBE_MSCA_WRITE: u32 = 0x0400_0000;
const IXGBE_MSCA_READ: u32 = 0x0C00_0000;
const IXGBE_MSCA_MDI_COMMAND: u32 = 0x4000_0000;
/// `MDIO_CTRL1` of `MDIO_MMD_VEND1`, and the low-power bit in it.
const PHY_VEND1_CTRL1: u32 = 30 << 16;
const IXGBE_MDIO_PHY_SET_LOW_POWER_MODE: u16 = 0x0800;
const IXGBE_RXDADV_ERR_CE: u32 = 0x0100_0000;
const IXGBE_RXDADV_ERR_OSE: u32 = 0x1000_0000;
const IXGBE_RXDADV_ERR_TCPE: u32 = 0x4000_0000;
const IXGBE_RXD_STAT_DD: u32 = 0x01;
const IXGBE_RXD_STAT_EOP: u32 = 0x02;

const DEV_82599_KX4: u16 = 0x10F7;
const DEV_82599_KR: u16 = 0x1517;
const DEV_X540: u16 = 0x1528;
const DMA_BASE: u64 = 0x7_0000_0000;
const DMA_SPAN: u64 = 1 << 16;
const MAC: [u8; 6] = [0x00, 0x1b, 0x21, 0xaa, 0xbb, 0xcc];

// ── The model ──────────────────────────────────────────────────────

#[derive(Default)]
struct Port {
    did: u16,
    regs: BTreeMap<u64, u32>,
    /// NVM words other than 0: without any, no LESM and no DEVICE_CAPS bits.
    eeprom: BTreeMap<u16, u16>,
    /// The PHY at MDIO address 0, by MMD << 16 | register.
    phy: BTreeMap<u32, u16>,
    dma: Vec<Vec<u8>>,
    tx_complete: bool,
    msix: bool,
    irq_handler: bool,
    pollers: usize,
    bus_master: bool,
    retained: Option<u32>,
    ifindex: u32,
    mac: Option<[u8; 6]>,
    unregistered: bool,
    link: Vec<(u32, u32, u32)>,
    tx_frames: Vec<Vec<u8>>,
    rx_frames: Vec<Vec<u8>>,
    txdctl_writes: Vec<u32>,
    /// How often the MAC was reset.
    resets: u32,
    /// `narf_register_device_pm`, `narf_netif_set_ethtool_callback`.
    sleep_callback: usize,
    ethtool_callback: usize,
    /// `device_set_wakeup_enable` as the driver left it.
    wakeup: Option<bool>,
}

struct Model {
    ports: BTreeMap<u64, Port>,
    ids: Vec<u16>,
    clock: u64,
    next_token: u64,
}

static MODEL: Mutex<Model> = Mutex::new(Model {
    ports: BTreeMap::new(),
    ids: Vec::new(),
    clock: 0,
    next_token: 0x100,
});
/// The driver's device table and `exit` are global: one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn model() -> MutexGuard<'static, Model> {
    MODEL.lock().unwrap_or_else(|e| e.into_inner())
}

fn with_port<R>(token: u64, f: impl FnOnce(&mut Port) -> R) -> R {
    let mut m = model();
    f(m.ports.get_mut(&token).expect("modelled port"))
}

fn dma_locate(addr: u64) -> (usize, usize) {
    let rel = addr - DMA_BASE;
    ((rel / DMA_SPAN) as usize, (rel % DMA_SPAN) as usize)
}

impl Port {
    fn reg(&self, off: u64) -> u32 {
        self.regs.get(&off).copied().unwrap_or(0)
    }

    fn read(&self, off: u64) -> u32 {
        if off == IXGBE_SECRXSTAT {
            return 1; // SECRX_RDY: the security block drains at once.
        }
        self.reg(off)
    }

    fn write(&mut self, off: u64, value: u32) {
        let stored = match off {
            IXGBE_CTRL if value & (IXGBE_CTRL_RST | IXGBE_CTRL_LNK_RST) != 0 => {
                // The reset self-clears and takes GIO_DIS and the receive
                // filter with it.
                self.resets += 1;
                self.regs.remove(&IXGBE_FCTRL);
                value & !(IXGBE_CTRL_RST | IXGBE_CTRL_LNK_RST | IXGBE_CTRL_GIO_DIS)
            }
            IXGBE_EERD => {
                let word = self.eeprom.get(&((value >> 2) as u16 & 0x3FFF));
                IXGBE_EERD_DONE | (u32::from(word.copied().unwrap_or(0)) << 16)
            }
            IXGBE_MSCA => {
                let at = value & 0x001F_FFFF;
                let here = value & 0x03E0_0000 == 0;
                match value & IXGBE_MSCA_READ {
                    IXGBE_MSCA_READ => {
                        let known = self.phy.get(&at).copied().unwrap_or(0);
                        let data = if here { known } else { 0xFFFF };
                        self.regs.insert(IXGBE_MSRWD, u32::from(data) << 16);
                    }
                    IXGBE_MSCA_WRITE if here => {
                        let data = self.reg(IXGBE_MSRWD) as u16;
                        self.phy.insert(at, data);
                    }
                    _ => {}
                }
                value & !IXGBE_MSCA_MDI_COMMAND
            }
            IXGBE_TXDCTL0 => {
                self.txdctl_writes.push(value);
                if value & IXGBE_TXDCTL_SWFLSH != 0 {
                    value & !(IXGBE_TXDCTL_SWFLSH | IXGBE_TXDCTL_ENABLE)
                } else {
                    value
                }
            }
            IXGBE_RXDCTL0 => value & !IXGBE_RXDCTL_SWFLSH,
            _ => value,
        };
        self.regs.insert(off, stored);
        if off == IXGBE_TDT0 {
            self.run_tx(value);
        }
    }

    fn dma_bytes(&self, addr: u64, len: usize) -> Vec<u8> {
        let (h, off) = dma_locate(addr);
        self.dma[h][off..off + len].to_vec()
    }

    fn dma_put(&mut self, addr: u64, bytes: &[u8]) {
        let (h, off) = dma_locate(addr);
        self.dma[h][off..off + bytes.len()].copy_from_slice(bytes);
    }

    fn tx_ring(&self) -> u64 {
        u64::from(self.reg(IXGBE_TDBAL0)) | (u64::from(self.reg(IXGBE_TDBAH0)) << 32)
    }

    fn rx_ring(&self) -> u64 {
        u64::from(self.reg(IXGBE_RDBAL0)) | (u64::from(self.reg(IXGBE_RDBAH0)) << 32)
    }

    /// The TX engine: fetch TDH..tail, send each buffer, write DD back.
    fn run_tx(&mut self, tail: u32) {
        if self.reg(IXGBE_TXDCTL0) & IXGBE_TXDCTL_ENABLE == 0 || !self.tx_complete {
            return;
        }
        let count = self.reg(IXGBE_TDLEN0) / 16;
        let ring = self.tx_ring();
        let mut head = self.reg(IXGBE_TDH0);
        while head != tail && count != 0 {
            let desc_addr = ring + u64::from(head) * 16;
            let desc = self.dma_bytes(desc_addr, 16);
            let buf = u64::from_le_bytes(desc[0..8].try_into().unwrap());
            let cmd = u32::from_le_bytes(desc[8..12].try_into().unwrap());
            let frame = self.dma_bytes(buf, (cmd & 0xFFFF) as usize);
            self.tx_frames.push(frame);
            let mut status = desc[12];
            status |= 1; // DD
            self.dma_put(desc_addr + 12, &[status]);
            head = (head + 1) % count;
        }
        self.regs.insert(IXGBE_TDH0, head);
    }

    /// The RX engine: write `payload` into `slot`'s buffer and its
    /// advanced write-back. Returns the buffer address the slot carried.
    fn rx_complete(&mut self, slot: usize, status_error: u32, len: u16, payload: &[u8]) -> u64 {
        let desc_addr = self.rx_ring() + (slot * 16) as u64;
        let desc = self.dma_bytes(desc_addr, 16);
        let buf = u64::from_le_bytes(desc[0..8].try_into().unwrap());
        self.dma_put(buf, payload);
        let mut wb = [0u8; 16];
        wb[8..12].copy_from_slice(&status_error.to_le_bytes());
        wb[12..14].copy_from_slice(&len.to_le_bytes());
        self.dma_put(desc_addr, &wb);
        buf
    }
}

/// A fresh, reset-idle 82599 port with a valid RAR0 and link up at 10G.
fn new_port(did: u16) -> u64 {
    let mut m = model();
    m.next_token += 1;
    let token = m.next_token;
    let mut port = Port {
        did,
        tx_complete: true,
        ..Port::default()
    };
    port.regs.insert(
        IXGBE_RAL0,
        u32::from_le_bytes([MAC[0], MAC[1], MAC[2], MAC[3]]),
    );
    port.regs.insert(
        IXGBE_RAH0,
        u32::from(u16::from_le_bytes([MAC[4], MAC[5]])) | (1 << 31),
    );
    port.regs
        .insert(IXGBE_LINKS, IXGBE_LINKS_UP | IXGBE_LINKS_SPEED_10G);
    m.ports.insert(token, port);
    token
}

fn probed(did: u16) -> u64 {
    let token = new_port(did);
    assert_eq!(probe_c(token, 0), 0, "probe of {did:#06x}");
    token
}

// ── KSYMTAB mocks ──────────────────────────────────────────────────

#[unsafe(no_mangle)]
extern "C" fn narf_monotonic_ns() -> u64 {
    let mut m = model();
    m.clock += 1_000;
    m.clock
}

#[unsafe(no_mangle)]
extern "C" fn narf_udelay(ns: u64) -> i32 {
    assert!(ns != 0 && ns <= 1_000_000_000, "narf_udelay range");
    model().clock += ns;
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_printk(_: *const u8, _: usize) -> i32 {
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_register_pci_driver(
    name: *const u8,
    name_len: usize,
    vendor: u16,
    device: u16,
    probe: usize,
) -> i32 {
    // SAFETY: the driver passes its static name.
    let name = unsafe { core::slice::from_raw_parts(name, name_len) };
    assert_eq!(name, b"ixgbe");
    assert_eq!(vendor, 0x8086);
    assert_ne!(probe, 0);
    model().ids.push(device);
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_pci_prepare_probe(_: u64) -> i32 {
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_pci_identity(dev: u64, out: *mut u8, len: usize) -> i32 {
    assert!(len >= 16);
    let did = with_port(dev, |p| p.did);
    let mut record = [0u8; 16];
    record[0..2].copy_from_slice(&0x8086u16.to_le_bytes());
    record[2..4].copy_from_slice(&did.to_le_bytes());
    // SAFETY: the caller supplies `len` >= 16 writable bytes.
    unsafe { core::ptr::copy_nonoverlapping(record.as_ptr(), out, record.len()) };
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_pci_config_read32(_: u64, _: u16, out: *mut u32) -> i32 {
    // SAFETY: the caller supplies one writable u32.
    unsafe { out.write(0) };
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_pci_enable(dev: u64, bits: u16) -> i32 {
    if bits & (1 << 2) != 0 {
        with_port(dev, |p| p.bus_master = true);
    }
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_bar_map(_: u64, bar: u8) -> u64 {
    assert_eq!(bar, 0);
    1
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32 {
    assert_eq!(bar, 1);
    let value = with_port(dev, |p| p.read(off));
    // SAFETY: the caller supplies one writable u32.
    unsafe { out.write(value) };
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_mmio_write32(dev: u64, bar: u64, off: u64, value: u32) -> i32 {
    assert_eq!(bar, 1);
    with_port(dev, |p| p.write(off, value));
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_dma_alloc(dev: u64, len: usize) -> u64 {
    assert!(len as u64 <= DMA_SPAN);
    with_port(dev, |p| {
        p.dma.push(std::vec![0xA5; len]);
        p.dma.len() as u64
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_dma_addr(dev: u64, dma: u64, off: u64, out: *mut u64) -> i32 {
    let ok = with_port(dev, |p| dma >= 1 && (dma as usize) <= p.dma.len());
    if !ok {
        return -22;
    }
    // SAFETY: the caller supplies one writable u64.
    unsafe { out.write(DMA_BASE + (dma - 1) * DMA_SPAN + off) };
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_dma_write(
    dev: u64,
    dma: u64,
    off: u64,
    src: *const u8,
    len: usize,
) -> i32 {
    // SAFETY: the caller supplies `len` readable bytes.
    let bytes = unsafe { core::slice::from_raw_parts(src, len) };
    with_port(dev, |p| {
        let buf = &mut p.dma[(dma - 1) as usize];
        let off = off as usize;
        assert!(off + len <= buf.len(), "DMA write in bounds");
        buf[off..off + len].copy_from_slice(bytes);
    });
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_dma_read(dev: u64, dma: u64, off: u64, dst: *mut u8, len: usize) -> i32 {
    let bytes = with_port(dev, |p| {
        let buf = &p.dma[(dma - 1) as usize];
        let off = off as usize;
        assert!(off + len <= buf.len(), "DMA read in bounds");
        buf[off..off + len].to_vec()
    });
    // SAFETY: the caller supplies `len` writable bytes.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, len) };
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_dma_wait8(
    dev: u64,
    dma: u64,
    off: u64,
    mask: u8,
    expected: u8,
    timeout_ns: u64,
) -> i32 {
    let byte = with_port(dev, |p| p.dma[(dma - 1) as usize][off as usize]);
    if byte & mask == expected {
        return 0;
    }
    model().clock += timeout_ns;
    -110
}

#[unsafe(no_mangle)]
extern "C" fn narf_dma_retain_on_teardown(dev: u64, retain: u32) -> i32 {
    with_port(dev, |p| p.retained = Some(retain));
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_msix_enable(dev: u64) -> i32 {
    if with_port(dev, |p| p.msix) {
        0
    } else {
        -95
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_msix_claim(_: u64, out: *mut u16) -> i32 {
    // SAFETY: the caller supplies one writable u16.
    unsafe { out.write(42) };
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_irq_set_handler(dev: u64, vector: u16, callback: usize, cookie: u64) -> i32 {
    assert_eq!(vector, 42);
    assert_eq!(callback, datapath_irq as usize);
    assert_eq!(cookie, dev);
    with_port(dev, |p| p.irq_handler = true);
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_spawn_poller(dev: u64, callback: usize, cookie: u64) -> i32 {
    assert_eq!(callback, datapath_poll as usize);
    assert_eq!(cookie, dev);
    with_port(dev, |p| p.pollers += 1);
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_netif_register_with_context(
    dev: u64,
    mac: *const u8,
    tx: usize,
    out: *mut u32,
) -> i32 {
    assert_eq!(tx, net_tx as usize);
    let mut addr = [0u8; 6];
    // SAFETY: the caller supplies six readable bytes.
    unsafe { core::ptr::copy_nonoverlapping(mac, addr.as_mut_ptr(), 6) };
    let ifindex = (dev & 0xFFFF) as u32 + 1;
    with_port(dev, |p| {
        p.mac = Some(addr);
        p.ifindex = ifindex;
    });
    // SAFETY: the caller supplies one writable u32.
    unsafe { out.write(ifindex) };
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_netif_unregister(dev: u64, ifindex: u32) -> i32 {
    with_port(dev, |p| {
        assert_eq!(ifindex, p.ifindex);
        p.unregistered = true;
    });
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_netif_rx(dev: u64, ifindex: u32, frame: *mut u8, len: usize) -> i32 {
    // SAFETY: the caller lends `len` initialized bytes for the call.
    let bytes = unsafe { core::slice::from_raw_parts(frame, len) }.to_vec();
    with_port(dev, |p| {
        assert_eq!(ifindex, p.ifindex);
        p.rx_frames.push(bytes);
    });
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_netif_set_link_info(
    dev: u64,
    ifindex: u32,
    carrier: u32,
    speed: u32,
    duplex: u32,
) -> i32 {
    with_port(dev, |p| {
        assert_eq!(ifindex, p.ifindex);
        p.link.push((carrier, speed, duplex));
    });
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_register_device_pm(dev: u64, callback: usize, cookie: u64) -> i32 {
    assert_eq!(cookie, dev);
    with_port(dev, |p| p.sleep_callback = callback);
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_pci_pm_op(dev: u64, op: u32, arg: u32) -> i32 {
    assert_eq!(op, 4, "device_set_wakeup_enable");
    with_port(dev, |p| p.wakeup = Some(arg != 0));
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_netif_set_ethtool_callback(
    dev: u64,
    ifindex: u32,
    version: u32,
    callback: usize,
    cookie: u64,
    _: *const u8,
    names_len: usize,
) -> i32 {
    assert_eq!((version, cookie, names_len), (2, dev, 0));
    with_port(dev, |p| {
        assert_eq!(ifindex, p.ifindex);
        p.ethtool_callback = callback;
    });
    0
}

/// `ETH_OP_SET_WOL`.
fn set_wol(token: u64, wolopts: u32) -> i32 {
    let mut info = [0u8; 16];
    info[4..8].copy_from_slice(&wolopts.to_ne_bytes());
    let mut len = 0;
    ethtool(
        token,
        27,
        info.as_ptr(),
        info.len(),
        core::ptr::null_mut(),
        0,
        &mut len,
    )
}

fn send(token: u64, frame: &[u8]) -> i32 {
    net_tx(token, frame.as_ptr(), frame.len())
}

// ── Tests ──────────────────────────────────────────────────────────

#[test]
fn registers_82599_and_x540_ids_only() {
    let _g = serial();
    model().ids.clear();
    register();
    let ids = model().ids.clone();
    assert_eq!(ids.len(), 18);
    for id in [
        0x10FB, 0x10F7, 0x1517, 0x151C, 0x1557, 0x1558, 0x1528, 0x1560,
    ] {
        assert!(ids.contains(&id), "{id:#06x} registered");
    }
    // X550/X550EM/E610 stay built-in only; 0x10B6 (82598) never was ixgbe's.
    for id in [
        0x1563, 0x15AB, 0x15E4, 0x15E5, 0x57AE, 0x57AF, 0x57B0, 0x57B1, 0x10B6,
    ] {
        assert!(!ids.contains(&id), "{id:#06x} not registered");
    }
}

#[test]
fn probe_rejects_unported_macs() {
    let _g = serial();
    let token = new_port(0x1563); // X550
    assert_eq!(probe_c(token, 0), -19);
    assert!(!with_port(token, |p| p.bus_master));
}

#[test]
fn probe_programs_the_linux_datapath() {
    let _g = serial();
    let token = probed(DEV_82599_KX4);
    with_port(token, |p| {
        // MAXFRS.MFS = MTU + 18; SRRCTL one 2-KiB buffer, advanced one-buffer
        // descriptors (`ixgbe_set_rx_buffer_len`, `ixgbe_configure_srrctl`).
        assert_eq!(p.reg(IXGBE_MAXFRS) >> 16, 1518);
        assert_eq!(p.reg(IXGBE_SRRCTL0), 2 | IXGBE_SRRCTL_DESCTYPE_ADV_ONEBUF);
        assert!(p.reg(IXGBE_MAXFRS) >> 16 <= (p.reg(IXGBE_SRRCTL0) & 0x1F) * 1024);
        assert_eq!(p.reg(IXGBE_RDLEN0), (RX_RING_LEN * 16) as u32);
        assert_eq!(p.reg(IXGBE_RDH0), 0);
        assert_eq!(p.reg(IXGBE_RDT0), (RX_RING_LEN - 1) as u32);
        let rxdctl = p.reg(IXGBE_RXDCTL0);
        assert_ne!(rxdctl & IXGBE_RXDCTL_ENABLE, 0);
        assert_eq!(rxdctl & IXGBE_RXDCTL_VME, 0, "VLAN tags stay in the frame");
        assert_eq!(p.reg(IXGBE_TDLEN0), (TX_RING_LEN * 16) as u32);
        assert_ne!(p.reg(IXGBE_TXDCTL0) & IXGBE_TXDCTL_ENABLE, 0);
        assert_eq!(
            p.reg(IXGBE_FCTRL),
            IXGBE_FCTRL_BAM | IXGBE_FCTRL_UPE | IXGBE_FCTRL_MPE
        );
        assert_ne!(p.reg(IXGBE_RXCTRL) & IXGBE_RXCTRL_RXEN, 0);
        assert_ne!(p.reg(IXGBE_CTRL_EXT) & IXGBE_CTRL_EXT_DRV_LOAD, 0);
        // Every RX slot is armed with its own buffer and a zero header word.
        let ring = p.rx_ring();
        for slot in 0..RX_RING_LEN {
            let desc = p.dma_bytes(ring + (slot * 16) as u64, 16);
            assert_ne!(u64::from_le_bytes(desc[0..8].try_into().unwrap()), 0);
            assert_eq!(&desc[8..16], &[0u8; 8]);
        }
        assert!(p.bus_master);
        assert_eq!(p.retained, Some(1));
        assert_eq!(p.mac, Some(MAC));
        assert_eq!(p.pollers, 1);
        assert!(!p.irq_handler);
        assert_eq!(p.link.last(), Some(&(1, 10_000, 2)));
    });
}

#[test]
fn msix_routes_queue_zero_and_other_causes_to_entry_zero() {
    let _g = serial();
    let token = new_port(DEV_82599_KX4);
    with_port(token, |p| p.msix = true);
    assert_eq!(probe_c(token, 0), 0);
    with_port(token, |p| {
        assert!(p.irq_handler);
        // IVAR0: RX queue 0 and TX queue 0 on vector 0, both valid.
        assert_eq!(p.reg(IXGBE_IVAR0) & 0xFFFF, 0x8080);
        assert_eq!(p.reg(IXGBE_EIAC), 1);
        assert_eq!(p.reg(IXGBE_EIMS_EX0), 1);
        assert_eq!(p.reg(IXGBE_EITR0), 200);
        let gpie = p.reg(IXGBE_GPIE);
        assert_eq!(
            gpie & (IXGBE_GPIE_MSIX_MODE | IXGBE_GPIE_EIAME),
            IXGBE_GPIE_MSIX_MODE | IXGBE_GPIE_EIAME
        );
    });
    // The vector callback re-enables queue 0 after cleaning.
    with_port(token, |p| p.regs.insert(IXGBE_EIMS_EX0, 0));
    assert_eq!(datapath_irq(token), 0);
    assert_eq!(with_port(token, |p| p.reg(IXGBE_EIMS_EX0)), 1);
}

#[test]
fn tx_posts_advanced_descriptors_and_pads_runts() {
    let _g = serial();
    let token = probed(DEV_82599_KX4);
    let frame: Vec<u8> = (0..60u8).collect();
    assert_eq!(send(token, &frame), 0);
    assert_eq!(send(token, &[0xEE; 10]), 0);
    with_port(token, |p| {
        assert_eq!(p.tx_frames.len(), 2);
        assert_eq!(p.tx_frames[0], frame);
        let mut runt = std::vec![0xEE; 10];
        runt.resize(17, 0);
        assert_eq!(p.tx_frames[1], runt, "padded to 17 bytes with zeros");
        let desc = p.dma_bytes(p.tx_ring(), 16);
        let cmd = u32::from_le_bytes(desc[8..12].try_into().unwrap());
        let olinfo = u32::from_le_bytes(desc[12..16].try_into().unwrap());
        // DTYP data | DEXT | RS | IFCS | EOP (Linux IXGBE_ADVTXD_* /
        // IXGBE_TXD_CMD_*), PAYLEN << 14, DD written back.
        assert_eq!(
            cmd,
            60 | 0x0030_0000 | 0x2000_0000 | 0x0800_0000 | 0x0200_0000 | 0x0100_0000
        );
        assert_eq!(olinfo, (60 << 14) | 1);
        assert_eq!(p.reg(IXGBE_TDT0), 2);
    });
    assert_eq!(send(token, &[0u8; TX_FRAME_MAX + 1]), -90);
}

#[test]
fn tx_timeout_recovers_the_ring_instead_of_retiring() {
    let _g = serial();
    let token = probed(DEV_82599_KX4);
    with_port(token, |p| {
        p.tx_complete = false;
        p.txdctl_writes.clear();
    });
    assert_eq!(send(token, &[1u8; 64]), -110);
    with_port(token, |p| {
        // `ixgbe_disable_tx` flush, then `ixgbe_configure_tx_ring`.
        assert_eq!(
            p.txdctl_writes,
            std::vec![IXGBE_TXDCTL_SWFLSH, 0, IXGBE_TXDCTL_ENABLE]
        );
        assert_eq!(p.reg(IXGBE_TDH0), 0);
        assert_eq!(p.reg(IXGBE_TDT0), 0);
        assert_eq!(p.reg(IXGBE_TDLEN0), (TX_RING_LEN * 16) as u32);
        p.tx_complete = true;
    });
    let state = device_state(token).unwrap();
    assert!(state.ready.load(Ordering::Acquire), "device stays live");
    assert_eq!(send(token, &[2u8; 64]), 0);
    with_port(token, |p| {
        assert_eq!(p.reg(IXGBE_TDT0), 1, "the ring restarted at slot 0");
        assert_eq!(p.tx_frames, std::vec![std::vec![2u8; 64]]);
    });
}

#[test]
fn rx_checks_eop_and_frame_errors() {
    let _g = serial();
    let token = probed(DEV_82599_KX4);
    let good0: Vec<u8> = (0..64u8).collect();
    let good4: Vec<u8> = (100..190u8).collect();
    let dd_eop = IXGBE_RXD_STAT_DD | IXGBE_RXD_STAT_EOP;
    let bufs = with_port(token, |p| {
        [
            p.rx_complete(0, dd_eop, 64, &good0),
            // CRC error: dropped.
            p.rx_complete(1, dd_eop | IXGBE_RXDADV_ERR_CE, 64, &[7; 64]),
            // A frame spanning two buffers: both halves dropped.
            p.rx_complete(2, IXGBE_RXD_STAT_DD, 2048, &[8; 2048]),
            p.rx_complete(3, dd_eop, 100, &[9; 100]),
            // An L4 checksum error is not a frame error (Linux delivers).
            p.rx_complete(4, dd_eop | IXGBE_RXDADV_ERR_TCPE, 90, &good4),
            // Oversize: dropped.
            p.rx_complete(5, dd_eop | IXGBE_RXDADV_ERR_OSE, 64, &[6; 64]),
        ]
    });
    assert_eq!(datapath_poll(token), 0);
    with_port(token, |p| {
        assert_eq!(p.rx_frames, std::vec![good0.clone(), good4.clone()]);
        // Each consumed slot is re-armed with its own buffer, DD cleared,
        // and handed back through RDT.
        let ring = p.rx_ring();
        for (slot, buf) in bufs.iter().enumerate() {
            let desc = p.dma_bytes(ring + (slot * 16) as u64, 16);
            assert_eq!(u64::from_le_bytes(desc[0..8].try_into().unwrap()), *buf);
            assert_eq!(&desc[8..16], &[0u8; 8]);
        }
        assert_eq!(p.reg(IXGBE_RDT0), 5);
    });
    assert!(!device_state(token)
        .unwrap()
        .rx_discard
        .load(Ordering::Relaxed));
}

#[test]
fn rx_busy_claim_serializes_irq_and_poller_cleaning() {
    let _g = serial();
    let token = probed(DEV_82599_KX4);
    let dd_eop = IXGBE_RXD_STAT_DD | IXGBE_RXD_STAT_EOP;
    with_port(token, |p| {
        p.rx_complete(0, dd_eop, 60, &[3; 60]);
    });
    let state = device_state(token).unwrap();
    state.rx_busy.store(true, Ordering::Release);
    assert_eq!(datapath_irq(token), 0);
    assert_eq!(datapath_poll(token), 0);
    assert!(with_port(token, |p| p.rx_frames.is_empty()));
    state.rx_busy.store(false, Ordering::Release);
    assert_eq!(datapath_poll(token), 0);
    assert_eq!(with_port(token, |p| p.rx_frames.len()), 1);
}

#[test]
fn rx_verdict_follows_linux_cleanup_headers() {
    let dd_eop = IXGBE_RXD_STAT_DD | IXGBE_RXD_STAT_EOP;
    assert_eq!(rx_verdict(dd_eop, 60, false), RxVerdict::Deliver(60));
    assert_eq!(rx_verdict(dd_eop, 60, true), RxVerdict::Drop);
    assert_eq!(
        rx_verdict(IXGBE_RXD_STAT_DD, 2048, false),
        RxVerdict::Continue
    );
    for err in [
        0x0100_0000,
        0x0200_0000,
        0x0800_0000,
        0x1000_0000,
        0x2000_0000,
    ] {
        assert_eq!(
            rx_verdict(dd_eop | err, 60, false),
            RxVerdict::Drop,
            "{err:#x}"
        );
    }
    // IPE/TCPE are checksum results, not frame errors.
    assert_eq!(
        rx_verdict(dd_eop | 0xC000_0000, 60, false),
        RxVerdict::Deliver(60)
    );
    assert_eq!(rx_verdict(dd_eop, 13, false), RxVerdict::Drop);
    assert_eq!(rx_verdict(dd_eop, DMA_BUF_LEN + 1, false), RxVerdict::Drop);
}

#[test]
fn mtu_program_is_consistent() {
    assert_eq!(MAXFRS_VALUE, 1518 << 16);
    assert_eq!(SRRCTL_BSIZE, 2);
    assert!(SRRCTL_BSIZE as usize * 1024 <= DMA_BUF_LEN);
    assert!((MAXFRS_VALUE >> 16) + 4 <= SRRCTL_BSIZE * 1024);
}

#[test]
fn link_down_is_published_and_gates_tx() {
    let _g = serial();
    let token = probed(DEV_82599_KX4);
    with_port(token, |p| p.regs.insert(IXGBE_LINKS, 0));
    let state = device_state(token).unwrap();
    state.next_link_ns.store(0, Ordering::Relaxed);
    assert_eq!(datapath_poll(token), 0);
    assert_eq!(
        with_port(token, |p| p.link.last().copied()),
        Some((0, 0, 0))
    );
    assert_eq!(send(token, &[0u8; 60]), -100);
    with_port(token, |p| {
        p.regs
            .insert(IXGBE_LINKS, IXGBE_LINKS_UP | IXGBE_LINKS_SPEED_10G)
    });
    state.next_link_ns.store(0, Ordering::Relaxed);
    assert_eq!(datapath_poll(token), 0);
    assert_eq!(
        with_port(token, |p| p.link.last().copied()),
        Some((1, 10_000, 2))
    );
    assert_eq!(send(token, &[0u8; 60]), 0);
}

/// `__ixgbe_shutdown` and `ixgbe_resume`, with registers that are gone after
/// the sleep.
#[test]
fn a_sleep_arms_the_magic_packet_and_resume_programs_the_port_again() {
    let _g = serial();
    let token = new_port(DEV_82599_KX4);
    with_port(token, |p| p.msix = true);
    assert_eq!(probe_c(token, 0), 0);
    let state = device_state(token).unwrap();
    // Every KX4 board wakes, by the magic packet at first.
    assert_eq!(state.wol(), (0x2e, 0x20));
    with_port(token, |p| {
        assert_eq!(p.sleep_callback, system_sleep as usize);
        assert_eq!(p.ethtool_callback, ethtool as usize);
        assert_eq!(p.wakeup, Some(true));
    });
    assert_eq!(set_wol(token, 1), -95, "no link change");
    assert_eq!(send(token, &[1u8; 60]), 0);

    let resets = with_port(token, |p| p.resets);
    // A pass that runs is waited for.
    state.rx_busy.store(true, Ordering::Release);
    assert_eq!(system_sleep(token, 1, 0), 1);
    state.rx_busy.store(false, Ordering::Release);
    assert_eq!(system_sleep(token, 1, 0), 0);
    assert_eq!(send(token, &[2u8; 60]), -100);
    assert_eq!(set_wol(token, 0), -16);
    let rings = with_port(token, |p| {
        // `ixgbe_down`.
        assert!(p.resets > resets);
        assert_eq!(p.reg(IXGBE_DMATXCTL) & IXGBE_DMATXCTL_TE, 0);
        assert_eq!(p.reg(IXGBE_FCTRL) & IXGBE_FCTRL_UPE, 0);
        assert_eq!(p.reg(IXGBE_WUFC), IXGBE_WUFC_MAG);
        assert_eq!(p.reg(IXGBE_WUC), IXGBE_WUC_PME_EN);
        assert_eq!(p.reg(IXGBE_RXCTRL) & IXGBE_RXCTRL_RXEN, 0);
        assert_eq!(p.reg(IXGBE_TXDCTL0) & IXGBE_TXDCTL_ENABLE, 0);
        assert_eq!(p.reg(IXGBE_RXDCTL0) & IXGBE_RXDCTL_ENABLE, 0);
        assert_eq!(p.reg(IXGBE_CTRL_EXT) & IXGBE_CTRL_EXT_DRV_LOAD, 0);
        assert_ne!(p.reg(IXGBE_CTRL) & IXGBE_CTRL_GIO_DIS, 0);
        assert_ne!(p.reg(IXGBE_FCTRL) & IXGBE_FCTRL_MPE, 0);
        assert_eq!(p.reg(IXGBE_AUTOC2) & IXGBE_AUTOC2_LINK_DISABLE_MASK, 0);
        assert_eq!(p.link.last(), Some(&(0, 0, 0)));
        let rings = (p.tx_ring(), p.rx_ring());
        p.regs.clear();
        p.regs
            .insert(IXGBE_LINKS, IXGBE_LINKS_UP | IXGBE_LINKS_SPEED_10G);
        rings
    });
    // The poller and the vector touch nothing meanwhile.
    assert_eq!(datapath_poll(token), 0);
    assert_eq!(datapath_irq(token), 0);
    assert_eq!(with_port(token, |p| p.regs.len()), 1);

    assert_eq!(system_sleep(token, 2, 0), 0);
    with_port(token, |p| {
        assert_eq!((p.reg(IXGBE_WUFC), p.reg(IXGBE_WUC)), (0, 0));
        assert_eq!((p.tx_ring(), p.rx_ring()), rings);
        assert_eq!((p.reg(IXGBE_TDH0), p.reg(IXGBE_TDT0)), (0, 0));
        assert_eq!(p.reg(IXGBE_RDT0), (RX_RING_LEN - 1) as u32);
        assert_eq!(p.reg(IXGBE_MAXFRS) >> 16, 1518);
        assert_ne!(p.reg(IXGBE_RXCTRL) & IXGBE_RXCTRL_RXEN, 0);
        assert_ne!(p.reg(IXGBE_CTRL_EXT) & IXGBE_CTRL_EXT_DRV_LOAD, 0);
        assert_eq!(
            p.reg(IXGBE_RAL0).to_le_bytes(),
            [MAC[0], MAC[1], MAC[2], MAC[3]]
        );
        assert_eq!(p.reg(IXGBE_RAH0) >> 31, 1);
        assert_eq!(p.reg(IXGBE_IVAR0) & 0xFFFF, 0x8080);
        assert_eq!((p.reg(IXGBE_EIAC), p.reg(IXGBE_EIMS_EX0)), (1, 1));
        let dd_eop = IXGBE_RXD_STAT_DD | IXGBE_RXD_STAT_EOP;
        p.rx_complete(0, dd_eop, 60, &[3; 60]);
    });
    assert_eq!(datapath_poll(token), 0);
    assert_eq!(send(token, &[4u8; 60]), 0);
    with_port(token, |p| {
        assert_eq!(p.link.last(), Some(&(1, 10_000, 2)));
        assert_eq!(p.rx_frames, std::vec![std::vec![3u8; 60]]);
        assert_eq!(p.tx_frames.last(), Some(&std::vec![4u8; 60]));
    });

    // With no filter nothing is armed.
    assert_eq!(set_wol(token, 0), 0);
    assert_eq!(system_sleep(token, 1, 0), 0);
    with_port(token, |p| {
        assert_eq!(p.wakeup, Some(false));
        assert_eq!((p.reg(IXGBE_WUFC), p.reg(IXGBE_WUC)), (0, 0));
    });
    assert_eq!(system_sleep(token, 2, 0), 0);
}

/// `ixgbe_stop_mac_link_on_d3_82599`: a port that does not wake drops its link
/// in D3 where the EEPROM lets the core clock stop, unless the firmware needs
/// the link.
#[test]
fn a_sleep_without_wake_options_drops_the_link_in_d3() {
    let _g = serial();
    let token = new_port(DEV_82599_KR);
    // EEPROM control word 2, core clock disable.
    with_port(token, |p| p.eeprom.insert(1, 2));
    assert_eq!(probe_c(token, 0), 0);
    let autoc2 = |mask: u32| with_port(token, |p| p.reg(IXGBE_AUTOC2)) & mask;
    assert_eq!(system_sleep(token, 1, 0), 0);
    assert_eq!(
        autoc2(IXGBE_AUTOC2_LINK_DISABLE_MASK),
        IXGBE_AUTOC2_LINK_DISABLE_ON_D3_MASK
    );
    assert_eq!(system_sleep(token, 2, 0), 0);
    assert_eq!(autoc2(IXGBE_AUTOC2_LINK_DISABLE_MASK), 0);

    with_port(token, |p| p.regs.insert(IXGBE_FWSM, IXGBE_FWSM_FW_MODE_PT));
    assert_eq!(system_sleep(token, 1, 0), 0);
    assert_eq!(autoc2(IXGBE_AUTOC2_LINK_DISABLE_MASK), 0);
    assert_eq!(system_sleep(token, 2, 0), 0);
}

/// `ixgbe_set_copper_phy_power`: the X540's PHY sleeps with a port that does
/// not wake, and the link service powers it up again.
#[test]
fn a_sleep_without_wake_options_powers_the_x540_phy_down() {
    let _g = serial();
    let token = new_port(DEV_X540);
    with_port(token, |p| {
        // STAT2 "present" and the ID of the PMA/PMD.
        p.phy
            .extend([(0x1_0008, 0x8000), (0x1_0002, 0x0154), (0x1_0003, 0x0200)]);
    });
    assert_eq!(probe_c(token, 0), 0);
    let low_power = || {
        let ctrl1 = with_port(token, |p| p.phy.get(&PHY_VEND1_CTRL1).copied());
        ctrl1.unwrap_or(0) & IXGBE_MDIO_PHY_SET_LOW_POWER_MODE != 0
    };
    assert_eq!(system_sleep(token, 1, 0), 0);
    assert!(low_power());
    assert_eq!(system_sleep(token, 2, 0), 0);
    assert_eq!(datapath_poll(token), 0);
    assert!(!low_power());
}

#[test]
fn exit_resets_the_mac_and_releases_dma() {
    let _g = serial();
    let token = probed(DEV_82599_KX4);
    exit();
    with_port(token, |p| {
        assert!(p.unregistered);
        assert_eq!(p.retained, Some(0), "reset proved the DMA quiesced");
        assert_eq!(p.reg(IXGBE_CTRL_EXT) & IXGBE_CTRL_EXT_DRV_LOAD, 0);
        assert_eq!(p.reg(IXGBE_RXCTRL) & IXGBE_RXCTRL_RXEN, 0);
    });
    assert_eq!(datapath_poll(token), 0, "a late callback is a no-op");
}

/// Linux `IXGBE_TDT`/`IXGBE_RDT` and friends are the queue-0 blocks the
/// shared `queues.rs` computes.
#[test]
fn queue_zero_offsets_match_linux() {
    let rx = queues::rx_queue_regs(0).unwrap();
    let tx = queues::tx_queue_regs(0).unwrap();
    assert_eq!(
        (rx.rdbal, rx.rdbah, rx.rdlen, rx.rdh, rx.rdt, rx.srrctl, rx.rxdctl),
        (
            IXGBE_RDBAL0,
            IXGBE_RDBAH0,
            IXGBE_RDLEN0,
            IXGBE_RDH0,
            IXGBE_RDT0,
            IXGBE_SRRCTL0,
            IXGBE_RXDCTL0
        )
    );
    assert_eq!(
        (tx.tdbal, tx.tdbah, tx.tdlen, tx.tdh, tx.tdt, tx.txdctl),
        (
            IXGBE_TDBAL0,
            IXGBE_TDBAH0,
            IXGBE_TDLEN0,
            IXGBE_TDH0,
            IXGBE_TDT0,
            IXGBE_TXDCTL0
        )
    );
}
