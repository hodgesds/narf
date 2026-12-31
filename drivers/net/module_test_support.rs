// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Host KABI/device model for the *compiled module* paths. Bus addresses are
//! deliberately unrelated to CPU pointers. Register layouts are checked
//! against Linux r8169_main.c / 8139too.c / mlx4 / igb /
//! vmxnet3_defs.h (not driver encoder round trips).
#![allow(dead_code)]
extern crate std;
use core::sync::atomic::{AtomicU64, Ordering};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{LazyLock, Mutex},
    vec::Vec,
};
pub static CLOCK: AtomicU64 = AtomicU64::new(0);
pub static STEP: AtomicU64 = AtomicU64::new(100);
pub static MODEL: LazyLock<Mutex<Model>> = LazyLock::new(|| Mutex::new(Model::default()));
type MmioReadHook = fn(&mut Model, u64, u64) -> Option<u32>;

#[derive(Default)]
pub struct Model {
    pub vendor: u16,
    pub device: u16,
    pub regs: BTreeMap<(u64, u64), u32>,
    pub ocp: BTreeMap<u32, u16>,
    pub dma: BTreeMap<u64, (usize, usize)>,
    pub next_dma: u64,
    pub probe: usize,
    pub remove: BTreeMap<u64, (usize, u64)>,
    pub tx: usize,
    pub tx_metadata: bool,
    pub control: usize,
    pub counters_stuck: bool,
    pub poll: usize,
    pub carrier: bool,
    pub speed: u32,
    pub duplex: u32,
    pub irq: bool,
    pub msix_missing: bool,
    pub irq_mask: Option<(u64, u64)>,
    pub drain: usize,
    pub nested_drain: bool,
    pub irq_on_rearm: u32,
    pub csi: u32,
    pub rtl_xid: u32,
    pub pm_callback: usize,
    /// `narf_register_device_pm`: callback and cookie.
    pub sleep_callback: (usize, u64),
    /// `device_set_wakeup_enable` as the driver left it.
    pub wakeup: Option<bool>,
    /// `narf_netif_set_ethtool_callback`: callback and cookie.
    pub ethtool: (usize, u64),
    pub saved_irq: bool,
    pub bus_master: bool,
    pub firmware_names: Vec<std::string::String>,
    pub power_state: u32,
    pub pm_ops: Vec<(u32, u32)>,
    pub pm_fail: Option<u32>,
    pub pme_pending: bool,
    pub aspm: bool,
    pub eri: BTreeMap<u32, u32>,
    pub csi_stuck: bool,
    pub phy_stuck: bool,
    pub an_restart_stuck: bool,
    pub firmware: Vec<u8>,
    pub fw_missing: bool,
    pub short_read: bool,
    pub closes: usize,
    pub fw_reads: Vec<(u64, usize)>,
    pub rx: Vec<Vec<u8>>,
    pub sent: Vec<Vec<u8>>,
    pub stuck_reset: bool,
    pub stuck_hcr: bool,
    pub stale_toggle: bool,
    pub fail_op: u16,
    pub commands: Vec<(u16, u32)>,
    pub mapped_fw_pages: usize,
    pub fw_pages: u16,
    pub freed: usize,
    pub retain: bool,
    pub auto_tx: bool,
    pub rtl_tx_consumer: usize,
    pub tx_queue: bool,
    pub tx_ring_len: u32,
    pub tx_running: bool,
    pub tx_pending: VecDeque<usize>,
    pub tx_completed: usize,
    pub tx_resets: usize,
    pub budgeted: bool,
    pub rtl_writes: Vec<(u64, u32, usize)>,
    pub rtl_phy_reset_reads: usize,
    pub rtl_phy_reset_stuck: bool,
    pub rtl_phy_reset_config_violation: bool,
    pub mtt: BTreeMap<u64, u64>,
    pub cq_cpu: usize,
    pub cq_context: Vec<u8>,
    pub wq_cpu: usize,
    pub qp_context: Vec<u8>,
    pub mlx4_page_size_set: bool,
    pub mlx4_link_down: bool,
    pub icm: BTreeMap<u64, u64>,
    pub mtt_base: u64,
    pub mlx4_reset_done: bool,
    pub fail_mlx4_reset: bool,
    pub catas_reads: usize,
    pub catas_offset: u64,
    pub catas_words: u32,
    pub sys_eqs: u16,
    pub mlx4_vep_steering: u8,
    pub mlx4_hash_collision: bool,
    pub mlx4_groups: BTreeMap<u32, Vec<u8>>,
    /// BAR length reported by `narf_bar_len`; 0 means 1 MiB.
    pub bar_len: u64,
    /// Device model kept by a driver's own tests: called after every MMIO
    /// write is stored, and before every MMIO read (`Some` overrides the
    /// stored value).
    pub write_hook: Option<fn(&mut Model, u64, u64, u32)>,
    pub read_hook: Option<MmioReadHook>,
    pub pci_ids: Vec<(u16, u16)>,
    pub revision: u8,
    pub dma_bits: Vec<u32>,
    pub next_low_dma: u64,
    pub msi_missing: bool,
    pub msi_enabled: bool,
    pub fd_phy: BTreeMap<u32, u16>,
    pub fd_desc: u8,
    pub fd_tx_next: usize,
    pub fd_rx_next: usize,
    pub fd_tx_hold: bool,
    pub fd_tx_error: bool,
    pub fd_mac_resets: usize,
    pub fd_txrx_resets: usize,
    pub igb_resets: usize,
    /// vmxnet3: every MMIO write as (BAR handle, offset, value), in order.
    pub vmx_writes: Vec<(u64, u64, u32)>,
    /// vmxnet3: `GET_LINK` reply (bit 0 carrier, bits 31:16 Mbps).
    pub vmx_link: u32,
    pub vmx_active: bool,
    pub vmx_activations: usize,
    pub vmx_fail_activate: bool,
    /// vmxnet3 device-side ring cursors: (index, generation).
    pub vmx_tx: (usize, u32),
    pub vmx_tx_comp: (usize, u32),
    pub vmx_rx: (usize, u32),
    pub vmx_rx_comp: (usize, u32),
    pub pci_command: u16,
    pub pci_commands: Vec<(u16, u16)>,
    pub intx_cb: usize,
    pub intx_fail: bool,
    pub intx_unmasks: usize,
    pub intx_released: bool,
    pub rtl8139_rx_write: usize,
    pub rtl8139_revid: u32,
    pub rtl8139_resets: usize,
    pub rtl8139_rx_restarts: usize,
    pub rtl8139_tx_hold: bool,
    pub rtl8139_tx_abort: bool,
}
impl Model {
    pub fn reg(&self, bar: u64, off: u64) -> u32 {
        *self.regs.get(&(bar, off)).unwrap_or(&0)
    }
    pub fn ptr(&self, bus: u64) -> *mut u8 {
        let (&base, &(cpu, len)) = self
            .dma
            .range(..=bus)
            .next_back()
            .expect("unmapped DMA address");
        assert!(bus - base < len as u64, "DMA outside allocation");
        (cpu + (bus - base) as usize) as *mut u8
    }
    pub fn setup_realtek(&mut self) {
        self.vendor = 0x10ec;
        self.device = 0x8125;
        self.auto_tx = true;
        self.csi = 0x55abcdef;
        self.rtl_xid = 0x641;
        self.ocp.insert(0xa402, 0x24);
        self.ocp.insert(0xa434, 0x218);
        self.ocp.insert(0xa40a, 0xde1);
        self.ocp.insert(0xa5d2, 6);
        self.ocp.insert(0xa6d0, 1);
        self.regs.insert((3, 0x40), 0x64100000);
        for (i, b) in [2u8, 1, 2, 3, 4, 5].iter().enumerate() {
            self.regs.insert((3, i as u64), u32::from(*b));
        }
        self.regs.insert((3, 0x6c), 2);
        self.regs.insert((3, 0xd3), 0x30);
        self.regs.insert((3, 0xe2), 0x0103);
    }
    /// nForce MAC (Linux forcedeth.c register layout) with one PHY at MII
    /// address 1. The address registers hold the BIOS (reversed) order of
    /// 00:11:22:33:44:55.
    pub fn setup_forcedeth(&mut self, device: u16) {
        self.vendor = 0x10de;
        self.device = device;
        self.regs.insert((1, 0xa8), 0x2233_4455);
        self.regs.insert((1, 0xac), 0x0011);
        for (reg, value) in [
            (0u32, 0x1000u16), // BMCR: autonegotiation on
            (1, 0x782d),       // BMSR: link, AN complete, no extended status
            (2, 0x0141),
            (3, 0x0cc2),
            (4, 0x01e1),
            (5, 0x45e1), // LPA: 10/100 full and half, pause
        ] {
            self.fd_phy.insert((1 << 5) | reg, value);
        }
    }
    pub fn fd_phy_set(&mut self, reg: u32, value: u16) {
        self.fd_phy.insert((1 << 5) | reg, value);
    }
    fn fd_dsize(&self) -> usize {
        if self.fd_desc == 3 {
            16
        } else {
            8
        }
    }
    fn fd_flaglen(&self) -> usize {
        if self.fd_desc == 3 {
            12
        } else {
            4
        }
    }
    fn fd_ring(&self, low: u64, high: u64) -> u64 {
        let high = if self.fd_desc == 3 {
            u64::from(self.reg(1, high)) << 32
        } else {
            0
        };
        high | u64::from(self.reg(1, low))
    }
    fn fd_buf(&self, d: *mut u32) -> u64 {
        // SAFETY: `d` is a live descriptor inside a model-owned allocation.
        unsafe {
            if self.fd_desc == 3 {
                (u64::from(d.read()) << 32) | u64::from(d.add(1).read())
            } else {
                u64::from(d.read())
            }
        }
    }
    /// Descriptor `slot` of the TX (`tx`) or RX ring.
    pub fn fd_desc_ptr(&self, tx: bool, slot: usize) -> *mut u32 {
        let ring = if tx {
            self.fd_ring(0x100, 0x148)
        } else {
            self.fd_ring(0x104, 0x14c)
        };
        // SAFETY: the ring is a live model-owned DMA allocation.
        unsafe { self.ptr(ring).add(slot * self.fd_dsize()).cast::<u32>() }
    }
    pub fn fd_flags(&self, tx: bool, slot: usize) -> u32 {
        // SAFETY: live descriptor; flaglen is inside it.
        unsafe { self.fd_desc_ptr(tx, slot).add(self.fd_flaglen() / 4).read() }
    }
    pub fn fd_rx_armed(&self) -> usize {
        let size = ((self.reg(1, 0x108) >> 16) + 1) as usize;
        (0..size)
            .filter(|&slot| self.fd_flags(false, slot) >> 31 != 0)
            .count()
    }
    /// The chip's TX engine (Linux `nv_start_xmit` contract): one
    /// descriptor per frame with LASTPACKET, length field = bytes - 1.
    pub fn fd_kick(&mut self) {
        let size = ((self.reg(1, 0x108) & 0xffff) + 1) as usize;
        let (last, mask, error) = match self.fd_desc {
            1 => (1u32 << 16, 0xffffu32, (1u32 << 30) | (1 << 19)),
            _ => (1 << 29, 0x3fff, (1 << 30) | (1 << 18)),
        };
        loop {
            let slot = self.fd_tx_next;
            let d = self.fd_desc_ptr(true, slot);
            let flags = self.fd_flags(true, slot);
            if flags >> 31 == 0 {
                break;
            }
            assert_ne!(
                flags & last,
                0,
                "single-descriptor frame without LASTPACKET"
            );
            let len = (flags & mask) as usize + 1;
            let bus = self.fd_buf(d);
            if self.fd_desc != 3 {
                assert!(bus + len as u64 <= 1 << 32, "32-bit descriptor above 4 GiB");
            }
            // SAFETY: the buffer is a live model-owned DMA allocation.
            let frame = unsafe { core::slice::from_raw_parts(self.ptr(bus), len) }.to_vec();
            self.sent.push(frame);
            let done = (flags & !(1 << 31)) | if self.fd_tx_error { error } else { 0 };
            // SAFETY: live descriptor.
            unsafe { d.add(self.fd_flaglen() / 4).write(done) };
            self.fd_tx_next = (slot + 1) % size;
            self.regs.insert((1, 0), self.reg(1, 0) | 0x10);
        }
    }
    /// Receive `frame` into the next RX descriptor, completing it with
    /// `flaglen` (the frame length must be in it).
    pub fn inject_forcedeth(&mut self, frame: &[u8], flaglen: u32) {
        let size = ((self.reg(1, 0x108) >> 16) + 1) as usize;
        let slot = self.fd_rx_next;
        let d = self.fd_desc_ptr(false, slot);
        assert_ne!(
            self.fd_flags(false, slot) >> 31,
            0,
            "RX descriptor not armed"
        );
        let bus = self.fd_buf(d);
        if self.fd_desc != 3 {
            assert!(bus + 2048 <= 1 << 32, "32-bit descriptor above 4 GiB");
        }
        // SAFETY: model-owned RX buffer of at least the armed size.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), self.ptr(bus), frame.len());
            if self.fd_desc == 3 {
                assert_ne!(d.add(1).read(), 0, "re-armed without rewriting buflow");
                // DESC_VER_3 hardware reuses buflow for VLAN status.
                d.add(1).write(0);
            }
            d.add(self.fd_flaglen() / 4).write(flaglen);
        }
        self.fd_rx_next = (slot + 1) % size;
        self.regs.insert((1, 0), self.reg(1, 0) | 0x2);
    }
    fn fd_write(&mut self, off: u64, value: u32, old: u32) {
        match off {
            // IrqStatus and MIIStatus are write-one-to-clear.
            0x000 | 0x180 => {
                self.regs.insert((1, off), old & !value);
            }
            0x034 if value != 0 => {
                self.fd_mac_resets += 1;
                for reg in [0xa8, 0xac, 0x10c] {
                    self.regs.insert((1, reg), 0);
                }
            }
            0x144 => {
                self.fd_desc = if value & 0x200 != 0 {
                    3
                } else if value & 0x100 != 0 {
                    2
                } else {
                    1
                };
                if value & 0x10 != 0 {
                    self.fd_txrx_resets += 1;
                    self.fd_tx_next = 0;
                    self.fd_rx_next = 0;
                }
                if value & 1 != 0 && !self.fd_tx_hold {
                    self.fd_kick();
                }
            }
            0x190 => {
                self.regs.insert((1, off), value & !0x8000);
                if value & 0x8000 != 0 {
                    return;
                }
                let key = value & 0x3ff;
                if value & 0x400 != 0 {
                    let mut data = self.reg(1, 0x194) as u16;
                    if key & 0x1f == 0 {
                        // BMCR reset and AN restart self-clear.
                        data &= !0x8200;
                    }
                    self.fd_phy.insert(key, data);
                } else {
                    let addr = key >> 5;
                    let present = self
                        .fd_phy
                        .range(addr << 5..(addr + 1) << 5)
                        .next()
                        .is_some();
                    let data = if present {
                        u32::from(self.fd_phy.get(&key).copied().unwrap_or(0))
                    } else {
                        0xffff
                    };
                    self.regs.insert((1, 0x194), data);
                }
            }
            _ => {}
        }
    }
    /// An 82576 (igb) with link up at 1000/full and MAC 02:01:02:03:04:05
    /// in receive address 0, as the NVM auto-load leaves it.
    pub fn setup_igb(&mut self) {
        self.vendor = 0x8086;
        self.device = 0x10c9;
        self.auto_tx = true;
        // STATUS: FD | LU | SPEED_1000 (Linux e1000_defines.h).
        self.regs.insert((1, 0x8), 0x83);
        // EECD.AUTO_RD: the NVM auto-read after a reset has completed.
        self.regs.insert((1, 0x10), 1 << 9);
        self.regs.insert((1, 0x5400), 0x0302_0102);
        self.regs.insert((1, 0x5404), 0x8000_0504);
    }
    /// Complete every TX descriptor between TDH and TDT the way the
    /// controller writes back an advanced data descriptor (DD in STA).
    pub fn complete_igb(&mut self) {
        let ring = u64::from(self.reg(1, 0x3800)) | (u64::from(self.reg(1, 0x3804)) << 32);
        let slots = (self.reg(1, 0x3808) / 16) as usize;
        let tail = self.reg(1, 0x3818) as usize;
        let mut head = self.reg(1, 0x3810) as usize;
        // SAFETY: model owns the mapped coherent descriptor and payload memory.
        unsafe {
            while head != tail {
                assert_ne!(self.reg(1, 0x3828) & (1 << 25), 0, "TX queue 0 disabled");
                assert_ne!(self.reg(1, 0x400) & 2, 0, "TCTL.EN clear");
                let d = self.ptr(ring).add(head * 16);
                let addr = d.cast::<u64>().read_unaligned();
                let cmd = d.add(8).cast::<u32>().read_unaligned();
                let olinfo = d.add(12).cast::<u32>().read_unaligned();
                // Linux igb_tx_cmd_type: DTYP_DATA | DEXT | IFCS, plus
                // EOP | RS for a single-descriptor frame.
                assert_eq!(cmd & 0xfff0_0000, 0x2b30_0000, "advanced data command");
                let len = (cmd & 0xffff) as usize;
                assert_eq!(olinfo >> 14, len as u32, "PAYLEN");
                self.sent
                    .push(core::slice::from_raw_parts(self.ptr(addr), len).to_vec());
                d.add(12).cast::<u32>().write_unaligned(olinfo | 1);
                head = (head + 1) % slots;
            }
        }
        self.regs.insert((1, 0x3810), head as u32);
    }
    /// Receive `packet` into the descriptor at RDH with write-back
    /// `status` (STATERR: DD = bit 0, EOP = bit 1, errors in 31:24).
    pub fn inject_igb(&mut self, packet: &[u8], status: u32) {
        assert_ne!(self.reg(1, 0x2828) & (1 << 25), 0, "RX queue 0 disabled");
        assert_ne!(self.reg(1, 0x100) & 2, 0, "RCTL.EN clear");
        let ring = u64::from(self.reg(1, 0x2800)) | (u64::from(self.reg(1, 0x2804)) << 32);
        let slots = (self.reg(1, 0x2808) / 16) as usize;
        let head = self.reg(1, 0x2810) as usize;
        assert_ne!(
            head as u32,
            self.reg(1, 0x2818),
            "no RX descriptor owned by the NIC"
        );
        // SAFETY: model owns these mapped, aligned DMA allocations.
        unsafe {
            let d = self.ptr(ring).add(head * 16);
            let addr = d.cast::<u64>().read_unaligned();
            assert_eq!(
                d.add(8).cast::<u64>().read_unaligned(),
                0,
                "read format: hdr_addr 0"
            );
            core::ptr::copy_nonoverlapping(packet.as_ptr(), self.ptr(addr), packet.len());
            // Write-back replaces the buffer address with RSS/packet info.
            d.cast::<u64>().write_unaligned(0x0123_4567_0000_0011);
            d.add(8).cast::<u32>().write_unaligned(status);
            d.add(12).cast::<u16>().write_unaligned(packet.len() as u16);
            d.add(14).cast::<u16>().write_unaligned(0);
        }
        self.regs.insert((1, 0x2810), ((head + 1) % slots) as u32);
    }
    fn igb_write(&mut self, bar: u64, off: u64, value: u32) {
        if bar != 1 {
            return;
        }
        match off {
            // CTRL.RST: a global reset returns the queue, receive and
            // transmit enables to their defaults and self-clears.
            0 if value & (1 << 26) != 0 && !self.stuck_reset => {
                self.igb_resets += 1;
                self.regs.insert((1, 0), value & !((1 << 26) | (1 << 2)));
                for reg in [0x100, 0x400, 0x2810, 0x2818, 0x2828, 0x3810, 0x3818, 0x3828] {
                    self.regs.insert((1, reg), 0);
                }
            }
            0x20 => {
                self.regs.insert((1, off), value | (1 << 28));
            }
            0x3818 if self.auto_tx => self.complete_igb(),
            _ => {}
        }
    }
    /// RTL8139C (Linux `rtl_chip_info` "RTL-8139C") behind BAR1, which the
    /// model maps as handle 2. Link up at 100 Mb/s, autonegotiated full
    /// duplex; Config3 Magic and Config4 LWPTN left set as a BIOS might.
    pub fn setup_rtl8139(&mut self) {
        self.vendor = 0x10ec;
        self.device = 0x8139;
        self.auto_tx = true;
        self.rtl8139_revid = 0x7400_0000;
        for (i, b) in [0x52u8, 0x54, 0x00, 0x12, 0x34, 0x56].iter().enumerate() {
            self.regs.insert((2, i as u64), u32::from(*b));
        }
        for i in 0..4 {
            self.regs.insert((2, 0x10 + 4 * i), 0x2000);
        }
        self.regs.insert((2, 0x38), 0xfff0);
        self.regs.insert((2, 0x58), 0);
        self.regs.insert((2, 0x59), 0x20);
        self.regs.insert((2, 0x5a), 0x04);
        self.regs.insert((2, 0x62), 0x3100);
        self.regs.insert((2, 0x66), 0x05e1);
        self.regs.insert((2, 0x68), 0x05e1);
    }
    /// 8139too-visible register reads: ChipCmd reports RxBufEmpty from the
    /// chip's write offset against CAPR + 16; the TxConfig revision bits
    /// are read-only.
    fn rtl8139_read(&self, bar: u64, off: u64) -> u32 {
        match off {
            0x37 => {
                let capr = (self.reg(bar, 0x38) & 0xffff) as usize;
                let empty = (capr + 16) % 65536 == self.rtl8139_rx_write;
                (self.reg(bar, off) & 0x1c) | u32::from(empty)
            }
            0x40 => (self.reg(bar, off) & !0x7cc0_0000) | self.rtl8139_revid,
            _ => self.reg(bar, off),
        }
    }
    fn rtl8139_write(&mut self, bar: u64, off: u64, value: u32) {
        let old = self.reg(bar, off);
        self.regs.insert((bar, off), value);
        match off {
            0x37 if value & 0x10 != 0 => {
                self.rtl8139_resets += 1;
                if self.stuck_reset {
                    return;
                }
                self.regs.insert((bar, off), 0);
                for i in 0..4 {
                    self.regs.insert((bar, 0x10 + 4 * i), 0x2000);
                }
                self.regs.insert((bar, 0x3c), 0);
                self.regs.insert((bar, 0x3e), 0);
                self.regs.insert((bar, 0x38), 0xfff0);
                self.rtl8139_rx_write = 0;
            }
            0x37 => {
                if old & 0x08 != 0 && value & 0x08 == 0 {
                    // A stopped receiver restarts at the ring start.
                    self.rtl8139_rx_restarts += 1;
                    self.rtl8139_rx_write = 0;
                }
                self.regs.insert((bar, off), value & 0x0c);
            }
            0x3e => {
                self.regs.insert((bar, off), old & !value);
            }
            // QEMU rtl8139_RxConfig_write: the RX ring restarts.
            0x44 => self.rtl8139_rx_write = 0,
            0x10 | 0x14 | 0x18 | 0x1c if value & 0x2000 == 0 => {
                assert_eq!(self.reg(bar, 0x37) & 0x04, 0x04, "TX posted while disabled");
                if !self.auto_tx || self.rtl8139_tx_hold {
                    return;
                }
                let bus = u64::from(self.reg(bar, 0x20 + (off - 0x10)));
                let len = (value & 0x1fff) as usize;
                // SAFETY: TxAddr names a live model-owned DMA buffer slot.
                let frame = unsafe { core::slice::from_raw_parts(self.ptr(bus), len) }.to_vec();
                self.sent.push(frame);
                let (done, irq) = if core::mem::take(&mut self.rtl8139_tx_abort) {
                    (0x4000_2000, 0x08)
                } else {
                    (0x0000_a000, 0x04)
                };
                self.regs.insert((bar, off), value | done);
                let isr = self.reg(bar, 0x3e) | irq;
                self.regs.insert((bar, 0x3e), isr);
            }
            _ => {}
        }
    }
    fn rtl8139_ring(&self) -> u64 {
        u64::from(self.reg(2, 0x30))
    }
    /// One received frame at the chip's write offset (status ROK, four
    /// CRC bytes), wrapping at 64 KiB like a receiver without RxCfgWrap.
    pub fn inject_rtl8139(&mut self, frame: &[u8]) {
        let ring = self.rtl8139_ring();
        let at = self.rtl8139_rx_write;
        let size = frame.len() + 4;
        self.rtl8139_header(1 | ((size as u32) << 16));
        for (i, byte) in frame.iter().chain([0u8; 4].iter()).enumerate() {
            // SAFETY: offsets taken modulo the ring stay inside the live
            // model-owned RX allocation.
            unsafe { *self.ptr(ring + ((at + 4 + i) % 65536) as u64) = *byte };
        }
        self.rtl8139_rx_write = ((at + size + 4 + 3) & !3) % 65536;
    }
    /// A bare RX header at the chip's write offset (early RX, bad status).
    pub fn rtl8139_header(&mut self, header: u32) {
        let ring = self.rtl8139_ring();
        let at = self.rtl8139_rx_write;
        // SAFETY: a 4-byte-aligned header offset inside the RX allocation.
        unsafe {
            self.ptr(ring + at as u64)
                .cast::<u32>()
                .write_unaligned(header.to_le())
        };
        self.rtl8139_rx_write = (at + 16) % 65536;
        let isr = self.reg(2, 0x3e) | 1;
        self.regs.insert((2, 0x3e), isr);
    }
    pub fn setup_mlx4(&mut self) {
        self.vendor = 0x15b3;
        self.device = 0x1003;
        self.fw_pages = 8193;
        self.catas_offset = 0x90000;
        self.catas_words = 2;
        self.mlx4_vep_steering = 6;
        self.mlx4_hash_collision = true;
    }
    /// vmxnet3 with BAR0 (PT) at handle 1 and BAR1 (VD) at handle 2.
    pub fn setup_vmxnet3(&mut self) {
        self.vendor = 0x15ad;
        self.device = 0x07b0;
        self.auto_tx = true;
        // VRRS / UVRS: revision 1 and UPT version 1 supported.
        self.regs.insert((2, 0x00), 1);
        self.regs.insert((2, 0x08), 1);
        // MACL / MACH: 00:0c:29:12:34:56.
        self.regs.insert((2, 0x28), 0x1229_0c00);
        self.regs.insert((2, 0x30), 0x5634);
        self.vmx_link = (10_000 << 16) | 1;
    }
    /// `Vmxnet3_DriverShared` bus address from DSAL/DSAH.
    pub fn vmx_shared(&self) -> u64 {
        u64::from(self.reg(2, 0x10)) | (u64::from(self.reg(2, 0x18)) << 32)
    }
    fn vmx_read64(&self, bus: u64) -> u64 {
        // SAFETY: bus names a live model DMA allocation (ptr checks it).
        u64::from_le(unsafe { self.ptr(bus).cast::<u64>().read_unaligned() })
    }
    fn vmx_read32(&self, bus: u64) -> u32 {
        // SAFETY: bus names a live model DMA allocation (ptr checks it).
        u32::from_le(unsafe { self.ptr(bus).cast::<u32>().read_unaligned() })
    }
    fn vmx_write32(&self, bus: u64, value: u32) {
        // SAFETY: bus names a live model DMA allocation (ptr checks it).
        unsafe { self.ptr(bus).cast::<u32>().write_unaligned(value.to_le()) }
    }
    /// vmxnet3_defs.h: `misc.queueDescPA` at shared + 40; each queue
    /// descriptor is 256 bytes, TX first; `conf` starts 16 bytes in, with
    /// the ring base addresses first and the completion ring third.
    pub fn vmx_queue_desc(&self) -> u64 {
        self.vmx_read64(self.vmx_shared() + 40)
    }
    pub fn vmx_tx_ring(&self) -> u64 {
        self.vmx_read64(self.vmx_queue_desc() + 16)
    }
    pub fn vmx_tx_comp_ring(&self) -> u64 {
        self.vmx_read64(self.vmx_queue_desc() + 32)
    }
    pub fn vmx_rx_ring(&self) -> u64 {
        self.vmx_read64(self.vmx_queue_desc() + 256 + 16)
    }
    pub fn vmx_rx_comp_ring(&self) -> u64 {
        self.vmx_read64(self.vmx_queue_desc() + 256 + 32)
    }
    /// `devRead.intrConf.intrCtrl` (shared + 108).
    pub fn vmx_intr_ctrl(&self) -> u32 {
        self.vmx_read32(self.vmx_shared() + 108)
    }
    /// Shared-area `ecr` (shared + 696).
    pub fn vmx_ecr(&self) -> u32 {
        self.vmx_read32(self.vmx_shared() + 696)
    }
    /// Post events the way the device does: OR them into the shared ECR.
    pub fn vmx_raise(&mut self, events: u32) {
        let ecr = self.vmx_shared() + 696;
        let value = self.vmx_read32(ecr) | events;
        self.vmx_write32(ecr, value);
    }
    /// Generation bit of every ring-1 RX descriptor (flags bit 31).
    pub fn vmx_rx_gens(&self) -> Vec<u32> {
        let ring = self.vmx_rx_ring();
        (0..256)
            .map(|slot| self.vmx_read32(ring + slot * 16 + 8) >> 31)
            .collect()
    }
    /// Ring-1 descriptors the device could take now, walking from its own
    /// cursor while the generation matches.
    pub fn vmx_rx_available(&self) -> usize {
        let gens = self.vmx_rx_gens();
        let (mut slot, mut gen) = self.vmx_rx;
        let mut count = 0;
        while count < 256 && gens[slot] == gen {
            count += 1;
            slot += 1;
            if slot == 256 {
                slot = 0;
                gen ^= 1;
            }
        }
        count
    }
    fn vmx_advance(cursor: &mut (usize, u32)) {
        cursor.0 += 1;
        if cursor.0 == 256 {
            cursor.0 = 0;
            cursor.1 ^= 1;
        }
    }
    /// The device side of ring 1: take the next descriptor if the driver
    /// armed it, fill its buffer and post a single-buffer completion.
    pub fn inject_vmx(&mut self, packet: &[u8], error: bool) -> bool {
        if !self.vmx_active {
            return false;
        }
        let desc = self.vmx_rx_ring() + self.vmx_rx.0 as u64 * 16;
        let flags = self.vmx_read32(desc + 8);
        if flags >> 31 != self.vmx_rx.1 {
            return false;
        }
        assert_eq!((flags >> 14) & 1, 0, "ring 1 holds HEAD buffers");
        assert!((flags & 0x3fff) as usize >= packet.len());
        let buffer = self.vmx_read64(desc);
        // SAFETY: the driver armed this live model DMA buffer for the device.
        unsafe {
            core::ptr::copy_nonoverlapping(packet.as_ptr(), self.ptr(buffer), packet.len());
        }
        let comp = self.vmx_rx_comp_ring() + self.vmx_rx_comp.0 as u64 * 16;
        // rxdIdx, eop (14), sop (15), rqID 0; len and err (14); gen last.
        self.vmx_write32(comp, self.vmx_rx.0 as u32 | (1 << 14) | (1 << 15));
        self.vmx_write32(comp + 4, 0);
        self.vmx_write32(comp + 8, packet.len() as u32 | (u32::from(error) << 14));
        self.vmx_write32(comp + 12, self.vmx_rx_comp.1 << 31);
        Self::vmx_advance(&mut self.vmx_rx);
        Self::vmx_advance(&mut self.vmx_rx_comp);
        true
    }
    /// The device side of the TX ring: send every descriptor the driver
    /// handed over and post its completion.
    pub fn complete_vmx_tx(&mut self) {
        if !self.vmx_active {
            return;
        }
        let (ring, comp_ring) = (self.vmx_tx_ring(), self.vmx_tx_comp_ring());
        for _ in 0..256 {
            let desc = ring + self.vmx_tx.0 as u64 * 16;
            let dword2 = self.vmx_read32(desc + 8);
            if (dword2 >> 14) & 1 != self.vmx_tx.1 {
                break;
            }
            let dword3 = self.vmx_read32(desc + 12);
            assert_eq!(dword3 & (3 << 12), 3 << 12, "EOP and CQ requested");
            let buffer = self.vmx_read64(desc);
            // SAFETY: the driver handed this live model DMA buffer over.
            let bytes = unsafe {
                core::slice::from_raw_parts(self.ptr(buffer), (dword2 & 0x3fff) as usize)
            }
            .to_vec();
            self.sent.push(bytes);
            let comp = comp_ring + self.vmx_tx_comp.0 as u64 * 16;
            self.vmx_write32(comp, self.vmx_tx.0 as u32);
            self.vmx_write32(comp + 4, 0);
            self.vmx_write32(comp + 8, 0);
            self.vmx_write32(comp + 12, self.vmx_tx_comp.1 << 31);
            Self::vmx_advance(&mut self.vmx_tx);
            Self::vmx_advance(&mut self.vmx_tx_comp);
        }
    }
    fn vmxnet3_write(&mut self, bar: u64, off: u64, value: u32) {
        match (bar, off) {
            (2, 0x20) => {
                let result = match value {
                    // ACTIVATE_DEV: the device validates the shared area and
                    // starts every ring at index 0, VMXNET3_INIT_GEN.
                    0xcafe_0000 => {
                        let ok = !self.vmx_fail_activate
                            && self.vmx_shared() != 0
                            && self.vmx_read32(self.vmx_shared()) == 0xbabe_fee1
                            && self.vmx_read32(self.vmx_shared() + 52) == 512;
                        if ok {
                            self.vmx_active = true;
                            self.vmx_activations += 1;
                            self.vmx_tx = (0, 1);
                            self.vmx_tx_comp = (0, 1);
                            self.vmx_rx = (0, 1);
                            self.vmx_rx_comp = (0, 1);
                        }
                        u32::from(!ok)
                    }
                    // QUIESCE_DEV / RESET_DEV.
                    0xcafe_0001 | 0xcafe_0002 => {
                        self.vmx_active = false;
                        0
                    }
                    // GET_QUEUE_STATUS: report the TX queue stopped.
                    0xf00d_0000 => {
                        let txq = self.vmx_queue_desc();
                        self.vmx_write32(txq + 80, 1);
                        self.vmx_write32(txq + 84, 0x42);
                        0
                    }
                    0xf00d_0002 => self.vmx_link,
                    _ => u32::MAX,
                };
                self.regs.insert((2, 0x20), result);
            }
            // ECR: acknowledged events leave the shared ECR.
            (2, 0x40) => {
                let ecr = self.vmx_shared() + 696;
                let pending = self.vmx_read32(ecr) & !value;
                self.vmx_write32(ecr, pending);
            }
            // TXPROD.
            (1, 0x600) if self.auto_tx => self.complete_vmx_tx(),
            _ => {}
        }
    }
    fn mlx4_translation(&mut self, offset: u64) -> u64 {
        let virt = self.mtt_base + offset;
        let bus = self.icm[&(virt & !4095)] + (virt & 4095);
        // SAFETY: MAP_ICM recorded a live model-owned coherent page.
        let value = unsafe { self.ptr(bus).cast::<u64>().read_unaligned() }.to_be();
        assert_eq!(
            value & 1,
            1,
            "PF must publish the MTT present bit in host memory"
        );
        self.mtt.insert(offset, value & !1);
        value & !1
    }
    pub fn complete_rtl(&mut self, limit: usize) {
        let ring = u64::from(self.reg(3, 0x20)) | (u64::from(self.reg(3, 0x24)) << 32);
        // SAFETY: model owns the mapped coherent descriptor and payload memory.
        unsafe {
            for _ in 0..limit {
                let d = self.ptr(ring).add(self.rtl_tx_consumer * 16).cast::<u32>();
                let flags = d.read();
                if flags >> 31 == 0 {
                    break;
                }
                let bus = u64::from(d.add(2).read()) | (u64::from(d.add(3).read()) << 32);
                self.sent.push(
                    core::slice::from_raw_parts(self.ptr(bus), (flags & 0xffff) as usize).to_vec(),
                );
                d.write(flags & !(1 << 31));
                self.rtl_tx_consumer = (self.rtl_tx_consumer + 1) % 256;
                self.regs.insert((3, 0x3c), self.reg(3, 0x3c) | 4);
            }
        }
    }
    pub fn rtl_tx_flags(&self, slot: usize) -> u32 {
        let ring = u64::from(self.reg(3, 0x20)) | (u64::from(self.reg(3, 0x24)) << 32);
        // SAFETY: model owns the live descriptor allocation.
        unsafe { self.ptr(ring).add(slot * 16).cast::<u32>().read() }
    }
    pub fn inject_rtl(&mut self, packet: &[u8], slot: usize, extra_flags: u32) {
        let ring = u64::from(self.reg(3, 0xe4)) | (u64::from(self.reg(3, 0xe8)) << 32);
        // SAFETY: model owns these mapped, aligned DMA allocations.
        unsafe {
            let d = self.ptr(ring).add(slot * 16).cast::<u32>();
            let buffer = u64::from(d.add(2).read()) | (u64::from(d.add(3).read()) << 32);
            core::ptr::copy_nonoverlapping(packet.as_ptr(), self.ptr(buffer), packet.len());
            d.write((3 << 28) | (packet.len() as u32 + 4) | extra_flags);
            self.regs.insert((3, 0x3c), self.reg(3, 0x3c) | 1);
        }
    }
    fn hcr(&mut self, word: u32) {
        let op = (word & 0xfff) as u16;
        let modifier = self.reg(1, 0x80688).swap_bytes();
        self.commands.push((op, modifier));
        if self.stuck_hcr {
            return;
        }
        let input = (u64::from(self.reg(1, 0x80680).swap_bytes()) << 32)
            | u64::from(self.reg(1, 0x80684).swap_bytes());
        let output = (u64::from(self.reg(1, 0x8068c).swap_bytes()) << 32)
            | u64::from(self.reg(1, 0x80690).swap_bytes());
        let mut out = [0u8; 256];
        if op == 0xff6 {
            self.mlx4_page_size_set = false;
        }
        if op == 0x34 {
            // Linux mlx4_init_fw -> mlx4_MOD_STAT_CFG: modify log_pg_sz,
            // select 4 KiB before querying capabilities or creating contexts.
            assert_eq!(modifier, 0);
            assert_eq!((word >> 12) & 0xf, 0);
            // SAFETY: input is the live DMA mailbox owned by this model.
            let bytes = unsafe { core::slice::from_raw_parts(self.ptr(input), 256) };
            assert_eq!(bytes[2], 1);
            assert_eq!(bytes[3], 0);
            assert!(bytes.iter().enumerate().all(|(i, &v)| i == 2 || v == 0));
            self.mlx4_page_size_set = self.fail_op != op;
        }
        if op == 4 {
            assert!(self.mlx4_reset_done, "firmware accessed before PF reset");
            out[0..2].copy_from_slice(&self.fw_pages.to_be_bytes());
            out[2..4].copy_from_slice(&2u16.to_be_bytes());
            out[4..6].copy_from_slice(&5000u16.to_be_bytes());
            out[6..8].copy_from_slice(&36u16.to_be_bytes());
            out[0x30..0x38].copy_from_slice(&self.catas_offset.to_be_bytes());
            out[0x38..0x3c].copy_from_slice(&self.catas_words.to_be_bytes());
        }
        if op == 3 {
            assert!(
                self.mlx4_page_size_set,
                "missing Linux page-size setup before QUERY_DEV_CAP"
            );
            // MT27500 / firmware 2.36.5000 capabilities captured on hardware.
            out[0x11] = 14;
            out[0x12] = 6;
            out[0x13] = 24;
            out[0x14] = 4 << 4;
            out[0x19] = 22;
            out[0x1a] = 7;
            out[0x1b] = 24;
            out[0x1d] = 24;
            out[0x1e] = 3;
            out[0x1f] = 9;
            out[0x20] = 6 << 4; // 64 reserved MTT entries, each eight bytes.
            out[0x22] = 8;
            out[0x26..0x28].copy_from_slice(&self.sys_eqs.to_be_bytes());
            out[0x37] = 1;
            out[0x42] = self.mlx4_vep_steering;
            out[0x48] = 2 << 4; // Physical MT27500 reports two firmware UARs.
            out[0x49] = 2; // 4 MiB UAR region, with 4-KiB pages.
            out[0x64] = 1 << 4; // PD 0 belongs to firmware.
            for (off, size) in [
                (0x80, 32u16),
                (0x82, 256),
                (0x84, 1),
                (0x86, 64),
                (0x88, 128),
                (0x8a, 128),
                (0x8c, 64),
                (0x8e, 64),
                (0x90, 8),
                (0x92, 64),
            ] {
                out[off..off + 2].copy_from_slice(&size.to_be_bytes());
            }
        }
        if op == 0x43 {
            out[0] = if self.mlx4_link_down { 0 } else { 0x80 };
            out[0x12..0x18].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
        }
        if op == 0x56 {
            out[4..6].copy_from_slice(&24u16.to_be_bytes());
            out[6..8].copy_from_slice(&128u16.to_be_bytes());
            out[0x0b] = 2;
        }
        // SAFETY: command fields refer to allocations registered by this model.
        unsafe {
            if [3, 4, 6, 0x43, 0x56].contains(&op) {
                core::ptr::copy_nonoverlapping(out.as_ptr(), self.ptr(output), out.len());
            }
            if op == 0xfff {
                assert!((1..=256).contains(&modifier));
                for i in 0..modifier as usize {
                    let bus = be64(core::slice::from_raw_parts(
                        self.ptr(input).add(i * 16 + 8),
                        8,
                    ));
                    assert!(!self.ptr(bus).is_null());
                }
                self.mapped_fw_pages += modifier as usize;
            }
            if op == 0xffd {
                self.regs.insert((1, 0x8068c), 0);
                self.regs.insert((1, 0x80690), 1u32.to_be());
            }
            assert_ne!(op, 0x11, "Linux PF path must write MTT memory directly");
            if op == 0xffa {
                let bytes = core::slice::from_raw_parts(self.ptr(input), modifier as usize * 16);
                for i in 0..modifier as usize {
                    self.icm
                        .insert(be64(&bytes[i * 16..]), be64(&bytes[i * 16 + 8..]));
                }
            }
            if op == 7 {
                self.mtt_base = be64(core::slice::from_raw_parts(self.ptr(input).add(0x100), 8));
                let bytes = core::slice::from_raw_parts(self.ptr(input), 512);
                let b0 = self.mlx4_vep_steering & 6 == 6;
                assert_eq!(bytes[0xd8] & 8 != 0, b0, "INIT_HCA UC steering");
                if b0 {
                    assert_eq!(bytes[0xd3], 10, "MGM entry size");
                    assert_eq!(bytes[0xd7] + 1, bytes[0xdb], "MGM/AMGM split");
                }
                self.mlx4_groups.clear();
                assert_eq!(bytes[0x87], if self.sys_eqs == 0 { 7 } else { 0x1f });
                assert_eq!(u16::from_be_bytes([bytes[0x8a], bytes[0x8b]]), self.sys_eqs);
                let eqc = be64(&bytes[0x80..]) & !0xff;
                let physical = if self.sys_eqs == 0 {
                    1024
                } else {
                    self.sys_eqs
                };
                for offset in (0..u64::from(physical) * 128).step_by(4096) {
                    assert!(
                        self.icm.contains_key(&(eqc + offset)),
                        "physical EQ context page missing"
                    );
                }
            }
            if op == 0x13 {
                let bytes = core::slice::from_raw_parts(self.ptr(input), 64);
                let offset = (u64::from(bytes[0x1b]) << 32) | u64::from(be32(&bytes[0x1c..]));
                self.mlx4_translation(offset);
            }
            if op == 0x27 {
                assert_eq!((word >> 12) & 0xf, 1);
                let gid = core::slice::from_raw_parts(self.ptr(input), 16);
                assert_eq!(gid[5], 1);
                assert_eq!(gid[7], if gid[10] & 1 == 0 { 2 } else { 0 });
                let hash: u32 = if self.mlx4_hash_collision || gid[10] & 1 == 0 {
                    40
                } else {
                    50
                };
                self.regs.insert((1, 0x80690), hash.to_be());
            }
            if op == 0x25 {
                assert_eq!((word >> 12) & 0xf, 0);
                if let Some(entry) = self.mlx4_groups.get(&modifier) {
                    core::ptr::copy_nonoverlapping(entry.as_ptr(), self.ptr(output), entry.len());
                }
            }
            if op == 0x26 {
                let mode = (word >> 12) & 0xf;
                assert_eq!(mode, u32::from(modifier == 1 << 16));
                let entry = core::slice::from_raw_parts(self.ptr(input), 1024);
                if be32(entry) != 0 {
                    assert!(
                        self.mlx4_groups.contains_key(&(be32(entry) >> 6)),
                        "link to unwritten AMGM"
                    );
                }
                self.mlx4_groups.insert(modifier, entry.to_vec());
            }
            if op == 0x16 {
                let bytes = core::slice::from_raw_parts(self.ptr(input), 64);
                self.cq_context = bytes.to_vec();
                assert_eq!(bytes[0x17], if self.sys_eqs == 0 { 8 } else { 24 });
                // Linux mlx4_get_num_reserved_uar / mlx4_set_num_reserved_uars:
                // the first 128 hardware UAR pages carry EQ doorbells, even
                // when QUERY_DEV_CAP reports only two firmware-reserved pages.
                let uar = be32(&bytes[0x0c..0x10]) & 0x00ff_ffff;
                if uar < 128 {
                    self.regs
                        .insert((1, 0x80698), ((word & (1 << 21)) | (1 << 24)).to_be());
                    return;
                }
                let mtt = (u64::from(bytes[0x1b]) << 32) | u64::from(be32(&bytes[0x1c..0x20]));
                let page = self.mlx4_translation(mtt);
                self.cq_cpu = self.ptr(page) as usize;
                assert_eq!(
                    *(self.cq_cpu as *const u8).add(31),
                    0x80,
                    "empty CQ must be HW-owned"
                );
            }
            if op == 0x19 {
                // Linux include/linux/mlx4/qp.h: two 44-byte address paths,
                // 248-byte context. Reject the old truncated-path layout.
                let ctx = core::slice::from_raw_parts(self.ptr(input).add(8), 248);
                self.qp_context = ctx.to_vec();
                assert_eq!(ctx[0x38], 0x83, "Linux scheduler queue field");
                assert_eq!(be32(&ctx[0x7c..]), 128, "Linux send CQ field");
                assert_eq!(be32(&ctx[0x9c..]), 128, "Linux receive CQ field");
                assert_eq!(be32(&ctx[0xc0..]), 1 << 30);
                assert_eq!(
                    be32(&ctx[4..]) & 0x00ffffff,
                    1,
                    "QP used firmware-reserved PD"
                );
                let mtt = (u64::from(ctx[0xcb]) << 32) | u64::from(be32(&ctx[0xcc..0xd0]));
                let page = self.mlx4_translation(mtt);
                self.wq_cpu = self.ptr(page) as usize;
            }
        }
        let mut status = word & (1 << 21);
        if self.stale_toggle {
            status ^= 1 << 21;
        }
        if self.fail_op == op {
            status |= 3 << 24;
        }
        self.regs.insert((1, 0x80698), status.to_be());
    }
}
pub fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}
pub fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b[..8].try_into().unwrap())
}
#[unsafe(no_mangle)]
extern "C" fn narf_monotonic_ns() -> u64 {
    CLOCK.fetch_add(STEP.load(Ordering::Relaxed), Ordering::Relaxed)
}
#[unsafe(no_mangle)]
extern "C" fn narf_udelay(ns: u64) -> i32 {
    CLOCK.fetch_add(ns, Ordering::Relaxed);
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_printk(p: *const u8, n: usize) -> i32 {
    // SAFETY: caller passes a live console string.
    std::eprint!(
        "{}",
        // SAFETY: the driver console provides a readable string for this synchronous call.
        std::string::String::from_utf8_lossy(unsafe { core::slice::from_raw_parts(p, n) })
    );
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_register_pci_driver(
    _: *const u8,
    _: usize,
    vendor: u16,
    device: u16,
    probe: usize,
) -> i32 {
    let mut m = MODEL.lock().unwrap();
    m.probe = probe;
    m.pci_ids.push((vendor, device));
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_pci_identity(_: u64, p: *mut u8, n: usize) -> i32 {
    assert_eq!(n, 16);
    let m = MODEL.lock().unwrap();
    // SAFETY: caller supplies 16 bytes.
    unsafe {
        core::ptr::write_bytes(p, 0, 16);
        core::ptr::copy_nonoverlapping(m.vendor.to_le_bytes().as_ptr(), p, 2);
        core::ptr::copy_nonoverlapping(m.device.to_le_bytes().as_ptr(), p.add(2), 2);
        p.add(8).write(m.revision);
    }
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_pci_prepare_probe(_: u64) -> i32 {
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_mlx4_reset(_: u64) -> i32 {
    let mut m = MODEL.lock().unwrap();
    m.mlx4_reset_done = !m.fail_mlx4_reset;
    m.regs.insert((1, 0x80698), 0);
    if m.fail_mlx4_reset {
        -5
    } else {
        0
    }
}
#[unsafe(no_mangle)]
extern "C" fn narf_dma_retain_on_teardown(_: u64, r: u32) -> i32 {
    MODEL.lock().unwrap().retain = r != 0;
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_pci_command(_: u64, clear: u16, set: u16, out: *mut u16) -> i32 {
    let mut m = MODEL.lock().unwrap();
    m.pci_commands.push((clear, set));
    m.pci_command = (m.pci_command & !clear) | set;
    // SAFETY: this mock implements the KABI contract; the driver supplies live, aligned outputs and in-bounds buffers.
    unsafe {
        out.write(m.pci_command);
    }
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_pci_intx_bind(_: u64, cb: usize, _: u64, vector: *mut u16) -> i32 {
    let mut m = MODEL.lock().unwrap();
    if m.intx_fail {
        return -6;
    }
    m.intx_cb = cb;
    // SAFETY: caller provides a live output.
    unsafe { vector.write(33) };
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_pci_intx_unmask(_: u64) -> i32 {
    MODEL.lock().unwrap().intx_unmasks += 1;
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_pci_intx_release(_: u64) -> i32 {
    let mut m = MODEL.lock().unwrap();
    m.intx_released = true;
    m.intx_cb = 0;
    0
}
/// Deliver the bound INTx line once (the kernel's task-context upcall).
pub fn intx(token: u64) -> i32 {
    let cb = MODEL.lock().unwrap().intx_cb;
    assert_ne!(cb, 0, "no INTx handler bound");
    // SAFETY: the driver bound this exact KABI callback signature.
    let cb: extern "C" fn(u64) -> i32 = unsafe { core::mem::transmute(cb) };
    cb(token)
}
#[unsafe(no_mangle)]
extern "C" fn narf_bar_map_control(_: u64, bar: u8) -> u64 {
    u64::from(bar) + 1
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_bar_len(_: u64, _: u64, len: *mut u64) -> i32 {
    let bar_len = match MODEL.lock().unwrap().bar_len {
        0 => 1024 * 1024,
        len => len,
    };
    // SAFETY: the KABI caller supplies a valid local output.
    unsafe { len.write(bar_len) };
    0
}
fn read(bar: u64, off: u64) -> u32 {
    let mut m = MODEL.lock().unwrap();
    assert_eq!(m.power_state, 0, "MMIO read in D3 at {off:x}");
    let read_hook = m.read_hook;
    if let Some(hook) = read_hook {
        if let Some(value) = hook(&mut m, bar, off) {
            return value;
        }
    }
    if m.vendor == 0x10ec && m.device == 0x8139 {
        return m.rtl8139_read(bar, off);
    }
    if m.vendor == 0x10ec && off == 0x40 {
        // TxConfig's chip-identification bits are read-only on silicon.
        return (m.reg(bar, off) & !(0xfcf << 20)) | (m.rtl_xid << 20);
    }
    if m.vendor == 0x10de && off == 0x130 {
        // UnknownSetupReg5 bit 31: the MAC came out of reset.
        return m.reg(bar, off) | (1 << 31);
    }
    if m.vendor == 0x8086 && bar == 1 && off == 0xc0 {
        // ICR is clear-on-read.
        return m.regs.insert((bar, off), 0).unwrap_or(0);
    }
    if m.vendor == 0x15b3 && bar == 1 && (0x90000..0x90100).contains(&off) {
        m.catas_reads += 1;
        return 0x12345678u32.to_be();
    }
    m.reg(bar, off)
}
fn write(bar: u64, off: u64, value: u32, width: usize) {
    let mut m = MODEL.lock().unwrap();
    assert_eq!(m.power_state, 0, "MMIO write in D3 at {off:x}");
    if m.vendor == 0x10ec && m.device == 0x8139 {
        m.rtl_writes.push((off, value, width));
        m.rtl8139_write(bar, off, value);
        return;
    }
    let old = m.reg(bar, off);
    m.regs.insert((bar, off), value);
    let write_hook = m.write_hook;
    if let Some(hook) = write_hook {
        hook(&mut m, bar, off, value);
        return;
    }
    if m.vendor == 0x10ec {
        m.rtl_writes.push((off, value, width));
        if off == 0x37 && value & 0x10 != 0 && !m.stuck_reset {
            m.regs.insert((bar, off), 0);
            m.rtl_tx_consumer = 0;
        }
        if off == 0x3c {
            m.regs.insert((bar, off), old & !value);
        }
        if off == 0x38 && value != 0 && m.irq_on_rearm != 0 {
            let pending = m.reg(bar, 0x3c) | core::mem::take(&mut m.irq_on_rearm);
            m.regs.insert((bar, 0x3c), pending);
        }
        if off == 0x10 && value & 8 != 0 && !m.counters_stuck {
            let addr = (u64::from(m.reg(bar, 0x14)) << 32) | u64::from(value & !63);
            let ptr = m.ptr(addr);
            // SAFETY: dedicated 256-byte live DMA allocation, independent tally offsets.
            unsafe {
                core::ptr::write_bytes(ptr, 0, 192);
                ptr.cast::<u64>().write_unaligned(123u64.to_le());
                ptr.add(24).cast::<u32>().write_unaligned(7u32.to_le());
                ptr.add(28).cast::<u16>().write_unaligned(3u16.to_le());
                ptr.add(72)
                    .cast::<u64>()
                    .write_unaligned(0x123456789u64.to_le());
                ptr.add(188).cast::<u32>().write_unaligned(19u32.to_le());
            }
            m.regs.insert((bar, off), value & !8);
        }
        if off == 0x74 {
            let address = value & 0xfff;
            if value & 0x80000000 != 0 {
                let data = m.reg(bar, 0x70);
                m.eri.insert(address, data);
                m.regs.insert((bar, off), value & !0x80000000);
            } else {
                let data = m.eri.get(&address).copied().unwrap_or(0);
                m.regs.insert((bar, 0x70), data);
                m.regs.insert((bar, off), value | 0x80000000);
            }
        }
        if off == 0x68 && !m.csi_stuck {
            assert_eq!(value & 0xffff, 0xf70c);
            if value & (1 << 31) == 0 {
                let csi = m.csi;
                m.regs.insert((bar, 0x64), csi);
                m.regs.insert((bar, off), value | (1 << 31));
            } else {
                m.csi = m.reg(bar, 0x64);
                m.regs.insert((bar, off), value & !(1 << 31));
            }
        }
        if off == 0xb8 && m.phy_stuck {
            return;
        }
        if off == 0x80 || off == 0xb8 {
            let addr = if off == 0xb8 {
                // Bits 30:16 encode addr >> 1; bit 15 is DATA, not address.
                (value >> 15) & 0xfffe
            } else {
                (value >> 16) & 0x7fff
            };
            if value & 0x80000000 != 0 {
                if off == 0xb8
                    && m.ocp.get(&0xa400).is_some_and(|v| v & 0x8000 != 0)
                    && (addr != 0xa400 || value & 0x8000 == 0)
                {
                    m.rtl_phy_reset_config_violation = true;
                }
                m.ocp.insert(addr, value as u16);
                m.regs.insert((bar, off), value & !0x80000000);
            } else {
                if off == 0xb8
                    && addr == 0xa400
                    && !m.rtl_phy_reset_stuck
                    && m.ocp.get(&addr).is_some_and(|v| v & 0x8000 != 0)
                {
                    if m.rtl_phy_reset_reads == 0 {
                        if let Some(bmcr) = m.ocp.get_mut(&addr) {
                            *bmcr &= !0x8000;
                        }
                    } else {
                        m.rtl_phy_reset_reads -= 1;
                    }
                }
                if off == 0xb8 && addr == 0xa400 && !m.an_restart_stuck {
                    if let Some(bmcr) = m.ocp.get_mut(&addr) {
                        *bmcr &= !0x0200;
                    }
                }
                let data = u32::from(*m.ocp.get(&addr).unwrap_or(&0));
                m.regs.insert((bar, off), 0x80000000 | data);
            }
        }
        if off == 0xb0 {
            let addr = (value >> 15) & 0xfffe;
            if value & 0x80000000 != 0 {
                m.ocp.insert(addr, value as u16);
            } else {
                let data = u32::from(*m.ocp.get(&addr).unwrap_or(&0));
                m.regs.insert((bar, off), data);
            }
        }
        if off == 0x90 && width == 2 && value == 1 && m.auto_tx {
            m.complete_rtl(256);
        }
    } else if m.vendor == 0x10de {
        m.fd_write(off, value, old);
    } else if m.vendor == 0x8086 {
        m.igb_write(bar, off, value);
    } else if m.vendor == 0x15ad {
        m.vmx_writes.push((bar, off, value));
        m.vmxnet3_write(bar, off, value);
    } else if bar == 1 && off == 0x80698 {
        m.hcr(value.swap_bytes());
    }
}
macro_rules! mmio {
    ($read:ident,$write:ident,$ty:ty) => {
        #[unsafe(no_mangle)]
        unsafe extern "C" fn $read(_: u64, b: u64, o: u64, p: *mut $ty) -> i32 {
            // SAFETY: this mock implements the KABI contract; the driver supplies live, aligned outputs and in-bounds buffers.
            unsafe {
                p.write(read(b, o) as $ty);
            }
            0
        }
        #[unsafe(no_mangle)]
        extern "C" fn $write(_: u64, b: u64, o: u64, v: $ty) -> i32 {
            write(b, o, u32::from(v), core::mem::size_of::<$ty>());
            0
        }
    };
}
mmio!(narf_mmio_read8, narf_mmio_write8, u8);
mmio!(narf_mmio_read16, narf_mmio_write16, u16);
mmio!(narf_mmio_read32, narf_mmio_write32, u32);
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_dma_alloc_mapped(
    _: u64,
    len: usize,
    bits: u32,
    cpu: *mut usize,
    bus: *mut u64,
    reserved: *mut usize,
) -> u64 {
    let layout = std::alloc::Layout::from_size_align(len, 4096).unwrap();
    // SAFETY: nonzero driver DMA length and valid alignment.
    let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
    assert!(!ptr.is_null());
    let mut m = MODEL.lock().unwrap();
    m.dma_bits.push(bits);
    let address = if bits < 64 {
        // A masked request gets a window that really fits the mask.
        let address = 0x1000_0000 + m.next_low_dma;
        m.next_low_dma += len.next_multiple_of(4096) as u64;
        assert!(
            address + len as u64 <= 1 << bits,
            "model DMA window exhausted"
        );
        address
    } else {
        let address = 0x100000000 + m.next_dma;
        m.next_dma += len.next_multiple_of(4096) as u64;
        address
    };
    m.dma.insert(address, (ptr as usize, len));
    // SAFETY: this mock implements the KABI contract; the driver supplies live, aligned outputs and in-bounds buffers.
    unsafe {
        cpu.write(ptr as usize);
        bus.write(address);
        reserved.write(len);
    }
    address
}
#[unsafe(no_mangle)]
extern "C" fn narf_dma_free(_: u64, handle: u64) -> i32 {
    let mut m = MODEL.lock().unwrap();
    let (cpu, len) = m.dma.remove(&handle).expect("double free");
    m.freed += 1;
    // SAFETY: matching allocation removed from the live map.
    unsafe {
        std::alloc::dealloc(
            cpu as *mut u8,
            std::alloc::Layout::from_size_align(len, 4096).unwrap(),
        );
    }
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_msix_enable(_: u64) -> i32 {
    if MODEL.lock().unwrap().msix_missing {
        -95
    } else {
        0
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_msi_enable(
    _: u64,
    want: u16,
    count: *mut u16,
    base: *mut u16,
    addr: *mut u64,
    data: *mut u32,
) -> i32 {
    assert!(want.is_power_of_two());
    if MODEL.lock().unwrap().msi_missing {
        return -95;
    }
    // SAFETY: the driver supplies live outputs of each type.
    unsafe {
        count.write(1);
        base.write(80);
        addr.write(0xfee0_0000);
        data.write(80);
    }
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_msi_set_enabled(_: u64, enabled: u32) -> i32 {
    assert!(enabled <= 1);
    MODEL.lock().unwrap().msi_enabled = enabled == 1;
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_random_bytes(p: *mut u8, n: usize) -> i32 {
    assert!((1..=4096).contains(&n));
    // SAFETY: the driver supplies n writable bytes.
    unsafe { core::ptr::write_bytes(p, 0x5a, n) };
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_msix_claim(_: u64, vector: *mut u16) -> i32 {
    // SAFETY: caller provides a live output.
    unsafe { vector.write(80) };
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_irq_mask_on_entry(_: u64, vector: u16, bar: u64, off: u64) -> i32 {
    assert_eq!(vector, 80);
    MODEL.lock().unwrap().irq_mask = Some((bar, off));
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_spawn_irq_poller(_: u64, vector: u16, cb: usize, _: u64) -> i32 {
    assert_eq!(vector, 80);
    let mut m = MODEL.lock().unwrap();
    m.irq = true;
    m.budgeted = true;
    m.poll = cb;
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_netif_set_rx_drain(_: u64, _: u32, cb: usize) -> i32 {
    MODEL.lock().unwrap().drain = cb;
    0
}
pub fn drain(token: u64) -> i32 {
    let cb = MODEL.lock().unwrap().drain;
    // SAFETY: callback is registered with this exact KABI signature.
    let cb: extern "C" fn(u64) -> i32 = unsafe { core::mem::transmute(cb) };
    cb(token)
}
#[unsafe(no_mangle)]
extern "C" fn narf_spawn_poller(_: u64, cb: usize, _: u64) -> i32 {
    MODEL.lock().unwrap().poll = cb;
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_spawn_budgeted_poller(_: u64, cb: usize, _: u64) -> i32 {
    let mut m = MODEL.lock().unwrap();
    m.poll = cb;
    m.budgeted = true;
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_netif_enable_tx_queue(_: u64, _: u32, len: u32) -> i32 {
    let mut m = MODEL.lock().unwrap();
    assert!((3..=4096).contains(&len));
    m.tx_ring_len = len;
    m.tx_queue = true;
    m.tx_running = true;
    m.tx_pending.clear();
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_netif_tx_complete(_: u64, _: u32, packets: u32, bytes: u64) -> i32 {
    let mut m = MODEL.lock().unwrap();
    assert!(m.tx_running);
    assert!(packets as usize <= m.tx_pending.len());
    assert_eq!(
        m.tx_pending.iter().take(packets as usize).sum::<usize>() as u64,
        bytes
    );
    for _ in 0..packets {
        m.tx_pending.pop_front();
    }
    m.tx_completed += packets as usize;
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_netif_tx_quiesce(_: u64, _: u32) -> i32 {
    MODEL.lock().unwrap().tx_running = false;
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_netif_tx_reset(_: u64, _: u32, running: u32) -> i32 {
    let mut m = MODEL.lock().unwrap();
    assert!(!m.tx_running);
    m.tx_pending.clear();
    m.tx_running = running == 1;
    m.tx_resets += 1;
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_netif_register_with_context(
    _: u64,
    _: *const u8,
    tx: usize,
    index: *mut u32,
) -> i32 {
    MODEL.lock().unwrap().tx = tx;
    // SAFETY: this mock implements the KABI contract; the driver supplies live, aligned outputs and in-bounds buffers.
    unsafe {
        index.write(1);
    }
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_netif_set_link(_: u64, _: u32, c: u32) -> i32 {
    MODEL.lock().unwrap().carrier = c != 0;
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_netif_set_link_info(_: u64, _: u32, c: u32, speed: u32, duplex: u32) -> i32 {
    let mut m = MODEL.lock().unwrap();
    m.carrier = c != 0;
    m.speed = if c != 0 { speed } else { 0 };
    m.duplex = if c != 0 { duplex } else { 0 };
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_netif_rx(token: u64, _: u32, p: *mut u8, n: usize) -> i32 {
    MODEL
        .lock()
        .unwrap()
        .rx
        // SAFETY: the driver supplies n live frame bytes; the model copies them before returning.
        .push(unsafe { core::slice::from_raw_parts(p, n) }.to_vec());
    let nested = core::mem::take(&mut MODEL.lock().unwrap().nested_drain);
    if nested {
        assert_eq!(drain(token), 1, "synchronous nested RX wait stalled");
    }
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_firmware_open(
    name: *const u8,
    len: usize,
    h: *mut u64,
    size: *mut usize,
) -> i32 {
    let mut m = MODEL.lock().unwrap();
    // SAFETY: caller supplies the readable firmware pathname.
    let bytes = unsafe { core::slice::from_raw_parts(name, len) };
    m.firmware_names
        .push(std::string::String::from_utf8_lossy(bytes).into_owned());
    if m.fw_missing {
        return -2;
    }
    // SAFETY: this mock implements the KABI contract; the driver supplies live, aligned outputs and in-bounds buffers.
    unsafe {
        h.write(1);
        size.write(m.firmware.len());
    }
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_firmware_read(
    _: u64,
    offset: u64,
    p: *mut u8,
    n: usize,
    copied: *mut usize,
) -> i32 {
    assert!(n <= 65536);
    let mut m = MODEL.lock().unwrap();
    m.fw_reads.push((offset, n));
    if m.short_read {
        // SAFETY: this mock implements the KABI contract; the driver supplies live, aligned outputs and in-bounds buffers.
        unsafe {
            copied.write(0);
        }
        return 0;
    }
    let source = &m.firmware[offset as usize..offset as usize + n];
    // SAFETY: this mock implements the KABI contract; the driver supplies live, aligned outputs and in-bounds buffers.
    unsafe {
        core::ptr::copy_nonoverlapping(source.as_ptr(), p, n);
        copied.write(n);
    }
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_firmware_close(_: u64) -> i32 {
    MODEL.lock().unwrap().closes += 1;
    0
}
pub fn probe(token: u64) -> i32 {
    let address = MODEL.lock().unwrap().probe;
    // SAFETY: address was registered by this driver with exactly this C callback signature.
    let callback: extern "C" fn(u64, u64) -> i32 = unsafe { core::mem::transmute(address) };
    callback(token, 0)
}

pub fn remove(token: u64) -> i32 {
    let (address, cookie) = MODEL.lock().unwrap().remove.remove(&token).unwrap();
    // SAFETY: the driver registered this callback with the C remove signature.
    let callback: extern "C" fn(u64) -> i32 = unsafe { core::mem::transmute(address) };
    callback(cookie)
}

#[unsafe(no_mangle)]
extern "C" fn narf_pci_register_remove(token: u64, callback: usize, cookie: u64) -> i32 {
    MODEL
        .lock()
        .unwrap()
        .remove
        .insert(token, (callback, cookie));
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_pci_register_shutdown(_token: u64, _callback: usize, _cookie: u64) -> i32 {
    0
}

pub fn poll(token: u64) -> i32 {
    let address = MODEL.lock().unwrap().poll;
    // SAFETY: address was registered by this driver with exactly this C callback signature.
    let callback: extern "C" fn(u64) -> i32 = unsafe { core::mem::transmute(address) };
    callback(token)
}
pub fn transmit(token: u64, frame: &[u8]) -> i32 {
    transmit_meta(token, frame, 0)
}
pub fn transmit_meta(token: u64, frame: &[u8], bits: u64) -> i32 {
    let (address, metadata) = {
        let m = MODEL.lock().unwrap();
        (m.tx, m.tx_metadata)
    };
    let result = if metadata {
        // SAFETY: metadata registration supplies this exact callback ABI.
        let cb: extern "C" fn(u64, *const u8, usize, u64) -> i32 =
            unsafe { core::mem::transmute(address) };
        cb(token, frame.as_ptr(), frame.len(), bits)
    } else {
        let callback: extern "C" fn(u64, *const u8, usize) -> i32 =
        // SAFETY: address was registered by this driver with exactly this C callback signature.
        unsafe { core::mem::transmute(address) };
        callback(token, frame.as_ptr(), frame.len())
    };
    let mut m = MODEL.lock().unwrap();
    if result == 0 && m.tx_queue {
        m.tx_pending.push_back(frame.len());
    }
    result
}

#[unsafe(no_mangle)]
pub extern "C" fn narf_device_pm_register(_dev: u64, callback: usize) -> i32 {
    MODEL.lock().unwrap().pm_callback = callback;
    0
}
#[unsafe(no_mangle)]
pub extern "C" fn narf_pci_power(_dev: u64, op: u32, arg: u32) -> i32 {
    let mut m = MODEL.lock().unwrap();
    m.pm_ops.push((op, arg));
    if m.pm_fail == Some(op) {
        return -5;
    }
    match op {
        0 => {
            m.bus_master = false;
            m.saved_irq = m.irq;
            m.irq = false;
        }
        1 => {
            assert!(!m.bus_master);
            assert_eq!(m.reg(3, 0x37) & 0x1c, 0, "D3 before DMA reset");
            m.power_state = 3;
            for off in [0x20, 0x24, 0xe4, 0xe8, 0x44, 0x6048, 0xda] {
                m.regs.insert((3, off), 0);
            }
            m.csi = 0;
        }
        2 => {
            m.power_state = 0;
            m.pme_pending = false;
            m.irq = m.saved_irq;
        }
        3 => {
            assert_eq!(m.power_state, 0);
            assert_eq!(m.reg(3, 0x37) & 0x1c, 0x0c, "BME before DMA rebuild");
            assert_ne!(m.reg(3, 0xe8), 0, "lost RX DMA base");
            m.bus_master = true;
        }
        4 => return i32::from(m.pme_pending),
        5 => return i32::from(m.aspm),
        6 => {
            m.aspm = false;
        }
        _ => return -22,
    }
    0
}
#[unsafe(no_mangle)]
pub extern "C" fn narf_register_device_pm(_dev: u64, callback: usize, cookie: u64) -> i32 {
    MODEL.lock().unwrap().sleep_callback = (callback, cookie);
    0
}
fn sleep_event(event: u32) -> i32 {
    let (callback, cookie) = MODEL.lock().unwrap().sleep_callback;
    assert_ne!(callback, 0);
    // SAFETY: the driver registered exactly this C callback signature.
    let callback: extern "C" fn(u64, u32, u32) -> i32 = unsafe { core::mem::transmute(callback) };
    callback(cookie, event, 0)
}
/// SUSPEND and RESUME, as the kernel sends them around a system sleep.
pub fn suspend() -> i32 {
    sleep_event(1)
}
pub fn resume() -> i32 {
    sleep_event(2)
}

#[unsafe(no_mangle)]
pub extern "C" fn narf_pci_pm_op(_dev: u64, op: u32, arg: u32) -> i32 {
    assert_eq!(op, 4, "device_set_wakeup_enable");
    MODEL.lock().unwrap().wakeup = Some(arg != 0);
    0
}
#[unsafe(no_mangle)]
pub extern "C" fn narf_netif_set_ethtool_callback(
    _dev: u64,
    _ifindex: u32,
    version: u32,
    callback: usize,
    cookie: u64,
    _names: *const u8,
    names_len: usize,
) -> i32 {
    assert_eq!((version, names_len), (2, 0));
    MODEL.lock().unwrap().ethtool = (callback, cookie);
    0
}
/// One ethtool operation: its return code and the length of its reply.
fn ethtool(op: u32, request: &[u8], reply: &mut [u8]) -> (i32, usize) {
    type Ethtool = extern "C" fn(u64, u32, *const u8, usize, *mut u8, usize, *mut usize) -> i32;
    let (callback, cookie) = MODEL.lock().unwrap().ethtool;
    assert_ne!(callback, 0);
    // SAFETY: the driver registered exactly this C callback signature.
    let callback: Ethtool = unsafe { core::mem::transmute(callback) };
    let mut len = 0;
    let rc = callback(
        cookie,
        op,
        request.as_ptr(),
        request.len(),
        reply.as_mut_ptr(),
        reply.len(),
        &mut len,
    );
    (rc, len)
}
/// `ETH_OP_WOL`: the supported and the armed options.
pub fn wol() -> (u32, u32) {
    let mut reply = [0u8; 32];
    assert_eq!(ethtool(26, &[], &mut reply), (0, 16));
    let word = |at: usize| u32::from_ne_bytes(reply[at..at + 4].try_into().unwrap());
    (word(0), word(4))
}
/// `ETH_OP_SET_WOL`.
pub fn set_wol(wolopts: u32) -> i32 {
    let mut info = [0u8; 16];
    info[4..8].copy_from_slice(&wolopts.to_ne_bytes());
    ethtool(27, &info, &mut []).0
}
pub fn pm(token: u64, event: u32) -> i32 {
    let callback = MODEL.lock().unwrap().pm_callback;
    assert_ne!(callback, 0);
    // SAFETY: registered compiled driver's PM function.
    let callback: extern "C" fn(u64, u32) -> i32 = unsafe { core::mem::transmute(callback) };
    callback(token, event)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_netif_register_with_metadata(
    dev: u64,
    mac: *const u8,
    tx: usize,
    index: *mut u32,
) -> i32 {
    // SAFETY: same output contract as the legacy model registration.
    let rc = unsafe { narf_netif_register_with_context(dev, mac, tx, index) };
    MODEL.lock().unwrap().tx_metadata = true;
    rc
}
#[unsafe(no_mangle)]
extern "C" fn narf_netif_set_control(_dev: u64, _index: u32, cb: usize) -> i32 {
    MODEL.lock().unwrap().control = cb;
    0
}
pub fn control(token: u64, op: u32, data: &mut [u8]) -> i32 {
    let address = MODEL.lock().unwrap().control;
    // SAFETY: driver registered the control ABI; mutable buffer lives for the upcall.
    let cb: extern "C" fn(u64, u32, *mut u8, usize) -> i32 =
        unsafe { core::mem::transmute(address) };
    cb(token, op, data.as_mut_ptr(), data.len())
}
