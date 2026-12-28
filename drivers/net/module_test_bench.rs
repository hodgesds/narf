// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Host model of the KABI for the module tests of a loadable wired driver with
//! a datapath of its own (`igc.ko`, `e1000.ko`): a register file, DMA buffers
//! at bus addresses unrelated to host pointers, and what the driver gave the
//! kernel. The tests of the driver, the parent module, hold the side effects
//! of its registers in `read` and `write`. The drivers on `module_platform.rs`
//! have `module_test_support.rs`.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};
use std::vec::Vec;

const DMA_BASE: u64 = 0x7_0000_0000;
const DMA_SPAN: u64 = 1 << 16;
const BAR: u64 = 1;
pub const VECTOR: u16 = 42;
const EINVAL: i32 = -22;
const ETIMEDOUT: i32 = -110;
const EOPNOTSUPP: i32 = -95;

/// One modelled function.
#[derive(Debug, Default)]
pub struct Port {
    pub regs: BTreeMap<u64, u32>,
    pub phy: BTreeMap<u32, u16>,
    /// PHY accesses that fail from here on.
    pub phy_errors: u32,
    /// Accesses to the registers so far.
    pub accesses: usize,
    /// The buffer of handle `n` is at `n - 1`. A freed one is `None`.
    pub dma: Vec<Option<Vec<u8>>>,
    pub msix: bool,
    pub ifindex: u32,
    pub mac: [u8; 6],
    pub irq: usize,
    pub poller: usize,
    pub sleep_callback: usize,
    pub ethtool_callback: usize,
    /// `device_set_wakeup_enable` as the driver left it.
    pub wakeup: Option<bool>,
    pub retained: Option<u32>,
    pub sent: Vec<Vec<u8>>,
    pub received: Vec<Vec<u8>>,
}

impl Port {
    pub fn reg(&self, off: u64) -> u32 {
        self.regs.get(&off).copied().unwrap_or(0)
    }

    pub fn dma_bytes(&self, addr: u64, len: usize) -> Vec<u8> {
        let rel = addr - DMA_BASE;
        let at = (rel % DMA_SPAN) as usize;
        let buffer = self.dma[(rel / DMA_SPAN) as usize].as_ref();
        buffer.expect("a live buffer")[at..at + len].to_vec()
    }

    pub fn dma_put(&mut self, addr: u64, bytes: &[u8]) {
        let rel = addr - DMA_BASE;
        let at = (rel % DMA_SPAN) as usize;
        let buffer = self.dma[(rel / DMA_SPAN) as usize].as_mut();
        buffer.expect("a live buffer")[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// The range of a buffer, if the handle lives and the range is inside.
    fn range(&mut self, handle: u64, off: u64, len: usize) -> Option<&mut [u8]> {
        let slot = usize::try_from(handle.checked_sub(1)?).ok()?;
        let buffer = self.dma.get_mut(slot)?.as_mut()?;
        let off = usize::try_from(off).ok()?;
        buffer.get_mut(off..off.checked_add(len)?)
    }
}

struct Machine {
    ports: BTreeMap<u64, Port>,
    clock: u64,
}

static MACHINE: Mutex<Machine> = Mutex::new(Machine {
    ports: BTreeMap::new(),
    clock: 0,
});
/// The device table of a driver is global: one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());

pub fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn machine() -> MutexGuard<'static, Machine> {
    MACHINE.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn add(port: Port) -> u64 {
    let mut m = machine();
    let token = 0x100 + m.ports.len() as u64;
    m.ports.insert(token, port);
    token
}

pub fn with_port<R>(token: u64, f: impl FnOnce(&mut Port) -> R) -> R {
    f(machine().ports.get_mut(&token).expect("a modelled port"))
}

/// The request of `ETH_OP_SET_WOL`, operation 27.
pub fn wol_request(wolopts: u32) -> [u8; 16] {
    let mut info = [0; 16];
    info[4..8].copy_from_slice(&wolopts.to_ne_bytes());
    info
}

#[unsafe(no_mangle)]
extern "C" fn narf_monotonic_ns() -> u64 {
    let mut m = machine();
    m.clock += 1_000;
    m.clock
}

#[unsafe(no_mangle)]
extern "C" fn narf_printk(_: *const u8, _: usize) -> i32 {
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_register_pci_driver(_: *const u8, _: usize, _: u16, _: u16, _: usize) -> i32 {
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_pci_prepare_probe(_: u64) -> i32 {
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_pci_enable(_: u64, _: u16) -> i32 {
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_bar_map(_: u64, bar: u8) -> u64 {
    assert_eq!(bar, 0);
    BAR
}

fn read(dev: u64, bar: u64, off: u64) -> u32 {
    assert_eq!(bar, BAR);
    with_port(dev, |p| {
        p.accesses += 1;
        super::read(p, off)
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32 {
    // SAFETY: the caller supplies one writable u32.
    unsafe { out.write(read(dev, bar, off)) };
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_mmio_write32(dev: u64, bar: u64, off: u64, value: u32) -> i32 {
    assert_eq!(bar, BAR);
    with_port(dev, |p| {
        p.accesses += 1;
        super::write(p, off, value);
    });
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_mmio_wait32(
    dev: u64,
    bar: u64,
    off: u64,
    mask: u32,
    expected: u32,
    timeout_ns: u64,
) -> i32 {
    if read(dev, bar, off) & mask == expected {
        return 0;
    }
    machine().clock += timeout_ns;
    ETIMEDOUT
}

#[unsafe(no_mangle)]
extern "C" fn narf_dma_alloc(dev: u64, len: usize) -> u64 {
    assert!(len as u64 <= DMA_SPAN);
    with_port(dev, |p| {
        p.dma.push(Some(std::vec![0xa5; len]));
        p.dma.len() as u64
    })
}

#[unsafe(no_mangle)]
extern "C" fn narf_dma_free(dev: u64, dma: u64) -> i32 {
    with_port(dev, |p| p.dma[(dma - 1) as usize] = None);
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_dma_addr(dev: u64, dma: u64, off: u64, out: *mut u64) -> i32 {
    if with_port(dev, |p| p.range(dma, off, 1).is_none()) {
        return EINVAL;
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
    with_port(dev, |p| match p.range(dma, off, len) {
        Some(range) => {
            range.copy_from_slice(bytes);
            0
        }
        None => EINVAL,
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_dma_read(dev: u64, dma: u64, off: u64, dst: *mut u8, len: usize) -> i32 {
    with_port(dev, |p| match p.range(dma, off, len) {
        Some(range) => {
            // SAFETY: the caller supplies `len` writable bytes.
            unsafe { core::ptr::copy_nonoverlapping(range.as_ptr(), dst, len) };
            0
        }
        None => EINVAL,
    })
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
    let byte = with_port(dev, |p| p.range(dma, off, 1).expect("a live buffer")[0]);
    if byte & mask == expected {
        return 0;
    }
    machine().clock += timeout_ns;
    ETIMEDOUT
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
        EOPNOTSUPP
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_msix_claim(_: u64, out: *mut u16) -> i32 {
    // SAFETY: the caller supplies one writable u16.
    unsafe { out.write(VECTOR) };
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_irq_set_handler(dev: u64, vector: u16, callback: usize, cookie: u64) -> i32 {
    assert_eq!((vector, cookie), (VECTOR, dev));
    with_port(dev, |p| p.irq = callback);
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_spawn_poller(dev: u64, callback: usize, cookie: u64) -> i32 {
    assert_eq!(cookie, dev);
    with_port(dev, |p| p.poller = callback);
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_netif_register_with_context(
    dev: u64,
    mac: *const u8,
    _: usize,
    out: *mut u32,
) -> i32 {
    let mut addr = [0; 6];
    // SAFETY: the caller supplies six readable bytes.
    unsafe { core::ptr::copy_nonoverlapping(mac, addr.as_mut_ptr(), 6) };
    let ifindex = dev as u32 + 1;
    with_port(dev, |p| {
        p.mac = addr;
        p.ifindex = ifindex;
    });
    // SAFETY: the caller supplies one writable u32.
    unsafe { out.write(ifindex) };
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_netif_unregister(_: u64, _: u32) -> i32 {
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_netif_rx(dev: u64, ifindex: u32, frame: *mut u8, len: usize) -> i32 {
    // SAFETY: the caller lends `len` initialized bytes for the call.
    let bytes = unsafe { core::slice::from_raw_parts(frame, len) }.to_vec();
    with_port(dev, |p| {
        assert_eq!(ifindex, p.ifindex);
        p.received.push(bytes);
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
