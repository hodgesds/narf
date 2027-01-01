// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Host test of the loadable module's system sleep against a model of the
//! kernel ABI and of an NHI with its host router (`cargo test -p
//! narf-drivers-thunderbolt --no-default-features --features module`).
//!
//! The model moves frames by bus addresses alone, and only while the function
//! is a bus master and the ring is enabled. A function without power answers no
//! access.

use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};
use std::vec;
use std::vec::Vec;

use crate::codec;
use crate::module_probe;

const DEV: u64 = 0x7b;
const BAR: u64 = 0xba;
const BUS_MASTER: u16 = 1 << 2;
const ENABLED: u32 = 1 << 31;

const PM_SUSPEND: u32 = 1;
const PM_RESUME: u32 = 2;
const PM_SHUTDOWN: u32 = 3;

#[derive(Default)]
struct Model {
    regs: BTreeMap<u64, u32>,
    dma: BTreeMap<u64, Vec<u8>>,
    command: u16,
    retained: bool,
    /// The function has no power: an access is an error of the driver.
    off: bool,
    accesses_off: usize,
    /// The ring enables do not clear.
    stuck: bool,
    probe: usize,
    poller: (usize, u64),
    power: (usize, u64),
    /// Host-router reads that the model answered.
    router_reads: usize,
    /// The next descriptor of each ring.
    tx_next: usize,
    rx_next: usize,
}

static MODEL: LazyLock<Mutex<Model>> = LazyLock::new(|| Mutex::new(Model::default()));

fn model<R>(f: impl FnOnce(&mut Model) -> R) -> R {
    f(&mut MODEL.lock().expect("model"))
}

impl Model {
    fn reg(&self, off: u64) -> u32 {
        self.regs.get(&off).copied().unwrap_or(0)
    }

    /// The bytes at a bus address: `handle << 20 | offset`.
    fn bytes(&mut self, addr: u64, len: usize) -> &mut [u8] {
        let at = (addr & 0xf_ffff) as usize;
        let buffer = self.dma.get_mut(&(addr >> 20)).expect("no such buffer");
        &mut buffer[at..at + len]
    }

    fn desc(&mut self, base: u64, index: usize) -> (u64, u32) {
        let ring = u64::from(self.reg(base)) | u64::from(self.reg(base + 4)) << 32;
        let desc = self.bytes(ring + index as u64 * 16, 16);
        let word = |i: usize| u32::from_le_bytes(desc[i..i + 4].try_into().expect("word"));
        (u64::from(word(0)) | u64::from(word(4)) << 32, word(8))
    }

    fn complete(&mut self, base: u64, index: usize, len: usize, kind: u8) {
        let ring = u64::from(self.reg(base)) | u64::from(self.reg(base + 4)) << 32;
        let flags = codec::DESC_COMPLETED | len as u32 | u32::from(kind) << 12;
        self.bytes(ring + index as u64 * 16 + 8, 4)
            .copy_from_slice(&flags.to_le_bytes());
    }

    fn runs(&self, options: u64) -> bool {
        self.command & BUS_MASTER != 0 && self.reg(options) & ENABLED != 0
    }

    /// The doorbell of the transmit ring: take each frame, and answer a read of
    /// the host router.
    fn transmit(&mut self, producer: usize) {
        assert!(self.runs(codec::REG_TX_OPT), "a doorbell of a dead ring");
        while self.tx_next != producer {
            let index = self.tx_next;
            self.tx_next = (index + 1) % codec::RING_COUNT;
            let (addr, flags) = self.desc(codec::REG_TX_BASE, index);
            let len = (flags & 0xfff) as usize;
            let frame = self.bytes(addr, len).to_vec();
            self.complete(codec::REG_TX_BASE, index, 0, 0);
            assert!(codec::decode_frame_len(&frame).is_some(), "a bad CRC");
            if (flags >> 12) & 0xf == 1 {
                self.router_reads += 1;
                let words = [0, 0, codec::frame_word(&frame, 2), 0x8086_1234];
                self.receive(1, &words);
            }
        }
    }

    fn receive(&mut self, kind: u8, words: &[u32]) {
        assert!(self.runs(codec::REG_RX_OPT), "a frame for a dead ring");
        let index = self.rx_next;
        self.rx_next = (index + 1) % codec::RING_COUNT;
        let mut frame = [0; codec::FRAME_LEN];
        let len = codec::encode_frame(words, &mut frame).expect("frame");
        let (addr, _) = self.desc(codec::REG_RX_BASE, index);
        self.bytes(addr, len).copy_from_slice(&frame[..len]);
        self.complete(codec::REG_RX_BASE, index, len, kind);
    }

    /// The function loses its power, and gets it back with its registers as
    /// after a reset.
    fn cut_power(&mut self, off: bool) {
        self.off = off;
        self.regs.retain(|reg, _| *reg == codec::REG_CAPS);
        self.tx_next = 0;
        self.rx_next = 0;
    }
}

#[unsafe(no_mangle)]
extern "C" fn narf_printk(_: *const u8, _: usize) -> i32 {
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_udelay(_: u64) -> i32 {
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_register_pci_driver(
    _: *const u8,
    _: usize,
    _: u16,
    _: u16,
    probe: usize,
) -> i32 {
    model(|m| m.probe = probe);
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_register_pci_class_driver(
    _: *const u8,
    _: usize,
    _: u8,
    _: u8,
    _: u8,
    probe: usize,
) -> i32 {
    model(|m| m.probe = probe);
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_pci_prepare_probe(_: u64) -> i32 {
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_pci_enable(_: u64, bits: u16) -> i32 {
    model(|m| m.command |= bits);
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_pci_command(_: u64, clear: u16, set: u16, out: *mut u16) -> i32 {
    let command = model(|m| {
        m.command = m.command & !clear | set;
        m.command
    });
    // SAFETY: the caller's local.
    unsafe { *out = command };
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_pci_identity(_: u64, out: *mut u8, len: usize) -> i32 {
    // SAFETY: the caller's buffer of `len` bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(out, len) };
    out.fill(0);
    out[..2].copy_from_slice(&0x1022u16.to_le_bytes());
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_bar_map(_: u64, _: u8) -> u64 {
    BAR
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_bar_len(_: u64, _: u64, out: *mut u64) -> i32 {
    // SAFETY: the caller's local.
    unsafe { *out = 0x40000 };
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_mmio_read32(_: u64, _: u64, off: u64, out: *mut u32) -> i32 {
    let value = model(|m| {
        if m.off {
            m.accesses_off += 1;
            return u32::MAX;
        }
        m.reg(off)
    });
    // SAFETY: the caller's local.
    unsafe { *out = value };
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_mmio_write32(_: u64, _: u64, off: u64, value: u32) -> i32 {
    model(|m| {
        if m.off {
            m.accesses_off += 1;
            return;
        }
        let options = off == codec::REG_TX_OPT || off == codec::REG_RX_OPT;
        let value = if options && m.stuck {
            value | m.reg(off) & ENABLED
        } else {
            value
        };
        m.regs.insert(off, value);
        if off == codec::REG_TX_BASE + 8 && value != 0 {
            m.transmit((value >> 16) as usize);
        }
        // A ring with a new address starts at its first descriptor.
        if off == codec::REG_TX_BASE {
            m.tx_next = 0;
        }
        if off == codec::REG_RX_BASE {
            m.rx_next = 0;
        }
    });
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_dma_retain_on_teardown(_: u64, retain: u32) -> i32 {
    model(|m| m.retained = retain != 0);
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_dma_alloc(_: u64, len: usize) -> u64 {
    model(|m| {
        let handle = m.dma.keys().next_back().map_or(0x5001, |last| last + 1);
        m.dma.insert(handle, vec![0; len]);
        handle
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_dma_addr(_: u64, dma: u64, off: u64, out: *mut u64) -> i32 {
    // SAFETY: the caller's local.
    unsafe { *out = dma << 20 | off };
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_dma_write(_: u64, dma: u64, off: u64, src: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's buffer of `len` bytes.
    let src = unsafe { core::slice::from_raw_parts(src, len) };
    model(|m| m.bytes(dma << 20 | off, len).copy_from_slice(src));
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_dma_read(_: u64, dma: u64, off: u64, dst: *mut u8, len: usize) -> i32 {
    // SAFETY: the caller's buffer of `len` bytes.
    let dst = unsafe { core::slice::from_raw_parts_mut(dst, len) };
    model(|m| dst.copy_from_slice(m.bytes(dma << 20 | off, len)));
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_dma_free(_: u64, dma: u64) -> i32 {
    model(|m| {
        assert!(!m.retained, "a pinned buffer was freed");
        assert!(m.dma.remove(&dma).is_some(), "freed twice");
    });
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_usb4_native_control(_: u64, out: *mut u32) -> i32 {
    // SAFETY: the caller's local.
    unsafe { *out = 0xf };
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_spawn_poller(_: u64, callback: usize, cookie: u64) -> i32 {
    model(|m| m.poller = (callback, cookie));
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_register_device_pm(_: u64, callback: usize, cookie: u64) -> i32 {
    model(|m| m.power = (callback, cookie));
    0
}

fn power(event: u32) -> i32 {
    let (callback, cookie) = model(|m| m.power);
    assert_ne!(callback, 0, "no sleep callback");
    // SAFETY: the driver registered this address with this signature.
    let callback: extern "C" fn(u64, u32, u32) -> i32 = unsafe { core::mem::transmute(callback) };
    callback(cookie, event, 0)
}

fn poll() -> i32 {
    let (callback, cookie) = model(|m| m.poller);
    // SAFETY: as `power`.
    let callback: extern "C" fn(u64) -> i32 = unsafe { core::mem::transmute(callback) };
    callback(cookie)
}

/// The ring and bus mastering are on, and the driver has taken `answers`
/// answers of the host router since the ring started.
fn assert_running(answers: u32) {
    model(|m| {
        assert!(m.runs(codec::REG_TX_OPT) && m.runs(codec::REG_RX_OPT));
        // Fifteen buffers are posted at first, and one more for each answer.
        let posted = m.reg(codec::REG_RX_BASE + 8);
        assert_eq!(posted, (15 + answers) % codec::RING_COUNT as u32);
    });
}

fn assert_quiet() {
    model(|m| {
        assert_eq!(m.command & BUS_MASTER, 0, "still a bus master");
        for reg in [codec::REG_TX_OPT, codec::REG_RX_OPT] {
            assert_eq!(m.reg(reg) & ENABLED, 0, "a ring still runs");
        }
        for base in [codec::REG_TX_BASE, codec::REG_RX_BASE] {
            assert_eq!(m.reg(base), 0, "a ring still has its address");
        }
    });
}

/// `nhi_suspend_noirq` and `nhi_resume_noirq` of `thunderbolt.ko`: the ring stands
/// still while the function has no power, and works again after a loss of all
/// registers. A ring that does not stop refuses the sleep and goes on.
#[test]
fn the_module_sleeps_and_reads_the_router_again() {
    model(|m| {
        m.regs.insert(codec::REG_CAPS, (0x40 << 16) | 12);
    });
    module_probe::register();
    let probe = model(|m| m.probe);
    // SAFETY: the driver registered this address with this signature.
    let probe: extern "C" fn(u64, u64) -> i32 = unsafe { core::mem::transmute(probe) };
    assert_eq!(probe(DEV, 0), 0);
    assert_eq!(poll(), 0);
    assert_running(1);

    // The poller stays, but touches nothing.
    assert_eq!(power(PM_SUSPEND), 0);
    assert_quiet();
    model(|m| m.cut_power(true));
    assert_eq!(poll(), 0);
    model(|m| m.cut_power(false));
    assert_eq!(power(PM_RESUME), 0);
    assert_eq!(poll(), 0);
    assert_running(1);
    model(|m| {
        assert_eq!(m.router_reads, 2, "the host router was not read again");
        assert_eq!(m.accesses_off, 0, "an access without power");
        assert!(m.retained, "the buffers are not pinned");
    });
    // A resume without a sleep changes nothing.
    assert_eq!(power(PM_RESUME), 0);
    assert_running(1);

    model(|m| m.stuck = true);
    assert_eq!(power(PM_SUSPEND), -16);
    model(|m| m.stuck = false);
    assert_eq!(poll(), 0);
    assert_running(1);

    // `nhi_shutdown`, and then the buffers go.
    assert_eq!(power(PM_SHUTDOWN), 0);
    assert_quiet();
    module_probe::exit();
    model(|m| assert!(m.dma.is_empty() && !m.retained));
}
