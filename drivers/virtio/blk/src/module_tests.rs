// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Host test of `virtio_blk.ko` against a model of the kernel ABI and of a
//! virtio-blk device (`cargo test -p narf-drivers-virtio-blk
//! --no-default-features --features module`): a disk that works again after a
//! system sleep.

use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};
use std::vec;
use std::vec::Vec;

use crate::codec::{BLK_OP_FLUSH, BLK_OP_READ, BLK_OP_WRITE};
use crate::defs::*;
use crate::module_probe;

const DEV: u64 = 0x77;
const BAR: u64 = 0xba;
/// `tests::qemu`'s structures in BAR 4.
const DEVICE_CFG: u64 = 0x2000;
const NOTIFY: u64 = 0x3000;
const BAR_LEN: usize = 0x4000;
const FEATURES: u64 = 1 << VIRTIO_F_VERSION_1 | 1 << VIRTIO_BLK_F_FLUSH;
const QUEUE_SIZE: u16 = 8;
const SECTORS: usize = 64;

struct Model {
    bar: Vec<u8>,
    driver_features: u64,
    dma: BTreeMap<u64, Vec<u8>>,
    disk: Vec<u8>,
    /// The device's place in the available ring.
    next: u16,
    /// A reset does not end.
    stuck: bool,
    resets: usize,
    bus_master: bool,
    retained: bool,
    flushes: usize,
    probe: usize,
    request: (usize, u64),
    power: (usize, u64),
    /// The caller's data of the request in progress.
    data: Vec<u8>,
}

static MODEL: LazyLock<Mutex<Model>> = LazyLock::new(|| {
    let mut model = Model {
        bar: vec![0; BAR_LEN],
        driver_features: 0,
        dma: BTreeMap::new(),
        disk: vec![0; SECTORS * 512],
        next: 0,
        stuck: false,
        resets: 0,
        bus_master: false,
        retained: false,
        flushes: 0,
        probe: 0,
        request: (0, 0),
        power: (0, 0),
        data: Vec::new(),
    };
    model.reset();
    Mutex::new(model)
});

fn model<R>(f: impl FnOnce(&mut Model) -> R) -> R {
    f(&mut MODEL.lock().expect("model"))
}

impl Model {
    fn get(&self, off: u64, len: usize) -> u64 {
        let mut value = [0; 8];
        value[..len].copy_from_slice(&self.bar[off as usize..off as usize + len]);
        u64::from_le_bytes(value)
    }

    fn put(&mut self, off: u64, len: usize, value: u64) {
        self.bar[off as usize..off as usize + len].copy_from_slice(&value.to_le_bytes()[..len]);
    }

    /// A device that was reset knows no feature and no queue.
    fn reset(&mut self) {
        self.bar.fill(0);
        self.put(CC_NUM_QUEUES, 2, 1);
        self.put(CC_QUEUE_SIZE, 2, QUEUE_SIZE.into());
        self.put(CC_QUEUE_MSIX_VECTOR, 2, 0xffff);
        self.put(DEVICE_CFG + VIRTIO_BLK_CFG_CAPACITY, 8, SECTORS as u64);
        self.driver_features = 0;
        self.next = 0;
        self.resets += 1;
    }

    fn write(&mut self, off: u64, len: usize, value: u64) {
        match off {
            CC_DEVICE_STATUS if value == 0 && !self.stuck => self.reset(),
            CC_DEVICE_STATUS if value == 0 => {}
            CC_DRIVER_FEATURE => {
                let shift = 32 * self.get(CC_DRIVER_FEATURE_SELECT, 4);
                self.driver_features |= value << shift;
            }
            CC_DEVICE_FEATURE_SELECT => {
                self.put(CC_DEVICE_FEATURE, 4, FEATURES >> (32 * value) & 0xffff_ffff);
            }
            NOTIFY => self.serve(),
            _ => self.put(off, len, value),
        }
    }

    /// The bytes at a bus address: `handle << 20 | offset`.
    fn bytes(&mut self, addr: u64, len: usize) -> &mut [u8] {
        let at = (addr & 0xf_ffff) as usize;
        let buffer = self.dma.get_mut(&(addr >> 20)).expect("no such buffer");
        &mut buffer[at..at + len]
    }

    fn word(&mut self, addr: u64, len: usize) -> u64 {
        let mut value = [0; 8];
        value[..len].copy_from_slice(self.bytes(addr, len));
        u64::from_le_bytes(value)
    }

    /// Serve every chain of the queue.
    fn serve(&mut self) {
        assert!(self.bus_master, "a device that may not use the bus");
        assert_eq!(self.driver_features, FEATURES, "without its features");
        assert_eq!(self.get(CC_DEVICE_STATUS, 1), 0xf, "not DRIVER_OK");
        assert_eq!(self.get(CC_QUEUE_ENABLE, 2), 1, "a dead queue");
        let table = self.get(CC_QUEUE_DESC, 8);
        let avail = self.get(CC_QUEUE_DRIVER, 8);
        let used = self.get(CC_QUEUE_DEVICE, 8);
        while u64::from(self.next) != self.word(avail + 2, 2) {
            let slot = u64::from(self.next % QUEUE_SIZE);
            let head = self.word(avail + 4 + 2 * slot, 2);
            let mut chain = Vec::new();
            let mut at = head;
            loop {
                let desc = table + 16 * at;
                let flags = self.word(desc + 12, 2) as u16;
                chain.push((self.word(desc, 8), self.word(desc + 8, 4) as usize));
                if flags & VIRTQ_DESC_F_NEXT == 0 {
                    break;
                }
                at = self.word(desc + 14, 2);
            }
            let kind = self.word(chain[0].0, 4) as u32;
            let at = self.word(chain[0].0 + 8, 8) as usize * 512;
            if kind == VIRTIO_BLK_T_FLUSH {
                self.flushes += 1;
            } else {
                let (addr, len) = chain[1];
                if kind == VIRTIO_BLK_T_OUT {
                    let data = self.bytes(addr, len).to_vec();
                    self.disk[at..at + len].copy_from_slice(&data);
                } else {
                    let data = self.disk[at..at + len].to_vec();
                    self.bytes(addr, len).copy_from_slice(&data);
                }
            }
            let (status, _) = chain[chain.len() - 1];
            self.bytes(status, 1)[0] = 0;
            self.bytes(used + 4 + 8 * slot, 4)
                .copy_from_slice(&(head as u32).to_le_bytes());
            self.next = self.next.wrapping_add(1);
            let next = self.next.to_le_bytes();
            self.bytes(used + 2, 2).copy_from_slice(&next);
        }
    }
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
extern "C" fn narf_printk(_: *const u8, _: usize) -> i32 {
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_udelay(_: u64) -> i32 {
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_pci_enable(_: u64, bits: u16) -> i32 {
    model(|m| m.bus_master |= bits & 1 << 2 != 0);
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_pci_config_read32(_: u64, off: u16, out: *mut u32) -> i32 {
    let Some(value) = crate::tests::qemu().read(off) else {
        return -22;
    };
    // SAFETY: the caller's local.
    unsafe { *out = value };
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_bar_map_control(_: u64, _: u8) -> u64 {
    BAR
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_bar_len(_: u64, _: u64, out: *mut u64) -> i32 {
    // SAFETY: the caller's local.
    unsafe { *out = BAR_LEN as u64 };
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_mmio_read8(_: u64, _: u64, off: u64, out: *mut u8) -> i32 {
    // SAFETY: the caller's local.
    unsafe { *out = model(|m| m.get(off, 1)) as u8 };
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_mmio_read16(_: u64, _: u64, off: u64, out: *mut u16) -> i32 {
    // SAFETY: the caller's local.
    unsafe { *out = model(|m| m.get(off, 2)) as u16 };
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn narf_mmio_read32(_: u64, _: u64, off: u64, out: *mut u32) -> i32 {
    // SAFETY: the caller's local.
    unsafe { *out = model(|m| m.get(off, 4)) as u32 };
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_mmio_write8(_: u64, _: u64, off: u64, value: u8) -> i32 {
    model(|m| m.write(off, 1, value.into()));
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_mmio_write16(_: u64, _: u64, off: u64, value: u16) -> i32 {
    model(|m| m.write(off, 2, value.into()));
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_mmio_write32(_: u64, _: u64, off: u64, value: u32) -> i32 {
    model(|m| m.write(off, 4, value.into()));
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_dma_alloc(_: u64, len: usize) -> u64 {
    model(|m| {
        let handle = 0x5001 + m.dma.len() as u64;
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
extern "C" fn narf_dma_wait8(_: u64, dma: u64, off: u64, mask: u8, want: u8, _: u64) -> i32 {
    let value = model(|m| m.bytes(dma << 20 | off, 1)[0]);
    if value & mask == want {
        0
    } else {
        -110
    }
}
#[unsafe(no_mangle)]
extern "C" fn narf_dma_retain_on_teardown(_: u64, retain: u32) -> i32 {
    model(|m| m.retained = retain != 0);
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_register_device_pm(_: u64, callback: usize, cookie: u64) -> i32 {
    model(|m| m.power = (callback, cookie));
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_blk_register(
    _: u64,
    _: *const u8,
    _: usize,
    _: *const u64,
    request: usize,
    cookie: u64,
) -> i32 {
    model(|m| m.request = (request, cookie));
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_blk_copy_in(
    _: u64,
    _: u64,
    dma: u64,
    dma_off: u64,
    off: usize,
    len: usize,
) -> i32 {
    model(|m| {
        let data = m.data[off..off + len].to_vec();
        m.bytes(dma << 20 | dma_off, len).copy_from_slice(&data);
    });
    0
}
#[unsafe(no_mangle)]
extern "C" fn narf_blk_copy_out(
    _: u64,
    _: u64,
    dma: u64,
    dma_off: u64,
    off: usize,
    len: usize,
) -> i32 {
    model(|m| {
        let data = m.bytes(dma << 20 | dma_off, len).to_vec();
        m.data[off..off + len].copy_from_slice(&data);
    });
    0
}

fn request(op: u32, lba: u64, data: &mut Vec<u8>) -> i32 {
    model(|m| m.data = core::mem::take(data));
    let (callback, cookie) = model(|m| m.request);
    // SAFETY: the driver registered this address with this signature.
    let callback: extern "C" fn(u64, u64, u32, u64, u32) -> i32 =
        unsafe { core::mem::transmute(callback) };
    let blocks = model(|m| m.data.len() / 512) as u32;
    let result = callback(cookie, 1, op, lba, blocks);
    *data = model(|m| core::mem::take(&mut m.data));
    result
}

fn power(event: u32) -> i32 {
    let (callback, cookie) = model(|m| m.power);
    assert_ne!(callback, 0, "no sleep callback");
    // SAFETY: as `request`.
    let callback: extern "C" fn(u64, u32, u32) -> i32 = unsafe { core::mem::transmute(callback) };
    callback(cookie, event, 0)
}

/// Write a pattern of `seed` to two blocks and read it back.
fn assert_works(seed: u8) {
    let pattern: Vec<u8> = (0..1024).map(|i| (i as u8).wrapping_add(seed)).collect();
    assert_eq!(request(BLK_OP_WRITE, 3, &mut pattern.clone()), 0);
    let mut read = vec![0; 1024];
    assert_eq!(request(BLK_OP_READ, 3, &mut read), 0);
    assert_eq!(read, pattern);
    assert_eq!(request(BLK_OP_FLUSH, 0, &mut Vec::new()), 0);
}

/// `virtblk_freeze` and `virtblk_restore`.
#[test]
fn the_disk_works_again_after_a_sleep() {
    module_probe::register();
    let probe = model(|m| m.probe);
    // SAFETY: the driver registered this address with this signature.
    let probe: extern "C" fn(u64, u64) -> i32 = unsafe { core::mem::transmute(probe) };
    assert_eq!(probe(DEV, 0), 0);
    // More requests than the queue has entries, so that the indices wrap.
    for seed in 0..5 {
        assert_works(seed);
    }

    let resets = model(|m| m.resets);
    assert_eq!(power(1), 0);
    model(|m| {
        assert_eq!(m.resets, resets + 1, "the device was not reset");
        assert!(!m.retained);
        // The function loses its power.
        m.reset();
        m.bus_master = false;
    });
    assert_ne!(request(BLK_OP_READ, 0, &mut vec![0; 512]), 0);
    assert_eq!(power(2), 0);
    assert!(model(|m| m.retained), "the ring is not pinned");
    assert_works(9);
    assert_eq!(model(|m| m.flushes), 6);
    // A resume without a sleep changes nothing.
    assert_eq!(power(2), 0);
    assert_works(10);

    // A device whose reset does not end refuses the sleep, and the disk stops.
    model(|m| m.stuck = true);
    assert_ne!(power(1), 0);
    model(|m| m.stuck = false);
    assert_ne!(request(BLK_OP_READ, 0, &mut vec![0; 512]), 0);

    module_probe::exit();
    assert!(!model(|m| m.retained));
}
